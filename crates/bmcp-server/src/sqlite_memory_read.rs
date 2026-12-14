use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use memory_domain::{
    CanonicalFenceTargetKind, ContentTrust, ContentTrustState, Memory, MemoryVersion, OpaqueId,
    ScopeKind, ScopeRef, TaintSet,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::MemoryStorage;

use crate::memory_read::{
    ContentTrustDto, MemoryCandidateDto, MemoryReadPort, MemoryReadPortError,
    ProvenanceBindingKindDto, ProvenanceRecordDto, ProvenanceSourceLevelDto,
    ProvenanceVerificationStatusDto, ReadVerifiedRequest, ReadVerifiedResponse,
    SearchCandidatesRequest, SearchCandidatesResponse, TaintSetDto,
};

const TENANT_NAMESPACE: &str = "tenant";
const MAX_SEARCH_LIMIT: usize = 100;
const PAGE_BATCH_SIZE: usize = 64;
const MAX_SCAN_RECORDS: usize = 10_000;
const DEFAULT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(200);

pub(crate) fn default_read_pool_size() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4)
}

/// Bounded read-only SQLite connection pool for concurrent WAL readers.
///
/// Replaces the single global `Mutex<MemoryStore<SqliteMemoryStorage>>` so
/// concurrent `search_candidates` and `read_verified` calls execute on
/// independent `SQLITE_OPEN_READ_ONLY` connections without head-of-line
/// blocking.
struct SqliteReadPool {
    available: Mutex<Vec<SqliteMemoryStorage>>,
    ready: Condvar,
    pool_size: usize,
    acquire_timeout: Duration,
    db_path: Option<PathBuf>,
}

struct PooledStorageGuard<'a> {
    pool: &'a SqliteReadPool,
    storage: Option<SqliteMemoryStorage>,
}

impl std::ops::Deref for PooledStorageGuard<'_> {
    type Target = SqliteMemoryStorage;

    fn deref(&self) -> &Self::Target {
        // `storage` is only taken in `Drop`.
        self.storage
            .as_ref()
            .unwrap_or_else(|| unreachable!("pooled storage missing before drop"))
    }
}

impl Drop for PooledStorageGuard<'_> {
    fn drop(&mut self) {
        let returned = if std::thread::panicking() {
            // Drop potentially inconsistent connection on panic and attempt
            // to replace it with a clean read-only handle when file-backed.
            let _ = self.storage.take();
            self.pool
                .db_path
                .as_deref()
                .and_then(|path| SqliteMemoryStorage::open_read_only(path).ok())
        } else {
            self.storage.take()
        };

        if let Some(conn) = returned {
            if let Ok(mut guard) = self.pool.available.lock() {
                guard.push(conn);
                self.pool.ready.notify_one();
            }
        }
    }
}

impl SqliteReadPool {
    fn open_read_only(path: &Path, pool_size: usize) -> Result<Self, MemoryReadPortError> {
        let pool_size = pool_size.clamp(1, 16);
        let mut connections = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let conn = SqliteMemoryStorage::open_read_only(path)
                .map_err(|_| MemoryReadPortError::Unavailable)?;
            connections.push(conn);
        }
        Ok(Self {
            available: Mutex::new(connections),
            ready: Condvar::new(),
            pool_size,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            db_path: Some(path.to_path_buf()),
        })
    }

    fn from_single(storage: SqliteMemoryStorage) -> Self {
        Self {
            available: Mutex::new(vec![storage]),
            ready: Condvar::new(),
            pool_size: 1,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            db_path: None,
        }
    }

    fn pool_size(&self) -> usize {
        self.pool_size
    }

    fn acquire(&self) -> Result<PooledStorageGuard<'_>, MemoryReadPortError> {
        let deadline = Instant::now() + self.acquire_timeout;
        let mut guard = self
            .available
            .lock()
            .map_err(|_| MemoryReadPortError::Unavailable)?;

        loop {
            if let Some(storage) = guard.pop() {
                return Ok(PooledStorageGuard {
                    pool: self,
                    storage: Some(storage),
                });
            }

            let now = Instant::now();
            let Some(remaining) = deadline.checked_duration_since(now) else {
                return Err(MemoryReadPortError::Unavailable);
            };
            if remaining.is_zero() {
                return Err(MemoryReadPortError::Unavailable);
            }

            let (next_guard, wait_res) = self
                .ready
                .wait_timeout(guard, remaining)
                .map_err(|_| MemoryReadPortError::Unavailable)?;
            guard = next_guard;
            if wait_res.timed_out() && guard.is_empty() {
                return Err(MemoryReadPortError::Unavailable);
            }
        }
    }
}

/// Production BMCP read adapter backed by a bounded read-only SQLite pool.
pub(crate) struct SqliteMemoryReadPort {
    pool: SqliteReadPool,
}

impl SqliteMemoryReadPort {
    #[allow(dead_code)]
    pub(crate) fn new(storage: SqliteMemoryStorage) -> Self {
        Self {
            pool: SqliteReadPool::from_single(storage),
        }
    }

    pub(crate) fn open_read_only_pool(
        path: impl AsRef<Path>,
        pool_size: usize,
    ) -> Result<Self, MemoryReadPortError> {
        // Ensure WAL/schema initialization has been applied if needed without
        // leaving a writer open, then open the dedicated read-only pool.
        let path = path.as_ref();
        if !path.exists() {
            drop(SqliteMemoryStorage::open(path).map_err(|_| MemoryReadPortError::Unavailable)?);
        }
        Ok(Self {
            pool: SqliteReadPool::open_read_only(path, pool_size)?,
        })
    }

    pub(crate) fn pool_size(&self) -> usize {
        self.pool.pool_size()
    }

    fn tenant_scope(tenant_id: &str) -> Result<ScopeRef, MemoryReadPortError> {
        if tenant_id.trim().is_empty() {
            return Err(MemoryReadPortError::Unauthorized);
        }

        let scope_id =
            OpaqueId::new(tenant_id.to_owned()).map_err(|_| MemoryReadPortError::InvalidRequest)?;

        Ok(ScopeRef {
            scope_id,
            scope_kind: ScopeKind::Project,
            namespace_key: TENANT_NAMESPACE.to_owned(),
        })
    }

    fn require_tenant_owner(
        memory: &Memory,
        request_tenant: &str,
    ) -> Result<(), MemoryReadPortError> {
        let mut tenant_scopes = memory
            .scope_refs
            .iter()
            .filter(|scope| scope.namespace_key == TENANT_NAMESPACE);

        let owner = tenant_scopes
            .next()
            .ok_or(MemoryReadPortError::IntegrityFailure)?;

        if tenant_scopes.next().is_some() || owner.scope_id.as_str() != request_tenant {
            return Err(MemoryReadPortError::IntegrityFailure);
        }

        Ok(())
    }

    fn content_for_tenant(
        version: &MemoryVersion,
        request_tenant: &str,
    ) -> Result<String, MemoryReadPortError> {
        if version.claims.is_empty() {
            return Err(MemoryReadPortError::IntegrityFailure);
        }

        let mut content = Vec::with_capacity(version.claims.len());

        for claim in &version.claims {
            let mut tenant_scopes = claim
                .scope_refs
                .iter()
                .filter(|scope| scope.namespace_key == TENANT_NAMESPACE);

            let owner = tenant_scopes
                .next()
                .ok_or(MemoryReadPortError::IntegrityFailure)?;

            if tenant_scopes.next().is_some()
                || owner.scope_id.as_str() != request_tenant
                || claim.object_value.is_empty()
            {
                return Err(MemoryReadPortError::IntegrityFailure);
            }

            content.push(claim.object_value.as_str());
        }

        Ok(content.join("\n"))
    }

    fn candidate_id(memory_id: &str, version_id: &str) -> String {
        format!("{memory_id}|{version_id}")
    }

    fn parse_candidate_id(candidate_id: &str) -> Result<(OpaqueId, OpaqueId), MemoryReadPortError> {
        let (memory_id, version_id) = candidate_id
            .split_once('|')
            .ok_or(MemoryReadPortError::InvalidRequest)?;

        if memory_id.is_empty() || version_id.is_empty() || version_id.contains('|') {
            return Err(MemoryReadPortError::InvalidRequest);
        }

        let memory_id =
            OpaqueId::new(memory_id.to_owned()).map_err(|_| MemoryReadPortError::InvalidRequest)?;
        let version_id = OpaqueId::new(version_id.to_owned())
            .map_err(|_| MemoryReadPortError::InvalidRequest)?;

        Ok((memory_id, version_id))
    }

    fn project_provenance(version: &MemoryVersion, candidate_id: &str) -> ProvenanceRecordDto {
        if let Some(prov_ref) = version
            .provenance_refs
            .first()
            .or_else(|| version.source_refs.first())
        {
            ProvenanceRecordDto {
                source_subject: prov_ref.as_str().to_owned(),
                source_level: ProvenanceSourceLevelDto::Local,
                signature_status: ProvenanceVerificationStatusDto::Unchecked,
                signature_ref: None,
                binding_kind: ProvenanceBindingKindDto::Candidate,
                binding_id: candidate_id.to_owned(),
            }
        } else {
            ProvenanceRecordDto {
                source_subject: "unknown".to_owned(),
                source_level: ProvenanceSourceLevelDto::Unknown,
                signature_status: ProvenanceVerificationStatusDto::Unchecked,
                signature_ref: None,
                binding_kind: ProvenanceBindingKindDto::Candidate,
                binding_id: candidate_id.to_owned(),
            }
        }
    }

    /// Projects a stored declaration. `None` means no boundary declared one,
    /// and the projection is `Unverified`: authorization to read is not
    /// evidence that the content is trusted.
    fn trust_dto(state: Option<ContentTrustState>) -> ContentTrustDto {
        ContentTrustDto::from_domain(
            state.map_or(ContentTrust::Unverified, |declared| declared.trust()),
        )
    }

    /// Projects a stored taint declaration. `None` projects both taint bits,
    /// the same fail-closed default the storage layer defines.
    fn taint_dto(state: Option<ContentTrustState>) -> TaintSetDto {
        TaintSetDto::from_domain(state.map_or(TaintSet::from_flags(true, true), |declared| {
            declared.taint()
        }))
    }

    fn is_fenced(
        storage: &SqliteMemoryStorage,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
    ) -> Result<bool, MemoryReadPortError> {
        let memory_fenced = storage
            .is_canonical_target_fenced(CanonicalFenceTargetKind::Memory, memory_id.as_str())
            .map_err(|_| MemoryReadPortError::Unavailable)?;
        if memory_fenced {
            return Ok(true);
        }
        storage
            .is_canonical_target_fenced(CanonicalFenceTargetKind::Version, version_id.as_str())
            .map_err(|_| MemoryReadPortError::Unavailable)
    }
}

impl MemoryReadPort for SqliteMemoryReadPort {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        if request.principal_id.trim().is_empty() {
            return Err(MemoryReadPortError::Unauthorized);
        }

        let scope = Self::tenant_scope(&request.tenant_id)?;
        let query = request.query.to_lowercase();
        let limit = (request.limit as usize).clamp(1, MAX_SEARCH_LIMIT);

        let guard = self.pool.acquire()?;

        guard
            .with_read_snapshot(
                |storage| -> Result<SearchCandidatesResponse, MemoryReadPortError> {
                    let mut candidates = Vec::new();
                    let mut cursor = None;
                    let mut scanned = 0usize;

                    while candidates.len() < limit && scanned < MAX_SCAN_RECORDS {
                        let page = storage
                            .list_changes(cursor, std::slice::from_ref(&scope), PAGE_BATCH_SIZE)
                            .map_err(|_| MemoryReadPortError::Unavailable)?;

                        if page.records.is_empty() {
                            break;
                        }

                        for record in page.records {
                            scanned = scanned.saturating_add(1);

                            if Self::is_fenced(storage, &record.memory_id, &record.version_id)? {
                                continue;
                            }

                            let Some(memory) = storage
                                .read_memory(&record.memory_id, std::slice::from_ref(&scope))
                                .map_err(|_| MemoryReadPortError::Unavailable)?
                            else {
                                return Err(MemoryReadPortError::IntegrityFailure);
                            };

                            Self::require_tenant_owner(&memory, &request.tenant_id)?;

                            let Some(version) = storage
                                .read_version(
                                    &record.memory_id,
                                    &record.version_id,
                                    std::slice::from_ref(&scope),
                                )
                                .map_err(|_| MemoryReadPortError::Unavailable)?
                            else {
                                return Err(MemoryReadPortError::IntegrityFailure);
                            };

                            if version.memory_id != record.memory_id
                                || version.memory_version_id != record.version_id
                            {
                                return Err(MemoryReadPortError::IntegrityFailure);
                            }

                            let trust = storage
                                .read_content_trust(
                                    &record.memory_id,
                                    &record.version_id,
                                    std::slice::from_ref(&scope),
                                )
                                .map_err(|_| MemoryReadPortError::Unavailable)?;

                            if matches!(
                                trust.map(|state| state.trust()),
                                Some(ContentTrust::Rejected)
                            ) {
                                continue;
                            }

                            let content = Self::content_for_tenant(&version, &request.tenant_id)?;

                            if !query.is_empty() && !content.to_lowercase().contains(&query) {
                                continue;
                            }

                            let candidate_id = Self::candidate_id(
                                record.memory_id.as_str(),
                                record.version_id.as_str(),
                            );

                            candidates.push(MemoryCandidateDto {
                                candidate_id: candidate_id.clone(),
                                tenant_id: request.tenant_id.clone(),
                                provenance: Self::project_provenance(&version, &candidate_id),
                                trust: Self::trust_dto(trust),
                                taint: Self::taint_dto(trust),
                            });

                            if candidates.len() >= limit || scanned >= MAX_SCAN_RECORDS {
                                break;
                            }
                        }

                        match page.next_cursor {
                            Some(next) => cursor = Some(next),
                            None => break,
                        }
                    }

                    Ok(SearchCandidatesResponse { candidates })
                },
            )
            .map_err(|_| MemoryReadPortError::Unavailable)?
    }

    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        if request.principal_id.trim().is_empty() {
            return Err(MemoryReadPortError::Unauthorized);
        }

        let scope = Self::tenant_scope(&request.tenant_id)?;
        let (memory_id, version_id) = Self::parse_candidate_id(&request.candidate_id)?;

        let guard = self.pool.acquire()?;

        guard
            .with_read_snapshot(
                |storage| -> Result<ReadVerifiedResponse, MemoryReadPortError> {
                    if Self::is_fenced(storage, &memory_id, &version_id)? {
                        return Err(MemoryReadPortError::NotFound);
                    }

                    let memory = storage
                        .read_memory(&memory_id, std::slice::from_ref(&scope))
                        .map_err(|_| MemoryReadPortError::Unavailable)?
                        .ok_or(MemoryReadPortError::NotFound)?;

                    Self::require_tenant_owner(&memory, &request.tenant_id)
                        .map_err(|_| MemoryReadPortError::NotFound)?;

                    let version = storage
                        .read_version(&memory_id, &version_id, std::slice::from_ref(&scope))
                        .map_err(|_| MemoryReadPortError::Unavailable)?
                        .ok_or(MemoryReadPortError::NotFound)?;

                    if version.memory_id != memory_id || version.memory_version_id != version_id {
                        return Err(MemoryReadPortError::IntegrityFailure);
                    }

                    let trust = storage
                        .read_content_trust(&memory_id, &version_id, std::slice::from_ref(&scope))
                        .map_err(|_| MemoryReadPortError::Unavailable)?;

                    if matches!(
                        trust.map(|state| state.trust()),
                        Some(ContentTrust::Rejected)
                    ) {
                        return Err(MemoryReadPortError::NotFound);
                    }

                    let content = Self::content_for_tenant(&version, &request.tenant_id)
                        .map_err(|_| MemoryReadPortError::NotFound)?;

                    let provenance = Self::project_provenance(&version, &request.candidate_id);

                    Ok(ReadVerifiedResponse {
                        candidate_id: request.candidate_id,
                        tenant_id: request.tenant_id,
                        content,
                        provenance,
                        trust: Self::trust_dto(trust),
                        taint: Self::taint_dto(trust),
                    })
                },
            )
            .map_err(|_| MemoryReadPortError::Unavailable)?
    }
}
