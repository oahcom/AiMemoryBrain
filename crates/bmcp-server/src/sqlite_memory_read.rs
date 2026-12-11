use std::sync::Mutex;

use memory_domain::{
    ContentTrust, ContentTrustState, Memory, OpaqueId, ScopeKind, ScopeRef, TaintSet,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::MemoryStore;

use crate::memory_read::{
    ContentTrustDto, MemoryCandidateDto, MemoryReadPort, MemoryReadPortError,
    ProvenanceBindingKindDto, ProvenanceRecordDto, ProvenanceSourceLevelDto,
    ProvenanceVerificationStatusDto, ReadVerifiedRequest, ReadVerifiedResponse,
    SearchCandidatesRequest, SearchCandidatesResponse, TaintSetDto,
};

const TENANT_NAMESPACE: &str = "tenant";
const MAX_SEARCH_LIMIT: usize = 1_000;

/// Production BMCP read adapter.
///
/// The SQLite implementation is accessed only through MemoryStore. The
/// mutex is required because the underlying SQLite connection is not Sync.
pub(crate) struct SqliteMemoryReadPort {
    store: Mutex<MemoryStore<SqliteMemoryStorage>>,
}

impl SqliteMemoryReadPort {
    pub(crate) fn new(storage: SqliteMemoryStorage) -> Self {
        Self {
            store: Mutex::new(MemoryStore::new(storage)),
        }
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
        version: &memory_domain::MemoryVersion,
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

    fn conservative_provenance(candidate_id: &str) -> ProvenanceRecordDto {
        ProvenanceRecordDto {
            source_subject: "unknown".to_owned(),
            source_level: ProvenanceSourceLevelDto::Unknown,
            signature_status: ProvenanceVerificationStatusDto::Unchecked,
            signature_ref: None,
            binding_kind: ProvenanceBindingKindDto::Candidate,
            binding_id: candidate_id.to_owned(),
        }
    }

    /// Projects a stored declaration. `None` means no boundary declared one,
    /// and the projection is `Unverified`: authorization to read is not
    /// evidence that the content is trusted.
    fn trust_dto(state: Option<ContentTrustState>) -> ContentTrustDto {
        ContentTrustDto::from_domain(
            state.map_or(ContentTrust::Unverified, |declared| declared.trust),
        )
    }

    /// Projects a stored taint declaration. `None` projects both taint bits,
    /// the same fail-closed default the storage layer defines.
    fn taint_dto(state: Option<ContentTrustState>) -> TaintSetDto {
        TaintSetDto::from_domain(state.map_or(
            TaintSet {
                untrusted_source: true,
                derived_from_untrusted: true,
            },
            |declared| declared.taint,
        ))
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

        let store = self
            .store
            .lock()
            .map_err(|_| MemoryReadPortError::Unavailable)?;

        let page = store
            .list_changes(None, std::slice::from_ref(&scope), limit)
            .map_err(|_| MemoryReadPortError::Unavailable)?;

        let mut candidates = Vec::new();

        for record in page.records {
            let memory = store
                .read_memory(&record.memory_id, std::slice::from_ref(&scope))
                .map_err(|_| MemoryReadPortError::Unavailable)?
                .ok_or(MemoryReadPortError::IntegrityFailure)?;

            Self::require_tenant_owner(&memory, &request.tenant_id)?;

            let version = store
                .read_revision(
                    &record.memory_id,
                    &record.version_id,
                    std::slice::from_ref(&scope),
                )
                .map_err(|_| MemoryReadPortError::Unavailable)?
                .ok_or(MemoryReadPortError::IntegrityFailure)?;

            if version.memory_id != record.memory_id
                || version.memory_version_id != record.version_id
            {
                return Err(MemoryReadPortError::IntegrityFailure);
            }

            let content = Self::content_for_tenant(&version, &request.tenant_id)?;

            if !query.is_empty() && !content.to_lowercase().contains(&query) {
                continue;
            }

            let trust = store
                .read_content_trust(
                    &record.memory_id,
                    &record.version_id,
                    std::slice::from_ref(&scope),
                )
                .map_err(|_| MemoryReadPortError::Unavailable)?;

            let candidate_id =
                Self::candidate_id(record.memory_id.as_str(), record.version_id.as_str());

            candidates.push(MemoryCandidateDto {
                candidate_id: candidate_id.clone(),
                tenant_id: request.tenant_id.clone(),
                provenance: Self::conservative_provenance(&candidate_id),
                trust: Self::trust_dto(trust),
                taint: Self::taint_dto(trust),
            });
        }

        Ok(SearchCandidatesResponse { candidates })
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

        let store = self
            .store
            .lock()
            .map_err(|_| MemoryReadPortError::Unavailable)?;

        let memory = store
            .read_memory(&memory_id, std::slice::from_ref(&scope))
            .map_err(|_| MemoryReadPortError::Unavailable)?
            .ok_or(MemoryReadPortError::NotFound)?;

        Self::require_tenant_owner(&memory, &request.tenant_id)
            .map_err(|_| MemoryReadPortError::NotFound)?;

        let version = store
            .read_revision(&memory_id, &version_id, std::slice::from_ref(&scope))
            .map_err(|_| MemoryReadPortError::Unavailable)?
            .ok_or(MemoryReadPortError::NotFound)?;

        if version.memory_id != memory_id || version.memory_version_id != version_id {
            return Err(MemoryReadPortError::IntegrityFailure);
        }

        let content = Self::content_for_tenant(&version, &request.tenant_id)
            .map_err(|_| MemoryReadPortError::NotFound)?;

        let provenance = Self::conservative_provenance(&request.candidate_id);

        let trust = store
            .read_content_trust(&memory_id, &version_id, std::slice::from_ref(&scope))
            .map_err(|_| MemoryReadPortError::Unavailable)?;

        Ok(ReadVerifiedResponse {
            candidate_id: request.candidate_id,
            tenant_id: request.tenant_id,
            content,
            provenance,
            trust: Self::trust_dto(trust),
            taint: Self::taint_dto(trust),
        })
    }
}
