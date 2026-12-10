//! Read-only SQLite adapters for the verified-read authority factory.
//!
//! This module implements the persistent identity, authorization, global
//! forget-fence and canonical-commit ports.
//!
//! It deliberately does not implement VerifiedIndexAuthority or
//! TrustedPartitionRegistry. A factory built with this module still requires
//! a real verified-index adapter before it can produce production authority.

use memory_runtime::{
    AuthorityPortError, AuthorityPortResult, AuthorizationAuthority,
    AuthorizationSnapshot as RuntimeAuthorizationSnapshot, CanonicalCommitAuthority,
    CanonicalCommitCursor, ForgetFenceAuthority, ForgetFenceCursor, IdentityResolver,
    PermissionEpoch, ResolvedPrincipal, RestoreFenceAuthority, VerifiedIndexAuthority,
    VerifiedReadAuthorityFactory,
};
use memory_storage::StorageError;
use memory_storage_sqlite::identity_authority::{AuthorityLookupError, IdentityStatus};
use memory_storage_sqlite::SqliteMemoryStorage;
use std::collections::BTreeSet;
use std::path::Path;

/// Authoritative SQLite watermarks read together from a single WAL snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsistentAuthorityWatermarks {
    pub max_d_fence_generation: u64,
    pub max_i_permission_epoch: u64,
    pub canonical_commit_cursor: u64,
    pub max_target_commit_cursor: u64,
}

/// Four-port principal authority resolved atomically from a single WAL snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsistentPrincipalAuthority {
    pub principal: ResolvedPrincipal,
    pub authorization: RuntimeAuthorizationSnapshot,
    pub forget_fence: ForgetFenceCursor,
    pub canonical_commit: CanonicalCommitCursor,
}

/// Read-only adapters sharing one initialized SQLite storage handle.
///
/// The handle must refer to the same persistent database used by the
/// production composition root. No request field is used as authority data.
pub struct SqliteAuthorityAdapters {
    storage: SqliteMemoryStorage,
}

impl SqliteAuthorityAdapters {
    pub fn new(storage: SqliteMemoryStorage) -> Self {
        Self { storage }
    }

    #[allow(dead_code)]
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Ok(Self {
            storage: SqliteMemoryStorage::open_read_only(path)?,
        })
    }

    fn storage(&self) -> &SqliteMemoryStorage {
        &self.storage
    }

    /// Reads all canonical authority watermarks and commit cursors from a single
    /// `BEGIN DEFERRED` SQLite WAL read snapshot so concurrent writers cannot
    /// produce a torn view across tables.
    pub fn read_consistent_watermarks(
        &self,
    ) -> Result<ConsistentAuthorityWatermarks, AuthorityPortError> {
        self.storage
            .with_read_snapshot(|storage| {
                let watermarks = storage
                    .canonical_authority_watermarks()
                    .map_err(map_storage_error)?;
                let canonical_commit_cursor = storage
                    .canonical_commit_cursor()
                    .map_err(map_storage_error)?;
                let max_target_commit_cursor = storage
                    .max_canonical_commit_cursor()
                    .map_err(map_storage_error)?;

                if watermarks.max_d_fence_generation > i64::MAX as u64
                    || watermarks.max_i_permission_epoch > i64::MAX as u64
                    || canonical_commit_cursor > i64::MAX as u64
                    || max_target_commit_cursor > i64::MAX as u64
                {
                    return Err(AuthorityPortError::Invalid);
                }

                Ok(ConsistentAuthorityWatermarks {
                    max_d_fence_generation: watermarks.max_d_fence_generation,
                    max_i_permission_epoch: watermarks.max_i_permission_epoch,
                    canonical_commit_cursor,
                    max_target_commit_cursor,
                })
            })
            .map_err(map_storage_error)?
    }

    /// Resolves all four SQLite-backed authority ports (identity, authorization,
    /// global forget fence, and canonical commit cursor) inside a single WAL
    /// read snapshot, eliminating multi-table torn reads.
    #[allow(dead_code)]
    pub fn read_authority_bundle_in_snapshot(
        &self,
        presented: &ResolvedPrincipal,
    ) -> Result<ConsistentPrincipalAuthority, AuthorityPortError> {
        self.storage
            .with_read_snapshot(|_| {
                let principal = self.resolve(presented)?;
                let authorization = self.authorization_for(&principal)?;
                let forget_fence = self.current_fence(&principal)?;
                let canonical_commit = self.current_commit(&principal)?;
                Ok(ConsistentPrincipalAuthority {
                    principal,
                    authorization,
                    forget_fence,
                    canonical_commit,
                })
            })
            .map_err(map_storage_error)?
    }
}

fn map_identity_error(error: AuthorityLookupError) -> AuthorityPortError {
    match error {
        AuthorityLookupError::Unknown => AuthorityPortError::Unknown,
        AuthorityLookupError::Unavailable => AuthorityPortError::Unavailable,
        AuthorityLookupError::Invalid | AuthorityLookupError::Stale => AuthorityPortError::Invalid,
    }
}

fn map_storage_error(error: StorageError) -> AuthorityPortError {
    match error {
        StorageError::TransactionUnavailable
        | StorageError::WriteLockBusy { .. }
        | StorageError::WriteTransactionFailed { .. } => AuthorityPortError::Unavailable,
        StorageError::InvalidSchema => AuthorityPortError::Invalid,
        _ => AuthorityPortError::Invalid,
    }
}

fn validate_principal(principal: &ResolvedPrincipal) -> AuthorityPortResult<()> {
    if principal.principal_id.trim().is_empty() || principal.tenant_id.trim().is_empty() {
        return Err(AuthorityPortError::Invalid);
    }
    Ok(())
}

impl IdentityResolver for SqliteAuthorityAdapters {
    fn resolve(&self, presented: &ResolvedPrincipal) -> AuthorityPortResult<ResolvedPrincipal> {
        validate_principal(presented)?;

        let identity = self
            .storage()
            .read_transport_identity(&presented.principal_id)
            .map_err(map_identity_error)?;

        if identity.status != IdentityStatus::Active {
            return Err(AuthorityPortError::Unknown);
        }

        // The transport-authenticated tenant is a binding to verify, not a
        // value to overwrite with an unrelated persisted tenant.
        if identity.principal_id != presented.principal_id
            || identity.tenant_id != presented.tenant_id
        {
            return Err(AuthorityPortError::Invalid);
        }

        ResolvedPrincipal::new(identity.principal_id, identity.tenant_id)
            .map_err(|_| AuthorityPortError::Invalid)
    }
}

impl AuthorizationAuthority for SqliteAuthorityAdapters {
    fn authorization_for(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<RuntimeAuthorizationSnapshot> {
        validate_principal(principal)?;

        let persisted = self
            .storage()
            .read_authorization_snapshot(&principal.principal_id, &principal.tenant_id)
            .map_err(map_identity_error)?;

        if persisted.principal_id != principal.principal_id
            || persisted.tenant_id != principal.tenant_id
            || persisted.grant_domain != "memory"
            || persisted.epoch == 0
            || persisted.scopes.is_empty()
        {
            return Err(AuthorityPortError::Invalid);
        }

        // The storage and runtime AuthorizationSnapshot types are distinct.
        // Convert explicitly; do not pass the storage DTO across this boundary.
        let mut scopes = BTreeSet::new();

        for grant in persisted.scopes {
            if grant.scope_id.trim().is_empty() || !scopes.insert(grant.scope_id) {
                return Err(AuthorityPortError::Invalid);
            }
        }

        if scopes.is_empty() {
            return Err(AuthorityPortError::Unknown);
        }

        Ok(RuntimeAuthorizationSnapshot {
            scopes,
            permission_epoch: PermissionEpoch::new(persisted.epoch),
        })
    }
}

impl ForgetFenceAuthority for SqliteAuthorityAdapters {
    fn current_fence(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<ForgetFenceCursor> {
        validate_principal(principal)?;

        // The persisted D fence generation is a global watermark. It is
        // intentionally not derived from namespace or target MAX queries.
        let watermarks = self
            .storage()
            .canonical_authority_watermarks()
            .map_err(map_storage_error)?;

        let generation = watermarks.max_d_fence_generation;

        // Zero is the initialized genesis value, not evidence that a D fence
        // authority has issued a usable cursor.
        if generation == 0 {
            return Err(AuthorityPortError::Unknown);
        }

        // canonical_authority_watermarks currently decodes SQLite i64 values
        // into u64. Reject wrapped negative/corrupt values.
        if generation > i64::MAX as u64 {
            return Err(AuthorityPortError::Invalid);
        }

        Ok(ForgetFenceCursor::new(generation))
    }
}

impl CanonicalCommitAuthority for SqliteAuthorityAdapters {
    fn current_commit(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<CanonicalCommitCursor> {
        validate_principal(principal)?;

        // Read the D-owned singleton, not MAX(d_commit_cursor) from the
        // target-fence table and not the local commit_log maximum.
        let cursor = self
            .storage()
            .canonical_commit_cursor()
            .map_err(map_storage_error)?;

        if cursor == 0 {
            return Err(AuthorityPortError::Unknown);
        }

        if cursor > i64::MAX as u64 {
            return Err(AuthorityPortError::Invalid);
        }

        Ok(CanonicalCommitCursor::new(cursor))
    }
}

/// Composition-root construction point.
///
/// This binds the four SQLite-backed ports. The fifth port must be supplied
/// by a real VerifiedIndexAuthority implementation; no FTS5-only watermark
/// is accepted as a substitute.
///
/// The returned factory is not production-ready until the supplied
/// VerifiedIndexAuthority has a verified dual-partition source.
#[allow(dead_code)]
pub fn verified_read_authority_factory<'a>(
    sqlite: &'a SqliteAuthorityAdapters,
    verified_index: &'a dyn VerifiedIndexAuthority,
    restore_fence: &'a dyn RestoreFenceAuthority,
) -> VerifiedReadAuthorityFactory<'a> {
    VerifiedReadAuthorityFactory::new(
        sqlite,
        sqlite,
        sqlite,
        sqlite,
        verified_index,
        restore_fence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDatabase {
        path: PathBuf,
    }

    impl TestDatabase {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "brain-cli-authority-{}-{nanos}-{sequence}.sqlite",
                std::process::id()
            ));

            drop(
                SqliteMemoryStorage::open(&path)
                    .expect("test database schema initialization must succeed"),
            );

            Self { path }
        }

        fn storage(&self) -> SqliteMemoryStorage {
            SqliteMemoryStorage::open(&self.path).expect("test storage must reopen")
        }

        fn execute(&self, sql: &str) {
            let connection =
                Connection::open(&self.path).expect("test database must open for fixture SQL");
            connection
                .execute_batch(sql)
                .expect("test fixture SQL must succeed");
        }
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(self.path.with_extension("sqlite-wal"));
            let _ = fs::remove_file(self.path.with_extension("sqlite-shm"));
        }
    }

    fn principal() -> ResolvedPrincipal {
        ResolvedPrincipal::new("principal-1", "tenant-1").unwrap()
    }

    fn seed_identity(database: &TestDatabase) {
        database.execute(
            "
            INSERT INTO memory_transport_identities (
                principal_id, tenant_id, principal_class, status, created_at, revoked_at
            ) VALUES (
                'principal-1', 'tenant-1', 'service', 'active',
                '2026-12-02T00:00:00Z', NULL
            );
            ",
        );
    }

    fn seed_authorization(database: &TestDatabase, epoch: i64, grant_epoch: i64) {
        seed_identity(database);
        database.execute(&format!(
            "
            INSERT INTO memory_authorization_epochs (
                principal_id, tenant_id, grant_domain, epoch
            ) VALUES ('principal-1', 'tenant-1', 'memory', {epoch});

            INSERT INTO memory_authorization_grants (
                principal_id, tenant_id, grant_domain, scope_id, epoch, status
            ) VALUES (
                'principal-1', 'tenant-1', 'memory', 'memory:read',
                {grant_epoch}, 'active'
            );
            "
        ));
    }

    #[test]
    fn identity_resolver_unknown_unavailable_invalid_all_fail_closed() {
        // Unknown: no identity row.
        let unknown = TestDatabase::new();
        let unknown_adapter = SqliteAuthorityAdapters::new(unknown.storage());
        assert_eq!(
            unknown_adapter.resolve(&principal()),
            Err(AuthorityPortError::Unknown)
        );

        // Unavailable: the identity table cannot be queried.
        let unavailable = TestDatabase::new();
        let unavailable_storage = unavailable.storage();
        unavailable.execute("DROP TABLE memory_transport_identities;");
        let unavailable_adapter = SqliteAuthorityAdapters::new(unavailable_storage);
        assert_eq!(
            unavailable_adapter.resolve(&principal()),
            Err(AuthorityPortError::Unavailable)
        );

        // Invalid: persisted principal_class violates the storage contract.
        let invalid = TestDatabase::new();
        let invalid_storage = invalid.storage();
        invalid.execute(
            "
            INSERT INTO memory_transport_identities (
                principal_id, tenant_id, principal_class, status, created_at, revoked_at
            ) VALUES (
                'principal-1', 'tenant-1', printf('%0129d', 0), 'active',
                '2026-12-02T00:00:00Z', NULL
            );
            ",
        );
        let invalid_adapter = SqliteAuthorityAdapters::new(invalid_storage);
        assert_eq!(
            invalid_adapter.resolve(&principal()),
            Err(AuthorityPortError::Invalid)
        );
    }

    #[test]
    fn authorization_authority_unknown_unavailable_invalid_all_fail_closed() {
        // Unknown: identity and epoch exist, but there are no active grants.
        let unknown = TestDatabase::new();
        seed_identity(&unknown);
        unknown.execute(
            "
            INSERT INTO memory_authorization_epochs (
                principal_id, tenant_id, grant_domain, epoch
            ) VALUES ('principal-1', 'tenant-1', 'memory', 7);
            ",
        );
        let unknown_adapter = SqliteAuthorityAdapters::new(unknown.storage());
        assert_eq!(
            unknown_adapter.authorization_for(&principal()),
            Err(AuthorityPortError::Unknown)
        );

        // Unavailable: the grants table cannot be queried.
        let unavailable = TestDatabase::new();
        seed_authorization(&unavailable, 7, 7);
        let unavailable_storage = unavailable.storage();
        unavailable.execute("DROP TABLE memory_authorization_grants;");
        let unavailable_adapter = SqliteAuthorityAdapters::new(unavailable_storage);
        assert_eq!(
            unavailable_adapter.authorization_for(&principal()),
            Err(AuthorityPortError::Unavailable)
        );

        // Invalid: a grant epoch does not match the current epoch.
        let invalid = TestDatabase::new();
        seed_authorization(&invalid, 8, 7);
        let invalid_adapter = SqliteAuthorityAdapters::new(invalid.storage());
        assert_eq!(
            invalid_adapter.authorization_for(&principal()),
            Err(AuthorityPortError::Invalid)
        );
    }

    #[test]
    fn forget_fence_authority_unknown_unavailable_invalid_all_fail_closed() {
        // Unknown: initialized global watermark is still at genesis zero.
        let unknown = TestDatabase::new();
        let unknown_adapter = SqliteAuthorityAdapters::new(unknown.storage());
        assert_eq!(
            unknown_adapter.current_fence(&principal()),
            Err(AuthorityPortError::Unknown)
        );

        // Unavailable: global watermark table cannot be queried.
        let unavailable = TestDatabase::new();
        let unavailable_storage = unavailable.storage();
        unavailable.execute("DROP TABLE canonical_authority_watermarks;");
        let unavailable_adapter = SqliteAuthorityAdapters::new(unavailable_storage);
        assert_eq!(
            unavailable_adapter.current_fence(&principal()),
            Err(AuthorityPortError::Unavailable)
        );

        // Invalid: negative SQLite integer is decoded as a wrapped u64.
        let invalid = TestDatabase::new();
        let invalid_storage = invalid.storage();
        invalid.execute(
            "
            PRAGMA ignore_check_constraints = ON;
            UPDATE canonical_authority_watermarks
            SET max_d_fence_generation = -1
            WHERE singleton = 1;
            ",
        );
        let invalid_adapter = SqliteAuthorityAdapters::new(invalid_storage);
        assert_eq!(
            invalid_adapter.current_fence(&principal()),
            Err(AuthorityPortError::Invalid)
        );
    }

    #[test]
    fn canonical_commit_authority_unknown_unavailable_invalid_all_fail_closed() {
        // Unknown: the canonical commit singleton is at genesis zero.
        let unknown = TestDatabase::new();
        let unknown_adapter = SqliteAuthorityAdapters::new(unknown.storage());
        assert_eq!(
            unknown_adapter.current_commit(&principal()),
            Err(AuthorityPortError::Unknown)
        );

        // Unavailable: the canonical commit singleton table cannot be queried.
        let unavailable = TestDatabase::new();
        let unavailable_storage = unavailable.storage();
        unavailable.execute("DROP TABLE canonical_commit_authority;");
        let unavailable_adapter = SqliteAuthorityAdapters::new(unavailable_storage);
        assert_eq!(
            unavailable_adapter.current_commit(&principal()),
            Err(AuthorityPortError::Unavailable)
        );

        // Invalid: a negative cursor is not accepted as a canonical value.
        let invalid = TestDatabase::new();
        let invalid_storage = invalid.storage();
        invalid.execute(
            "
            PRAGMA ignore_check_constraints = ON;
            UPDATE canonical_commit_authority
            SET max_d_commit_cursor = -1
            WHERE singleton = 1;
            ",
        );
        let invalid_adapter = SqliteAuthorityAdapters::new(invalid_storage);
        assert_eq!(
            invalid_adapter.current_commit(&principal()),
            Err(AuthorityPortError::Invalid)
        );
    }

    #[test]
    fn factory_constructor_binds_four_sqlite_ports_and_requires_real_index_port() {
        fn accepts_factory<'a>(_: VerifiedReadAuthorityFactory<'a>) {}

        struct MissingIndexAuthority;

        impl VerifiedIndexAuthority for MissingIndexAuthority {
            fn verified_generation(
                &self,
                _principal: &ResolvedPrincipal,
                _epoch: PermissionEpoch,
                _fence: ForgetFenceCursor,
                _commit: CanonicalCommitCursor,
            ) -> AuthorityPortResult<memory_runtime::VerifiedIndexGeneration> {
                Err(AuthorityPortError::Unknown)
            }
        }

        struct MissingRestoreFenceAuthority;

        impl RestoreFenceAuthority for MissingRestoreFenceAuthority {
            fn restore_fence_state(
                &self,
                _principal: &ResolvedPrincipal,
            ) -> AuthorityPortResult<memory_runtime::RestoreFenceState> {
                Err(AuthorityPortError::Unknown)
            }
        }

        let database = TestDatabase::new();
        let adapters = SqliteAuthorityAdapters::new(database.storage());
        let index = MissingIndexAuthority;
        let restore = MissingRestoreFenceAuthority;

        // This verifies only the composition signature. The test index is
        // intentionally non-authoritative and cannot enable production reads.
        accepts_factory(verified_read_authority_factory(&adapters, &index, &restore));
    }

    #[test]
    fn identity_resolver_reads_active_persisted_identity_and_rejects_tenant_mismatch() {
        let database = TestDatabase::new();
        seed_identity(&database);
        let adapter = SqliteAuthorityAdapters::new(database.storage());

        assert_eq!(adapter.resolve(&principal()), Ok(principal()));

        let mismatched_tenant = ResolvedPrincipal::new("principal-1", "tenant-other").unwrap();
        assert_eq!(
            adapter.resolve(&mismatched_tenant),
            Err(AuthorityPortError::Invalid)
        );
    }

    #[test]
    fn authorization_authority_converts_persisted_scopes_and_epoch() {
        let database = TestDatabase::new();
        seed_authorization(&database, 23, 23);
        database.execute(
            "
            INSERT INTO memory_authorization_grants (
                principal_id, tenant_id, grant_domain, scope_id, epoch, status
            ) VALUES (
                'principal-1', 'tenant-1', 'memory', 'memory:write', 23, 'active'
            );
            ",
        );
        let adapter = SqliteAuthorityAdapters::new(database.storage());

        let snapshot = adapter
            .authorization_for(&principal())
            .expect("persisted active authorization must resolve");

        assert_eq!(
            snapshot.scopes,
            BTreeSet::from(["memory:read".to_string(), "memory:write".to_string()])
        );
        assert_eq!(snapshot.permission_epoch, PermissionEpoch::new(23));
    }

    #[test]
    fn forget_fence_authority_reads_persisted_global_d_generation() {
        let database = TestDatabase::new();
        database.execute(
            "
            UPDATE canonical_authority_watermarks
            SET max_d_fence_generation = 41
            WHERE singleton = 1;
            ",
        );
        let adapter = SqliteAuthorityAdapters::new(database.storage());

        assert_eq!(
            adapter.current_fence(&principal()),
            Ok(ForgetFenceCursor::new(41))
        );
    }

    #[test]
    fn canonical_commit_authority_reads_persisted_singleton_cursor() {
        let database = TestDatabase::new();
        database.execute(
            "
            UPDATE canonical_commit_authority
            SET max_d_commit_cursor = 73
            WHERE singleton = 1;
            ",
        );
        let adapter = SqliteAuthorityAdapters::new(database.storage());

        assert_eq!(
            adapter.current_commit(&principal()),
            Ok(CanonicalCommitCursor::new(73))
        );
    }
}
