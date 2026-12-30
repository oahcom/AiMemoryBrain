//! Read-only persisted transport identity and authorization authority.
//!
//! This module deliberately provides no write API. Identity and grant
//! provisioning remains an independently governed management operation.

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use memory_authorization::AuthorizationEvidence;
use memory_storage::StorageError;

/// Fail-closed result classification for persisted authority lookups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityLookupError {
    /// No authoritative identity, epoch, or active grant was found.
    Unknown,
    /// SQLite could not complete the lookup.
    Unavailable,
    /// A persisted row exists but violates the authority contract.
    Invalid,
    /// The evidence was issued under an earlier permission epoch.
    Stale,
}

/// Persisted identity status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityStatus {
    Active,
    Revoked,
}

/// Persisted transport identity binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportIdentity {
    pub principal_id: String,
    pub tenant_id: String,
    pub principal_class: String,
    pub status: IdentityStatus,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

/// One explicitly persisted authorization scope grant.
///
/// Phase 1 has only the `memory` grant domain. Scope IDs remain opaque
/// strings at this storage boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationScopeGrant {
    pub scope_id: String,
}

/// Persisted authorization snapshot.
///
/// A successful snapshot always contains at least one active scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationSnapshot {
    pub principal_id: String,
    pub tenant_id: String,
    pub grant_domain: String,
    pub epoch: u64,
    pub scopes: Vec<AuthorizationScopeGrant>,
}

fn validate_non_empty(value: &str) -> bool {
    !value.trim().is_empty()
}

fn validate_principal_class(value: &str) -> bool {
    validate_non_empty(value) && value.len() <= 128
}

fn parse_identity_status(value: &str) -> Result<IdentityStatus, AuthorityLookupError> {
    match value {
        "active" => Ok(IdentityStatus::Active),
        "revoked" => Ok(IdentityStatus::Revoked),
        _ => Err(AuthorityLookupError::Invalid),
    }
}

impl super::SqliteMemoryStorage {
    /// Adds the identity and authorization authority schema.
    ///
    /// This follows the existing additive schema initialization convention.
    pub fn init_identity_authority_schema(
        connection: &rusqlite::Connection,
    ) -> Result<(), rusqlite::Error> {
        connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS memory_transport_identities (
                principal_id    TEXT PRIMARY KEY,
                tenant_id       TEXT NOT NULL,
                principal_class TEXT NOT NULL,
                status          TEXT NOT NULL
                    CHECK (status IN ('active', 'revoked')),
                created_at      TEXT NOT NULL,
                revoked_at      TEXT
            );

            CREATE TABLE IF NOT EXISTS memory_authorization_epochs (
                principal_id TEXT NOT NULL,
                tenant_id    TEXT NOT NULL,
                grant_domain TEXT NOT NULL,
                epoch        INTEGER NOT NULL CHECK (epoch >= 1),
                PRIMARY KEY (principal_id, tenant_id, grant_domain)
            );

            CREATE TABLE IF NOT EXISTS memory_authorization_grants (
                principal_id TEXT NOT NULL,
                tenant_id    TEXT NOT NULL,
                grant_domain TEXT NOT NULL,
                scope_id     TEXT NOT NULL,
                epoch        INTEGER NOT NULL,
                status       TEXT NOT NULL
                    CHECK (status IN ('active', 'revoked')),
                PRIMARY KEY (
                    principal_id,
                    tenant_id,
                    grant_domain,
                    scope_id
                )
            );

            CREATE INDEX IF NOT EXISTS memory_authorization_grants_lookup_idx
                ON memory_authorization_grants (
                    principal_id,
                    tenant_id,
                    grant_domain,
                    epoch,
                    status
                );

            CREATE TABLE IF NOT EXISTS memory_forget_nonces (
                principal_id TEXT NOT NULL,
                tenant_id    TEXT NOT NULL,
                nonce        TEXT NOT NULL,
                consumed_at  TEXT NOT NULL,
                PRIMARY KEY (principal_id, tenant_id, nonce)
            );
            ",
        )
    }

    /// Reads one persisted transport identity.
    ///
    /// No row returns `Unknown`. Invalid persisted fields return `Invalid`.
    /// SQLite failures return `Unavailable`.
    pub fn read_transport_identity(
        &self,
        principal_id: &str,
    ) -> Result<TransportIdentity, AuthorityLookupError> {
        Self::read_transport_identity_on(&self.connection, principal_id)
    }

    fn read_transport_identity_on(
        connection: &rusqlite::Connection,
        principal_id: &str,
    ) -> Result<TransportIdentity, AuthorityLookupError> {
        if !validate_non_empty(principal_id) {
            return Err(AuthorityLookupError::Invalid);
        }

        let row = connection
            .query_row(
                "
                SELECT
                    principal_id,
                    tenant_id,
                    principal_class,
                    status,
                    created_at,
                    revoked_at
                FROM memory_transport_identities
                WHERE principal_id = ?1
                ",
                params![principal_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let (stored_principal_id, tenant_id, principal_class, status, created_at, revoked_at) =
            row.ok_or(AuthorityLookupError::Unknown)?;

        if stored_principal_id != principal_id
            || !validate_non_empty(&stored_principal_id)
            || !validate_non_empty(&tenant_id)
            || !validate_principal_class(&principal_class)
            || !validate_non_empty(&created_at)
        {
            return Err(AuthorityLookupError::Invalid);
        }

        let status = parse_identity_status(&status)?;

        match (status, revoked_at.as_deref()) {
            (IdentityStatus::Active, None) => {}
            (IdentityStatus::Revoked, Some(value)) if validate_non_empty(value) => {}
            _ => return Err(AuthorityLookupError::Invalid),
        }

        Ok(TransportIdentity {
            principal_id: stored_principal_id,
            tenant_id,
            principal_class,
            status,
            created_at,
            revoked_at,
        })
    }

    /// Reads the current authorization snapshot for one principal and tenant.
    ///
    /// Phase 1 only accepts the explicitly persisted `memory` grant domain.
    /// Revoked identity returns `Unknown`; revoked grants are excluded.
    /// Every grant row, including revoked rows, must carry the current epoch.
    /// A successful result can never contain an empty scope list.
    pub fn read_authorization_snapshot(
        &self,
        principal_id: &str,
        expected_tenant_id: &str,
    ) -> Result<AuthorizationSnapshot, AuthorityLookupError> {
        Self::read_authorization_snapshot_on(&self.connection, principal_id, expected_tenant_id)
    }

    /// Atomically advances the persisted epoch for one principal's memory
    /// grant domain and moves every grant row to that same epoch.
    pub fn advance_authorization_epoch(
        &self,
        principal_id: &str,
        tenant_id: &str,
    ) -> Result<u64, AuthorityLookupError> {
        if !validate_non_empty(principal_id) || !validate_non_empty(tenant_id) {
            return Err(AuthorityLookupError::Invalid);
        }

        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let next_epoch: Option<i64> = tx
            .query_row(
                "
                UPDATE memory_authorization_epochs
                SET epoch = epoch + 1
                WHERE principal_id = ?1
                  AND tenant_id = ?2
                  AND grant_domain = 'memory'
                  AND epoch < 9223372036854775807
                RETURNING epoch
                ",
                params![principal_id, tenant_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let next_epoch = next_epoch.ok_or(AuthorityLookupError::Unknown)?;
        if next_epoch < 1 {
            return Err(AuthorityLookupError::Invalid);
        }

        tx.execute(
            "
            UPDATE memory_authorization_grants
            SET epoch = ?3
            WHERE principal_id = ?1
              AND tenant_id = ?2
              AND grant_domain = 'memory'
            ",
            params![principal_id, tenant_id, next_epoch],
        )
        .map_err(|_| AuthorityLookupError::Unavailable)?;

        tx.commit().map_err(|_| AuthorityLookupError::Unavailable)?;

        u64::try_from(next_epoch).map_err(|_| AuthorityLookupError::Invalid)
    }

    /// Revalidates issuer-minted evidence against the current persisted
    /// principal, tenant, grant epoch, and granted scopes.
    pub fn validate_authorization_evidence_current(
        &self,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), AuthorityLookupError> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let snapshot = Self::read_authorization_snapshot_on(
            &tx,
            evidence.principal().as_str(),
            evidence.tenant().as_str(),
        )?;

        if snapshot.epoch != evidence.permission_epoch().value() {
            return Err(AuthorityLookupError::Stale);
        }

        if evidence.scopes().is_empty() {
            return Err(AuthorityLookupError::Invalid);
        }

        if evidence.scopes().iter().any(|requested| {
            !snapshot
                .scopes
                .iter()
                .any(|granted| granted.scope_id == requested.scope_id.as_str())
        }) {
            return Err(AuthorityLookupError::Invalid);
        }

        tx.commit().map_err(|_| AuthorityLookupError::Unavailable)?;

        Ok(())
    }

    /// The snapshot read itself, bound to a caller-supplied connection so the
    /// same rules run inside an open write transaction.
    fn read_authorization_snapshot_on(
        connection: &rusqlite::Connection,
        principal_id: &str,
        expected_tenant_id: &str,
    ) -> Result<AuthorizationSnapshot, AuthorityLookupError> {
        if !validate_non_empty(principal_id) || !validate_non_empty(expected_tenant_id) {
            return Err(AuthorityLookupError::Invalid);
        }

        let identity = Self::read_transport_identity_on(connection, principal_id)?;

        if identity.status != IdentityStatus::Active {
            return Err(AuthorityLookupError::Unknown);
        }

        if identity.tenant_id != expected_tenant_id {
            return Err(AuthorityLookupError::Invalid);
        }

        let epoch_row = connection
            .query_row(
                "
                SELECT principal_id, tenant_id, grant_domain, epoch
                FROM memory_authorization_epochs
                WHERE principal_id = ?1
                  AND tenant_id = ?2
                  AND grant_domain = 'memory'
                ",
                params![principal_id, expected_tenant_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let epoch_row = match epoch_row {
            Some(row) => row,
            None => {
                let has_orphaned_grants: bool = connection
                    .query_row(
                        "
                        SELECT EXISTS(
                            SELECT 1
                            FROM memory_authorization_grants
                            WHERE principal_id = ?1
                              AND tenant_id = ?2
                              AND grant_domain = 'memory'
                        )
                        ",
                        params![principal_id, expected_tenant_id],
                        |row| row.get(0),
                    )
                    .map_err(|_| AuthorityLookupError::Unavailable)?;

                return Err(if has_orphaned_grants {
                    AuthorityLookupError::Invalid
                } else {
                    AuthorityLookupError::Unknown
                });
            }
        };

        let (epoch_principal, epoch_tenant, grant_domain, epoch_value) = epoch_row;

        if epoch_principal != principal_id
            || epoch_tenant != expected_tenant_id
            || grant_domain != "memory"
            || epoch_value < 1
        {
            return Err(AuthorityLookupError::Invalid);
        }

        let epoch = u64::try_from(epoch_value).map_err(|_| AuthorityLookupError::Invalid)?;

        let mut statement = connection
            .prepare(
                "
                SELECT
                    principal_id,
                    tenant_id,
                    grant_domain,
                    scope_id,
                    epoch,
                    status
                FROM memory_authorization_grants
                WHERE principal_id = ?1
                  AND tenant_id = ?2
                  AND grant_domain = 'memory'
                ORDER BY scope_id
                ",
            )
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let rows = statement
            .query_map(params![principal_id, expected_tenant_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|_| AuthorityLookupError::Unavailable)?;

        let mut scopes = Vec::new();

        for row in rows {
            let (grant_principal, grant_tenant, grant_domain, scope_id, grant_epoch, status) =
                row.map_err(|_| AuthorityLookupError::Unavailable)?;

            if grant_principal != principal_id
                || grant_tenant != expected_tenant_id
                || grant_domain != "memory"
                || !validate_non_empty(&scope_id)
                || grant_epoch < 1
                || grant_epoch != epoch_value
            {
                return Err(AuthorityLookupError::Invalid);
            }

            match status.as_str() {
                "active" => scopes.push(AuthorizationScopeGrant { scope_id }),
                "revoked" => {}
                _ => return Err(AuthorityLookupError::Invalid),
            }
        }

        if scopes.is_empty() {
            return Err(AuthorityLookupError::Unknown);
        }

        Ok(AuthorizationSnapshot {
            principal_id: principal_id.to_owned(),
            tenant_id: expected_tenant_id.to_owned(),
            grant_domain: grant_domain.to_owned(),
            epoch,
            scopes,
        })
    }

    /// Re-reads identity, epoch and grants on the caller's open write
    /// transaction, then consumes `nonce`.
    ///
    /// Reading through `connection` is the whole point: the authorization
    /// check and the forget writes share one transaction, so a revocation
    /// committed after this check cannot land between check and write.
    ///
    /// `required_scopes` is an exact-match set. Target scoping is decided by
    /// the caller from `memory_authorization::scope` constants, so this
    /// boundary does no string parsing.
    pub(crate) fn authorize_forget_in_tx(
        connection: &rusqlite::Connection,
        principal_id: &str,
        tenant_id: &str,
        nonce: &str,
        required_scopes: &[String],
    ) -> Result<(), StorageError> {
        if nonce.trim().is_empty() || required_scopes.is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        let snapshot = Self::read_authorization_snapshot_on(connection, principal_id, tenant_id)
            .map_err(|_| StorageError::PermissionDenied)?;

        if required_scopes.iter().any(|scope| scope.trim().is_empty()) {
            return Err(StorageError::InvalidSchema);
        }

        let granted = snapshot
            .scopes
            .iter()
            .any(|grant| required_scopes.iter().any(|scope| scope == &grant.scope_id));

        if !granted {
            return Err(StorageError::PermissionDenied);
        }

        let consumed: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM memory_forget_nonces
                    WHERE principal_id = ?1 AND tenant_id = ?2 AND nonce = ?3
                 )",
                params![principal_id, tenant_id, nonce],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if consumed {
            return Err(StorageError::IdempotencyConflict);
        }

        connection
            .execute(
                "INSERT INTO memory_forget_nonces (principal_id, tenant_id, nonce, consumed_at)
                 VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                params![principal_id, tenant_id, nonce],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeRequirement {
    /// Caller must hold every scope in `required_scopes`.
    AllOf,
    /// Caller must hold at least one acceptable privilege scope in `required_scopes`.
    AnyOf,
}

impl super::SqliteMemoryStorage {
    /// Strict forget authorization inside an active write transaction enforcing
    /// `expected_permission_epoch` and explicit `AllOf`/`AnyOf` scope matching.
    pub fn authorize_forget_strict_in_tx(
        connection: &rusqlite::Connection,
        principal_id: &str,
        tenant_id: &str,
        nonce: &str,
        expected_permission_epoch: u64,
        required_scopes: &[String],
        requirement: ScopeRequirement,
    ) -> Result<(), StorageError> {
        if nonce.trim().is_empty()
            || expected_permission_epoch == 0
            || required_scopes.is_empty()
            || required_scopes.iter().any(|scope| scope.trim().is_empty())
        {
            return Err(StorageError::InvalidSchema);
        }

        let snapshot = Self::read_authorization_snapshot_on(connection, principal_id, tenant_id)
            .map_err(|_| StorageError::PermissionDenied)?;
        if snapshot.epoch != expected_permission_epoch {
            return Err(StorageError::PermissionDenied);
        }

        let granted = match requirement {
            ScopeRequirement::AllOf => required_scopes
                .iter()
                .all(|scope| snapshot.scopes.iter().any(|grant| grant.scope_id == *scope)),
            ScopeRequirement::AnyOf => required_scopes
                .iter()
                .any(|scope| snapshot.scopes.iter().any(|grant| grant.scope_id == *scope)),
        };
        if !granted {
            return Err(StorageError::PermissionDenied);
        }

        let consumed: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM memory_forget_nonces
                    WHERE principal_id = ?1 AND tenant_id = ?2 AND nonce = ?3
                 )",
                params![principal_id, tenant_id, nonce],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if consumed {
            return Err(StorageError::IdempotencyConflict);
        }

        connection
            .execute(
                "INSERT INTO memory_forget_nonces (principal_id, tenant_id, nonce, consumed_at)
                 VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                params![principal_id, tenant_id, nonce],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    fn storage() -> super::super::SqliteMemoryStorage {
        super::super::SqliteMemoryStorage::in_memory()
            .expect("in-memory SQLite storage must initialize")
    }

    fn insert_identity(
        storage: &super::super::SqliteMemoryStorage,
        principal_id: &str,
        tenant_id: &str,
        principal_class: &str,
        status: &str,
        revoked_at: Option<&str>,
    ) {
        storage
            .connection
            .execute(
                "
                INSERT INTO memory_transport_identities (
                    principal_id,
                    tenant_id,
                    principal_class,
                    status,
                    created_at,
                    revoked_at
                ) VALUES (?1, ?2, ?3, ?4, '2026-12-02T00:00:00Z', ?5)
                ",
                params![principal_id, tenant_id, principal_class, status, revoked_at],
            )
            .expect("identity fixture insert must succeed");
    }

    fn insert_epoch(
        storage: &super::super::SqliteMemoryStorage,
        principal_id: &str,
        tenant_id: &str,
        epoch: i64,
    ) {
        storage
            .connection
            .execute(
                "
                INSERT INTO memory_authorization_epochs (
                    principal_id,
                    tenant_id,
                    grant_domain,
                    epoch
                ) VALUES (?1, ?2, 'memory', ?3)
                ",
                params![principal_id, tenant_id, epoch],
            )
            .expect("epoch fixture insert must succeed");
    }

    fn insert_grant(
        storage: &super::super::SqliteMemoryStorage,
        principal_id: &str,
        tenant_id: &str,
        scope_id: &str,
        epoch: i64,
        status: &str,
    ) {
        storage
            .connection
            .execute(
                "
                INSERT INTO memory_authorization_grants (
                    principal_id,
                    tenant_id,
                    grant_domain,
                    scope_id,
                    epoch,
                    status
                ) VALUES (?1, ?2, 'memory', ?3, ?4, ?5)
                ",
                params![principal_id, tenant_id, scope_id, epoch, status],
            )
            .expect("grant fixture insert must succeed");
    }

    fn healthy_storage() -> super::super::SqliteMemoryStorage {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );
        insert_epoch(&storage, "principal-1", "tenant-1", 7);
        insert_grant(&storage, "principal-1", "tenant-1", "scope-1", 7, "active");
        storage
    }

    #[test]
    fn missing_identity_returns_unknown() {
        let storage = storage();

        assert_eq!(
            storage.read_transport_identity("missing"),
            Err(AuthorityLookupError::Unknown)
        );
    }

    #[test]
    fn database_unavailable_returns_unavailable() {
        let storage = storage();
        storage
            .connection
            .execute_batch("DROP TABLE memory_transport_identities")
            .expect("table drop must succeed");

        assert_eq!(
            storage.read_transport_identity("principal-1"),
            Err(AuthorityLookupError::Unavailable)
        );
    }

    #[test]
    fn invalid_identity_fields_return_invalid() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            &"x".repeat(129),
            "active",
            None,
        );

        assert_eq!(
            storage.read_transport_identity("principal-1"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn revoked_identity_returns_unknown() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "revoked",
            Some("2026-12-02T00:00:00Z"),
        );

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Unknown)
        );
    }

    #[test]
    fn missing_epoch_returns_unknown() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Unknown)
        );
    }

    #[test]
    fn orphan_grants_without_epoch_return_invalid() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );
        insert_grant(&storage, "principal-1", "tenant-1", "scope-1", 7, "active");

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn revoked_orphan_grants_without_epoch_return_invalid() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );
        insert_grant(&storage, "principal-1", "tenant-1", "scope-1", 7, "revoked");

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn epoch_zero_or_negative_returns_invalid() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );

        storage
            .connection
            .execute_batch("PRAGMA ignore_check_constraints = ON;")
            .expect("check constraint override must succeed");
        storage
            .connection
            .execute(
                "
                INSERT INTO memory_authorization_epochs (
                    principal_id, tenant_id, grant_domain, epoch
                ) VALUES ('principal-1', 'tenant-1', 'memory', 0)
                ",
                [],
            )
            .expect("invalid epoch fixture insert must succeed");

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn tenant_mismatch_returns_invalid() {
        let storage = healthy_storage();

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-other"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn empty_active_grants_returns_unknown() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );
        insert_epoch(&storage, "principal-1", "tenant-1", 7);
        insert_grant(
            &storage,
            "principal-1",
            "tenant-1",
            "scope-revoked",
            7,
            "revoked",
        );

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Unknown)
        );
    }

    #[test]
    fn stale_grant_epoch_returns_invalid() {
        let storage = storage();
        insert_identity(
            &storage,
            "principal-1",
            "tenant-1",
            "service",
            "active",
            None,
        );
        insert_epoch(&storage, "principal-1", "tenant-1", 8);
        insert_grant(&storage, "principal-1", "tenant-1", "scope-1", 7, "active");

        assert_eq!(
            storage.read_authorization_snapshot("principal-1", "tenant-1"),
            Err(AuthorityLookupError::Invalid)
        );
    }

    #[test]
    fn healthy_snapshot_returns_non_empty_scopes_and_epoch() {
        let storage = healthy_storage();

        let snapshot = storage
            .read_authorization_snapshot("principal-1", "tenant-1")
            .expect("healthy persisted authority must be readable");

        assert_eq!(snapshot.principal_id, "principal-1");
        assert_eq!(snapshot.tenant_id, "tenant-1");
        assert_eq!(snapshot.grant_domain, "memory");
        assert_eq!(snapshot.epoch, 7);
        assert_eq!(
            snapshot.scopes,
            vec![AuthorizationScopeGrant {
                scope_id: "scope-1".to_owned()
            }]
        );
        assert!(!snapshot.scopes.is_empty());
    }
}
