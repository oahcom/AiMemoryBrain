use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeRef};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

use crate::uow::{ActiveWriteTx, SqliteUnitOfWork};

/// Canonical definition lives in `memory-domain`; this path is kept as a
/// re-export so existing callers keep the same type identity.
pub use memory_domain::CanonicalFenceTargetKind;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthoritativeCanonicalFence {
    pub target_kind: CanonicalFenceTargetKind,
    pub target_id: OpaqueId,
    pub memory_id: OpaqueId,
    pub d_fence_generation: u64,
    pub d_commit_cursor: u64,
    pub i_permission_epoch: u64,
    pub reason_digest: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CanonicalAuthorityWatermarks {
    pub max_d_fence_generation: u64,
    pub max_i_permission_epoch: u64,
}

impl super::SqliteMemoryStorage {
    pub fn init_authoritative_fence_schema(connection: &Connection) -> Result<(), StorageError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS authoritative_canonical_fences (
                    target_kind TEXT NOT NULL CHECK(target_kind IN ('Memory','Version')),
                    target_id TEXT NOT NULL,
                    d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation > 0),
                    d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor >= 0),
                    i_permission_epoch INTEGER NOT NULL CHECK(i_permission_epoch > 0),
                    reason_digest TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY (target_kind, target_id)
                );
                CREATE TABLE IF NOT EXISTS canonical_authority_watermarks (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    max_d_fence_generation INTEGER NOT NULL CHECK(max_d_fence_generation >= 0),
                    max_i_permission_epoch INTEGER NOT NULL CHECK(max_i_permission_epoch >= 0)
                );
                INSERT OR IGNORE INTO canonical_authority_watermarks
                    (singleton, max_d_fence_generation, max_i_permission_epoch)
                    VALUES (1, 0, 0);
                CREATE TABLE IF NOT EXISTS canonical_commit_authority (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    max_d_commit_cursor INTEGER NOT NULL CHECK(max_d_commit_cursor >= 0)
                );
                INSERT OR IGNORE INTO canonical_commit_authority
                    (singleton, max_d_commit_cursor)
                    VALUES (1, 0);",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(())
    }

    pub(crate) fn read_watermarks(
        conn: &Connection,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        conn.query_row(
            "SELECT max_d_fence_generation, max_i_permission_epoch
             FROM canonical_authority_watermarks WHERE singleton=1",
            [],
            |row| {
                Ok(CanonicalAuthorityWatermarks {
                    max_d_fence_generation: row.get::<_, i64>(0)? as u64,
                    max_i_permission_epoch: row.get::<_, i64>(1)? as u64,
                })
            },
        )
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?
        .ok_or(StorageError::InvalidSchema)
    }

    pub fn canonical_authority_watermarks(
        &self,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        Self::read_watermarks(&self.connection)
    }

    /// Returns whether the exact canonical Memory or Version target is fenced.
    pub fn is_canonical_target_fenced(
        &self,
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
    ) -> Result<bool, StorageError> {
        if target_id.trim().is_empty() {
            return Err(StorageError::InvalidReference);
        }

        Self::is_fenced(&self.connection, target_kind.as_str(), target_id)
    }

    /// Returns the greatest D canonical commit cursor persisted with a target
    /// fence, or zero when no authoritative canonical target fence exists.
    pub fn max_canonical_commit_cursor(&self) -> Result<u64, StorageError> {
        let cursor: i64 = self
            .connection
            .query_row(
                "SELECT COALESCE(MAX(d_commit_cursor), 0)
                 FROM authoritative_canonical_fences",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        u64::try_from(cursor).map_err(|_| StorageError::TransactionUnavailable)
    }

    #[allow(dead_code)]
    pub(crate) fn apply_authoritative_forget_fence_inner(
        &mut self,
        fence: &AuthoritativeCanonicalFence,
        scope: &[ScopeRef],
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        Self::validate_scope_set(scope)?;

        if fence.reason_digest.trim().is_empty()
            || [
                fence.d_fence_generation,
                fence.d_commit_cursor,
                fence.i_permission_epoch,
            ]
            .iter()
            .any(|value| *value == 0 || *value > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        if fence.target_kind == CanonicalFenceTargetKind::Memory
            && fence.target_id != fence.memory_id
        {
            return Err(StorageError::InvalidReference);
        }

        let tx = SqliteUnitOfWork::begin(&mut self.connection)?;

        let (scope_json, memory_json): (String, String) = tx
            .connection()
            .query_row(
                "SELECT scope_json, memory_json FROM memories WHERE memory_id=?1",
                [fence.memory_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        Self::scope_allowed(&scope_json, scope)?;

        if fence.target_kind == CanonicalFenceTargetKind::Version {
            let exists: bool = tx
                .connection()
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM versions
                        WHERE memory_id=?1 AND version_id=?2
                    )",
                    params![fence.memory_id.as_str(), fence.target_id.as_str()],
                    |row| row.get(0),
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;

            if !exists {
                return Err(StorageError::NotFoundOrNotVisible);
            }
        }

        let existing: Option<(i64, i64, i64, String)> = tx
            .connection()
            .query_row(
                "SELECT d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest
                 FROM authoritative_canonical_fences
                 WHERE target_kind=?1 AND target_id=?2",
                params![fence.target_kind.as_str(), fence.target_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some((generation, cursor, epoch, digest)) = existing {
            if generation as u64 == fence.d_fence_generation
                && cursor as u64 == fence.d_commit_cursor
                && epoch as u64 == fence.i_permission_epoch
                && digest == fence.reason_digest
            {
                // Re-entry, not a new fence. The purge and the T2 debt are
                // still owed: a fence written by an older build stopped here.
                Self::purge_fenced_artifacts_in_tx(tx.connection(), fence)?;
                Self::enqueue_forget_cleanup_in_tx(tx.connection(), fence)?;

                let watermarks = Self::read_watermarks(tx.connection())?;
                tx.commit()
                    .map_err(|_| StorageError::TransactionUnavailable)?;
                return Ok(watermarks);
            }
            return Err(StorageError::IdempotencyConflict);
        }

        let current = Self::read_watermarks(tx.connection())?;
        if fence.d_fence_generation < current.max_d_fence_generation
            || fence.i_permission_epoch < current.max_i_permission_epoch
        {
            return Err(StorageError::StaleVersion);
        }

        tx.connection()
            .execute(
                "INSERT INTO authoritative_canonical_fences (
                target_kind, target_id, d_fence_generation,
                d_commit_cursor, i_permission_epoch, reason_digest, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                       strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                params![
                    fence.target_kind.as_str(),
                    fence.target_id.as_str(),
                    fence.d_fence_generation as i64,
                    fence.d_commit_cursor as i64,
                    fence.i_permission_epoch as i64,
                    fence.reason_digest
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let updated = CanonicalAuthorityWatermarks {
            max_d_fence_generation: current.max_d_fence_generation.max(fence.d_fence_generation),
            max_i_permission_epoch: current.max_i_permission_epoch.max(fence.i_permission_epoch),
        };

        tx.connection()
            .execute(
                "UPDATE canonical_authority_watermarks
             SET max_d_fence_generation=?1,
                 max_i_permission_epoch=?2
             WHERE singleton=1",
                params![
                    updated.max_d_fence_generation as i64,
                    updated.max_i_permission_epoch as i64
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if fence.target_kind == CanonicalFenceTargetKind::Memory {
            let mut memory: Memory = Self::decode(&memory_json)?;
            memory
                .transition_lifecycle(MemoryLifecycle::Forgotten)
                .map_err(|_| StorageError::InvalidSchema)?;
            let memory_json = Self::encode(&memory)?;

            tx.connection()
                .execute(
                    "UPDATE memories SET memory_json=?1 WHERE memory_id=?2",
                    params![memory_json, fence.memory_id.as_str()],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
        }

        // Same transaction as the fence row: index erasure plus payload
        // tombstone, then the T2 debt. Anything else is a fence without an
        // artifact purge.
        Self::purge_fenced_artifacts_in_tx(tx.connection(), fence)?;
        Self::enqueue_forget_cleanup_in_tx(tx.connection(), fence)?;

        tx.commit()
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(updated)
    }

    /// Persists and enforces an authoritative D-issued canonical target fence
    /// inside a caller-owned `BEGIN IMMEDIATE` transaction (used during
    /// forget-safe restore activation so restored Storage tables are fenced
    /// before the very first post-restore read without manual re-projection).
    pub fn enforce_restored_canonical_fence_in_tx(
        tx: &mut ActiveWriteTx<'_>,
        fence: &AuthoritativeCanonicalFence,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        let connection = tx.connection();
        if fence.reason_digest.trim().is_empty()
            || [
                fence.d_fence_generation,
                fence.d_commit_cursor,
                fence.i_permission_epoch,
            ]
            .iter()
            .any(|value| *value == 0 || *value > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        if fence.target_kind == CanonicalFenceTargetKind::Memory
            && fence.target_id != fence.memory_id
        {
            return Err(StorageError::InvalidReference);
        }

        Self::init_authoritative_fence_schema(connection)?;
        Self::init_forget_cleanup_schema(connection)?;

        connection
            .execute(
                "INSERT INTO authoritative_canonical_fences (
                    target_kind, target_id, d_fence_generation,
                    d_commit_cursor, i_permission_epoch, reason_digest, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                           strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                 ON CONFLICT(target_kind, target_id) DO UPDATE SET
                    d_fence_generation = MAX(d_fence_generation, excluded.d_fence_generation),
                    d_commit_cursor = MAX(d_commit_cursor, excluded.d_commit_cursor),
                    i_permission_epoch = MAX(i_permission_epoch, excluded.i_permission_epoch),
                    reason_digest = excluded.reason_digest,
                    recorded_at = excluded.recorded_at",
                params![
                    fence.target_kind.as_str(),
                    fence.target_id.as_str(),
                    fence.d_fence_generation as i64,
                    fence.d_commit_cursor as i64,
                    fence.i_permission_epoch as i64,
                    fence.reason_digest
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Self::advance_restored_watermarks_conn(
            connection,
            fence.d_fence_generation,
            fence.d_commit_cursor,
            fence.i_permission_epoch,
        )?;

        if fence.target_kind == CanonicalFenceTargetKind::Memory {
            let memory_exists: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM memories WHERE memory_id = ?1)",
                    params![fence.memory_id.as_str()],
                    |row| row.get(0),
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
            if memory_exists {
                Self::fence_memory_lifecycle_in_tx(connection, &fence.memory_id)?;
            }
        }

        let version =
            (fence.target_kind == CanonicalFenceTargetKind::Version).then_some(&fence.target_id);

        let has_fts: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='memories_fts')
                    AND EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fts5_documents')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if has_fts {
            crate::fts5::erase_documents_in_tx(connection, &fence.memory_id, version)?;
        }

        Self::invalidate_vector_index(
            connection,
            fence.memory_id.as_str(),
            version.map(OpaqueId::as_str),
        )?;

        let has_versions: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='versions')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if has_versions {
            Self::tombstone_payload_in_tx(connection, &fence.memory_id, version)?;
        }

        Self::enqueue_forget_cleanup_in_tx(connection, fence)?;
        Self::read_watermarks(connection)
    }

    /// Monotonically advances canonical authority watermarks and commit cursor
    /// inside a caller-owned `BEGIN IMMEDIATE` transaction during restore.
    pub fn advance_restored_watermarks_in_tx(
        tx: &mut ActiveWriteTx<'_>,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        Self::advance_restored_watermarks_conn(
            tx.connection(),
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
        )
    }

    fn advance_restored_watermarks_conn(
        connection: &Connection,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
        if [d_fence_generation, d_commit_cursor, i_permission_epoch]
            .iter()
            .any(|value| *value == 0 || *value > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        Self::init_authoritative_fence_schema(connection)?;

        connection
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation = MAX(max_d_fence_generation, ?1),
                     max_i_permission_epoch = MAX(max_i_permission_epoch, ?2)
                 WHERE singleton = 1",
                params![d_fence_generation as i64, i_permission_epoch as i64],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        connection
            .execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = MAX(max_d_commit_cursor, ?1)
                 WHERE singleton = 1",
                params![d_commit_cursor as i64],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Self::read_watermarks(connection)
    }

    /// Lists all `memory_id`s whose stored `scope_json` includes `namespace_key`
    /// inside a caller-owned restore transaction.
    pub fn memory_ids_in_namespace_in_tx(
        tx: &ActiveWriteTx<'_>,
        namespace_key: &str,
    ) -> Result<Vec<OpaqueId>, StorageError> {
        let connection = tx.connection();
        let mut stmt = connection
            .prepare("SELECT memory_id, scope_json FROM memories")
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let mut matched = Vec::new();
        for row in rows {
            let (memory_id, scope_json) = row.map_err(|_| StorageError::TransactionUnavailable)?;
            let scopes: Vec<ScopeRef> = Self::decode(&scope_json)?;
            if scopes
                .iter()
                .any(|scope| scope.namespace_key == namespace_key)
            {
                matched.push(OpaqueId::new(memory_id).map_err(|_| StorageError::InvalidSchema)?);
            }
        }
        Ok(matched)
    }

    /// The one artifact-purge step shared by every fence application: the
    /// caller's transaction, the fenced target's payload, nothing else.
    #[allow(dead_code)]
    fn purge_fenced_artifacts_in_tx(
        connection: &Connection,
        fence: &AuthoritativeCanonicalFence,
    ) -> Result<(), StorageError> {
        let version =
            (fence.target_kind == CanonicalFenceTargetKind::Version).then_some(&fence.target_id);

        crate::fts5::erase_documents_in_tx(connection, &fence.memory_id, version)?;
        Self::tombstone_payload_in_tx(connection, &fence.memory_id, version)
    }

    /// Records the T2 debt this fence owes. Version fences stay out of it: T2
    /// reclaim is memory-scoped.
    #[allow(dead_code)]
    fn enqueue_forget_cleanup_in_tx(
        connection: &Connection,
        fence: &AuthoritativeCanonicalFence,
    ) -> Result<(), StorageError> {
        if fence.target_kind != CanonicalFenceTargetKind::Memory {
            return Ok(());
        }

        let sequence =
            i64::try_from(fence.d_fence_generation).map_err(|_| StorageError::InvalidSchema)?;

        Self::enqueue_cleanup_task_in_tx(connection, fence.memory_id.as_str(), sequence)
    }
}
