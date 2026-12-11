//! Minimal `DAuthorityPort` (`#2181` decisions 1 and 2).
//!
//! D Fence/Cursor authority lives in `authoritative_canonical_fences` plus
//! `canonical_authority_watermarks`. The local Storage Fence projection table
//! is deliberately never consulted here: a projection may not decide D
//! Authority (`StorageFenceProjection <= AuthorityFence`).

use crate::authoritative_fence::{
    AuthoritativeCanonicalFence, CanonicalAuthorityWatermarks, CanonicalFenceTargetKind,
};
use crate::uow::ActiveWriteTx;
use memory_domain::OpaqueId;
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

/// A Fence advance request that carries no authoritative numbers.
///
/// The caller names the target and the reason; `SqliteDAuthority` mints the
/// generation, reads the D commit cursor, and binds the I permission epoch
/// inside the caller's `ActiveWriteTx`. Nothing here can be used to supply a
/// D value (U-05 §3.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvanceFenceRequest {
    pub target_kind: CanonicalFenceTargetKind,
    pub target_id: OpaqueId,
    pub memory_id: OpaqueId,
    pub reason_digest: String,
}

/// The D-minted values behind one persisted target fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgetFenceEvidence {
    pub d_fence_generation: u64,
    pub d_commit_cursor: u64,
    pub i_permission_epoch: u64,
}

/// The only decision surface for "is this target fenced by D Authority".
pub trait DAuthorityPort {
    /// Fail-closed D Authority verdict for an exact Memory/Version target.
    fn is_fenced(
        &self,
        connection: &Connection,
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
    ) -> Result<bool, StorageError>;

    /// Read the authoritative canonical commit cursor.
    fn read_canonical_commit_cursor(&self, connection: &Connection) -> Result<u64, StorageError>;

    /// Advance the D Fence inside the caller's transaction.
    fn advance_fence(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        fence: &AuthoritativeCanonicalFence,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError>;

    /// Mint the next D canonical commit cursor inside the caller's transaction.
    ///
    /// The value is allocated from `canonical_commit_authority`, the D-owned
    /// cursor singleton; it is never derived from `commit_log` maxima. Callers
    /// must pass the connection of an open write transaction: the allocation is
    /// only durable if that transaction commits.
    fn advance_commit_cursor(&self, connection: &Connection) -> Result<u64, StorageError>;

    /// Advance (or create) one target's D fence from a number-free request.
    ///
    /// Fails closed when the D commit cursor does not exist yet: a fence may
    /// not invent the canonical cursor it is recorded against. Like
    /// `advance_commit_cursor`, this must run inside the caller's write
    /// transaction.
    fn advance_fence_for_target(
        &self,
        connection: &Connection,
        request: &AdvanceFenceRequest,
    ) -> Result<ForgetFenceEvidence, StorageError>;

    /// `advance_fence_for_target` addressed through the unit-of-work handle:
    /// RT-01 adapters take `&mut ActiveWriteTx` and nothing else, so the type
    /// system refuses a second connection or a nested transaction.
    fn advance_fence_for_target_in_tx(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        request: &AdvanceFenceRequest,
    ) -> Result<ForgetFenceEvidence, StorageError>;
}

/// Read-only/write-through adapter over the D Authority tables.
///
/// `authoritative_canonical_fences` has no issuer column; this type provides
/// authoritative read/write interfaces over the existing table structure but
/// does not constitute an issuer-validation closure.
pub struct SqliteDAuthority;

impl DAuthorityPort for SqliteDAuthority {
    fn is_fenced(
        &self,
        connection: &Connection,
        target_kind: CanonicalFenceTargetKind,
        target_id: &str,
    ) -> Result<bool, StorageError> {
        if target_id.trim().is_empty() {
            return Err(StorageError::InvalidReference);
        }

        connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1
                    FROM authoritative_canonical_fences
                    WHERE target_kind = ?1 AND target_id = ?2
                )",
                params![target_kind.as_str(), target_id],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    fn read_canonical_commit_cursor(&self, connection: &Connection) -> Result<u64, StorageError> {
        let cursor: i64 = connection
            .query_row(
                "SELECT max_d_commit_cursor
                 FROM canonical_commit_authority
                 WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::InvalidSchema)?;

        if cursor < 0 {
            return Err(StorageError::InvalidSchema);
        }

        u64::try_from(cursor).map_err(|_| StorageError::TransactionUnavailable)
    }

    fn advance_fence(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        fence: &AuthoritativeCanonicalFence,
    ) -> Result<CanonicalAuthorityWatermarks, StorageError> {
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

        let connection = tx.connection();
        let current = crate::SqliteMemoryStorage::read_watermarks(connection)?;

        let existing: Option<(i64, i64, i64, String)> = connection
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
                return Ok(current);
            }
            return Err(StorageError::IdempotencyConflict);
        }

        if fence.d_fence_generation < current.max_d_fence_generation
            || fence.i_permission_epoch < current.max_i_permission_epoch
        {
            return Err(StorageError::StaleVersion);
        }

        connection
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

        connection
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

        connection
            .execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = MAX(max_d_commit_cursor, ?1)
                 WHERE singleton = 1",
                params![fence.d_commit_cursor as i64],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(updated)
    }

    fn advance_commit_cursor(&self, connection: &Connection) -> Result<u64, StorageError> {
        let changed = connection
            .execute(
                "UPDATE canonical_commit_authority
                 SET max_d_commit_cursor = max_d_commit_cursor + 1
                 WHERE singleton = 1",
                [],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if changed != 1 {
            return Err(StorageError::InvalidSchema);
        }

        let cursor: i64 = connection
            .query_row(
                "SELECT max_d_commit_cursor FROM canonical_commit_authority
                 WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        let cursor = u64::try_from(cursor).map_err(|_| StorageError::InvalidSchema)?;
        if cursor == 0 {
            return Err(StorageError::InvalidSchema);
        }
        Ok(cursor)
    }

    fn advance_fence_for_target(
        &self,
        connection: &Connection,
        request: &AdvanceFenceRequest,
    ) -> Result<ForgetFenceEvidence, StorageError> {
        if request.reason_digest.trim().is_empty() {
            return Err(StorageError::InvalidSchema);
        }
        if request.target_id.as_str().trim().is_empty()
            || request.memory_id.as_str().trim().is_empty()
        {
            return Err(StorageError::InvalidReference);
        }
        if request.target_kind == CanonicalFenceTargetKind::Memory
            && request.target_id != request.memory_id
        {
            return Err(StorageError::InvalidReference);
        }

        // A fence is recorded against the D cursor singleton. No row means no D
        // authority to record against: fail closed, write nothing.
        let cursor: i64 = connection
            .query_row(
                "SELECT max_d_commit_cursor FROM canonical_commit_authority
                 WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::InvalidSchema)?;
        let cursor = u64::try_from(cursor).map_err(|_| StorageError::InvalidSchema)?;

        let existing: Option<(i64, i64, i64, String)> = connection
            .query_row(
                "SELECT d_fence_generation, d_commit_cursor,
                        i_permission_epoch, reason_digest
                 FROM authoritative_canonical_fences
                 WHERE target_kind=?1 AND target_id=?2",
                params![request.target_kind.as_str(), request.target_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some((generation, recorded_cursor, epoch, digest)) = existing {
            if digest != request.reason_digest {
                return Err(StorageError::IdempotencyConflict);
            }
            return Ok(ForgetFenceEvidence {
                d_fence_generation: u64::try_from(generation)
                    .map_err(|_| StorageError::InvalidSchema)?,
                d_commit_cursor: u64::try_from(recorded_cursor)
                    .map_err(|_| StorageError::InvalidSchema)?,
                i_permission_epoch: u64::try_from(epoch)
                    .map_err(|_| StorageError::InvalidSchema)?,
            });
        }

        // LEGACY (MAX+1), kept on purpose: this mints a D value locally from
        // the watermark instead of taking a D-issued one. Deletion condition is
        // in the PR body: remove only once a D signing channel supplies
        // `d_fence_generation` out of band.
        let current = crate::SqliteMemoryStorage::read_watermarks(connection)?;
        let generation = current
            .max_d_fence_generation
            .checked_add(1)
            .ok_or(StorageError::InvalidSchema)?;
        let epoch = current.max_i_permission_epoch.max(1);

        connection
            .execute(
                "INSERT INTO authoritative_canonical_fences (
                    target_kind, target_id, d_fence_generation,
                    d_commit_cursor, i_permission_epoch, reason_digest, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6,
                           strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                params![
                    request.target_kind.as_str(),
                    request.target_id.as_str(),
                    generation as i64,
                    cursor as i64,
                    epoch as i64,
                    request.reason_digest.as_str()
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        connection
            .execute(
                "UPDATE canonical_authority_watermarks
                 SET max_d_fence_generation=?1,
                     max_i_permission_epoch=?2
                 WHERE singleton=1",
                params![generation as i64, epoch as i64],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(ForgetFenceEvidence {
            d_fence_generation: generation,
            d_commit_cursor: cursor,
            i_permission_epoch: epoch,
        })
    }

    fn advance_fence_for_target_in_tx(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        request: &AdvanceFenceRequest,
    ) -> Result<ForgetFenceEvidence, StorageError> {
        self.advance_fence_for_target(tx.connection(), request)
    }
}
