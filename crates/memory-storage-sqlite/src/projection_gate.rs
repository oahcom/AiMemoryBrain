use memory_domain::{scope_set_contains_all, ScopeRef};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionExternalDecision {
    Serve,
    DenyOpaque,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionState {
    Fresh,
    Stale,
    Corrupt,
    Underscoped,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionGateDecision {
    pub may_serve: bool,
    pub reason: ProjectionGateReason,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionGateReason {
    Fresh,
    Missing,
    Stale,
    Corrupt,
    Underscoped,
    MissingDAuthority,
}

impl super::SqliteMemoryStorage {
    pub fn init_projection_schema(connection: &Connection) -> Result<(), StorageError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS storage_projections (
                    projection_key TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL CHECK(generation > 0),
                    d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor >= 0),
                    d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation >= 0),
                    payload_digest TEXT NOT NULL,
                    scope_json TEXT NOT NULL,
                    corrupt INTEGER NOT NULL DEFAULT 0 CHECK(corrupt IN (0,1))
                );",
            )
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn record_projection(
        &mut self,
        projection_key: &str,
        generation: u64,
        d_commit_cursor: u64,
        d_fence_generation: u64,
        payload_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        Self::record_projection_in(
            &self.connection,
            projection_key,
            generation,
            d_commit_cursor,
            d_fence_generation,
            payload_digest,
            scope,
        )
    }

    /// The projection upsert itself, on a connection the caller already owns.
    /// Shared by [`Self::record_projection`] and `PublicationDecisionPort`.
    pub(crate) fn record_projection_in(
        connection: &Connection,
        projection_key: &str,
        generation: u64,
        d_commit_cursor: u64,
        d_fence_generation: u64,
        payload_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        Self::validate_scope_set(scope)?;
        if projection_key.trim().is_empty()
            || payload_digest.trim().is_empty()
            || generation == 0
            || [generation, d_commit_cursor, d_fence_generation]
                .iter()
                .any(|value| *value > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        let scope_json = Self::encode(&scope)?;
        let existing: Option<(i64, i64, i64)> = connection
            .query_row(
                "SELECT generation, d_commit_cursor, d_fence_generation
                 FROM storage_projections WHERE projection_key=?1",
                [projection_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some((old_generation, old_cursor, old_fence)) = existing {
            if generation <= old_generation as u64
                || d_commit_cursor < old_cursor as u64
                || d_fence_generation < old_fence as u64
            {
                return Err(StorageError::StaleVersion);
            }
        }

        connection
            .execute(
                "INSERT INTO storage_projections
                    (projection_key, generation, d_commit_cursor,
                     d_fence_generation, payload_digest, scope_json, corrupt)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
                 ON CONFLICT(projection_key) DO UPDATE SET
                    generation=excluded.generation,
                    d_commit_cursor=excluded.d_commit_cursor,
                    d_fence_generation=excluded.d_fence_generation,
                    payload_digest=excluded.payload_digest,
                    scope_json=excluded.scope_json,
                    corrupt=0",
                params![
                    projection_key,
                    generation as i64,
                    d_commit_cursor as i64,
                    d_fence_generation as i64,
                    payload_digest,
                    scope_json,
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(())
    }

    pub fn mark_projection_corrupt(&mut self, projection_key: &str) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        let changed = self
            .connection
            .execute(
                "UPDATE storage_projections SET corrupt=1 WHERE projection_key=?1",
                [projection_key],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if changed == 0 {
            return Err(StorageError::NotFoundOrNotVisible);
        }
        Ok(())
    }

    pub fn projection_gate(
        &self,
        projection_key: &str,
        required_d_commit_cursor: u64,
        required_d_fence_generation: u64,
        scope: &[ScopeRef],
    ) -> Result<ProjectionGateDecision, StorageError> {
        self.require_not_restore_fenced()?;
        Self::validate_scope_set(scope)?;
        let row: Option<(i64, i64, i64, String, i64)> = self
            .connection
            .query_row(
                "SELECT d_commit_cursor, d_fence_generation, corrupt, scope_json,
                        generation
                 FROM storage_projections WHERE projection_key=?1",
                [projection_key],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let Some((cursor, fence, corrupt, stored_scope, generation)) = row else {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::Missing,
            });
        };

        if corrupt != 0 {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::Corrupt,
            });
        }

        let stored_scopes: Vec<ScopeRef> = Self::decode(&stored_scope)?;
        if stored_scopes.is_empty() || !scope_set_contains_all(scope, &stored_scopes) {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::Underscoped,
            });
        }

        if generation <= 0 {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::Corrupt,
            });
        }

        let watermarks = self.canonical_authority_watermarks()?;
        let effective_fence = required_d_fence_generation.max(watermarks.max_d_fence_generation);
        let authoritative_cursor = self.canonical_commit_cursor()?;
        if required_d_commit_cursor == 0 && authoritative_cursor > 0 {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::MissingDAuthority,
            });
        }
        let effective_cursor = required_d_commit_cursor.max(authoritative_cursor);

        if cursor < 0
            || fence < 0
            || (cursor as u64) < effective_cursor
            || (fence as u64) < effective_fence
        {
            return Ok(ProjectionGateDecision {
                may_serve: false,
                reason: ProjectionGateReason::Stale,
            });
        }

        Ok(ProjectionGateDecision {
            may_serve: true,
            reason: ProjectionGateReason::Fresh,
        })
    }

    /// Opaque external projection gate that collapses Missing, Corrupt,
    /// Underscoped, Stale, and MissingDAuthority into `DenyOpaque` to prevent
    /// cross-tenant existence oracles.
    pub fn projection_gate_opaque(
        &self,
        projection_key: &str,
        required_d_commit_cursor: u64,
        required_d_fence_generation: u64,
        scope: &[ScopeRef],
    ) -> Result<ProjectionExternalDecision, StorageError> {
        let decision = self.projection_gate(
            projection_key,
            required_d_commit_cursor,
            required_d_fence_generation,
            scope,
        )?;
        if decision.may_serve {
            Ok(ProjectionExternalDecision::Serve)
        } else {
            Ok(ProjectionExternalDecision::DenyOpaque)
        }
    }
    pub fn rebuild_projection_from_authority(
        &mut self,
        projection_key: &str,
        d_commit_cursor: u64,
        d_fence_generation: u64,
        payload_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<u64, StorageError> {
        self.require_not_restore_fenced()?;
        Self::validate_scope_set(scope)?;
        let watermarks = self.canonical_authority_watermarks()?;
        let authoritative_cursor = Self::latest_committed_sequence(&self.connection)?;

        let required_cursor = (authoritative_cursor as u64).max(
            self.connection
                .query_row(
                    "SELECT COALESCE(MAX(d_commit_cursor), 0)
                     FROM authoritative_canonical_fences",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|_| StorageError::TransactionUnavailable)? as u64,
        );

        if d_commit_cursor == 0
            || d_fence_generation < watermarks.max_d_fence_generation
            || d_commit_cursor < required_cursor
            || d_commit_cursor > i64::MAX as u64
            || d_fence_generation > i64::MAX as u64
        {
            return Err(StorageError::StaleVersion);
        }

        let generation: i64 = self
            .connection
            .query_row(
                "SELECT COALESCE(MAX(generation), 0) + 1
                 FROM storage_projections WHERE projection_key=?1",
                [projection_key],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if generation <= 0 {
            return Err(StorageError::TransactionUnavailable);
        }

        self.record_projection(
            projection_key,
            generation as u64,
            d_commit_cursor,
            d_fence_generation,
            payload_digest,
            scope,
        )?;

        Ok(generation as u64)
    }
}
