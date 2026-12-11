use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AppliedPosition {
    pub commit_sequence: u64,
    pub d_fence_generation: u64,
    pub i_permission_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaServingDecision {
    Serve,
    DenyMissingAppliedPosition,
    DenyStaleCommitSequence { applied: u64, authoritative: u64 },
    DenyStaleFence { applied: u64, authoritative: u64 },
    DenyStalePermissionEpoch { applied: u64, authoritative: u64 },
    DenyForkDetected,
}

impl super::SqliteMemoryStorage {
    pub fn init_replica_visibility_schema(connection: &Connection) -> Result<(), StorageError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS replica_applied_positions (
                    replica_id TEXT PRIMARY KEY,
                    commit_sequence INTEGER NOT NULL CHECK(commit_sequence >= 0),
                    d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation >= 0),
                    i_permission_epoch INTEGER NOT NULL CHECK(i_permission_epoch >= 0)
                );",
            )
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn record_replica_applied_position(
        &mut self,
        replica_id: &str,
        position: AppliedPosition,
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        if replica_id.trim().is_empty()
            || [
                position.commit_sequence,
                position.d_fence_generation,
                position.i_permission_epoch,
            ]
            .iter()
            .any(|value| *value > i64::MAX as u64)
        {
            return Err(StorageError::InvalidSchema);
        }

        let previous = self.replica_applied_position(replica_id)?;
        if let Some(previous) = previous {
            if position.commit_sequence < previous.commit_sequence
                || position.d_fence_generation < previous.d_fence_generation
                || position.i_permission_epoch < previous.i_permission_epoch
            {
                return Err(StorageError::StaleVersion);
            }
        }

        self.connection
            .execute(
                "INSERT INTO replica_applied_positions
                    (replica_id, commit_sequence, d_fence_generation, i_permission_epoch)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(replica_id) DO UPDATE SET
                    commit_sequence=excluded.commit_sequence,
                    d_fence_generation=excluded.d_fence_generation,
                    i_permission_epoch=excluded.i_permission_epoch",
                params![
                    replica_id,
                    position.commit_sequence as i64,
                    position.d_fence_generation as i64,
                    position.i_permission_epoch as i64,
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(())
    }

    pub fn replica_applied_position(
        &self,
        replica_id: &str,
    ) -> Result<Option<AppliedPosition>, StorageError> {
        self.connection
            .query_row(
                "SELECT commit_sequence, d_fence_generation, i_permission_epoch
                 FROM replica_applied_positions WHERE replica_id=?1",
                [replica_id],
                |row| {
                    Ok(AppliedPosition {
                        commit_sequence: row.get::<_, i64>(0)? as u64,
                        d_fence_generation: row.get::<_, i64>(1)? as u64,
                        i_permission_epoch: row.get::<_, i64>(2)? as u64,
                    })
                },
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn replica_serving_decision(
        &self,
        replica_id: &str,
        authoritative: AppliedPosition,
    ) -> Result<ReplicaServingDecision, StorageError> {
        self.require_not_restore_fenced()?;
        let Some(applied) = self.replica_applied_position(replica_id)? else {
            return Ok(ReplicaServingDecision::DenyMissingAppliedPosition);
        };

        if applied.commit_sequence < authoritative.commit_sequence {
            return Ok(ReplicaServingDecision::DenyStaleCommitSequence {
                applied: applied.commit_sequence,
                authoritative: authoritative.commit_sequence,
            });
        }
        if applied.d_fence_generation < authoritative.d_fence_generation {
            return Ok(ReplicaServingDecision::DenyStaleFence {
                applied: applied.d_fence_generation,
                authoritative: authoritative.d_fence_generation,
            });
        }
        if applied.i_permission_epoch < authoritative.i_permission_epoch {
            return Ok(ReplicaServingDecision::DenyStalePermissionEpoch {
                applied: applied.i_permission_epoch,
                authoritative: authoritative.i_permission_epoch,
            });
        }
        Ok(ReplicaServingDecision::Serve)
    }

    pub fn authoritative_serving_position(&self) -> Result<AppliedPosition, StorageError> {
        let commit_sequence = Self::latest_committed_sequence(&self.connection)?;
        let watermarks = self.canonical_authority_watermarks()?;

        Ok(AppliedPosition {
            commit_sequence: commit_sequence as u64,
            d_fence_generation: watermarks.max_d_fence_generation,
            i_permission_epoch: watermarks.max_i_permission_epoch,
        })
    }

    /// Evaluates replica serving readiness against both the authoritative
    /// position and an expected state digest to block same-sequence split-brain
    /// forks and backup resurrection.
    pub fn replica_serving_decision_verified(
        &self,
        replica_id: &str,
        authoritative: AppliedPosition,
        replica_state_digest: &str,
        authoritative_state_digest: &str,
    ) -> Result<ReplicaServingDecision, StorageError> {
        self.require_not_restore_fenced()?;
        if replica_state_digest.trim().is_empty() || authoritative_state_digest.trim().is_empty() {
            return Err(StorageError::InvalidSchema);
        }
        let base = self.replica_serving_decision(replica_id, authoritative)?;
        if base != ReplicaServingDecision::Serve {
            return Ok(base);
        }
        if replica_state_digest != authoritative_state_digest {
            return Ok(ReplicaServingDecision::DenyForkDetected);
        }
        Ok(ReplicaServingDecision::Serve)
    }
}
