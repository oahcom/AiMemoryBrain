//! Two-stage Forget plus the default retrieval mode.
//!
//! T1 ??one `ActiveWriteTx`: D fence + storage projection + index
//!      invalidation + durable cleanup task enqueue, then COMMIT. No
//!      `VACUUM`, no index `rebuild`, no `wal_checkpoint`. T1 is the fast
//!      path: visibility changes here, reclaim happens later.
//!
//! T2 ??separate, opt-in entry point: tombstone the payload, delete the FTS5
//!      rows, `PRAGMA secure_delete=ON`, `VACUUM`,
//!      `wal_checkpoint(TRUNCATE)`, then byte-level canary verification over
//!      `<db>`, `<db>-wal` and `<db>-shm`.
//!
//! Retrieval default is a bounded, fail-closed lexical fallback (NT-05).
//! FTS5 is never the default: callers must pass [`RetrievalMode::Fts5`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::authoritative_fence::CanonicalFenceTargetKind;
use crate::authority::{AdvanceFenceRequest, DAuthorityPort, SqliteDAuthority};
use crate::fts5::{Fts5SearchCompleteness, Fts5SearchHit, Fts5SearchRequest, Fts5SearchResponse};
use crate::uow::ActiveWriteTx;
use crate::SqliteMemoryStorage;
use memory_domain::{MemoryLifecycle, MemoryVersion, OpaqueId, ScopeRef};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

/// Upper bound for the default lexical fallback. Without it a wide query can
/// scan the whole `versions` table.
pub const LEXICAL_FALLBACK_MAX_LIMIT: usize = 50;

/// Which retrieval implementation a caller wants.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RetrievalMode {
    /// Default. Bounded substring scan, fail-closed.
    #[default]
    LexicalFallback,
    /// Explicit opt-in only.
    Fts5,
}

/// Durable T1 output consumed by T2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetCleanupTask {
    pub memory_id: String,
    pub fence_sequence: i64,
    pub state: String,
}

/// Caller-supplied grant facts for [`SqliteMemoryStorage::forget_t1_authorized`].
///
/// `required_scopes` is an exact-match set built by the caller from
/// `memory_authorization::scope` constants; a target-scoped grant is spelled
/// `memory:forget:<target_id>`. No operator-supplied D value belongs here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgetAuthorization<'a> {
    pub principal_id: &'a str,
    pub tenant_id: &'a str,
    pub nonce: &'a str,
    pub required_scopes: &'a [String],
}

/// What T2 actually achieved.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ForgetT2Outcome {
    pub fence_sequence: i64,
    pub erased_documents: usize,
    /// WAL frames present when the final TRUNCATE checkpoint completed.
    pub wal_log_frames: i64,
    /// WAL frames checkpointed by the final TRUNCATE checkpoint.
    pub checkpointed_frames: i64,
    /// Occurrences of the canary across `<db>`, `<db>-wal` and `<db>-shm`.
    /// Zero is the only passing value.
    pub canary_hits: usize,
    /// `"done"` only when the purge ran and the canary verified; `"pending"`
    /// otherwise, which is also the durable `forget_cleanup_tasks.state`.
    pub cleanup_state: &'static str,
}

/// Bounded retry policy for T2 when a WAL reader prevents TRUNCATE.
///
/// Attempts includes the initial attempt. Backoff doubles after each
/// contention result and is capped at `max_backoff`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgetT2RetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ForgetT2RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(1),
        }
    }
}

/// Operator-visible T2 contention alert.
///
/// `retry_in` is `None` when the retry budget is exhausted. The final alert
/// is emitted before returning the last `WalCheckpointBusy` error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetT2RetryAlert {
    pub memory_id: String,
    pub attempt: u32,
    pub max_attempts: u32,
    pub busy: i64,
    pub retry_in: Option<Duration>,
}

/// Result of a T2 retry run. `attempts` is the number of actual T2 calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgetT2RetryReport {
    pub attempts: u32,
    pub outcome: ForgetT2Outcome,
}

/// Validates the result returned by `PRAGMA wal_checkpoint(TRUNCATE)`.
///
/// SQLite reports checkpoint contention in the first result column rather
/// than as a SQL execution error. Never treat a non-zero busy status as
/// successful physical reclamation.
///
/// Returns `(log_frames, checkpointed_frames)` on success.
pub(crate) fn validate_wal_checkpoint(result: (i64, i64, i64)) -> Result<(i64, i64), StorageError> {
    let (busy, log_frames, checkpointed_frames) = result;

    if busy != 0 {
        return Err(StorageError::WalCheckpointBusy { busy });
    }

    Ok((log_frames, checkpointed_frames))
}

impl SqliteMemoryStorage {
    pub fn init_forget_cleanup_schema(conn: &Connection) -> Result<(), StorageError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS forget_cleanup_tasks (
                 memory_id TEXT PRIMARY KEY NOT NULL,
                 fence_sequence INTEGER NOT NULL CHECK(fence_sequence > 0),
                 requested_at TEXT NOT NULL,
                 state TEXT NOT NULL CHECK(state IN ('pending','done'))
             );",
        )
        .map_err(|_| StorageError::TransactionUnavailable)
    }

    /// Flips one memory's canonical lifecycle to `Forgotten` on `connection`.
    /// The caller owns the transaction; nothing is committed here.
    pub(crate) fn fence_memory_lifecycle_in_tx(
        connection: &Connection,
        memory_id: &OpaqueId,
    ) -> Result<(), StorageError> {
        let memory_json: String = connection
            .query_row(
                "SELECT memory_json FROM memories WHERE memory_id = ?1",
                params![memory_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        let mut memory = Self::decode::<memory_domain::Memory>(&memory_json)?;
        if memory.lifecycle_state() == MemoryLifecycle::Forgotten {
            return Ok(());
        }
        memory
            .transition_lifecycle(MemoryLifecycle::Forgotten)
            .map_err(|_| StorageError::InvalidSchema)?;
        let updated_memory_json = Self::encode(&memory)?;

        connection
            .execute(
                "UPDATE memories SET memory_json = ?1 WHERE memory_id = ?2",
                params![updated_memory_json, memory_id.as_str()],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(())
    }

    /// T1: advance D authority, invalidate indexes, and enqueue durable
    /// cleanup work in one write transaction.
    ///
    /// D authority issues the fence; Storage only projects the value it
    /// returned. No local sequence is minted and no legacy sequence is
    /// re-labelled as a D value. The legacy `canonical_forget_fences`
    /// projection is neither read nor written on this path.
    ///
    /// Fails closed when the D authority singleton is absent: the whole
    /// transaction rolls back.
    ///
    /// Deliberately performs no physical reclaim work.
    pub fn forget_t1(
        &mut self,
        memory_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        self.require_not_restore_fenced()?;
        let mut tx = self.begin_write()?;
        let sequence = Self::forget_t1_in_tx(&mut tx, memory_id, reason_digest, scope)?;
        tx.commit()?;
        Ok(sequence)
    }

    /// Authorized T1: the grant re-read, the nonce consumption and the forget
    /// writes share one write transaction.
    ///
    /// A revocation or epoch bump committed after the check therefore cannot
    /// land between the check and the write: either it is visible here and the
    /// whole transaction rolls back, or it serializes after this commit.
    pub fn forget_t1_authorized(
        &mut self,
        memory_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
        authorization: &ForgetAuthorization<'_>,
    ) -> Result<i64, StorageError> {
        self.require_not_restore_fenced()?;
        let mut tx = self.begin_write()?;

        Self::authorize_forget_in_tx(
            tx.connection(),
            authorization.principal_id,
            authorization.tenant_id,
            authorization.nonce,
            authorization.required_scopes,
        )?;

        let sequence = Self::forget_t1_in_tx(&mut tx, memory_id, reason_digest, scope)?;
        tx.commit()?;
        Ok(sequence)
    }

    fn forget_t1_in_tx(
        tx: &mut ActiveWriteTx<'_>,
        memory_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        Self::validate_scope_set(scope)?;

        if reason_digest.is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        let (scope_json, memory_json): (String, String) = tx
            .connection()
            .query_row(
                "SELECT scope_json, memory_json FROM memories WHERE memory_id = ?1",
                params![memory_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        Self::scope_allowed(&scope_json, scope)?;

        // Idempotent short-circuit reads the D authority table only. A legacy
        // `canonical_forget_fences` row may not answer this question.
        if let Some(generation) = tx
            .connection()
            .query_row(
                "SELECT d_fence_generation FROM authoritative_canonical_fences
                 WHERE target_kind = 'Memory' AND target_id = ?1",
                params![memory_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
        {
            // Re-entry, not a new forget: no fence is minted and no authority
            // is advanced. The purge and the cleanup debt are still owed,
            // because a fence written by an older build — or applied out of
            // band — never discharged them, and skipping them here would leave
            // that plaintext unreachable forever.
            Self::project_forgotten_lifecycle(tx.connection(), memory_id, &memory_json)?;
            Self::purge_artifacts_in_tx(tx, memory_id)?;
            Self::enqueue_cleanup_task_in_tx(tx.connection(), memory_id.as_str(), generation)?;

            return Ok(generation);
        }

        // D authority issues the fence; Storage only projects the value it
        // returned. No local sequence is minted and no legacy sequence is
        // re-labelled as a D value.
        let evidence = SqliteDAuthority.advance_fence_for_target(
            tx.connection(),
            &AdvanceFenceRequest {
                target_kind: CanonicalFenceTargetKind::Memory,
                target_id: memory_id.clone(),
                memory_id: memory_id.clone(),
                reason_digest: reason_digest.to_owned(),
            },
        )?;
        let sequence =
            i64::try_from(evidence.d_fence_generation).map_err(|_| StorageError::InvalidSchema)?;

        Self::fence_memory_lifecycle_in_tx(tx.connection(), memory_id)?;

        // No `canonical_forget_fences` insert: the D fence written by
        // `advance_fence_for_target` is the only authority record.
        Self::invalidate_vector_index(tx.connection(), memory_id.as_str(), None)?;

        // Same transaction: logical index erasure + payload tombstone. Physical
        // reclaim (checkpoint/VACUUM) stays in T2.
        Self::purge_artifacts_in_tx(tx, memory_id)?;

        Self::enqueue_cleanup_task_in_tx(tx.connection(), memory_id.as_str(), sequence)?;

        Ok(sequence)
    }

    /// T2: physical reclaim. Requires a prior T1 for the same memory.
    ///
    /// `canary` is the exact byte string that must not survive anywhere in the
    /// database files. Pass the forgotten claim text.
    ///
    /// The task is marked `done` only after the canary verified. A failed
    /// maintenance step or a surviving canary leaves it `pending`, so a retry
    /// is always safe and the debt is never silently discharged (RT-13).
    pub fn forget_t2(
        &mut self,
        memory_id: &OpaqueId,
        canary: &[u8],
    ) -> Result<ForgetT2Outcome, StorageError> {
        self.require_not_restore_fenced()?;
        if canary.is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        let sequence: Option<i64> = self
            .connection
            .query_row(
                "SELECT d_fence_generation FROM authoritative_canonical_fences
                 WHERE target_kind = 'Memory' AND target_id = ?1",
                params![memory_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let Some(fence_sequence) = sequence else {
            return Err(StorageError::InvalidReference);
        };

        let queued: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM forget_cleanup_tasks WHERE memory_id = ?1
                 )",
                params![memory_id.as_str()],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if !queued {
            return Err(StorageError::InvalidReference);
        }

        // Order matters: scrub the index while the content rows still exist so
        // FTS5 gets a proper 'delete' per document, then drop the payload, then
        // truncate the WAL. secure_delete is on for every step so no freed cell
        // keeps its old bytes.
        //
        // Idempotent short-circuit: if this fence generation is already `done`,
        // avoid repeating a full VACUUM / checkpoint pass.
        let already_done: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM forget_cleanup_tasks
                     WHERE memory_id = ?1 AND fence_sequence = ?2 AND state = 'done'
                 )",
                params![memory_id.as_str(), fence_sequence],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if already_done {
            let canary_hits = self.canary_hits(canary)?;
            if canary_hits == 0 {
                return Ok(ForgetT2Outcome {
                    fence_sequence,
                    erased_documents: 0,
                    wal_log_frames: 0,
                    checkpointed_frames: 0,
                    canary_hits: 0,
                    cleanup_state: "done",
                });
            }
        }

        // Enforce both connection-level PRAGMA secure_delete and FTS5
        // two-column `('secure-delete', 1)` so overwritten cells and FTS5
        // shadow segments are zeroed rather than unlinked.
        self.connection
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(|_| StorageError::TransactionUnavailable)?;
        self.connection
            .execute(
                "INSERT INTO memories_fts(memories_fts, rank) VALUES('secure-delete', 1)",
                [],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        // One maintenance sequence, in this order: payload purge, then
        // `erase_and_reindex` — which owns checkpoint(TRUNCATE) -> VACUUM ->
        // checkpoint(TRUNCATE), and nothing here repeats it — then the canary,
        // and only then the done mark. Marking done first is how a T2 reports
        // success while the bytes are still on disk.
        self.tombstone_payload(memory_id)?;
        let (erased_documents, wal_log_frames, checkpointed_frames) =
            self.erase_and_reindex_with_wal_stats(std::slice::from_ref(memory_id))?;

        let canary_hits = self.canary_hits(canary)?;

        if canary_hits > 0 {
            return Ok(ForgetT2Outcome {
                fence_sequence,
                erased_documents,
                wal_log_frames,
                checkpointed_frames,
                canary_hits,
                cleanup_state: "pending",
            });
        }

        let completed =
            Self::complete_cleanup_task(&self.connection, memory_id.as_str(), fence_sequence)?;

        if !completed {
            // T1 may have advanced the fence while this T2 was reclaiming.
            // The conditional update leaves that newer cleanup debt pending.
            return Ok(ForgetT2Outcome {
                fence_sequence,
                erased_documents,
                wal_log_frames,
                checkpointed_frames,
                canary_hits,
                cleanup_state: "pending",
            });
        }

        Ok(ForgetT2Outcome {
            fence_sequence,
            erased_documents,
            wal_log_frames,
            checkpointed_frames,
            canary_hits,
            cleanup_state: "done",
        })
    }

    /// Runs T2 with bounded exponential backoff for WAL checkpoint contention.
    ///
    /// Only `WalCheckpointBusy` is retried. Other storage errors are returned
    /// immediately. A canary mismatch is an `Ok` outcome with
    /// `cleanup_state == "pending"` and is not retried as reader contention.
    pub fn forget_t2_with_retry<F>(
        &mut self,
        memory_id: &OpaqueId,
        canary: &[u8],
        policy: ForgetT2RetryPolicy,
        mut on_alert: F,
    ) -> Result<ForgetT2RetryReport, StorageError>
    where
        F: FnMut(&ForgetT2RetryAlert),
    {
        self.require_not_restore_fenced()?;
        if policy.max_attempts == 0 || policy.initial_backoff > policy.max_backoff {
            return Err(StorageError::InvalidSchema);
        }

        let mut backoff = policy.initial_backoff;

        for attempt in 1..=policy.max_attempts {
            match self.forget_t2(memory_id, canary) {
                Ok(outcome) => {
                    return Ok(ForgetT2RetryReport {
                        attempts: attempt,
                        outcome,
                    });
                }
                Err(error @ StorageError::WalCheckpointBusy { busy }) => {
                    let retry_in = if attempt < policy.max_attempts {
                        Some(backoff)
                    } else {
                        None
                    };

                    let alert = ForgetT2RetryAlert {
                        memory_id: memory_id.as_str().to_owned(),
                        attempt,
                        max_attempts: policy.max_attempts,
                        busy,
                        retry_in,
                    };

                    on_alert(&alert);

                    let Some(delay) = retry_in else {
                        return Err(error);
                    };

                    std::thread::sleep(delay);
                    backoff = backoff.saturating_mul(2).min(policy.max_backoff);
                }
                Err(error) => return Err(error),
            }
        }

        unreachable!("a non-zero retry budget always returns from the loop")
    }

    /// Lists cleanup work still owed by T2.
    pub fn pending_forget_cleanup(&self) -> Result<Vec<ForgetCleanupTask>, StorageError> {
        let mut stmt = self
            .connection
            .prepare(
                "SELECT memory_id, fence_sequence, state
                 FROM forget_cleanup_tasks
                 WHERE state = 'pending'
                 ORDER BY requested_at",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = stmt
            .query_map([], |row| {
                Ok(ForgetCleanupTask {
                    memory_id: row.get(0)?,
                    fence_sequence: row.get(1)?,
                    state: row.get(2)?,
                })
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    /// Bytes of `canary` found across the database and its WAL/SHM sidecars.
    /// `in_memory()` databases have no files and report zero.
    pub fn canary_hits(&self, canary: &[u8]) -> Result<usize, StorageError> {
        if canary.is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        let Some(path) = self.db_path.as_deref() else {
            return Ok(0);
        };

        use std::io::Read;
        const CHUNK_SIZE: usize = 64 * 1024;
        let overlap = canary.len().saturating_sub(1);

        let mut hits = 0usize;
        for candidate in [
            path.to_path_buf(),
            sidecar(path, "-wal"),
            sidecar(path, "-shm"),
        ] {
            match std::fs::File::open(&candidate) {
                Ok(mut file) => {
                    // Bounded streaming scan with `canary.len() - 1` overlap
                    // avoids loading multi-hundred-MiB databases into heap.
                    let mut buf = vec![0u8; CHUNK_SIZE + overlap];
                    let mut carried = 0usize;
                    loop {
                        let read = file
                            .read(&mut buf[carried..carried + CHUNK_SIZE])
                            .map_err(|_| StorageError::TransactionUnavailable)?;
                        if read == 0 {
                            break;
                        }
                        let total = carried + read;
                        hits += count_occurrences(&buf[..total], canary);
                        if overlap > 0 && total > overlap {
                            buf.copy_within(total - overlap..total, 0);
                            carried = overlap;
                        } else {
                            carried = total.min(overlap);
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(StorageError::TransactionUnavailable),
            }
        }

        Ok(hits)
    }

    /// Default retrieval entry point. Bounded, fail-closed.
    pub fn retrieve(
        &self,
        mode: RetrievalMode,
        request: &Fts5SearchRequest,
        scope: &[ScopeRef],
    ) -> Result<Fts5SearchResponse, StorageError> {
        self.require_not_restore_fenced()?;
        match mode {
            RetrievalMode::Fts5 => self.search_fts5(request, scope),
            RetrievalMode::LexicalFallback => Ok(self.lexical_fallback(request, scope)),
        }
    }

    /// NT-05 fallback: substring scan over stored claim JSON.
    ///
    /// Bounded by [`LEXICAL_FALLBACK_MAX_LIMIT`] and fail-closed: any error or
    /// malformed scope set yields an empty `Partial` response rather than an
    /// unfiltered one.
    fn lexical_fallback(
        &self,
        request: &Fts5SearchRequest,
        scope: &[ScopeRef],
    ) -> Fts5SearchResponse {
        let empty = Fts5SearchResponse {
            hits: Vec::new(),
            completeness: Fts5SearchCompleteness::Partial,
        };

        if Self::validate_scope_set(scope).is_err() {
            return empty;
        }

        let term = request.query.trim();
        if term.is_empty() {
            return empty;
        }

        let limit = request.limit.clamp(1, LEXICAL_FALLBACK_MAX_LIMIT) as i64;
        let pattern = format!("%{}%", escape_like(term));

        let Ok(mut stmt) = self.connection.prepare(
            "SELECT v.memory_id, v.version_id, v.version_json, v.scope_json, m.memory_json
             FROM versions v
             JOIN memories m ON m.memory_id = v.memory_id
             WHERE v.version_json LIKE ?1 ESCAPE '\\'
               AND NOT EXISTS (
                   SELECT 1 FROM canonical_forget_fences cf
                   WHERE (cf.target_kind = 'Memory' AND cf.target_id = v.memory_id)
                      OR (cf.target_kind = 'Version' AND cf.target_id = v.version_id)
               )
               AND NOT EXISTS (
                   SELECT 1 FROM authoritative_canonical_fences af
                   WHERE (af.target_kind = 'Memory' AND af.target_id = v.memory_id)
                      OR (af.target_kind = 'Version' AND af.target_id = v.version_id)
               )
             ORDER BY v.commit_sequence
             LIMIT ?2",
        ) else {
            return empty;
        };

        let Ok(rows) = stmt.query_map(params![pattern, limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        }) else {
            return empty;
        };

        let mut hits = Vec::new();
        for row in rows {
            let Ok((memory_id, version_id, version_json, scope_json, memory_json)) = row else {
                return empty;
            };

            let Ok(memory) = Self::decode::<memory_domain::Memory>(&memory_json) else {
                return empty;
            };
            if memory.lifecycle_state() == MemoryLifecycle::Forgotten {
                continue;
            }
            if Self::scope_allowed(&scope_json, scope).is_err() {
                continue;
            }
            if Self::decode::<MemoryVersion>(&version_json).is_err() {
                return empty;
            }

            hits.push(Fts5SearchHit {
                memory_id,
                version_id,
                content_text: version_json,
                bm25_score: 0.0,
            });

            if hits.len() >= limit as usize {
                break;
            }
        }

        Fts5SearchResponse {
            hits,
            completeness: Fts5SearchCompleteness::Partial,
        }
    }

    /// Drops vector rows for `memory_id` (or only `version_id` when specified,
    /// preserving sibling versions' vectors) when the vector index shares this
    /// database. No-op on databases that never created `vector_documents`.
    pub(crate) fn invalidate_vector_index(
        connection: &Connection,
        memory_id: &str,
        version_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let present: bool = connection
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM sqlite_master
                     WHERE type = 'table' AND name = 'vector_documents'
                 )",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if !present {
            return Ok(());
        }

        match version_id {
            Some(ver) => {
                let has_version_col: bool = connection
                    .query_row(
                        "SELECT EXISTS(
                             SELECT 1 FROM pragma_table_info('vector_documents')
                             WHERE name = 'version_id'
                         )",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|_| StorageError::TransactionUnavailable)?;
                if has_version_col {
                    connection
                        .execute(
                            "DELETE FROM vector_documents WHERE memory_id = ?1 AND version_id = ?2",
                            params![memory_id, ver],
                        )
                        .map_err(|_| StorageError::TransactionUnavailable)?;
                } else {
                    connection
                        .execute(
                            "DELETE FROM vector_documents WHERE memory_id = ?1",
                            params![memory_id],
                        )
                        .map_err(|_| StorageError::TransactionUnavailable)?;
                }
            }
            None => {
                connection
                    .execute(
                        "DELETE FROM vector_documents WHERE memory_id = ?1",
                        params![memory_id],
                    )
                    .map_err(|_| StorageError::TransactionUnavailable)?;
            }
        }

        Ok(())
    }

    /// Projects `lifecycle = Forgotten`. Idempotent by construction: it mints
    /// no fence and advances no authority, so it is also what repairs a fence
    /// that was written without a projection.
    fn project_forgotten_lifecycle(
        connection: &Connection,
        memory_id: &OpaqueId,
        memory_json: &str,
    ) -> Result<(), StorageError> {
        let mut memory = Self::decode::<memory_domain::Memory>(memory_json)?;
        memory
            .transition_lifecycle(MemoryLifecycle::Forgotten)
            .map_err(|_| StorageError::InvalidSchema)?;
        let updated = Self::encode(&memory)?;

        connection
            .execute(
                "UPDATE memories SET memory_json = ?1 WHERE memory_id = ?2",
                params![updated, memory_id.as_str()],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(())
    }

    /// The T1 artifact purge on the caller's transaction: logical index erasure
    /// plus payload tombstone. Physical reclaim (checkpoint/VACUUM) stays in T2.
    fn purge_artifacts_in_tx(
        tx: &mut ActiveWriteTx<'_>,
        memory_id: &OpaqueId,
    ) -> Result<(), StorageError> {
        crate::fts5::erase_and_reindex_in_tx(
            tx,
            &SqliteDAuthority,
            std::slice::from_ref(memory_id),
        )?;
        Self::tombstone_payload_in_tx(tx.connection(), memory_id, None)
    }

    /// Durable T1 cleanup debt: the only thing T2 consumes. The sequence never
    /// regresses, and a task already `done` stays `done` unless a newer fence
    /// re-opens it.
    pub(crate) fn enqueue_cleanup_task_in_tx(
        connection: &Connection,
        memory_id: &str,
        sequence: i64,
    ) -> Result<(), StorageError> {
        connection
            .execute(
                "INSERT INTO forget_cleanup_tasks (memory_id, fence_sequence, requested_at, state)
                 VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%fZ','now'), 'pending')
                 ON CONFLICT(memory_id) DO UPDATE SET
                     fence_sequence = MAX(forget_cleanup_tasks.fence_sequence, excluded.fence_sequence),
                     requested_at = excluded.requested_at,
                     state = CASE
                         WHEN excluded.fence_sequence > forget_cleanup_tasks.fence_sequence THEN 'pending'
                         WHEN forget_cleanup_tasks.state = 'done' THEN 'done'
                         ELSE 'pending'
                     END",
                params![memory_id, sequence],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(())
    }

    /// Completes only the cleanup debt for the fence generation T2 processed.
    /// Repeating completion for that generation is idempotent; a newer T1
    /// generation must remain pending if it races with T2.
    fn complete_cleanup_task(
        connection: &Connection,
        memory_id: &str,
        fence_sequence: i64,
    ) -> Result<bool, StorageError> {
        let changed = connection
            .execute(
                "UPDATE forget_cleanup_tasks
                 SET state = 'done'
                 WHERE memory_id = ?1
                   AND fence_sequence = ?2",
                params![memory_id, fence_sequence],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(changed == 1)
    }

    /// Strips payload from the storage projection so nothing readable is left
    /// behind. Rows and foreign keys stay intact; only content goes.
    ///
    /// Runs on the caller's transaction connection — never a second connection.
    /// `version_id: None` tombstones every version of the memory.
    pub(crate) fn tombstone_payload_in_tx(
        connection: &Connection,
        memory_id: &OpaqueId,
        version_id: Option<&OpaqueId>,
    ) -> Result<(), StorageError> {
        let version = version_id.map(OpaqueId::as_str);

        let versions: Vec<(String, String)> = {
            let mut stmt = connection
                .prepare(
                    "SELECT version_id, version_json FROM versions
                     WHERE memory_id = ?1 AND (?2 IS NULL OR version_id = ?2)",
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;

            let rows = stmt
                .query_map(params![memory_id.as_str(), version], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| StorageError::TransactionUnavailable)?;

            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|_| StorageError::TransactionUnavailable)?
        };

        for (version_id, version_json) in versions {
            let mut version = Self::decode::<MemoryVersion>(&version_json)?;
            version.claims.clear();
            version.entity_refs.clear();
            version.relation_refs.clear();
            version.source_refs.clear();
            version.provenance_refs.clear();
            version.change_reason = "[tombstoned]".to_owned();
            let tombstoned = Self::encode(&version)?;

            connection
                .execute(
                    "UPDATE versions SET version_json = ?1 WHERE version_id = ?2",
                    params![tombstoned, version_id],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
        }

        Self::invalidate_vector_index(connection, memory_id.as_str(), version)?;

        Ok(())
    }

    /// Opens its own transaction for callers that have none (T2).
    fn tombstone_payload(&mut self, memory_id: &OpaqueId) -> Result<(), StorageError> {
        let tx = self.begin_write()?;
        Self::tombstone_payload_in_tx(tx.connection(), memory_id, None)?;
        tx.commit()
    }

    /// Version-level T2 physical erasure: verifies the version fence exists,
    /// enforces FTS5 secure-delete + PRAGMA secure_delete, tombstones only the
    /// target version (preserving sibling versions and their vectors), reclaims
    /// WAL/freelist pages, and verifies zero canary byte hits.
    pub fn forget_version_t2(
        &mut self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        canary: &[u8],
    ) -> Result<ForgetT2Outcome, StorageError> {
        self.require_not_restore_fenced()?;
        if canary.is_empty() {
            return Err(StorageError::InvalidSchema);
        }
        let fence_sequence: i64 = self
            .connection
            .query_row(
                "SELECT d_fence_generation
                 FROM authoritative_canonical_fences
                 WHERE target_kind = 'Version' AND target_id = ?1",
                params![version_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .ok_or(StorageError::InvalidReference)?;

        self.connection
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(|_| StorageError::TransactionUnavailable)?;
        self.connection
            .execute(
                "INSERT INTO memories_fts(memories_fts, rank) VALUES('secure-delete', 1)",
                [],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        {
            let tx = self.begin_write()?;
            crate::fts5::erase_documents_in_tx(tx.connection(), memory_id, Some(version_id))?;
            Self::tombstone_payload_in_tx(tx.connection(), memory_id, Some(version_id))?;
            tx.commit()?;
        }

        let (busy1, _, _) = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if busy1 != 0 {
            return Err(StorageError::WalCheckpointBusy { busy: busy1 });
        }

        self.connection
            .execute_batch("VACUUM;")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let (busy2, wal_log_frames, checkpointed_frames) = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if busy2 != 0 {
            return Err(StorageError::WalCheckpointBusy { busy: busy2 });
        }

        let canary_hits = self.canary_hits(canary)?;
        Ok(ForgetT2Outcome {
            fence_sequence,
            erased_documents: 1,
            wal_log_frames,
            checkpointed_frames,
            canary_hits,
            cleanup_state: if canary_hits == 0 { "done" } else { "pending" },
        })
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn escape_like(term: &str) -> String {
    let mut escaped = String::with_capacity(term.len());
    for ch in term.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }

    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cleanup_connection() -> Connection {
        let connection = Connection::open_in_memory().expect("open in-memory database");
        SqliteMemoryStorage::init_forget_cleanup_schema(&connection)
            .expect("initialize cleanup schema");
        connection
    }

    fn cleanup_task(connection: &Connection, memory_id: &str) -> (i64, String) {
        connection
            .query_row(
                "SELECT fence_sequence, state
                 FROM forget_cleanup_tasks
                 WHERE memory_id = ?1",
                params![memory_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read cleanup task")
    }

    #[test]
    fn newer_fence_sequence_reopens_completed_cleanup_task_and_same_sequence_stays_done() {
        let connection = cleanup_connection();
        let memory_id = "memory-cleanup-reopen";

        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 7)
            .expect("enqueue initial cleanup task");
        assert!(
            SqliteMemoryStorage::complete_cleanup_task(&connection, memory_id, 7)
                .expect("complete initial cleanup task")
        );
        assert_eq!(cleanup_task(&connection, memory_id), (7, "done".into()));

        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 7)
            .expect("re-enqueue same sequence");
        assert_eq!(cleanup_task(&connection, memory_id), (7, "done".into()));
        assert!(
            SqliteMemoryStorage::complete_cleanup_task(&connection, memory_id, 7)
                .expect("repeat completion for the same generation"),
            "same-generation completion must be idempotent"
        );

        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 6)
            .expect("re-enqueue older sequence");
        assert_eq!(cleanup_task(&connection, memory_id), (7, "done".into()));

        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 8)
            .expect("enqueue newer fence sequence");
        assert_eq!(cleanup_task(&connection, memory_id), (8, "pending".into()));
    }

    #[test]
    fn stale_t2_completion_does_not_mark_newer_fence_task_done() {
        let connection = cleanup_connection();
        let memory_id = "memory-cleanup-stale-t2";

        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 11)
            .expect("enqueue initial cleanup task");

        // A newer T1 commits while the older T2 is doing physical reclaim.
        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, memory_id, 12)
            .expect("enqueue newer fence task");

        assert!(
            !SqliteMemoryStorage::complete_cleanup_task(&connection, memory_id, 11)
                .expect("attempt stale T2 completion"),
            "a stale T2 must not complete a newer fence task"
        );
        assert_eq!(cleanup_task(&connection, memory_id), (12, "pending".into()));

        assert!(
            SqliteMemoryStorage::complete_cleanup_task(&connection, memory_id, 12)
                .expect("complete current fence task")
        );
        assert_eq!(cleanup_task(&connection, memory_id), (12, "done".into()));
    }
    #[test]
    fn db_clock_is_used_by_enqueue_cleanup_task() {
        let connection = cleanup_connection();
        connection
            .execute_batch(
                "CREATE TRIGGER db_clock_guard BEFORE INSERT ON forget_cleanup_tasks
             WHEN NEW.requested_at IS NOT strftime('%Y-%m-%dT%H:%M:%fZ','now')
             BEGIN SELECT RAISE(ABORT, 'DB clock mismatch'); END;",
            )
            .expect("install DB-clock trigger");
        SqliteMemoryStorage::enqueue_cleanup_task_in_tx(&connection, "db-clock-memory", 7)
            .expect("enqueue cleanup task");
        let value: String = connection
            .query_row(
                "SELECT requested_at FROM forget_cleanup_tasks WHERE memory_id='db-clock-memory'",
                [],
                |r| r.get(0),
            )
            .expect("read requested_at");
        let b = value.as_bytes();
        assert!(
            value.len() == 24
                && value[..4].parse::<u32>().is_ok_and(|y| y >= 2000)
                && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23]
                    .iter()
                    .all(|r| b[r.clone()].iter().all(u8::is_ascii_digit))
                && b[4] == b'-'
                && b[7] == b'-'
                && b[10] == b'T'
                && b[13] == b':'
                && b[16] == b':'
                && b[19] == b'.'
                && b[23] == b'Z',
            "requested_at is not YYYY-MM-DDTHH:MM:SS.sssZ: {value}"
        );
    }
}
