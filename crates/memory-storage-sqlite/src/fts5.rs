use crate::authoritative_fence::CanonicalFenceTargetKind;
use crate::authority::{DAuthorityPort, SqliteDAuthority};
use crate::uow::{ActiveWriteTx, SqliteUnitOfWork};
use crate::SqliteMemoryStorage;
use memory_domain::{
    CanonicalCommitCursor, ForgetFenceCursor, LifecycleEventCursor, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, PermissionEpoch, ScopeRef,
};
use memory_storage::{IndexAuthoritySnapshot, StorageError};
pub use memory_storage::{IndexPartitionKind, IndexWatermark};
use rusqlite::{params, Connection, OptionalExtension};

const FTS_SCHEMA_VERSION: &str = "2";
const DEFAULT_FTS5_PARTITION: &str = "default";
const MAX_FTS5_QUERY_BYTES: usize = 4096;

/// Compiles an untrusted user search string into a safe FTS5 `MATCH` query.
///
/// Every whitespace-delimited token is quoted as a literal FTS5 phrase token
/// with internal double quotes escaped (`""`), neutralizing FTS5 operators
/// (`OR`, `AND`, `NOT`, `NEAR`, column prefixes, `*`, `^`, parentheses).
/// Empty, control-character, or oversized queries fail closed with
/// `StorageError::InvalidQuery`.
pub fn compile_fts5_match_query(raw: &str) -> Result<String, StorageError> {
    if raw.len() > MAX_FTS5_QUERY_BYTES {
        return Err(StorageError::InvalidQuery);
    }
    if raw
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
    {
        return Err(StorageError::InvalidQuery);
    }

    let tokens: Vec<String> = raw
        .split_whitespace()
        .filter(|token| !token.is_empty())
        .map(|token| {
            if let Some(prefix) = token.strip_suffix('*') {
                if !prefix.is_empty() && prefix.chars().any(char::is_alphanumeric) {
                    let escaped = prefix.replace('"', "\"\"");
                    return format!("\"{escaped}\"*");
                }
            }
            let escaped = token.replace('"', "\"\"");
            format!("\"{escaped}\"")
        })
        .collect();

    if tokens.is_empty() {
        return Err(StorageError::InvalidQuery);
    }

    Ok(tokens.join(" "))
}

/// Persisted authority facts accompanying one FTS5 partition watermark.
///
/// This record is deliberately separate from `IndexWatermark`: it represents
/// publisher-supplied authority facts, not the FTS5 index-local generation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Fts5PartitionAuthority {
    pub partition_id: String,
    pub applied_fence_cursor: ForgetFenceCursor,
    pub permission_epoch: PermissionEpoch,
    pub verified_generation: u64,
    pub has_gap: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fts5ConsistencyMode {
    Strict,
    NonStrict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fts5SearchCompleteness {
    Complete,
    Partial,
}

#[derive(Debug, Clone)]
pub struct Fts5SearchRequest {
    pub partition_id: String,
    pub query: String,
    pub limit: usize,
    pub consistency: Fts5ConsistencyMode,
}

#[derive(Debug, Clone)]
pub struct Fts5SearchHit {
    pub memory_id: String,
    pub version_id: String,
    pub content_text: String,
    pub bm25_score: f64,
}

#[derive(Debug, Clone)]
pub struct Fts5SearchResponse {
    pub hits: Vec<Fts5SearchHit>,
    pub completeness: Fts5SearchCompleteness,
}

impl SqliteMemoryStorage {
    pub fn init_fts5_schema(conn: &Connection) -> Result<(), StorageError> {
        let existing_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master
                 WHERE type = 'table' AND name = 'memories_fts'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some(sql) = existing_sql {
            if !sql.to_ascii_lowercase().contains("content=") {
                // The previous ordinary FTS5 table owns a private content
                // shadow table containing plaintext. Dropping it removes
                // that duplicate. Historical entries cannot be safely
                // migrated into the external-content table here; callers
                // must invoke rebuild_fts5_index after schema initialization.
                conn.execute_batch("DROP TABLE memories_fts;")
                    .map_err(|_| StorageError::TransactionUnavailable)?;
            }
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS fts5_documents (
                 doc_id INTEGER PRIMARY KEY,
                 partition_id TEXT NOT NULL DEFAULT 'default',
                 memory_id TEXT NOT NULL,
                 version_id TEXT NOT NULL,
                 content_text TEXT NOT NULL
             );

             CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts
             USING fts5(
                 content_text,
                 content='fts5_documents',
                 content_rowid='doc_id',
                 tokenize='unicode61'
             );

             CREATE TABLE IF NOT EXISTS fts5_index_watermarks (
                 partition_id TEXT PRIMARY KEY,
                 generation INTEGER NOT NULL,
                 applied_canonical_cursor INTEGER NOT NULL,
                 applied_lifecycle_cursor INTEGER NOT NULL,
                 schema_version TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fts5_partition_authority (
                 partition_id TEXT PRIMARY KEY NOT NULL,
                 applied_fence_cursor INTEGER NOT NULL
                     CHECK (applied_fence_cursor >= 0),
                 permission_epoch INTEGER NOT NULL
                     CHECK (permission_epoch >= 0),
                 verified_generation INTEGER NOT NULL
                     CHECK (verified_generation > 0),
                 has_gap INTEGER NOT NULL
                     CHECK (has_gap IN (0, 1))
             );",
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

        // Enable FTS5 table-level secure-delete using the two-column FTS5
        // command syntax (`(memories_fts, rank) VALUES('secure-delete', 1)`)
        // and verify readback from `memories_fts_config` so deleted tokens
        // never linger in upper b-tree segments across VACUUM.
        conn.execute(
            "INSERT INTO memories_fts(memories_fts, rank) VALUES('secure-delete', 1)",
            [],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;
        let secure_delete: i64 = conn
            .query_row(
                "SELECT v FROM memories_fts_config WHERE k = 'secure-delete'",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if secure_delete != 1 {
            return Err(StorageError::InvalidSchema);
        }

        let has_partition_col: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM pragma_table_info('fts5_documents')
                     WHERE name = 'partition_id'
                 )",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if !has_partition_col {
            conn.execute_batch(
                "ALTER TABLE fts5_documents
                 ADD COLUMN partition_id TEXT NOT NULL DEFAULT 'default';",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        }

        conn.execute_batch(
            "DROP INDEX IF EXISTS fts5_documents_target;
             CREATE UNIQUE INDEX IF NOT EXISTS fts5_documents_partition_target
             ON fts5_documents(partition_id, memory_id, version_id);
             CREATE INDEX IF NOT EXISTS fts5_documents_partition_idx
             ON fts5_documents(partition_id);",
        )
        .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn upsert_fts5_entry(
        &mut self,
        memory_id: &str,
        version_id: &str,
        content_text: &str,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        self.upsert_fts5_entry_for_partition(
            DEFAULT_FTS5_PARTITION,
            memory_id,
            version_id,
            content_text,
            scope,
        )
    }

    pub fn upsert_fts5_entry_for_partition(
        &mut self,
        partition_id: &str,
        memory_id: &str,
        version_id: &str,
        content_text: &str,
        scope: &[ScopeRef],
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        // Transitional shim: opens the unit of work, delegates the write, and
        // owns the single commit. The adapter body below never commits.
        let authority = SqliteDAuthority;
        let mut tx = SqliteUnitOfWork::begin(&mut self.connection)?;
        upsert_fts5_entry_for_partition_in_tx(
            &mut tx,
            &authority,
            partition_id,
            memory_id,
            version_id,
            content_text,
            scope,
        )?;
        tx.commit()
    }

    pub fn advance_fts5_watermark(
        &mut self,
        watermark: &IndexWatermark,
    ) -> Result<(), StorageError> {
        self.advance_fts5_watermark_with_authority(watermark, None)
    }

    /// Advance the FTS5-local watermark and optionally publish its accompanying
    /// trusted authority facts in the same write transaction.
    ///
    /// Passing `None` explicitly revokes any previously published authority row.
    pub fn advance_fts5_watermark_with_authority(
        &mut self,
        watermark: &IndexWatermark,
        authority: Option<&IndexAuthoritySnapshot>,
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        let mut tx = SqliteUnitOfWork::begin(&mut self.connection)?;
        advance_fts5_watermark_with_authority_in_tx(&mut tx, watermark, authority)?;
        tx.commit()
    }

    pub fn fts5_watermark(
        &self,
        partition_id: &str,
    ) -> Result<Option<IndexWatermark>, StorageError> {
        read_fts5_watermark(&self.connection, partition_id)
    }

    /// Read the persisted authority facts for an FTS5 partition.
    ///
    /// `Ok(None)` means that no authority row has been published. It is not
    /// converted into an authority failure or a fabricated zero-valued record.
    pub fn fts5_partition_authority(
        &self,
        partition_id: &str,
    ) -> Result<Option<Fts5PartitionAuthority>, StorageError> {
        read_fts5_partition_authority(&self.connection, partition_id)
    }

    pub fn rebuild_fts5_index(
        &mut self,
        partition_id: &str,
        canonical_cursor: i64,
        lifecycle_cursor: i64,
    ) -> Result<(), StorageError> {
        self.rebuild_fts5_index_with_authority(
            partition_id,
            canonical_cursor,
            lifecycle_cursor,
            None,
        )
    }

    /// Rebuild the FTS5 index and publish the index-local watermark together
    /// with optional trusted authority facts in one transaction.
    pub fn rebuild_fts5_index_with_authority(
        &mut self,
        partition_id: &str,
        canonical_cursor: i64,
        lifecycle_cursor: i64,
        authority_snapshot: Option<&IndexAuthoritySnapshot>,
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        let authority = SqliteDAuthority;
        let mut tx = SqliteUnitOfWork::begin(&mut self.connection)?;
        rebuild_fts5_index_with_authority_in_tx(
            &mut tx,
            &authority,
            partition_id,
            canonical_cursor,
            lifecycle_cursor,
            authority_snapshot,
        )?;
        tx.commit()
    }

    pub fn erase_and_reindex(&mut self, memory_ids: &[OpaqueId]) -> Result<usize, StorageError> {
        self.require_not_restore_fenced()?;
        let (erased, _, _) = self.erase_and_reindex_with_wal_stats(memory_ids)?;
        Ok(erased)
    }

    pub(crate) fn erase_and_reindex_with_wal_stats(
        &mut self,
        memory_ids: &[OpaqueId],
    ) -> Result<(usize, i64, i64), StorageError> {
        // T2 requires overwritten content to be zeroed, not merely unlinked.
        self.connection
            .execute_batch("PRAGMA secure_delete = ON;")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let authority = SqliteDAuthority;
        let mut tx = SqliteUnitOfWork::begin(&mut self.connection)?;
        let erased = erase_and_reindex_in_tx(&mut tx, &authority, memory_ids)?;
        tx.commit()?;

        // T2 maintenance only: VACUUM and WAL checkpoint never run inside the
        // T1 transaction.
        checkpoint_truncate(&self.connection)?;

        self.connection
            .execute_batch("VACUUM")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let (wal_log_frames, checkpointed_frames) = checkpoint_truncate(&self.connection)?;

        Ok((erased, wal_log_frames, checkpointed_frames))
    }

    pub fn fts5_indexed_match_count(&self, query: &str) -> Result<usize, StorageError> {
        self.require_not_restore_fenced()?;
        let compiled_query = compile_fts5_match_query(query)?;
        self.connection
            .query_row(
                "SELECT COUNT(*) FROM memories_fts
                 WHERE memories_fts MATCH ?1",
                params![compiled_query],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count.max(0) as usize)
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn search_fts5(
        &self,
        request: &Fts5SearchRequest,
        scope: &[ScopeRef],
    ) -> Result<Fts5SearchResponse, StorageError> {
        self.require_not_restore_fenced()?;
        Self::validate_scope_set(scope)?;
        if request.partition_id.trim().is_empty() {
            return Err(StorageError::InvalidQuery);
        }
        let compiled_query = compile_fts5_match_query(&request.query)?;

        // D Authority, not the local Storage Fence projection, decides whether
        // a candidate is still visible.
        let authority = SqliteDAuthority;

        let watermark = self.fts5_watermark(&request.partition_id)?;
        let partition_authority = self.fts5_partition_authority(&request.partition_id)?;
        let authority_watermarks = Self::read_watermarks(&self.connection)?;

        // The authoritative canonical commit cursor is read from
        // authoritative_canonical_fences; it is not interchangeable with
        // Forget Fence generations or other cursor/epoch namespaces.
        let authoritative_cursor =
            i64::try_from(authority.read_canonical_commit_cursor(&self.connection)?)
                .map_err(|_| StorageError::TransactionUnavailable)?;

        let stale = match watermark.as_ref() {
            Some(watermark) => {
                // A value that no longer fits i64 is necessarily ahead of any
                // stored cursor, so it cannot be stale on the cursor axis.
                let applied = i64::try_from(watermark.applied_through.value()).unwrap_or(i64::MAX);
                watermark.schema_version.as_deref() != Some(FTS_SCHEMA_VERSION)
                    || applied < authoritative_cursor
            }
            None => true,
        };

        if request.consistency == Fts5ConsistencyMode::Strict {
            if stale {
                return Err(StorageError::StaleVersion);
            }
            let Some(auth) = partition_authority.as_ref() else {
                return Err(StorageError::StaleVersion);
            };
            if auth.has_gap
                || auth.verified_generation == 0
                || auth.applied_fence_cursor.value() < authority_watermarks.max_d_fence_generation
            {
                return Err(StorageError::StaleVersion);
            }
        }

        let limit = request.limit.clamp(1, 1000);

        let requested_scopes_json = Self::encode(&scope.to_vec())?;

        let mut stmt = self
            .connection
            .prepare(
                "SELECT d.memory_id, d.version_id, f.content_text,
                        m.memory_json, m.scope_json, bm25(memories_fts) AS rank
                 FROM memories_fts f
                 JOIN fts5_documents d ON d.doc_id = f.rowid
                 JOIN memories m ON m.memory_id = d.memory_id
                 WHERE memories_fts MATCH ?1
                   AND (
                       d.partition_id = ?3
                       OR (
                           d.partition_id = 'default'
                           AND NOT EXISTS (
                               SELECT 1
                               FROM fts5_documents d2
                               WHERE d2.partition_id = ?3
                                 AND d2.memory_id = d.memory_id
                                 AND d2.version_id = d.version_id
                           )
                       )
                   )

                   AND EXISTS (
                       SELECT 1
                       FROM json_each(m.scope_json) AS stored_scope
                       JOIN json_each(?2) AS requested_scope
                         ON json_extract(stored_scope.value, '$.scope_id')
                              = json_extract(requested_scope.value, '$.scope_id')
                        AND json_extract(stored_scope.value, '$.scope_kind')
                              = json_extract(requested_scope.value, '$.scope_kind')
                        AND json_extract(stored_scope.value, '$.namespace_key')
                              = json_extract(requested_scope.value, '$.namespace_key')
                   )

                   AND COALESCE(
                       json_extract(m.memory_json, '$.lifecycle_state'),
                       ''
                   ) <> 'Forgotten'

                   AND NOT EXISTS (
                       SELECT 1
                       FROM canonical_forget_fences cf
                       WHERE (cf.target_kind = 'Memory'
                              AND cf.target_id = d.memory_id)
                          OR (cf.target_kind = 'Version'
                              AND cf.target_id = d.version_id)
                   )

                   AND NOT EXISTS (
                       SELECT 1
                       FROM authoritative_canonical_fences af
                       WHERE (af.target_kind = 'Memory'
                              AND af.target_id = d.memory_id)
                          OR (af.target_kind = 'Version'
                              AND af.target_id = d.version_id)
                   )

                 ORDER BY rank ASC, d.memory_id ASC
                 LIMIT ?4",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = stmt
            .query_map(
                params![
                    compiled_query,
                    requested_scopes_json,
                    request.partition_id,
                    limit as i64
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, f64>(5)?,
                    ))
                },
            )
            .map_err(|_| StorageError::InvalidQuery)?;

        let mut hits = Vec::new();

        for row in rows {
            let (memory_id, version_id, content_text, memory_json, scope_json, bm25_score) =
                row.map_err(|_| StorageError::TransactionUnavailable)?;

            let memory: Memory = Self::decode(&memory_json)?;

            if memory.lifecycle_state() == MemoryLifecycle::Forgotten
                || authority.is_fenced(
                    &self.connection,
                    CanonicalFenceTargetKind::Memory,
                    &memory_id,
                )?
                || authority.is_fenced(
                    &self.connection,
                    CanonicalFenceTargetKind::Version,
                    &version_id,
                )?
            {
                continue;
            }

            if Self::scope_allowed(&scope_json, scope).is_err() {
                continue;
            }

            hits.push(Fts5SearchHit {
                memory_id,
                version_id,
                content_text,
                bm25_score,
            });
        }

        Ok(Fts5SearchResponse {
            hits,
            completeness: if stale {
                Fts5SearchCompleteness::Partial
            } else {
                Fts5SearchCompleteness::Complete
            },
        })
    }
}

fn deny_if_d_fenced(
    authority: &dyn DAuthorityPort,
    connection: &Connection,
    target_kind: CanonicalFenceTargetKind,
    target_id: &str,
) -> Result<(), StorageError> {
    if authority.is_fenced(connection, target_kind, target_id)? {
        return Err(StorageError::Forgotten);
    }
    Ok(())
}

fn validate_watermark(watermark: &IndexWatermark) -> Result<(), StorageError> {
    if watermark.schema_version.as_deref() != Some(FTS_SCHEMA_VERSION)
        || watermark.applied_lifecycle_cursor.is_none()
    {
        return Err(StorageError::InvalidSchema);
    }
    Ok(())
}

/// Read the persisted FTS5 partition authority row.
///
/// SQLite's dynamic typing means that declared INTEGER affinity alone is not
/// sufficient validation. Check `typeof()` before parsing the stored value.
/// A row with malformed values is InvalidSchema; an absent row is Ok(None).
#[allow(clippy::type_complexity)]
fn read_fts5_partition_authority(
    connection: &Connection,
    partition_id: &str,
) -> Result<Option<Fts5PartitionAuthority>, StorageError> {
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )> = connection
        .query_row(
            "SELECT
                    partition_id,
                    typeof(applied_fence_cursor),
                    CAST(applied_fence_cursor AS TEXT),
                    typeof(permission_epoch),
                    CAST(permission_epoch AS TEXT),
                    typeof(verified_generation),
                    CAST(verified_generation AS TEXT),
                    typeof(has_gap),
                    CAST(has_gap AS TEXT)
                 FROM fts5_partition_authority
                 WHERE partition_id = ?1",
            params![partition_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?;

    let Some((
        stored_partition_id,
        fence_type,
        fence_text,
        epoch_type,
        epoch_text,
        generation_type,
        generation_text,
        gap_type,
        gap_text,
    )) = row
    else {
        return Ok(None);
    };

    fn integer(type_name: &str, value: &str) -> Result<i64, StorageError> {
        if type_name != "integer" {
            return Err(StorageError::InvalidSchema);
        }
        value
            .parse::<i64>()
            .map_err(|_| StorageError::InvalidSchema)
    }

    let fence = integer(&fence_type, &fence_text)?;
    let epoch = integer(&epoch_type, &epoch_text)?;
    let generation = integer(&generation_type, &generation_text)?;
    let gap = integer(&gap_type, &gap_text)?;

    let fence = u64::try_from(fence).map_err(|_| StorageError::InvalidSchema)?;
    let epoch = u64::try_from(epoch).map_err(|_| StorageError::InvalidSchema)?;
    let generation = u64::try_from(generation).map_err(|_| StorageError::InvalidSchema)?;

    if generation == 0 || (gap != 0 && gap != 1) {
        return Err(StorageError::InvalidSchema);
    }

    Ok(Some(Fts5PartitionAuthority {
        partition_id: stored_partition_id,
        applied_fence_cursor: ForgetFenceCursor::new(fence),
        permission_epoch: PermissionEpoch::new(epoch),
        verified_generation: generation,
        has_gap: gap == 1,
    }))
}

fn read_fts5_watermark(
    connection: &Connection,
    partition_id: &str,
) -> Result<Option<IndexWatermark>, StorageError> {
    let row: Option<(String, i64, i64, i64, String)> = connection
        .query_row(
            "SELECT partition_id, generation,
                    applied_canonical_cursor, applied_lifecycle_cursor,
                    schema_version
             FROM fts5_index_watermarks WHERE partition_id = ?1",
            params![partition_id],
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

    let Some((partition_id, generation, canonical, lifecycle, schema_version)) = row else {
        return Ok(None);
    };

    // Negative columns mean a corrupt watermark, not a wrapped cursor.
    let generation = u64::try_from(generation).map_err(|_| StorageError::InvalidSchema)?;
    let canonical = u64::try_from(canonical).map_err(|_| StorageError::InvalidSchema)?;
    let lifecycle = u64::try_from(lifecycle).map_err(|_| StorageError::InvalidSchema)?;

    Ok(Some(IndexWatermark {
        partition_id,
        partition_kind: IndexPartitionKind::Fts5,
        applied_through: CanonicalCommitCursor::new(canonical),
        applied_fence_cursor: None,
        permission_epoch: None,
        applied_lifecycle_cursor: Some(LifecycleEventCursor::new(lifecycle)),
        index_generation: generation,
        schema_version: Some(schema_version),
        has_gap: false,
    }))
}

/// FTS5 upsert inside the caller's single `ActiveWriteTx`.
///
/// The D Authority verdict comes from `authority`, never from the local
/// `canonical_forget_fences` projection.
pub fn upsert_fts5_entry_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    authority: &dyn DAuthorityPort,
    memory_id: &str,
    version_id: &str,
    content_text: &str,
    scope: &[ScopeRef],
) -> Result<(), StorageError> {
    upsert_fts5_entry_for_partition_in_tx(
        tx,
        authority,
        DEFAULT_FTS5_PARTITION,
        memory_id,
        version_id,
        content_text,
        scope,
    )
}

pub fn upsert_fts5_entry_for_partition_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    authority: &dyn DAuthorityPort,
    partition_id: &str,
    memory_id: &str,
    version_id: &str,
    content_text: &str,
    scope: &[ScopeRef],
) -> Result<(), StorageError> {
    SqliteMemoryStorage::require_not_restore_fenced_conn(tx.connection())?;
    SqliteMemoryStorage::validate_scope_set(scope)?;
    if partition_id.trim().is_empty() {
        return Err(StorageError::InvalidQuery);
    }

    let connection = tx.connection();

    deny_if_d_fenced(
        authority,
        connection,
        CanonicalFenceTargetKind::Memory,
        memory_id,
    )?;
    deny_if_d_fenced(
        authority,
        connection,
        CanonicalFenceTargetKind::Version,
        version_id,
    )?;

    let memory_json: String = connection
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = ?1",
            params![memory_id],
            |row| row.get(0),
        )
        .map_err(|_| StorageError::NotFoundOrNotVisible)?;

    let memory: Memory = SqliteMemoryStorage::decode(&memory_json)?;

    if memory.lifecycle_state() == MemoryLifecycle::Forgotten {
        return Err(StorageError::Forgotten);
    }

    SqliteMemoryStorage::scope_allowed(&SqliteMemoryStorage::encode(&memory.scope_refs)?, scope)?;

    let old: Option<(i64, String)> = connection
        .query_row(
            "SELECT doc_id, content_text
             FROM fts5_documents
             WHERE partition_id = ?1 AND memory_id = ?2 AND version_id = ?3",
            params![partition_id, memory_id, version_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?;

    match old {
        Some((doc_id, old_text)) => {
            if old_text != content_text {
                connection
                    .execute(
                        "INSERT INTO memories_fts(memories_fts, rowid, content_text)
                         VALUES ('delete', ?1, ?2)",
                        params![doc_id, old_text],
                    )
                    .map_err(|_| StorageError::TransactionUnavailable)?;

                connection
                    .execute(
                        "UPDATE fts5_documents
                         SET content_text = ?1
                         WHERE doc_id = ?2",
                        params![content_text, doc_id],
                    )
                    .map_err(|_| StorageError::TransactionUnavailable)?;

                connection
                    .execute(
                        "INSERT INTO memories_fts(rowid, content_text)
                         VALUES (?1, ?2)",
                        params![doc_id, content_text],
                    )
                    .map_err(|_| StorageError::TransactionUnavailable)?;
            }
        }
        None => {
            connection
                .execute(
                    "INSERT INTO fts5_documents
                     (partition_id, memory_id, version_id, content_text)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![partition_id, memory_id, version_id, content_text],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;

            let doc_id = connection.last_insert_rowid();

            connection
                .execute(
                    "INSERT INTO memories_fts(rowid, content_text)
                     VALUES (?1, ?2)",
                    params![doc_id, content_text],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
        }
    }

    Ok(())
}

/// Watermark advance inside the caller's single `ActiveWriteTx`.
/// Watermark advance inside the caller's single `ActiveWriteTx`.
///
/// The compatibility entry point does not publish authority. In particular,
/// it removes any old companion row instead of leaving stale authority behind.
pub fn advance_fts5_watermark_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    watermark: &IndexWatermark,
) -> Result<(), StorageError> {
    advance_fts5_watermark_with_authority_in_tx(tx, watermark, None)
}

/// Advance the index-local watermark and its optional authority record.
///
/// Both writes use the caller's transaction. Any failure is returned to the
/// transaction owner, which must not commit the failed unit of work.
pub fn advance_fts5_watermark_with_authority_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    watermark: &IndexWatermark,
    authority: Option<&IndexAuthoritySnapshot>,
) -> Result<(), StorageError> {
    SqliteMemoryStorage::require_not_restore_fenced_conn(tx.connection())?;
    validate_watermark(watermark)?;

    let generation =
        i64::try_from(watermark.index_generation).map_err(|_| StorageError::InvalidSchema)?;
    let canonical = i64::try_from(watermark.applied_through.value())
        .map_err(|_| StorageError::InvalidSchema)?;
    let lifecycle = i64::try_from(
        watermark
            .applied_lifecycle_cursor
            .ok_or(StorageError::InvalidSchema)?
            .value(),
    )
    .map_err(|_| StorageError::InvalidSchema)?;
    let schema_version = watermark
        .schema_version
        .as_deref()
        .ok_or(StorageError::InvalidSchema)?;

    let connection = tx.connection();

    let old: Option<(i64, i64, i64)> = connection
        .query_row(
            "SELECT generation, applied_canonical_cursor,
                    applied_lifecycle_cursor
             FROM fts5_index_watermarks WHERE partition_id = ?1",
            params![watermark.partition_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| StorageError::TransactionUnavailable)?;

    if let Some((old_generation, old_canonical, old_lifecycle)) = old {
        if generation < old_generation || canonical < old_canonical || lifecycle < old_lifecycle {
            return Err(StorageError::StaleVersion);
        }
    }

    connection
        .execute(
            "INSERT INTO fts5_index_watermarks
             (partition_id, generation, applied_canonical_cursor,
              applied_lifecycle_cursor, schema_version)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(partition_id) DO UPDATE SET
               generation = excluded.generation,
               applied_canonical_cursor = excluded.applied_canonical_cursor,
               applied_lifecycle_cursor = excluded.applied_lifecycle_cursor,
               schema_version = excluded.schema_version",
            params![
                watermark.partition_id,
                generation,
                canonical,
                lifecycle,
                schema_version
            ],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

    match authority {
        Some(snapshot) => {
            if snapshot.verified_generation == 0 {
                return Err(StorageError::InvalidSchema);
            }

            let fence = i64::try_from(snapshot.applied_fence_cursor.value())
                .map_err(|_| StorageError::InvalidSchema)?;
            let epoch = i64::try_from(snapshot.permission_epoch.value())
                .map_err(|_| StorageError::InvalidSchema)?;
            let verified_generation = i64::try_from(snapshot.verified_generation)
                .map_err(|_| StorageError::InvalidSchema)?;
            let has_gap = i64::from(snapshot.has_gap);

            connection
                .execute(
                    "INSERT INTO fts5_partition_authority
                     (partition_id, applied_fence_cursor, permission_epoch,
                      verified_generation, has_gap)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(partition_id) DO UPDATE SET
                       applied_fence_cursor = excluded.applied_fence_cursor,
                       permission_epoch = excluded.permission_epoch,
                       verified_generation = excluded.verified_generation,
                       has_gap = excluded.has_gap",
                    params![
                        watermark.partition_id,
                        fence,
                        epoch,
                        verified_generation,
                        has_gap
                    ],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
        }
        None => {
            connection
                .execute(
                    "DELETE FROM fts5_partition_authority WHERE partition_id = ?1",
                    params![watermark.partition_id],
                )
                .map_err(|_| StorageError::TransactionUnavailable)?;
        }
    }

    Ok(())
}

/// Full rebuild plus watermark advance inside the caller's single
/// `ActiveWriteTx`.
/// Full rebuild plus watermark advance inside the caller's single
/// `ActiveWriteTx`.
///
/// This compatibility entry point does not publish authority facts.
pub fn rebuild_fts5_index_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    authority: &dyn DAuthorityPort,
    partition_id: &str,
    canonical_cursor: i64,
    lifecycle_cursor: i64,
) -> Result<(), StorageError> {
    rebuild_fts5_index_with_authority_in_tx(
        tx,
        authority,
        partition_id,
        canonical_cursor,
        lifecycle_cursor,
        None,
    )
}

/// Full rebuild plus index-local watermark and optional authority publication
/// inside the caller's single `ActiveWriteTx`.
pub fn rebuild_fts5_index_with_authority_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    authority: &dyn DAuthorityPort,
    partition_id: &str,
    canonical_cursor: i64,
    lifecycle_cursor: i64,
    authority_snapshot: Option<&IndexAuthoritySnapshot>,
) -> Result<(), StorageError> {
    SqliteMemoryStorage::require_not_restore_fenced_conn(tx.connection())?;
    if canonical_cursor < 0 || lifecycle_cursor < 0 {
        return Err(StorageError::InvalidSchema);
    }
    if partition_id.trim().is_empty() {
        return Err(StorageError::InvalidQuery);
    }

    let connection = tx.connection();

    connection
        .execute(
            "DELETE FROM fts5_documents WHERE partition_id = ?1",
            params![partition_id],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

    let mut entries = Vec::new();

    {
        let mut stmt = connection
            .prepare("SELECT memory_id, scope_json, memory_json FROM memories")
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;

        for row in rows {
            let (id, scope_json, memory_json) =
                row.map_err(|_| StorageError::TransactionUnavailable)?;

            let memory: Memory = SqliteMemoryStorage::decode(&memory_json)?;

            if memory.lifecycle_state() == MemoryLifecycle::Forgotten
                || authority.is_fenced(connection, CanonicalFenceTargetKind::Memory, &id)?
            {
                continue;
            }

            let version_id = match memory.current_version_id.as_ref() {
                Some(id) => id.as_str().to_owned(),
                None => continue,
            };

            if authority.is_fenced(connection, CanonicalFenceTargetKind::Version, &version_id)? {
                continue;
            }

            let version_json: Option<String> = connection
                .query_row(
                    "SELECT version_json FROM versions
                     WHERE memory_id = ?1 AND version_id = ?2",
                    params![id, version_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| StorageError::TransactionUnavailable)?;

            if let Some(json) = version_json {
                let version: MemoryVersion = SqliteMemoryStorage::decode(&json)?;
                let content = serde_json::to_string(&version.claims)
                    .map_err(|_| StorageError::InvalidSchema)?;

                entries.push((id, version_id, content));
            }

            let _ = scope_json;
        }
    }

    for (memory_id, version_id, content_text) in entries {
        connection
            .execute(
                "INSERT INTO fts5_documents
                 (partition_id, memory_id, version_id, content_text)
                 VALUES (?1, ?2, ?3, ?4)",
                params![partition_id, memory_id, version_id, content_text],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
    }

    connection
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES ('rebuild')",
            [],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

    let generation = read_fts5_watermark(connection, partition_id)?
        .map(|watermark| watermark.index_generation.saturating_add(1))
        .unwrap_or(1);

    advance_fts5_watermark_with_authority_in_tx(
        tx,
        &IndexWatermark {
            partition_id: partition_id.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(
                u64::try_from(canonical_cursor).map_err(|_| StorageError::InvalidSchema)?,
            ),
            applied_fence_cursor: None,
            permission_epoch: None,
            applied_lifecycle_cursor: Some(LifecycleEventCursor::new(
                u64::try_from(lifecycle_cursor).map_err(|_| StorageError::InvalidSchema)?,
            )),
            index_generation: generation,
            schema_version: Some(FTS_SCHEMA_VERSION.to_owned()),
            has_gap: false,
        },
        authority_snapshot,
    )
}

/// `wal_checkpoint(TRUNCATE)` reports contention as a busy *status*, not an SQL
/// error. A caller that claims the WAL was truncated has to look at that status:
/// a stubborn reader leaves `busy = 1` and the reclaim did not occur.
///
/// Do not let SQLite's general-purpose busy timeout turn a retryable checkpoint
/// into a multi-second stall. T2 owns retry/backoff policy, so make this
/// checkpoint attempt non-blocking and restore the connection's prior timeout
/// immediately afterward.
fn checkpoint_truncate(connection: &Connection) -> Result<(i64, i64), StorageError> {
    let previous_timeout_ms: i64 = connection
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(|_| StorageError::TransactionUnavailable)?;

    connection
        .busy_timeout(std::time::Duration::ZERO)
        .map_err(|_| StorageError::TransactionUnavailable)?;

    let checkpoint_result = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|_| StorageError::TransactionUnavailable);

    // Restore even when the checkpoint statement itself failed.
    let restore_result = connection
        .busy_timeout(std::time::Duration::from_millis(
            previous_timeout_ms.max(0) as u64
        ))
        .map_err(|_| StorageError::TransactionUnavailable);

    restore_result?;

    let result = checkpoint_result?;
    crate::forget::validate_wal_checkpoint(result)
}

/// Erase the FTS documents of forgotten or fenced memories inside the
/// caller's single `ActiveWriteTx`. Physical maintenance stays outside.
pub fn erase_and_reindex_in_tx(
    tx: &mut ActiveWriteTx<'_>,
    authority: &dyn DAuthorityPort,
    memory_ids: &[OpaqueId],
) -> Result<usize, StorageError> {
    SqliteMemoryStorage::require_not_restore_fenced_conn(tx.connection())?;
    let connection = tx.connection();
    let mut erased = 0usize;

    for memory_id in memory_ids {
        let id = memory_id.as_str();

        let memory_json: Option<String> = connection
            .query_row(
                "SELECT memory_json FROM memories WHERE memory_id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let forgotten = match memory_json {
            Some(json) => {
                let memory: Memory = SqliteMemoryStorage::decode(&json)?;
                memory.lifecycle_state() == MemoryLifecycle::Forgotten
            }
            None => false,
        };

        let fenced = authority.is_fenced(connection, CanonicalFenceTargetKind::Memory, id)?;

        if !forgotten && !fenced {
            continue;
        }

        erased = erased.saturating_add(erase_documents_in_tx(connection, memory_id, None)?);
    }

    Ok(erased)
}

/// Erase the FTS5 documents of one memory, or of one of its versions, on the
/// caller's transaction connection. `version_id: None` means the whole memory.
///
/// No `optimize` here: segment merging is global physical maintenance and does
/// not belong to a visibility-changing (T1) transaction.
pub(crate) fn erase_documents_in_tx(
    connection: &Connection,
    memory_id: &OpaqueId,
    version_id: Option<&OpaqueId>,
) -> Result<usize, StorageError> {
    let version = version_id.map(OpaqueId::as_str);

    let documents: Vec<(i64, String)> = {
        let mut stmt = connection
            .prepare(
                "SELECT doc_id, content_text
                 FROM fts5_documents
                 WHERE memory_id = ?1 AND (?2 IS NULL OR version_id = ?2)",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = stmt
            .query_map(params![memory_id.as_str(), version], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| StorageError::TransactionUnavailable)?
    };

    for (doc_id, content_text) in &documents {
        connection
            .execute(
                "INSERT INTO memories_fts(memories_fts, rowid, content_text)
                 VALUES ('delete', ?1, ?2)",
                params![doc_id, content_text],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
    }

    connection
        .execute(
            "DELETE FROM fts5_documents
             WHERE memory_id = ?1 AND (?2 IS NULL OR version_id = ?2)",
            params![memory_id.as_str(), version],
        )
        .map_err(|_| StorageError::TransactionUnavailable)?;

    Ok(documents.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authoritative_fence::{AuthoritativeCanonicalFence, CanonicalFenceTargetKind};
    use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
    use memory_storage::MemoryStorage;

    fn storage() -> SqliteMemoryStorage {
        SqliteMemoryStorage::in_memory().expect("in-memory storage")
    }

    fn id(v: &str) -> OpaqueId {
        OpaqueId::new(v).expect("valid id")
    }

    fn scope(s: &str) -> ScopeRef {
        ScopeRef {
            scope_id: id(s),
            scope_kind: ScopeKind::Project,
            namespace_key: format!("ns-{s}"),
        }
    }

    fn watermark(
        partition: &str,
        generation: i64,
        canonical: i64,
        lifecycle: i64,
    ) -> IndexWatermark {
        IndexWatermark {
            partition_id: partition.into(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(canonical as u64),
            applied_fence_cursor: None,
            permission_epoch: None,
            applied_lifecycle_cursor: Some(LifecycleEventCursor::new(lifecycle as u64)),
            index_generation: generation as u64,
            schema_version: Some(FTS_SCHEMA_VERSION.into()),
            has_gap: false,
        }
    }

    fn insert(
        db: &mut SqliteMemoryStorage,
        mem_id: &str,
        content: &str,
        scopes: &[ScopeRef],
    ) -> Result<(), StorageError> {
        let memory = Memory::from_parts_unchecked(
            id(mem_id),
            "note".into(),
            scopes.to_vec(),
            None,
            MemoryLifecycle::Active,
            "standard".into(),
            "normal".into(),
            "2026-12-01T00:00:00Z".into(),
            "2026-12-01T00:00:00Z".into(),
        );
        let _ = db.create_memory(memory, scopes);
        db.upsert_fts5_entry(mem_id, &format!("v-{mem_id}"), content, scopes)
    }

    fn request(
        partition: &str,
        query: &str,
        consistency: Fts5ConsistencyMode,
    ) -> Fts5SearchRequest {
        Fts5SearchRequest {
            partition_id: partition.into(),
            query: query.into(),
            limit: 20,
            consistency,
        }
    }

    fn fence(mem_id: &str, generation: u64, cursor: u64) -> AuthoritativeCanonicalFence {
        AuthoritativeCanonicalFence {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id(mem_id),
            memory_id: id(mem_id),
            d_fence_generation: generation,
            d_commit_cursor: cursor,
            i_permission_epoch: 1,
            reason_digest: "test-reason-digest".into(),
        }
    }

    fn search(
        db: &SqliteMemoryStorage,
        partition: &str,
        query: &str,
        scopes: &[ScopeRef],
        consistency: Fts5ConsistencyMode,
    ) -> Result<Fts5SearchResponse, StorageError> {
        db.search_fts5(&request(partition, query, consistency), scopes)
    }

    #[test]
    fn f_tc_01_empty_index() {
        let db = storage();
        let scope = scope("a");
        let result = search(
            &db,
            "p",
            "anything",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(result.hits.is_empty());
    }

    #[test]
    fn f_tc_02_insert_and_search() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "unique searchable memory",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(
            &db,
            "p",
            "searchable",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(!result.hits.is_empty());
    }

    #[test]
    fn f_tc_03_strict_requires_watermark() {
        let db = storage();
        let scope = scope("a");
        assert!(search(&db, "p", "anything", &[scope], Fts5ConsistencyMode::Strict).is_err());
    }

    #[test]
    fn f_tc_04_non_strict_without_watermark() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "partial searchable content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(
            &db,
            "p",
            "searchable",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert_eq!(result.completeness, Fts5SearchCompleteness::Partial);
    }

    #[test]
    fn f_tc_05_watermark_advances() {
        let mut db = storage();
        db.advance_fts5_watermark(&watermark("p", 1, 10, 5))
            .unwrap();
        let actual = db.fts5_watermark("p").unwrap().unwrap();
        assert_eq!(actual.index_generation, 1);
        assert_eq!(actual.applied_through, CanonicalCommitCursor::new(10));
        assert_eq!(
            actual.applied_lifecycle_cursor,
            Some(LifecycleEventCursor::new(5))
        );
    }

    #[test]
    fn f_tc_06_watermark_generation_anti_rollback() {
        let mut db = storage();
        db.advance_fts5_watermark(&watermark("p", 2, 20, 10))
            .unwrap();
        assert!(db
            .advance_fts5_watermark(&watermark("p", 1, 30, 20))
            .is_err());
        assert_eq!(db.fts5_watermark("p").unwrap().unwrap().index_generation, 2);
    }

    #[test]
    fn f_tc_07_watermark_cursor_anti_rollback() {
        let mut db = storage();
        db.advance_fts5_watermark(&watermark("p", 2, 20, 10))
            .unwrap();
        assert!(db
            .advance_fts5_watermark(&watermark("p", 3, 19, 11))
            .is_err());
    }

    #[test]
    fn f_tc_08_partition_isolation() {
        let mut db = storage();
        db.advance_fts5_watermark(&watermark("a", 1, 10, 5))
            .unwrap();
        assert!(db.fts5_watermark("b").unwrap().is_none());
    }

    #[test]
    fn f_tc_09_rebuild_watermark() {
        let mut db = storage();
        db.rebuild_fts5_index("p", 15, 7).unwrap();
        let watermark = db.fts5_watermark("p").unwrap().unwrap();
        assert_eq!(watermark.applied_through, CanonicalCommitCursor::new(15));
        assert_eq!(
            watermark.applied_lifecycle_cursor,
            Some(LifecycleEventCursor::new(7))
        );
    }

    #[test]
    fn sc_04_scope_isolation() {
        let mut db = storage();
        let a = scope("a");
        let b = scope("b");
        insert(&mut db, "m1", "isolated secret", &[a]).unwrap();
        let result = search(&db, "p", "isolated", &[b], Fts5ConsistencyMode::NonStrict).unwrap();
        assert!(result.hits.is_empty());
    }

    #[test]
    fn sc_05_matching_scope() {
        let mut db = storage();
        let a = scope("a");
        insert(&mut db, "m1", "scope visible", std::slice::from_ref(&a)).unwrap();
        let result = search(&db, "p", "visible", &[a], Fts5ConsistencyMode::NonStrict).unwrap();
        assert!(!result.hits.is_empty());
    }

    #[test]
    fn sc_06_fence_suppresses_before_retrieval() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "fenced content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(&db, "p", "fenced", &[scope], Fts5ConsistencyMode::NonStrict).unwrap();
        assert!(result.hits.is_empty());
    }

    #[test]
    fn sc_07_fence_suppresses_during_retrieval() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "repeated fenced content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        for _ in 0..3 {
            let result = search(
                &db,
                "p",
                "repeated",
                std::slice::from_ref(&scope),
                Fts5ConsistencyMode::NonStrict,
            )
            .unwrap();
            assert!(result.hits.is_empty());
        }
    }

    #[test]
    fn sc_08_fence_suppresses_after_retrieval() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "durable fence content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let _ = search(
            &db,
            "p",
            "durable",
            std::slice::from_ref(&scope),
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(
            &db,
            "p",
            "durable",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(result.hits.is_empty());
    }

    #[test]
    fn sc_09_late_projection_rejected() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "initial content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        assert!(matches!(
            db.upsert_fts5_entry("m1", "v-m1-late", "late projection", &[scope]),
            Err(StorageError::Forgotten)
        ));
    }

    #[test]
    fn sc_10_rebuild_excludes_fenced_entries() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "fenced rebuild content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.rebuild_fts5_index("p", 20, 10).unwrap();
        let result = search(
            &db,
            "p",
            "rebuild",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(result.hits.is_empty());
    }

    #[test]
    fn sc_11_rebuild_excludes_forgotten() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "forgotten rebuild content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.rebuild_fts5_index("p", 20, 10).unwrap();
        assert!(search(
            &db,
            "p",
            "forgotten",
            &[scope],
            Fts5ConsistencyMode::NonStrict
        )
        .unwrap()
        .hits
        .is_empty());
    }

    #[test]
    fn sc_12_fence_generation_anti_rollback() {
        let mut db = storage();
        let scope = scope("a");
        insert(&mut db, "m1", "content", std::slice::from_ref(&scope)).unwrap();
        insert(&mut db, "m2", "content2", std::slice::from_ref(&scope)).unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 2, 20),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        assert!(db
            .apply_authoritative_forget_fence_inner(&fence("m2", 1, 10), &[scope])
            .is_err());
    }

    #[test]
    fn sc_13_authority_watermarks() {
        let mut db = storage();
        let scope = scope("a");
        insert(&mut db, "m1", "content", std::slice::from_ref(&scope)).unwrap();
        db.apply_authoritative_forget_fence_inner(&fence("m1", 1, 10), &[scope])
            .unwrap();
        let watermarks = db.canonical_authority_watermarks().unwrap();
        assert_eq!(watermarks.max_d_fence_generation, 1);
    }

    #[test]
    fn sc_14_unrelated_memory_survives_fence() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "target content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        insert(
            &mut db,
            "m2",
            "unrelated content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(
            &db,
            "p",
            "unrelated",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(!result.hits.is_empty());
    }

    #[test]
    fn sc_15_scope_specific_fence() {
        let mut db = storage();
        let a = scope("a");
        let b = scope("b");
        insert(&mut db, "m1", "scope fenced", std::slice::from_ref(&a)).unwrap();
        db.apply_authoritative_forget_fence_inner(&fence("m1", 1, 10), std::slice::from_ref(&a))
            .unwrap();
        assert!(
            search(&db, "p", "fenced", &[a], Fts5ConsistencyMode::NonStrict)
                .unwrap()
                .hits
                .is_empty()
        );
        assert!(
            search(&db, "p", "fenced", &[b], Fts5ConsistencyMode::NonStrict)
                .unwrap()
                .hits
                .is_empty()
        );
    }

    #[test]
    fn sc_16_empty_scope_fails_closed() {
        let mut db = storage();
        let scope = scope("a");
        insert(&mut db, "m1", "private content", &[scope]).unwrap();
        assert!(search(&db, "p", "private", &[], Fts5ConsistencyMode::NonStrict).is_err());
    }

    #[test]
    fn sc_17_strict_after_catchup() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "complete searchable content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let auth = authority_snapshot(0, 1, 1, false);
        db.advance_fts5_watermark_with_authority(&watermark("p", 1, 10, 10), Some(&auth))
            .unwrap();
        let result = search(
            &db,
            "p",
            "searchable",
            &[scope],
            Fts5ConsistencyMode::Strict,
        )
        .unwrap();
        assert_eq!(result.completeness, Fts5SearchCompleteness::Complete);
    }

    #[test]
    fn sc_18_non_strict_after_fence() {
        let mut db = storage();
        let scope = scope("a");
        insert(
            &mut db,
            "m1",
            "fenced partial content",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        db.apply_authoritative_forget_fence_inner(
            &fence("m1", 1, 10),
            std::slice::from_ref(&scope),
        )
        .unwrap();
        let result = search(
            &db,
            "p",
            "partial",
            &[scope],
            Fts5ConsistencyMode::NonStrict,
        )
        .unwrap();
        assert!(result.hits.is_empty());
    }

    // P0 regression: a CanonicalCommitCursor must never be compared
    // numerically against a Forget Fence generation.
    #[test]
    fn idx_01_cursor_not_compared_to_fence_generation() {
        let mut db = storage();
        let scope = scope("idx-01");

        insert(
            &mut db,
            "idx01-target",
            "idx01 searchable target",
            std::slice::from_ref(&scope),
        )
        .unwrap();

        insert(
            &mut db,
            "idx01-fence-marker",
            "idx01 fence marker",
            std::slice::from_ref(&scope),
        )
        .unwrap();

        db.apply_authoritative_forget_fence_inner(
            &fence("idx01-fence-marker", 100, 200),
            std::slice::from_ref(&scope),
        )
        .unwrap();

        let auth = authority_snapshot(100, 1, 1, false);
        db.advance_fts5_watermark_with_authority(&watermark("p", 1, 200, 1), Some(&auth))
            .unwrap();

        let result = search(
            &db,
            "p",
            "searchable",
            std::slice::from_ref(&scope),
            Fts5ConsistencyMode::Strict,
        )
        .unwrap();

        assert_eq!(result.completeness, Fts5SearchCompleteness::Complete);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].memory_id, "idx01-target");
    }

    // P0 regression: a LifecycleEventCursor must never be compared
    // numerically against an I PermissionEpoch.
    #[test]
    fn idx_02_lifecycle_not_compared_to_permission_epoch() {
        let mut db = storage();
        let scope = scope("idx-02");

        insert(
            &mut db,
            "idx02-target",
            "idx02 searchable target",
            std::slice::from_ref(&scope),
        )
        .unwrap();

        insert(
            &mut db,
            "idx02-fence-marker",
            "idx02 fence marker",
            std::slice::from_ref(&scope),
        )
        .unwrap();

        let mut marker_fence = fence("idx02-fence-marker", 1, 10);
        marker_fence.i_permission_epoch = 100;

        db.apply_authoritative_forget_fence_inner(&marker_fence, std::slice::from_ref(&scope))
            .unwrap();

        let auth = authority_snapshot(1, 100, 1, false);
        db.advance_fts5_watermark_with_authority(&watermark("p", 1, 10, 1), Some(&auth))
            .unwrap();

        let result = search(
            &db,
            "p",
            "searchable",
            std::slice::from_ref(&scope),
            Fts5ConsistencyMode::Strict,
        )
        .unwrap();

        assert_eq!(result.completeness, Fts5SearchCompleteness::Complete);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].memory_id, "idx02-target");
    }

    #[test]
    fn idx_03_scope_before_limit_preserves_in_scope_hits() {
        let mut db = storage();
        let in_scope = scope("in-scope");
        let out_of_scope = scope("out-of-scope");

        insert(
            &mut db,
            "out-of-scope-memory",
            "scopelimittoken",
            std::slice::from_ref(&out_of_scope),
        )
        .unwrap();
        insert(
            &mut db,
            "in-scope-memory",
            "scopelimittoken",
            std::slice::from_ref(&in_scope),
        )
        .unwrap();

        let mut request = request("p", "scopelimittoken", Fts5ConsistencyMode::NonStrict);
        request.limit = 1;

        let result = db
            .search_fts5(&request, std::slice::from_ref(&in_scope))
            .unwrap();

        assert_eq!(result.hits.len(), 1);
        assert!(
            result
                .hits
                .iter()
                .any(|hit| hit.memory_id == "in-scope-memory"),
            "expected in-scope candidate in-scope-memory to survive LIMIT"
        );
        assert!(
            result
                .hits
                .iter()
                .all(|hit| hit.memory_id != "out-of-scope-memory"),
            "out-of-scope candidates must be excluded before LIMIT"
        );
    }

    fn authority_snapshot(
        fence: u64,
        epoch: u64,
        generation: u64,
        has_gap: bool,
    ) -> IndexAuthoritySnapshot {
        IndexAuthoritySnapshot {
            applied_fence_cursor: ForgetFenceCursor::new(fence),
            permission_epoch: PermissionEpoch::new(epoch),
            verified_generation: generation,
            has_gap,
        }
    }

    #[test]
    fn f_tc_10_old_five_column_database_has_no_authority_row() {
        let connection = Connection::open_in_memory().unwrap();

        connection
            .execute_batch(
                "CREATE TABLE fts5_index_watermarks (
                 partition_id TEXT PRIMARY KEY,
                 generation INTEGER NOT NULL,
                 applied_canonical_cursor INTEGER NOT NULL,
                 applied_lifecycle_cursor INTEGER NOT NULL,
                 schema_version TEXT NOT NULL
             );

             INSERT INTO fts5_index_watermarks
             (partition_id, generation, applied_canonical_cursor,
              applied_lifecycle_cursor, schema_version)
             VALUES ('legacy', 4, 100, 20, '2');",
            )
            .unwrap();

        SqliteMemoryStorage::init_fts5_schema(&connection).unwrap();

        let columns: i64 = connection
            .query_row(
                "SELECT COUNT(*)
             FROM pragma_table_info('fts5_index_watermarks')",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(columns, 5);

        let authority_table_exists: i64 = connection
            .query_row(
                "SELECT COUNT(*)
             FROM sqlite_master
             WHERE type = 'table' AND name = 'fts5_partition_authority'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(authority_table_exists, 1);

        let authority_rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM fts5_partition_authority", [], |row| {
                row.get(0)
            })
            .unwrap();

        assert_eq!(authority_rows, 0);
    }

    #[test]
    fn f_tc_11_authority_snapshot_is_persisted_and_read_back() {
        let mut db = storage();
        let watermark = watermark("p", 7, 100, 30);
        let snapshot = authority_snapshot(12, 9, 44, false);

        db.advance_fts5_watermark_with_authority(&watermark, Some(&snapshot))
            .unwrap();

        let index_watermark = db.fts5_watermark("p").unwrap().unwrap();
        assert_eq!(index_watermark.index_generation, 7);
        assert_eq!(
            index_watermark.applied_through,
            CanonicalCommitCursor::new(100)
        );

        let authority = db.fts5_partition_authority("p").unwrap().unwrap();
        assert_eq!(authority.partition_id, "p");
        assert_eq!(authority.applied_fence_cursor, ForgetFenceCursor::new(12));
        assert_eq!(authority.permission_epoch, PermissionEpoch::new(9));
        assert_eq!(authority.verified_generation, 44);
        assert!(!authority.has_gap);
    }

    #[test]
    fn f_tc_12_none_write_deletes_existing_authority_row() {
        let mut db = storage();
        let watermark = watermark("p", 7, 100, 30);
        let snapshot = authority_snapshot(12, 9, 44, false);

        db.advance_fts5_watermark_with_authority(&watermark, Some(&snapshot))
            .unwrap();

        assert!(db.fts5_partition_authority("p").unwrap().is_some());

        db.advance_fts5_watermark(&watermark).unwrap();

        assert!(db.fts5_partition_authority("p").unwrap().is_none());
        assert!(db.fts5_watermark("p").unwrap().is_some());
    }

    #[test]
    fn f_tc_13_gap_snapshot_is_persisted_as_gap() {
        let mut db = storage();
        let watermark = watermark("p", 7, 100, 30);
        let snapshot = authority_snapshot(12, 9, 44, true);

        db.advance_fts5_watermark_with_authority(&watermark, Some(&snapshot))
            .unwrap();

        let authority = db.fts5_partition_authority("p").unwrap().unwrap();
        assert!(authority.has_gap);
        assert_eq!(authority.verified_generation, 44);
    }

    #[test]
    fn f_tc_14_authority_generation_zero_is_rejected_without_partial_write() {
        let mut db = storage();
        let watermark = watermark("p", 7, 100, 30);
        let snapshot = authority_snapshot(12, 9, 0, false);

        assert_eq!(
            db.advance_fts5_watermark_with_authority(&watermark, Some(&snapshot)),
            Err(StorageError::InvalidSchema)
        );

        assert!(db.fts5_watermark("p").unwrap().is_none());
        assert!(db.fts5_partition_authority("p").unwrap().is_none());
    }

    #[test]
    fn f_tc_15_authority_insert_failure_rolls_back_index_watermark() {
        let mut db = storage();

        db.connection
            .execute_batch(
                "CREATE TRIGGER reject_fts5_authority_insert
             BEFORE INSERT ON fts5_partition_authority
             BEGIN
                 SELECT RAISE(ABORT, 'injected authority write failure');
             END;",
            )
            .unwrap();

        let watermark = watermark("p", 7, 100, 30);
        let snapshot = authority_snapshot(12, 9, 44, false);

        assert_eq!(
            db.advance_fts5_watermark_with_authority(&watermark, Some(&snapshot)),
            Err(StorageError::TransactionUnavailable)
        );

        assert!(db.fts5_watermark("p").unwrap().is_none());
        assert!(db.fts5_partition_authority("p").unwrap().is_none());
    }

    #[test]
    fn f_tc_16_negative_authority_cursor_is_invalid_schema() {
        let db = storage();

        db.connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
             INSERT INTO fts5_partition_authority
             (partition_id, applied_fence_cursor, permission_epoch,
              verified_generation, has_gap)
             VALUES ('bad-negative', -1, 1, 1, 0);
             PRAGMA ignore_check_constraints = OFF;",
            )
            .unwrap();

        assert_eq!(
            db.fts5_partition_authority("bad-negative"),
            Err(StorageError::InvalidSchema)
        );
    }

    #[test]
    fn f_tc_17_non_integer_authority_value_is_invalid_schema() {
        let db = storage();

        db.connection
            .execute_batch(
                "INSERT INTO fts5_partition_authority
             (partition_id, applied_fence_cursor, permission_epoch,
              verified_generation, has_gap)
             VALUES ('bad-type', 'not-an-integer', 1, 1, 0);",
            )
            .unwrap();

        assert_eq!(
            db.fts5_partition_authority("bad-type"),
            Err(StorageError::InvalidSchema)
        );
    }

    #[test]
    fn f_tc_18_invalid_gap_value_is_invalid_schema() {
        let db = storage();

        db.connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
             INSERT INTO fts5_partition_authority
             (partition_id, applied_fence_cursor, permission_epoch,
              verified_generation, has_gap)
             VALUES ('bad-gap', 1, 1, 1, 2);
             PRAGMA ignore_check_constraints = OFF;",
            )
            .unwrap();

        assert_eq!(
            db.fts5_partition_authority("bad-gap"),
            Err(StorageError::InvalidSchema)
        );
    }

    #[test]
    fn f_tc_19_zero_authority_generation_is_invalid_schema_on_read() {
        let db = storage();

        db.connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
             INSERT INTO fts5_partition_authority
             (partition_id, applied_fence_cursor, permission_epoch,
              verified_generation, has_gap)
             VALUES ('bad-generation', 1, 1, 0, 0);
             PRAGMA ignore_check_constraints = OFF;",
            )
            .unwrap();

        assert_eq!(
            db.fts5_partition_authority("bad-generation"),
            Err(StorageError::InvalidSchema)
        );
    }

    #[test]
    fn issue28_compile_fts5_match_query_escapes_operators_and_rejects_empty() {
        assert_eq!(
            compile_fts5_match_query("   "),
            Err(StorageError::InvalidQuery)
        );
        let compiled =
            compile_fts5_match_query("content_text:alpha OR NOT \"beta\"*").expect("compiled");
        assert!(compiled.contains("\"content_text:alpha\""));
        assert!(compiled.contains("\"OR\""));
        assert!(compiled.contains("\"NOT\""));
        assert!(compiled.contains("\"\"\"beta\"\"\"*"));
    }

    #[test]
    fn issue28_strict_search_rejects_missing_or_gapped_partition_authority() {
        let mut db = storage();
        let scope = scope("s-auth");
        let wm = IndexWatermark {
            partition_id: "p-auth".into(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(0),
            applied_fence_cursor: None,
            permission_epoch: None,
            applied_lifecycle_cursor: Some(LifecycleEventCursor::new(0)),
            index_generation: 1,
            schema_version: Some(FTS_SCHEMA_VERSION.into()),
            has_gap: false,
        };
        db.advance_fts5_watermark(&wm).unwrap();
        assert_eq!(
            db.search_fts5(
                &Fts5SearchRequest {
                    partition_id: "p-auth".into(),
                    query: "hello".into(),
                    limit: 10,
                    consistency: Fts5ConsistencyMode::Strict,
                },
                std::slice::from_ref(&scope),
            )
            .unwrap_err(),
            StorageError::StaleVersion
        );

        db.advance_fts5_watermark_with_authority(
            &wm,
            Some(&IndexAuthoritySnapshot {
                applied_fence_cursor: ForgetFenceCursor::new(0),
                permission_epoch: PermissionEpoch::new(1),
                verified_generation: 1,
                has_gap: true,
            }),
        )
        .unwrap();
        assert_eq!(
            db.search_fts5(
                &Fts5SearchRequest {
                    partition_id: "p-auth".into(),
                    query: "hello".into(),
                    limit: 10,
                    consistency: Fts5ConsistencyMode::Strict,
                },
                &[scope],
            )
            .unwrap_err(),
            StorageError::StaleVersion
        );
    }

    #[test]
    fn issue28_partition_rebuild_does_not_wipe_other_partitions() {
        let mut db = storage();
        let scope = scope("s-part");
        let m = Memory::from_parts_unchecked(
            id("m-part"),
            "knowledge".into(),
            vec![scope.clone()],
            None,
            MemoryLifecycle::Active,
            "default".into(),
            "normal".into(),
            "now".into(),
            "now".into(),
        );
        db.create_memory(m, std::slice::from_ref(&scope)).unwrap();
        let mut tx = db.begin_write().unwrap();
        upsert_fts5_entry_for_partition_in_tx(
            &mut tx,
            &SqliteDAuthority,
            "part-a",
            "m-part",
            "v1",
            "alpha",
            std::slice::from_ref(&scope),
        )
        .unwrap();
        upsert_fts5_entry_for_partition_in_tx(
            &mut tx,
            &SqliteDAuthority,
            "part-b",
            "m-part",
            "v1",
            "beta",
            &[scope],
        )
        .unwrap();
        tx.commit().unwrap();

        db.rebuild_fts5_index("part-a", 0, 0).unwrap();
        let part_b_count: i64 = db
            .connection
            .query_row(
                "SELECT COUNT(*) FROM fts5_documents WHERE partition_id = 'part-b'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(part_b_count, 1);
    }
}
