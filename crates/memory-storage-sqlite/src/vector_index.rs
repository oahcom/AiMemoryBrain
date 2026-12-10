use std::fmt;

use crate::authoritative_fence::CanonicalFenceTargetKind;
use crate::authority::DAuthorityPort;
use crate::uow::{ActiveWriteTx, SqliteUnitOfWork};
use memory_domain::{scopes_intersect, OpaqueId, ScopeRef};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VectorIndexError {
    Sqlite(String),
    CorruptedEntry(String),
    InvalidQuery(String),
    IndexGap,
    CommitLag,
    FenceLag,
    PermissionEpochMismatch,
    GenerationMismatch,
    ScopeMismatch,
    Forgotten,
    ProjectionAheadOfAuthority {
        partition_id: String,
        projection_generation: u64,
        authority_generation: u64,
    },
}

impl fmt::Display for VectorIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(message) => write!(f, "SQLite error: {message}"),
            Self::CorruptedEntry(message) => write!(f, "corrupted vector index entry: {message}"),
            Self::InvalidQuery(message) => write!(f, "invalid vector search query: {message}"),
            Self::IndexGap => write!(f, "vector index has a gap or no watermark"),
            Self::CommitLag => write!(f, "vector index has not reached the required commit cursor"),
            Self::FenceLag => {
                write!(
                    f,
                    "vector index has not reached the required forget fence cursor"
                )
            }
            Self::PermissionEpochMismatch => write!(f, "vector index permission epoch mismatch"),
            Self::GenerationMismatch => write!(f, "vector index verified generation mismatch"),
            Self::ScopeMismatch => write!(f, "vector document does not intersect caller scopes"),
            Self::Forgotten => write!(f, "forgotten memory cannot be re-indexed"),
            Self::ProjectionAheadOfAuthority {
                partition_id,
                projection_generation,
                authority_generation,
            } => write!(
                f,
                "vector projection for partition {partition_id} is ahead of D authority: \
                 projection generation {projection_generation}, authority generation \
                 {authority_generation}"
            ),
        }
    }
}

impl std::error::Error for VectorIndexError {}

impl From<rusqlite::Error> for VectorIndexError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VectorWatermark {
    pub partition_id: String,
    pub applied_through: u64,
    pub applied_fence_cursor: u64,
    pub permission_epoch: u64,
    pub verified_generation: u64,
    pub has_gap: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorDocument {
    pub memory_id: OpaqueId,
    pub version_id: OpaqueId,
    pub scope_refs: Vec<ScopeRef>,
    pub canonical_cursor: u64,
    pub forget_fence_cursor: u64,
    pub permission_epoch: u64,
    pub embedding: Vec<f32>,
}

impl VectorDocument {
    fn validate(&self) -> Result<(), VectorIndexError> {
        if self.scope_refs.is_empty() {
            return Err(VectorIndexError::CorruptedEntry(
                "vector document has no scope references".to_owned(),
            ));
        }

        for scope in &self.scope_refs {
            scope.validate().map_err(|error| {
                VectorIndexError::CorruptedEntry(format!(
                    "invalid vector document scope reference: {error:?}"
                ))
            })?;
        }

        validate_embedding(&self.embedding).map_err(VectorIndexError::CorruptedEntry)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VectorSearchQuery {
    pub partition_id: String,
    pub caller_scopes: Vec<ScopeRef>,
    pub query_embedding: Vec<f32>,
    pub limit: usize,
    pub required_commit_cursor: u64,
    pub required_fence_cursor: u64,
    pub required_permission_epoch: u64,
    pub required_verified_generation: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VectorSearchHit {
    pub memory_id: OpaqueId,
    pub version_id: OpaqueId,
    pub canonical_cursor: u64,
    pub forget_fence_cursor: u64,
    pub permission_epoch: u64,
    pub score: f32,
}

pub struct SqliteVectorIndex {
    connection: Connection,
}

fn validate_embedding(embedding: &[f32]) -> Result<(), String> {
    if embedding.is_empty() {
        return Err("embedding must not be empty".to_owned());
    }

    let mut norm_squared = 0.0_f64;
    for value in embedding {
        if !value.is_finite() {
            return Err("embedding contains a non-finite value".to_owned());
        }
        let value = f64::from(*value);
        norm_squared += value * value;
    }

    if !norm_squared.is_finite() || norm_squared == 0.0 {
        return Err("embedding must have a finite, non-zero norm".to_owned());
    }

    Ok(())
}

fn sqlite_integer(value: u64, field: &str) -> Result<i64, VectorIndexError> {
    i64::try_from(value).map_err(|_| {
        VectorIndexError::InvalidQuery(format!("{field} exceeds SQLite's integer range"))
    })
}

fn decoded_integer(value: i64, field: &str) -> Result<u64, VectorIndexError> {
    u64::try_from(value)
        .map_err(|_| VectorIndexError::CorruptedEntry(format!("{field} contains a negative value")))
}

fn decode_opaque_id(value: &str, field: &str) -> Result<OpaqueId, VectorIndexError> {
    OpaqueId::new(value)
        .map_err(|error| VectorIndexError::CorruptedEntry(format!("invalid {field}: {error:?}")))
}

/// Enforces `StorageFenceProjection <= AuthorityFence` for a vector partition.
///
/// A projection generation ahead of the D authority generation is a fail-closed
/// condition: the projection may never claim more than the authority recorded.
fn ensure_projection_not_ahead(
    connection: &Connection,
    partition_id: &str,
    projection_generation: u64,
) -> Result<(), VectorIndexError> {
    let authority_watermarks = crate::SqliteMemoryStorage::read_watermarks(connection)
        .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?;

    let authority_generation = authority_watermarks.max_d_fence_generation;

    if projection_generation > authority_generation {
        return Err(VectorIndexError::ProjectionAheadOfAuthority {
            partition_id: partition_id.to_owned(),
            projection_generation,
            authority_generation,
        });
    }

    Ok(())
}

impl SqliteVectorIndex {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, VectorIndexError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_millis(5_000))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;

        let index = Self { connection };
        index.initialize_schema()?;
        Ok(index)
    }

    pub fn in_memory() -> Result<Self, VectorIndexError> {
        let connection = Connection::open_in_memory()?;
        connection.pragma_update(None, "journal_mode", "MEMORY")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;

        let index = Self { connection };
        index.initialize_schema()?;
        Ok(index)
    }

    fn initialize_schema(&self) -> Result<(), VectorIndexError> {
        self.connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS vector_watermarks (
                partition_id TEXT PRIMARY KEY NOT NULL,
                applied_through INTEGER NOT NULL,
                applied_fence_cursor INTEGER NOT NULL,
                permission_epoch INTEGER NOT NULL,
                verified_generation INTEGER NOT NULL,
                has_gap INTEGER NOT NULL,
                embedding_dim INTEGER
            );

            CREATE TABLE IF NOT EXISTS vector_documents (
                partition_id TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                version_id TEXT NOT NULL,
                scope_refs_json TEXT NOT NULL,
                canonical_cursor INTEGER NOT NULL,
                forget_fence_cursor INTEGER NOT NULL,
                permission_epoch INTEGER NOT NULL,
                embedding_json TEXT NOT NULL,
                PRIMARY KEY (partition_id, memory_id)
            );

            CREATE INDEX IF NOT EXISTS vector_documents_partition_idx
                ON vector_documents(partition_id);
            ",
        )?;
        let has_embedding_dim: bool = self.connection.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM pragma_table_info('vector_watermarks')
                 WHERE name = 'embedding_dim'
             )",
            [],
            |row| row.get(0),
        )?;
        if !has_embedding_dim {
            self.connection
                .execute_batch("ALTER TABLE vector_watermarks ADD COLUMN embedding_dim INTEGER;")?;
        }
        Ok(())
    }

    /// Returns the persisted embedding dimension bound to a partition, if any.
    pub fn partition_embedding_dim(
        &self,
        partition_id: &str,
    ) -> Result<Option<usize>, VectorIndexError> {
        Self::load_embedding_dim_from(&self.connection, partition_id)
    }

    fn load_embedding_dim_from(
        connection: &Connection,
        partition_id: &str,
    ) -> Result<Option<usize>, VectorIndexError> {
        let raw: Option<Option<i64>> = connection
            .query_row(
                "SELECT embedding_dim FROM vector_watermarks WHERE partition_id = ?1",
                params![partition_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw.flatten() {
            None => Ok(None),
            Some(dim) if dim > 0 => usize::try_from(dim).map(Some).map_err(|_| {
                VectorIndexError::CorruptedEntry("embedding_dim exceeds usize".to_owned())
            }),
            Some(_) => Err(VectorIndexError::CorruptedEntry(
                "embedding_dim must be positive".to_owned(),
            )),
        }
    }

    /// Read-only handle, for callers that need to build a `DAuthorityPort`
    /// over this index's connection.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Opens the single write transaction for this index handle.
    pub fn begin_write(&mut self) -> Result<ActiveWriteTx<'_>, VectorIndexError> {
        SqliteUnitOfWork::begin(&mut self.connection)
            .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))
    }

    pub fn set_watermark(
        tx: &mut ActiveWriteTx<'_>,
        watermark: VectorWatermark,
    ) -> Result<(), VectorIndexError> {
        if watermark.partition_id.trim().is_empty() {
            return Err(VectorIndexError::InvalidQuery(
                "partition_id must not be blank".to_owned(),
            ));
        }

        let applied_through = sqlite_integer(watermark.applied_through, "applied_through")?;
        let applied_fence_cursor =
            sqlite_integer(watermark.applied_fence_cursor, "applied_fence_cursor")?;
        let permission_epoch = sqlite_integer(watermark.permission_epoch, "permission_epoch")?;
        let verified_generation =
            sqlite_integer(watermark.verified_generation, "verified_generation")?;

        let transaction = tx.connection();

        ensure_projection_not_ahead(
            transaction,
            &watermark.partition_id,
            watermark.verified_generation,
        )?;

        let existing = transaction
            .query_row(
                "SELECT applied_through, applied_fence_cursor, permission_epoch,
                        verified_generation, has_gap
                 FROM vector_watermarks
                 WHERE partition_id = ?1",
                params![watermark.partition_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;

        if let Some((
            existing_applied_through,
            existing_applied_fence_cursor,
            existing_permission_epoch,
            existing_verified_generation,
            existing_has_gap,
        )) = existing
        {
            if existing_has_gap != 0 && existing_has_gap != 1 {
                return Err(VectorIndexError::CorruptedEntry(
                    "watermark has an invalid has_gap value".to_owned(),
                ));
            }
            if applied_through < existing_applied_through {
                return Err(VectorIndexError::CommitLag);
            }
            if applied_fence_cursor < existing_applied_fence_cursor {
                return Err(VectorIndexError::FenceLag);
            }
            if permission_epoch < existing_permission_epoch {
                return Err(VectorIndexError::PermissionEpochMismatch);
            }
            if verified_generation < existing_verified_generation {
                return Err(VectorIndexError::GenerationMismatch);
            }
            if existing_has_gap == 1 && !watermark.has_gap {
                return Err(VectorIndexError::IndexGap);
            }
        }

        transaction.execute(
            "INSERT INTO vector_watermarks (
                partition_id, applied_through, applied_fence_cursor,
                permission_epoch, verified_generation, has_gap
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(partition_id) DO UPDATE SET
                applied_through = excluded.applied_through,
                applied_fence_cursor = excluded.applied_fence_cursor,
                permission_epoch = excluded.permission_epoch,
                verified_generation = excluded.verified_generation,
                has_gap = excluded.has_gap",
            params![
                watermark.partition_id,
                applied_through,
                applied_fence_cursor,
                permission_epoch,
                verified_generation,
                i64::from(watermark.has_gap),
            ],
        )?;

        Ok(())
    }

    pub fn verify_and_clear_gap(
        tx: &mut ActiveWriteTx<'_>,
        recovered_watermark: VectorWatermark,
        authority: &dyn DAuthorityPort,
    ) -> Result<(), VectorIndexError> {
        if recovered_watermark.partition_id.trim().is_empty() {
            return Err(VectorIndexError::InvalidQuery(
                "partition_id must not be blank".to_owned(),
            ));
        }
        if recovered_watermark.has_gap {
            return Err(VectorIndexError::IndexGap);
        }

        let applied_through =
            sqlite_integer(recovered_watermark.applied_through, "applied_through")?;
        let applied_fence_cursor = sqlite_integer(
            recovered_watermark.applied_fence_cursor,
            "applied_fence_cursor",
        )?;
        let permission_epoch =
            sqlite_integer(recovered_watermark.permission_epoch, "permission_epoch")?;
        let verified_generation = sqlite_integer(
            recovered_watermark.verified_generation,
            "verified_generation",
        )?;

        let transaction = tx.connection();

        ensure_projection_not_ahead(
            transaction,
            &recovered_watermark.partition_id,
            recovered_watermark.verified_generation,
        )?;

        let existing = transaction
            .query_row(
                "SELECT applied_through, applied_fence_cursor, permission_epoch,
                        verified_generation, has_gap
                 FROM vector_watermarks
                 WHERE partition_id = ?1",
                params![recovered_watermark.partition_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or(VectorIndexError::IndexGap)?;

        let (
            existing_applied_through,
            existing_applied_fence_cursor,
            existing_permission_epoch,
            existing_verified_generation,
            existing_has_gap,
        ) = existing;

        if existing_has_gap != 1 {
            return Err(VectorIndexError::IndexGap);
        }
        if applied_through < existing_applied_through {
            return Err(VectorIndexError::CommitLag);
        }
        if applied_fence_cursor < existing_applied_fence_cursor {
            return Err(VectorIndexError::FenceLag);
        }
        if permission_epoch < existing_permission_epoch {
            return Err(VectorIndexError::PermissionEpochMismatch);
        }
        if verified_generation <= existing_verified_generation {
            return Err(VectorIndexError::GenerationMismatch);
        }

        let expected_dim =
            Self::load_embedding_dim_from(transaction, &recovered_watermark.partition_id)?;
        let mut observed_dim: Option<usize> = expected_dim;
        {
            let mut statement = transaction.prepare(
                "SELECT memory_id, version_id, scope_refs_json, embedding_json,
                        canonical_cursor, forget_fence_cursor, permission_epoch
                 FROM vector_documents
                 WHERE partition_id = ?1",
            )?;
            let mut rows = statement.query(params![recovered_watermark.partition_id])?;

            while let Some(row) = rows.next()? {
                let memory_id: String = row.get(0)?;
                let version_id: String = row.get(1)?;
                let scope_refs_json: String = row.get(2)?;
                let embedding_json: String = row.get(3)?;
                let canonical_cursor: i64 = row.get(4)?;
                let forget_fence_cursor_raw: i64 = row.get(5)?;
                let document_permission_epoch: i64 = row.get(6)?;

                let scope_refs: Vec<ScopeRef> =
                    serde_json::from_str(&scope_refs_json).map_err(|error| {
                        VectorIndexError::CorruptedEntry(format!(
                            "invalid stored scope refs: {error}"
                        ))
                    })?;
                if scope_refs.is_empty() {
                    return Err(VectorIndexError::CorruptedEntry(
                        "stored document has no scope refs".to_owned(),
                    ));
                }
                for scope_ref in &scope_refs {
                    scope_ref.validate().map_err(|error| {
                        VectorIndexError::CorruptedEntry(format!(
                            "invalid stored scope ref: {error:?}"
                        ))
                    })?;
                }

                let embedding: Vec<f32> =
                    serde_json::from_str(&embedding_json).map_err(|error| {
                        VectorIndexError::CorruptedEntry(format!(
                            "invalid stored embedding: {error}"
                        ))
                    })?;
                validate_embedding(&embedding).map_err(VectorIndexError::CorruptedEntry)?;
                if let Some(dim) = observed_dim {
                    if embedding.len() != dim {
                        return Err(VectorIndexError::CorruptedEntry(format!(
                            "heterogeneous embedding dimension: expected {dim}, found {}",
                            embedding.len()
                        )));
                    }
                } else {
                    observed_dim = Some(embedding.len());
                }

                let forget_fence_cursor =
                    decoded_integer(forget_fence_cursor_raw, "forget_fence_cursor")?;
                if forget_fence_cursor > recovered_watermark.applied_fence_cursor {
                    return Err(VectorIndexError::FenceLag);
                }

                if authority
                    .is_fenced(transaction, CanonicalFenceTargetKind::Memory, &memory_id)
                    .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?
                    || authority
                        .is_fenced(transaction, CanonicalFenceTargetKind::Version, &version_id)
                        .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?
                {
                    return Err(VectorIndexError::Forgotten);
                }

                if document_permission_epoch != permission_epoch {
                    return Err(VectorIndexError::PermissionEpochMismatch);
                }
                if canonical_cursor > applied_through {
                    return Err(VectorIndexError::CommitLag);
                }
            }
        }

        transaction.execute(
            "INSERT INTO vector_watermarks (
                partition_id, applied_through, applied_fence_cursor,
                permission_epoch, verified_generation, has_gap, embedding_dim
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
             ON CONFLICT(partition_id) DO UPDATE SET
                applied_through = excluded.applied_through,
                applied_fence_cursor = excluded.applied_fence_cursor,
                permission_epoch = excluded.permission_epoch,
                verified_generation = excluded.verified_generation,
                has_gap = 0,
                embedding_dim = COALESCE(vector_watermarks.embedding_dim, excluded.embedding_dim)",
            params![
                recovered_watermark.partition_id,
                applied_through,
                applied_fence_cursor,
                permission_epoch,
                verified_generation,
                observed_dim
                    .map(|dim| {
                        i64::try_from(dim).map_err(|_| {
                            VectorIndexError::CorruptedEntry("embedding_dim exceeds i64".to_owned())
                        })
                    })
                    .transpose()?,
            ],
        )?;

        Ok(())
    }

    pub fn load_watermark(
        &self,
        partition_id: &str,
    ) -> Result<Option<VectorWatermark>, VectorIndexError> {
        Self::load_watermark_from(&self.connection, partition_id)
    }

    fn load_watermark_from(
        connection: &Connection,
        partition_id: &str,
    ) -> Result<Option<VectorWatermark>, VectorIndexError> {
        let row = connection
            .query_row(
                "SELECT partition_id, applied_through, applied_fence_cursor,
                        permission_epoch, verified_generation, has_gap
                 FROM vector_watermarks
                 WHERE partition_id = ?1",
                params![partition_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;

        row.map(
            |(
                partition_id,
                applied_through,
                applied_fence_cursor,
                permission_epoch,
                verified_generation,
                has_gap,
            )| {
                if has_gap != 0 && has_gap != 1 {
                    return Err(VectorIndexError::CorruptedEntry(
                        "watermark has an invalid has_gap value".to_owned(),
                    ));
                }

                Ok(VectorWatermark {
                    partition_id,
                    applied_through: decoded_integer(applied_through, "applied_through")?,
                    applied_fence_cursor: decoded_integer(
                        applied_fence_cursor,
                        "applied_fence_cursor",
                    )?,
                    permission_epoch: decoded_integer(permission_epoch, "permission_epoch")?,
                    verified_generation: decoded_integer(
                        verified_generation,
                        "verified_generation",
                    )?,
                    has_gap: has_gap == 1,
                })
            },
        )
        .transpose()
    }

    pub fn upsert_document(
        tx: &mut ActiveWriteTx<'_>,
        partition_id: &str,
        doc: &VectorDocument,
        authority: &dyn DAuthorityPort,
    ) -> Result<(), VectorIndexError> {
        if partition_id.trim().is_empty() {
            return Err(VectorIndexError::InvalidQuery(
                "partition_id must not be blank".to_owned(),
            ));
        }

        doc.validate()?;

        let canonical_cursor = sqlite_integer(doc.canonical_cursor, "canonical_cursor")?;
        let forget_fence_cursor = sqlite_integer(doc.forget_fence_cursor, "forget_fence_cursor")?;
        let permission_epoch = sqlite_integer(doc.permission_epoch, "permission_epoch")?;
        let scope_refs_json = serde_json::to_string(&doc.scope_refs).map_err(|error| {
            VectorIndexError::CorruptedEntry(format!("scope serialization failed: {error}"))
        })?;
        let embedding_json = serde_json::to_string(&doc.embedding).map_err(|error| {
            VectorIndexError::CorruptedEntry(format!("embedding serialization failed: {error}"))
        })?;

        let transaction = tx.connection();

        let watermark = Self::load_watermark_from(transaction, partition_id)?
            .ok_or(VectorIndexError::IndexGap)?;

        ensure_projection_not_ahead(transaction, partition_id, watermark.verified_generation)?;

        let doc_dim = doc.embedding.len();
        let persisted_dim = Self::load_embedding_dim_from(transaction, partition_id)?;
        if let Some(expected_dim) = persisted_dim {
            if doc_dim != expected_dim {
                return Err(VectorIndexError::InvalidQuery(format!(
                    "embedding dimension mismatch: partition expects {expected_dim}, got {doc_dim}"
                )));
            }
        } else {
            let doc_dim_i64 = i64::try_from(doc_dim).map_err(|_| {
                VectorIndexError::InvalidQuery("embedding dimension exceeds i64".to_owned())
            })?;
            transaction.execute(
                "UPDATE vector_watermarks
                 SET embedding_dim = ?1
                 WHERE partition_id = ?2 AND embedding_dim IS NULL",
                params![doc_dim_i64, partition_id],
            )?;
        }

        let existing_cursor: Option<i64> = transaction
            .query_row(
                "SELECT canonical_cursor
                 FROM vector_documents
                 WHERE partition_id = ?1 AND memory_id = ?2",
                params![partition_id, doc.memory_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;

        if existing_cursor.is_some_and(|existing| existing > canonical_cursor) {
            return Err(VectorIndexError::CommitLag);
        }

        if authority
            .is_fenced(
                transaction,
                CanonicalFenceTargetKind::Memory,
                doc.memory_id.as_str(),
            )
            .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?
            || authority
                .is_fenced(
                    transaction,
                    CanonicalFenceTargetKind::Version,
                    doc.version_id.as_str(),
                )
                .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?
        {
            return Err(VectorIndexError::Forgotten);
        }

        transaction.execute(
            "INSERT INTO vector_documents (
                partition_id, memory_id, version_id, scope_refs_json,
                canonical_cursor, forget_fence_cursor, permission_epoch, embedding_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(partition_id, memory_id) DO UPDATE SET
                version_id = excluded.version_id,
                scope_refs_json = excluded.scope_refs_json,
                canonical_cursor = excluded.canonical_cursor,
                forget_fence_cursor = excluded.forget_fence_cursor,
                permission_epoch = excluded.permission_epoch,
                embedding_json = excluded.embedding_json",
            params![
                partition_id,
                doc.memory_id.as_str(),
                doc.version_id.as_str(),
                scope_refs_json,
                canonical_cursor,
                forget_fence_cursor,
                permission_epoch,
                embedding_json,
            ],
        )?;

        Ok(())
    }

    pub fn search(
        &self,
        query: &VectorSearchQuery,
        authority: &dyn DAuthorityPort,
    ) -> Result<Vec<VectorSearchHit>, VectorIndexError> {
        if query.partition_id.trim().is_empty() {
            return Err(VectorIndexError::InvalidQuery(
                "partition_id must not be blank".to_owned(),
            ));
        }
        if query.caller_scopes.is_empty() {
            return Err(VectorIndexError::InvalidQuery(
                "caller_scopes must not be empty".to_owned(),
            ));
        }
        for scope in &query.caller_scopes {
            scope.validate().map_err(|error| {
                VectorIndexError::InvalidQuery(format!("invalid caller scope reference: {error:?}"))
            })?;
        }
        if query.limit == 0 {
            return Err(VectorIndexError::InvalidQuery(
                "limit must be greater than zero".to_owned(),
            ));
        }
        validate_embedding(&query.query_embedding).map_err(VectorIndexError::InvalidQuery)?;

        let connection = &self.connection;

        let watermark = Self::load_watermark_from(connection, &query.partition_id)?
            .ok_or(VectorIndexError::IndexGap)?;

        ensure_projection_not_ahead(
            connection,
            &query.partition_id,
            watermark.verified_generation,
        )?;

        if watermark.has_gap {
            return Err(VectorIndexError::IndexGap);
        }
        if watermark.applied_through < query.required_commit_cursor {
            return Err(VectorIndexError::CommitLag);
        }
        if watermark.applied_fence_cursor < query.required_fence_cursor {
            return Err(VectorIndexError::FenceLag);
        }
        if watermark.permission_epoch != query.required_permission_epoch {
            return Err(VectorIndexError::PermissionEpochMismatch);
        }
        if watermark.verified_generation != query.required_verified_generation {
            return Err(VectorIndexError::GenerationMismatch);
        }
        if let Some(expected_dim) = Self::load_embedding_dim_from(connection, &query.partition_id)?
        {
            if query.query_embedding.len() != expected_dim {
                return Err(VectorIndexError::InvalidQuery(format!(
                    "embedding dimension mismatch: partition expects {expected_dim}, got {}",
                    query.query_embedding.len()
                )));
            }
        }

        let mut statement = connection.prepare(
            "SELECT d.memory_id, d.version_id, d.scope_refs_json,
                    d.canonical_cursor, d.forget_fence_cursor,
                    d.permission_epoch, d.embedding_json
             FROM vector_documents AS d
             WHERE d.partition_id = ?1
             ORDER BY d.memory_id",
        )?;

        let mut rows = statement.query(params![query.partition_id])?;
        let mut hits = Vec::new();

        while let Some(row) = rows.next()? {
            let memory_id_text: String = row.get(0)?;
            let version_id_text: String = row.get(1)?;
            let scope_refs_json: String = row.get(2)?;
            let canonical_cursor_raw: i64 = row.get(3)?;
            let forget_fence_cursor_raw: i64 = row.get(4)?;
            let permission_epoch_raw: i64 = row.get(5)?;
            let embedding_json: String = row.get(6)?;

            let memory_id = decode_opaque_id(&memory_id_text, "memory_id")?;
            let version_id = decode_opaque_id(&version_id_text, "version_id")?;
            let canonical_cursor = decoded_integer(canonical_cursor_raw, "canonical_cursor")?;
            let forget_fence_cursor =
                decoded_integer(forget_fence_cursor_raw, "forget_fence_cursor")?;
            let permission_epoch = decoded_integer(permission_epoch_raw, "permission_epoch")?;

            let doc_scopes: Vec<ScopeRef> =
                serde_json::from_str(&scope_refs_json).map_err(|error| {
                    VectorIndexError::CorruptedEntry(format!(
                        "scope_refs_json deserialization failed: {error}"
                    ))
                })?;
            if doc_scopes.is_empty() {
                return Err(VectorIndexError::CorruptedEntry(
                    "stored vector document has no scope references".to_owned(),
                ));
            }
            for scope in &doc_scopes {
                scope.validate().map_err(|error| {
                    VectorIndexError::CorruptedEntry(format!(
                        "stored vector document has an invalid scope: {error:?}"
                    ))
                })?;
            }

            let embedding: Vec<f32> = serde_json::from_str(&embedding_json).map_err(|error| {
                VectorIndexError::CorruptedEntry(format!(
                    "embedding_json deserialization failed: {error}"
                ))
            })?;
            validate_embedding(&embedding).map_err(VectorIndexError::CorruptedEntry)?;
            if embedding.len() != query.query_embedding.len() {
                return Err(VectorIndexError::InvalidQuery(
                    "embedding dimension mismatch".to_owned(),
                ));
            }

            let is_fenced = authority
                .is_fenced(
                    connection,
                    CanonicalFenceTargetKind::Memory,
                    memory_id.as_str(),
                )
                .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?
                || authority
                    .is_fenced(
                        connection,
                        CanonicalFenceTargetKind::Version,
                        version_id.as_str(),
                    )
                    .map_err(|error| VectorIndexError::Sqlite(format!("{error:?}")))?;

            if is_fenced
                || canonical_cursor > query.required_commit_cursor
                || forget_fence_cursor > query.required_fence_cursor
                || permission_epoch != query.required_permission_epoch
            {
                continue;
            }

            // Scope filtering must happen before ranking and truncation.
            if !scopes_intersect(&doc_scopes, &query.caller_scopes) {
                continue;
            }

            let score = cosine_similarity(&query.query_embedding, &embedding);
            hits.push(VectorSearchHit {
                memory_id,
                version_id,
                canonical_cursor,
                forget_fence_cursor,
                permission_epoch,
                score,
            });
        }

        hits.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.memory_id.as_str().cmp(right.memory_id.as_str()))
        });
        hits.truncate(query.limit);
        drop(rows);
        drop(statement);
        Ok(hits)
    }
}

fn cosine_similarity(left: &[f32], right: &[f32]) -> f32 {
    if left.len() != right.len() {
        return 0.0;
    }

    let mut dot = 0.0_f64;
    let mut left_norm = 0.0_f64;
    let mut right_norm = 0.0_f64;

    for (left, right) in left.iter().zip(right) {
        let left = f64::from(*left);
        let right = f64::from(*right);
        dot += left * right;
        left_norm += left * left;
        right_norm += right * right;
    }

    let denom = left_norm.sqrt() * right_norm.sqrt();
    if !denom.is_finite() || denom <= f64::MIN_POSITIVE {
        return 0.0;
    }
    let raw = dot / denom;
    if !raw.is_finite() {
        return 0.0;
    }
    raw.clamp(-1.0, 1.0) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue28_cosine_similarity_guards_zero_subnormal_and_nan() {
        assert_eq!(cosine_similarity(&[0.0, 0.0], &[1.0, 0.0]), 0.0);
        assert_eq!(cosine_similarity(&[f32::MIN_POSITIVE * 1e-10], &[1.0]), 0.0);
        assert_eq!(cosine_similarity(&[f32::NAN, 1.0], &[1.0, 1.0]), 0.0);
        assert_eq!(cosine_similarity(&[f32::INFINITY, 1.0], &[1.0, 1.0]), 0.0);
        let identical = cosine_similarity(&[1.0, 2.0, 3.0], &[1.0, 2.0, 3.0]);
        assert!((-1.0..=1.0).contains(&identical));
        assert!((identical - 1.0).abs() < 1e-6);
    }
}
