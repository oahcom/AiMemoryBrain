// crates/memory-storage-sqlite/src/context_version_store.rs

use memory_domain::{
    ActorRef, ClaimRevisionRef, ConflictSetId, DomainError, FactRevisionRef, OpaqueId, ScopeRef,
    TimeValue,
};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{fmt, path::Path, time::Duration};

use crate::uow::SqliteUnitOfWork;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContextVersionStoreError {
    Sqlite(String),
    Domain(DomainError),
    NotFound,
    AlreadyExists,
    InvalidParentChain,
    SequenceConflict,
    EmptyPinnedTruth,
    ForgottenReference,
    CorruptedVersion(String),
}

impl fmt::Display for ContextVersionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(message) => write!(f, "SQLite error: {message}"),
            Self::Domain(error) => write!(f, "domain validation error: {error:?}"),
            Self::NotFound => write!(f, "context version not found"),
            Self::AlreadyExists => write!(f, "context version already exists"),
            Self::InvalidParentChain => write!(f, "invalid context version parent chain"),
            Self::SequenceConflict => write!(f, "context version sequence conflict"),
            Self::EmptyPinnedTruth => write!(f, "context version has no pinned truth"),
            Self::ForgottenReference => write!(f, "context version references forgotten truth"),
            Self::CorruptedVersion(message) => write!(f, "corrupted context version: {message}"),
        }
    }
}

impl std::error::Error for ContextVersionStoreError {}

impl From<DomainError> for ContextVersionStoreError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

impl From<rusqlite::Error> for ContextVersionStoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value.to_string())
    }
}

impl From<StorageError> for ContextVersionStoreError {
    fn from(value: StorageError) -> Self {
        Self::Sqlite(format!("{value:?}"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PinnedTruthRef {
    pub fact_revision_ref: Option<FactRevisionRef>,
    pub claim_revision_ref: Option<ClaimRevisionRef>,
    pub conflict_set_id: Option<ConflictSetId>,
    pub conflict_set_version: Option<i64>,
    pub scope: ScopeRef,
}

impl PinnedTruthRef {
    pub fn validate(&self) -> Result<(), ContextVersionStoreError> {
        if self.fact_revision_ref.is_none()
            && self.claim_revision_ref.is_none()
            && self.conflict_set_id.is_none()
        {
            return Err(ContextVersionStoreError::EmptyPinnedTruth);
        }

        self.scope.validate()?;
        if self.scope.scope_id.as_str().trim().is_empty() {
            return Err(DomainError::EmptyId.into());
        }

        if let Some(reference) = &self.fact_revision_ref {
            reference.validate()?;
        }
        if let Some(reference) = &self.claim_revision_ref {
            reference.validate()?;
        }
        if let Some(reference) = &self.conflict_set_id {
            reference.validate()?;
        }

        match (&self.conflict_set_id, self.conflict_set_version) {
            (Some(_), Some(version)) if version >= 1 => {}
            (Some(_), _) => {
                return Err(DomainError::InvalidVersionNumber.into());
            }
            (None, Some(_)) => {
                return Err(DomainError::EmptyId.into());
            }
            (None, None) => {}
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImmutableContextVersion {
    pub context_version_id: OpaqueId,
    pub context_id: OpaqueId,
    pub canonical_commit_id: OpaqueId,
    pub sequence: u64,
    pub parent_version_id: Option<OpaqueId>,
    pub canonical_commit_cursor: u64,
    pub forget_fence_cursor: u64,
    pub permission_epoch: u64,
    pub scope_refs: Vec<ScopeRef>,
    pub actor_ref: ActorRef,
    pub committed_at: TimeValue,
    pub pinned_truths: Vec<PinnedTruthRef>,
}

impl ImmutableContextVersion {
    pub fn validate(&self) -> Result<(), ContextVersionStoreError> {
        if self.sequence == 0 {
            return Err(DomainError::InvalidVersionNumber.into());
        }
        validate_opaque_id(&self.context_version_id)?;
        validate_opaque_id(&self.context_id)?;
        validate_opaque_id(&self.canonical_commit_id)?;
        self.actor_ref.validate()?;
        validate_time_value(&self.committed_at)?;

        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs").into());
        }
        for scope in &self.scope_refs {
            scope.validate()?;
            validate_opaque_id(&scope.scope_id)?;
        }

        if self.pinned_truths.is_empty() {
            return Err(ContextVersionStoreError::EmptyPinnedTruth);
        }
        for pinned in &self.pinned_truths {
            pinned.validate()?;
        }

        match (self.sequence, &self.parent_version_id) {
            (1, None) => {}
            (1, Some(_)) => return Err(ContextVersionStoreError::InvalidParentChain),
            (_, None) => return Err(ContextVersionStoreError::InvalidParentChain),
            (_, Some(parent)) => validate_opaque_id(parent)?,
        }

        Ok(())
    }
}

fn validate_opaque_id(id: &OpaqueId) -> Result<(), ContextVersionStoreError> {
    if id.as_str().trim().is_empty() {
        Err(DomainError::EmptyId.into())
    } else {
        Ok(())
    }
}

fn validate_time_value(value: &TimeValue) -> Result<(), ContextVersionStoreError> {
    let validate_text = |value: &str, field| {
        if value.trim().is_empty() {
            Err(ContextVersionStoreError::Domain(
                DomainError::EmptyRequiredField(field),
            ))
        } else {
            Ok(())
        }
    };

    match value {
        TimeValue::Instant(value) => validate_text(value, "temporal_instant"),
        TimeValue::Interval { start, end } => {
            validate_text(start, "temporal_interval_start")?;
            validate_text(end, "temporal_interval_end")
        }
        TimeValue::Unknown => Ok(()),
    }
}

pub struct SqliteContextVersionStore {
    connection: Connection,
}

impl SqliteContextVersionStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ContextVersionStoreError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_millis(5_000))?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let store = Self { connection };
        store.initialize()?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, ContextVersionStoreError> {
        let connection = Connection::open_in_memory()?;
        connection.busy_timeout(Duration::from_millis(5_000))?;
        connection.execute_batch(
            "PRAGMA journal_mode = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let store = Self { connection };
        store.initialize()?;
        Ok(store)
    }

    fn initialize(&self) -> Result<(), ContextVersionStoreError> {
        self.connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS context_versions (
               context_version_id TEXT PRIMARY KEY,
               context_id TEXT NOT NULL,
               sequence INTEGER NOT NULL CHECK (sequence >= 1),
               parent_version_id TEXT,
               version_json TEXT NOT NULL,
               UNIQUE(context_id, sequence)
             );
             CREATE INDEX IF NOT EXISTS context_versions_latest_idx
               ON context_versions(context_id, sequence DESC);
             CREATE TABLE IF NOT EXISTS context_forget_fences (
               ref_kind TEXT NOT NULL
                 CHECK (ref_kind IN ('FactRevision', 'ClaimRevision', 'ConflictSet')),
               ref_id TEXT NOT NULL,
               fence_cursor INTEGER NOT NULL CHECK (fence_cursor >= 0),
               PRIMARY KEY (ref_kind, ref_id)
             );",
        )?;
        Ok(())
    }

    pub fn commit_version(
        &mut self,
        version: &ImmutableContextVersion,
    ) -> Result<(), ContextVersionStoreError> {
        version.validate()?;
        let sequence = to_sqlite_integer(version.sequence)?;
        let canonical_cursor = to_sqlite_integer(version.canonical_commit_cursor)?;
        let forget_cursor = to_sqlite_integer(version.forget_fence_cursor)?;

        let tx = SqliteUnitOfWork::begin(&mut self.connection)?;

        let exists: bool = tx.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM context_versions WHERE context_version_id = ?1)",
            params![version.context_version_id.as_str()],
            |row| row.get(0),
        )?;
        if exists {
            return Err(ContextVersionStoreError::AlreadyExists);
        }

        ensure_pinned_truth_not_forgotten(tx.connection(), &version.pinned_truths)?;

        match version.sequence {
            1 => {
                let prior_exists: bool = tx.connection().query_row(
                    "SELECT EXISTS(SELECT 1 FROM context_versions WHERE context_id = ?1)",
                    params![version.context_id.as_str()],
                    |row| row.get(0),
                )?;
                if prior_exists {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
            }
            _ => {
                let parent_id = version
                    .parent_version_id
                    .as_ref()
                    .ok_or(ContextVersionStoreError::InvalidParentChain)?;
                let parent = tx
                .connection()
                .query_row(
                    "SELECT context_version_id, context_id, sequence, parent_version_id, version_json
                     FROM context_versions
                     WHERE context_version_id = ?1",
                    params![parent_id.as_str()],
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
                .optional()?
                .map(decode_version_row_tuple)
                .transpose()?;

                let Some(parent) = parent else {
                    return Err(ContextVersionStoreError::InvalidParentChain);
                };

                if parent.context_version_id != *parent_id
                    || parent.context_id != version.context_id
                {
                    return Err(ContextVersionStoreError::InvalidParentChain);
                }
                if parent.sequence != version.sequence - 1 {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
                if version.permission_epoch < parent.permission_epoch {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
                if canonical_cursor < to_sqlite_integer(parent.canonical_commit_cursor)?
                    || forget_cursor < to_sqlite_integer(parent.forget_fence_cursor)?
                {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
                if version.permission_epoch < parent.permission_epoch {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
                if canonical_cursor < to_sqlite_integer(parent.canonical_commit_cursor)?
                    || forget_cursor < to_sqlite_integer(parent.forget_fence_cursor)?
                {
                    return Err(ContextVersionStoreError::SequenceConflict);
                }
            }
        }

        let version_json = serde_json::to_string(version)
            .map_err(|error| ContextVersionStoreError::Sqlite(error.to_string()))?;
        tx.connection().execute(
            "INSERT INTO context_versions
           (context_version_id, context_id, sequence, parent_version_id, version_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                version.context_version_id.as_str(),
                version.context_id.as_str(),
                sequence,
                version.parent_version_id.as_ref().map(OpaqueId::as_str),
                version_json
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn record_forget_fence(
        &mut self,
        ref_kind: &str,
        ref_id: &str,
        fence_cursor: u64,
    ) -> Result<(), ContextVersionStoreError> {
        if !matches!(ref_kind, "FactRevision" | "ClaimRevision" | "ConflictSet") {
            return Err(ContextVersionStoreError::Sqlite(
                "invalid forget-fence reference kind".into(),
            ));
        }
        if ref_id.trim().is_empty() {
            return Err(DomainError::EmptyId.into());
        }
        let cursor = to_sqlite_integer(fence_cursor)?;
        self.connection.execute(
            "INSERT INTO context_forget_fences(ref_kind, ref_id, fence_cursor)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(ref_kind, ref_id) DO UPDATE SET
               fence_cursor = MAX(context_forget_fences.fence_cursor, excluded.fence_cursor)",
            params![ref_kind, ref_id, cursor],
        )?;
        Ok(())
    }

    pub fn load_version(
        &self,
        id: &OpaqueId,
    ) -> Result<ImmutableContextVersion, ContextVersionStoreError> {
        let tx = self.connection.unchecked_transaction()?;

        let version = tx
            .query_row(
                "SELECT context_version_id, context_id, sequence, parent_version_id, version_json
                 FROM context_versions
                 WHERE context_version_id = ?1",
                params![id.as_str()],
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
            .optional()?
            .map(decode_version_row_tuple)
            .transpose()?
            .ok_or(ContextVersionStoreError::NotFound)?;

        if version.context_version_id != *id {
            return Err(ContextVersionStoreError::CorruptedVersion(
                "stored context_version_id does not match lookup key".into(),
            ));
        }

        ensure_pinned_truth_not_forgotten(&tx, &version.pinned_truths)?;

        tx.commit()?;
        Ok(version)
    }

    pub fn load_latest_head(
        &self,
        context_id: &OpaqueId,
    ) -> Result<Option<ImmutableContextVersion>, ContextVersionStoreError> {
        let tx = self.connection.unchecked_transaction()?;

        let version = tx
            .query_row(
                "SELECT context_version_id, context_id, sequence, parent_version_id, version_json
                 FROM context_versions
                 WHERE context_id = ?1
                 ORDER BY sequence DESC
                 LIMIT 1",
                params![context_id.as_str()],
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
            .optional()?
            .map(decode_version_row_tuple)
            .transpose()?;

        let Some(version) = version else {
            tx.commit()?;
            return Ok(None);
        };

        if version.context_id != *context_id {
            return Err(ContextVersionStoreError::CorruptedVersion(
                "stored context_id does not match lookup key".into(),
            ));
        }

        ensure_pinned_truth_not_forgotten(&tx, &version.pinned_truths)?;

        tx.commit()?;
        Ok(Some(version))
    }
}

fn decode_version_row_tuple(
    row: (String, String, i64, Option<String>, String),
) -> Result<ImmutableContextVersion, ContextVersionStoreError> {
    let (context_version_id, context_id, sequence, parent_version_id, version_json) = row;

    let version = decode_version(&version_json)?;
    version
        .validate()
        .map_err(|error| ContextVersionStoreError::CorruptedVersion(error.to_string()))?;

    if context_version_id != version.context_version_id.as_str()
        || context_id != version.context_id.as_str()
        || i64::try_from(version.sequence).ok() != Some(sequence)
        || parent_version_id.as_deref() != version.parent_version_id.as_ref().map(OpaqueId::as_str)
    {
        return Err(ContextVersionStoreError::CorruptedVersion(
            "context version row metadata does not match its version payload".into(),
        ));
    }

    Ok(version)
}

fn to_sqlite_integer(value: u64) -> Result<i64, ContextVersionStoreError> {
    i64::try_from(value).map_err(|_| ContextVersionStoreError::SequenceConflict)
}

fn decode_version(json: &str) -> Result<ImmutableContextVersion, ContextVersionStoreError> {
    serde_json::from_str(json)
        .map_err(|error| ContextVersionStoreError::CorruptedVersion(error.to_string()))
}

fn ensure_pinned_truth_not_forgotten(
    connection: &Connection,
    pinned_truths: &[PinnedTruthRef],
) -> Result<(), ContextVersionStoreError> {
    for pinned in pinned_truths {
        let references = [
            pinned
                .fact_revision_ref
                .as_ref()
                .map(|reference| ("FactRevision", reference.as_str())),
            pinned
                .claim_revision_ref
                .as_ref()
                .map(|reference| ("ClaimRevision", reference.as_str())),
            pinned
                .conflict_set_id
                .as_ref()
                .map(|reference| ("ConflictSet", reference.as_str())),
        ];
        for (kind, id) in references.into_iter().flatten() {
            let fenced: bool = connection.query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM context_forget_fences
                   WHERE ref_kind = ?1 AND ref_id = ?2
                 )",
                params![kind, id],
                |row| row.get(0),
            )?;
            if fenced {
                return Err(ContextVersionStoreError::ForgottenReference);
            }
        }
    }
    Ok(())
}
