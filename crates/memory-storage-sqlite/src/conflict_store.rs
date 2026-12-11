use std::path::Path;
use std::time::Duration;

use memory_domain::{
    ConflictAdjudication, ConflictMember, ConflictSet, ConflictSetId, ConflictSetStatus,
    DomainError, ScopeRef, TimeValue, TypedSupersedes,
};
use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

use crate::uow::SqliteUnitOfWork;

/// Errors returned by the authoritative conflict and supersession store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConflictStoreError {
    Sqlite(String),
    Domain(DomainError),
    NotFound,
    AlreadyExists,
    VersionConflict,
    SupersedesCycleDetected,
    CorruptedAggregate(String),
}

impl std::fmt::Display for ConflictStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(message) => write!(formatter, "SQLite error: {message}"),
            Self::Domain(error) => write!(formatter, "domain validation error: {error:?}"),
            Self::NotFound => write!(formatter, "record not found"),
            Self::AlreadyExists => write!(formatter, "record already exists"),
            Self::VersionConflict => write!(formatter, "aggregate version conflict"),
            Self::SupersedesCycleDetected => write!(formatter, "supersession cycle detected"),
            Self::CorruptedAggregate(message) => {
                write!(formatter, "corrupted conflict aggregate: {message}")
            }
        }
    }
}

impl std::error::Error for ConflictStoreError {}

impl From<DomainError> for ConflictStoreError {
    fn from(error: DomainError) -> Self {
        Self::Domain(error)
    }
}

impl From<rusqlite::Error> for ConflictStoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

impl From<StorageError> for ConflictStoreError {
    fn from(error: StorageError) -> Self {
        Self::Sqlite(format!("{error:?}"))
    }
}

/// SQLite-backed authoritative persistence for ConflictSet and TypedSupersedes.
///
/// Every aggregate mutation uses an IMMEDIATE transaction and an explicit
/// optimistic version check. A failed operation leaves the prior row intact.
pub struct SqliteConflictStore {
    connection: Connection,
    supersedes_corrupted: bool,
}

impl SqliteConflictStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConflictStoreError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;",
        )?;

        // WAL is persistent for file-backed databases. SQLite may report
        // "memory" for in-memory databases, which are initialized separately.
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;

        let mut store = Self {
            connection,
            supersedes_corrupted: false,
        };
        store.initialize()?;
        store.supersedes_corrupted = Self::detect_supersedes_corruption(&store.connection)?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, ConflictStoreError> {
        let connection = Connection::open_in_memory()?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = MEMORY;",
        )?;

        let mut store = Self {
            connection,
            supersedes_corrupted: false,
        };
        store.initialize()?;
        store.supersedes_corrupted = Self::detect_supersedes_corruption(&store.connection)?;
        Ok(store)
    }

    /// Startup integrity gate: verifies denormalized `typed_supersedes` columns
    /// match `relation_json` once on `open()` so runtime queries stay strictly
    /// indexed (zero full-table scans) while still failing closed on offline
    /// tampering.
    fn detect_supersedes_corruption(connection: &Connection) -> Result<bool, ConflictStoreError> {
        let mut statement = connection.prepare(
            "SELECT supersedes_id, predecessor_id, successor_id, scope_json, relation_json
             FROM typed_supersedes",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if Self::decode_relation_row(row).is_err() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn initialize(&self) -> Result<(), ConflictStoreError> {
        self.connection.execute_batch(
            "PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS conflict_sets (
               conflict_set_id TEXT PRIMARY KEY,
               scope_namespace TEXT NOT NULL,
               status TEXT NOT NULL,
               aggregate_json TEXT NOT NULL,
               version INTEGER NOT NULL CHECK (version >= 1)
             );

             CREATE TABLE IF NOT EXISTS typed_supersedes (
               supersedes_id TEXT PRIMARY KEY,
               predecessor_id TEXT NOT NULL,
               successor_id TEXT NOT NULL,
               scope_json TEXT NOT NULL,
               relation_json TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS typed_supersedes_predecessor_idx
               ON typed_supersedes(predecessor_id);

             CREATE INDEX IF NOT EXISTS typed_supersedes_successor_idx
               ON typed_supersedes(successor_id);

             CREATE UNIQUE INDEX IF NOT EXISTS typed_supersedes_pair_idx
               ON typed_supersedes(predecessor_id, successor_id);",
        )?;
        Ok(())
    }

    fn status_text(status: &ConflictSetStatus) -> &'static str {
        match status {
            ConflictSetStatus::Open => "Open",
            ConflictSetStatus::Adjudicated => "Adjudicated",
            ConflictSetStatus::Closed => "Closed",
        }
    }

    fn encode<T: serde::Serialize>(value: &T) -> Result<String, ConflictStoreError> {
        serde_json::to_string(value).map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!("JSON serialization failed: {error}"))
        })
    }

    fn decode_aggregate(json: &str) -> Result<ConflictSet, ConflictStoreError> {
        let aggregate: ConflictSet = serde_json::from_str(json).map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "ConflictSet JSON deserialization failed: {error}"
            ))
        })?;

        aggregate.validate().map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "ConflictSet invariant validation failed: {error:?}"
            ))
        })?;

        Ok(aggregate)
    }

    fn decode_relation(json: &str) -> Result<TypedSupersedes, ConflictStoreError> {
        let relation: TypedSupersedes = serde_json::from_str(json).map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "TypedSupersedes JSON deserialization failed: {error}"
            ))
        })?;

        relation.validate().map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "TypedSupersedes invariant validation failed: {error:?}"
            ))
        })?;

        Ok(relation)
    }

    fn load_aggregate_from(
        connection: &Connection,
        id: &ConflictSetId,
    ) -> Result<(ConflictSet, i64), ConflictStoreError> {
        let row: Option<(String, i64)> = connection
            .query_row(
                "SELECT aggregate_json, version
                 FROM conflict_sets
                 WHERE conflict_set_id = ?1",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (json, version) = row.ok_or(ConflictStoreError::NotFound)?;
        if version < 1 {
            return Err(ConflictStoreError::CorruptedAggregate(format!(
                "invalid stored version {version}"
            )));
        }

        Ok((Self::decode_aggregate(&json)?, version))
    }

    pub fn create_conflict_set(
        &mut self,
        id: ConflictSetId,
        scope: ScopeRef,
        created_at: TimeValue,
    ) -> Result<(), ConflictStoreError> {
        id.validate()?;
        scope.validate()?;

        let aggregate = ConflictSet::new(id.clone(), scope.clone(), created_at)?;
        aggregate.validate()?;

        let json = Self::encode(&aggregate)?;
        let status = Self::status_text(aggregate.status());

        let transaction = SqliteUnitOfWork::begin(&mut self.connection)?;

        let exists: bool = transaction.connection().query_row(
            "SELECT EXISTS(
           SELECT 1 FROM conflict_sets WHERE conflict_set_id = ?1
         )",
            params![id.as_str()],
            |row| row.get(0),
        )?;

        if exists {
            return Err(ConflictStoreError::AlreadyExists);
        }

        transaction.connection().execute(
            "INSERT INTO conflict_sets (
           conflict_set_id, scope_namespace, status, aggregate_json, version
         ) VALUES (?1, ?2, ?3, ?4, 1)",
            params![id.as_str(), scope.namespace_key, status, json],
        )?;

        transaction.commit()?;
        Ok(())
    }

    pub fn load_conflict_set(&self, id: &ConflictSetId) -> Result<ConflictSet, ConflictStoreError> {
        let (aggregate, _) = Self::load_aggregate_from(&self.connection, id)?;
        Ok(aggregate)
    }

    /// Returns the current persisted aggregate version.
    pub fn conflict_set_version(&self, id: &ConflictSetId) -> Result<i64, ConflictStoreError> {
        let version: Option<i64> = self
            .connection
            .query_row(
                "SELECT version FROM conflict_sets WHERE conflict_set_id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()?;

        version.ok_or(ConflictStoreError::NotFound)
    }

    fn persist_mutation(
        connection: &Connection,
        id: &ConflictSetId,
        expected_version: i64,
        aggregate: &ConflictSet,
    ) -> Result<(), ConflictStoreError> {
        aggregate.validate()?;

        let json = Self::encode(aggregate)?;
        let status = Self::status_text(aggregate.status());

        let changed = connection.execute(
            "UPDATE conflict_sets
             SET status = ?1, aggregate_json = ?2, version = version + 1
             WHERE conflict_set_id = ?3 AND version = ?4",
            params![status, json, id.as_str(), expected_version],
        )?;

        if changed != 1 {
            return Err(ConflictStoreError::VersionConflict);
        }

        Ok(())
    }

    fn mutate_aggregate<F>(
        &mut self,
        id: &ConflictSetId,
        expected_version: i64,
        mutation: F,
    ) -> Result<i64, ConflictStoreError>
    where
        F: FnOnce(&mut ConflictSet) -> Result<(), DomainError>,
    {
        if expected_version < 1 {
            return Err(ConflictStoreError::VersionConflict);
        }

        let transaction = SqliteUnitOfWork::begin(&mut self.connection)?;

        let (mut aggregate, actual_version) =
            Self::load_aggregate_from(transaction.connection(), id)?;

        if actual_version != expected_version {
            return Err(ConflictStoreError::VersionConflict);
        }

        mutation(&mut aggregate)?;
        aggregate.validate()?;

        Self::persist_mutation(transaction.connection(), id, expected_version, &aggregate)?;

        transaction.commit()?;
        Ok(expected_version + 1)
    }

    pub fn add_conflict_member(
        &mut self,
        id: &ConflictSetId,
        expected_version: i64,
        member: ConflictMember,
    ) -> Result<i64, ConflictStoreError> {
        self.mutate_aggregate(id, expected_version, |aggregate| {
            aggregate.add_member(member)
        })
    }

    pub fn adjudicate_conflict_set(
        &mut self,
        id: &ConflictSetId,
        expected_version: i64,
        adjudication: ConflictAdjudication,
    ) -> Result<i64, ConflictStoreError> {
        self.mutate_aggregate(id, expected_version, |aggregate| {
            aggregate.adjudicate(adjudication)
        })
    }

    pub fn close_conflict_set(
        &mut self,
        id: &ConflictSetId,
        expected_version: i64,
        closed_at: TimeValue,
    ) -> Result<i64, ConflictStoreError> {
        self.mutate_aggregate(id, expected_version, |aggregate| aggregate.close(closed_at))
    }

    fn decode_relation_row(row: &rusqlite::Row<'_>) -> Result<TypedSupersedes, ConflictStoreError> {
        let col_supersedes_id: String = row.get(0)?;
        let col_predecessor_id: String = row.get(1)?;
        let col_successor_id: String = row.get(2)?;
        let scope_json: String = row.get(3)?;
        let relation_json: String = row.get(4)?;

        let relation = Self::decode_relation(&relation_json)?;

        let col_scope: ScopeRef = serde_json::from_str(&scope_json).map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "ScopeRef JSON deserialization failed: {error}"
            ))
        })?;

        col_scope.validate().map_err(|error| {
            ConflictStoreError::CorruptedAggregate(format!(
                "ScopeRef invariant validation failed: {error:?}"
            ))
        })?;

        if col_supersedes_id != relation.supersedes_id().as_str()
            || col_predecessor_id != relation.predecessor().as_str()
            || col_successor_id != relation.successor().as_str()
            || col_scope != *relation.scope()
        {
            return Err(ConflictStoreError::CorruptedAggregate(
                "typed_supersedes denormalized columns do not match relation_json".to_owned(),
            ));
        }

        Ok(relation)
    }

    fn has_supersedes_path_sql(
        connection: &Connection,
        start: &str,
        target: &str,
    ) -> Result<bool, ConflictStoreError> {
        if start == target {
            return Ok(true);
        }
        // Bounded indexed subgraph traversal using SQLite WITH RECURSIVE
        // without full-table scan or JSON deserialization under write lock.
        let reachable: bool = connection.query_row(
            "SELECT EXISTS(
                 WITH RECURSIVE reachable(node) AS (
                     SELECT ?1
                     UNION
                     SELECT ts.successor_id
                     FROM typed_supersedes ts
                     JOIN reachable r ON ts.predecessor_id = r.node
                 )
                 SELECT 1 FROM reachable WHERE node = ?2
             )",
            params![start, target],
            |row| row.get(0),
        )?;
        Ok(reachable)
    }

    pub fn record_supersedes(
        &mut self,
        relation: &TypedSupersedes,
    ) -> Result<(), ConflictStoreError> {
        if self.supersedes_corrupted {
            return Err(ConflictStoreError::CorruptedAggregate(
                "typed_supersedes integrity check failed on open".to_owned(),
            ));
        }
        relation.validate()?;

        let supersedes_id = relation.supersedes_id().as_str();
        let predecessor = relation.predecessor().as_str();
        let successor = relation.successor().as_str();
        let scope_json = Self::encode(relation.scope())?;
        let relation_json = Self::encode(relation)?;

        let transaction = SqliteUnitOfWork::begin(&mut self.connection)?;

        let duplicate_id: bool = transaction.connection().query_row(
            "SELECT EXISTS(
           SELECT 1 FROM typed_supersedes WHERE supersedes_id = ?1
         )",
            params![supersedes_id],
            |row| row.get(0),
        )?;

        if duplicate_id {
            return Err(ConflictStoreError::AlreadyExists);
        }

        let duplicate_pair: bool = transaction.connection().query_row(
            "SELECT EXISTS(
           SELECT 1 FROM typed_supersedes
           WHERE predecessor_id = ?1 AND successor_id = ?2
         )",
            params![predecessor, successor],
            |row| row.get(0),
        )?;

        if duplicate_pair {
            return Err(ConflictStoreError::AlreadyExists);
        }

        if Self::has_supersedes_path_sql(transaction.connection(), successor, predecessor)? {
            return Err(ConflictStoreError::SupersedesCycleDetected);
        }

        transaction.connection().execute(
            "INSERT INTO typed_supersedes (
           supersedes_id, predecessor_id, successor_id, scope_json, relation_json
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                supersedes_id,
                predecessor,
                successor,
                scope_json,
                relation_json
            ],
        )?;

        transaction.commit()?;
        Ok(())
    }

    pub fn load_supersedes(
        &self,
        id: &memory_domain::SupersedesId,
    ) -> Result<TypedSupersedes, ConflictStoreError> {
        if self.supersedes_corrupted {
            return Err(ConflictStoreError::CorruptedAggregate(
                "typed_supersedes integrity check failed on open".to_owned(),
            ));
        }
        let relation = self
            .connection
            .query_row(
                "SELECT supersedes_id, predecessor_id, successor_id, scope_json, relation_json
                 FROM typed_supersedes
                 WHERE supersedes_id = ?1",
                params![id.as_str()],
                |row| Ok(Self::decode_relation_row(row)),
            )
            .optional()?
            .transpose()?;
        relation.ok_or(ConflictStoreError::NotFound)
    }

    pub fn list_supersedes_from(
        &self,
        predecessor: &memory_domain::FactRevisionRef,
    ) -> Result<Vec<TypedSupersedes>, ConflictStoreError> {
        if self.supersedes_corrupted {
            return Err(ConflictStoreError::CorruptedAggregate(
                "typed_supersedes integrity check failed on open".to_owned(),
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT supersedes_id, predecessor_id, successor_id, scope_json, relation_json
             FROM typed_supersedes
             WHERE predecessor_id = ?1
             ORDER BY supersedes_id",
        )?;

        let mut rows = statement.query(params![predecessor.as_str()])?;
        let mut relations = Vec::new();

        while let Some(row) = rows.next()? {
            let relation = Self::decode_relation_row(row)?;
            relations.push(relation);
        }

        Ok(relations)
    }
}
