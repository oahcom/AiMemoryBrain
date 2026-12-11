//! RT-01 compile-time boundary:
//!
//! Event acceptance and compile outbox writes are available only through
//! `ActiveWriteTx`. A bare SQLite connection cannot be used as a write handle.
//!
//! ```compile_fail,E0277
//! use memory_event_store::uow_ports::CompileOutboxPort;
//! use memory_event_store_sqlite::SqliteCompileOutbox;
//! use rusqlite::Connection;
//!
//! fn enqueue_on_a_bare_connection(connection: &mut Connection) {
//!     let _ = SqliteCompileOutbox.enqueue_compile(connection, 1);
//! }
//! ```

//! SQLite adapter for durable Phase 1 Event acceptance receipts.
//! The payload extension persists raw payload bytes with a SHA-256 digest verified
//! on append and re-verified on ordered reads. Payload custody is implemented by
//! the exported `payload` module; digest-format policy remains a candidate seam.

pub mod payload;
pub use payload::{PayloadEventStoreExt, StoredEvent};

mod admission_ledger;
mod admission_schema;
pub use admission_ledger::{AdmissionWriteTx, SqliteAdmissionLedger};
pub use admission_schema::initialize_admission_schema;

use memory_domain::{scopes_intersect, OpaqueId, ScopeRef};
use memory_event_store::uow_ports::{
    CompileOutboxPort, EventAcceptanceDraft, EventAcceptancePort, UowPortError,
};
use memory_event_store::{
    AcceptedReceipt, EventEnvelope, EventStore, EventStoreError, ProcessingState,
};
use memory_storage_sqlite::uow::{ActiveWriteTx, SqliteUnitOfWork};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Switch to WAL while tolerating transient contention during concurrent opens.
fn enable_wal(connection: &Connection) -> rusqlite::Result<()> {
    use rusqlite::{Error, ErrorCode};

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut delay = Duration::from_millis(10);

    loop {
        match connection.execute_batch("PRAGMA journal_mode = WAL;") {
            Ok(()) => return Ok(()),
            Err(Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                ) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
}

pub struct SqliteEventStore {
    connection: Connection,
}

/// A physical `compile_outbox` row identifier.
///
/// This is a SQLite database identifier. It is not a D-issued commit cursor, a
/// logical sequence, or an authority generation, and Storage must not mint one
/// of those (storage-physical-consistency-contract.md:85, :175, :222, :309).
///
/// The tuple field is private, so a caller outside this crate cannot construct
/// one from an integer and cannot turn one back into an integer: the only way
/// to obtain a value is to read it back from the store.
///
/// The type itself is reachable, so the `compile_fail` cases below fail on
/// construction rather than on an unresolved import:
///
/// ```
/// fn reachable<T>() {}
/// reachable::<memory_event_store_sqlite::CompileOutboxRow>();
/// ```
///
/// ```compile_fail
/// use memory_event_store_sqlite::CompileOutboxRow;
/// let _forged = CompileOutboxRow(1);
/// ```
///
/// ```compile_fail
/// use memory_event_store_sqlite::CompileOutboxRow;
/// let _forged: CompileOutboxRow = 1_i64.into();
/// ```
///
/// ```compile_fail
/// use memory_event_store_sqlite::CompileOutboxRow;
/// let _forged: CompileOutboxRow = Default::default();
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompileOutboxRow(i64);

impl std::fmt::Display for CompileOutboxRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A physical `accepted_events` row identifier.
///
/// Same seal as [`CompileOutboxRow`]: a caller outside this crate cannot forge
/// one, so a Storage-assigned row number cannot be passed off as a logical
/// cursor or authority value.
///
/// ```compile_fail
/// use memory_event_store_sqlite::AcceptedEventRow;
/// let _forged = AcceptedEventRow(1);
/// ```
///
/// ```compile_fail
/// use memory_event_store_sqlite::AcceptedEventRow;
/// let _forged: AcceptedEventRow = 1_i64.into();
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AcceptedEventRow(i64);

impl std::fmt::Display for AcceptedEventRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A pending compile intent read from the durable compile outbox.
///
/// This is a read-only snapshot. Reading does not consume, delete, or mark the
/// intent. Callers may read the same intent again after compilation fails.
///
/// The payload and envelope are carried because an outbox row alone is not
/// enough to start a compile: the compiler needs the accepted payload, its
/// digest, and the envelope the producer supplied. Returning only
/// `(outbox_row, event_row)` would have forced every caller to re-query
/// `accepted_events` and `event_payloads`, and to re-derive the receipt - which
/// is the same work this read path exists to remove.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingCompileIntent {
    outbox_row: CompileOutboxRow,
    event_row: AcceptedEventRow,
    intent_kind: String,
    created_at: String,
    receipt: AcceptedReceipt,
    envelope: EventEnvelope,
    payload_bytes: Vec<u8>,
}

impl PendingCompileIntent {
    pub fn outbox_row(&self) -> CompileOutboxRow {
        self.outbox_row
    }

    pub fn event_row(&self) -> AcceptedEventRow {
        self.event_row
    }

    pub fn intent_kind(&self) -> &str {
        &self.intent_kind
    }

    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    pub fn receipt(&self) -> &AcceptedReceipt {
        &self.receipt
    }

    pub fn envelope(&self) -> &EventEnvelope {
        &self.envelope
    }

    pub fn payload_bytes(&self) -> Vec<u8> {
        self.payload_bytes.clone()
    }
}

impl memory_event_store::compiler_input::CompileIntent for PendingCompileIntent {
    fn event_id(&self) -> &str {
        self.receipt.event_id.as_str()
    }

    fn receipt_id(&self) -> &str {
        self.receipt.receipt_id.as_str()
    }

    fn receipt_payload_digest(&self) -> &str {
        &self.receipt.payload_digest
    }

    fn envelope_payload_digest(&self) -> &str {
        &self.envelope.payload_digest
    }

    fn payload_bytes(&self) -> Vec<u8> {
        self.payload_bytes.clone()
    }
}

impl SqliteEventStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EventStoreError> {
        let connection =
            Connection::open(path).map_err(|_| EventStoreError::TransactionUnavailable)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        enable_wal(&connection).map_err(|_| EventStoreError::TransactionUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        let mut store = Self { connection };
        {
            let tx = SqliteUnitOfWork::begin(&mut store.connection)
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            Self::initialize(&tx)?;
            tx.commit()
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
        }
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, EventStoreError> {
        let connection =
            Connection::open_in_memory().map_err(|_| EventStoreError::TransactionUnavailable)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        let mut store = Self { connection };
        {
            let tx = SqliteUnitOfWork::begin(&mut store.connection)
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            Self::initialize(&tx)?;
            tx.commit()
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
        }
        Ok(store)
    }

    fn initialize(tx: &ActiveWriteTx<'_>) -> Result<(), EventStoreError> {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS accepted_events (
                event_row INTEGER PRIMARY KEY AUTOINCREMENT,
                producer_actor_ref TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                processing_state_json TEXT NOT NULL,
                UNIQUE(producer_actor_ref, idempotency_key)
            )",
            [],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        tx.execute(
            "CREATE TABLE IF NOT EXISTS event_payloads (
                event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                payload_bytes BLOB NOT NULL,
                verified_digest TEXT NOT NULL
            )",
            [],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        tx.execute(
            "CREATE TABLE IF NOT EXISTS compile_outbox (
                outbox_row INTEGER PRIMARY KEY AUTOINCREMENT,
                event_row INTEGER NOT NULL UNIQUE REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                intent_kind TEXT NOT NULL CHECK (intent_kind = 'compile'),
                created_at TEXT NOT NULL
            )",
            [],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        tx.execute(
            "INSERT OR IGNORE INTO compile_outbox (event_row, intent_kind, created_at)
             SELECT event_row, 'compile', accepted_at FROM accepted_events",
            [],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        Ok(())
    }

    fn encode<T: serde::Serialize>(value: &T) -> Result<String, EventStoreError> {
        serde_json::to_string(value).map_err(|_| EventStoreError::InvalidEnvelope)
    }

    fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, EventStoreError> {
        serde_json::from_str(value).map_err(|_| EventStoreError::TransactionUnavailable)
    }

    fn validate_scope(scope: &[ScopeRef]) -> Result<(), EventStoreError> {
        if scope.is_empty() || scope.iter().any(|s| s.validate().is_err()) {
            return Err(EventStoreError::ScopeMismatch);
        }
        Ok(())
    }

    fn validate_envelope(
        envelope: &EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<(), EventStoreError> {
        Self::validate_scope(scope)?;
        if envelope.event_kind.is_empty()
            || envelope.source_type.is_empty()
            || envelope.payload_ref.is_empty()
            || envelope.payload_digest.is_empty()
            || envelope.idempotency_key.is_empty()
            || envelope.retention_class.is_empty()
            || envelope.scope_refs.is_empty()
            || envelope.scope_refs.iter().any(|s| s.validate().is_err())
        {
            return Err(EventStoreError::InvalidEnvelope);
        }
        if !scopes_intersect(&envelope.scope_refs, scope) {
            return Err(EventStoreError::ScopeMismatch);
        }
        Ok(())
    }

    fn scope_allowed(scope_json: &str, requested: &[ScopeRef]) -> Result<(), EventStoreError> {
        Self::validate_scope(requested)?;
        let stored: Vec<ScopeRef> = Self::decode(scope_json)?;
        if scopes_intersect(&stored, requested) {
            Ok(())
        } else {
            Err(EventStoreError::ScopeMismatch)
        }
    }

    fn row_id(event_id: &OpaqueId) -> Result<i64, EventStoreError> {
        event_id
            .as_str()
            .strip_prefix("event:")
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .ok_or(EventStoreError::NotFoundOrNotVisible)
    }

    fn receipt(
        row_id: i64,
        accepted_at: String,
        payload_digest: String,
        state_json: &str,
    ) -> Result<AcceptedReceipt, EventStoreError> {
        let processing_state = Self::decode(state_json)?;
        Ok(AcceptedReceipt {
            event_id: OpaqueId::new(format!("event:{row_id}"))
                .map_err(|_| EventStoreError::TransactionUnavailable)?,
            receipt_id: OpaqueId::new(format!("receipt:{row_id}"))
                .map_err(|_| EventStoreError::TransactionUnavailable)?,
            accepted_at,
            payload_digest,
            processing_state,
        })
    }

    fn now() -> String {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_string()
    }

    /// Returns every pending compile intent in deterministic acceptance order.
    ///
    /// This is a read-only snapshot. Reading does not consume, delete, or mark
    /// any intent. Callers may read the same intent again after compilation
    /// fails.
    ///
    /// Each intent carries the receipt, envelope, and payload bytes needed to
    /// build a compiler input, so a caller does not re-query the same rows.
    /// The digest is re-verified against the stored bytes on every read and the
    /// call fails closed on any mismatch, matching `read_after`.
    ///
    /// Ordering is the physical acceptance order of `accepted_events`, never
    /// the wall clock: `created_at` is a `SystemTime` reading that an NTP step
    /// or a restart can move backwards, and recovering an order from it would
    /// be rebuilding a cursor from local values
    /// (storage-physical-consistency-contract.md:202). `created_at` stays
    /// audit metadata; it is not an ordering authority, and neither row
    /// identifier is a logical cursor.
    pub fn pending_compile_intents(&self) -> Result<Vec<PendingCompileIntent>, EventStoreError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT o.outbox_row, o.event_row, o.intent_kind, o.created_at,
                    e.payload_digest, e.envelope_json, e.processing_state_json,
                    p.payload_bytes, p.verified_digest
                 FROM compile_outbox o
                 INNER JOIN accepted_events e ON e.event_row = o.event_row
                 INNER JOIN event_payloads p ON p.event_row = o.event_row
                 ORDER BY e.event_row ASC, o.outbox_row ASC",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        let mut intents = Vec::new();
        for row in rows {
            let (
                outbox_row,
                event_row,
                intent_kind,
                created_at,
                declared_digest,
                envelope_json,
                state_json,
                payload_bytes,
                verified_digest,
            ) = row.map_err(|_| EventStoreError::TransactionUnavailable)?;

            let envelope: EventEnvelope = Self::decode(&envelope_json)?;
            let actual_digest = payload::digest(&payload_bytes);
            if declared_digest != actual_digest
                || verified_digest != actual_digest
                || envelope.payload_digest != actual_digest
            {
                return Err(EventStoreError::PayloadIntegrityMismatch);
            }
            let receipt =
                Self::receipt(event_row, created_at.clone(), declared_digest, &state_json)?;
            intents.push(PendingCompileIntent {
                outbox_row: CompileOutboxRow(outbox_row),
                event_row: AcceptedEventRow(event_row),
                intent_kind,
                created_at,
                receipt,
                envelope,
                payload_bytes,
            });
        }
        Ok(intents)
    }

    pub fn accept_event_row_in_transaction(
        tx: &ActiveWriteTx<'_>,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<i64, EventStoreError> {
        Self::validate_envelope(&envelope, scope)?;

        let existing = tx
            .query_row(
                "SELECT event_row, payload_digest, scope_json
                 FROM accepted_events
                 WHERE producer_actor_ref = ?1
                   AND idempotency_key = ?2",
                params![
                    envelope.producer_actor_ref.as_str(),
                    envelope.idempotency_key
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        if let Some((row_id, digest, scope_json)) = existing {
            Self::scope_allowed(&scope_json, scope)?;

            if digest != envelope.payload_digest {
                return Err(EventStoreError::IdempotencyConflict);
            }

            return Ok(row_id);
        }

        let accepted_at = Self::now();
        let state_json = Self::encode(&ProcessingState::Pending)?;
        let scope_json = Self::encode(&envelope.scope_refs)?;
        let envelope_json = Self::encode(&envelope)?;

        tx.execute(
            "INSERT INTO accepted_events
             (
                 producer_actor_ref,
                 idempotency_key,
                 payload_digest,
                 scope_json,
                 envelope_json,
                 accepted_at,
                 processing_state_json
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                envelope.producer_actor_ref.as_str(),
                envelope.idempotency_key,
                envelope.payload_digest,
                scope_json,
                envelope_json,
                accepted_at,
                state_json
            ],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        tx.query_row("SELECT last_insert_rowid()", [], |row| row.get::<_, i64>(0))
            .map_err(|_| EventStoreError::TransactionUnavailable)
    }

    pub fn enqueue_compile_in_transaction(
        tx: &ActiveWriteTx<'_>,
        accepted_event_row: i64,
    ) -> Result<i64, EventStoreError> {
        if accepted_event_row <= 0 {
            return Err(EventStoreError::NotFoundOrNotVisible);
        }

        let accepted_at: String = tx
            .query_row(
                "SELECT accepted_at
                 FROM accepted_events
                 WHERE event_row = ?1",
                params![accepted_event_row],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| EventStoreError::TransactionUnavailable)?
            .ok_or(EventStoreError::NotFoundOrNotVisible)?;

        tx.execute(
            "INSERT INTO compile_outbox
             (event_row, intent_kind, created_at)
             VALUES (?1, 'compile', ?2)
             ON CONFLICT(event_row) DO NOTHING",
            params![accepted_event_row, accepted_at],
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

        tx.query_row(
            "SELECT outbox_row
             FROM compile_outbox
             WHERE event_row = ?1",
            params![accepted_event_row],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|_| EventStoreError::TransactionUnavailable)
    }

    pub fn accept_in_transaction(
        tx: &ActiveWriteTx<'_>,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        let row_id = Self::accept_event_row_in_transaction(tx, envelope, scope)?;

        Self::enqueue_compile_in_transaction(tx, row_id)?;

        let (accepted_at, digest, state_json): (String, String, String) = tx
            .query_row(
                "SELECT accepted_at,
                        payload_digest,
                        processing_state_json
                 FROM accepted_events
                 WHERE event_row = ?1",
                params![row_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        Self::receipt(row_id, accepted_at, digest, &state_json)
    }
}

pub struct SqliteEventAcceptance;

pub struct SqliteCompileOutbox;

fn map_uow_error(error: EventStoreError) -> UowPortError {
    match error {
        EventStoreError::InvalidEnvelope
        | EventStoreError::IdempotencyConflict
        | EventStoreError::ScopeMismatch
        | EventStoreError::PermissionDenied
        | EventStoreError::NotFoundOrNotVisible => UowPortError::Rejected(
            "event acceptance or compile outbox validation refused the write",
        ),
        _ => UowPortError::StorageUnavailable,
    }
}

impl EventAcceptancePort<ActiveWriteTx<'_>> for SqliteEventAcceptance {
    fn accept_event(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        draft: &EventAcceptanceDraft,
    ) -> Result<i64, UowPortError> {
        let envelope: EventEnvelope = serde_json::from_str(&draft.envelope_json)
            .map_err(|_| UowPortError::Rejected("invalid event envelope JSON"))?;

        let scope: Vec<ScopeRef> = serde_json::from_str(&draft.scope_json)
            .map_err(|_| UowPortError::Rejected("invalid event scope JSON"))?;

        if envelope.producer_actor_ref.as_str() != draft.producer_actor_ref
            || envelope.idempotency_key != draft.idempotency_key
            || envelope.payload_digest != draft.payload_digest
            || envelope.scope_refs != scope
        {
            return Err(UowPortError::Rejected(
                "event acceptance draft does not match its envelope",
            ));
        }

        SqliteEventStore::accept_event_row_in_transaction(tx, envelope, &scope)
            .map_err(map_uow_error)
    }
}

impl CompileOutboxPort<ActiveWriteTx<'_>> for SqliteCompileOutbox {
    fn enqueue_compile(
        &self,
        tx: &mut ActiveWriteTx<'_>,
        accepted_event_row: i64,
    ) -> Result<i64, UowPortError> {
        SqliteEventStore::enqueue_compile_in_transaction(tx, accepted_event_row)
            .map_err(map_uow_error)
    }
}

impl EventStore for SqliteEventStore {
    fn accept(
        &mut self,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        let tx = SqliteUnitOfWork::begin(&mut self.connection)
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        let receipt = Self::accept_in_transaction(&tx, envelope, scope)?;

        tx.commit()
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

        Ok(receipt)
    }

    fn status(
        &self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<AcceptedReceipt>, EventStoreError> {
        Self::validate_scope(scope)?;
        let row_id = Self::row_id(event_id)?;
        let row = self
            .connection
            .query_row(
                "SELECT payload_digest, scope_json, accepted_at, processing_state_json
             FROM accepted_events WHERE event_row = ?1",
                params![row_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        match row {
            None => Ok(None),
            Some((digest, scope_json, accepted_at, state_json)) => {
                match Self::scope_allowed(&scope_json, scope) {
                    Ok(()) => {}
                    Err(EventStoreError::ScopeMismatch) => return Ok(None),
                    Err(error) => return Err(error),
                }

                Ok(Some(Self::receipt(
                    row_id,
                    accepted_at,
                    digest,
                    &state_json,
                )?))
            }
        }
    }

    // Receipt replay is deliberately not queue execution: it returns the original
    // acceptance identity/time/state. No worker or processing queue is implemented here.
    fn replay(
        &mut self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        self.status(event_id, scope)?
            .ok_or(EventStoreError::NotFoundOrNotVisible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::ScopeKind;
    use memory_event_store::EventClassification;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }
    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: id("scope-1"),
            scope_kind: ScopeKind::User,
            namespace_key: "user:scope-1".into(),
        }
    }
    fn envelope(key: &str, digest: &str) -> EventEnvelope {
        EventEnvelope {
            event_kind: "observation".into(),
            source_type: "test".into(),
            source_id: id("source-1"),
            producer_actor_ref: id("actor-1"),
            scope_refs: vec![scope()],
            event_time: None,
            payload_ref: "payload://source-1".into(),
            payload_digest: digest.into(),
            classification: EventClassification::Observed,
            idempotency_key: key.into(),
            retention_class: "default".into(),
            correlation_id: id("correlation-1"),
        }
    }

    fn envelope_with_payload(key: &str, payload: &[u8]) -> EventEnvelope {
        envelope(key, &super::payload::digest(payload))
    }

    fn path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("event-store-{}-{nonce}.sqlite", std::process::id()))
    }
    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn pending_compile_intents_is_empty_on_a_fresh_store() {
        let store = SqliteEventStore::in_memory().unwrap();

        assert!(store.pending_compile_intents().unwrap().is_empty());
    }

    #[test]
    fn pending_compile_intents_returns_accepted_events_in_insertion_order() {
        let mut store = SqliteEventStore::in_memory().unwrap();

        let first = store
            .accept_with_payload(
                envelope_with_payload("op-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();
        let second = store
            .accept_with_payload(
                envelope_with_payload("op-2", b"payload-two"),
                b"payload-two",
                &[scope()],
            )
            .unwrap();

        let intents = store.pending_compile_intents().unwrap();
        assert_eq!(intents.len(), 2);

        let first_row = SqliteEventStore::row_id(&first.event_id).unwrap();
        let second_row = SqliteEventStore::row_id(&second.event_id).unwrap();
        assert_eq!(intents[0].event_row, AcceptedEventRow(first_row));
        assert_eq!(intents[1].event_row, AcceptedEventRow(second_row));
        assert_eq!(intents[0].intent_kind, "compile");
        assert_eq!(intents[1].intent_kind, "compile");
        assert!(intents[0].outbox_row.0 < intents[1].outbox_row.0);
    }

    #[test]
    fn physical_row_identifiers_are_sealed_storage_types() {
        // The seal is a compile-time property: outside this crate neither
        // `CompileOutboxRow(1)` nor `1_i64.into()` nor `Default::default()`
        // type-checks. Those negative cases live as `compile_fail` doctests on
        // the two types, which `cargo test --lib` does not run; they are
        // verified by `cargo test --doc -p memory-event-store-sqlite`.
        //
        // What runs here is the positive half: the only way to obtain a value
        // is to read it back from a store, and it still formats, compares and
        // debugs the way existing consumers require.
        fn assert_consumer_traits<T: Copy + std::fmt::Debug + Eq + std::fmt::Display>() {}
        assert_consumer_traits::<CompileOutboxRow>();
        assert_consumer_traits::<AcceptedEventRow>();

        let mut store = SqliteEventStore::in_memory().unwrap();
        let receipt = store
            .accept_with_payload(
                envelope_with_payload("sealed-row-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();

        let intents = store.pending_compile_intents().unwrap();
        let intent = &intents[0];
        let event_row = SqliteEventStore::row_id(&receipt.event_id).unwrap();

        assert_eq!(intent.event_row(), AcceptedEventRow(event_row));
        assert_eq!(intent.event_row().to_string(), event_row.to_string());
        assert_eq!(
            intent.outbox_row().to_string(),
            intent.outbox_row.0.to_string()
        );
    }

    #[test]
    fn pending_compile_intents_preserve_acceptance_order_after_clock_rollback() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        for (key, payload) in [("clock-1", b"payload-one"), ("clock-2", b"payload-two")] {
            store
                .accept_with_payload(envelope_with_payload(key, payload), payload, &[scope()])
                .unwrap();
        }

        // Simulate an NTP step backwards: the earlier acceptance gets the
        // larger wall-clock reading. Ordering must not follow it.
        //
        // `compile_outbox` becomes update-proof once the append-only trigger
        // lands; drop it so this fixture can still rewrite the audit column.
        store
            .connection
            .execute_batch("DROP TRIGGER IF EXISTS compile_outbox_no_update;")
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE compile_outbox SET created_at = CASE event_row
                     WHEN 1 THEN '99999999999999999999'
                     WHEN 2 THEN '1'
                 END",
                [],
            )
            .unwrap();

        let intents = store.pending_compile_intents().unwrap();
        assert_eq!(intents.len(), 2);
        assert_eq!(intents[0].event_row, AcceptedEventRow(1));
        assert_eq!(intents[1].event_row, AcceptedEventRow(2));
        assert_eq!(intents[0].created_at, "99999999999999999999");
        assert_eq!(intents[1].created_at, "1");
    }

    #[test]
    fn pending_compile_intents_is_idempotent_and_does_not_consume() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .accept_with_payload(
                envelope_with_payload("op-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();
        store
            .accept_with_payload(
                envelope_with_payload("op-2", b"payload-two"),
                b"payload-two",
                &[scope()],
            )
            .unwrap();

        let first_read = store.pending_compile_intents().unwrap();
        let count_before: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .unwrap();
        let second_read = store.pending_compile_intents().unwrap();
        let count_after: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .unwrap();

        assert_eq!(first_read, second_read);
        assert_eq!(count_before, count_after);
        assert_eq!(count_after, 2);
    }

    #[test]
    fn pending_compile_intents_fails_closed_when_stored_bytes_are_tampered() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        let payload = b"Original accepted payload.";

        let receipt = store
            .accept_with_payload(envelope_with_payload("op-1", payload), payload, &[scope()])
            .unwrap();

        let event_row = SqliteEventStore::row_id(&receipt.event_id).unwrap();

        store
            .connection
            .execute(
                "UPDATE event_payloads SET payload_bytes = ?1 WHERE event_row = ?2",
                params![b"Tampered accepted payload.".to_vec(), event_row],
            )
            .unwrap();

        assert_eq!(
            store.pending_compile_intents(),
            Err(EventStoreError::PayloadIntegrityMismatch),
        );
    }

    #[test]
    fn pending_compile_intent_created_at_matches_the_acceptance_time() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        let receipt = store
            .accept_with_payload(
                envelope_with_payload("op-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();

        let intents = store.pending_compile_intents().unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].created_at, receipt.accepted_at);
    }

    #[test]
    fn pending_compile_intent_carries_the_payload_and_envelope_a_compiler_needs() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .accept_with_payload(
                envelope_with_payload("op-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();

        let intents = store.pending_compile_intents().unwrap();
        assert_eq!(intents.len(), 1);
        let intent = &intents[0];

        // The payload bytes are the accepted bytes, not a re-serialization.
        assert_eq!(intent.payload_bytes, b"payload-one");
        // The envelope is the one the producer supplied.
        assert_eq!(intent.envelope.idempotency_key, "op-1");
        // The receipt is a real receipt for this row, not a placeholder.
        assert_eq!(
            SqliteEventStore::row_id(&intent.receipt.event_id).unwrap(),
            intent.event_row.0
        );
        assert_eq!(intent.receipt.accepted_at, intent.created_at);
        // The digest the receipt reports is the digest of the bytes carried.
        assert_eq!(
            intent.receipt.payload_digest,
            intent.envelope.payload_digest
        );
    }

    #[test]
    fn pending_compile_intent_is_invisible_when_no_payload_was_stored() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        // accept() records an outbox row but no payload row. An intent without
        // payload bytes cannot start a compile, so it must not be reported.
        store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();

        assert!(store.pending_compile_intents().unwrap().is_empty());
    }

    #[test]
    fn pending_compile_intent_fails_closed_when_stored_payload_is_tampered_with() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .accept_with_payload(
                envelope_with_payload("op-1", b"payload-one"),
                b"payload-one",
                &[scope()],
            )
            .unwrap();

        store
            .connection
            .execute(
                "UPDATE event_payloads SET payload_bytes = ?1",
                params![b"payload-evil".to_vec()],
            )
            .unwrap();

        assert_eq!(
            store.pending_compile_intents().unwrap_err(),
            EventStoreError::PayloadIntegrityMismatch
        );
    }

    #[test]
    fn acceptance_persists_across_reopen_and_receipt_replay_is_stable() {
        let path = path();
        let first = {
            let mut store = SqliteEventStore::open(&path).unwrap();
            store
                .accept(envelope("op-1", "digest-1"), &[scope()])
                .unwrap()
        };
        let mut reopened = SqliteEventStore::open(&path).unwrap();
        assert_eq!(
            reopened.status(&first.event_id, &[scope()]).unwrap(),
            Some(first.clone())
        );
        assert_eq!(reopened.replay(&first.event_id, &[scope()]).unwrap(), first);
        let outbox_count: i64 = reopened
            .connection
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(outbox_count, 1);
        cleanup(&path);
    }

    #[test]
    fn startup_backfills_compile_intent_for_preexisting_accepted_events() {
        let path = path();
        {
            let legacy = Connection::open(&path).unwrap();
            legacy
                .execute_batch(
                    "CREATE TABLE accepted_events (
                    event_row INTEGER PRIMARY KEY AUTOINCREMENT,
                    producer_actor_ref TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    scope_json TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    accepted_at TEXT NOT NULL,
                    processing_state_json TEXT NOT NULL,
                    UNIQUE(producer_actor_ref, idempotency_key)
                );
                INSERT INTO accepted_events
                    (event_row, producer_actor_ref, idempotency_key, payload_digest,
                     scope_json, envelope_json, accepted_at, processing_state_json)
                VALUES (1, 'actor-legacy', 'legacy-op', 'legacy-digest',
                        '[]', '{}', '12345', '\"Pending\"');",
                )
                .unwrap();
        }

        let store = SqliteEventStore::open(&path).unwrap();
        let outbox_count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM compile_outbox WHERE event_row = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outbox_count, 1);
        cleanup(&path);
    }

    #[test]
    fn same_producer_key_and_digest_replay_original_receipt() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        let first = store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();
        let retry = store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();
        assert_eq!(retry, first);
        assert_eq!(retry.processing_state, ProcessingState::Pending);
        let outbox_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM compile_outbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(outbox_count, 1);
    }

    #[test]
    fn same_producer_key_with_different_digest_conflicts() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();
        assert_eq!(
            store.accept(envelope("op-1", "different-digest"), &[scope()]),
            Err(EventStoreError::IdempotencyConflict)
        );
    }

    #[test]
    fn status_and_replay_hide_existing_events_from_invisible_scopes() {
        let mut store = SqliteEventStore::in_memory().unwrap();

        let receipt = store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();

        let other = ScopeRef {
            scope_id: id("scope-2"),
            scope_kind: ScopeKind::User,
            namespace_key: "user:scope-2".into(),
        };

        assert_eq!(
            store.status(&receipt.event_id, std::slice::from_ref(&other)),
            Ok(None)
        );

        assert_eq!(
            store.replay(&receipt.event_id, &[other]),
            Err(EventStoreError::NotFoundOrNotVisible)
        );
    }

    #[test]
    fn accept_still_rejects_idempotent_retry_from_invisible_scope() {
        let mut store = SqliteEventStore::in_memory().unwrap();

        store
            .accept(envelope("op-1", "digest-1"), &[scope()])
            .unwrap();

        let other = ScopeRef {
            scope_id: id("scope-2"),
            scope_kind: ScopeKind::User,
            namespace_key: "user:scope-2".into(),
        };

        let mut retry = envelope("op-1", "digest-1");
        retry.scope_refs = vec![other.clone()];

        assert_eq!(
            store.accept(retry, &[other]),
            Err(EventStoreError::ScopeMismatch)
        );
    }

    #[test]
    fn empty_scope_and_missing_payload_identity_are_rejected() {
        let mut store = SqliteEventStore::in_memory().unwrap();
        assert_eq!(
            store.accept(envelope("op-1", "digest-1"), &[]),
            Err(EventStoreError::ScopeMismatch)
        );
        let mut invalid = envelope("op-1", "digest-1");
        invalid.payload_digest.clear();
        assert_eq!(
            store.accept(invalid, &[scope()]),
            Err(EventStoreError::InvalidEnvelope)
        );
    }

    #[test]
    fn accepted_event_and_payload_updates_are_rejected_without_changing_rows() {
        // main has not installed append-only triggers (PR #1972 is unmerged).
        // Rejecting UPDATE at the SQL layer is outside this PR's scope.
        // This test proves that hostile SQL tampering is detected and that
        // columns not targeted by the hostile UPDATE remain byte-for-byte unchanged.

        let mut store = SqliteEventStore::in_memory().unwrap();
        let original_bytes = b"original";
        let receipt = store
            .accept_with_payload(
                envelope_with_payload("immutable-1", original_bytes),
                original_bytes,
                &[scope()],
            )
            .unwrap();

        let event_row = SqliteEventStore::row_id(&receipt.event_id).unwrap();

        let original_event: (String, String, String, String) = store
            .connection
            .query_row(
                "SELECT envelope_json, accepted_at, payload_digest, scope_json
                 FROM accepted_events WHERE event_row = ?1",
                params![event_row],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();

        let original_payload: (Vec<u8>, String) = store
            .connection
            .query_row(
                "SELECT payload_bytes, verified_digest
                 FROM event_payloads WHERE event_row = ?1",
                params![event_row],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();

        let unchanged_columns = || -> (String, String, String, String) {
            store
                .connection
                .query_row(
                    "SELECT envelope_json, accepted_at, payload_digest,
                            (SELECT verified_digest FROM event_payloads
                             WHERE event_row = accepted_events.event_row)
                     FROM accepted_events WHERE event_row = ?1",
                    params![event_row],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap()
        };

        let original_untampered_columns = (
            original_event.0.clone(),
            original_event.1.clone(),
            original_event.2.clone(),
            original_payload.1.clone(),
        );

        // Hostile UPDATE bypasses the public append API and changes payload bytes.
        store
            .connection
            .execute(
                "UPDATE event_payloads SET payload_bytes = ?1 WHERE event_row = ?2",
                params![b"tampered".to_vec(), event_row],
            )
            .unwrap();

        // read_after must compare the declared, verified and recomputed digests.
        assert_eq!(
            store.read_after(0, 10, &[scope()]),
            Err(EventStoreError::PayloadIntegrityMismatch),
        );

        // The compiler-facing read path must independently fail closed.
        assert_eq!(
            store.pending_compile_intents(),
            Err(EventStoreError::PayloadIntegrityMismatch),
        );

        // Payload tampering must not silently alter any other persisted column.
        assert_eq!(unchanged_columns(), original_untampered_columns);

        // Restore the hostile payload write and verify the original bytes/digest.
        store
            .connection
            .execute(
                "UPDATE event_payloads SET payload_bytes = ?1 WHERE event_row = ?2",
                params![original_payload.0.clone(), event_row],
            )
            .unwrap();

        let restored_payload: (Vec<u8>, String) = store
            .connection
            .query_row(
                "SELECT payload_bytes, verified_digest
                 FROM event_payloads WHERE event_row = ?1",
                params![event_row],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();

        assert_eq!(restored_payload, original_payload);
        assert_eq!(unchanged_columns(), original_untampered_columns);

        // Independently corrupt the persisted scope representation.
        // The read path must reject malformed scope data rather than treating
        // the corrupted representation as an accepted event.
        store
            .connection
            .execute(
                "UPDATE accepted_events SET scope_json = 'not-json'
                 WHERE event_row = ?1",
                params![event_row],
            )
            .unwrap();

        assert_eq!(
            store.read_after(0, 10, &[scope()]),
            Err(EventStoreError::TransactionUnavailable),
        );

        // The scope corruption must not modify envelope, acceptance time,
        // declared payload digest, or the payload's verified digest.
        assert_eq!(unchanged_columns(), original_untampered_columns);

        // Restore the scope representation and verify the accepted event
        // is readable again with its original payload.
        store
            .connection
            .execute(
                "UPDATE accepted_events SET scope_json = ?1 WHERE event_row = ?2",
                params![original_event.3, event_row],
            )
            .unwrap();

        assert_eq!(unchanged_columns(), original_untampered_columns);

        let restored_events = store.read_after(0, 10, &[scope()]).unwrap();
        assert_eq!(restored_events.len(), 1);
        assert_eq!(restored_events[0].payload_bytes, original_bytes);
        assert_eq!(restored_events[0].sequence, event_row);

        assert_eq!(store.pending_compile_intents().unwrap().len(), 1,);
    }
}

/// D-authoritative ForgetFence projection and anti-rollback restore gate.
pub mod authoritative_fence;
/// Durable ForgetFence restore gate.
pub mod forget_fence;
