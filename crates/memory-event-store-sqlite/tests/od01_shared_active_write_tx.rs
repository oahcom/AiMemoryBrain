use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::SqliteEventStore;
use memory_storage_sqlite::uow::SqliteUnitOfWork;
use rusqlite::Connection;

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

/// Creates the minimum event-store schema required by accept_in_transaction
/// and a table owned by another transaction participant.
///
/// All tables belong to the same in-memory SQLite connection.
fn initialize_schema(connection: &Connection) {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA user_version = 2;

             CREATE TABLE event_store_meta (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                next_logical_seq INTEGER NOT NULL CHECK (next_logical_seq >= 1),
                next_compile_cursor INTEGER NOT NULL CHECK (next_compile_cursor >= 1)
             );
             INSERT INTO event_store_meta (singleton, next_logical_seq, next_compile_cursor)
             VALUES (1, 1, 1);

             CREATE TABLE accepted_events (
                event_row INTEGER PRIMARY KEY AUTOINCREMENT,
                logical_seq INTEGER NOT NULL UNIQUE CHECK (logical_seq >= 1),
                producer_actor_ref TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                idempotency_fingerprint TEXT NOT NULL DEFAULT '',
                scope_json TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                processing_state_json TEXT NOT NULL,
                UNIQUE(producer_actor_ref, idempotency_key)
             );

             CREATE TABLE compile_outbox (
                outbox_row INTEGER PRIMARY KEY AUTOINCREMENT,
                compile_cursor INTEGER NOT NULL UNIQUE CHECK (compile_cursor >= 1),
                event_row INTEGER NOT NULL UNIQUE
                    REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                intent_kind TEXT NOT NULL CHECK (intent_kind = 'compile'),
                outbox_state TEXT NOT NULL DEFAULT 'Pending' CHECK (outbox_state IN ('Pending', 'InFlight', 'Completed', 'DeadLetter')),
                attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                created_at TEXT NOT NULL
             );

             CREATE TABLE participant_rows (
                id INTEGER PRIMARY KEY,
                value TEXT NOT NULL
             );",
        )
        .unwrap();
}

fn count(connection: &Connection, table: &str) -> i64 {
    match table {
        "accepted_events" | "compile_outbox" | "participant_rows" => {}
        _ => panic!("unexpected test table"),
    }

    connection
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn shared_active_write_tx_commits_event_acceptance_and_other_participant() {
    let mut connection = Connection::open_in_memory().unwrap();
    initialize_schema(&connection);

    {
        let tx = SqliteUnitOfWork::begin(&mut connection).unwrap();

        let receipt = SqliteEventStore::accept_in_transaction(
            &tx,
            envelope("shared-commit-1", "digest-1"),
            &[scope()],
        )
        .unwrap();

        assert_eq!(
            receipt.processing_state,
            memory_event_store::ProcessingState::Pending
        );

        let inserted = tx
            .execute(
                "INSERT INTO participant_rows (id, value) VALUES (?1, ?2)",
                rusqlite::params![1_i64, "participant-commit"],
            )
            .unwrap();

        assert_eq!(inserted, 1);

        tx.commit().unwrap();
    }

    // Query through the original connection, not another connection.
    assert_eq!(count(&connection, "accepted_events"), 1);
    assert_eq!(count(&connection, "compile_outbox"), 1);
    assert_eq!(count(&connection, "participant_rows"), 1);

    let participant_value: String = connection
        .query_row(
            "SELECT value FROM participant_rows WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();

    assert_eq!(participant_value, "participant-commit");

    let (producer, key): (String, String) = connection
        .query_row(
            "SELECT producer_actor_ref, idempotency_key
             FROM accepted_events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();

    assert_eq!(producer, "actor-1");
    assert_eq!(key, "shared-commit-1");
}

#[test]
fn shared_active_write_tx_drop_rolls_back_event_and_other_participant() {
    let mut connection = Connection::open_in_memory().unwrap();
    initialize_schema(&connection);

    {
        let tx = SqliteUnitOfWork::begin(&mut connection).unwrap();

        SqliteEventStore::accept_in_transaction(
            &tx,
            envelope("shared-rollback-1", "digest-1"),
            &[scope()],
        )
        .unwrap();

        // The second participant successfully writes into the same
        // transaction.
        let inserted = tx
            .execute(
                "INSERT INTO participant_rows (id, value) VALUES (?1, ?2)",
                rusqlite::params![1_i64, "participant-rollback"],
            )
            .unwrap();

        assert_eq!(inserted, 1);

        // A real SQLite constraint violation makes the second participant
        // fail after its first write has already succeeded.
        let failed = tx.execute(
            "INSERT INTO participant_rows (id, value) VALUES (?1, ?2)",
            rusqlite::params![1_i64, "duplicate-pk"],
        );
        assert!(failed.is_err());

        // Drop `tx` without calling `commit()` to roll back both participants.
    }

    assert_eq!(count(&connection, "accepted_events"), 0);
    assert_eq!(count(&connection, "compile_outbox"), 0);
    assert_eq!(count(&connection, "participant_rows"), 0);
}
