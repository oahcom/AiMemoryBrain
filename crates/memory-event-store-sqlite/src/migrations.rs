//! Versioned `PRAGMA user_version` schema migrations and drift checks.
//!
//! All migrations run inside `BEGIN IMMEDIATE` on the store's owned connection
//! during `open()` / `in_memory()` (never inside an `ActiveWriteTx`).

use crate::authoritative_fence::AuthoritativeFenceError;
use memory_event_store::EventStoreError;
use rusqlite::{Connection, Transaction, TransactionBehavior};

pub const CURRENT_EVENT_STORE_VERSION: i64 = 2;
pub const CURRENT_FENCE_VERSION: i64 = 2;
pub const CURRENT_ADMISSION_VERSION: i64 = 1;

fn table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table],
        |row| row.get(0),
    )
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_user_version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
}

fn set_user_version(tx: &Transaction<'_>, version: i64) -> rusqlite::Result<()> {
    tx.execute_batch(&format!("PRAGMA user_version = {version};"))
}

pub(crate) fn migrate_event_store(conn: &mut Connection) -> Result<(), EventStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| EventStoreError::TransactionUnavailable)?;

    let version = read_user_version(&tx).map_err(|_| EventStoreError::TransactionUnavailable)?;
    if !(0..=CURRENT_EVENT_STORE_VERSION).contains(&version) {
        return Err(EventStoreError::TransactionUnavailable);
    }

    let combined_db_uninitialized = version == CURRENT_EVENT_STORE_VERSION
        && !table_exists(&tx, "accepted_events")
            .map_err(|_| EventStoreError::TransactionUnavailable)?
        && table_exists(&tx, "memories")
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

    if version < CURRENT_EVENT_STORE_VERSION || combined_db_uninitialized {
        let has_accepted = table_exists(&tx, "accepted_events")
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        if !has_accepted {
            tx.execute_batch(
                "CREATE TABLE event_store_meta (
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

                CREATE TABLE event_payloads (
                    event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                    payload_bytes BLOB NOT NULL,
                    verified_digest TEXT NOT NULL
                );

                CREATE TABLE compile_outbox (
                    outbox_row INTEGER PRIMARY KEY AUTOINCREMENT,
                    compile_cursor INTEGER NOT NULL UNIQUE CHECK (compile_cursor >= 1),
                    event_row INTEGER NOT NULL UNIQUE REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                    intent_kind TEXT NOT NULL CHECK (intent_kind = 'compile'),
                    outbox_state TEXT NOT NULL DEFAULT 'Pending' CHECK (outbox_state IN ('Pending', 'InFlight', 'Completed', 'DeadLetter')),
                    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                    created_at TEXT NOT NULL
                );",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        } else {
            // Upgrade pre-versioned or v1 event store tables in place.
            if !column_exists(&tx, "accepted_events", "logical_seq")
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                tx.execute(
                    "ALTER TABLE accepted_events ADD COLUMN logical_seq INTEGER",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
                tx.execute(
                    "UPDATE accepted_events SET logical_seq = event_row WHERE logical_seq IS NULL",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
                tx.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_accepted_events_logical_seq
                     ON accepted_events(logical_seq)",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            }

            if !column_exists(&tx, "accepted_events", "idempotency_fingerprint")
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                tx.execute(
                    "ALTER TABLE accepted_events
                     ADD COLUMN idempotency_fingerprint TEXT NOT NULL DEFAULT ''",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            }

            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS event_payloads (
                    event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                    payload_bytes BLOB NOT NULL,
                    verified_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS compile_outbox (
                    outbox_row INTEGER PRIMARY KEY AUTOINCREMENT,
                    compile_cursor INTEGER UNIQUE CHECK (compile_cursor >= 1),
                    event_row INTEGER NOT NULL UNIQUE REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
                    intent_kind TEXT NOT NULL CHECK (intent_kind = 'compile'),
                    outbox_state TEXT NOT NULL DEFAULT 'Pending' CHECK (outbox_state IN ('Pending', 'InFlight', 'Completed', 'DeadLetter')),
                    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                    created_at TEXT NOT NULL
                );",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

            if !column_exists(&tx, "compile_outbox", "compile_cursor")
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                tx.execute(
                    "ALTER TABLE compile_outbox ADD COLUMN compile_cursor INTEGER",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
                tx.execute(
                    "UPDATE compile_outbox SET compile_cursor = outbox_row WHERE compile_cursor IS NULL",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
                tx.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_compile_outbox_cursor
                     ON compile_outbox(compile_cursor)",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            }

            if !column_exists(&tx, "compile_outbox", "outbox_state")
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                tx.execute(
                    "ALTER TABLE compile_outbox
                     ADD COLUMN outbox_state TEXT NOT NULL DEFAULT 'Pending'",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            }

            if !column_exists(&tx, "compile_outbox", "attempt_count")
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                tx.execute(
                    "ALTER TABLE compile_outbox
                     ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            }

            // Backfill compile_outbox once during v0/v1 -> v2 upgrade for preexisting accepted_events.
            tx.execute(
                "INSERT OR IGNORE INTO compile_outbox (compile_cursor, event_row, intent_kind, outbox_state, attempt_count, created_at)
                 SELECT event_row, event_row, 'compile', 'Pending', 0, accepted_at
                 FROM accepted_events
                 WHERE event_row NOT IN (SELECT event_row FROM compile_outbox)",
                [],
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS event_store_meta (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    next_logical_seq INTEGER NOT NULL CHECK (next_logical_seq >= 1),
                    next_compile_cursor INTEGER NOT NULL CHECK (next_compile_cursor >= 1)
                );",
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;

            let max_seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(logical_seq), 0) FROM accepted_events",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;
            let max_cursor: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(compile_cursor), 0) FROM compile_outbox",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| EventStoreError::TransactionUnavailable)?;

            tx.execute(
                "INSERT OR IGNORE INTO event_store_meta (singleton, next_logical_seq, next_compile_cursor)
                 VALUES (1, ?1, ?2)",
                rusqlite::params![max_seq + 1, max_cursor + 1],
            )
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
        }

        set_user_version(&tx, CURRENT_EVENT_STORE_VERSION)
            .map_err(|_| EventStoreError::TransactionUnavailable)?;
    }

    // Drift verification on every open.
    for (table, cols) in [
        (
            "event_store_meta",
            &["singleton", "next_logical_seq", "next_compile_cursor"][..],
        ),
        (
            "accepted_events",
            &[
                "event_row",
                "logical_seq",
                "producer_actor_ref",
                "idempotency_key",
                "payload_digest",
                "idempotency_fingerprint",
                "scope_json",
                "envelope_json",
                "accepted_at",
                "processing_state_json",
            ][..],
        ),
        (
            "event_payloads",
            &["event_row", "payload_bytes", "verified_digest"][..],
        ),
        (
            "compile_outbox",
            &[
                "outbox_row",
                "compile_cursor",
                "event_row",
                "intent_kind",
                "outbox_state",
                "attempt_count",
                "created_at",
            ][..],
        ),
    ] {
        if !table_exists(&tx, table).map_err(|_| EventStoreError::TransactionUnavailable)? {
            return Err(EventStoreError::TransactionUnavailable);
        }
        for col in cols {
            if !column_exists(&tx, table, col)
                .map_err(|_| EventStoreError::TransactionUnavailable)?
            {
                return Err(EventStoreError::TransactionUnavailable);
            }
        }
    }

    // Restart recovery: reset any InFlight outbox items back to Pending.
    tx.execute(
        "UPDATE compile_outbox SET outbox_state = 'Pending' WHERE outbox_state = 'InFlight'",
        [],
    )
    .map_err(|_| EventStoreError::TransactionUnavailable)?;

    tx.commit()
        .map_err(|_| EventStoreError::TransactionUnavailable)?;
    Ok(())
}

pub(crate) fn migrate_authoritative_fence(
    conn: &mut Connection,
) -> Result<(), AuthoritativeFenceError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = read_user_version(&tx)?;
    if !(0..=CURRENT_FENCE_VERSION).contains(&version) {
        return Err(AuthoritativeFenceError::MissingSchema(
            "unsupported authoritative fence schema version",
        ));
    }

    let combined_fence_uninitialized = version == CURRENT_FENCE_VERSION
        && !table_exists(&tx, "authoritative_forget_projections")?
        && (table_exists(&tx, "memories")? || table_exists(&tx, "accepted_events")?);

    if version < CURRENT_FENCE_VERSION || combined_fence_uninitialized {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS authoritative_forget_projections (
                 namespace_key TEXT PRIMARY KEY,
                 issuer TEXT NOT NULL,
                 d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation > 0),
                 d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor > 0),
                 i_permission_epoch INTEGER NOT NULL CHECK(i_permission_epoch > 0),
                 reason_digest TEXT NOT NULL,
                 signer_key_id TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED',
                 signature TEXT NOT NULL DEFAULT '',
                 recorded_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS authoritative_target_fences (
                 target_kind TEXT NOT NULL CHECK(target_kind IN ('Memory', 'Version')),
                 target_id TEXT NOT NULL,
                 namespace_key TEXT NOT NULL,
                 issuer TEXT NOT NULL,
                 d_fence_generation INTEGER NOT NULL CHECK(d_fence_generation > 0),
                 d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor > 0),
                 i_permission_epoch INTEGER NOT NULL CHECK(i_permission_epoch > 0),
                 reason_digest TEXT NOT NULL,
                 signer_key_id TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED',
                 signature TEXT NOT NULL DEFAULT '',
                 recorded_at TEXT NOT NULL,
                 PRIMARY KEY (target_kind, target_id)
             );
             CREATE INDEX IF NOT EXISTS idx_authoritative_target_fences_namespace
             ON authoritative_target_fences(namespace_key);
             DROP TABLE IF EXISTS authority_watermarks;",
        )?;

        if !column_exists(&tx, "authoritative_forget_projections", "issuer")? {
            tx.execute(
                "ALTER TABLE authoritative_forget_projections
                 ADD COLUMN issuer TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'",
                [],
            )?;
        }
        if !column_exists(&tx, "authoritative_forget_projections", "signer_key_id")? {
            tx.execute(
                "ALTER TABLE authoritative_forget_projections
                 ADD COLUMN signer_key_id TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'",
                [],
            )?;
        }
        if !column_exists(&tx, "authoritative_forget_projections", "signature")? {
            tx.execute(
                "ALTER TABLE authoritative_forget_projections
                 ADD COLUMN signature TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !column_exists(&tx, "authoritative_target_fences", "signer_key_id")? {
            tx.execute(
                "ALTER TABLE authoritative_target_fences
                 ADD COLUMN signer_key_id TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'",
                [],
            )?;
        }
        if !column_exists(&tx, "authoritative_target_fences", "signature")? {
            tx.execute(
                "ALTER TABLE authoritative_target_fences
                 ADD COLUMN signature TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }

        set_user_version(&tx, CURRENT_FENCE_VERSION)?;
    }

    for (table, cols) in [
        (
            "authoritative_forget_projections",
            &[
                "namespace_key",
                "issuer",
                "d_fence_generation",
                "d_commit_cursor",
                "i_permission_epoch",
                "reason_digest",
                "signer_key_id",
                "signature",
                "recorded_at",
            ][..],
        ),
        (
            "authoritative_target_fences",
            &[
                "target_kind",
                "target_id",
                "namespace_key",
                "issuer",
                "d_fence_generation",
                "d_commit_cursor",
                "i_permission_epoch",
                "reason_digest",
                "signer_key_id",
                "signature",
                "recorded_at",
            ][..],
        ),
    ] {
        if !table_exists(&tx, table)? {
            return Err(AuthoritativeFenceError::MissingSchema(table));
        }
        for col in cols {
            if !column_exists(&tx, table, col)? {
                return Err(AuthoritativeFenceError::MissingSchema(col));
            }
        }
    }

    tx.commit()?;
    Ok(())
}

pub(crate) fn check_and_stamp_admission_version(conn: &Connection) -> rusqlite::Result<()> {
    let version = read_user_version(conn)?;
    let max_allowed = if table_exists(conn, "memories")? || table_exists(conn, "accepted_events")? {
        CURRENT_EVENT_STORE_VERSION.max(CURRENT_ADMISSION_VERSION)
    } else {
        CURRENT_ADMISSION_VERSION
    };
    if !(0..=max_allowed).contains(&version) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    if version == 0 {
        conn.execute_batch(&format!(
            "PRAGMA user_version = {CURRENT_ADMISSION_VERSION};"
        ))?;
    }
    for table in [
        "admission_meta",
        "authorization_decisions",
        "canonical_commits",
        "dependency_edges",
        "i_attestations",
        "producer_registry",
        "producer_work",
        "publication_receipts",
    ] {
        if !table_exists(conn, table)? {
            return Err(rusqlite::Error::InvalidQuery);
        }
    }
    Ok(())
}
