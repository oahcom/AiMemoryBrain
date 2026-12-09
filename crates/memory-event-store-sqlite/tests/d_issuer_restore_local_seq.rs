// §6.4 Entry 1: Local sequence values MUST NOT be interpreted as logical authority by any restore path.

use memory_event_store_sqlite::forget_fence::{ForgetFence, ForgetFenceError};
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};

fn schema(path: &Path) {
    let db = Connection::open(path).unwrap();

    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE accepted_events(
             event_row INTEGER PRIMARY KEY,
             scope_json TEXT NOT NULL,
             idempotency_key TEXT NOT NULL
         );
         CREATE TABLE event_payloads(
             event_row INTEGER PRIMARY KEY
                 REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
             payload_bytes BLOB NOT NULL
         );
         CREATE TABLE compile_outbox(
             event_row INTEGER PRIMARY KEY
                 REFERENCES accepted_events(event_row) ON DELETE RESTRICT,
             intent_kind TEXT NOT NULL
         );",
    )
    .unwrap();
}

fn event(db: &Connection, row: i64, key: &str, namespace: &str) {
    let scope_json = format!(
        r#"[{{"scope_id":"id","scope_kind":"User","namespace_key":"{}"}}]"#,
        namespace,
    );

    db.execute(
        "INSERT INTO accepted_events(event_row, scope_json, idempotency_key)
         VALUES(?1, ?2, ?3)",
        params![row, scope_json, key],
    )
    .unwrap();

    db.execute(
        "INSERT INTO event_payloads(event_row, payload_bytes)
         VALUES(?1, ?2)",
        params![row, vec![1u8]],
    )
    .unwrap();

    db.execute(
        "INSERT INTO compile_outbox(event_row, intent_kind)
         VALUES(?1, 'test')",
        params![row],
    )
    .unwrap();
}

fn seed_fence(path: &Path, namespace: &str, seq: i64) {
    let db = Connection::open(path).unwrap();

    db.execute(
        "INSERT INTO forget_fence(
             namespace_key,
             fence_seq,
             reason_digest,
             recorded_at
         ) VALUES(?1, ?2, 'sha256:test', 'test')",
        params![namespace, seq],
    )
    .unwrap();

    db.execute(
        "UPDATE fence_meta SET next_seq=?1 WHERE singleton=1",
        params![seq + 1],
    )
    .unwrap();
}

fn event_count(path: &Path) -> i64 {
    let db = Connection::open(path).unwrap();

    db.query_row("SELECT COUNT(*) FROM accepted_events", [], |row| row.get(0))
        .unwrap()
}

fn fixture_dir() -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("d_issuer_restore_local_seq_{}", std::process::id(),));

    if path.exists() {
        fs::remove_dir_all(&path).unwrap();
    }

    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn restore_must_not_treat_local_next_seq_as_authority() {
    let dir = fixture_dir();

    let live = dir.join("live.db");
    let backup = dir.join("backup.db");
    let fence_path = dir.join("fence.db");

    // Prepare live database with Alice and Bob.
    schema(&live);

    {
        let db = Connection::open(&live).unwrap();
        event(&db, 1, "alice-event", "user:alice");
        event(&db, 2, "bob-event", "user:bob");
    }

    // Prepare backup with the same two events.
    schema(&backup);

    {
        let db = Connection::open(&backup).unwrap();
        event(&db, 1, "alice-event", "user:alice");
        event(&db, 2, "bob-event", "user:bob");
    }

    fs::copy(&live, &backup).unwrap();

    // Open local fence storage. No D-issued fence information is supplied.
    let fence_store = ForgetFence::open(&fence_path).unwrap();

    // Seed a purely local sequence, without any D authority.
    seed_fence(&fence_path, "user:alice", 5);

    let result = fence_store.restore_backup(&backup, &live);

    assert!(
        matches!(result, Err(ForgetFenceError::InvalidFence(_))),
        "Restore must reject local sequence authority without D-issued evidence; got {result:?}"
    ); // GREEN-WHEN: remove local fence_meta.next_seq authority from restore and require D-issued restore evidence.

    assert_eq!(
        event_count(&live),
        2,
        "A rejected restore must leave both Alice and Bob events intact"
    );

    fs::remove_dir_all(&dir).unwrap();
}
