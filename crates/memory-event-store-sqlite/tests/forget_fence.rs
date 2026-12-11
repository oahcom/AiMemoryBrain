use memory_event_store_sqlite::forget_fence::{ForgetFence, ForgetFenceError};
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp(name: &str) -> PathBuf {
    // The counter, not the clock, is what makes the name unique: the Windows
    // tick is coarse enough for two tests to read the same nanos. Unique per
    // process only; two processes sharing a temp dir still collide -- swap in
    // `tempfile::TempDir` if that ever matters.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "forget-fence-it-{name}-{}-{n}-{seq}",
        std::process::id()
    ))
}

fn schema(path: &Path) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE accepted_events(event_row INTEGER PRIMARY KEY,scope_json TEXT NOT NULL,idempotency_key TEXT NOT NULL);
         CREATE TABLE event_payloads(event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,payload_bytes BLOB NOT NULL);
         CREATE TABLE compile_outbox(event_row INTEGER PRIMARY KEY REFERENCES accepted_events(event_row) ON DELETE RESTRICT,intent_kind TEXT NOT NULL);",
    )
    .unwrap();
}

fn event(db: &Connection, key: &str, namespace: &str) {
    let scope =
        serde_json::json!([{"scope_id":"scope-id","scope_kind":"User","namespace_key":namespace}])
            .to_string();
    db.execute(
        "INSERT INTO accepted_events(scope_json,idempotency_key) VALUES(?1,?2)",
        params![scope, key],
    )
    .unwrap();
    let id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO event_payloads VALUES(?1,?2)",
        params![id, b"payload".as_slice()],
    )
    .unwrap();
    db.execute("INSERT INTO compile_outbox VALUES(?1,'compile')", [id])
        .unwrap();
}

fn fixture() -> (PathBuf, PathBuf, PathBuf, ForgetFence) {
    let root = temp("fixture");
    fs::create_dir_all(&root).unwrap();
    let live = root.join("live.sqlite");
    let backup = root.join("backup.sqlite");
    let fence_path = root.join("fence.sqlite");
    schema(&live);
    {
        let db = Connection::open(&live).unwrap();
        event(&db, "alice", "user:alice");
        event(&db, "bob", "user:bob");
    }
    fs::copy(&live, &backup).unwrap();
    let fence = ForgetFence::open(&fence_path).unwrap();
    (live, backup, fence_path, fence)
}

fn counts(path: &Path) -> (i64, i64, i64) {
    let db = Connection::open(path).unwrap();
    (
        db.query_row("SELECT COUNT(*) FROM accepted_events", [], |r| r.get(0))
            .unwrap(),
        db.query_row("SELECT COUNT(*) FROM event_payloads", [], |r| r.get(0))
            .unwrap(),
        db.query_row("SELECT COUNT(*) FROM compile_outbox", [], |r| r.get(0))
            .unwrap(),
    )
}

fn assert_restore_rejected_without_change(fence: &ForgetFence, backup: &Path, live: &Path) {
    let error = fence.restore_backup(backup, live).unwrap_err();
    assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
    assert_eq!(
        counts(live),
        (2, 2, 2),
        "a rejected legacy restore must leave the live database unchanged"
    );
}

#[test]
fn restore_anti_resurrection_and_preserves_other_scope() {
    let (live, backup, _, fence) = fixture();

    let error = fence
        .record_forget("user:alice", "sha256:forget")
        .unwrap_err();
    assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
    assert!(error
        .to_string()
        .contains("local Fence sequence issuance is disabled"));

    assert_restore_rejected_without_change(&fence, &backup, &live);
}

#[test]
fn missing_or_corrupt_fence_fails_closed() {
    let (live, backup, fence_path, _) = fixture();

    let missing = ForgetFence::open_existing(temp("missing.sqlite"));
    assert!(matches!(missing, Err(ForgetFenceError::InvalidFence(_))));

    let corrupt_path = temp("corrupt.sqlite");
    Connection::open(&corrupt_path).unwrap().close().unwrap();
    assert!(ForgetFence::open_existing(&corrupt_path).is_err());

    assert_eq!(counts(&live), (2, 2, 2));

    let valid = ForgetFence::open_existing(&fence_path).unwrap();
    assert!(matches!(
        valid.restore_backup(&backup, &live),
        Err(ForgetFenceError::InvalidFence(_))
    ));
    assert_eq!(counts(&live), (2, 2, 2));
}

#[test]
fn malformed_scope_refuses_activation_without_partial_change() {
    let (live, backup, _, fence) = fixture();

    let db = Connection::open(&backup).unwrap();
    db.execute(
        "UPDATE accepted_events SET scope_json='not-json' WHERE idempotency_key='alice'",
        [],
    )
    .unwrap();

    assert_restore_rejected_without_change(&fence, &backup, &live);
}

#[test]
fn crash_after_fence_commit_is_retried_without_resurrection() {
    let (live, backup, _, fence) = fixture();

    let error = fence
        .record_forget("user:alice", "sha256:forget")
        .unwrap_err();
    assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
    assert!(error
        .to_string()
        .contains("local Fence sequence issuance is disabled"));

    assert_eq!(counts(&live), (2, 2, 2)); // crash before live purge
    assert_restore_rejected_without_change(&fence, &backup, &live);
}

#[test]
fn concurrent_forget_waits_for_restore_snapshot_lock() {
    let (_, _, fence_path, fence) = fixture();

    // The restore snapshot lock: the same IMMEDIATE transaction `restore_backup`
    // holds from preflight through activation.
    let lock = Connection::open(&fence_path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();

    // Local Fence issuance remains disabled after releasing or acquiring the
    // restore snapshot lock. Capture the database state before the refusal.
    let count_before: i64 = lock
        .query_row("SELECT COUNT(*) FROM forget_fence", [], |r| r.get(0))
        .unwrap();
    let next_before: i64 = lock
        .query_row(
            "SELECT next_seq FROM fence_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let error = fence
        .record_forget("user:bob", "sha256:concurrent")
        .unwrap_err();
    assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
    assert!(error
        .to_string()
        .contains("local Fence sequence issuance is disabled"));

    let count_after: i64 = lock
        .query_row("SELECT COUNT(*) FROM forget_fence", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count_after, count_before,
        "disabled issuance must not insert a fence row"
    );

    let next_after: i64 = lock
        .query_row(
            "SELECT next_seq FROM fence_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        next_after, next_before,
        "disabled issuance must not advance the allocator"
    );

    lock.execute_batch("ROLLBACK").unwrap();
}
