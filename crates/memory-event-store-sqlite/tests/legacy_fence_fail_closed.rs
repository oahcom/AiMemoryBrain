//! This PR closes local Fence issuance only; restore/projection authorization tightening is deferred to a later PR.

use memory_event_store_sqlite::forget_fence::{ForgetFence, ForgetFenceError};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    std::env::temp_dir().join(format!(
        "legacy-fence-fail-closed-{}-{nanos}-{seq}.sqlite",
        std::process::id()
    ))
}

#[test]
fn legacy_generation_write_is_refused() {
    let path = temp_path();
    let fence = ForgetFence::open(&path).unwrap();

    let before: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT next_seq FROM fence_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let error = fence
        .record_forget("user:legacy", "sha256:legacy")
        .unwrap_err();

    assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
    assert!(error
        .to_string()
        .contains("local Fence sequence issuance is disabled"));

    let db = Connection::open(&path).unwrap();

    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM forget_fence", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);

    let after: i64 = db
        .query_row(
            "SELECT next_seq FROM fence_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after, before);

    drop(db);
    drop(fence);

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}
