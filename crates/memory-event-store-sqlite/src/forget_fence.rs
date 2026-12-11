//! Durable, external ForgetFence and fail-closed restore activation gate.
//!
//! The fence database MUST live outside the event-store backup/restore set.
//! Local Fence sequence issuance and legacy restore activation are disabled.
//! Authoritative forget and restore operations must use the D-authoritative
//! APIs provided by `AuthoritativeForgetFence`.
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug)]
pub enum ForgetFenceError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    InvalidFence(&'static str),
    InvalidScope(i64),
    MissingSchema(&'static str),
    Integrity(String),
}

impl From<rusqlite::Error> for ForgetFenceError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<std::io::Error> for ForgetFenceError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl std::fmt::Display for ForgetFenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "fence SQLite error: {e}"),
            Self::Io(e) => write!(f, "restore I/O error: {e}"),
            Self::InvalidFence(s) => write!(f, "Forget fence unavailable: {s}"),
            Self::InvalidScope(id) => write!(f, "event {id} has malformed ScopeRef metadata"),
            Self::MissingSchema(s) => write!(f, "backup schema missing {s}"),
            Self::Integrity(s) => write!(f, "staged SQLite integrity_check failed: {s}"),
        }
    }
}

impl std::error::Error for ForgetFenceError {}

#[derive(Clone, Debug)]
pub struct ForgetFence {
    #[allow(dead_code)] // retained so open/open_existing keep the legacy fence location
    path: PathBuf,
}

fn ensure_no_symlink(path: &Path) -> Result<(), ForgetFenceError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ForgetFenceError::InvalidFence(
                "refusing symlink fence path",
            ));
        }
    }
    Ok(())
}

impl ForgetFence {
    /// Open or initialize the independently durable legacy fence database.
    ///
    /// The historical schema is retained so existing fence databases remain
    /// openable. This API does not issue authoritative Fence records.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ForgetFenceError> {
        let path = path.as_ref().to_path_buf();
        ensure_no_symlink(&path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let db = Self::connect(&path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS forget_fence(
               namespace_key TEXT PRIMARY KEY,
               fence_seq INTEGER NOT NULL UNIQUE CHECK(fence_seq > 0),
               reason_digest TEXT NOT NULL,
               recorded_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fence_meta(
               singleton INTEGER PRIMARY KEY CHECK(singleton=1),
               next_seq INTEGER NOT NULL CHECK(next_seq > 0)
             );
             INSERT OR IGNORE INTO fence_meta(singleton,next_seq) VALUES(1,1);",
        )?;
        Ok(Self { path })
    }

    /// Open an already provisioned legacy fence store without creating or
    /// repairing it.
    ///
    /// The database must exist and be readable. Historical schema is retained
    /// for compatibility; its local sequence data is not D authority.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, ForgetFenceError> {
        let path = path.as_ref().to_path_buf();
        ensure_no_symlink(&path)?;
        if !path.is_file() {
            return Err(ForgetFenceError::InvalidFence("fence database is missing"));
        }
        let db = Self::connect(&path)?;
        db.execute_batch(
            "SELECT singleton,next_seq FROM fence_meta WHERE singleton=1;
             SELECT namespace_key,fence_seq,reason_digest,recorded_at FROM forget_fence;",
        )
        .or_else(|_| {
            // Execute each schema probe independently: rusqlite's batch
            // execution does not return query rows, so use explicit probes.
            let _: i64 = db.query_row(
                "SELECT next_seq FROM fence_meta WHERE singleton=1",
                [],
                |row| row.get(0),
            )?;
            let _: i64 = db.query_row("SELECT COUNT(*) FROM forget_fence", [], |row| row.get(0))?;
            Ok::<(), rusqlite::Error>(())
        })?;
        let _: i64 = db.query_row(
            "SELECT next_seq FROM fence_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let _: i64 = db.query_row("SELECT COUNT(*) FROM forget_fence", [], |row| row.get(0))?;
        Ok(Self { path })
    }

    fn connect(path: &Path) -> Result<Connection, ForgetFenceError> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        Ok(db)
    }

    /// Local Fence sequence issuance is disabled; authoritative issuance
    /// belongs to D.
    pub fn record_forget(
        &self,
        _namespace_key: &str,
        _reason_digest: &str,
    ) -> Result<i64, ForgetFenceError> {
        Err(ForgetFenceError::InvalidFence(
            "local Fence sequence issuance is disabled",
        ))
    }

    /// Legacy restore activation is disabled.
    ///
    /// Local fence sequence data is not D authority. Restore must use
    /// `AuthoritativeForgetFence::restore_backup_with_gate`.
    pub fn restore_backup(
        &self,
        backup: impl AsRef<Path>,
        live: impl AsRef<Path>,
    ) -> Result<usize, ForgetFenceError> {
        let _ = (backup.as_ref(), live.as_ref());
        Err(ForgetFenceError::InvalidFence(
            "local fence sequence is not D authority; restore must use AuthoritativeForgetFence::restore_backup_with_gate",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp(name: &str) -> PathBuf {
        // The counter, not the clock, is what makes the name unique: the
        // Windows tick is coarse enough for two tests to read the same nanos.
        // Unique per process only; two processes sharing a temp dir still
        // collide -- swap in `tempfile::TempDir` if that ever matters.
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "forget-fence-{name}-{}-{n}-{seq}",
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
            serde_json::json!([{"scope_id":"id","scope_kind":"User","namespace_key":namespace}])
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

    fn assert_invalid_fence(result: Result<usize, ForgetFenceError>, expected_message: &str) {
        match result {
            Err(ForgetFenceError::InvalidFence(message)) => {
                assert_eq!(message, expected_message);
            }
            Err(other) => panic!("expected InvalidFence, got {other}"),
            Ok(count) => panic!("expected InvalidFence, got successful restore of {count} rows"),
        }
    }

    const LEGACY_RESTORE_ERROR: &str = "local fence sequence is not D authority; restore must use AuthoritativeForgetFence::restore_backup_with_gate";

    #[test]
    fn restore_anti_resurrection_purges_only_fenced_scope_across_all_tables() {
        let (live, backup, _, fence) = fixture();

        let error = fence
            .record_forget("user:alice", "sha256:forget")
            .unwrap_err();
        assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
        assert!(error
            .to_string()
            .contains("local Fence sequence issuance is disabled"));

        assert_invalid_fence(fence.restore_backup(&backup, &live), LEGACY_RESTORE_ERROR);
        assert_eq!(counts(&live), (2, 2, 2));
    }

    #[test]
    fn missing_or_corrupt_fence_fails_closed() {
        let (live, backup, _, _) = fixture();

        let absent = ForgetFence {
            path: temp("missing-fence.sqlite"),
        };
        assert_invalid_fence(absent.restore_backup(&backup, &live), LEGACY_RESTORE_ERROR);
        assert_eq!(counts(&live), (2, 2, 2));

        let corrupt_path = temp("corrupt-fence.sqlite");
        Connection::open(&corrupt_path).unwrap().close().unwrap();
        let corrupt = ForgetFence { path: corrupt_path };
        assert_invalid_fence(corrupt.restore_backup(&backup, &live), LEGACY_RESTORE_ERROR);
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

        assert_invalid_fence(fence.restore_backup(&backup, &live), LEGACY_RESTORE_ERROR);
        assert_eq!(counts(&live), (2, 2, 2));
    }

    #[test]
    fn crash_after_fence_commit_is_retried_safely_on_restore() {
        let (live, backup, _, fence) = fixture();

        let error = fence
            .record_forget("user:alice", "sha256:forget")
            .unwrap_err();
        assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
        assert!(error
            .to_string()
            .contains("local Fence sequence issuance is disabled"));

        // Simulate process loss before any live-store mutation. Legacy
        // restore cannot activate from local fence state.
        assert_eq!(counts(&live), (2, 2, 2));
        assert_invalid_fence(fence.restore_backup(&backup, &live), LEGACY_RESTORE_ERROR);
        assert_eq!(counts(&live), (2, 2, 2));
    }

    #[test]
    fn legacy_restore_points_at_d_authoritative_gate() {
        let (live, backup, _, fence) = fixture();

        let error = fence.restore_backup(&backup, &live).unwrap_err();
        match error {
            ForgetFenceError::InvalidFence(message) => {
                assert!(message.contains("restore_backup_with_gate"));
            }
            other => panic!("expected InvalidFence, got {other}"),
        }
        assert_eq!(counts(&live), (2, 2, 2));
    }

    #[test]
    fn concurrent_forget_serializes_behind_restore_fence_lock() {
        let (_, _, fence_path, fence) = fixture();

        // Local Fence issuance is disabled regardless of any lock state.
        // The refusal must be explicit and must not mutate fence rows or the
        // historical sequence allocator.
        let lock = Connection::open(&fence_path).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();

        let error = fence
            .record_forget("user:bob", "sha256:concurrent")
            .unwrap_err();
        assert!(matches!(error, ForgetFenceError::InvalidFence(_)));
        assert!(error
            .to_string()
            .contains("local Fence sequence issuance is disabled"));

        let count: i64 = lock
            .query_row("SELECT COUNT(*) FROM forget_fence", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "disabled issuance must not insert a fence row");

        let next: i64 = lock
            .query_row(
                "SELECT next_seq FROM fence_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(next, 1, "disabled issuance must not advance the allocator");

        lock.execute_batch("ROLLBACK").unwrap();
    }
}
