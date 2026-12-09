//! RT-13: a blocked T2 maintenance checkpoint must be reportable, not silent.
//!
//! `PRAGMA wal_checkpoint(TRUNCATE)` reports contention as a status tuple
//! `(busy, log, checkpointed)`; it does not raise an SQL error. A long-lived
//! reader holding a WAL snapshot therefore turns a failed WAL truncation into
//! `busy = 1` — and code that drops the tuple reports success anyway.

use std::path::{Path, PathBuf};
use std::time::Duration;

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::forget::ForgetT2RetryPolicy;
use memory_storage_sqlite::SqliteMemoryStorage;

struct Fixture {
    store: SqliteMemoryStorage,
    path: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rt13-contention-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let store = SqliteMemoryStorage::open(&path).expect("open store");
    Fixture { store, path }
}

/// A second connection that holds a read transaction open, pinning a WAL
/// snapshot. `Drop` releases it so a retry can succeed.
struct LongReader {
    connection: rusqlite::Connection,
}

impl LongReader {
    fn hold(path: &Path) -> Self {
        let connection = rusqlite::Connection::open(path).expect("open reader connection");
        connection
            .busy_timeout(Duration::from_millis(100))
            .expect("reader busy timeout");
        connection
            .execute_batch("BEGIN;")
            .expect("begin reader transaction");
        let seen: i64 = connection
            .query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))
            .expect("take reader snapshot");
        assert!(seen >= 1, "reader must observe the seeded memory");
        Self { connection }
    }
}

impl Drop for LongReader {
    fn drop(&mut self) {
        let _ = self.connection.execute_batch("COMMIT;");
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("s1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s1".into(),
    }
}

fn seed(store: &mut SqliteMemoryStorage, memory_id: &str, canary: &str) {
    let memory_id = id(memory_id);
    let version_id = id(&format!("{}-v1", memory_id.as_str()));

    store
        .create_memory(
            Memory {
                memory_id: memory_id.clone(),
                memory_kind: "knowledge".into(),
                scope_refs: vec![scope()],
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "default".into(),
                sensitivity: "normal".into(),
                created_at: "now".into(),
                updated_at: "now".into(),
            },
            &[scope()],
        )
        .expect("create memory");

    store
        .commit_version(
            CommitRequest {
                memory_id: memory_id.clone(),
                expected_current_version: None,
                new_version: MemoryVersion {
                    memory_version_id: version_id.clone(),
                    memory_id: memory_id.clone(),
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "now".into(),
                    author_kind: "test".into(),
                    change_reason: "rt13".into(),
                    claims: vec![Claim {
                        claim_id: id("claim-rt13"),
                        subject_ref: id("subject-1"),
                        predicate: "notes".into(),
                        object_value: canary.to_owned(),
                        polarity: "positive".into(),
                        epistemic_status: EpistemicStatus::Observed,
                        confidence: None,
                        temporal_ref: None,
                        asserted_at: "now".into(),
                        scope_refs: vec![scope()],
                        qualifiers: vec![],
                        evidence_refs: vec![],
                    }],
                    entity_refs: vec![],
                    relation_refs: vec![],
                    source_refs: vec![],
                    provenance_refs: vec![],
                    content_digest: "digest-rt13".into(),
                    schema_version: "1".into(),
                },
                idempotency_key: format!("{}-op1", memory_id.as_str()),
                request_digest: format!("{}-d1", memory_id.as_str()),
            },
            &[scope()],
        )
        .expect("commit version");

    store
        .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), canary, &[scope()])
        .expect("index fts5 entry");
}

#[test]
fn t2_checkpoint_blocked_by_long_reader_reports_busy() {
    let mut fx = fixture("busy");
    let canary = "CANARY-RT13-BUSY-4a71c2";
    let memory_id = id("rt13-busy-memory");
    seed(&mut fx.store, memory_id.as_str(), canary);

    let reader = LongReader::hold(&fx.path);

    fx.store
        .forget_t1(&memory_id, "reason-rt13-busy", &[scope()])
        .expect("forget_t1");

    let error = fx
        .store
        .forget_t2(&memory_id, canary.as_bytes())
        .expect_err("T2 must reject a blocked WAL TRUNCATE checkpoint");

    assert!(
        matches!(
            error,
            StorageError::WalCheckpointBusy { busy } if busy > 0
        ),
        "expected WalCheckpointBusy with busy > 0, got: {error:?}"
    );

    assert!(
        fx.store
            .pending_forget_cleanup()
            .unwrap()
            .iter()
            .any(|task| task.memory_id == memory_id.as_str() && task.state == "pending"),
        "blocked T2 must leave its cleanup task pending"
    );

    drop(reader);
}

#[test]
fn t2_checkpoint_success_reports_truncated_wal() {
    let mut fx = fixture("success");
    let canary = "CANARY-RT13-SUCCESS-91be";
    let memory_id = id("rt13-success-memory");
    seed(&mut fx.store, memory_id.as_str(), canary);

    fx.store
        .forget_t1(&memory_id, "reason-rt13-success", &[scope()])
        .expect("forget_t1");

    let outcome = fx
        .store
        .forget_t2(&memory_id, canary.as_bytes())
        .expect("T2 must succeed without WAL readers");

    assert_eq!(outcome.canary_hits, 0, "{outcome:?}");
    assert_eq!(outcome.checkpointed_frames, 0, "{outcome:?}");
    assert_eq!(outcome.wal_log_frames, 0, "{outcome:?}");
}

#[test]
fn t2_checkpoint_succeeds_after_reader_releases() {
    let mut fx = fixture("retry");
    let canary = "CANARY-RT13-RETRY-77d0";
    let memory_id = id("rt13-retry-memory");
    seed(&mut fx.store, memory_id.as_str(), canary);

    let reader = LongReader::hold(&fx.path);

    fx.store
        .forget_t1(&memory_id, "reason-rt13-retry", &[scope()])
        .expect("forget_t1");

    let blocked = fx.store.forget_t2(&memory_id, canary.as_bytes());
    assert!(blocked.is_err(), "blocked T2 must fail: {blocked:?}");

    drop(reader);

    let outcome = fx
        .store
        .forget_t2(&memory_id, canary.as_bytes())
        .expect("T2 must succeed after the reader releases its snapshot");

    assert_eq!(outcome.checkpointed_frames, 0, "{outcome:?}");
    assert_eq!(outcome.wal_log_frames, 0, "{outcome:?}");
    assert_eq!(outcome.canary_hits, 0, "{outcome:?}");

    assert!(
        !fx.store
            .pending_forget_cleanup()
            .unwrap()
            .iter()
            .any(|task| task.memory_id == memory_id.as_str()),
        "successful retry must complete the cleanup task"
    );
}

#[test]
fn t2_retry_scheduler_alerts_and_returns_pending_when_reader_remains() {
    let mut fx = fixture("retry-exhausted");
    let canary = "CANARY-RT13-RETRY-EXHAUSTED-5c31";
    let memory_id = id("rt13-retry-exhausted-memory");

    seed(&mut fx.store, memory_id.as_str(), canary);

    let reader = LongReader::hold(&fx.path);

    fx.store
        .forget_t1(&memory_id, "reason-rt13-retry-exhausted", &[scope()])
        .expect("forget_t1");

    let started = std::time::Instant::now();
    let mut alerts = Vec::new();

    let result = fx.store.forget_t2_with_retry(
        &memory_id,
        canary.as_bytes(),
        ForgetT2RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(2),
            max_backoff: Duration::from_millis(4),
        },
        |alert| alerts.push(alert.clone()),
    );

    assert!(
        matches!(
            result,
            Err(StorageError::WalCheckpointBusy { busy }) if busy > 0
        ),
        "the exhausted scheduler must report checkpoint contention: {result:?}"
    );

    assert_eq!(alerts.len(), 3, "one alert is required per busy attempt");
    assert_eq!(alerts[0].attempt, 1);
    assert_eq!(alerts[0].retry_in, Some(Duration::from_millis(2)));
    assert_eq!(alerts[1].attempt, 2);
    assert_eq!(alerts[1].retry_in, Some(Duration::from_millis(4)));
    assert_eq!(alerts[2].attempt, 3);
    assert_eq!(alerts[2].retry_in, None);
    assert!(alerts.iter().all(|alert| alert.busy > 0));

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "retry exhaustion must be bounded while the reader remains active"
    );

    let reader_count: i64 = reader
        .connection
        .query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))
        .expect("long-running reader must remain usable");
    assert!(reader_count >= 1);

    assert!(
        fx.store
            .pending_forget_cleanup()
            .expect("read pending cleanup")
            .iter()
            .any(|task| task.memory_id == memory_id.as_str() && task.state == "pending"),
        "exhausted retries must leave durable cleanup debt pending"
    );

    drop(reader);
}

#[test]
fn t2_retry_scheduler_completes_after_reader_releases_during_backoff() {
    let mut fx = fixture("retry-release");
    let canary = "CANARY-RT13-RETRY-RELEASE-8e22";
    let memory_id = id("rt13-retry-release-memory");

    seed(&mut fx.store, memory_id.as_str(), canary);

    let reader = LongReader::hold(&fx.path);

    fx.store
        .forget_t1(&memory_id, "reason-rt13-retry-release", &[scope()])
        .expect("forget_t1");

    let (release_tx, release_rx) = std::sync::mpsc::channel();

    let release_thread = std::thread::spawn(move || {
        let reader = reader;
        release_rx
            .recv()
            .expect("first contention must signal reader release");
        drop(reader);
    });

    let mut alerts = Vec::new();

    let report = fx
        .store
        .forget_t2_with_retry(
            &memory_id,
            canary.as_bytes(),
            ForgetT2RetryPolicy {
                max_attempts: 5,
                initial_backoff: Duration::from_millis(20),
                max_backoff: Duration::from_millis(40),
            },
            |alert| {
                if alert.attempt == 1 {
                    release_tx
                        .send(())
                        .expect("reader release thread must be waiting");
                }
                alerts.push(alert.clone());
            },
        )
        .expect("scheduler should succeed after reader releases");

    release_thread.join().expect("reader release thread");

    assert!(
        !alerts.is_empty(),
        "the test must exercise at least one contention retry"
    );
    assert!(report.attempts >= 2);
    assert_eq!(report.attempts as usize, alerts.len() + 1);
    assert_eq!(report.outcome.canary_hits, 0);
    assert_eq!(report.outcome.cleanup_state, "done");

    assert!(
        !fx.store
            .pending_forget_cleanup()
            .expect("read pending cleanup")
            .iter()
            .any(|task| task.memory_id == memory_id.as_str()),
        "successful scheduled retry must discharge the cleanup task"
    );

    println!("RT13_MAINTENANCE_RETRY_AFTER_READER_RELEASE");
}

#[test]
fn t2_pending_cleanup_resumes_after_database_reopen() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();

    let path = std::env::temp_dir().join(format!(
        "rt13-restart-{}-{nonce}.sqlite",
        std::process::id()
    ));

    let canary = "CANARY-RT13-RESTART-RECOVERY-1d93";
    let memory_id = id("rt13-restart-memory");

    let mut first_process = SqliteMemoryStorage::open(&path).expect("open first-process database");

    seed(&mut first_process, memory_id.as_str(), canary);

    let reader = LongReader::hold(&path);

    first_process
        .forget_t1(&memory_id, "reason-rt13-restart", &[scope()])
        .expect("forget_t1");

    let blocked = first_process.forget_t2(&memory_id, canary.as_bytes());

    assert!(
        matches!(
            blocked,
            Err(StorageError::WalCheckpointBusy { busy }) if busy > 0
        ),
        "first process must leave T2 blocked by the reader: {blocked:?}"
    );

    assert!(
        first_process
            .pending_forget_cleanup()
            .expect("read first-process pending cleanup")
            .iter()
            .any(|task| task.memory_id == memory_id.as_str() && task.state == "pending"),
        "T2 debt must be durable before the first process exits"
    );

    drop(first_process);
    drop(reader);

    let mut restarted =
        SqliteMemoryStorage::open(&path).expect("reopen database after process restart");

    assert!(
        restarted
            .pending_forget_cleanup()
            .expect("read recovered cleanup queue")
            .iter()
            .any(|task| task.memory_id == memory_id.as_str() && task.state == "pending"),
        "pending T2 work must survive process shutdown"
    );

    let report = restarted
        .forget_t2_with_retry(
            &memory_id,
            canary.as_bytes(),
            ForgetT2RetryPolicy {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
            },
            |_| {},
        )
        .expect("restarted process must resume pending T2");

    assert_eq!(report.attempts, 1);
    assert_eq!(report.outcome.canary_hits, 0);
    assert_eq!(report.outcome.cleanup_state, "done");

    assert!(
        !restarted
            .pending_forget_cleanup()
            .expect("read final cleanup queue")
            .iter()
            .any(|task| task.memory_id == memory_id.as_str()),
        "restarted T2 must complete the durable cleanup task"
    );

    drop(restarted);

    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}
