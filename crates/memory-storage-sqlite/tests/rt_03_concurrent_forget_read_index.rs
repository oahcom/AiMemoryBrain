//! RT-03 — `Concurrent Forget/Read/Index rebuild`.
//!
//! Real threads, real connections, one database file:
//!
//! * A forget (T1) racing a reader must never expose the target once T1 has
//!   returned. Reads either see the pre-forget value or are denied; a
//!   half-forgotten value (visible row with stripped payload) is a failure.
//! * An index rebuild racing a forget must not resurrect the target, and both
//!   writers must either complete or fail with the bounded lock error the unit
//!   of work already reports. No panic, no deadlock, no third error kind.
//! * The write-lock wait is bounded and self-reporting. The budget is measured,
//!   not assumed: `DEFAULT_UOW_*` constants are left untouched (their
//!   calibration belongs to `#2184`).
//!
//! Every thread reports through a channel with a receive timeout, so a hang
//! fails the test instead of blocking CI.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;

const VICTIM: &str = "rt03-victim";
const TOKEN: &str = "rt03victimtoken";
const THREAD_DEADLINE: Duration = Duration::from_secs(60);

struct Fixture {
    path: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(name));
        }
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rt03-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    Fixture { path }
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

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "partition-rt03".into(),
        query: query.to_owned(),
        limit: 50,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

fn seed(store: &mut SqliteMemoryStorage, memory_id: &str, token: &str) {
    let memory_id = id(memory_id);
    let version_id = id(&format!("{}-v1", memory_id.as_str()));
    let scopes = [scope()];

    store
        .create_memory(
            Memory {
                memory_id: memory_id.clone(),
                memory_kind: "knowledge".into(),
                scope_refs: scopes.to_vec(),
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "default".into(),
                sensitivity: "normal".into(),
                created_at: "now".into(),
                updated_at: "now".into(),
            },
            &scopes,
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
                    change_reason: "test".into(),
                    claims: vec![Claim {
                        claim_id: id(&format!("claim-{}", version_id.as_str())),
                        subject_ref: id("subject-1"),
                        predicate: "notes".into(),
                        object_value: token.to_owned(),
                        polarity: "positive".into(),
                        epistemic_status: EpistemicStatus::Observed,
                        confidence: None,
                        temporal_ref: None,
                        asserted_at: "now".into(),
                        scope_refs: scopes.to_vec(),
                        qualifiers: vec![],
                        evidence_refs: vec![],
                    }],
                    entity_refs: vec![],
                    relation_refs: vec![],
                    source_refs: vec![],
                    provenance_refs: vec![],
                    content_digest: format!("digest-{}", version_id.as_str()),
                    schema_version: "1".into(),
                },
                idempotency_key: format!("{}-op1", memory_id.as_str()),
                request_digest: format!("{}-d1", memory_id.as_str()),
            },
            &scopes,
        )
        .expect("commit version");

    store
        .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), token, &scopes)
        .expect("index fts5 entry");
}

fn seeded(fx: &Fixture, label: &str) -> SqliteMemoryStorage {
    let mut store = SqliteMemoryStorage::open(&fx.path).expect("open seed store");
    seed(&mut store, VICTIM, TOKEN);
    for index in 0..8 {
        seed(
            &mut store,
            &format!("rt03-filler-{index}"),
            &format!("rt03fillertoken{index}"),
        );
    }
    eprintln!("{label}: seeded 9 memories");
    store
}

#[derive(Debug, Default)]
struct ReadReport {
    attempts: usize,
    /// Reads that observed the target before the forget commit: proves the
    /// reader was actually watching it.
    pre_forget_hits: usize,
    /// Reads that began after T1 returned yet still observed the target.
    post_forget_leaks: usize,
    /// A visible row whose payload had already been stripped.
    half_states: usize,
    errors: Vec<String>,
}

fn recv_or_fail<T>(rx: &Receiver<T>, what: &str) -> T {
    rx.recv_timeout(THREAD_DEADLINE)
        .unwrap_or_else(|error| panic!("{what} did not report within {THREAD_DEADLINE:?}: {error}"))
}

#[test]
fn concurrent_reader_never_observes_the_target_after_t1_returns() {
    let fx = fixture("read-race");
    let _seed = seeded(&fx, "read-race");

    let published = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));

    let (read_tx, read_rx) = mpsc::channel();
    let reader_store = SqliteMemoryStorage::open(&fx.path).expect("open reader store");
    let reader = {
        let published = Arc::clone(&published);
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let store = reader_store;
            let scopes = [scope()];
            let victim = id(VICTIM);
            let mut report = ReadReport::default();

            while !done.load(Ordering::Acquire) {
                let started_after_publish = published.load(Ordering::Acquire);
                report.attempts += 1;

                match store.search_fts5(&request(TOKEN), &scopes) {
                    Ok(response) => {
                        let leaked = response.hits.iter().any(|hit| hit.memory_id == VICTIM);
                        if started_after_publish && leaked {
                            report.post_forget_leaks += 1;
                        }
                        if !started_after_publish && leaked {
                            report.pre_forget_hits += 1;
                        }
                        if response.hits.iter().any(|hit| hit.content_text.is_empty()) {
                            report.half_states += 1;
                        }
                    }
                    Err(error) => report.errors.push(format!("search_fts5: {error:?}")),
                }

                match store.read_current(&victim, &scopes) {
                    Ok(Some(version)) => {
                        if started_after_publish {
                            report.post_forget_leaks += 1;
                        } else {
                            report.pre_forget_hits += 1;
                        }
                        if version.claims.is_empty() {
                            report.half_states += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => report.errors.push(format!("read_current: {error:?}")),
                }
            }

            let _ = read_tx.send(report);
        })
    };

    let (write_tx, write_rx) = mpsc::channel();
    let writer_store = SqliteMemoryStorage::open(&fx.path).expect("open writer store");
    let writer = {
        let published = Arc::clone(&published);
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let mut store = writer_store;
            // Let the reader warm up so the race is observed, not merely spawned.
            std::thread::sleep(Duration::from_millis(10));
            let started = Instant::now();
            let outcome = store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]);
            let elapsed = started.elapsed();
            published.store(true, Ordering::Release);
            // Keep the reader racing for a few more reads after the commit.
            std::thread::sleep(Duration::from_millis(20));
            done.store(true, Ordering::Release);
            let _ = write_tx.send((outcome, elapsed));
        })
    };

    let (outcome, elapsed) = recv_or_fail(&write_rx, "forget_t1");
    let report = recv_or_fail(&read_rx, "reader");

    writer.join().expect("writer thread must not panic");
    reader.join().expect("reader thread must not panic");

    assert_eq!(
        outcome.as_ref().map(|sequence| *sequence),
        Ok(1),
        "T1 must commit while a reader is active; got {outcome:?}"
    );
    eprintln!("read-race: forget_t1 took {elapsed:?}");
    eprintln!("read-race: report={report:?}");

    assert!(
        report.attempts > 0,
        "the reader must actually run: {report:?}"
    );
    assert!(
        report.pre_forget_hits > 0,
        "the reader must have observed the target before the commit, otherwise the \
         post-forget assertion is vacuous: {report:?}"
    );
    assert_eq!(
        report.post_forget_leaks, 0,
        "a read that began after T1 returned observed the forgotten target: {report:?}"
    );
    assert_eq!(
        report.half_states, 0,
        "a reader observed a half-forgotten value: {report:?}"
    );
    assert!(
        report.errors.is_empty(),
        "reads must not fail while a forget commits: {report:?}"
    );
}

#[test]
fn index_rebuild_racing_a_forget_never_resurrects_the_target() {
    let fx = fixture("rebuild-race");
    let _seed = seeded(&fx, "rebuild-race");

    let (forget_tx, forget_rx) = mpsc::channel();
    let forget_store = SqliteMemoryStorage::open(&fx.path).expect("open forget store");
    let forget = std::thread::spawn(move || {
        let mut store = forget_store;
        let _ = forget_tx.send(store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]));
    });

    let (rebuild_tx, rebuild_rx) = mpsc::channel();
    let rebuild_store = SqliteMemoryStorage::open(&fx.path).expect("open rebuild store");
    let rebuild = std::thread::spawn(move || {
        let mut store = rebuild_store;
        let mut outcomes = Vec::new();
        for _ in 0..5 {
            outcomes.push(store.rebuild_fts5_index("partition-rt03", 1, 1));
        }
        let _ = rebuild_tx.send(outcomes);
    });

    let forget_outcome = recv_or_fail(&forget_rx, "forget_t1");
    let rebuild_outcomes = recv_or_fail(&rebuild_rx, "rebuild_fts5_index");

    forget.join().expect("forget thread must not panic");
    rebuild.join().expect("rebuild thread must not panic");

    eprintln!("rebuild-race: forget={forget_outcome:?} rebuild={rebuild_outcomes:?}");

    match &forget_outcome {
        Ok(sequence) => assert_eq!(*sequence, 1),
        Err(StorageError::WriteLockBusy {
            attempts,
            timeout_ms,
        }) => {
            // A bounded lock loss is a determinate rejection, not a split brain.
            assert_eq!(*attempts, 3, "the unit of work must exhaust its attempts");
            assert_eq!(*timeout_ms, 50, "the reported budget must match the policy");
            // Retry once the rebuild thread is gone: the forget must still land.
            let mut store = SqliteMemoryStorage::open(&fx.path).expect("open retry store");
            assert_eq!(
                store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]),
                Ok(1),
                "a bounded lock rejection must be retryable"
            );
        }
        Err(error) => panic!("forget_t1 returned an unexpected error: {error:?}"),
    }

    for outcome in &rebuild_outcomes {
        match outcome {
            Ok(()) => {}
            Err(StorageError::WriteLockBusy { .. }) => {}
            Err(error) => panic!("rebuild returned an unexpected error: {error:?}"),
        }
    }

    // Final state must be fully forgotten, however the race interleaved.
    let store = SqliteMemoryStorage::open(&fx.path).expect("open final store");
    let scopes = [scope()];
    assert!(
        store
            .search_fts5(&request(TOKEN), &scopes)
            .expect("final search")
            .hits
            .is_empty(),
        "a rebuild must never resurrect a fenced target"
    );
    assert_eq!(store.read_memory(&id(VICTIM), &scopes), Ok(None));
    assert_eq!(store.read_current(&id(VICTIM), &scopes), Ok(None));

    let conn = Connection::open(&fx.path).expect("open final raw connection");
    let documents: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
            [VICTIM],
            |row| row.get(0),
        )
        .expect("count fts5 documents");
    assert_eq!(documents, 0, "no index row may survive for the target");
}

#[test]
fn write_lock_wait_is_bounded_and_reported_without_partial_state() {
    let fx = fixture("lock-budget");
    let mut store = seeded(&fx, "lock-budget");

    let holder = Connection::open(&fx.path).expect("open lock holder");
    holder
        .busy_timeout(Duration::from_secs(5))
        .expect("set busy timeout");
    holder
        .execute_batch("BEGIN IMMEDIATE")
        .expect("take the write lock");

    let started = Instant::now();
    let outcome = store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]);
    let elapsed = started.elapsed();

    holder.execute_batch("ROLLBACK").expect("release the lock");

    eprintln!("lock-budget: outcome={outcome:?} elapsed={elapsed:?}");

    let (attempts, timeout_ms) = match &outcome {
        Err(StorageError::WriteLockBusy {
            attempts,
            timeout_ms,
        }) => (*attempts, *timeout_ms),
        other => panic!("a held write lock must surface as WriteLockBusy, got {other:?}"),
    };
    assert_eq!(attempts, 1, "measured attempt count");
    assert_eq!(timeout_ms, 5_000, "measured retry budget in ms");
    assert!(
        elapsed >= Duration::from_secs(5),
        "the wait must honour the unit-of-work busy timeout; elapsed={elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "the wait must stay bounded; elapsed={elapsed:?}"
    );

    // A rejected T1 must leave nothing behind.
    let scopes = [scope()];
    assert!(store.read_memory(&id(VICTIM), &scopes).unwrap().is_some());
    assert!(
        store
            .search_fts5(&request(TOKEN), &scopes)
            .expect("search after rejection")
            .hits
            .len()
            == 1
    );
    assert!(store.pending_forget_cleanup().unwrap().is_empty());
    {
        let conn = Connection::open(&fx.path).expect("open verification connection");
        let fences: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences WHERE target_id = ?1",
                [VICTIM],
                |row| row.get(0),
            )
            .expect("count fences");
        assert_eq!(fences, 0, "a rejected T1 must not write a D fence");
    }

    // With the lock free the same call lands immediately.
    let retried = store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]);
    assert_eq!(
        retried,
        Ok(1),
        "the same call must succeed once the lock is free"
    );
}

#[test]
fn rt03_concurrent_forget_read_index_zero_split_brain() {
    use memory_storage_sqlite::forget::RetrievalMode;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Barrier,
    };
    use std::thread;
    use std::time::Duration;

    let fx = fixture("rt03-concurrent-forget-read-index");
    let _seeded = seeded(&fx, VICTIM);

    let barrier = Arc::new(Barrier::new(4));
    let published = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    // Sampling is an event, not a duration: the forget thread waits for these
    // acks instead of sleeping and hoping a worker got scheduled in time.
    let (pre_publish_tx, pre_publish_rx) = mpsc::channel::<()>();
    let (reader_post_tx, reader_post_rx) = mpsc::channel::<()>();
    let (index_post_tx, index_post_rx) = mpsc::channel::<()>();
    let post_publish_fts_reads = Arc::new(AtomicUsize::new(0));
    let post_publish_lexical_reads = Arc::new(AtomicUsize::new(0));
    let post_publish_current_reads = Arc::new(AtomicUsize::new(0));
    let post_publish_memory_reads = Arc::new(AtomicUsize::new(0));
    let pre_publish_index_attempts = Arc::new(AtomicUsize::new(0));
    let post_publish_upsert_attempts = Arc::new(AtomicUsize::new(0));
    let post_publish_rebuild_attempts = Arc::new(AtomicUsize::new(0));

    let forget_barrier = Arc::clone(&barrier);
    let forget_published = Arc::clone(&published);
    let forget_done = Arc::clone(&done);
    let forget_path = fx.path.clone();
    let forget_thread = thread::spawn(move || {
        let mut store = SqliteMemoryStorage::open(&forget_path).expect("open forget store");
        forget_barrier.wait();
        // Happens-before: at least one index operation landed before T1 opens
        // its write transaction. Without this the "pre-publish index attempts"
        // assertion would rest on the scheduler running the index thread first.
        recv_or_fail(&pre_publish_rx, "pre-publish index sample");

        loop {
            match store.forget_t1(&id(VICTIM), "rt03-reason", &[scope()]) {
                Ok(_) => break,
                Err(StorageError::WriteLockBusy { .. }) => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("forget_t1 failed unexpectedly: {error:?}"),
            }
        }

        forget_published.store(true, Ordering::Release);
        // Happens-before: one full read pass and one full index pass started
        // after publication. A fixed sleep here only samples whoever the
        // scheduler happened to run, which is what made this gate flaky.
        recv_or_fail(&reader_post_rx, "post-publish read sample");
        recv_or_fail(&index_post_rx, "post-publish index sample");
        forget_done.store(true, Ordering::Release);
    });

    let read_barrier = Arc::clone(&barrier);
    let read_done = Arc::clone(&done);
    let read_published = Arc::clone(&published);
    let read_post_publish_fts = Arc::clone(&post_publish_fts_reads);
    let read_post_publish_lexical = Arc::clone(&post_publish_lexical_reads);
    let read_post_publish_current = Arc::clone(&post_publish_current_reads);
    let read_post_publish_memory = Arc::clone(&post_publish_memory_reads);
    let read_path = fx.path.clone();
    let mut read_post_ack = Some(reader_post_tx);
    let read_thread = thread::spawn(move || {
        let store = SqliteMemoryStorage::open(&read_path).expect("open read store");
        read_barrier.wait();

        while !read_done.load(Ordering::Acquire) {
            let fts_started_after_publish = read_published.load(Ordering::Acquire);
            if fts_started_after_publish {
                read_post_publish_fts.fetch_add(1, Ordering::Relaxed);
            }
            let fts = store.retrieve(RetrievalMode::Fts5, &request(TOKEN), &[scope()]);
            let fts = fts.expect("FTS read");

            let lexical_started_after_publish = read_published.load(Ordering::Acquire);
            if lexical_started_after_publish {
                read_post_publish_lexical.fetch_add(1, Ordering::Relaxed);
            }
            let lexical =
                store.retrieve(RetrievalMode::LexicalFallback, &request(TOKEN), &[scope()]);
            let lexical = lexical.expect("lexical read");

            let current_started_after_publish = read_published.load(Ordering::Acquire);
            if current_started_after_publish {
                read_post_publish_current.fetch_add(1, Ordering::Relaxed);
            }
            let current = store.read_current(&id(VICTIM), &[scope()]);
            let current = current.expect("read current");

            let memory_started_after_publish = read_published.load(Ordering::Acquire);
            if memory_started_after_publish {
                read_post_publish_memory.fetch_add(1, Ordering::Relaxed);
            }
            let memory = store.read_memory(&id(VICTIM), &[scope()]);
            let memory = memory.expect("read memory");

            if let Some(ref version) = current {
                assert!(!version.claims.is_empty(), "current version has no claims");
            }
            if let Some(ref memory) = memory {
                assert_ne!(
                    memory.lifecycle_state,
                    MemoryLifecycle::Forgotten,
                    "forgotten memory remained visible"
                );
            }
            assert!(
                fts.hits.iter().all(|hit| !hit.content_text.is_empty()),
                "FTS returned a hit with empty content"
            );

            if fts_started_after_publish {
                assert!(
                    !fts.hits.iter().any(|hit| hit.memory_id == VICTIM),
                    "FTS returned the victim after forget_t1 returned"
                );
            }
            if lexical_started_after_publish {
                assert!(
                    !lexical.hits.iter().any(|hit| hit.memory_id == VICTIM),
                    "lexical fallback returned the victim after forget_t1 returned"
                );
            }
            if current_started_after_publish {
                assert!(
                    current.is_none(),
                    "current version remained visible after forget_t1 returned"
                );
            }
            if memory_started_after_publish {
                assert!(
                    memory.is_none(),
                    "memory remained visible after forget_t1 returned"
                );
            }

            // One completed pass that began after publication is the evidence
            // the assertions below require; report it instead of racing a sleep.
            if fts_started_after_publish {
                if let Some(ack) = read_post_ack.take() {
                    let _ = ack.send(());
                }
            }
        }
    });

    let index_barrier = Arc::clone(&barrier);
    let index_done = Arc::clone(&done);
    let index_published = Arc::clone(&published);
    let index_pre_publish_attempts = Arc::clone(&pre_publish_index_attempts);
    let index_post_publish_upsert = Arc::clone(&post_publish_upsert_attempts);
    let index_post_publish_rebuild = Arc::clone(&post_publish_rebuild_attempts);
    let index_path = fx.path.clone();
    let mut index_pre_ack = Some(pre_publish_tx);
    let mut index_post_ack = Some(index_post_tx);
    let index_thread = thread::spawn(move || {
        let mut store = SqliteMemoryStorage::open(&index_path).expect("open index store");
        index_barrier.wait();

        while !index_done.load(Ordering::Acquire) {
            let upsert_started_after_publish = index_published.load(Ordering::Acquire);
            if upsert_started_after_publish {
                index_post_publish_upsert.fetch_add(1, Ordering::Relaxed);
            } else {
                index_pre_publish_attempts.fetch_add(1, Ordering::Relaxed);
            }

            let upsert = store.upsert_fts5_entry(VICTIM, "rt03-victim-version", TOKEN, &[scope()]);
            assert!(
                matches!(
                    upsert,
                    Ok(()) | Err(StorageError::Forgotten) | Err(StorageError::WriteLockBusy { .. })
                ),
                "unexpected FTS upsert result: {upsert:?}"
            );
            if upsert_started_after_publish {
                assert!(
                    matches!(
                        upsert,
                        Err(StorageError::Forgotten) | Err(StorageError::WriteLockBusy { .. })
                    ),
                    "FTS upsert succeeded after forget_t1 publication"
                );
            }

            let rebuild_started_after_publish = index_published.load(Ordering::Acquire);
            if rebuild_started_after_publish {
                index_post_publish_rebuild.fetch_add(1, Ordering::Relaxed);
            } else {
                index_pre_publish_attempts.fetch_add(1, Ordering::Relaxed);
            }

            let rebuild = store.rebuild_fts5_index("rt03-partition", 0, 0);
            assert!(
                matches!(
                    rebuild,
                    Ok(()) | Err(StorageError::Forgotten) | Err(StorageError::WriteLockBusy { .. })
                ),
                "unexpected FTS rebuild result: {rebuild:?}"
            );

            // The forget thread is blocked on this ack before T1, so the first
            // completed pass is provably pre-publication.
            if let Some(ack) = index_pre_ack.take() {
                let _ = ack.send(());
            }
            // A pass that sampled publication on entry sampled it for the
            // rebuild too, so one ack covers both post-publish counters.
            if upsert_started_after_publish {
                if let Some(ack) = index_post_ack.take() {
                    let _ = ack.send(());
                }
            }
        }
    });

    barrier.wait();
    forget_thread.join().expect("forget thread panicked");
    read_thread.join().expect("read thread panicked");
    index_thread.join().expect("index thread panicked");

    assert!(
        post_publish_fts_reads.load(Ordering::Acquire) > 0,
        "no FTS reads were sampled after forget_t1 publication"
    );
    assert!(
        post_publish_lexical_reads.load(Ordering::Acquire) > 0,
        "no lexical reads were sampled after forget_t1 publication"
    );
    assert!(
        post_publish_current_reads.load(Ordering::Acquire) > 0,
        "no current reads were sampled after forget_t1 publication"
    );
    assert!(
        post_publish_memory_reads.load(Ordering::Acquire) > 0,
        "no memory reads were sampled after forget_t1 publication"
    );
    assert!(
        post_publish_upsert_attempts.load(Ordering::Acquire) > 0,
        "no FTS upsert attempts were sampled after forget_t1 publication"
    );
    assert!(
        post_publish_rebuild_attempts.load(Ordering::Acquire) > 0,
        "no FTS rebuild attempts were sampled after forget_t1 publication"
    );
    assert!(
        pre_publish_index_attempts.load(Ordering::Acquire) > 0,
        "no index operations were sampled before forget_t1 publication"
    );

    let mut store = SqliteMemoryStorage::open(&fx.path).expect("reopen for T2");
    let t2 = store
        .forget_t2(&id(VICTIM), TOKEN.as_bytes())
        .expect("complete forget T2");
    assert_eq!(t2.cleanup_state, "done");
    assert_eq!(t2.canary_hits, 0);

    let conn = Connection::open(&fx.path).expect("open final verification connection");
    let d_fence_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM authoritative_canonical_fences",
            [],
            |row| row.get(0),
        )
        .expect("count D fences");
    assert!(d_fence_count > 0, "D Authority fence missing");

    let memory_json: String = conn
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = ?1",
            [VICTIM],
            |row| row.get(0),
        )
        .expect("read final memory JSON");
    let memory: Memory = serde_json::from_str::<Memory>(&memory_json).expect("decode final memory");
    assert_eq!(memory.lifecycle_state, MemoryLifecycle::Forgotten);

    let fts_docs: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
            [VICTIM],
            |row| row.get(0),
        )
        .expect("count remaining FTS documents");
    assert_eq!(fts_docs, 0);

    let cleanup_state: String = conn
        .query_row(
            "SELECT state FROM forget_cleanup_tasks WHERE memory_id = ?1",
            [VICTIM],
            |row| row.get(0),
        )
        .expect("read cleanup task state");
    assert_eq!(cleanup_state, "done");

    println!("RT03_CONCURRENT_FORGET_READ_INDEX_OK");
}
