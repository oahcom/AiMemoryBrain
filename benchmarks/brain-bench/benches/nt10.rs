//! NT-10 offline concurrency and calibration benchmark.
//!
//! This benchmark exercises production storage and context APIs offline:
//! - NT-10.1: Concurrent Forget + Read
//! - NT-10.2: Concurrent Forget + Index
//! - NT-10.3: Multi-tenant scan
//! - NT-10.4: Oversized Scope
//! - NT-10.5: Long Read Transaction + WAL Growth (`with_read_snapshot` + real `-wal` sizing)
//! - NT-10.6: T1 Online Forget Latency
//! - NT-10.7: T2 Physical Cleanup Latency (`forget_t2` L3 SQLite/WAL/SHM canary purge only; not L4/key-destruction)
//! - NT-10.8: Power-loss / Crash Recovery (controlled child-process SIGKILL + `reconcile_recovery`)
//! - NT-10.9: Idempotent Retry
//! - OD-03 / #2184 Significance Analysis (`SIGNIFICANCE_SAMPLE_COUNT = 1000` with 95% CI and Cohen's d)

use criterion::{black_box, criterion_group, Criterion};

use memory_context::conversation::RotationLimits;
use memory_context::orthogonal::cache_policy::{
    apply_cache_policy_turns, CachePolicy, ConversationLayoutAction,
};
use memory_domain::conversation::{
    AssistantMessage, AssistantSegment, ConversationTurn, UserMessage,
};
use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::authority::SqliteDAuthority;
use memory_storage_sqlite::fts5::{
    upsert_fts5_entry_in_tx, Fts5ConsistencyMode, Fts5SearchRequest,
};
use memory_storage_sqlite::{RecoveryProfile, SqliteMemoryStorage};

mod calibration;

use calibration::{
    analyze_significance, assess_stability, benchmark_scope, capture, collect_significance_samples,
    enforce_not_unstable, enforce_stability, measure, measure_operation, measure_operation_samples,
    next_id, scope_for_tenant, summarize_confidence_interval, tenant_scopes, wal_file_len,
    write_fixture, write_fixture_with_canary, EnvironmentFingerprint, ScenarioOutcome,
    StabilityVerdict, TemporaryDatabase, CONCURRENT_READ_COUNT, FIXED_DIGEST, FIXED_TIMESTAMP,
    HUGE_SCOPE_COUNT, MINIMUM_REPETITIONS, SIGNIFICANCE_SAMPLE_COUNT, TENANT_COUNT,
};

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Barrier, Once};
use std::time::{Duration, Instant};

const CRASH_HELPER_ENV: &str = "AIMB_NT10_8_CRASH_DB";
const CRASH_READY_SIGNAL: &str = "NT10_8_CRASH_CHILD_READY";
const CRASH_MEMORY_ID: &str = "nt10-8-crash-memory";
const CRASH_UNCOMMITTED_TOKEN: &str = "nt10_8_uncommitted_wal_payload";
const NT10_5_WAL_WRITE_BURST: usize = 8;

static ENVIRONMENT_REPORTED: Once = Once::new();

fn report_environment_once() {
    ENVIRONMENT_REPORTED.call_once(|| {
        let fingerprint: EnvironmentFingerprint = capture();
        eprintln!("NT-10 calibration environment: {fingerprint:#?}");
    });
}

// -----------------------------------------------------------------------------
// NT-10.1 Concurrent Forget + Read
// -----------------------------------------------------------------------------

fn concurrent_forget_read() -> ScenarioOutcome {
    measure("nt10/concurrent_forget_read", || {
        let database = TemporaryDatabase::new("forget-read");
        let scope = benchmark_scope();
        let memory_id = next_id("forget-read");

        let mut setup = database.open_store()?;

        let id = write_fixture(&mut setup, &memory_id, &scope)?;

        drop(setup);

        let reader_store = database.open_store()?;
        let forget_store = database.open_store()?;

        let barrier = brain_bench_barrier();

        let reader_id = id.clone();
        let reader_scope = scope.clone();

        let reader_barrier = barrier.clone();

        let reader = std::thread::spawn(move || {
            let store = reader_store;

            reader_barrier.wait();

            for _ in 0..CONCURRENT_READ_COUNT {
                match store.read_current(&reader_id, std::slice::from_ref(&reader_scope)) {
                    Ok(Some(_)) | Ok(None) => {}
                    Err(error) => {
                        return Err(format!("concurrent read returned error: {error:?}"));
                    }
                }
            }

            Ok(())
        });

        let forget_id = id.clone();
        let forget_scope = scope.clone();

        let forget_barrier = barrier.clone();

        let forget = std::thread::spawn(move || {
            let mut store = forget_store;

            forget_barrier.wait();

            store
                .forget_memory(
                    &forget_id,
                    FIXED_DIGEST,
                    std::slice::from_ref(&forget_scope),
                )
                .map_err(|error| format!("forget failed: {error:?}"))
        });

        reader
            .join()
            .map_err(|_| "reader thread panicked".to_owned())??;

        forget
            .join()
            .map_err(|_| "forget thread panicked".to_owned())??;

        let verification_store = database.open_store()?;

        let result = verification_store
            .read_current(
                &OpaqueId::new(memory_id).map_err(|error| format!("{error:?}"))?,
                &[scope],
            )
            .map_err(|error| format!("final read failed: {error:?}"))?;

        if result.is_some() {
            return Err("forgotten memory remained visible after Forget completed".to_owned());
        }

        Ok(())
    })
}

fn brain_bench_barrier() -> Arc<Barrier> {
    calibration::concurrency_barrier()
}

// -----------------------------------------------------------------------------
// NT-10.2 Concurrent Forget + Index
// -----------------------------------------------------------------------------

fn concurrent_forget_index() -> ScenarioOutcome {
    measure("nt10/concurrent_forget_index", || {
        let database = TemporaryDatabase::new("forget-index");
        let scope = benchmark_scope();
        let memory_name = next_id("forget-index");
        let version_id = format!("version-{memory_name}");

        let mut setup_store = database.open_store()?;
        let memory_id = write_fixture(&mut setup_store, &memory_name, &scope)?;
        let mut setup_storage = setup_store.into_storage();

        setup_storage
            .upsert_fts5_entry(
                memory_id.as_str(),
                &version_id,
                "offline calibration indexed document",
                std::slice::from_ref(&scope),
            )
            .map_err(|error| format!("initial index failed: {error:?}"))?;
        drop(setup_storage);

        let forget_store = database.open_store()?;
        let index_storage = database.open_storage()?;
        let barrier = brain_bench_barrier();

        let forget_id = memory_id.clone();
        let forget_scope = scope.clone();
        let forget_barrier = barrier.clone();
        let forget = std::thread::spawn(move || {
            let mut store = forget_store;
            forget_barrier.wait();
            store
                .forget_memory(
                    &forget_id,
                    FIXED_DIGEST,
                    std::slice::from_ref(&forget_scope),
                )
                .map_err(|error| format!("concurrent Forget failed: {error:?}"))
        });

        let index_id = memory_id.clone();
        let index_scope = scope.clone();
        let index_version = version_id.clone();
        let index_barrier = barrier.clone();
        let index = std::thread::spawn(move || {
            let mut storage = index_storage;
            index_barrier.wait();
            match storage.upsert_fts5_entry(
                index_id.as_str(),
                &index_version,
                "concurrent indexing attempt",
                std::slice::from_ref(&index_scope),
            ) {
                Ok(_) | Err(StorageError::Forgotten) => Ok(()),
                Err(error) => Err(format!("concurrent FTS5 indexing failed: {error:?}")),
            }
        });

        forget
            .join()
            .map_err(|_| "Forget worker panicked".to_owned())??;
        index
            .join()
            .map_err(|_| "index worker panicked".to_owned())??;

        let mut verification_storage = database.open_storage()?;
        let final_index_result = verification_storage.upsert_fts5_entry(
            memory_id.as_str(),
            &version_id,
            "attempted resurrection after Forget",
            std::slice::from_ref(&scope),
        );

        if !matches!(final_index_result, Err(StorageError::Forgotten)) {
            return Err(format!(
                "expected Forgotten from post-Forget indexing, got {final_index_result:?}"
            ));
        }

        Ok(())
    })
}

// -----------------------------------------------------------------------------
// NT-10.3 Multi-tenant scan
// -----------------------------------------------------------------------------

fn multi_tenant_scan() -> ScenarioOutcome {
    measure("nt10/multi_tenant_scan", || {
        let database = TemporaryDatabase::new("tenant-scan");
        let scopes = tenant_scopes(TENANT_COUNT);

        let mut store = database.open_store()?;

        let mut fixtures = Vec::with_capacity(scopes.len());

        for (index, scope) in scopes.iter().enumerate() {
            let memory_name = next_id(&format!("tenant-{index}"));

            let id = write_fixture(&mut store, &memory_name, scope)?;

            fixtures.push((id, scope.clone()));
        }

        for (id, scope) in &fixtures {
            let result = store
                .read_current(id, std::slice::from_ref(scope))
                .map_err(|error| format!("tenant read failed: {error:?}"))?;

            if result.is_none() {
                return Err(format!(
                    "fixture unexpectedly invisible for tenant {}",
                    scope.namespace_key
                ));
            }
        }

        Ok(())
    })
}

// -----------------------------------------------------------------------------
// NT-10.4 Oversized Scope
// -----------------------------------------------------------------------------

fn oversized_scope() -> ScenarioOutcome {
    measure("nt10/oversized_scope", || {
        let database = TemporaryDatabase::new("huge-scope");
        let owner_scope = benchmark_scope();

        let mut store = database.open_store()?;

        let memory_id = write_fixture(&mut store, &next_id("huge-scope"), &owner_scope)?;

        let mut scopes = Vec::with_capacity(HUGE_SCOPE_COUNT + 1);

        scopes.push(owner_scope.clone());

        for index in 0..HUGE_SCOPE_COUNT {
            scopes.push(scope_for_tenant(&format!("oversized-{index}")));
        }

        let result = store
            .read_current(&memory_id, &scopes)
            .map_err(|error| format!("oversized scope read failed: {error:?}"))?;

        if result.is_none() {
            return Err("valid owner scope did not preserve visibility".to_owned());
        }

        Ok(())
    })
}

// -----------------------------------------------------------------------------
// NT-10.5 Long Read Transaction + WAL Growth
// -----------------------------------------------------------------------------

fn long_read_transaction_wal_once() -> Result<Duration, String> {
    let database = TemporaryDatabase::new("long-read-wal");
    let scope = benchmark_scope();

    let mut setup_store = database.open_store()?;
    let seed_id = write_fixture(&mut setup_store, &next_id("wal-seed"), &scope)?;
    drop(setup_store);

    let reader_storage = database.open_read_only_storage()?;
    let mut writer_store = database.open_store()?;

    let (acquired_tx, acquired_rx) = mpsc::sync_channel::<()>(0);
    let (writes_done_tx, writes_done_rx) = mpsc::sync_channel::<()>(0);
    let reader_seed_id = seed_id.clone();
    let reader_scope = scope.clone();

    let post_snapshot_name = next_id("wal-post-snapshot");
    let post_snapshot_id = OpaqueId::new(&post_snapshot_name)
        .map_err(|error| format!("invalid post-snapshot id: {error:?}"))?;
    let reader_post_id = post_snapshot_id.clone();

    let reader = std::thread::spawn(move || {
        reader_storage
            .with_read_snapshot(|snapshot| {
                let before_visible = snapshot
                    .read_current(&reader_seed_id, std::slice::from_ref(&reader_scope))
                    .map_err(|error| format!("snapshot initial read failed: {error:?}"))?;
                if before_visible.is_none() {
                    return Err("seeded memory missing in initial read snapshot".to_owned());
                }

                // Signal writer that the WAL read mark is pinned.
                acquired_tx
                    .send(())
                    .map_err(|_| "writer exited before snapshot acquisition".to_owned())?;
                // Keep snapshot open while writer commits WAL frames.
                writes_done_rx
                    .recv()
                    .map_err(|_| "writer exited before completing WAL burst".to_owned())?;

                // Snapshot isolation check: writes committed after snapshot
                // acquisition must remain invisible inside the held snapshot.
                let leaked = snapshot
                    .read_current(&reader_post_id, std::slice::from_ref(&reader_scope))
                    .map_err(|error| format!("snapshot isolation read failed: {error:?}"))?;
                if leaked.is_some() {
                    return Err(
                        "post-snapshot write leaked into held read snapshot".to_owned()
                    );
                }
                Ok(())
            })
            .map_err(|error| format!("with_read_snapshot failed: {error:?}"))?
    });

    // Wait until the reader has acquired its production WAL read snapshot.
    if acquired_rx.recv().is_err() {
        let reader_result = reader
            .join()
            .map_err(|_| "long-read snapshot thread panicked".to_owned())?;
        return Err(reader_result.err().unwrap_or_else(|| {
            "long-read snapshot thread exited before acquiring snapshot".to_owned()
        }));
    }

    let wal_before = wal_file_len(database.path());
    let started = Instant::now();

    let write_result: Result<(u64, Duration), String> = (|| {
        write_fixture(&mut writer_store, &post_snapshot_name, &scope)?;
        for idx in 1..NT10_5_WAL_WRITE_BURST {
            let name = next_id(&format!("wal-burst-{idx}"));
            write_fixture(&mut writer_store, &name, &scope)?;
        }
        let wal_during = wal_file_len(database.path());
        let elapsed = started.elapsed();
        Ok((wal_during, elapsed))
    })();

    let (wal_during, elapsed) = match write_result {
        Ok(metrics) => {
            // Release the held read snapshot.
            let _ = writes_done_tx.send(());
            reader
                .join()
                .map_err(|_| "long-read snapshot thread panicked".to_owned())??;
            metrics
        }
        Err(write_err) => {
            // Drop sender so the reader unblocks instead of deadlocking.
            drop(writes_done_tx);
            let _ = reader.join();
            return Err(write_err);
        }
    };

    if wal_during <= wal_before {
        return Err(format!(
            "expected WAL growth under held read snapshot (wal_before={wal_before}, wal_during={wal_during})"
        ));
    }

    // Confirm post-snapshot write is visible once a fresh read begins.
    let post_visible = writer_store
        .read_current(&post_snapshot_id, std::slice::from_ref(&scope))
        .map_err(|error| format!("post-release read failed: {error:?}"))?;
    if post_visible.is_none() {
        return Err("committed post-snapshot write not visible after snapshot release".to_owned());
    }

    black_box(wal_during);
    Ok(elapsed)
}

fn long_read_transaction_wal() -> ScenarioOutcome {
    measure_operation_samples(
        "nt10/long_read_transaction_wal",
        MINIMUM_REPETITIONS * 2,
        long_read_transaction_wal_once,
    )
}

// -----------------------------------------------------------------------------
// NT-10.6 T1 Online Forget Latency
// -----------------------------------------------------------------------------

fn t1_online_forget_latency() -> ScenarioOutcome {
    measure_operation("nt10/t1_online_forget_latency", || {
        let database = TemporaryDatabase::new("t1-forget");
        let scope = benchmark_scope();
        let mut store = database.open_store()?;
        let memory_id = write_fixture(&mut store, &next_id("t1"), &scope)?;

        // Fixture creation and database setup are complete before timing.
        let started = Instant::now();
        store
            .forget_memory(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
            .map_err(|error| format!("T1 Forget failed: {error:?}"))?;

        Ok(started.elapsed())
    })
}

// -----------------------------------------------------------------------------
// NT-10.7 T2 Physical Cleanup Latency (L3 SQLite/WAL/SHM canary purge only)
// -----------------------------------------------------------------------------

fn t2_physical_cleanup_once() -> Result<Duration, String> {
    let database = TemporaryDatabase::new("t2-cleanup");
    let scope = benchmark_scope();
    let memory_name = next_id("t2-canary");
    let canary = format!("CANARY-NT10-7-{memory_name}-9f4e2a");

    let mut storage = database.open_storage()?;
    let memory_id = write_fixture_with_canary(&mut storage, &memory_name, &scope, &canary)?;

    let hits_before = storage
        .canary_hits(canary.as_bytes())
        .map_err(|error| format!("pre-T1 canary_hits failed: {error:?}"))?;
    if hits_before == 0 {
        return Err("seeded canary was not persisted on disk before forget_t1".to_owned());
    }

    storage
        .forget_t1(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
        .map_err(|error| format!("forget_t1 failed before T2 measurement: {error:?}"))?;

    // Measure pure T2 L3 SQLite/WAL/SHM physical reclaim + canary verification.
    let started = Instant::now();
    let outcome = storage
        .forget_t2(&memory_id, canary.as_bytes())
        .map_err(|error| format!("forget_t2 failed: {error:?}"))?;
    let elapsed = started.elapsed();

    if outcome.cleanup_state != "done" {
        return Err(format!(
            "forget_t2 did not reach done state: {outcome:?}"
        ));
    }
    if outcome.canary_hits != 0 {
        return Err(format!(
            "forget_t2 reported non-zero L3 canary hits: {outcome:?}"
        ));
    }

    // Independent post-check across main DB, -wal, and -shm sidecars.
    let hits_after = storage
        .canary_hits(canary.as_bytes())
        .map_err(|error| format!("post-T2 canary_hits failed: {error:?}"))?;
    if hits_after != 0 {
        return Err(format!(
            "L3 SQLite/WAL/SHM canary residue remained after forget_t2: hits={hits_after}"
        ));
    }

    black_box(outcome);
    Ok(elapsed)
}

fn t2_physical_cleanup_latency() -> ScenarioOutcome {
    measure_operation_samples(
        "nt10/t2_physical_cleanup_latency",
        MINIMUM_REPETITIONS * 2,
        t2_physical_cleanup_once,
    )
}

// -----------------------------------------------------------------------------
// NT-10.8 Power-loss / Crash Recovery (controlled child-process SIGKILL)
// -----------------------------------------------------------------------------

fn run_crash_child(db_path: &str) -> ! {
    let scope = benchmark_scope();
    let mut storage = match SqliteMemoryStorage::open(db_path) {
        Ok(storage) => storage,
        Err(error) => {
            eprintln!("crash child failed to open SQLite DB: {error:?}");
            std::process::exit(11);
        }
    };

    let mem_id = OpaqueId::new(CRASH_MEMORY_ID).expect("valid crash memory id");
    let memory = Memory::from_parts_unchecked(
        mem_id.clone(),
        "fact".to_owned(),
        vec![scope.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".to_owned(),
        "normal".to_owned(),
        FIXED_TIMESTAMP.to_owned(),
        FIXED_TIMESTAMP.to_owned(),
    );

    if let Err(error) = storage.create_memory(memory, std::slice::from_ref(&scope)) {
        eprintln!("crash child create_memory failed: {error:?}");
        std::process::exit(12);
    }

    let mut previous_version: Option<OpaqueId> = None;
    for version_number in 1..=3u64 {
        let vid = OpaqueId::new(format!("crash-v{version_number}")).expect("valid version id");
        let version = MemoryVersion {
            memory_version_id: vid.clone(),
            memory_id: mem_id.clone(),
            version_number,
            parent_version_id: previous_version.clone(),
            created_at: FIXED_TIMESTAMP.to_owned(),
            author_kind: "benchmark-crash-child".to_owned(),
            change_reason: format!("committed-v{version_number}"),
            claims: Vec::new(),
            entity_refs: Vec::new(),
            relation_refs: Vec::new(),
            source_refs: Vec::new(),
            provenance_refs: Vec::new(),
            content_digest: FIXED_DIGEST.to_owned(),
            schema_version: "1".to_owned(),
        };

        if let Err(error) = storage.commit_version(
            CommitRequest {
                memory_id: mem_id.clone(),
                expected_current_version: previous_version.clone(),
                new_version: version,
                idempotency_key: format!("crash-commit-{version_number}"),
                request_digest: FIXED_DIGEST.to_owned(),
            },
            std::slice::from_ref(&scope),
        ) {
            eprintln!("crash child commit_version {version_number} failed: {error:?}");
            std::process::exit(13);
        }
        previous_version = Some(vid);
    }

    // Open an uncommitted production ActiveWriteTx and stage a dirty WAL write.
    let mut tx = match storage.begin_write() {
        Ok(tx) => tx,
        Err(error) => {
            eprintln!("crash child begin_write failed: {error:?}");
            std::process::exit(14);
        }
    };

    if let Err(error) = upsert_fts5_entry_in_tx(
        &mut tx,
        &SqliteDAuthority,
        CRASH_MEMORY_ID,
        "crash-v4-uncommitted",
        CRASH_UNCOMMITTED_TOKEN,
        std::slice::from_ref(&scope),
    ) {
        eprintln!("crash child uncommitted upsert_fts5_entry_in_tx failed: {error:?}");
        std::process::exit(15);
    }

    // Notify parent that committed sequences 1..=3 are durable and an
    // uncommitted ActiveWriteTx is held open for abrupt SIGKILL termination.
    let mut stdout = std::io::stdout();
    let _ = writeln!(stdout, "{CRASH_READY_SIGNAL}");
    let _ = stdout.flush();

    // Hold the uncommitted transaction open until the parent sends SIGKILL.
    // Bounded sleep prevents orphan processes if the parent terminates unexpectedly.
    std::thread::sleep(Duration::from_secs(10));
    drop(tx);
    std::process::exit(16);
}

// Guard that guarantees a spawned crash child process is killed and reaped even
// when an early pipe read or readiness error returns before explicit teardown.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn crash_recovery_once() -> Result<Duration, String> {
    let database = TemporaryDatabase::new("crash-recovery");
    let exe = std::env::current_exe()
        .map_err(|error| format!("failed to locate current benchmark executable: {error}"))?;

    let mut child_guard = ChildGuard::new(
        Command::new(exe)
            .env(CRASH_HELPER_ENV, database.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("failed to spawn crash child: {error}"))?,
    );

    let child_stdout = child_guard
        .as_mut()
        .and_then(|child| child.stdout.take())
        .ok_or_else(|| "crash child stdout pipe unavailable".to_owned())?;
    let mut reader = BufReader::new(child_stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .map_err(|error| format!("failed reading crash child readiness signal: {error}"))?;

    if ready_line.trim() != CRASH_READY_SIGNAL {
        let mut child = child_guard
            .take()
            .ok_or_else(|| "crash child handle missing".to_owned())?;
        let _ = child.kill();
        let output = child.wait_with_output().ok();
        let stderr = output
            .as_ref()
            .map(|out| String::from_utf8_lossy(&out.stderr).into_owned())
            .unwrap_or_default();
        return Err(format!(
            "crash child did not emit readiness signal (got {:?}, stderr={stderr})",
            ready_line.trim()
        ));
    }

    // Abrupt OS-level process kill (SIGKILL on Unix / TerminateProcess on Windows)
    // while an uncommitted ActiveWriteTx is open on the SQLite WAL.
    let mut child = child_guard
        .take()
        .ok_or_else(|| "crash child handle missing".to_owned())?;
    child
        .kill()
        .map_err(|error| format!("failed to kill crash child: {error}"))?;
    let _ = child.wait();

    // Measure SQLite WAL recovery + production reconcile_recovery.
    let started = Instant::now();
    let mut recovered = database.open_storage()?;
    let report = recovered
        .reconcile_recovery(&[1, 2, 3], RecoveryProfile::strict_local())
        .map_err(|error| format!("reconcile_recovery failed after crash: {error:?}"))?;
    let elapsed = started.elapsed();

    if !report.integrity_ok || !report.profile_satisfied {
        return Err(format!(
            "crash recovery failed integrity/profile checks: {report:?}"
        ));
    }
    if report.has_commit_log_gap || !report.lost_committed_sequences.is_empty() {
        return Err(format!(
            "crash recovery detected commit_log loss or gap: {report:?}"
        ));
    }
    if report.recovered_sequences != vec![1, 2, 3] || report.unresolved_prepared_count != 0 {
        return Err(format!(
            "unexpected crash recovery sequences or prepared state: {report:?}"
        ));
    }

    // Verify the interrupted uncommitted WAL write was rolled back cleanly.
    let leaked_uncommitted = recovered
        .fts5_indexed_match_count(CRASH_UNCOMMITTED_TOKEN)
        .map_err(|error| format!("post-crash FTS5 verification failed: {error:?}"))?;
    if leaked_uncommitted != 0 {
        return Err(format!(
            "uncommitted write survived SIGKILL crash: matches={leaked_uncommitted}"
        ));
    }

    let scope = benchmark_scope();
    let mem_id =
        OpaqueId::new(CRASH_MEMORY_ID).map_err(|error| format!("invalid crash id: {error:?}"))?;
    let current = recovered
        .read_current(&mem_id, std::slice::from_ref(&scope))
        .map_err(|error| format!("post-crash read_current failed: {error:?}"))?;
    match current {
        Some(version) if version.version_number == 3 => {}
        other => {
            return Err(format!(
                "expected durable version 3 after crash recovery, got {other:?}"
            ));
        }
    }

    black_box(report);
    Ok(elapsed)
}

fn crash_recovery() -> ScenarioOutcome {
    measure_operation_samples(
        "nt10/crash_recovery",
        MINIMUM_REPETITIONS,
        crash_recovery_once,
    )
}

// -----------------------------------------------------------------------------
// NT-10.9 Idempotent Retry
// -----------------------------------------------------------------------------

fn idempotent_retry() -> ScenarioOutcome {
    measure("nt10/idempotent_retry", || {
        let database = TemporaryDatabase::new("idempotent-retry");
        let scope = benchmark_scope();

        let mut store = database.open_store()?;

        let memory_id = write_fixture(&mut store, &next_id("idempotent"), &scope)?;

        let first = store
            .forget_memory(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
            .map_err(|error| format!("first Forget failed: {error:?}"))?;

        let second = store
            .forget_memory(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
            .map_err(|error| format!("retry Forget failed: {error:?}"))?;

        if first != second {
            return Err(format!(
                "idempotent Forget returned different sequences: {first} vs {second}"
            ));
        }

        Ok(())
    })
}

// -----------------------------------------------------------------------------
// OD-03 CachePolicy::Balanced Significance Comparison (N = SIGNIFICANCE_SAMPLE_COUNT)
// -----------------------------------------------------------------------------

fn sample_turns_for_od03() -> Vec<ConversationTurn> {
    (0..12usize)
        .map(|index| {
            ConversationTurn::new(
                UserMessage::new(format!("OD-03 calibration user turn {index}")),
                AssistantMessage::new(vec![AssistantSegment::Text(format!(
                    "OD-03 calibration assistant reply {index}"
                ))]),
            )
        })
        .collect()
}

fn bench_od03_cache_policy_significance(c: &mut Criterion) {
    report_environment_once();

    let turns = sample_turns_for_od03();
    let limits = RotationLimits { max_turns: 6 };

    let balanced_samples = collect_significance_samples(|| {
        let outcome = apply_cache_policy_turns(CachePolicy::Balanced, turns.clone(), &limits);
        if outcome.policy != CachePolicy::Balanced
            || outcome.action != ConversationLayoutAction::PrefixPreservingWindow
        {
            return Err(format!(
                "unexpected Balanced cache policy outcome: {outcome:?}"
            ));
        }
        black_box(outcome);
        Ok(())
    })
    .unwrap_or_else(|error| {
        eprintln!("OD-03 Balanced significance sampling failed: {error}");
        std::process::exit(1);
    });

    let high_cache_samples = collect_significance_samples(|| {
        let outcome = apply_cache_policy_turns(CachePolicy::HighCache, turns.clone(), &limits);
        if outcome.policy != CachePolicy::HighCache
            || outcome.action != ConversationLayoutAction::TailRotationOnly
        {
            return Err(format!(
                "unexpected HighCache policy outcome: {outcome:?}"
            ));
        }
        black_box(outcome);
        Ok(())
    })
    .unwrap_or_else(|error| {
        eprintln!("OD-03 HighCache significance sampling failed: {error}");
        std::process::exit(1);
    });

    let report = analyze_significance(
        &balanced_samples,
        &high_cache_samples,
        SIGNIFICANCE_SAMPLE_COUNT,
    )
    .unwrap_or_else(|error| {
        eprintln!("OD-03 significance analysis failed: {error}");
        std::process::exit(1);
    });

    if !report.meets_significance_sample_count {
        eprintln!(
            "OD-03 significance analysis did not meet SIGNIFICANCE_SAMPLE_COUNT={SIGNIFICANCE_SAMPLE_COUNT}: {report:#?}"
        );
        std::process::exit(1);
    }

    eprintln!(
        "od03/cache_policy_significance (N={SIGNIFICANCE_SAMPLE_COUNT}): \
         balanced_mean={:.1}ns CI95=[{:.1}, {:.1}]ns, \
         high_cache_mean={:.1}ns CI95=[{:.1}, {:.1}]ns, \
         cohens_d={:.4} ({:?}), delta={:+.2}%, distinct_95={}",
        report.baseline.mean_ns,
        report.baseline.ci_95_lower_ns,
        report.baseline.ci_95_upper_ns,
        report.candidate.mean_ns,
        report.candidate.ci_95_lower_ns,
        report.candidate.ci_95_upper_ns,
        report.effect_size.cohens_d,
        report.effect_size.magnitude,
        report.effect_size.relative_delta_pct,
        report.statistically_distinct_95,
    );

    c.bench_function("od03/cache_policy_balanced", |b| {
        b.iter(|| {
            let outcome =
                apply_cache_policy_turns(CachePolicy::Balanced, turns.clone(), &limits);
            black_box(outcome)
        })
    });
}

// -----------------------------------------------------------------------------
// Additional FTS5 strict-consistency measurement
// -----------------------------------------------------------------------------

#[allow(dead_code)]
fn strict_fts5_search_smoke() -> Result<(), String> {
    let database = TemporaryDatabase::new("fts5-strict");
    let scope = benchmark_scope();

    let mut store = database.open_store()?;

    let memory_id = write_fixture(&mut store, &next_id("fts5"), &scope)?;

    let mut storage = store.into_storage();

    storage
        .upsert_fts5_entry(
            memory_id.as_str(),
            &format!("version-{}", memory_id.as_str()),
            "offline calibration search document",
            std::slice::from_ref(&scope),
        )
        .map_err(|error| format!("FTS5 indexing failed: {error:?}"))?;

    let request = Fts5SearchRequest {
        partition_id: "benchmark-partition".to_owned(),
        query: "calibration".to_owned(),
        limit: 10,
        consistency: Fts5ConsistencyMode::Strict,
    };

    let result = storage.search_fts5(&request, std::slice::from_ref(&scope));

    match result {
        Ok(_) => Ok(()),
        Err(error) => Err(format!(
            "strict search did not admit the unwatermarked index: {error:?}"
        )),
    }
}

// -----------------------------------------------------------------------------
// Criterion groups with fail-closed stability gate
// -----------------------------------------------------------------------------

fn bench_scenario(
    c: &mut Criterion,
    benchmark_name: &'static str,
    scenario: fn() -> ScenarioOutcome,
) {
    report_environment_once();

    match scenario() {
        ScenarioOutcome::Measured { latency, .. } => {
            if let Some(ci) = &latency.ci_95 {
                eprintln!(
                    "{benchmark_name} pre-check: samples={}, p50={:?}, p95={:?}, p99={:?}, mean={:.1}us, CI95=[{:.1}, {:.1}]us, in_scenario_stability={:?}",
                    latency.sample_count,
                    latency.p50,
                    latency.p95,
                    latency.p99,
                    ci.mean_ns / 1_000.0,
                    ci.ci_95_lower_ns / 1_000.0,
                    ci.ci_95_upper_ns / 1_000.0,
                    latency.stability,
                );
            }

            let run_samples: RefCell<Vec<Duration>> = RefCell::new(Vec::new());

            c.bench_function(benchmark_name, |b| {
                b.iter_custom(|iterations| {
                    let mut elapsed = Duration::ZERO;
                    let mut batch_samples = Vec::new();

                    for _ in 0..iterations {
                        match scenario() {
                            ScenarioOutcome::Measured { latency, .. } => {
                                let sample = black_box(latency.total);
                                elapsed += sample;
                                batch_samples.push(sample);
                                run_samples.borrow_mut().push(sample);
                            }
                            ScenarioOutcome::Failed { reason, .. } => {
                                eprintln!(
                                    "{benchmark_name} failed during Criterion measurement; terminating with exit status 1: {reason}"
                                );
                                std::process::exit(1);
                            }
                            ScenarioOutcome::Unsupported { reason, .. } => {
                                eprintln!(
                                    "{benchmark_name} became unsupported during Criterion measurement; terminating with exit status 1: {reason}"
                                );
                                std::process::exit(1);
                            }
                        }
                    }

                    if batch_samples.len() >= MINIMUM_REPETITIONS {
                        let batch_verdict = assess_stability(&batch_samples);
                        if let Err(error) = enforce_not_unstable(benchmark_name, &batch_verdict) {
                            eprintln!("{error}");
                            std::process::exit(1);
                        }
                    }

                    elapsed
                })
            });

            let all_samples = run_samples.into_inner();
            let verdict: StabilityVerdict = assess_stability(&all_samples);
            let ci_95 = summarize_confidence_interval(&all_samples);
            eprintln!(
                "{benchmark_name}: stability={verdict:?}, samples={}, ci_95={ci_95:?}",
                all_samples.len()
            );

            // Fail closed on StabilityVerdict::Unstable. When the full Criterion
            // measurement loop collected at least MINIMUM_REPETITIONS samples,
            // enforce the full stability gate; in single-iteration `--test` mode
            // only `Unstable` is rejected so smoke tests can complete.
            let gate_result = if all_samples.len() >= MINIMUM_REPETITIONS {
                enforce_stability(benchmark_name, &verdict)
            } else {
                enforce_not_unstable(benchmark_name, &verdict)
            };

            if let Err(error) = gate_result {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        ScenarioOutcome::Failed { reason, .. } => {
            eprintln!(
                "{benchmark_name} failed before Criterion measurement; terminating with exit status 1: {reason}"
            );
            std::process::exit(1);
        }
        ScenarioOutcome::Unsupported { reason, .. } => {
            eprintln!(
                "SKIPPED {benchmark_name}: unsupported before Criterion measurement: {reason}"
            );
        }
    }
}

fn bench_concurrent_forget_read(c: &mut Criterion) {
    bench_scenario(c, "nt10/concurrent_forget_read", concurrent_forget_read);
}

fn bench_concurrent_forget_index(c: &mut Criterion) {
    bench_scenario(c, "nt10/concurrent_forget_index", concurrent_forget_index);
}

fn bench_multi_tenant_scan(c: &mut Criterion) {
    bench_scenario(c, "nt10/multi_tenant_scan", multi_tenant_scan);
}

fn bench_oversized_scope(c: &mut Criterion) {
    bench_scenario(c, "nt10/oversized_scope", oversized_scope);
}

fn bench_long_read_transaction_wal(c: &mut Criterion) {
    bench_scenario(
        c,
        "nt10/long_read_transaction_wal",
        long_read_transaction_wal,
    );
}

fn bench_t1_online_forget(c: &mut Criterion) {
    bench_scenario(c, "nt10/t1_online_forget_latency", t1_online_forget_latency);
}

fn bench_t2_physical_cleanup(c: &mut Criterion) {
    bench_scenario(
        c,
        "nt10/t2_physical_cleanup_latency",
        t2_physical_cleanup_latency,
    );
}

fn bench_crash_recovery(c: &mut Criterion) {
    bench_scenario(c, "nt10/crash_recovery", crash_recovery);
}

fn bench_idempotent_retry(c: &mut Criterion) {
    bench_scenario(c, "nt10/idempotent_retry", idempotent_retry);
}

criterion_group!(
    nt10_concurrency,
    bench_concurrent_forget_read,
    bench_concurrent_forget_index,
    bench_multi_tenant_scan,
    bench_oversized_scope,
    bench_long_read_transaction_wal,
    bench_t1_online_forget,
    bench_t2_physical_cleanup,
    bench_crash_recovery,
    bench_idempotent_retry,
    bench_od03_cache_policy_significance,
);

fn main() {
    if let Ok(crash_db_path) = std::env::var(CRASH_HELPER_ENV) {
        run_crash_child(&crash_db_path);
    }

    nt10_concurrency();
    Criterion::default().configure_from_args().final_summary();
}
