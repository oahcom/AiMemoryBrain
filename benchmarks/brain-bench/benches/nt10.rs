//! NT-10 offline concurrency and calibration benchmark.
//!
//! This benchmark intentionally distinguishes:
//! - measurable behavior;
//! - behavior that can only be approximated;
//! - behavior that cannot be expressed through the current public APIs.
//!
//! Unsupported scenarios are not reported as successful measurements.

use criterion::{black_box, criterion_group, criterion_main, Criterion};

use memory_domain::OpaqueId;
use memory_storage::StorageError;
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};

mod calibration;

use calibration::{
    assess_stability, benchmark_scope, capture, measure, measure_operation, next_id,
    scope_for_tenant, tenant_scopes, write_fixture, EnvironmentFingerprint, ScenarioOutcome,
    StabilityVerdict, TemporaryDatabase, CONCURRENT_READ_COUNT, FIXED_DIGEST, HUGE_SCOPE_COUNT,
    TENANT_COUNT,
};

use std::time::Duration;

use std::sync::Once;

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

        // Each worker owns independent copies because both closures are `move`
        // closures and both operations need the same logical ID and scope.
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

        // A read after Forget has completed must not resurrect the revision.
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

fn brain_bench_barrier() -> std::sync::Arc<std::sync::Barrier> {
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

        // Forget and FTS5 indexing use independent SQLite connections and
        // rendezvous immediately before their operations begin.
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

        // Regardless of which worker won the race, indexing after Forget
        // has completed must be rejected.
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

fn long_read_transaction_wal() -> ScenarioOutcome {
    // SqliteMemoryStorage exposes neither a read transaction handle nor
    // its private Connection.
    //
    // The benchmark cannot retain a production read transaction while
    // concurrently writing and measuring WAL growth through the current
    // public storage API.
    //
    // Adding an independent raw SQLite connection would measure a separate
    // transaction path, not the production MemoryStore read path.
    //
    // Missing API:
    // - public read transaction / snapshot handle;
    // - observable WAL size or checkpoint metrics.
    //
    // SqliteUnitOfWork::ActiveWriteTx is a write transaction handle and does
    // not supply the missing production read snapshot API.
    //
    // Do not substitute an unrelated raw SQLite transaction.

    ScenarioOutcome::unsupported(
        "nt10/long_read_transaction_wal",
        "SqliteMemoryStorage does not expose a read transaction handle, connection accessor, or WAL/checkpoint metrics",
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
        let started = std::time::Instant::now();
        store
            .forget_memory(&memory_id, FIXED_DIGEST, std::slice::from_ref(&scope))
            .map_err(|error| format!("T1 Forget failed: {error:?}"))?;

        Ok(started.elapsed())
    })
}

// -----------------------------------------------------------------------------
// NT-10.7 T2 Physical Cleanup Latency
// -----------------------------------------------------------------------------

fn t2_physical_cleanup_latency() -> ScenarioOutcome {
    // The current public API implements logical Forget visibility and
    // index erasure/reindex operations.
    //
    // It does not expose:
    // - a physical deletion job;
    // - a cleanup completion receipt;
    // - a physical reclamation watermark;
    // - a supported VACUUM scheduling interface.
    //
    // Measuring file deletion in TemporaryDatabase::drop would measure
    // benchmark fixture teardown, not production T2 cleanup.

    ScenarioOutcome::unsupported(
        "nt10/t2_physical_cleanup_latency",
        "No production physical-cleanup job, completion receipt, or reclamation watermark is exposed",
    )
}

// -----------------------------------------------------------------------------
// NT-10.8 Power-loss / Crash Recovery
// -----------------------------------------------------------------------------

fn crash_recovery() -> ScenarioOutcome {
    // RecoveryProfile / RecoveryReport / reconcile_recovery exist,
    // but the public API digest does not provide a crash-injection
    // harness or a way to interrupt an in-flight production transaction.
    //
    // Reopening a normally closed SQLite database is not a crash-recovery
    // experiment and must not be reported as one.
    //
    // Missing API:
    // - controlled crash / abrupt process termination injection;
    // - recovery fixture with an interrupted transaction;
    // - durable recovery evidence for the interrupted operation.

    ScenarioOutcome::unsupported(
        "nt10/crash_recovery",
        "No supported crash-injection harness or interrupted-transaction recovery fixture is available",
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

    // Strict search requires an initialized, current watermark.
    // No fabricated watermark is supplied here.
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
// Criterion groups
// -----------------------------------------------------------------------------

fn bench_scenario(
    c: &mut Criterion,
    benchmark_name: &'static str,
    scenario: fn() -> ScenarioOutcome,
) {
    report_environment_once();

    match scenario() {
        ScenarioOutcome::Measured { .. } => {
            c.bench_function(benchmark_name, |b| {
                b.iter_custom(|iterations| {
                    let mut elapsed = Duration::ZERO;
                    let mut samples = Vec::new();

                    for _ in 0..iterations {
                        match scenario() {
                            ScenarioOutcome::Measured { latency, .. } => {
                                let sample = black_box(latency.total);
                                elapsed += sample;
                                samples.push(sample);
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

                    let verdict: StabilityVerdict = assess_stability(&samples);
                    eprintln!(
                        "{benchmark_name}: stability={verdict:?}, samples={}",
                        samples.len()
                    );

                    elapsed
                })
            });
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
);

criterion_main!(nt10_concurrency);
