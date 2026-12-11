//! `RT-03` concurrency benchmarks: Forget x Read, multi-tenant isolation, and
//! writer latency under a long reader in WAL mode.
//!
//! Each iteration asserts the invariant it is named after; a violated invariant
//! panics, and criterion exits non-zero. `--quick` keeps the sampling short.
//!
//! Scope note: the public `MemoryStorage` port exposes no holdable read
//! transaction, so `wal_long_reader` measures "writer still commits while a
//! reader is looping" rather than a pinned read snapshot. It is a latency bound
//! and isolation check, not proof of long-reader snapshot behaviour.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FIXED_TIMESTAMP: &str = "2026-12-02T00:00:00Z";
const FIXED_DIGEST: &str =
    "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

const READER_COUNT: usize = 3;
const READ_ROUNDS: usize = 16;
const TENANT_WRITE_COUNT: usize = 8;
const WAL_READ_ROUNDS: usize = 64;
const WAL_WRITE_COUNT: usize = 8;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn next_id(prefix: &str) -> String {
    format!("{prefix}-{}", NEXT_ID.fetch_add(1, Ordering::Relaxed))
}

fn database_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();

    std::env::temp_dir().join(format!(
        "aimb-concurrency-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn cleanup(path: &Path) {
    let _ = fs::remove_file(path);

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(PathBuf::from(sidecar));
    }
}

fn make_scope(name: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(name).expect("valid scope id"),
        scope_kind: ScopeKind::Project,
        namespace_key: name.to_owned(),
    }
}

fn open_store(path: &Path) -> MemoryStore<SqliteMemoryStorage> {
    MemoryStore::new(SqliteMemoryStorage::open(path).expect("open independent connection"))
}

fn write_fixture(
    store: &mut MemoryStore<SqliteMemoryStorage>,
    memory_name: &str,
    scope: &ScopeRef,
) -> OpaqueId {
    let memory_id = OpaqueId::new(memory_name).expect("valid memory id");
    let version_id = OpaqueId::new(format!("{memory_name}-v1")).expect("valid version id");

    let memory = Memory {
        memory_id: memory_id.clone(),
        memory_kind: "fact".into(),
        scope_refs: vec![scope.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".into(),
        sensitivity: "normal".into(),
        created_at: FIXED_TIMESTAMP.into(),
        updated_at: FIXED_TIMESTAMP.into(),
    };

    store
        .create_memory(memory, std::slice::from_ref(scope))
        .expect("create memory");

    let revision = MemoryVersion {
        memory_version_id: version_id,
        memory_id: memory_id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: FIXED_TIMESTAMP.into(),
        author_kind: "concurrency-benchmark".into(),
        change_reason: "initial".into(),
        claims: Vec::new(),
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: Vec::new(),
        provenance_refs: Vec::new(),
        content_digest: FIXED_DIGEST.into(),
        schema_version: "1".into(),
    };

    store
        .write_revision(
            RevisionWrite {
                memory_id: memory_id.clone(),
                expected_current_version: None,
                revision,
                idempotency_key: format!("initial-{memory_name}"),
                request_digest: FIXED_DIGEST.into(),
            },
            std::slice::from_ref(scope),
        )
        .expect("commit initial revision");

    memory_id
}

/// A read either observes the whole committed version or nothing at all.
fn assert_complete_or_absent(result: Option<MemoryVersion>, expected_memory_id: &OpaqueId) {
    if let Some(version) = result {
        assert_eq!(
            &version.memory_id, expected_memory_id,
            "reader must not observe a different memory"
        );
        assert_eq!(
            version.version_number, 1,
            "reader must observe a complete committed version"
        );
        assert_eq!(
            version.content_digest, FIXED_DIGEST,
            "reader must not observe partially written content"
        );
    }
}

fn concurrent_forget_vs_read(c: &mut Criterion) {
    let mut group = c.benchmark_group("concurrent_forget_vs_read");

    for readers in [1usize, READER_COUNT] {
        group.bench_function(format!("readers_{readers}"), |b| {
            b.iter(|| {
                let path = database_path("forget-read");
                let scope = make_scope("forget-read-scope");

                let memory_id = {
                    let mut setup = open_store(&path);
                    write_fixture(&mut setup, &next_id("forget-target"), &scope)
                };

                let barrier = Arc::new(Barrier::new(readers + 1));
                let mut handles = Vec::new();

                for _ in 0..readers {
                    let path = path.clone();
                    let scope = scope.clone();
                    let memory_id = memory_id.clone();
                    let barrier = Arc::clone(&barrier);

                    handles.push(thread::spawn(move || {
                        let reader = open_store(&path);
                        barrier.wait();

                        for _ in 0..READ_ROUNDS {
                            let result = reader
                                .read_current(black_box(&memory_id), std::slice::from_ref(&scope))
                                .expect("read current");

                            assert_complete_or_absent(result, &memory_id);
                        }
                    }));
                }

                let writer_path = path.clone();
                let writer_scope = scope.clone();
                let writer_memory = memory_id.clone();
                let writer_barrier = Arc::clone(&barrier);

                let writer = thread::spawn(move || {
                    let mut store = open_store(&writer_path);
                    writer_barrier.wait();

                    store
                        .forget_memory(
                            &writer_memory,
                            FIXED_DIGEST,
                            std::slice::from_ref(&writer_scope),
                        )
                        .expect("forget memory");
                });

                for handle in handles {
                    handle.join().expect("reader thread must succeed");
                }
                writer.join().expect("forget writer must succeed");

                let reader = open_store(&path);
                let final_read = reader
                    .read_current(&memory_id, std::slice::from_ref(&scope))
                    .expect("final read");

                assert!(
                    final_read.is_none(),
                    "a forgotten memory must be invisible after commit"
                );

                black_box(final_read);
                drop(reader);
                cleanup(&path);
            });
        });
    }

    group.finish();
}

fn multi_tenant_isolation(c: &mut Criterion) {
    let mut group = c.benchmark_group("multi_tenant_isolation");

    group.bench_function("tenant_b_write_pressure", |b| {
        b.iter(|| {
            let path = database_path("tenant-isolation");
            let tenant_a = make_scope("tenant-a");
            let tenant_b = make_scope("tenant-b");

            let (a_memory, b_memory) = {
                let mut setup = open_store(&path);
                let a = write_fixture(&mut setup, &next_id("tenant-a-memory"), &tenant_a);
                let b = write_fixture(&mut setup, &next_id("tenant-b-memory"), &tenant_b);
                (a, b)
            };

            let barrier = Arc::new(Barrier::new(2));

            let reader_path = path.clone();
            let reader_scope = tenant_a.clone();
            let reader_a = a_memory.clone();
            let reader_b = b_memory.clone();
            let reader_barrier = Arc::clone(&barrier);

            let reader = thread::spawn(move || {
                let store = open_store(&reader_path);
                reader_barrier.wait();

                for _ in 0..READ_ROUNDS {
                    let own = store
                        .read_current(&reader_a, std::slice::from_ref(&reader_scope))
                        .expect("read tenant A");

                    assert!(
                        own.is_some(),
                        "tenant A must keep visibility of its own memory"
                    );

                    let foreign = store
                        .read_current(&reader_b, std::slice::from_ref(&reader_scope))
                        .expect("cross-tenant read");

                    assert!(
                        foreign.is_none(),
                        "tenant A must never observe tenant B memory"
                    );
                }
            });

            let writer_path = path.clone();
            let writer_scope = tenant_b.clone();
            let writer_barrier = Arc::clone(&barrier);

            let writer = thread::spawn(move || {
                let mut store = open_store(&writer_path);
                writer_barrier.wait();

                for _ in 0..TENANT_WRITE_COUNT {
                    write_fixture(&mut store, &next_id("tenant-b-pressure"), &writer_scope);
                }
            });

            reader.join().expect("tenant A reader");
            writer.join().expect("tenant B writer");

            cleanup(&path);
        });
    });

    group.finish();
}

fn wal_long_reader(c: &mut Criterion) {
    let mut group = c.benchmark_group("wal_long_reader");

    group.bench_function("continuous_reader_write_latency", |b| {
        b.iter(|| {
            let path = database_path("wal-reader");
            let reader_scope = make_scope("wal-reader-scope");
            let writer_scope = make_scope("wal-writer-scope");

            let reader_memory = {
                let mut setup = open_store(&path);
                write_fixture(&mut setup, &next_id("wal-reader-memory"), &reader_scope)
            };

            let barrier = Arc::new(Barrier::new(2));

            let reader_path = path.clone();
            let reader_memory_id = reader_memory.clone();
            let reader_scope_thread = reader_scope.clone();
            let reader_barrier = Arc::clone(&barrier);

            let reader = thread::spawn(move || {
                let store = open_store(&reader_path);
                reader_barrier.wait();

                for _ in 0..WAL_READ_ROUNDS {
                    let result = store
                        .read_current(
                            &reader_memory_id,
                            std::slice::from_ref(&reader_scope_thread),
                        )
                        .expect("WAL concurrent read");

                    assert!(
                        result.is_some(),
                        "an unrelated writer must not hide the reader's memory"
                    );
                    assert_complete_or_absent(result, &reader_memory_id);
                }
            });

            let writer_path = path.clone();
            let writer_scope_thread = writer_scope.clone();
            let writer_barrier = Arc::clone(&barrier);

            let writer = thread::spawn(move || {
                let mut store = open_store(&writer_path);
                writer_barrier.wait();

                let started = Instant::now();

                for _ in 0..WAL_WRITE_COUNT {
                    write_fixture(
                        &mut store,
                        &next_id("wal-writer-memory"),
                        &writer_scope_thread,
                    );
                }

                let elapsed = started.elapsed();
                assert!(
                    elapsed < Duration::from_secs(5),
                    "writer exceeded the configured 5s busy timeout: {elapsed:?}"
                );

                elapsed
            });

            reader.join().expect("long-running reader");
            let write_latency = writer.join().expect("writer must commit");

            black_box(write_latency);
            cleanup(&path);
        });
    });

    group.finish();
}

criterion_group!(
    concurrency_benchmarks,
    concurrent_forget_vs_read,
    multi_tenant_isolation,
    wal_long_reader
);
criterion_main!(concurrency_benchmarks);
