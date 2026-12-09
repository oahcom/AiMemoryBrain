use bmcp_server::handle_request_body;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use memory_compiler::{AcceptedEvent, Identity, IngestionStage};
use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const FIXED_TIMESTAMP: &str = "2026-12-01T00:00:00Z";
const FIXED_DIGEST: &str =
    "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn next_id(prefix: &str) -> String {
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{sequence}")
}

fn database_path(label: &str) -> PathBuf {
    let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "aimb-benchmark-{label}-{}-{sequence}.sqlite",
        std::process::id()
    ))
}

fn remove_database(path: &Path) {
    let _ = fs::remove_file(path);

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(PathBuf::from(sidecar));
    }
}

fn open_store(label: &str) -> (PathBuf, MemoryStore<SqliteMemoryStorage>) {
    let path = database_path(label);
    let storage = SqliteMemoryStorage::open(&path).expect("open benchmark SQLite storage");
    (path, MemoryStore::new(storage))
}

fn benchmark_scope() -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new("benchmark-user").expect("valid scope id"),
        scope_kind: ScopeKind::User,
        namespace_key: "benchmark-user".to_owned(),
    }
}

fn write_fixture(
    store: &mut MemoryStore<SqliteMemoryStorage>,
    memory_id: &str,
    scope: &ScopeRef,
) -> OpaqueId {
    let id = OpaqueId::new(memory_id).expect("valid memory id");
    let version_id = OpaqueId::new(format!("version-{memory_id}")).expect("valid version id");

    let memory = Memory {
        memory_id: id.clone(),
        memory_kind: "fact".to_owned(),
        scope_refs: vec![scope.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".to_owned(),
        sensitivity: "normal".to_owned(),
        created_at: FIXED_TIMESTAMP.to_owned(),
        updated_at: FIXED_TIMESTAMP.to_owned(),
    };

    let revision = MemoryVersion {
        memory_version_id: version_id,
        memory_id: id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: FIXED_TIMESTAMP.to_owned(),
        author_kind: "benchmark".to_owned(),
        change_reason: "initial".to_owned(),
        claims: Vec::new(),
        entity_refs: Vec::new(),
        relation_refs: Vec::new(),
        source_refs: Vec::new(),
        provenance_refs: Vec::new(),
        content_digest: FIXED_DIGEST.to_owned(),
        schema_version: "1".to_owned(),
    };

    store
        .create_memory(memory, std::slice::from_ref(scope))
        .expect("create benchmark memory");

    store
        .write_revision(
            RevisionWrite {
                memory_id: id.clone(),
                expected_current_version: None,
                revision,
                idempotency_key: format!("revision-{memory_id}"),
                request_digest: FIXED_DIGEST.to_owned(),
            },
            std::slice::from_ref(scope),
        )
        .expect("write benchmark revision");

    id
}

fn bench_memory_store_write(c: &mut Criterion) {
    let (path, mut store) = open_store("write");
    let scope = benchmark_scope();

    c.bench_function("memory_store/create_memory_and_write_revision", |b| {
        b.iter(|| {
            let memory_id = next_id("write");
            black_box(write_fixture(&mut store, &memory_id, &scope));
        });
    });

    drop(store);
    remove_database(&path);
}

fn bench_memory_store_read_current(c: &mut Criterion) {
    let (path, mut store) = open_store("read-current");
    let scope = benchmark_scope();
    let memory_id = next_id("read-current");
    let id = write_fixture(&mut store, &memory_id, &scope);

    c.bench_function("memory_store/read_current", |b| {
        b.iter(|| {
            let _ = black_box(
                store.read_current(black_box(&id), black_box(std::slice::from_ref(&scope))),
            );
        });
    });

    drop(store);
    remove_database(&path);
}

fn bench_memory_store_read_memory(c: &mut Criterion) {
    let (path, mut store) = open_store("read-memory");
    let scope = benchmark_scope();
    let memory_id = next_id("read-memory");
    let id = write_fixture(&mut store, &memory_id, &scope);

    c.bench_function("memory_store/read_memory", |b| {
        b.iter(|| {
            let _ = black_box(
                store.read_memory(black_box(&id), black_box(std::slice::from_ref(&scope))),
            );
        });
    });

    drop(store);
    remove_database(&path);
}

fn bench_memory_store_forget(c: &mut Criterion) {
    let generated_paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
    let setup_paths = Arc::clone(&generated_paths);

    c.bench_function("memory_store/forget_memory", |b| {
        b.iter_batched(
            || {
                let (path, mut store) = open_store("forget");
                let scope = benchmark_scope();
                let memory_id = next_id("forget");
                let id = write_fixture(&mut store, &memory_id, &scope);

                setup_paths
                    .lock()
                    .expect("lock benchmark path list")
                    .push(path);

                (store, id, scope)
            },
            |(mut store, id, scope)| {
                let _ = black_box(store.forget_memory(
                    black_box(&id),
                    black_box(FIXED_DIGEST),
                    black_box(std::slice::from_ref(&scope)),
                ));
            },
            BatchSize::SmallInput,
        );
    });

    for path in generated_paths
        .lock()
        .expect("lock benchmark path list")
        .iter()
    {
        remove_database(path);
    }
}

fn bench_memory_compiler_ingestion(c: &mut Criterion) {
    let event = AcceptedEvent {
        event_id: Identity::new("benchmark-event").expect("valid event identity"),
        receipt_id: Identity::new("benchmark-receipt").expect("valid receipt identity"),
        payload_digest: FIXED_DIGEST.to_owned(),
        payload: "abc".to_owned(),
        compile_intent_durable: true,
    };

    c.bench_function("memory_compiler/ingestion_single_event", |b| {
        b.iter(|| {
            let _ = black_box(IngestionStage::run(black_box(event.clone()), black_box(1)));
        });
    });
}

fn bench_bmcp_tools_call(c: &mut Criterion) {
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate_applied_delivery_evidence","arguments":{"evidence":{}}}}"#;

    c.bench_function("bmcp_server/tools_call", |b| {
        b.iter(|| {
            black_box(handle_request_body(black_box(request)));
        });
    });
}

criterion_group!(
    core_benchmarks,
    bench_memory_store_write,
    bench_memory_store_read_current,
    bench_memory_store_read_memory,
    bench_memory_store_forget,
    bench_memory_compiler_ingestion,
    bench_bmcp_tools_call
);
criterion_main!(core_benchmarks);
