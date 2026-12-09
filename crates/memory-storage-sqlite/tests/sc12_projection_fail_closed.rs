use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{MemoryStorage, StorageError};
use memory_storage_sqlite::{CanonicalFenceTargetKind, ProjectionGateReason, SqliteMemoryStorage};
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{value}"),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id("m1"),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope("s1")],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc12-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn cleanup(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn initialized_store() -> (PathBuf, SqliteMemoryStorage) {
    let db = path();
    {
        let connection = Connection::open(&db).unwrap();
        SqliteMemoryStorage::init_projection_schema(&connection).unwrap();
    }
    let mut store = SqliteMemoryStorage::open(&db).unwrap();
    store.create_memory(memory(), &[scope("s1")]).unwrap();
    (db, store)
}

#[test]
fn missing_projection_blocks_read() {
    let (db, store) = initialized_store();

    let decision = store
        .projection_gate("unknown", 1, 1, &[scope("s1")])
        .unwrap();

    assert!(!decision.may_serve);
    assert_eq!(decision.reason, ProjectionGateReason::Missing);

    drop(store);
    cleanup(&db);
}

#[test]
fn stale_projection_blocks_read() {
    let (db, mut store) = initialized_store();

    store
        .record_projection("p1", 1, 1, 1, "digest-1", &[scope("s1")])
        .unwrap();

    let decision = store.projection_gate("p1", 2, 1, &[scope("s1")]).unwrap();

    assert!(!decision.may_serve);
    assert_eq!(decision.reason, ProjectionGateReason::Stale);

    drop(store);
    cleanup(&db);
}

#[test]
fn corrupt_projection_blocks_read() {
    let (db, mut store) = initialized_store();

    store
        .record_projection("p1", 1, 2, 2, "digest-1", &[scope("s1")])
        .unwrap();
    store.mark_projection_corrupt("p1").unwrap();

    let decision = store.projection_gate("p1", 2, 2, &[scope("s1")]).unwrap();

    assert!(!decision.may_serve);
    assert_eq!(decision.reason, ProjectionGateReason::Corrupt);

    drop(store);
    cleanup(&db);
}

#[test]
fn underscoped_projection_blocks_read() {
    let (db, mut store) = initialized_store();

    store
        .record_projection("p1", 1, 2, 2, "digest-1", &[scope("s1")])
        .unwrap();

    let decision = store.projection_gate("p1", 2, 2, &[scope("s2")]).unwrap();

    assert!(!decision.may_serve);
    assert_eq!(decision.reason, ProjectionGateReason::Underscoped);

    drop(store);
    cleanup(&db);
}

#[test]
fn rebuild_uses_d_authority_and_refuses_local_sequence_only_evidence() {
    let (db, mut store) = initialized_store();

    let auth_conn = rusqlite::Connection::open(&db).unwrap();
    auth_conn
        .execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = 1 WHERE singleton = 1",
            [],
        )
        .unwrap();
    let ev = memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id("m1"),
            memory_id: id("m1"),
            reason_digest: "authority-reason".into(),
        },
    )
    .unwrap();
    let _ = ev;

    assert_eq!(
        store.rebuild_projection_from_authority(
            "p1",
            0,
            ev.d_fence_generation,
            "digest-zero",
            &[scope("s1")]
        ),
        Err(StorageError::StaleVersion)
    );

    if ev.d_commit_cursor > 1 {
        assert_eq!(
            store.rebuild_projection_from_authority(
                "p1",
                ev.d_commit_cursor - 1,
                ev.d_fence_generation,
                "digest-stale",
                &[scope("s1")]
            ),
            Err(StorageError::StaleVersion)
        );
    }

    let generation = store
        .rebuild_projection_from_authority(
            "p1",
            ev.d_commit_cursor,
            ev.d_fence_generation,
            "digest-authoritative",
            &[scope("s1")],
        )
        .unwrap();

    assert_eq!(generation, 1);

    let decision = store
        .projection_gate(
            "p1",
            ev.d_commit_cursor,
            ev.d_fence_generation,
            &[scope("s1")],
        )
        .unwrap();

    assert!(decision.may_serve);
    assert_eq!(decision.reason, ProjectionGateReason::Fresh);

    drop(store);
    cleanup(&db);
}
