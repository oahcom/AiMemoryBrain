use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::{
    AnchorAuthKey, AntiRollbackAnchor, CanonicalFenceTargetKind, RestoreOutcome,
    SqliteMemoryStorage,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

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

fn memory() -> Memory {
    Memory {
        memory_id: id("m1"),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version() -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id("v1"),
        memory_id: id("m1"),
        version_number: 1,
        parent_version_id: None,
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "create".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: "digest-v1".into(),
        schema_version: "1".into(),
    }
}

fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc13-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn anchor_file(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc13-{label}-{}-{}.anchor",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn open_store(db: &Path) -> SqliteMemoryStorage {
    {
        let connection = Connection::open(db).unwrap();
        SqliteMemoryStorage::init_restore_anchor_schema(&connection).unwrap();
    }
    SqliteMemoryStorage::open(db).unwrap()
}

fn cleanup(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn copy_closed(source: &Path, destination: &Path) {
    std::fs::copy(source, destination).unwrap();
    let _ = std::fs::remove_file(format!("{}-wal", destination.display()));
    let _ = std::fs::remove_file(format!("{}-shm", destination.display()));
}

fn commit_one(store: &mut SqliteMemoryStorage) {
    store.create_memory(memory(), &[scope()]).unwrap();
    store
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version(),
                idempotency_key: "op-v1".into(),
                request_digest: "request-v1".into(),
            },
            &[scope()],
        )
        .unwrap();
}

fn anchor_key() -> AnchorAuthKey {
    AnchorAuthKey::new([0x42; 32]).unwrap()
}

fn initial_anchor() -> AntiRollbackAnchor {
    AntiRollbackAnchor {
        anchor_id: "anchor-1".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    }
}

fn current_anchor() -> AntiRollbackAnchor {
    AntiRollbackAnchor {
        anchor_id: "anchor-1".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    }
}

fn apply_fence(db: &Path) {
    let auth_conn = rusqlite::Connection::open(db).unwrap();
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id("m1"),
            memory_id: id("m1"),
            reason_digest: "forget-reason".into(),
        },
    )
    .unwrap();
}

#[test]
fn pre_fence_backup_cannot_resurrect_forgotten_data() {
    let db = path("live");
    let backup = path("backup");
    let anchor_path = anchor_file("current");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
    }

    copy_closed(&db, &backup);

    let mut store = open_store(&db);
    apply_fence(&db);
    store.bind_restore_anchor(&current_anchor()).unwrap();
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &current_anchor(),
        &anchor_key(),
    )
    .unwrap();

    let watermarks_before = store.canonical_authority_watermarks().unwrap();

    assert_eq!(
        store.restore_backup_with_authenticated_gate(&backup, &anchor_path, &anchor_key()),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(
        store.canonical_authority_watermarks().unwrap(),
        watermarks_before
    );
    assert!(store.read_current(&id("m1"), &[scope()]).unwrap().is_none());

    drop(store);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_path);
}

#[test]
fn restore_rejects_missing_or_foreign_anchor() {
    let db = path("bound-candidate");
    let unbound_db = path("unbound-candidate");
    let backup = path("bound-backup");
    let unbound_backup = path("unbound-backup");
    let missing = anchor_file("missing");
    let foreign = anchor_file("foreign");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
    }
    copy_closed(&db, &backup);

    {
        let mut store = open_store(&unbound_db);
        commit_one(&mut store);
    }
    copy_closed(&unbound_db, &unbound_backup);

    let mut live = open_store(&db);

    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &missing, &anchor_key()),
        Err(StorageError::PermissionDenied)
    );

    let foreign_anchor = AntiRollbackAnchor {
        anchor_id: "different-anchor".into(),
        ..initial_anchor()
    };
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &foreign,
        &foreign_anchor,
        &anchor_key(),
    )
    .unwrap();

    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &foreign, &anchor_key()),
        Err(StorageError::InvalidSchema)
    );

    assert_eq!(
        live.restore_backup_with_authenticated_gate(&unbound_backup, &foreign, &anchor_key()),
        Err(StorageError::InvalidSchema)
    );

    drop(live);
    cleanup(&db);
    cleanup(&unbound_db);
    cleanup(&backup);
    cleanup(&unbound_backup);
    cleanup(&missing);
    cleanup(&foreign);
}

#[test]
fn restore_of_matching_backup_activates_and_preserves_watermarks() {
    let db = path("live-match");
    let backup = path("backup-current");
    let anchor_path = anchor_file("matching");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
        apply_fence(&db);
        store.bind_restore_anchor(&current_anchor()).unwrap();
    }

    copy_closed(&db, &backup);
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &current_anchor(),
        &anchor_key(),
    )
    .unwrap();

    let mut live = open_store(&db);
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_path, &anchor_key()),
        Ok(RestoreOutcome::Activated)
    );

    let watermarks = live.canonical_authority_watermarks().unwrap();
    assert_eq!(watermarks.max_d_fence_generation, 1);
    assert_eq!(watermarks.max_i_permission_epoch, 1);
    assert_eq!(
        live.restore_anchor_binding().unwrap().unwrap().anchor_id,
        "anchor-1"
    );
    assert!(live.read_current(&id("m1"), &[scope()]).unwrap().is_none());

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_path);
}

#[test]
fn rejected_restore_leaves_live_database_unchanged() {
    let db = path("live-rejected");
    let backup = path("backup-rejected");
    let anchor_path = anchor_file("rejected");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
    }
    copy_closed(&db, &backup);

    let mut live = open_store(&db);
    apply_fence(&db);
    live.bind_restore_anchor(&current_anchor()).unwrap();
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &current_anchor(),
        &anchor_key(),
    )
    .unwrap();

    let watermarks_before = live.canonical_authority_watermarks().unwrap();
    let binding_before = live.restore_anchor_binding().unwrap();
    let visible_before = live.read_current(&id("m1"), &[scope()]).unwrap();

    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_path, &anchor_key()),
        Err(StorageError::StaleVersion)
    );

    assert_eq!(
        live.canonical_authority_watermarks().unwrap(),
        watermarks_before
    );
    assert_eq!(live.restore_anchor_binding().unwrap(), binding_before);
    assert_eq!(
        live.read_current(&id("m1"), &[scope()]).unwrap(),
        visible_before
    );

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_path);
}
