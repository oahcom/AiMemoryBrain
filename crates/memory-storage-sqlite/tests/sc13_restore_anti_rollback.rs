use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::{
    forget::RetrievalMode,
    fts5::{Fts5ConsistencyMode, Fts5SearchRequest},
    AnchorAuthKey, AntiRollbackAnchor, AppliedPosition, AuthenticatedFileAnchorSource,
    CanonicalFenceTargetKind, MonotonicAnchorSource, ParticipantIdentity, RestoreOutcome,
    SqliteMemoryStorage, TerminalDecision,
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
    Memory::from_parts_unchecked(
        id("m1"),
        "knowledge".into(),
        vec![scope()],
        None,
        MemoryLifecycle::Candidate,
        "default".into(),
        "normal".into(),
        "now".into(),
        "now".into(),
    )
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

#[test]
fn restore_fenced_blocks_serving_across_reopen_until_verified_activation() {
    let db = path("fenced-serving");
    let backup = path("fenced-backup");
    let anchor_path = anchor_file("fenced");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        apply_fence(&db);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
    }

    copy_closed(&db, &backup);
    let key = anchor_key();
    let source = AuthenticatedFileAnchorSource::new(&anchor_path, &key);
    source.advance_anchor(&initial_anchor()).unwrap();

    {
        let mut store = open_store(&db);
        store
            .set_restore_fenced("quarantine_before_restore")
            .unwrap();
        assert!(store.is_restore_fenced().unwrap());
    }

    let mut reopened = open_store(&db);
    assert!(reopened.is_restore_fenced().unwrap());
    assert_eq!(
        reopened.read_memory(&id("m1"), &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.read_current(&id("m1"), &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.read_version(&id("m1"), &id("v1"), &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.create_memory(memory(), &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.list_changes(None, &[scope()], 10),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.resolve_idempotency("op-v1", "request-v1", &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.projection_gate("proj-1", 1, 1, &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.projection_gate_opaque("proj-1", 1, 1, &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    let pos = AppliedPosition {
        commit_sequence: 1,
        d_fence_generation: 1,
        i_permission_epoch: 1,
    };
    assert_eq!(
        reopened.replica_serving_decision("replica-1", pos),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.replica_serving_decision_verified("replica-1", pos, "d1", "d1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.record_projection("proj-1", 1, 1, 1, "digest-1", &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.mark_projection_corrupt("proj-1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.rebuild_projection_from_authority("proj-1", 1, 1, "digest-1", &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.record_replica_applied_position("replica-1", pos),
        Err(StorageError::PermissionDenied)
    );
    let participant = ParticipantIdentity {
        gid: "gid-fenced-1".into(),
        participant_id: "part-1".into(),
        participant_tuple_digest: "tuple-digest-1".into(),
    };
    assert_eq!(
        reopened.record_participant_prepare(&participant),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.record_terminal_decision("gid-fenced-1", TerminalDecision::Commit, "auth-1", 1),
        Err(StorageError::PermissionDenied)
    );
    let search_req = Fts5SearchRequest {
        partition_id: "default".into(),
        query: "m1".into(),
        limit: 5,
        consistency: Fts5ConsistencyMode::NonStrict,
    };
    assert!(matches!(
        reopened.search_fts5(&search_req, &[scope()]),
        Err(StorageError::PermissionDenied)
    ));
    assert!(matches!(
        reopened.retrieve(RetrievalMode::LexicalFallback, &search_req, &[scope()]),
        Err(StorageError::PermissionDenied)
    ));
    assert!(matches!(
        reopened.retrieve(RetrievalMode::Fts5, &search_req, &[scope()]),
        Err(StorageError::PermissionDenied)
    ));
    assert_eq!(
        reopened.forget_t1(&id("m1"), "fenced-forget", &[scope()]),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.fts5_indexed_match_count("m1"),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        reopened.upsert_fts5_entry("m2", "v2", "fenced content", &[scope()]),
        Err(StorageError::PermissionDenied)
    );

    let bad_anchor_path = anchor_file("fenced-bad");
    let bad_source = AuthenticatedFileAnchorSource::new(&bad_anchor_path, &key);
    assert_eq!(
        reopened.restore_backup_with_monotonic_source(&backup, &bad_source),
        Err(StorageError::PermissionDenied)
    );
    assert!(reopened.is_restore_fenced().unwrap());

    assert_eq!(
        reopened.restore_backup_with_monotonic_source(&backup, &source),
        Ok(RestoreOutcome::Activated)
    );
    assert!(!reopened.is_restore_fenced().unwrap());
    assert_eq!(reopened.read_current(&id("m1"), &[scope()]), Ok(None));
    assert!(reopened.list_changes(None, &[scope()], 10).is_ok());
    assert!(reopened
        .resolve_idempotency("op-v1", "request-v1", &[scope()])
        .is_ok());
    assert!(reopened.projection_gate("proj-1", 1, 1, &[scope()]).is_ok());
    assert!(reopened
        .projection_gate_opaque("proj-1", 1, 1, &[scope()])
        .is_ok());
    assert!(reopened.replica_serving_decision("replica-1", pos).is_ok());
    assert!(reopened
        .replica_serving_decision_verified("replica-1", pos, "d1", "d1")
        .is_ok());
    reopened
        .record_projection("proj-1", 1, 1, 1, "digest-1", &[scope()])
        .unwrap();
    reopened.mark_projection_corrupt("proj-1").unwrap();
    assert_eq!(
        reopened
            .rebuild_projection_from_authority("proj-1", 1, 1, "digest-2", &[scope()])
            .unwrap(),
        2
    );
    reopened
        .record_replica_applied_position("replica-1", pos)
        .unwrap();
    reopened.record_participant_prepare(&participant).unwrap();
    reopened
        .record_terminal_decision("gid-fenced-1", TerminalDecision::Commit, "auth-1", 1)
        .unwrap();
    assert!(reopened
        .retrieve(RetrievalMode::LexicalFallback, &search_req, &[scope()])
        .is_ok());
    assert!(reopened.fts5_indexed_match_count("m1").is_ok());

    let mut second_memory = memory();
    second_memory.memory_id = id("m2");
    reopened.create_memory(second_memory, &[scope()]).unwrap();
    let mut second_version = version();
    second_version.memory_id = id("m2");
    second_version.memory_version_id = id("v2");
    reopened
        .commit_version(
            CommitRequest {
                memory_id: id("m2"),
                expected_current_version: None,
                new_version: second_version,
                idempotency_key: "op-m2-v2".into(),
                request_digest: "request-m2-v2".into(),
            },
            &[scope()],
        )
        .unwrap();
    reopened
        .upsert_fts5_entry("m2", "v2", "resumed after restore", &[scope()])
        .unwrap();
    assert_eq!(reopened.fts5_indexed_match_count("resumed").unwrap(), 1);
    assert!(reopened
        .forget_t1(&id("m2"), "resumed-forget", &[scope()])
        .is_ok());

    drop(reopened);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_path);
    cleanup(&bad_anchor_path);
}

struct StaticTestAnchorSource {
    anchor: AntiRollbackAnchor,
}

impl MonotonicAnchorSource for StaticTestAnchorSource {
    fn read_anchor(&self) -> Result<AntiRollbackAnchor, StorageError> {
        Ok(self.anchor.clone())
    }

    fn advance_anchor(&self, _anchor: &AntiRollbackAnchor) -> Result<(), StorageError> {
        Ok(())
    }
}

#[test]
fn monotonic_anchor_source_rejects_invalid_and_stale_external_anchors() {
    let db = path("monotonic-source");
    let backup = path("monotonic-backup");

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        store.bind_restore_anchor(&initial_anchor()).unwrap();
    }
    copy_closed(&db, &backup);

    let invalid_source = StaticTestAnchorSource {
        anchor: AntiRollbackAnchor {
            anchor_id: "anchor-1".into(),
            d_fence_generation: 0,
            i_permission_epoch: 1,
            d_commit_cursor: 1,
        },
    };
    assert_eq!(
        SqliteMemoryStorage::validate_restore_candidate_with_source(&backup, &invalid_source),
        Err(StorageError::PermissionDenied)
    );

    let mut live = open_store(&db);
    apply_fence(&db);
    live.bind_restore_anchor(&current_anchor()).unwrap();

    let stale_source = StaticTestAnchorSource {
        anchor: initial_anchor(),
    };
    assert_eq!(
        live.restore_backup_with_monotonic_source(&backup, &stale_source),
        Err(StorageError::StaleVersion)
    );

    drop(live);
    cleanup(&db);
    cleanup(&backup);
}
