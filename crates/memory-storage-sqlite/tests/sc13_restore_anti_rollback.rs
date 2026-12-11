use memory_domain::{
    CanonicalCommitCursor, LifecycleEventCursor, Memory, MemoryLifecycle, MemoryVersion, OpaqueId,
    ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::{
    authority::SqliteDAuthority,
    forget::RetrievalMode,
    fts5::{
        advance_fts5_watermark_in_tx, erase_and_reindex_in_tx, rebuild_fts5_index_in_tx,
        Fts5ConsistencyMode, Fts5SearchRequest, IndexPartitionKind, IndexWatermark,
    },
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

#[test]
fn sc13_current_anchor_succeeds_and_same_anchor_id_with_stale_d_cursor_fails() {
    let db = path("sc13-stale-cursor-live");
    let backup = path("sc13-stale-cursor-backup");
    let anchor_path = anchor_file("sc13-stale-cursor");
    let key = anchor_key();

    let v1_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-cursor-test".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        apply_fence(&db);
        store.bind_restore_anchor(&v1_anchor).unwrap();
    }
    copy_closed(&db, &backup);

    // Matching current anchor activates cleanly.
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(&anchor_path, &v1_anchor, &key)
        .unwrap();
    {
        let mut live = open_store(&db);
        assert_eq!(
            live.restore_backup_with_authenticated_gate(&backup, &anchor_path, &key),
            Ok(RestoreOutcome::Activated)
        );
    }

    // Advance external anchor's D commit cursor under the SAME anchor_id -> candidate is stale.
    let advanced_cursor_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-cursor-test".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 2,
    };
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &advanced_cursor_anchor,
        &key,
    )
    .unwrap();

    let mut live = open_store(&db);
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_path, &key),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(
        SqliteMemoryStorage::validate_restore_candidate_with_key(&backup, &anchor_path, &key),
        Err(StorageError::StaleVersion)
    );

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_path);
}

#[test]
fn sc13_backup_and_anchor_both_rolled_back_fails_against_retained_live_authority() {
    let db = path("sc13-dual-rollback-live");
    let backup = path("sc13-dual-rollback-backup");
    let rolled_back_anchor_path = anchor_file("sc13-dual-rollback");
    let key = anchor_key();

    let old_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-dual".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };
    let advanced_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-dual".into(),
        d_fence_generation: 2,
        i_permission_epoch: 2,
        d_commit_cursor: 3,
    };

    // Take backup + matching old anchor at generation 1.
    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        apply_fence(&db);
        store.bind_restore_anchor(&old_anchor).unwrap();
    }
    copy_closed(&db, &backup);
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &rolled_back_anchor_path,
        &old_anchor,
        &key,
    )
    .unwrap();

    // Live DB advances its independently retained monotonic authority record.
    let mut live = open_store(&db);
    live.bind_restore_anchor(&advanced_anchor).unwrap();

    // Even though backup and anchor file match each other at gen=1, live authority rejects both.
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &rolled_back_anchor_path, &key),
        Err(StorageError::StaleVersion)
    );
    assert_eq!(
        live.restore_anchor_binding().unwrap().unwrap(),
        memory_storage_sqlite::AnchorBinding {
            anchor_id: "anchor-dual".into(),
            d_fence_generation: 2,
            i_permission_epoch: 2,
            d_commit_cursor: 3,
        }
    );

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&rolled_back_anchor_path);
}

#[test]
fn sc13_each_authority_dimension_independently_regressed_is_rejected() {
    let db = path("sc13-dim-live");
    let backup = path("sc13-dim-backup");
    let base_anchor = AntiRollbackAnchor {
        anchor_id: "anchor-dims".into(),
        d_fence_generation: 2,
        i_permission_epoch: 2,
        d_commit_cursor: 2,
    };

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        apply_fence(&db);
        // Advance canonical watermarks and commit cursor to (2, 2, 2).
        {
            let mut tx = store.begin_write().unwrap();
            SqliteMemoryStorage::advance_restored_watermarks_in_tx(&mut tx, 2, 2, 2).unwrap();
            tx.commit().unwrap();
        }
        store.bind_restore_anchor(&base_anchor).unwrap();
    }
    copy_closed(&db, &backup);

    // 1) D fence generation independently ahead of candidate -> StaleVersion.
    let gen_ahead = StaticTestAnchorSource {
        anchor: AntiRollbackAnchor {
            d_fence_generation: 3,
            ..base_anchor.clone()
        },
    };
    assert_eq!(
        SqliteMemoryStorage::validate_restore_candidate_with_source(&backup, &gen_ahead),
        Err(StorageError::StaleVersion)
    );

    // 2) I permission epoch independently ahead of candidate -> StaleVersion.
    let epoch_ahead = StaticTestAnchorSource {
        anchor: AntiRollbackAnchor {
            i_permission_epoch: 3,
            ..base_anchor.clone()
        },
    };
    assert_eq!(
        SqliteMemoryStorage::validate_restore_candidate_with_source(&backup, &epoch_ahead),
        Err(StorageError::StaleVersion)
    );

    // 3) D commit cursor independently ahead of candidate -> StaleVersion.
    let cursor_ahead = StaticTestAnchorSource {
        anchor: AntiRollbackAnchor {
            d_commit_cursor: 3,
            ..base_anchor.clone()
        },
    };
    assert_eq!(
        SqliteMemoryStorage::validate_restore_candidate_with_source(&backup, &cursor_ahead),
        Err(StorageError::StaleVersion)
    );

    // Matching all 3 dimensions succeeds.
    let exact = StaticTestAnchorSource {
        anchor: base_anchor,
    };
    assert!(SqliteMemoryStorage::validate_restore_candidate_with_source(&backup, &exact).is_ok());

    cleanup(&db);
    cleanup(&backup);
}

#[test]
fn sc13_staging_fault_leaves_live_db_and_sidecars_usable_and_restart_sees_restored_db() {
    let db = path("sc13-stage-live");
    let backup = path("sc13-stage-backup");
    let corrupt_backup = path("sc13-stage-corrupt");
    let missing_backup = path("sc13-stage-missing");
    let anchor_path = anchor_file("sc13-stage");
    let key = anchor_key();
    let anchor = AntiRollbackAnchor {
        anchor_id: "anchor-stage".into(),
        d_fence_generation: 1,
        i_permission_epoch: 1,
        d_commit_cursor: 1,
    };

    {
        let mut store = open_store(&db);
        commit_one(&mut store);
        apply_fence(&db);
        store.bind_restore_anchor(&anchor).unwrap();
    }
    copy_closed(&db, &backup);
    std::fs::write(&corrupt_backup, b"not-a-valid-sqlite-database").unwrap();
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(&anchor_path, &anchor, &key)
        .unwrap();

    let mut live = open_store(&db);
    assert_eq!(live.db_path(), Some(db.as_path()));

    // Missing backup fails cleanly without disrupting live DB.
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&missing_backup, &anchor_path, &key),
        Err(StorageError::TransactionUnavailable)
    );
    assert!(!live.is_restore_fenced().unwrap());
    assert_eq!(live.read_current(&id("m1"), &[scope()]), Ok(None));

    // Corrupt backup fails staging integrity check without disrupting live DB.
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&corrupt_backup, &anchor_path, &key),
        Err(StorageError::InvalidSchema)
    );
    assert!(!live.is_restore_fenced().unwrap());

    // Valid restore activates cleanly, preserves db_path, and survives reopen ("process restart").
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_path, &key),
        Ok(RestoreOutcome::Activated)
    );
    assert_eq!(live.db_path(), Some(db.as_path()));
    drop(live);

    let restarted = SqliteMemoryStorage::open(&db).unwrap();
    assert_eq!(restarted.db_path(), Some(db.as_path()));
    assert!(!restarted.is_restore_fenced().unwrap());
    assert_eq!(restarted.read_current(&id("m1"), &[scope()]), Ok(None));
    assert_eq!(
        restarted
            .restore_anchor_binding()
            .unwrap()
            .unwrap()
            .anchor_id,
        "anchor-stage"
    );
    assert!(!rusqlite::version().is_empty());

    drop(restarted);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&corrupt_backup);
    cleanup(&anchor_path);
}

#[test]
fn sc13_uow_participant_helpers_commit_and_rollback_atomically() {
    let db = path("sc13-uow-participant");
    let mut store = open_store(&db);

    // Rollback on drop leaves nothing visible.
    {
        let mut tx = store.begin_write().unwrap();
        tx.create_memory(memory(), &[scope()]).unwrap();
        tx.commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version(),
                idempotency_key: "uow-rollback-op".into(),
                request_digest: "uow-rollback-digest".into(),
            },
            &[scope()],
        )
        .unwrap();
        // drop without commit
    }
    assert_eq!(store.read_current(&id("m1"), &[scope()]).unwrap(), None);

    // Commit persists memory + version + FTS5 atomically.
    {
        let mut tx = store.begin_write().unwrap();
        tx.create_memory(memory(), &[scope()]).unwrap();
        tx.commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version(),
                idempotency_key: "uow-commit-op".into(),
                request_digest: "uow-commit-digest".into(),
            },
            &[scope()],
        )
        .unwrap();
        tx.upsert_fts5_entry("m1", "v1", "uow atomic searchable text", &[scope()])
            .unwrap();
        tx.commit().unwrap();
    }
    assert!(store.read_current(&id("m1"), &[scope()]).unwrap().is_some());
    assert_eq!(store.fts5_indexed_match_count("searchable").unwrap(), 1);

    drop(store);
    cleanup(&db);
}

#[test]
fn sc13_restore_fenced_blocks_fts5_upsert_in_tx() {
    let db = path("sc13-restore-fenced-fts5");
    let mut store = open_store(&db);
    commit_one(&mut store);

    store.set_restore_fenced("quarantine-fts5-check").unwrap();
    assert!(store.is_restore_fenced().unwrap());

    let mut tx = store.begin_write().unwrap();
    let err = tx
        .upsert_fts5_entry("m1", "v1", "must not index while fenced", &[scope()])
        .expect_err("RESTORE_FENCED must reject FTS5 upsert");
    assert_eq!(err, StorageError::PermissionDenied);

    let watermark = IndexWatermark {
        partition_id: "default".into(),
        partition_kind: IndexPartitionKind::Fts5,
        applied_through: CanonicalCommitCursor::new(1),
        applied_fence_cursor: None,
        permission_epoch: None,
        applied_lifecycle_cursor: Some(LifecycleEventCursor::new(1)),
        index_generation: 1,
        schema_version: Some("1".into()),
        has_gap: false,
    };
    assert_eq!(
        advance_fts5_watermark_in_tx(&mut tx, &watermark),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        rebuild_fts5_index_in_tx(&mut tx, &SqliteDAuthority, "default", 1, 1),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        erase_and_reindex_in_tx(&mut tx, &SqliteDAuthority, &[id("m1")]),
        Err(StorageError::PermissionDenied)
    );
    drop(tx);

    drop(store);
    let conn = Connection::open(&db).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE content_text LIKE '%must not index%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    drop(conn);
    cleanup(&db);
}
