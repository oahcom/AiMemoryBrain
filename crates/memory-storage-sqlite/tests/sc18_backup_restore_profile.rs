use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::{
    AnchorAuthKey, AntiRollbackAnchor, CanonicalFenceTargetKind, RecoveryProfile, RecoveryReport,
    RestoreOutcome, SqliteMemoryStorage,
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

fn version(number: u64, parent: Option<&str>) -> MemoryVersion {
    let version_id = format!("v{number}");
    MemoryVersion {
        memory_version_id: id(&version_id),
        memory_id: id("m1"),
        version_number: number,
        parent_version_id: parent.map(id),
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "update".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("digest-{number}"),
        schema_version: "1".into(),
    }
}

fn path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc18-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn anchor_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sc18-{label}-{}-{}.anchor",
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

fn create_workload(store: &mut SqliteMemoryStorage, count: u64) {
    store.create_memory(memory(), &[scope()]).unwrap();

    for number in 1..=count {
        let parent = if number == 1 {
            None
        } else {
            Some(format!("v{}", number - 1))
        };

        store
            .commit_version(
                CommitRequest {
                    memory_id: id("m1"),
                    expected_current_version: parent.as_deref().map(id),
                    new_version: version(number, parent.as_deref()),
                    idempotency_key: format!("op-{number}"),
                    request_digest: format!("request-{number}"),
                },
                &[scope()],
            )
            .unwrap();
    }
}

fn fence_and_bind(store: &mut SqliteMemoryStorage, db: &Path, cursor: u64) -> AntiRollbackAnchor {
    let auth_conn = rusqlite::Connection::open(db).unwrap();
    let ev = memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id("m1"),
            memory_id: id("m1"),
            reason_digest: "sc18-forget".into(),
        },
    )
    .unwrap();
    let _ = cursor;
    let anchor = AntiRollbackAnchor {
        anchor_id: "anchor-sc18".into(),
        d_fence_generation: ev.d_fence_generation,
        i_permission_epoch: ev.i_permission_epoch,
        d_commit_cursor: ev.d_commit_cursor,
    };

    store.bind_restore_anchor(&anchor).unwrap();
    anchor
}

fn anchor_key() -> AnchorAuthKey {
    AnchorAuthKey::new([0x42; 32]).unwrap()
}

fn prepare_backup(db: &Path, backup: &Path, anchor_file: &Path, count: u64) -> AntiRollbackAnchor {
    let anchor = {
        let mut store = open_store(db);
        create_workload(&mut store, count);
        fence_and_bind(&mut store, db, count)
    };

    copy_closed(db, backup);
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        anchor_file,
        &anchor,
        &anchor_key(),
    )
    .unwrap();
    anchor
}

#[test]
fn committed_prefix_survives_backup_restore_with_rpo_zero() {
    let db = path("rpo-live");
    let backup = path("rpo-backup");
    let anchor_file = anchor_path("rpo");

    let anchor = prepare_backup(&db, &backup, &anchor_file, 3);
    let mut live = open_store(&db);

    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_file, &anchor_key()),
        Ok(RestoreOutcome::Activated)
    );

    let report = live
        .reconcile_recovery(&[1, 2, 3], RecoveryProfile::strict_local())
        .unwrap();

    assert_eq!(
        report,
        RecoveryReport {
            committed_sequences: vec![1, 2, 3],
            recovered_sequences: vec![1, 2, 3],
            lost_committed_sequences: vec![],
            reconciliation_steps: 0,
            integrity_ok: true,
            has_commit_log_gap: false,
            unresolved_prepared_count: 0,
            prepared_outcomes: vec![],
            profile_satisfied: true,
        }
    );
    assert_eq!(
        live.restore_anchor_binding().unwrap().unwrap().anchor_id,
        anchor.anchor_id
    );

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_file);
}

#[test]
fn replica_rollback_is_detected_and_refused() {
    let db = path("rollback-live");
    let old_backup = path("rollback-old");
    let anchor_file = anchor_path("rollback");

    let anchor = {
        let mut store = open_store(&db);
        create_workload(&mut store, 2);
        store
            .bind_restore_anchor(&AntiRollbackAnchor {
                anchor_id: "anchor-sc18".into(),
                d_fence_generation: 1,
                i_permission_epoch: 1,
                d_commit_cursor: 2,
            })
            .unwrap();
        drop(store);

        copy_closed(&db, &old_backup);

        let mut store = open_store(&db);
        store
            .commit_version(
                CommitRequest {
                    memory_id: id("m1"),
                    expected_current_version: Some(id("v2")),
                    new_version: version(3, Some("v2")),
                    idempotency_key: "op-3".into(),
                    request_digest: "request-3".into(),
                },
                &[scope()],
            )
            .unwrap();

        fence_and_bind(&mut store, &db, 3)
    };

    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_file,
        &anchor,
        &anchor_key(),
    )
    .unwrap();

    let mut live = open_store(&db);
    assert!(live
        .restore_backup_with_authenticated_gate(&old_backup, &anchor_file, &anchor_key())
        .is_err());

    assert_eq!(
        live.authoritative_serving_position()
            .unwrap()
            .commit_sequence,
        3
    );
    assert!(live.read_current(&id("m1"), &[scope()]).unwrap().is_none());

    drop(live);
    cleanup(&db);
    cleanup(&old_backup);
    cleanup(&anchor_file);
}

#[test]
fn recovery_evidence_is_repeatable_across_three_identical_runs() {
    let mut reports = Vec::new();

    for run in 0..3 {
        let db = path(&format!("repeat-live-{run}"));
        let backup = path(&format!("repeat-backup-{run}"));
        let anchor_file = anchor_path(&format!("repeat-{run}"));

        prepare_backup(&db, &backup, &anchor_file, 3);

        let mut live = open_store(&db);
        assert_eq!(
            live.restore_backup_with_authenticated_gate(&backup, &anchor_file, &anchor_key()),
            Ok(RestoreOutcome::Activated)
        );

        let report = live
            .reconcile_recovery(&[1, 2, 3], RecoveryProfile::strict_local())
            .unwrap();
        reports.push(report);

        drop(live);
        cleanup(&db);
        cleanup(&backup);
        cleanup(&anchor_file);
    }

    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0], reports[1]);
    assert_eq!(reports[1], reports[2]);
}

#[test]
fn declared_profile_detects_an_out_of_budget_gap() {
    let db = path("gap-live");
    let backup = path("gap-backup");
    let anchor_file = anchor_path("gap");

    prepare_backup(&db, &backup, &anchor_file, 2);

    let mut live = open_store(&db);
    assert_eq!(
        live.restore_backup_with_authenticated_gate(&backup, &anchor_file, &anchor_key()),
        Ok(RestoreOutcome::Activated)
    );

    let report = live
        .reconcile_recovery(
            &[1, 2, 3],
            RecoveryProfile {
                max_lost_committed_sequences: 0,
                max_reconciliation_steps: 8,
            },
        )
        .unwrap();

    assert_eq!(report.lost_committed_sequences, vec![3]);
    assert_eq!(report.recovered_sequences, vec![1, 2]);
    assert!(!report.profile_satisfied);

    drop(live);
    cleanup(&db);
    cleanup(&backup);
    cleanup(&anchor_file);
}
