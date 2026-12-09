use memory_storage_sqlite::recovery_cas::{
    init_cas_operation_ledger, probe_sqlite_existence, CasHwmCarrier, CasHwmRecord, CasOpKind,
    CasPendingSlot, CasRecoveryCoordinator, CasRecoveryError, CrashReconciliationOutcome,
    FileCasHwmCarrier, InMemoryRecoveryJournal, PersistenceArtifactRole, StorageExistenceState,
};
use memory_storage_sqlite::uow::SqliteUnitOfWork;
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "aimba-cas-test-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_wal_db(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);",
    )
    .unwrap();
    conn
}

#[test]
fn write_chain_advances_hwm_and_records_journal_order() {
    let dir = temp_dir("write-chain");
    let db_path = dir.join("brain.db");
    let cas_path = dir.join("cas.json");

    let mut conn = open_wal_db(&db_path);
    let carrier = FileCasHwmCarrier::new(&cas_path);
    let mut journal = InMemoryRecoveryJournal::default();
    let mut coord = CasRecoveryCoordinator::new(&carrier, &mut journal);

    let rec = coord
        .execute_fenced_write(&mut conn, "op-write-1", |tx| {
            tx.execute("INSERT INTO kv (k, v) VALUES ('a', '1')", [])
                .map_err(|_| memory_storage::StorageError::TransactionUnavailable)?;
            Ok(())
        })
        .expect("fenced write must succeed");

    assert_eq!(rec.g_hwm, 1);
    assert!(rec.active_pending.is_none());
    assert_eq!(rec.last_committed_op_id.as_deref(), Some("op-write-1"));
    assert_eq!(
        journal.entries,
        vec![
            (
                "J_P".to_owned(),
                "op-write-1".to_owned(),
                CasOpKind::Write,
                1
            ),
            (
                "J_C_COMMIT".to_owned(),
                "op-write-1".to_owned(),
                CasOpKind::Write,
                1
            ),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_pending_slot_never_auto_releases_and_blocks_second_writer() {
    let dir = temp_dir("single-pending");
    let db_path = dir.join("brain.db");
    let cas_path = dir.join("cas.json");

    let mut conn = open_wal_db(&db_path);
    let carrier = FileCasHwmCarrier::new(&cas_path);
    let mut initial = carrier.load().unwrap();
    initial.active_pending = Some(CasPendingSlot {
        op_id: "op-crashed".to_owned(),
        generation: 1,
        kind: CasOpKind::Write,
    });
    carrier.compare_and_swap(0, initial).unwrap();

    let mut journal = InMemoryRecoveryJournal::default();
    let mut coord = CasRecoveryCoordinator::new(&carrier, &mut journal);
    let err = coord
        .execute_fenced_write(&mut conn, "op-second", |_tx| Ok(()))
        .expect_err("occupied PENDING slot must block second writer");

    assert_eq!(
        err,
        CasRecoveryError::PendingSlotOccupied {
            active_op_id: "op-crashed".to_owned()
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crash_after_ap_before_sc_aborts_pending_without_advancing_hwm() {
    let dir = temp_dir("crash-before-sc");
    let db_path = dir.join("brain.db");
    let cas_path = dir.join("cas.json");

    let conn = open_wal_db(&db_path);
    init_cas_operation_ledger(&conn).unwrap();
    drop(conn);

    let carrier = FileCasHwmCarrier::new(&cas_path);
    carrier
        .compare_and_swap(
            0,
            CasHwmRecord {
                cas_version: 0,
                g_hwm: 3,
                active_pending: Some(CasPendingSlot {
                    op_id: "op-uncommitted".to_owned(),
                    generation: 4,
                    kind: CasOpKind::Write,
                }),
                last_committed_op_id: Some("op-3".to_owned()),
                last_committed_generation: 3,
                last_restore_generation: 0,
            },
        )
        .unwrap();

    let mut journal = InMemoryRecoveryJournal::default();
    let mut coord = CasRecoveryCoordinator::new(&carrier, &mut journal);
    let outcome = coord.reconcile_after_crash(&db_path, true).unwrap();

    assert_eq!(
        outcome,
        CrashReconciliationOutcome::AbortedUncommitted {
            op_id: "op-uncommitted".to_owned(),
            g_hwm: 3
        }
    );
    let after = carrier.load().unwrap();
    assert!(after.active_pending.is_none());
    assert_eq!(after.g_hwm, 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crash_after_sc_before_ac_rolls_forward_and_advances_hwm() {
    let dir = temp_dir("crash-after-sc");
    let db_path = dir.join("brain.db");
    let cas_path = dir.join("cas.json");

    let mut conn = open_wal_db(&db_path);
    init_cas_operation_ledger(&conn).unwrap();
    {
        let mut tx = SqliteUnitOfWork::begin(&mut conn).unwrap();
        memory_storage_sqlite::recovery_cas::record_sc_operation_in_tx(
            &mut tx,
            "op-committed-before-ac",
            5,
            CasOpKind::Write,
        )
        .unwrap();
        tx.commit().unwrap();
    }
    drop(conn);

    let carrier = FileCasHwmCarrier::new(&cas_path);
    carrier
        .compare_and_swap(
            0,
            CasHwmRecord {
                cas_version: 0,
                g_hwm: 4,
                active_pending: Some(CasPendingSlot {
                    op_id: "op-committed-before-ac".to_owned(),
                    generation: 5,
                    kind: CasOpKind::Write,
                }),
                last_committed_op_id: Some("op-4".to_owned()),
                last_committed_generation: 4,
                last_restore_generation: 0,
            },
        )
        .unwrap();

    let mut journal = InMemoryRecoveryJournal::default();
    let mut coord = CasRecoveryCoordinator::new(&carrier, &mut journal);
    let outcome = coord.reconcile_after_crash(&db_path, true).unwrap();

    assert_eq!(
        outcome,
        CrashReconciliationOutcome::RolledForwardCommitted {
            op_id: "op-committed-before-ac".to_owned(),
            g_hwm: 5
        }
    );
    let after = carrier.load().unwrap();
    assert!(after.active_pending.is_none());
    assert_eq!(after.g_hwm, 5);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restore_advances_generation_via_max_old_hwm_plus_one() {
    let dir = temp_dir("restore-hwm");
    let live_db = dir.join("live.db");
    let candidate_db = dir.join("candidate.db");
    let cas_path = dir.join("cas.json");

    {
        let c1 = open_wal_db(&live_db);
        c1.execute("INSERT INTO kv (k, v) VALUES ('state', 'old')", [])
            .unwrap();
        let c2 = open_wal_db(&candidate_db);
        c2.execute("INSERT INTO kv (k, v) VALUES ('state', 'restored')", [])
            .unwrap();
    }

    let carrier = FileCasHwmCarrier::new(&cas_path);
    carrier
        .compare_and_swap(
            0,
            CasHwmRecord {
                cas_version: 0,
                g_hwm: 10,
                active_pending: None,
                last_committed_op_id: None,
                last_committed_generation: 10,
                last_restore_generation: 0,
            },
        )
        .unwrap();

    let mut journal = InMemoryRecoveryJournal::default();
    let mut coord = CasRecoveryCoordinator::new(&carrier, &mut journal);
    let final_rec = coord
        .execute_fenced_restore(&live_db, &candidate_db, "restore-1", 12)
        .unwrap();

    assert_eq!(final_rec.g_hwm, 13);
    assert_eq!(final_rec.last_restore_generation, 13);
    let verify_conn = Connection::open(&live_db).unwrap();
    let val: String = verify_conn
        .query_row("SELECT v FROM kv WHERE k='state'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(val, "restored");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn six_state_existence_model_and_shm_rebuildability() {
    let dir = temp_dir("existence-states");
    let db_path = dir.join("probe.db");

    assert_eq!(
        probe_sqlite_existence(&db_path, false),
        StorageExistenceState::NeverCreated
    );
    assert_eq!(
        probe_sqlite_existence(&db_path, true),
        StorageExistenceState::DurablyDeleted
    );

    std::fs::write(&db_path, b"").unwrap();
    assert_eq!(
        probe_sqlite_existence(&db_path, false),
        StorageExistenceState::CreatedNotDurable
    );
    assert!(matches!(
        probe_sqlite_existence(&db_path, true),
        StorageExistenceState::Corrupt { .. }
    ));

    std::fs::write(&db_path, b"not-a-sqlite-file").unwrap();
    assert!(matches!(
        probe_sqlite_existence(&db_path, true),
        StorageExistenceState::Corrupt { .. }
    ));

    // Persistence roles: .db and -wal are persistent, -shm is rebuildable.
    assert!(PersistenceArtifactRole::DatabaseMain.is_persistent_state());
    assert!(PersistenceArtifactRole::WriteAheadLog.is_persistent_state());
    assert!(!PersistenceArtifactRole::SharedMemoryIndex.is_persistent_state());
    let _ = std::fs::remove_dir_all(&dir);
}
