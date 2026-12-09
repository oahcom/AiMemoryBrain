use memory_runtime::lock_arbiter::{
    assert_no_l1_held, assert_no_locks_held, AdmissionDecision, ArbitrationError, BoundedExecutor,
    ExecutorError, LockLevel, OrderedLockGuard, WorkerAdmissionCoordinator,
};
use std::sync::Mutex;

#[test]
fn lock_order_enforces_l0_l2_l1_l3_l4_and_rejects_inversions() {
    let l0 = Mutex::new(());
    let l2 = Mutex::new(());
    let l1 = Mutex::new(());
    let l3 = Mutex::new(());
    let l4 = Mutex::new(());

    {
        let _g0 = OrderedLockGuard::lock(LockLevel::L0, &l0).unwrap();
        let _g2 = OrderedLockGuard::lock(LockLevel::L2, &l2).unwrap();
        let _g1 = OrderedLockGuard::lock(LockLevel::L1, &l1).unwrap();
        let _g3 = OrderedLockGuard::lock(LockLevel::L3, &l3).unwrap();
        let _g4 = OrderedLockGuard::lock(LockLevel::L4, &l4).unwrap();
    }

    // L3 -> L1 callback must fail closed.
    {
        let _g3 = OrderedLockGuard::lock(LockLevel::L3, &l3).unwrap();
        let err = OrderedLockGuard::lock(LockLevel::L1, &l1).err().unwrap();
        assert_eq!(
            err,
            ArbitrationError::LockOrderViolation {
                held: vec![LockLevel::L3],
                requested: LockLevel::L1
            }
        );
    }

    // L2 -> L0 inversion must fail closed.
    {
        let _g2 = OrderedLockGuard::lock(LockLevel::L2, &l2).unwrap();
        let err = OrderedLockGuard::lock(LockLevel::L0, &l0).err().unwrap();
        assert_eq!(
            err,
            ArbitrationError::LockOrderViolation {
                held: vec![LockLevel::L2],
                requested: LockLevel::L0
            }
        );
    }
}

#[test]
fn l1_forbidden_across_close_ipc_l2_probe_and_kernel_accepted() {
    let l1 = Mutex::new(());
    assert!(assert_no_l1_held("sqlite3_close").is_ok());
    assert!(assert_no_locks_held("KernelAccepted").is_ok());

    let _g1 = OrderedLockGuard::lock(LockLevel::L1, &l1).unwrap();
    assert_eq!(
        assert_no_l1_held("sqlite3_close"),
        Err(ArbitrationError::L1HeldAcrossForbiddenBoundary {
            boundary: "sqlite3_close"
        })
    );
    assert_eq!(
        assert_no_locks_held("KernelAccepted"),
        Err(ArbitrationError::LocksHeldAcrossForbiddenBoundary {
            held: vec![LockLevel::L1],
            boundary: "KernelAccepted"
        })
    );
}

#[test]
fn admission_closes_handle_outside_l1_and_p0_12_reclaims_crash_count() {
    let coord = WorkerAdmissionCoordinator::new(100, 200);
    let l3_exclusive = Mutex::new(());

    // 1. Launcher pre-registers w1 and w2.
    coord.launcher_preregister("w1", 101, 0).unwrap();
    coord.launcher_preregister("w2", 102, 0).unwrap();

    // 2. w1 opens DB handle in PendingAdmission, w2 also opens DB handle.
    coord.begin_pending_admission("w1", true, 10).unwrap();
    coord.begin_pending_admission("w2", true, 10).unwrap();
    assert_eq!(coord.open_db_handle_count().unwrap(), 2);

    // 3. Restore starts: sets admission_closed=true + RESTORE_PENDING.
    coord.begin_restore("restore-1").unwrap();

    // Restore cannot enter REPLACING while 2 handles are open.
    assert_eq!(
        coord.enter_replacing("restore-1", &l3_exclusive),
        Err(ArbitrationError::OpenHandlesRemaining(2))
    );

    // 4. w1 reaches Admission: rejected because admission_closed=true.
    let decision = coord.admit_after_closing_l3_shared("w1").unwrap();
    assert_eq!(decision, AdmissionDecision::RejectedCloseHandleOutsideL1);

    // w1 closes SQLite strictly OUTSIDE L1, then decrements count.
    let mut closed_outside_l1 = false;
    coord
        .complete_close_handle_outside_l1("w1", || {
            assert!(assert_no_l1_held("sqlite3_close").is_ok());
            closed_outside_l1 = true;
        })
        .unwrap();
    assert!(closed_outside_l1);
    assert_eq!(coord.open_db_handle_count().unwrap(), 1);

    // 5. P0-12: w2 crashes in PendingAdmission (or ClosingOutsideL1) before
    // closing/re-entering L1. Reap must atomically decrement open_db_handle_count.
    let reaped = coord.reap_expired_or_crashed(250, &["w2"]).unwrap();
    assert_eq!(reaped, vec!["w2".to_owned()]);
    assert_eq!(coord.open_db_handle_count().unwrap(), 0);

    // 6. Now Restore can acquire L3 Exclusive and enter REPLACING.
    coord.enter_replacing("restore-1", &l3_exclusive).unwrap();
}

#[test]
fn bounded_executor_enforces_capacity_and_irreversible_broken_state() {
    let exec = BoundedExecutor::new(2);
    exec.submit(1).unwrap();
    exec.submit(2).unwrap();
    assert_eq!(exec.submit(3), Err(ExecutorError::QueueFull));

    let dropped = exec.mark_broken().unwrap();
    assert_eq!(dropped, 2);
    assert!(exec.is_broken().unwrap());
    assert_eq!(exec.submit(4), Err(ExecutorError::Broken));
    assert_eq!(exec.pop(), Err(ExecutorError::Broken));
}
