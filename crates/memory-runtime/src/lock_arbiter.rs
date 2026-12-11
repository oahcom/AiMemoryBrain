//! Global lock-order arbitration (`L0 ≺ L2 ≺ L1 ≺ L3 ≺ L4`), Launcher
//! pre-registration (`SPAWNED_UNREGISTERED`), `Admission`/`Restore` handle
//! lifecycle (`P0-12`), and bounded `Executor` with irreversible `BROKEN` state
//! (`#2730`).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Converged global lock hierarchy: `L0 ≺ L2 ≺ L1 ≺ L3 ≺ L4`.
///
/// Any attempt to acquire a lower or equal rank while holding a higher rank
/// (for example acquiring `L1` while holding `L3`, or `L0` while holding `L2`)
/// fails closed with `ArbitrationError::LockOrderViolation`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum LockLevel {
    L0 = 0,
    L2 = 1,
    L1 = 2,
    L3 = 3,
    L4 = 4,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArbitrationError {
    LockOrderViolation {
        held: Vec<LockLevel>,
        requested: LockLevel,
    },
    L1HeldAcrossForbiddenBoundary {
        boundary: &'static str,
    },
    LocksHeldAcrossForbiddenBoundary {
        held: Vec<LockLevel>,
        boundary: &'static str,
    },
    L3HeldDuringAdmission,
    UnknownWorker(String),
    InvalidStateTransition {
        worker_id: String,
        from: &'static str,
        to: &'static str,
    },
    AdmissionClosed,
    OpenHandlesRemaining(usize),
    RestoreNotPending,
    MutexPoisoned,
}

thread_local! {
    static HELD_LOCKS: RefCell<Vec<LockLevel>> = const { RefCell::new(Vec::new()) };
}

/// RAII lock-order guard enforcing strict `L0 ≺ L2 ≺ L1 ≺ L3 ≺ L4` acquisition
/// and strict LIFO reverse release.
pub struct OrderedLockGuard<'a, T> {
    level: LockLevel,
    _guard: std::sync::MutexGuard<'a, T>,
}

impl<'a, T> OrderedLockGuard<'a, T> {
    pub fn lock(level: LockLevel, mutex: &'a Mutex<T>) -> Result<Self, ArbitrationError> {
        HELD_LOCKS.with(|stack| {
            let held = stack.borrow();
            if let Some(&top) = held.last() {
                if level <= top {
                    return Err(ArbitrationError::LockOrderViolation {
                        held: held.clone(),
                        requested: level,
                    });
                }
            }
            Ok(())
        })?;

        let guard = mutex.lock().map_err(|_| ArbitrationError::MutexPoisoned)?;

        HELD_LOCKS.with(|stack| {
            stack.borrow_mut().push(level);
        });

        Ok(Self {
            level,
            _guard: guard,
        })
    }
}

impl<T> std::ops::Deref for OrderedLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self._guard
    }
}

impl<T> std::ops::DerefMut for OrderedLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self._guard
    }
}

impl<T> Drop for OrderedLockGuard<'_, T> {
    fn drop(&mut self) {
        HELD_LOCKS.with(|stack| {
            let mut held = stack.borrow_mut();
            let popped = held.pop();
            assert_eq!(
                popped,
                Some(self.level),
                "non-LIFO lock release detected: fail-closed lock hierarchy invariant violated"
            );
        });
    }
}

/// Asserts that `L1` is NOT currently held on this thread (for IPC, `L2` probe,
/// SQLite I/O, `busy_timeout`, `sqlite3_close`, process exit, `KernelAccepted`).
pub fn assert_no_l1_held(boundary: &'static str) -> Result<(), ArbitrationError> {
    HELD_LOCKS.with(|stack| {
        let held = stack.borrow();
        if held.contains(&LockLevel::L1) {
            Err(ArbitrationError::L1HeldAcrossForbiddenBoundary { boundary })
        } else {
            Ok(())
        }
    })
}

/// Asserts that NO `L0..L4` lock is held on this thread.
pub fn assert_no_locks_held(boundary: &'static str) -> Result<(), ArbitrationError> {
    HELD_LOCKS.with(|stack| {
        let held = stack.borrow();
        if held.is_empty() {
            Ok(())
        } else {
            Err(ArbitrationError::LocksHeldAcrossForbiddenBoundary {
                held: held.clone(),
                boundary,
            })
        }
    })
}

/// Asserts `L3` is NOT held before `Admission` enters `L1`.
pub fn assert_l3_closed_before_admission() -> Result<(), ArbitrationError> {
    HELD_LOCKS.with(|stack| {
        if stack.borrow().contains(&LockLevel::L3) {
            Err(ArbitrationError::L3HeldDuringAdmission)
        } else {
            Ok(())
        }
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReclaimReason {
    AdmissionRejectedClosed,
    SpawnAdmitTimeout,
    PendingAdmitTimeoutCrash,
    HandleCloseCrashP012,
    RestoreDrain,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkerAdmissionState {
    SpawnedUnregistered {
        handle_token: u64,
        registered_at_ms: u64,
    },
    PendingAdmission {
        opened_db_handle: bool,
        admitted_at_ms: u64,
    },
    Admitted {
        db_handle_open: bool,
    },
    ClosingOutsideL1,
    Reclaimed {
        reason: ReclaimReason,
    },
}

impl WorkerAdmissionState {
    fn label(&self) -> &'static str {
        match self {
            Self::SpawnedUnregistered { .. } => "SPAWNED_UNREGISTERED",
            Self::PendingAdmission { .. } => "PENDING_ADMISSION",
            Self::Admitted { .. } => "ADMITTED",
            Self::ClosingOutsideL1 => "CLOSING_OUTSIDE_L1",
            Self::Reclaimed { .. } => "RECLAIMED",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RestoreState {
    Idle,
    RestorePending { restore_op_id: String },
    Replacing { restore_op_id: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDecision {
    Admitted,
    RejectedCloseHandleOutsideL1,
}

#[derive(Debug)]
pub struct AdmissionState {
    pub admission_closed: bool,
    pub open_db_handle_count: usize,
    pub restore_state: RestoreState,
    pub workers: BTreeMap<String, WorkerAdmissionState>,
}

impl Default for AdmissionState {
    fn default() -> Self {
        Self {
            admission_closed: false,
            open_db_handle_count: 0,
            restore_state: RestoreState::Idle,
            workers: BTreeMap::new(),
        }
    }
}

/// Coordinates Launcher pre-registration, `Admission` handle close outside
/// `L1`, `P0-12` crash-reclaim count decrement, and `Restore` drain.
pub struct WorkerAdmissionCoordinator {
    l1_state: Mutex<AdmissionState>,
    t_spawn_admit_ms: u64,
    t_admit_ms: u64,
}

impl WorkerAdmissionCoordinator {
    pub fn new(t_spawn_admit_ms: u64, t_admit_ms: u64) -> Self {
        Self {
            l1_state: Mutex::new(AdmissionState::default()),
            t_spawn_admit_ms,
            t_admit_ms,
        }
    }

    /// Launcher pre-registration (`SPAWNED_UNREGISTERED`) before worker resume.
    pub fn launcher_preregister(
        &self,
        worker_id: impl Into<String>,
        handle_token: u64,
        now_ms: u64,
    ) -> Result<(), ArbitrationError> {
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        l1.workers.insert(
            worker_id.into(),
            WorkerAdmissionState::SpawnedUnregistered {
                handle_token,
                registered_at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Worker begins `PendingAdmission` (optionally after opening a DB handle
    /// prior to `Admission` check).
    pub fn begin_pending_admission(
        &self,
        worker_id: &str,
        opened_db_handle: bool,
        now_ms: u64,
    ) -> Result<(), ArbitrationError> {
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        let current = l1
            .workers
            .get(worker_id)
            .ok_or_else(|| ArbitrationError::UnknownWorker(worker_id.to_owned()))?;
        if !matches!(current, WorkerAdmissionState::SpawnedUnregistered { .. }) {
            return Err(ArbitrationError::InvalidStateTransition {
                worker_id: worker_id.to_owned(),
                from: current.label(),
                to: "PENDING_ADMISSION",
            });
        }
        if opened_db_handle {
            l1.open_db_handle_count += 1;
        }
        l1.workers.insert(
            worker_id.to_owned(),
            WorkerAdmissionState::PendingAdmission {
                opened_db_handle,
                admitted_at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// `Admission` requires `L3 Shared` to be closed BEFORE entering `L1`.
    /// If `admission_closed` is true, transitions worker to `ClosingOutsideL1`
    /// so the caller closes SQLite outside `L1` and then calls
    /// `complete_close_handle_outside_l1`.
    pub fn admit_after_closing_l3_shared(
        &self,
        worker_id: &str,
    ) -> Result<AdmissionDecision, ArbitrationError> {
        assert_l3_closed_before_admission()?;
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        let current = l1
            .workers
            .get(worker_id)
            .ok_or_else(|| ArbitrationError::UnknownWorker(worker_id.to_owned()))?
            .clone();

        let opened_db_handle = match current {
            WorkerAdmissionState::PendingAdmission {
                opened_db_handle, ..
            } => opened_db_handle,
            other => {
                return Err(ArbitrationError::InvalidStateTransition {
                    worker_id: worker_id.to_owned(),
                    from: other.label(),
                    to: "ADMITTED",
                });
            }
        };

        if l1.admission_closed {
            if opened_db_handle {
                l1.workers
                    .insert(worker_id.to_owned(), WorkerAdmissionState::ClosingOutsideL1);
            } else {
                l1.workers.insert(
                    worker_id.to_owned(),
                    WorkerAdmissionState::Reclaimed {
                        reason: ReclaimReason::AdmissionRejectedClosed,
                    },
                );
            }
            return Ok(AdmissionDecision::RejectedCloseHandleOutsideL1);
        }

        if !opened_db_handle {
            l1.open_db_handle_count += 1;
        }
        l1.workers.insert(
            worker_id.to_owned(),
            WorkerAdmissionState::Admitted {
                db_handle_open: true,
            },
        );
        Ok(AdmissionDecision::Admitted)
    }

    /// Closes the SQLite handle strictly OUTSIDE `L1`, then re-enters `L1` to
    /// atomically decrement `open_db_handle_count` and mark `RECLAIMED`.
    pub fn complete_close_handle_outside_l1<F>(
        &self,
        worker_id: &str,
        close_sqlite_outside_l1: F,
    ) -> Result<(), ArbitrationError>
    where
        F: FnOnce(),
    {
        assert_no_l1_held("sqlite3_close")?;
        close_sqlite_outside_l1();

        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        match l1.workers.get(worker_id) {
            Some(WorkerAdmissionState::ClosingOutsideL1)
            | Some(WorkerAdmissionState::Admitted {
                db_handle_open: true,
            }) => {
                l1.open_db_handle_count = l1.open_db_handle_count.saturating_sub(1);
                l1.workers.insert(
                    worker_id.to_owned(),
                    WorkerAdmissionState::Reclaimed {
                        reason: ReclaimReason::AdmissionRejectedClosed,
                    },
                );
                Ok(())
            }
            Some(WorkerAdmissionState::Reclaimed { .. }) => Ok(()),
            Some(other) => Err(ArbitrationError::InvalidStateTransition {
                worker_id: worker_id.to_owned(),
                from: other.label(),
                to: "RECLAIMED",
            }),
            None => Err(ArbitrationError::UnknownWorker(worker_id.to_owned())),
        }
    }

    /// `P0-12`: Reaps expired `SPAWNED_UNREGISTERED`, `PENDING_ADMISSION`, or
    /// crashed `CLOSING_OUTSIDE_L1` workers and atomically decrements
    /// `open_db_handle_count` when transitioning to `RECLAIMED`.
    pub fn reap_expired_or_crashed(
        &self,
        now_ms: u64,
        crashed_worker_ids: &[&str],
    ) -> Result<Vec<String>, ArbitrationError> {
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        let mut reclaimed = Vec::new();
        let keys: Vec<String> = l1.workers.keys().cloned().collect();

        for wid in keys {
            let is_crashed = crashed_worker_ids.contains(&wid.as_str());
            let Some(state) = l1.workers.get(&wid).cloned() else {
                continue;
            };
            match state {
                WorkerAdmissionState::SpawnedUnregistered {
                    registered_at_ms, ..
                } if is_crashed
                    || now_ms.saturating_sub(registered_at_ms) >= self.t_spawn_admit_ms =>
                {
                    l1.workers.insert(
                        wid.clone(),
                        WorkerAdmissionState::Reclaimed {
                            reason: ReclaimReason::SpawnAdmitTimeout,
                        },
                    );
                    reclaimed.push(wid);
                }
                WorkerAdmissionState::PendingAdmission {
                    opened_db_handle,
                    admitted_at_ms,
                } if is_crashed || now_ms.saturating_sub(admitted_at_ms) >= self.t_admit_ms => {
                    if opened_db_handle {
                        l1.open_db_handle_count = l1.open_db_handle_count.saturating_sub(1);
                    }
                    l1.workers.insert(
                        wid.clone(),
                        WorkerAdmissionState::Reclaimed {
                            reason: ReclaimReason::PendingAdmitTimeoutCrash,
                        },
                    );
                    reclaimed.push(wid);
                }
                WorkerAdmissionState::ClosingOutsideL1 if is_crashed => {
                    l1.open_db_handle_count = l1.open_db_handle_count.saturating_sub(1);
                    l1.workers.insert(
                        wid.clone(),
                        WorkerAdmissionState::Reclaimed {
                            reason: ReclaimReason::HandleCloseCrashP012,
                        },
                    );
                    reclaimed.push(wid);
                }
                WorkerAdmissionState::Admitted { db_handle_open } if is_crashed => {
                    if db_handle_open {
                        l1.open_db_handle_count = l1.open_db_handle_count.saturating_sub(1);
                    }
                    l1.workers.insert(
                        wid.clone(),
                        WorkerAdmissionState::Reclaimed {
                            reason: ReclaimReason::HandleCloseCrashP012,
                        },
                    );
                    reclaimed.push(wid);
                }
                _ => {}
            }
        }
        Ok(reclaimed)
    }

    /// `Restore`: sets `RESTORE_PENDING` and `admission_closed = true` inside
    /// `L1`, then releases `L1` so caller drains/kills workers outside `L1`.
    pub fn begin_restore(&self, restore_op_id: impl Into<String>) -> Result<(), ArbitrationError> {
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        l1.admission_closed = true;
        l1.restore_state = RestoreState::RestorePending {
            restore_op_id: restore_op_id.into(),
        };
        Ok(())
    }

    /// Enters `REPLACING` only after `open_db_handle_count == 0` AND while
    /// holding `L3 Exclusive` (which is acquired after releasing `L1` or via
    /// `L1 ≺ L3` ordering).
    pub fn enter_replacing(
        &self,
        restore_op_id: &str,
        l3_exclusive_mutex: &Mutex<()>,
    ) -> Result<(), ArbitrationError> {
        let mut l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        if !matches!(&l1.restore_state, RestoreState::RestorePending { restore_op_id: id } if id == restore_op_id)
        {
            return Err(ArbitrationError::RestoreNotPending);
        }
        if l1.open_db_handle_count != 0 {
            return Err(ArbitrationError::OpenHandlesRemaining(
                l1.open_db_handle_count,
            ));
        }
        let _l3 = OrderedLockGuard::lock(LockLevel::L3, l3_exclusive_mutex)?;
        l1.restore_state = RestoreState::Replacing {
            restore_op_id: restore_op_id.to_owned(),
        };
        Ok(())
    }

    pub fn open_db_handle_count(&self) -> Result<usize, ArbitrationError> {
        let l1 = OrderedLockGuard::lock(LockLevel::L1, &self.l1_state)?;
        Ok(l1.open_db_handle_count)
    }
}

/// Bounded `Executor` queue with irreversible `BROKEN` state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorError {
    QueueFull,
    Broken,
    Poisoned,
}

#[derive(Debug)]
struct ExecutorInner<T> {
    capacity: usize,
    broken: bool,
    queue: VecDeque<T>,
}

pub struct BoundedExecutor<T> {
    inner: Arc<Mutex<ExecutorInner<T>>>,
}

impl<T> BoundedExecutor<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ExecutorInner {
                capacity,
                broken: false,
                queue: VecDeque::with_capacity(capacity),
            })),
        }
    }

    pub fn submit(&self, item: T) -> Result<(), ExecutorError> {
        let mut guard = self.inner.lock().map_err(|_| ExecutorError::Poisoned)?;
        if guard.broken {
            return Err(ExecutorError::Broken);
        }
        if guard.queue.len() >= guard.capacity {
            return Err(ExecutorError::QueueFull);
        }
        guard.queue.push_back(item);
        Ok(())
    }

    pub fn pop(&self) -> Result<Option<T>, ExecutorError> {
        let mut guard = self.inner.lock().map_err(|_| ExecutorError::Poisoned)?;
        if guard.broken {
            return Err(ExecutorError::Broken);
        }
        Ok(guard.queue.pop_front())
    }

    /// Irreversibly transitions the executor to `BROKEN` and drops queued items.
    pub fn mark_broken(&self) -> Result<usize, ExecutorError> {
        let mut guard = self.inner.lock().map_err(|_| ExecutorError::Poisoned)?;
        guard.broken = true;
        let dropped = guard.queue.len();
        guard.queue.clear();
        Ok(dropped)
    }

    pub fn is_broken(&self) -> Result<bool, ExecutorError> {
        let guard = self.inner.lock().map_err(|_| ExecutorError::Poisoned)?;
        Ok(guard.broken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue28_reap_expired_or_crashed_reclaims_admitted_db_handle_count() {
        let coord = WorkerAdmissionCoordinator::new(1_000, 1_000);
        coord.launcher_preregister("w-crash", 1, 100).unwrap();
        coord.begin_pending_admission("w-crash", true, 110).unwrap();
        assert_eq!(
            coord.admit_after_closing_l3_shared("w-crash"),
            Ok(AdmissionDecision::Admitted)
        );
        assert_eq!(coord.open_db_handle_count(), Ok(1));

        let reaped = coord.reap_expired_or_crashed(200, &["w-crash"]).unwrap();
        assert_eq!(reaped, vec!["w-crash".to_owned()]);
        assert_eq!(coord.open_db_handle_count(), Ok(0));
    }
}
