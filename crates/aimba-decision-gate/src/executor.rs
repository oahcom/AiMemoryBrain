use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{CallBudget, CancelToken};

type Job = Box<dyn FnOnce() + Send + 'static>;

struct ActiveGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct WorkerPool {
    sender: Mutex<Option<SyncSender<Job>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    active: Arc<AtomicUsize>,
}

impl WorkerPool {
    pub fn new(num_workers: usize, queue_cap: usize) -> Self {
        let count = num_workers.max(1);
        let (tx, rx) = sync_channel::<Job>(queue_cap.max(1));
        let rx = Arc::new(Mutex::new(rx));
        let active = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::with_capacity(count);
        for _ in 0..count {
            let rx_c = Arc::clone(&rx);
            let active_c = Arc::clone(&active);
            let handle = thread::spawn(move || {
                active_c.fetch_add(1, Ordering::AcqRel);
                let _guard = ActiveGuard { active: active_c };
                loop {
                    let job = {
                        let Ok(guard) = rx_c.lock() else {
                            break;
                        };
                        guard.recv()
                    };
                    match job {
                        Ok(task) => {
                            let _ = catch_unwind(AssertUnwindSafe(task));
                        }
                        Err(_) => break,
                    }
                }
            });
            workers.push(handle);
        }
        Self {
            sender: Mutex::new(Some(tx)),
            workers: Mutex::new(workers),
            active,
        }
    }

    pub fn try_execute<F, R>(
        &self,
        budget: &CallBudget,
        cancel: &CancelToken,
        f: F,
    ) -> GateResult<R>
    where
        F: FnOnce() -> GateResult<R> + Send + 'static,
        R: Send + 'static,
    {
        if cancel.is_cancelled() {
            return Err(GateError::new(
                GateSubReason::Cancelled,
                "request cancelled before enqueue",
            ));
        }
        if budget.is_exhausted() {
            return Err(GateError::new(
                GateSubReason::BudgetExhausted,
                "budget exhausted before enqueue",
            ));
        }

        let (res_tx, res_rx) = sync_channel(1);
        let cancel_for_job = cancel.clone();
        let budget_for_job = *budget;
        let job: Job = Box::new(move || {
            if cancel_for_job.is_cancelled() {
                let _ = res_tx.send(Err(GateError::new(
                    GateSubReason::Cancelled,
                    "request cancelled before execution",
                )));
                return;
            }
            if budget_for_job.is_exhausted() {
                let _ = res_tx.send(Err(GateError::new(
                    GateSubReason::BudgetExhausted,
                    "budget exhausted before execution",
                )));
                return;
            }
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(_) => Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "decision gate worker caught panic",
                )),
            };
            let _ = res_tx.send(result);
        });

        let send_res = {
            let guard = self.sender.lock().map_err(|_| {
                GateError::new(
                    GateSubReason::ConcurrentStateConflict,
                    "pool sender poisoned",
                )
            })?;
            let Some(tx) = guard.as_ref() else {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "worker pool shut down",
                ));
            };
            tx.try_send(job)
        };
        match send_res {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(GateError::new(
                    GateSubReason::BusyFallback,
                    "pool queue full",
                ));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "pool disconnected",
                ));
            }
        }

        loop {
            let wait_slice = Duration::from_millis(budget.remaining_budget_ms().clamp(1, 5));
            match res_rx.recv_timeout(wait_slice) {
                Ok(res) => return res,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(GateError::new(
                        GateSubReason::BackendUnavailable,
                        "worker dropped",
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if cancel.is_cancelled() {
                        return Err(GateError::new(
                            GateSubReason::Cancelled,
                            "request cancelled while waiting for worker",
                        ));
                    }
                    if budget.is_exhausted() {
                        return Err(GateError::new(
                            GateSubReason::BudgetExhausted,
                            "budget exhausted while waiting for worker",
                        ));
                    }
                }
            }
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut tx_guard) = self.sender.lock() {
            tx_guard.take();
        }
        let mut guard = self
            .workers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let handles: Vec<JoinHandle<()>> = guard.drain(..).collect();
        drop(guard);
        for handle in handles {
            let _ = handle.join();
        }
    }

    pub fn active_workers(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
