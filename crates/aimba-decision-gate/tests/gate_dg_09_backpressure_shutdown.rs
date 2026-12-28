use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aimba_decision_gate::backend::DecisionBackend;
use aimba_decision_gate::config::GateConfig;
use aimba_decision_gate::error::{GateError, GateErrorClass, GateResult, GateSubReason};
use aimba_decision_gate::gate::DecisionGate;
use aimba_decision_gate::types::{
    BackendKind, CallBudget, CancelToken, CandidateInput, GatePath, GateRequest, PressureLevel,
};

struct ReleaseOnDrop(Arc<AtomicBool>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct TestBackend {
    calls: Arc<AtomicUsize>,
    entered: Option<Arc<AtomicBool>>,
    release: Option<Arc<AtomicBool>>,
    cancel_at: Option<(usize, CancelToken)>,
    sleep_at: Option<(usize, Duration)>,
}

impl DecisionBackend for TestBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::LocalOnnx
    }

    fn score_one(
        &self,
        query: &str,
        _candidate: &CandidateInput,
        _budget: &CallBudget,
        _cancel: &CancelToken,
    ) -> GateResult<f64> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if query == "block-std" {
            if let Some(ent) = &self.entered {
                ent.store(true, Ordering::SeqCst);
            }
            if let Some(rel) = &self.release {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !rel.load(Ordering::SeqCst) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        if let Some((at, token)) = &self.cancel_at {
            if n == *at {
                token.cancel();
            }
        }
        if let Some((at, dur)) = self.sleep_at {
            if n == at {
                thread::sleep(dur);
            }
        }
        Ok(0.5)
    }
}

fn cands(n: usize) -> Vec<CandidateInput> {
    (0..n)
        .map(|i| CandidateInput {
            scope: "t".into(),
            doc_id: format!("d{i}"),
            chunk_id: format!("c{i}"),
            text: "x".into(),
            features: None,
            hard_floor: false,
        })
        .collect()
}

fn pool_cfg(workers: usize, cap: usize) -> GateConfig {
    let mut map = BTreeMap::new();
    map.insert("AIMBA_DG_CPU_POOL_WORKERS".to_string(), workers.to_string());
    map.insert("AIMBA_DG_CPU_POOL_QUEUE_CAP".to_string(), cap.to_string());
    GateConfig::from_lookup(|k| map.get(k).cloned()).expect("pool config")
}

fn std_req(
    query: &str,
    pressure: PressureLevel,
    n: usize,
    budget_ms: u64,
    cancel: CancelToken,
) -> GateRequest {
    GateRequest {
        expected_scope: "t".into(),
        query: query.into(),
        path: GatePath::Standard,
        pressure,
        available_memory_mb: 1024,
        budget: CallBudget::from_timeout_ms(budget_ms),
        cancel,
        candidates: cands(n),
    }
}

fn saturate_std_pool(
    gate: &Arc<DecisionGate>,
    entered: &Arc<AtomicBool>,
) -> (
    Vec<thread::JoinHandle<GateResult<aimba_decision_gate::types::GateResponse>>>,
    GateError,
    Duration,
) {
    let mut holders = Vec::with_capacity(3);
    let g0 = Arc::clone(gate);
    holders.push(thread::spawn(move || {
        g0.evaluate(std_req(
            "block-std",
            PressureLevel::L0Normal,
            1,
            2_000,
            CancelToken::new(),
        ))
    }));
    let enter_deadline = Instant::now() + Duration::from_secs(2);
    while !entered.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < enter_deadline,
            "worker did not enter block-std"
        );
        thread::yield_now();
    }
    for _ in 0..2 {
        let g = Arc::clone(gate);
        holders.push(thread::spawn(move || {
            g.evaluate(std_req(
                "block-std",
                PressureLevel::L0Normal,
                1,
                2_000,
                CancelToken::new(),
            ))
        }));
    }
    thread::sleep(Duration::from_millis(25));
    let t0 = Instant::now();
    let err = gate
        .evaluate(std_req(
            "overflow",
            PressureLevel::L0Normal,
            1,
            500,
            CancelToken::new(),
        ))
        .expect_err("standard pool must return BusyFallback when saturated");
    (holders, err, t0.elapsed())
}

#[test]
fn dg09_cpu_pool_try_send_busy_fallback() {
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(
        DecisionGate::new(
            pool_cfg(1, 2),
            Arc::new(TestBackend {
                calls: Arc::new(AtomicUsize::new(0)),
                entered: Some(Arc::clone(&entered)),
                release: Some(Arc::clone(&release)),
                cancel_at: None,
                sleep_at: None,
            }),
        )
        .expect("gate"),
    );
    let _guard = ReleaseOnDrop(Arc::clone(&release));

    let (holders, err, elapsed) = saturate_std_pool(&gate, &entered);
    assert!(elapsed < Duration::from_millis(50));
    assert_eq!(err.class(), GateErrorClass::DependencyUnavailable);
    assert_eq!(err.sub_reason(), GateSubReason::BusyFallback);

    release.store(true, Ordering::SeqCst);
    for h in holders {
        let _ = h.join();
    }
    gate.shutdown();
}

#[test]
fn dg09_cancel_check_stride_16_token_and_budget() {
    let calls = Arc::new(AtomicUsize::new(0));
    let cancel = CancelToken::new();
    let gate = DecisionGate::new(
        GateConfig::default(),
        Arc::new(TestBackend {
            calls: Arc::clone(&calls),
            entered: None,
            release: None,
            cancel_at: Some((20, cancel.clone())),
            sleep_at: None,
        }),
    )
    .expect("gate");
    let err = gate
        .evaluate(std_req("q", PressureLevel::L0Normal, 128, 2_000, cancel))
        .expect_err("cancel");
    assert_eq!(err.sub_reason(), GateSubReason::Cancelled);
    assert!(calls.load(Ordering::SeqCst) <= 32);
    gate.shutdown();

    let bcalls = Arc::new(AtomicUsize::new(0));
    let bgate = DecisionGate::new(
        GateConfig::default(),
        Arc::new(TestBackend {
            calls: Arc::clone(&bcalls),
            entered: None,
            release: None,
            cancel_at: None,
            sleep_at: Some((20, Duration::from_millis(60))),
        }),
    )
    .expect("bgate");
    let berr = bgate
        .evaluate(std_req(
            "q",
            PressureLevel::L0Normal,
            128,
            30,
            CancelToken::new(),
        ))
        .expect_err("budget");
    assert_eq!(berr.sub_reason(), GateSubReason::BudgetExhausted);
    assert!(bcalls.load(Ordering::SeqCst) <= 32);
    bgate.shutdown();
}

#[test]
fn dg09_pool_drop_graceful_shutdown_zero_thread_leak() {
    let gate = DecisionGate::new(
        pool_cfg(2, 4),
        Arc::new(TestBackend {
            calls: Arc::new(AtomicUsize::new(0)),
            entered: None,
            release: None,
            cancel_at: None,
            sleep_at: None,
        }),
    )
    .expect("gate");
    let t0 = Instant::now();
    gate.shutdown();
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!(gate.active_workers(), 0);
}

#[test]
fn dg09_sr18_05_l3_security_reserved_isolation() {
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(
        DecisionGate::new(
            pool_cfg(1, 2),
            Arc::new(TestBackend {
                calls: Arc::new(AtomicUsize::new(0)),
                entered: Some(Arc::clone(&entered)),
                release: Some(Arc::clone(&release)),
                cancel_at: None,
                sleep_at: None,
            }),
        )
        .expect("gate"),
    );
    let _guard = ReleaseOnDrop(Arc::clone(&release));

    let (holders, busy, _) = saturate_std_pool(&gate, &entered);
    assert_eq!(busy.class(), GateErrorClass::DependencyUnavailable);
    assert_eq!(busy.sub_reason(), GateSubReason::BusyFallback);

    let sec = gate.evaluate(GateRequest {
        expected_scope: "t".into(),
        query: "sec".into(),
        path: GatePath::Security,
        pressure: PressureLevel::L3SecurityOnly,
        available_memory_mb: 128,
        budget: CallBudget::from_timeout_ms(500),
        cancel: CancelToken::new(),
        candidates: cands(1),
    });
    assert!(sec.is_ok());

    let shed = gate
        .evaluate(std_req(
            "std",
            PressureLevel::L3SecurityOnly,
            1,
            500,
            CancelToken::new(),
        ))
        .expect_err("shed");
    assert_eq!(shed.class(), GateErrorClass::DependencyUnavailable);
    assert_eq!(shed.sub_reason(), GateSubReason::MemoryPressureShed);

    release.store(true, Ordering::SeqCst);
    for h in holders {
        let _ = h.join();
    }
    gate.shutdown();
}
