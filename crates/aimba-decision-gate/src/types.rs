use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    LocalOnnx,
    HttpSystemOne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatePath {
    Standard,
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    L0Normal,
    L1Elevated,
    L2CapConfidence,
    L3SecurityOnly,
}

#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CallBudget {
    deadline: Instant,
}

impl CallBudget {
    pub fn from_timeout_ms(timeout_ms: u64) -> Self {
        Self {
            deadline: Instant::now() + Duration::from_millis(timeout_ms),
        }
    }

    pub fn remaining_budget_ms(&self) -> u64 {
        let now = Instant::now();
        if now >= self.deadline {
            0
        } else {
            (self.deadline - now).as_millis() as u64
        }
    }

    pub fn is_exhausted(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateInput {
    pub scope: String,
    pub doc_id: String,
    pub chunk_id: String,
    pub text: String,
    pub features: Option<Vec<f32>>,
    pub hard_floor: bool,
}

#[derive(Debug, Clone)]
pub struct GateRequest {
    pub expected_scope: String,
    pub query: String,
    pub path: GatePath,
    pub pressure: PressureLevel,
    pub available_memory_mb: u64,
    pub budget: CallBudget,
    pub cancel: CancelToken,
    pub candidates: Vec<CandidateInput>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredDecision {
    pub doc_id: String,
    pub chunk_id: String,
    pub raw_logit: f64,
    pub calibrated_prob: f64,
    pub quantized_score: i64,
    pub hard_floor_protected: bool,
    pub l2_capped: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateResponse {
    pub backend_kind: BackendKind,
    pub decisions: Vec<ScoredDecision>,
    pub evaluated_count: usize,
    pub remaining_budget_ms: u64,
}
