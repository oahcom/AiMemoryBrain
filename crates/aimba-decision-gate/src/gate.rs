use std::sync::Arc;

use crate::backend::DecisionBackend;
use crate::calibrate::{calibrate_prob, quantize_prob, rank_decisions};
use crate::config::{ExecMode, GateConfig};
use crate::error::{GateError, GateResult, GateSubReason};
use crate::executor::WorkerPool;
use crate::types::{
    BackendKind, CallBudget, GatePath, GateRequest, GateResponse, PressureLevel, ScoredDecision,
};

pub struct DecisionGate {
    config: GateConfig,
    backend: Arc<dyn DecisionBackend>,
    standard_pool: Option<WorkerPool>,
    security_pool: Option<WorkerPool>,
}

impl DecisionGate {
    pub fn new(config: GateConfig, backend: Arc<dyn DecisionBackend>) -> GateResult<Self> {
        config.validate()?;
        if config.backend_kind != backend.kind() {
            return Err(GateError::config_invalid(
                "config.backend_kind does not match backend.kind()",
            ));
        }
        let (standard_pool, security_pool) = match config.exec_mode {
            ExecMode::Inline => (None, None),
            ExecMode::CpuPool => (
                Some(WorkerPool::new(
                    config.cpu_pool_workers,
                    config.cpu_pool_queue_cap,
                )),
                Some(WorkerPool::new(
                    config.security_pool_workers,
                    config.security_pool_queue_cap,
                )),
            ),
        };
        Ok(Self {
            config,
            backend,
            standard_pool,
            security_pool,
        })
    }

    pub fn default_budget(&self) -> CallBudget {
        self.config.default_budget()
    }

    pub fn evaluate(&self, req: GateRequest) -> GateResult<GateResponse> {
        if req.path == GatePath::Security && self.backend.kind() != BackendKind::LocalOnnx {
            return Err(GateError::new(
                GateSubReason::SecurityPayloadEgressDenied,
                "security path requires local_onnx backend",
            ));
        }
        if req.candidates.is_empty() {
            return Err(GateError::new(
                GateSubReason::EmptyBatch,
                "empty candidate batch",
            ));
        }
        if req.candidates.len() > self.config.max_candidates {
            return Err(GateError::new(
                GateSubReason::MaxCandidatesExceeded,
                "max candidates exceeded",
            ));
        }
        if req.expected_scope.trim().is_empty() {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "empty expected_scope",
            ));
        }

        for (idx, cand) in req.candidates.iter().enumerate() {
            if cand.scope != req.expected_scope {
                return Err(GateError::new(
                    GateSubReason::CrossScopeBatchRejected,
                    format!("cross-scope candidate at index {idx}"),
                ));
            }
            if let Some(feats) = &cand.features {
                if feats.is_empty() {
                    return Err(GateError::new(
                        GateSubReason::InvalidInput,
                        "empty features",
                    ));
                }
                let mut norm_sq = 0.0_f64;
                for &raw in feats {
                    let v = f64::from(raw);
                    if !v.is_finite() {
                        return Err(GateError::new(
                            GateSubReason::InvalidInput,
                            "non-finite feature",
                        ));
                    }
                    norm_sq += v * v;
                }
                if norm_sq <= 0.0 {
                    return Err(GateError::new(
                        GateSubReason::InvalidInput,
                        "zero feature norm",
                    ));
                }
            }
        }

        if req.pressure == PressureLevel::L3SecurityOnly {
            if req.path != GatePath::Security {
                return Err(GateError::new(
                    GateSubReason::MemoryPressureShed,
                    "shed non-security path at L3",
                ));
            }
            if req.available_memory_mb < self.config.security_gate_reserved_mb {
                return Err(GateError::new(
                    GateSubReason::MemoryPressureShed,
                    "insufficient reserved security memory",
                ));
            }
        }

        let stride = self.config.cancel_check_stride.max(1);
        let raw_scores = match self.config.exec_mode {
            ExecMode::Inline => self.backend.score_batch(
                &req.query,
                &req.candidates,
                stride,
                &req.budget,
                &req.cancel,
            )?,
            ExecMode::CpuPool => {
                let pool = match req.path {
                    GatePath::Security => self.security_pool.as_ref(),
                    _ => self.standard_pool.as_ref(),
                }
                .ok_or_else(|| {
                    GateError::new(GateSubReason::BackendUnavailable, "worker pool missing")
                })?;
                let backend = Arc::clone(&self.backend);
                let query = req.query.clone();
                let candidates = req.candidates.clone();
                let budget = req.budget;
                let cancel = req.cancel.clone();
                pool.try_execute(&req.budget, &req.cancel, move || {
                    backend.score_batch(&query, &candidates, stride, &budget, &cancel)
                })?
            }
        };

        let evaluated_count = req.candidates.len();
        let mut decisions = Vec::with_capacity(evaluated_count);
        let cap_l2 = req.pressure == PressureLevel::L2CapConfidence;
        for (cand, raw_logit) in req.candidates.iter().zip(raw_scores) {
            let mut calibrated_prob =
                calibrate_prob(raw_logit, self.config.calib_z0, self.config.calib_t_eff)?;
            let mut l2_capped = false;
            if cap_l2 && calibrated_prob > self.config.l2_conf_cap {
                calibrated_prob = self.config.l2_conf_cap;
                l2_capped = true;
            }
            let quantized_score = quantize_prob(calibrated_prob);
            decisions.push(ScoredDecision {
                doc_id: cand.doc_id.clone(),
                chunk_id: cand.chunk_id.clone(),
                raw_logit,
                calibrated_prob,
                quantized_score,
                hard_floor_protected: cand.hard_floor,
                l2_capped,
            });
        }
        rank_decisions(&mut decisions);

        Ok(GateResponse {
            backend_kind: self.backend.kind(),
            decisions,
            evaluated_count,
            remaining_budget_ms: req.budget.remaining_budget_ms(),
        })
    }

    pub fn shutdown(&self) {
        if let Some(pool) = &self.standard_pool {
            pool.shutdown();
        }
        if let Some(pool) = &self.security_pool {
            pool.shutdown();
        }
    }

    pub fn active_workers(&self) -> usize {
        self.standard_pool
            .as_ref()
            .map_or(0, WorkerPool::active_workers)
            + self
                .security_pool
                .as_ref()
                .map_or(0, WorkerPool::active_workers)
    }
}
