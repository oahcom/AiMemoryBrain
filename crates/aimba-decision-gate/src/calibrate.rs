use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::ScoredDecision;

pub fn calibrate_prob(raw_logit: f64, z0: f64, t_eff: f64) -> GateResult<f64> {
    if !raw_logit.is_finite() || !z0.is_finite() || !t_eff.is_finite() || t_eff <= 0.0 {
        return Err(GateError::new(
            GateSubReason::NonFiniteScoreOutput,
            "calibration inputs must be finite and t_eff > 0",
        ));
    }
    let x = ((raw_logit - z0) / t_eff).clamp(-20.0, 20.0);
    let prob = 1.0 / (1.0 + (-x).exp());
    if !prob.is_finite() {
        return Err(GateError::new(
            GateSubReason::NonFiniteScoreOutput,
            "calibrated probability is non-finite",
        ));
    }
    Ok(prob)
}

pub fn quantize_prob(prob: f64) -> i64 {
    (prob * 1_000_000.0).round() as i64
}

pub fn rank_decisions(items: &mut [ScoredDecision]) {
    items.sort_by(|a, b| {
        b.quantized_score
            .cmp(&a.quantized_score)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
            .then_with(|| a.chunk_id.cmp(&b.chunk_id))
    });
}
