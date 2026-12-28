use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::config::LocalOnnxConfig;
use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget, CancelToken, CandidateInput};

pub fn sha256_file_hex(path: &Path) -> GateResult<String> {
    let file = File::open(path).map_err(|e| {
        GateError::new(
            GateSubReason::BackendUnavailable,
            format!("open model: {e}"),
        )
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            GateError::new(
                GateSubReason::BackendUnavailable,
                format!("read model: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

pub trait DecisionBackend: Send + Sync {
    fn kind(&self) -> BackendKind;

    fn score_one(
        &self,
        query: &str,
        candidate: &CandidateInput,
        budget: &CallBudget,
        cancel: &CancelToken,
    ) -> GateResult<f64>;

    fn score_batch(
        &self,
        query: &str,
        candidates: &[CandidateInput],
        stride: usize,
        budget: &CallBudget,
        cancel: &CancelToken,
    ) -> GateResult<Vec<f64>> {
        let step = stride.max(1);
        let mut out = Vec::with_capacity(candidates.len());
        for (idx, cand) in candidates.iter().enumerate() {
            if idx % step == 0 {
                if cancel.is_cancelled() {
                    return Err(GateError::new(GateSubReason::Cancelled, "cancelled"));
                }
                if budget.is_exhausted() {
                    return Err(GateError::new(
                        GateSubReason::BudgetExhausted,
                        "budget exhausted",
                    ));
                }
            }
            out.push(self.score_one(query, cand, budget, cancel)?);
        }
        Ok(out)
    }
}

/// Wave 1 deterministic contract baseline shell for `BackendKind::LocalOnnx`.
///
/// This implementation introduces zero additional external dependencies:
/// - On startup (`LocalOnnxBackend::new`), it verifies the configured model file's SHA-256 digest.
/// - During scoring (`DecisionBackend::score_one`), it runs a deterministic lexical/feature
///   scoring kernel (Jaccard overlap blended with mean feature `tanh`).
///
/// Real ONNX Runtime session loading and inference execution will be integrated in a
/// follow-up work item while preserving this public trait and constructor contract.
#[derive(Debug, Clone)]
pub struct LocalOnnxBackend {
    pub config: LocalOnnxConfig,
}

impl LocalOnnxBackend {
    pub fn new(cfg: LocalOnnxConfig) -> GateResult<Self> {
        let actual = sha256_file_hex(&cfg.model_path)?;
        if !actual.eq_ignore_ascii_case(&cfg.model_sha256) {
            return Err(GateError::new(
                GateSubReason::ModelDigestMismatch,
                "model sha256 mismatch",
            ));
        }
        Ok(Self { config: cfg })
    }
}

fn tokenize(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut ascii_buf = String::new();
    let mut prev_non_ascii: Option<char> = None;

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            prev_non_ascii = None;
            ascii_buf.push(ch.to_ascii_lowercase());
        } else {
            if !ascii_buf.is_empty() {
                tokens.insert(std::mem::take(&mut ascii_buf));
            }
            if ch.is_alphanumeric() {
                let mut uni = String::with_capacity(ch.len_utf8());
                uni.push(ch);
                tokens.insert(uni);
                if let Some(prev) = prev_non_ascii {
                    let mut bi = String::with_capacity(prev.len_utf8() + ch.len_utf8());
                    bi.push(prev);
                    bi.push(ch);
                    tokens.insert(bi);
                }
                prev_non_ascii = Some(ch);
            } else {
                prev_non_ascii = None;
            }
        }
    }

    if !ascii_buf.is_empty() {
        tokens.insert(ascii_buf);
    }

    tokens
}

impl DecisionBackend for LocalOnnxBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::LocalOnnx
    }

    fn score_one(
        &self,
        query: &str,
        candidate: &CandidateInput,
        budget: &CallBudget,
        cancel: &CancelToken,
    ) -> GateResult<f64> {
        if cancel.is_cancelled() {
            return Err(GateError::new(GateSubReason::Cancelled, "cancelled"));
        }
        if budget.is_exhausted() {
            return Err(GateError::new(
                GateSubReason::BudgetExhausted,
                "budget exhausted",
            ));
        }
        let q = tokenize(query);
        let t = tokenize(&candidate.text);
        let union = q.union(&t).count();
        let jaccard = if union == 0 {
            0.0
        } else {
            (q.intersection(&t).count() as f64) / (union as f64)
        };
        let score = if let Some(feats) = &candidate.features {
            let mut sum = 0.0_f64;
            for &raw in feats {
                let v = f64::from(raw);
                if !v.is_finite() {
                    return Err(GateError::new(
                        GateSubReason::NonFiniteScoreOutput,
                        "non-finite feature",
                    ));
                }
                sum += v;
            }
            let mean = if feats.is_empty() {
                0.0
            } else {
                sum / (feats.len() as f64)
            };
            0.7 * (2.0 * jaccard - 1.0) + 0.3 * mean.tanh()
        } else {
            2.0 * jaccard - 1.0
        };
        if !score.is_finite() {
            return Err(GateError::new(
                GateSubReason::NonFiniteScoreOutput,
                "non-finite score",
            ));
        }
        Ok(score)
    }
}
