use std::time::Duration;

/// Minimum number of collected samples required for a stability assessment.
///
/// These samples are collected within the benchmark measurement loop and do
/// not represent independent process-level repetitions.
pub const MINIMUM_REPETITIONS: usize = 5;

/// Maximum permitted median absolute deviation relative to the sample median.
///
/// [待实测校准] This threshold is provisional and must be validated on the
/// dedicated calibration host.
pub const RELATIVE_MAD_THRESHOLD: f64 = 0.05;

/// Normal-approximation critical value for a two-sided 95% confidence interval.
const Z_CRITICAL_95: f64 = 1.959_963_984_540_054;

/// Result of assessing the consistency of a set of collected benchmark samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StabilityVerdict {
    Stable,
    Unstable { reason: String },
    InsufficientSamples { have: usize, need: usize },
}

/// Two-sided 95% confidence interval summary for a sample distribution (in nanoseconds).
#[derive(Clone, Debug, PartialEq)]
pub struct ConfidenceInterval {
    pub sample_count: usize,
    pub mean_ns: f64,
    pub median_ns: f64,
    pub std_dev_ns: f64,
    pub ci_95_lower_ns: f64,
    pub ci_95_upper_ns: f64,
}

/// Conventional practical effect-size magnitude bands for Cohen's d.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectMagnitude {
    Negligible,
    Small,
    Medium,
    Large,
}

/// Practical effect size comparing a candidate distribution against a baseline.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectSize {
    pub cohens_d: f64,
    pub relative_delta_pct: f64,
    pub median_delta_ns: f64,
    pub magnitude: EffectMagnitude,
}

/// Statistical significance and effect-size report comparing two sample sets.
#[derive(Clone, Debug, PartialEq)]
pub struct SignificanceReport {
    pub baseline: ConfidenceInterval,
    pub candidate: ConfidenceInterval,
    pub effect_size: EffectSize,
    pub required_sample_count: usize,
    pub meets_significance_sample_count: bool,
    pub statistically_distinct_95: bool,
}

/// Assesses sample stability using the relative median absolute deviation.
pub fn assess_stability(samples: &[Duration]) -> StabilityVerdict {
    if samples.len() < MINIMUM_REPETITIONS {
        return StabilityVerdict::InsufficientSamples {
            have: samples.len(),
            need: MINIMUM_REPETITIONS,
        };
    }

    let mut values: Vec<f64> = samples.iter().map(Duration::as_secs_f64).collect();
    values.sort_by(f64::total_cmp);

    let Some(median_value) = median(&values) else {
        return StabilityVerdict::Unstable {
            reason: "Unable to calculate the sample median".to_owned(),
        };
    };

    if median_value <= 0.0 {
        return StabilityVerdict::Unstable {
            reason: "The sample median must be greater than zero".to_owned(),
        };
    }

    let mut deviations: Vec<f64> = values
        .iter()
        .map(|value| (value - median_value).abs())
        .collect();
    deviations.sort_by(f64::total_cmp);

    let Some(median_absolute_deviation) = median(&deviations) else {
        return StabilityVerdict::Unstable {
            reason: "Unable to calculate the median absolute deviation".to_owned(),
        };
    };

    let relative_median_deviation = median_absolute_deviation / median_value;

    if relative_median_deviation <= RELATIVE_MAD_THRESHOLD {
        StabilityVerdict::Stable
    } else {
        StabilityVerdict::Unstable {
            reason: format!(
                "Relative median absolute deviation {relative_median_deviation:.4} exceeds threshold {RELATIVE_MAD_THRESHOLD:.4}"
            ),
        }
    }
}

/// Enforces the stability gate in strict fail-closed mode.
///
/// Both `Unstable` and `InsufficientSamples` return `Err` so a calibration job
/// cannot silently pass without meeting the stability precondition.
pub fn enforce_stability(scenario: &str, verdict: &StabilityVerdict) -> Result<(), String> {
    match verdict {
        StabilityVerdict::Stable => Ok(()),
        StabilityVerdict::Unstable { reason } => Err(format!(
            "{scenario}: calibration stability gate failed closed (Unstable): {reason}"
        )),
        StabilityVerdict::InsufficientSamples { have, need } => Err(format!(
            "{scenario}: calibration stability gate failed closed (InsufficientSamples: have {have}, need {need})"
        )),
    }
}

/// Enforces fail-closed rejection of `StabilityVerdict::Unstable` while allowing
/// `InsufficientSamples` in single-iteration smoke-test runs (e.g. `cargo test`).
pub fn enforce_not_unstable(scenario: &str, verdict: &StabilityVerdict) -> Result<(), String> {
    match verdict {
        StabilityVerdict::Unstable { reason } => Err(format!(
            "{scenario}: calibration stability gate failed closed (Unstable): {reason}"
        )),
        StabilityVerdict::Stable | StabilityVerdict::InsufficientSamples { .. } => Ok(()),
    }
}

/// Computes the mean, median, sample standard deviation, and two-sided 95%
/// confidence interval of `samples` in nanoseconds.
pub fn summarize_confidence_interval(samples: &[Duration]) -> Option<ConfidenceInterval> {
    if samples.is_empty() {
        return None;
    }

    let mut values_ns: Vec<f64> = samples
        .iter()
        .map(|duration| duration.as_secs_f64() * 1_000_000_000.0)
        .collect();
    values_ns.sort_by(f64::total_cmp);

    let n = values_ns.len();
    let mean_ns = values_ns.iter().sum::<f64>() / (n as f64);
    let median_ns = median(&values_ns)?;

    let std_dev_ns = if n > 1 {
        let sum_sq = values_ns
            .iter()
            .map(|value| {
                let diff = value - mean_ns;
                diff * diff
            })
            .sum::<f64>();
        (sum_sq / ((n - 1) as f64)).sqrt()
    } else {
        0.0
    };

    let standard_error = std_dev_ns / (n as f64).sqrt();
    let margin = Z_CRITICAL_95 * standard_error;

    Some(ConfidenceInterval {
        sample_count: n,
        mean_ns,
        median_ns,
        std_dev_ns,
        ci_95_lower_ns: (mean_ns - margin).max(0.0),
        ci_95_upper_ns: mean_ns + margin,
    })
}

/// Classifies the magnitude of Cohen's d using standard practical thresholds.
pub fn classify_effect_magnitude(cohens_d: f64) -> EffectMagnitude {
    let abs_d = cohens_d.abs();
    if abs_d < 0.2 {
        EffectMagnitude::Negligible
    } else if abs_d < 0.5 {
        EffectMagnitude::Small
    } else if abs_d < 0.8 {
        EffectMagnitude::Medium
    } else {
        EffectMagnitude::Large
    }
}

/// Compares a baseline sample set against a candidate sample set, reporting
/// 95% confidence intervals, Cohen's d practical effect size, and whether both
/// arms satisfy `required_sample_count` (typically `SIGNIFICANCE_SAMPLE_COUNT`).
pub fn analyze_significance(
    baseline_samples: &[Duration],
    candidate_samples: &[Duration],
    required_sample_count: usize,
) -> Result<SignificanceReport, String> {
    if baseline_samples.len() < 2 || candidate_samples.len() < 2 {
        return Err(format!(
            "significance analysis requires at least 2 samples per arm (got baseline={}, candidate={})",
            baseline_samples.len(),
            candidate_samples.len()
        ));
    }

    let baseline = summarize_confidence_interval(baseline_samples)
        .ok_or_else(|| "unable to summarize baseline samples".to_owned())?;
    let candidate = summarize_confidence_interval(candidate_samples)
        .ok_or_else(|| "unable to summarize candidate samples".to_owned())?;

    let n_a = baseline.sample_count as f64;
    let n_b = candidate.sample_count as f64;
    let var_a = baseline.std_dev_ns * baseline.std_dev_ns;
    let var_b = candidate.std_dev_ns * candidate.std_dev_ns;
    let pooled_var = ((n_a - 1.0) * var_a + (n_b - 1.0) * var_b) / (n_a + n_b - 2.0);
    let pooled_sd = pooled_var.sqrt();

    let mean_delta = candidate.mean_ns - baseline.mean_ns;
    let cohens_d = if pooled_sd > 0.0 {
        mean_delta / pooled_sd
    } else if mean_delta.abs() <= f64::EPSILON {
        0.0
    } else if mean_delta > 0.0 {
        f64::INFINITY
    } else {
        f64::NEG_INFINITY
    };

    let relative_delta_pct = if baseline.mean_ns > 0.0 {
        (mean_delta / baseline.mean_ns) * 100.0
    } else {
        0.0
    };
    let median_delta_ns = candidate.median_ns - baseline.median_ns;

    let welch_se = (var_a / n_a + var_b / n_b).sqrt();
    let statistically_distinct_95 = if welch_se > 0.0 {
        (mean_delta.abs() / welch_se) > Z_CRITICAL_95
    } else {
        mean_delta.abs() > f64::EPSILON
    };

    let meets_significance_sample_count = baseline.sample_count >= required_sample_count
        && candidate.sample_count >= required_sample_count;

    Ok(SignificanceReport {
        baseline,
        candidate,
        effect_size: EffectSize {
            cohens_d,
            relative_delta_pct,
            median_delta_ns,
            magnitude: classify_effect_magnitude(cohens_d),
        },
        required_sample_count,
        meets_significance_sample_count,
        statistically_distinct_95,
    })
}

/// Returns the median of an already sorted, non-empty slice.
fn median(sorted_values: &[f64]) -> Option<f64> {
    let middle = sorted_values.len() / 2;

    if sorted_values.is_empty() {
        return None;
    }

    if sorted_values.len() % 2 == 1 {
        sorted_values.get(middle).copied()
    } else {
        let lower = sorted_values.get(middle.checked_sub(1)?)?;
        let upper = sorted_values.get(middle)?;
        Some((lower + upper) / 2.0)
    }
}
