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

/// Exact two-sided 95% Student's t critical values (`t_{0.975, df}`) for `df = 1..=30`.
const T_CRITICAL_95_TABLE: [f64; 30] = [
    12.706_204_736_174_694, // df = 1
    4.302_652_729_749_463,  // df = 2
    3.182_446_305_283_71,   // df = 3
    2.776_445_105_197_794,  // df = 4
    2.570_581_835_636_315,  // df = 5
    2.446_911_851_144_971,  // df = 6
    2.364_624_251_592_787,  // df = 7
    2.306_004_135_204_166,  // df = 8
    2.262_157_162_798_204,  // df = 9
    2.228_138_851_986_275,  // df = 10
    2.200_985_160_091_64,   // df = 11
    2.178_812_829_667_226,  // df = 12
    2.160_368_656_462_794,  // df = 13
    2.144_786_687_917_803,  // df = 14
    2.131_449_545_559_774,  // df = 15
    2.119_905_299_221_256,  // df = 16
    2.109_815_577_833_317,  // df = 17
    2.100_922_040_241_038,  // df = 18
    2.093_024_054_408_309,  // df = 19
    2.085_963_447_265_866,  // df = 20
    2.079_613_844_727_679,  // df = 21
    2.073_873_067_904_027,  // df = 22
    2.068_657_610_419_048,  // df = 23
    2.063_898_561_628_026,  // df = 24
    2.059_538_552_753_295,  // df = 25
    2.055_529_438_642_875,  // df = 26
    2.051_830_516_480_284,  // df = 27
    2.048_407_141_795_248,  // df = 28
    2.045_229_642_132_702,  // df = 29
    2.042_272_456_301_234,  // df = 30
];

/// Returns the two-sided 95% Student's t critical value (`t_{0.975, df}`).
///
/// Uses an exact lookup table for `df = 1..=30` with linear interpolation for
/// fractional Welch-Satterthwaite degrees of freedom, and a second-order
/// Cornish-Fisher expansion for `df > 30`.
pub fn t_critical_95(df: f64) -> f64 {
    if df.is_infinite() && df.is_sign_positive() {
        return Z_CRITICAL_95;
    }
    if !df.is_finite() || df <= 1.0 {
        return T_CRITICAL_95_TABLE[0];
    }
    if df > 30.0 {
        let z = Z_CRITICAL_95;
        let z2 = z * z;
        let z3 = z2 * z;
        let z5 = z3 * z2;
        return z + (z3 + z) / (4.0 * df) + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / (96.0 * df * df);
    }

    let lower_df = df.floor() as usize;
    let lower = T_CRITICAL_95_TABLE[lower_df - 1];
    let frac = df - (lower_df as f64);
    if frac == 0.0 || lower_df >= T_CRITICAL_95_TABLE.len() {
        lower
    } else {
        let upper = T_CRITICAL_95_TABLE[lower_df];
        lower + frac * (upper - lower)
    }
}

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
/// Student's t confidence interval of `samples` in nanoseconds.
///
/// Returns `None` when fewer than 2 samples are provided.
pub fn summarize_confidence_interval(samples: &[Duration]) -> Option<ConfidenceInterval> {
    if samples.len() < 2 {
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

    let sum_sq = values_ns
        .iter()
        .map(|value| {
            let diff = value - mean_ns;
            diff * diff
        })
        .sum::<f64>();
    let std_dev_ns = (sum_sq / ((n - 1) as f64)).sqrt();

    let standard_error = std_dev_ns / (n as f64).sqrt();
    let margin = t_critical_95((n - 1) as f64) * standard_error;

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
    if !abs_d.is_finite() {
        return if abs_d.is_infinite() {
            EffectMagnitude::Large
        } else {
            EffectMagnitude::Negligible
        };
    }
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

    let v_a = var_a / n_a;
    let v_b = var_b / n_b;
    let welch_se = (v_a + v_b).sqrt();
    let statistically_distinct_95 = if welch_se > 0.0 {
        let df_num = (v_a + v_b) * (v_a + v_b);
        let df_den = (v_a * v_a) / (n_a - 1.0) + (v_b * v_b) / (n_b - 1.0);
        let df = if df_den > 0.0 && (df_num / df_den).is_finite() {
            df_num / df_den
        } else {
            (n_a - 1.0).min(n_b - 1.0)
        };
        (mean_delta.abs() / welch_se) > t_critical_95(df)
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
