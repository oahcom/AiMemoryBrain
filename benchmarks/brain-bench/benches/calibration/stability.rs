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

/// Result of assessing the consistency of a set of collected benchmark samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StabilityVerdict {
    Stable,
    Unstable { reason: String },
    InsufficientSamples { have: usize, need: usize },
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
