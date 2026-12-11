//! Memory projection stages and deterministic stage classification.
//!
//! ProjectionStage is independent of ContextTier. It represents the S0-S3
//! projection dimension and does not modify existing budget or selection
//! behavior.
//!
//! Canonical semantic order:
//! Stage0Full (S0, original content) -> Stage1Compressed (S1) ->
//! Stage2Pointer (S2) -> Stage3Offloaded (S3, offloaded and excluded from
//! the active prompt, but not deleted).
//!
//! Promotion moves toward a more complete representation. Demotion moves
//! toward a more offloaded representation.
//!
//! Legacy serialized names S0-S3 are accepted using the same direction as the
//! canonical order above, because the historical enumeration already meant
//! S0 = full content and S3 = offloaded:
//! legacy S0 -> Stage0Full,
//! legacy S1 -> Stage1Compressed,
//! legacy S2 -> Stage2Pointer,
//! legacy S3 -> Stage3Offloaded.
//!
//! This mapping is a serialized-input compatibility window only. No Rust
//! constant aliases S0-S3, so no source-level name can be misread as a
//! canonical stage of a different index.
//!
//! ProjectionThresholds remain experimental parameters. Their default
//! values are kept at 3 and 2 until local replay evaluation establishes
//! suitable values.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Memory projection stage.
///
/// The canonical ordering is from most complete to most offloaded:
///
/// - `Stage0Full`: original content.
/// - `Stage1Compressed`: compressed content.
/// - `Stage2Pointer`: pointer representation.
/// - `Stage3Offloaded`: offloaded content, excluded from the active prompt
///   but not deleted.
///
/// The legacy `S0`-`S3` variant names are gone from the Rust API. Only the
/// serialized names remain accepted, decoded in the same direction as the
/// canonical order (`"S0"` is `Stage0Full`, `"S3"` is `Stage3Offloaded`).
///
/// ```compile_fail,E0599
/// // Expected compiler error: E0599 (no associated item named `S0`).
/// let stage = memory_context::orthogonal::memory_projection::ProjectionStage::S0;
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProjectionStage {
    /// Original, full-detail content (S0).
    Stage0Full,
    /// Compressed content (S1).
    Stage1Compressed,
    /// Pointer representation (S2).
    Stage2Pointer,
    /// Offloaded content, not deleted (S3).
    Stage3Offloaded,
}

impl ProjectionStage {
    /// Moves one step toward a more complete representation.
    ///
    /// Stage0Full is the upper saturation boundary.
    pub fn promote(self) -> Self {
        match self {
            Self::Stage3Offloaded => Self::Stage2Pointer,
            Self::Stage2Pointer => Self::Stage1Compressed,
            Self::Stage1Compressed => Self::Stage0Full,
            Self::Stage0Full => Self::Stage0Full,
        }
    }

    /// Moves one step toward a more offloaded representation.
    ///
    /// Stage3Offloaded is the lower saturation boundary.
    pub fn demote(self) -> Self {
        match self {
            Self::Stage0Full => Self::Stage1Compressed,
            Self::Stage1Compressed => Self::Stage2Pointer,
            Self::Stage2Pointer => Self::Stage3Offloaded,
            Self::Stage3Offloaded => Self::Stage3Offloaded,
        }
    }

    /// Returns the ordering rank, where larger values mean more offloaded.
    const fn offload_rank(self) -> u8 {
        match self {
            Self::Stage0Full => 0,
            Self::Stage1Compressed => 1,
            Self::Stage2Pointer => 2,
            Self::Stage3Offloaded => 3,
        }
    }
}

impl Serialize for ProjectionStage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let canonical_name = match self {
            Self::Stage0Full => "Stage0Full",
            Self::Stage1Compressed => "Stage1Compressed",
            Self::Stage2Pointer => "Stage2Pointer",
            Self::Stage3Offloaded => "Stage3Offloaded",
        };

        serializer.serialize_str(canonical_name)
    }
}

struct ProjectionStageVisitor;

impl Visitor<'_> for ProjectionStageVisitor {
    type Value = ProjectionStage;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a canonical projection stage name or a legacy S0-S3 name")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        match value {
            "Stage0Full" | "S0" => Ok(ProjectionStage::Stage0Full),
            "Stage1Compressed" | "S1" => Ok(ProjectionStage::Stage1Compressed),
            "Stage2Pointer" | "S2" => Ok(ProjectionStage::Stage2Pointer),
            "Stage3Offloaded" | "S3" => Ok(ProjectionStage::Stage3Offloaded),
            _ => Err(E::unknown_variant(
                value,
                &[
                    "Stage0Full",
                    "Stage1Compressed",
                    "Stage2Pointer",
                    "Stage3Offloaded",
                    "S0",
                    "S1",
                    "S2",
                    "S3",
                ],
            )),
        }
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visit_str(&value)
    }
}

impl<'de> Deserialize<'de> for ProjectionStage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(ProjectionStageVisitor)
    }
}

/// Read-only signals used to classify a projection stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionInputs {
    /// Currently active projection stage.
    pub current_stage: ProjectionStage,
    /// Number of consecutive steps moving in the same direction.
    pub consecutive_same_direction_steps: u32,
    /// Number of currently unresolved disagreements.
    pub unresolved_disagreements: u32,
    /// Whether a new entity or symbol jump has been observed.
    ///
    /// When classifying a region, this signal promotes only that region
    /// to Stage0Full. Other regions are not modified.
    pub new_entity_or_symbol_jump: bool,
}

/// Configurable projection classification thresholds.
///
/// All thresholds remain experimental parameters until local replay
/// evaluation establishes suitable values.
///
/// The existing default configuration remains 3 promotion steps and
/// 2 unresolved disagreements. These values are not claimed to be
/// empirically calibrated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectionThresholds {
    /// Consecutive same-direction steps required for promotion.
    /// [待实测校准]
    pub promote_after_steps: u32,
    /// Unresolved disagreements required for demotion.
    /// [待实测校准]
    pub demote_at_disagreements: u32,
}

/// A projection state belonging to one independently classified region.
///
/// Region identity is retained when the stage changes. A symbol or entity
/// jump classified through [`classify_region`] affects only the supplied
/// region, leaving every other region unchanged.
///
/// `R` is the caller-defined region identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionProjection<R> {
    /// Region identifier.
    pub region: R,
    /// Projection stage belonging to this region.
    pub stage: ProjectionStage,
}

/// Classifies the next projection stage deterministically.
///
/// Classification precedence:
/// 1. A new entity or symbol jump selects Stage0Full.
/// 2. Reaching the disagreement threshold demotes one stage.
/// 3. Reaching the promotion threshold promotes one stage.
/// 4. Otherwise, the current stage is retained.
///
/// Threshold comparisons use `>=`, so equality belongs to the
/// corresponding transition boundary.
///
/// This function classifies one stage. For region-local state updates,
/// use [`classify_region`]. A jump passed to this function selects
/// Stage0Full for the stage being classified; it does not itself mutate
/// any collection of regions.
pub fn classify(inputs: ProjectionInputs, thresholds: ProjectionThresholds) -> ProjectionStage {
    if inputs.new_entity_or_symbol_jump {
        return ProjectionStage::Stage0Full;
    }

    if inputs.unresolved_disagreements >= thresholds.demote_at_disagreements {
        return inputs.current_stage.demote();
    }

    if inputs.consecutive_same_direction_steps >= thresholds.promote_after_steps {
        return inputs.current_stage.promote();
    }

    inputs.current_stage
}

/// Classifies exactly one region and returns its updated projection state.
///
/// A new entity or symbol jump promotes the supplied region to
/// Stage0Full. No other region is accessed or modified.
///
/// The caller is responsible for replacing the corresponding region in
/// its collection if an in-place update is desired.
pub fn classify_region<R>(
    region: RegionProjection<R>,
    inputs: ProjectionInputs,
    thresholds: ProjectionThresholds,
) -> RegionProjection<R> {
    RegionProjection {
        region: region.region,
        stage: classify(
            ProjectionInputs {
                current_stage: region.stage,
                ..inputs
            },
            thresholds,
        ),
    }
}

/// Computes the global projection stage from independently classified
/// regions.
///
/// The global stage is the most offloaded stage present among all regions:
/// Stage3Offloaded takes precedence over Stage2Pointer, which takes
/// precedence over Stage1Compressed, which takes precedence over
/// Stage0Full.
///
/// This is a summary only. It does not replace, mutate, or synchronize
/// individual region stages. Consequently, a local entity or symbol jump
/// changes the global summary only if the updated region changes which
/// stage is the most offloaded.
///
/// Returns `None` when the collection contains no regions.
pub fn global_stage<R>(regions: &[RegionProjection<R>]) -> Option<ProjectionStage> {
    regions
        .iter()
        .map(|region| region.stage)
        .max_by_key(|stage| stage.offload_rank())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thresholds() -> ProjectionThresholds {
        ProjectionThresholds {
            promote_after_steps: 3,
            demote_at_disagreements: 2,
        }
    }

    fn inputs(
        stage: ProjectionStage,
        steps: u32,
        disagreements: u32,
        jump: bool,
    ) -> ProjectionInputs {
        ProjectionInputs {
            current_stage: stage,
            consecutive_same_direction_steps: steps,
            unresolved_disagreements: disagreements,
            new_entity_or_symbol_jump: jump,
        }
    }

    #[test]
    fn classification_is_deterministic() {
        let input = inputs(ProjectionStage::Stage1Compressed, 3, 0, false);
        let first = classify(input, thresholds());
        let second = classify(input, thresholds());

        assert_eq!(first, second);
        assert_eq!(first, ProjectionStage::Stage0Full);
    }

    #[test]
    fn promotion_threshold_includes_equality() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage1Compressed, 3, 0, false),
                thresholds()
            ),
            ProjectionStage::Stage0Full
        );
    }

    #[test]
    fn promotion_does_not_occur_below_threshold() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage1Compressed, 2, 0, false),
                thresholds()
            ),
            ProjectionStage::Stage1Compressed
        );
    }

    #[test]
    fn demotion_threshold_includes_equality() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage1Compressed, 0, 2, false),
                thresholds()
            ),
            ProjectionStage::Stage2Pointer
        );
    }

    #[test]
    fn entity_jump_takes_precedence() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage3Offloaded, 10, 0, true),
                thresholds()
            ),
            ProjectionStage::Stage0Full
        );
    }

    #[test]
    fn promotion_moves_toward_full_projection() {
        assert_eq!(
            ProjectionStage::Stage3Offloaded.promote(),
            ProjectionStage::Stage2Pointer
        );
        assert_eq!(
            ProjectionStage::Stage2Pointer.promote(),
            ProjectionStage::Stage1Compressed
        );
        assert_eq!(
            ProjectionStage::Stage1Compressed.promote(),
            ProjectionStage::Stage0Full
        );
    }

    #[test]
    fn demotion_moves_toward_offloaded_projection() {
        assert_eq!(
            ProjectionStage::Stage0Full.demote(),
            ProjectionStage::Stage1Compressed
        );
        assert_eq!(
            ProjectionStage::Stage1Compressed.demote(),
            ProjectionStage::Stage2Pointer
        );
        assert_eq!(
            ProjectionStage::Stage2Pointer.demote(),
            ProjectionStage::Stage3Offloaded
        );
    }

    #[test]
    fn promotion_saturates_at_stage0_full() {
        assert_eq!(
            ProjectionStage::Stage0Full.promote(),
            ProjectionStage::Stage0Full
        );
    }

    #[test]
    fn demotion_saturates_at_stage3_offloaded() {
        assert_eq!(
            ProjectionStage::Stage3Offloaded.demote(),
            ProjectionStage::Stage3Offloaded
        );
    }

    #[test]
    fn stages_remain_within_bounds() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage0Full, 10, 0, false),
                thresholds()
            ),
            ProjectionStage::Stage0Full
        );

        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage3Offloaded, 0, 10, false),
                thresholds()
            ),
            ProjectionStage::Stage3Offloaded
        );
    }

    #[test]
    fn region_jump_only_promotes_affected_region() {
        let regions = [
            RegionProjection {
                region: "affected",
                stage: ProjectionStage::Stage3Offloaded,
            },
            RegionProjection {
                region: "unaffected-1",
                stage: ProjectionStage::Stage2Pointer,
            },
            RegionProjection {
                region: "unaffected-2",
                stage: ProjectionStage::Stage1Compressed,
            },
        ];

        let updated = classify_region(
            regions[0].clone(),
            inputs(ProjectionStage::Stage3Offloaded, 0, 0, true),
            thresholds(),
        );

        assert_eq!(updated.region, "affected");
        assert_eq!(updated.stage, ProjectionStage::Stage0Full);

        assert_eq!(regions[1].stage, ProjectionStage::Stage2Pointer);
        assert_eq!(regions[2].stage, ProjectionStage::Stage1Compressed);

        assert_eq!(updated.stage, ProjectionStage::Stage0Full);
    }

    #[test]
    fn region_classification_preserves_region_identity() {
        let region = RegionProjection {
            region: "region-a",
            stage: ProjectionStage::Stage2Pointer,
        };

        let updated = classify_region(
            region,
            inputs(ProjectionStage::Stage2Pointer, 3, 0, false),
            thresholds(),
        );

        assert_eq!(updated.region, "region-a");
        assert_eq!(updated.stage, ProjectionStage::Stage1Compressed);
    }

    #[test]
    fn global_stage_is_the_most_offloaded_region_stage() {
        let regions = [
            RegionProjection {
                region: "a",
                stage: ProjectionStage::Stage0Full,
            },
            RegionProjection {
                region: "b",
                stage: ProjectionStage::Stage2Pointer,
            },
            RegionProjection {
                region: "c",
                stage: ProjectionStage::Stage1Compressed,
            },
        ];

        assert_eq!(global_stage(&regions), Some(ProjectionStage::Stage2Pointer));
    }

    #[test]
    fn global_stage_tracks_most_offloaded_region() {
        let regions = [
            RegionProjection {
                region: "a",
                stage: ProjectionStage::Stage0Full,
            },
            RegionProjection {
                region: "b",
                stage: ProjectionStage::Stage3Offloaded,
            },
        ];

        assert_eq!(
            global_stage(&regions),
            Some(ProjectionStage::Stage3Offloaded)
        );
    }

    #[test]
    fn global_stage_handles_uniform_regions() {
        let regions = [
            RegionProjection {
                region: "a",
                stage: ProjectionStage::Stage1Compressed,
            },
            RegionProjection {
                region: "b",
                stage: ProjectionStage::Stage1Compressed,
            },
        ];

        assert_eq!(
            global_stage(&regions),
            Some(ProjectionStage::Stage1Compressed)
        );
    }

    #[test]
    fn global_stage_returns_none_for_empty_regions() {
        let regions: Vec<RegionProjection<&str>> = Vec::new();

        assert_eq!(global_stage(&regions), None);
    }

    #[test]
    fn legacy_s0_deserializes_to_stage0_full() {
        let stage: ProjectionStage = serde_json::from_str("\"S0\"").unwrap();

        assert_eq!(stage, ProjectionStage::Stage0Full);
    }

    #[test]
    fn legacy_s1_deserializes_to_stage1_compressed() {
        let stage: ProjectionStage = serde_json::from_str("\"S1\"").unwrap();

        assert_eq!(stage, ProjectionStage::Stage1Compressed);
    }

    #[test]
    fn legacy_s2_deserializes_to_stage2_pointer() {
        let stage: ProjectionStage = serde_json::from_str("\"S2\"").unwrap();

        assert_eq!(stage, ProjectionStage::Stage2Pointer);
    }

    #[test]
    fn legacy_s3_deserializes_to_stage3_offloaded() {
        let stage: ProjectionStage = serde_json::from_str("\"S3\"").unwrap();

        assert_eq!(stage, ProjectionStage::Stage3Offloaded);
    }

    #[test]
    fn legacy_bytes_round_trip_to_new_canonical_name() {
        let cases = [
            (br#""S0""#.as_slice(), "\"Stage0Full\""),
            (br#""S1""#.as_slice(), "\"Stage1Compressed\""),
            (br#""S2""#.as_slice(), "\"Stage2Pointer\""),
            (br#""S3""#.as_slice(), "\"Stage3Offloaded\""),
        ];

        for (legacy_bytes, expected_new_bytes) in cases {
            let decoded: ProjectionStage = serde_json::from_slice(legacy_bytes).unwrap();

            let encoded = serde_json::to_string(&decoded).unwrap();

            assert_eq!(encoded, expected_new_bytes);
        }
    }

    #[test]
    fn new_names_deserialize_and_serialize_canonically() {
        let cases = [
            ("\"Stage0Full\"", ProjectionStage::Stage0Full),
            ("\"Stage1Compressed\"", ProjectionStage::Stage1Compressed),
            ("\"Stage2Pointer\"", ProjectionStage::Stage2Pointer),
            ("\"Stage3Offloaded\"", ProjectionStage::Stage3Offloaded),
        ];

        for (serialized, expected) in cases {
            let decoded: ProjectionStage = serde_json::from_str(serialized).unwrap();

            assert_eq!(decoded, expected);
            assert_eq!(serde_json::to_string(&decoded).unwrap(), serialized);
        }
    }

    #[test]
    fn invalid_stage_name_is_rejected() {
        let result = serde_json::from_str::<ProjectionStage>("\"Stage4\"");

        assert!(result.is_err());
    }

    #[test]
    fn thresholds_keep_existing_defaults() {
        let configured = thresholds();

        assert_eq!(configured.promote_after_steps, 3);
        assert_eq!(configured.demote_at_disagreements, 2);
    }

    #[test]
    fn disagreement_takes_precedence_over_promotion() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage1Compressed, 3, 2, false),
                thresholds()
            ),
            ProjectionStage::Stage2Pointer
        );
    }

    #[test]
    fn entity_jump_takes_precedence_over_both_thresholds() {
        assert_eq!(
            classify(
                inputs(ProjectionStage::Stage3Offloaded, 3, 2, true),
                thresholds()
            ),
            ProjectionStage::Stage0Full
        );
    }
}
