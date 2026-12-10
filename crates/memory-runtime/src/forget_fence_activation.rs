//! Lines: 199
//! Fail-closed activation gate for owner-issued ForgetFence currentness.
use memory_domain::ForgetFenceGeneration;

/// Immutable identity and owner-issued generation of one ForgetFence binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetFenceBinding {
    pub owner_id: String,
    pub namespace_key: String,
    pub operation_id: String,
    pub target_set_digest: String,
    pub generation: ForgetFenceGeneration,
}

/// Presence facts for the two required schema definitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaArtifactFacts {
    pub has_forget_fence_generation: bool,
    pub has_forget_fence_currentness_proof: bool,
}

/// Authority lookup result; absence is deliberately distinct from a current binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FenceAuthorityState {
    Current(Option<ForgetFenceBinding>),
    Unknown,
    /// Authority lookup returned malformed or inconsistent binding data.
    Invalid,
}

/// Candidate's typed ForgetFence binding, if one was supplied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationCandidate {
    pub binding: Option<ForgetFenceBinding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationDecision {
    Eligible,
    RejectedFenceCovered,
    RejectedGenerationMismatch,
    RejectedSchemaDefinitionMissing,
    RejectedCurrentnessUnknown,
    RejectedInvalidBinding,
}

fn binding_is_complete(binding: &ForgetFenceBinding) -> bool {
    !binding.owner_id.is_empty()
        && !binding.namespace_key.is_empty()
        && !binding.operation_id.is_empty()
        && !binding.target_set_digest.is_empty()
}

fn same_binding(left: &ForgetFenceBinding, right: &ForgetFenceBinding) -> bool {
    left.owner_id == right.owner_id
        && left.namespace_key == right.namespace_key
        && left.operation_id == right.operation_id
        && left.target_set_digest == right.target_set_digest
}

/// Applies the initial activation hard gate before relevance or utility evaluation.
pub fn decide_activation(
    schema: SchemaArtifactFacts,
    candidate: &ActivationCandidate,
    authority: &FenceAuthorityState,
    fence_covers_candidate: bool,
) -> ActivationDecision {
    if !schema.has_forget_fence_generation || !schema.has_forget_fence_currentness_proof {
        return ActivationDecision::RejectedSchemaDefinitionMissing;
    }
    let Some(candidate_binding) = candidate.binding.as_ref() else {
        return ActivationDecision::RejectedCurrentnessUnknown;
    };
    if !binding_is_complete(candidate_binding) {
        return ActivationDecision::RejectedInvalidBinding;
    }
    let authority_binding = match authority {
        FenceAuthorityState::Current(Some(binding)) => binding,
        FenceAuthorityState::Current(None) | FenceAuthorityState::Unknown => {
            return ActivationDecision::RejectedCurrentnessUnknown;
        }
        FenceAuthorityState::Invalid => {
            return ActivationDecision::RejectedInvalidBinding;
        }
    };
    if !binding_is_complete(authority_binding)
        || !same_binding(candidate_binding, authority_binding)
    {
        return ActivationDecision::RejectedInvalidBinding;
    }
    if candidate_binding.generation != authority_binding.generation {
        return ActivationDecision::RejectedGenerationMismatch;
    }
    if fence_covers_candidate {
        return ActivationDecision::RejectedFenceCovered;
    }
    ActivationDecision::Eligible
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation(value: &str) -> ForgetFenceGeneration {
        ForgetFenceGeneration::new(value).expect("valid generation")
    }

    fn binding(namespace: &str, operation: &str, value: &str) -> ForgetFenceBinding {
        ForgetFenceBinding {
            owner_id: "owner".into(),
            namespace_key: namespace.into(),
            operation_id: operation.into(),
            target_set_digest: "sha256:target".into(),
            generation: generation(value),
        }
    }

    fn schema() -> SchemaArtifactFacts {
        SchemaArtifactFacts {
            has_forget_fence_generation: true,
            has_forget_fence_currentness_proof: true,
        }
    }

    fn decide(
        candidate: Option<ForgetFenceBinding>,
        authority: FenceAuthorityState,
        covered: bool,
    ) -> ActivationDecision {
        decide_activation(
            schema(),
            &ActivationCandidate { binding: candidate },
            &authority,
            covered,
        )
    }

    #[test]
    fn missing_required_schema_definitions_fail_closed() {
        let candidate = Some(binding("ns", "op", "2"));
        let authority = FenceAuthorityState::Current(candidate.clone());
        for facts in [
            SchemaArtifactFacts {
                has_forget_fence_generation: false,
                ..schema()
            },
            SchemaArtifactFacts {
                has_forget_fence_currentness_proof: false,
                ..schema()
            },
        ] {
            assert_eq!(
                decide_activation(
                    facts,
                    &ActivationCandidate {
                        binding: candidate.clone()
                    },
                    &authority,
                    false
                ),
                ActivationDecision::RejectedSchemaDefinitionMissing
            );
        }
    }

    #[test]
    fn generation_mismatch_rejects_activation() {
        assert_eq!(
            decide(
                Some(binding("ns", "op", "3")),
                FenceAuthorityState::Current(Some(binding("ns", "op", "2"))),
                false
            ),
            ActivationDecision::RejectedGenerationMismatch
        );
    }

    #[test]
    fn unknown_authority_fails_closed() {
        assert_eq!(
            decide(
                Some(binding("ns", "op", "2")),
                FenceAuthorityState::Unknown,
                false
            ),
            ActivationDecision::RejectedCurrentnessUnknown
        );
        assert_eq!(
            decide(
                Some(binding("ns", "op", "2")),
                FenceAuthorityState::Current(None),
                false
            ),
            ActivationDecision::RejectedCurrentnessUnknown
        );
    }

    #[test]
    fn missing_binding_and_empty_namespace_fail_closed() {
        assert_eq!(
            decide(
                None,
                FenceAuthorityState::Current(Some(binding("ns", "op", "2"))),
                false
            ),
            ActivationDecision::RejectedCurrentnessUnknown
        );
        let mut empty = binding("ns", "op", "2");
        empty.namespace_key.clear();
        assert_eq!(
            decide(
                Some(empty),
                FenceAuthorityState::Current(Some(binding("ns", "op", "2"))),
                false
            ),
            ActivationDecision::RejectedInvalidBinding
        );
        assert_eq!(
            decide(
                Some(binding("ns-a", "op", "9")),
                FenceAuthorityState::Current(Some(binding("ns-b", "op", "1"))),
                false
            ),
            ActivationDecision::RejectedInvalidBinding
        );
    }

    #[test]
    fn invalid_authority_state_is_distinguished_from_unknown() {
        assert_eq!(
            decide(
                Some(binding("ns", "op", "2")),
                FenceAuthorityState::Invalid,
                false
            ),
            ActivationDecision::RejectedInvalidBinding
        );
    }

    #[test]
    fn noncanonical_generation_is_rejected() {
        for value in ["", "00", "01", "+1", "-1", " 1", "1 "] {
            assert!(ForgetFenceGeneration::new(value).is_err());
        }
    }

    #[test]
    fn covered_candidate_is_rejected_by_gate_before_relevance() {
        assert_eq!(
            decide(
                Some(binding("ns", "op", "2")),
                FenceAuthorityState::Current(Some(binding("ns", "op", "2"))),
                true
            ),
            ActivationDecision::RejectedFenceCovered
        );
    }

    #[test]
    fn exact_current_uncovered_binding_is_eligible() {
        assert_eq!(
            decide(
                Some(binding("ns", "op", "2")),
                FenceAuthorityState::Current(Some(binding("ns", "op", "2"))),
                false
            ),
            ActivationDecision::Eligible
        );
    }
}
