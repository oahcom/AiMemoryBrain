//! End-to-end tests for the public delivery-side ForgetFence currentness API.

use agent_integration::currentness::{
    require_current, CurrentnessVerdict, CurrentnessWitness, FenceGeneration, FenceRef,
    EVIDENCE_REF_MAX_LEN, FENCE_REF_MAX_LEN,
};
use agent_integration::AdapterError;

fn make_fence(authority: &str, scope: &str, generation: u64) -> Result<FenceRef, AdapterError> {
    FenceRef::new(authority, scope, FenceGeneration::new(generation))
}

fn make_witness(
    authority: &str,
    scope: &str,
    fence_generation: u64,
    observed_generation: u64,
    evidence: &str,
) -> Result<CurrentnessWitness, AdapterError> {
    let fence = make_fence(authority, scope, fence_generation)?;

    CurrentnessWitness::new(fence, FenceGeneration::new(observed_generation), evidence)
}

#[test]
fn public_api_constructs_valid_fence_and_witness() {
    let fence = make_fence("authority-A", "scope-A", 12).expect("valid fence");

    let witness = CurrentnessWitness::new(fence.clone(), FenceGeneration::new(12), "evidence-001")
        .expect("valid witness");

    assert_eq!(witness.fence(), &fence);
    assert_eq!(witness.observed_at_generation().get(), 12);
    assert_eq!(witness.evidence_ref(), "evidence-001");
}

#[test]
fn public_api_accepts_matching_current_generation() {
    let current = make_fence("authority-A", "scope-A", 12).expect("valid fence");

    let witness =
        make_witness("authority-A", "scope-A", 12, 12, "evidence-001").expect("valid witness");

    assert_eq!(witness.evaluate(&current), CurrentnessVerdict::Current);

    assert_eq!(require_current(&witness, &current), Ok(()));
}

#[test]
fn public_api_rejects_stale_generation() {
    let current = make_fence("authority-A", "scope-A", 13).expect("valid fence");

    let witness =
        make_witness("authority-A", "scope-A", 12, 12, "evidence-002").expect("valid witness");

    assert_eq!(
        witness.evaluate(&current),
        CurrentnessVerdict::Stale {
            observed: FenceGeneration::new(12),
            current: FenceGeneration::new(13),
        }
    );

    assert_eq!(
        require_current(&witness, &current),
        Err(AdapterError::ForgetFenceNotCurrent {
            observed_generation: 12,
            current_generation: 13,
        })
    );
}

#[test]
fn public_api_rejects_different_authority() {
    let current = make_fence("authority-B", "scope-A", 12).expect("valid fence");

    let witness =
        make_witness("authority-A", "scope-A", 12, 12, "evidence-003").expect("valid witness");

    assert_eq!(witness.evaluate(&current), CurrentnessVerdict::Unknown);

    assert!(matches!(
        require_current(&witness, &current),
        Err(AdapterError::ForgetFenceNotCurrent { .. })
    ));
}

#[test]
fn public_api_rejects_different_scope() {
    let current = make_fence("authority-A", "scope-B", 12).expect("valid fence");

    let witness =
        make_witness("authority-A", "scope-A", 12, 12, "evidence-004").expect("valid witness");

    assert_eq!(witness.evaluate(&current), CurrentnessVerdict::Unknown);

    assert!(matches!(
        require_current(&witness, &current),
        Err(AdapterError::ForgetFenceNotCurrent { .. })
    ));
}

#[test]
fn public_api_rejects_future_generation() {
    let current = make_fence("authority-A", "scope-A", 12).expect("valid fence");

    let witness =
        make_witness("authority-A", "scope-A", 13, 13, "evidence-005").expect("valid witness");

    assert_eq!(witness.evaluate(&current), CurrentnessVerdict::Unknown);

    assert_eq!(
        require_current(&witness, &current),
        Err(AdapterError::ForgetFenceNotCurrent {
            observed_generation: 13,
            current_generation: 12,
        })
    );
}

#[test]
fn public_api_rejects_empty_evidence() {
    let fence = make_fence("authority-A", "scope-A", 12).expect("valid fence");

    assert_eq!(
        CurrentnessWitness::new(fence, FenceGeneration::new(12), ""),
        Err(AdapterError::InvalidCurrentnessWitness {
            field: "evidence_ref",
            reason: "must not be empty",
        })
    );
}

#[test]
fn public_api_rejects_overlong_references() {
    let authority = "a".repeat(FENCE_REF_MAX_LEN + 1);

    assert!(matches!(
        make_fence(&authority, "scope-A", 12),
        Err(AdapterError::InvalidCurrentnessWitness {
            field: "authority_ref",
            ..
        })
    ));

    let evidence = "e".repeat(EVIDENCE_REF_MAX_LEN + 1);

    let fence = make_fence("authority-A", "scope-A", 12).expect("valid fence");

    assert!(matches!(
        CurrentnessWitness::new(fence, FenceGeneration::new(12), evidence),
        Err(AdapterError::InvalidCurrentnessWitness {
            field: "evidence_ref",
            ..
        })
    ));
}

#[test]
fn public_api_rejects_control_characters() {
    assert!(matches!(
        make_fence("authority-A\n", "scope-A", 12),
        Err(AdapterError::InvalidCurrentnessWitness {
            field: "authority_ref",
            ..
        })
    ));
}

#[test]
fn public_api_generation_boundary_does_not_wrap() {
    let maximum = FenceGeneration::new(u64::MAX);

    assert_eq!(maximum.checked_next(), None);
    assert_eq!(maximum.saturating_next(), FenceGeneration::new(u64::MAX));

    let witness = make_witness("authority-A", "scope-A", u64::MAX, u64::MAX, "evidence-max")
        .expect("valid witness");

    let current = make_fence("authority-A", "scope-A", u64::MAX).expect("valid fence");

    assert_eq!(witness.evaluate(&current), CurrentnessVerdict::Current);

    assert_eq!(require_current(&witness, &current), Ok(()));
}

#[test]
fn public_api_checked_generation_advances_to_maximum() {
    let generation = FenceGeneration::new(u64::MAX - 1);

    assert_eq!(
        generation.checked_next(),
        Some(FenceGeneration::new(u64::MAX))
    );
}
