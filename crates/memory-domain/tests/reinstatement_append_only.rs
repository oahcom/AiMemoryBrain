//! OWNER_RULING_20261201 ruling 3: retracted revisions are revived only by
//! appending a successor that carries new provenance. No status is rewritten in
//! place, and the predecessor stays byte-identical.

use memory_domain::{
    ClaimRef, ClaimRevision, ClaimRevisionRef, ClaimRevisionRegistry, DomainError, EpistemicStatus,
    OpaqueId, ProvenanceRef, ScopeKind, ScopeRef, TimeValue,
};

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new("scope-1").unwrap(),
        scope_kind: ScopeKind::User,
        namespace_key: "user:scope-1".into(),
    }
}

fn provenance(value: &str) -> ProvenanceRef {
    ProvenanceRef::new(value).unwrap()
}

fn revision(
    revision_ref: &str,
    status: EpistemicStatus,
    provenance_refs: Vec<ProvenanceRef>,
) -> ClaimRevision {
    ClaimRevision::initial(
        ClaimRevisionRef::new(revision_ref).unwrap(),
        ClaimRef::new("claim-1").unwrap(),
        "subject".into(),
        "predicate".into(),
        "object".into(),
        "affirm".into(),
        vec![],
        status,
        TimeValue::Unknown,
        vec![],
        provenance_refs,
        "2026-12-01T00:00:00Z".into(),
        "initial".into(),
        vec![scope()],
    )
    .unwrap()
}

fn successor(
    revision_ref: &str,
    parent: &ClaimRevision,
    status: EpistemicStatus,
    provenance_refs: Vec<ProvenanceRef>,
) -> ClaimRevision {
    ClaimRevision::successor(
        ClaimRevisionRef::new(revision_ref).unwrap(),
        parent.claim_ref().clone(),
        parent,
        "subject".into(),
        "predicate".into(),
        "object".into(),
        "affirm".into(),
        vec![],
        status,
        TimeValue::Unknown,
        vec![],
        provenance_refs,
        "2026-12-01T00:00:01Z".into(),
        "reinstatement".into(),
        vec![scope()],
    )
    .unwrap()
}

#[test]
fn reinstate_in_place_is_refused() {
    let parent = revision(
        "revision-retracted",
        EpistemicStatus::Retracted,
        vec![provenance("source-old")],
    );
    let parent_ref = parent.revision_ref().clone();

    let mut registry = ClaimRevisionRegistry::default();
    registry.register(parent).unwrap();
    registry.accept(&parent_ref).unwrap();

    assert_eq!(
        registry.reinstate_in_place(&parent_ref),
        Err(DomainError::ReinstatementRequiresAppend)
    );
    assert_eq!(
        registry.revision(&parent_ref).unwrap().epistemic_status(),
        &EpistemicStatus::Retracted
    );
}

#[test]
fn appending_reinstatement_succeeds_and_parent_is_byte_identical() {
    let parent = revision(
        "revision-retracted",
        EpistemicStatus::Retracted,
        vec![provenance("source-old")],
    );
    let parent_ref = parent.revision_ref().clone();
    let claim_ref = parent.claim_ref().clone();

    let reinstatement = successor(
        "revision-reinstated",
        &parent,
        EpistemicStatus::Observed,
        vec![provenance("source-old"), provenance("source-new")],
    );
    let reinstatement_ref = reinstatement.revision_ref().clone();

    let mut registry = ClaimRevisionRegistry::default();
    registry.register(parent).unwrap();
    registry.register(reinstatement).unwrap();
    registry.accept(&parent_ref).unwrap();

    let before = serde_json::to_vec(registry.revision(&parent_ref).unwrap()).unwrap();

    registry.accept(&reinstatement_ref).unwrap();

    let after = serde_json::to_vec(registry.revision(&parent_ref).unwrap()).unwrap();

    assert_eq!(
        before, after,
        "reinstatement must append, never rewrite the retracted revision"
    );
    assert_eq!(
        registry.revision(&parent_ref).unwrap().epistemic_status(),
        &EpistemicStatus::Retracted
    );
    assert_eq!(
        registry.resolve_head(&claim_ref).unwrap().revision_ref(),
        &reinstatement_ref
    );
}

#[test]
fn reinstatement_without_new_provenance_is_refused() {
    for (label, parent_provenance, child_provenance) in [
        (
            "identical provenance",
            vec![provenance("source-old")],
            vec![provenance("source-old")],
        ),
        ("no provenance at all", vec![], vec![]),
    ] {
        let parent = revision(
            "revision-retracted",
            EpistemicStatus::Retracted,
            parent_provenance,
        );
        let parent_ref = parent.revision_ref().clone();
        let claim_ref = parent.claim_ref().clone();

        let revival = successor(
            "revision-silent-revival",
            &parent,
            EpistemicStatus::Observed,
            child_provenance,
        );
        let revival_ref = revival.revision_ref().clone();

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(parent).unwrap();
        registry.register(revival).unwrap();
        registry.accept(&parent_ref).unwrap();

        assert_eq!(
            registry.accept(&revival_ref),
            Err(DomainError::ReinstatementRequiresNewProvenance),
            "silent revival refused for case: {label}"
        );
        assert!(!registry.is_accepted(&revival_ref));
        assert_eq!(
            registry.resolve_head(&claim_ref).unwrap().revision_ref(),
            &parent_ref,
            "a refused revival must not move the head ({label})"
        );
    }
}

#[test]
fn non_reinstatement_successor_is_unaffected() {
    let parent = revision(
        "revision-active",
        EpistemicStatus::Observed,
        vec![provenance("source-old")],
    );
    let parent_ref = parent.revision_ref().clone();

    let successor = successor(
        "revision-active-successor",
        &parent,
        EpistemicStatus::Verified,
        vec![provenance("source-old")],
    );
    let successor_ref = successor.revision_ref().clone();

    let mut registry = ClaimRevisionRegistry::default();
    registry.register(parent).unwrap();
    registry.register(successor).unwrap();
    registry.accept(&parent_ref).unwrap();

    assert_eq!(registry.accept(&successor_ref), Ok(()));
    assert!(registry.is_accepted(&successor_ref));
}

#[test]
fn unknown_revision_cannot_be_reinstated() {
    let mut registry = ClaimRevisionRegistry::default();

    assert_eq!(
        registry.reinstate_in_place(&ClaimRevisionRef::new("revision-missing").unwrap()),
        Err(DomainError::UnknownClaimRevision)
    );
}
