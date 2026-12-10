//! Exhaustive 6x6 lifecycle transition matrix, overflow safety, case-insensitive
//! outcome-claim checks, provenance graph limits/Sybil resistance, multi-hop
//! supersedes cycle rejection, and confidence basis-point bounds tests.

use memory_domain::*;

fn scope(id: &str) -> ScopeRef {
    ScopeRef::new(
        OpaqueId::new(id).unwrap(),
        ScopeKind::User,
        format!("user:{id}"),
    )
    .unwrap()
}

fn sample_memory(state: MemoryLifecycle) -> Memory {
    Memory::new(
        OpaqueId::new("mem-1").unwrap(),
        "semantic".into(),
        vec![scope("s1")],
        None,
        state,
        "standard".into(),
        "low".into(),
        "2026-01-01T00:00:00Z".into(),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap()
}

#[test]
fn exhaustive_6x6_memory_lifecycle_matrix() {
    use MemoryLifecycle::*;
    let all = [
        Candidate,
        Consolidated,
        Active,
        Superseded,
        Archived,
        Forgotten,
    ];

    let allowed_pairs: &[(MemoryLifecycle, MemoryLifecycle)] = &[
        // Reflexive no-ops
        (Candidate, Candidate),
        (Consolidated, Consolidated),
        (Active, Active),
        (Superseded, Superseded),
        (Archived, Archived),
        (Forgotten, Forgotten),
        // Candidate
        (Candidate, Consolidated),
        (Candidate, Active),
        (Candidate, Archived),
        (Candidate, Forgotten),
        // Consolidated
        (Consolidated, Active),
        (Consolidated, Superseded),
        (Consolidated, Archived),
        (Consolidated, Forgotten),
        // Active
        (Active, Superseded),
        (Active, Archived),
        (Active, Forgotten),
        // Superseded
        (Superseded, Archived),
        (Superseded, Forgotten),
        // Archived
        (Archived, Active),
        (Archived, Forgotten),
    ];

    for from in all {
        for to in all {
            let expected = allowed_pairs.contains(&(from, to));
            assert_eq!(
                from.can_transition_to(to),
                expected,
                "transition {from:?} -> {to:?} expected {expected}"
            );

            let mut mem = sample_memory(from);
            let result = mem.transition_lifecycle(to);
            if expected {
                assert!(
                    result.is_ok(),
                    "transition {from:?} -> {to:?} should succeed"
                );
                assert_eq!(mem.lifecycle_state(), to);
            } else {
                assert_eq!(
                    result,
                    Err(DomainError::IllegalLifecycleTransition { from, to }),
                    "transition {from:?} -> {to:?} should fail closed"
                );
                assert_eq!(mem.lifecycle_state(), from);
            }
        }
    }
}

#[test]
fn memory_version_u64_max_successor_fails_without_overflow() {
    let base = MemoryVersion {
        memory_version_id: OpaqueId::new("mv-max").unwrap(),
        memory_id: OpaqueId::new("mem-1").unwrap(),
        version_number: u64::MAX,
        parent_version_id: Some(OpaqueId::new("mv-prev").unwrap()),
        created_at: "2026-01-01T00:00:00Z".into(),
        author_kind: "system".into(),
        change_reason: "init".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: "a".repeat(64),
        schema_version: "1".into(),
    };
    let candidate = MemoryVersion {
        memory_version_id: OpaqueId::new("mv-next").unwrap(),
        memory_id: OpaqueId::new("mem-1").unwrap(),
        version_number: u64::MAX,
        parent_version_id: Some(OpaqueId::new("mv-max").unwrap()),
        created_at: "2026-01-02T00:00:00Z".into(),
        author_kind: "system".into(),
        change_reason: "update".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: "b".repeat(64),
        schema_version: "1".into(),
    };
    assert_eq!(
        candidate.validate_successor(&base),
        Err(DomainError::InvalidVersionNumber)
    );
}

#[test]
fn validate_outcome_claim_is_case_insensitive_and_covers_intent_and_pending_action() {
    for ct in [
        "planned",
        "PLANNED",
        "predicted",
        "PREDICTED",
        "attempted",
        "ATTEMPTED",
        "intent",
        "INTENT",
        "pending_action",
        "Pending_Action",
        "  Intent  ",
    ] {
        assert_eq!(
            validate_outcome_claim(ct, &[]),
            Err(DomainError::MissingOutcomeEvidence),
            "classification={ct:?} with empty evidence must fail closed"
        );
        assert!(
            validate_outcome_claim(ct, &[OpaqueId::new("ev-1").unwrap()]).is_ok(),
            "classification={ct:?} with evidence must pass"
        );
    }
}

#[test]
fn provenance_graph_enforces_limits_and_sybil_independence() {
    let mut bounded = ProvenanceGraph::with_limits(GraphLimits {
        max_nodes: 2,
        max_edges: 10,
        max_depth: 10,
    });
    let p1 = Provenance {
        provenance_id: OpaqueId::new("p1").unwrap(),
        source_refs: vec![OpaqueId::new("src-1").unwrap()],
        source_version_refs: vec![],
        actor_ref: ActorRef {
            actor_id: OpaqueId::new("actor-1").unwrap(),
        },
        derivation_kind: "ingest".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        parent_provenance_refs: vec![],
        unavailable_reason: Some("root".into()),
        method_version: None,
    };
    let mut p2 = p1.clone();
    p2.provenance_id = OpaqueId::new("p2").unwrap();
    p2.source_refs = vec![OpaqueId::new("src-2").unwrap()];
    // Same actor_ref as p1 -> Sybil / non-independent!
    let mut p3 = p1.clone();
    p3.provenance_id = OpaqueId::new("p3").unwrap();
    p3.source_refs = vec![OpaqueId::new("src-3").unwrap()];
    p3.actor_ref.actor_id = OpaqueId::new("actor-2").unwrap();

    bounded.add(p1).unwrap();
    bounded.add(p2).unwrap();
    assert_eq!(bounded.add(p3), Err(DomainError::GraphLimitExceeded));

    // Same actor_ref must fail independence check even when ancestors and source_refs are disjoint.
    let err = EvidenceIndependence::validate_independent(
        &bounded,
        &ProvenanceRef::new("p1").unwrap(),
        &ProvenanceRef::new("p2").unwrap(),
    );
    assert!(err.is_err());
}

#[test]
fn typed_supersedes_graph_rejects_three_hop_cycle() {
    let mut g = TypedSupersedesGraph::new();
    let adjudicator = ActorRef {
        actor_id: OpaqueId::new("adj-1").unwrap(),
    };
    let e1 = TypedSupersedes::new(
        SupersedesId::new("s1").unwrap(),
        FactRevisionRef::new("fr-1").unwrap(),
        FactRevisionRef::new("fr-2").unwrap(),
        scope("s1"),
        None,
        adjudicator.clone(),
        "correction 1->2".into(),
        OpaqueId::new("commit-1").unwrap(),
        vec![EvidenceRef::new("ev-1").unwrap()],
    )
    .unwrap();
    let e2 = TypedSupersedes::new(
        SupersedesId::new("s2").unwrap(),
        FactRevisionRef::new("fr-2").unwrap(),
        FactRevisionRef::new("fr-3").unwrap(),
        scope("s1"),
        None,
        adjudicator.clone(),
        "correction 2->3".into(),
        OpaqueId::new("commit-2").unwrap(),
        vec![EvidenceRef::new("ev-2").unwrap()],
    )
    .unwrap();
    let e3_cycle = TypedSupersedes::new(
        SupersedesId::new("s3").unwrap(),
        FactRevisionRef::new("fr-3").unwrap(),
        FactRevisionRef::new("fr-1").unwrap(),
        scope("s1"),
        None,
        adjudicator,
        "cycle 3->1".into(),
        OpaqueId::new("commit-3").unwrap(),
        vec![EvidenceRef::new("ev-3").unwrap()],
    )
    .unwrap();

    g.add(e1).unwrap();
    g.add(e2).unwrap();
    assert_eq!(g.add(e3_cycle), Err(DomainError::CycleDetected));
}

#[test]
fn confidence_basis_points_decay_and_provenance_cap() {
    let c = ConfidenceBasisPoints::new(8_000).unwrap();
    assert_eq!(c.decay(30, 30).value(), 4_000);
    assert!(ConfidenceBasisPoints::new(10_001).is_err());

    let rec = ConfidenceRecord {
        calibrated_confidence: ConfidenceBasisPoints::new(9_000).unwrap(),
        source_trust: ConfidenceBasisPoints::new(3_000).unwrap(),
        evidence_strength: ConfidenceBasisPoints::new(8_000).unwrap(),
        temporal_freshness: ConfidenceBasisPoints::new(7_500).unwrap(),
    };
    assert_eq!(rec.provenance_capped_confidence().value(), 3_000);
}
