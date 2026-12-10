use memory_domain::{
    ActorRef, CandidateProposition, CandidatePropositionId, ClaimRef, ClaimRevision,
    ClaimRevisionRef, ConflictAdjudication, ConflictMember, ConflictSet, ConflictSetId,
    ConflictSetRegistry, ConflictSetStatus, DomainError, EpistemicStatus, EvidenceRef, FactOutcome,
    FactRef, FactRevision, FactRevisionRef, OpaqueId, ProvenanceRef, ScopeKind, ScopeRef,
    SupersedesId, TemporalRef, TimeValue, TypedSupersedes,
};
use serde_json::{json, Value};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(name: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(name),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{name}"),
    }
}

fn evidence(value: &str) -> EvidenceRef {
    EvidenceRef::new(value).unwrap()
}

fn claim_revision(value: &str, scope: ScopeRef) -> ClaimRevision {
    ClaimRevision::initial(
        ClaimRevisionRef::new(value).unwrap(),
        ClaimRef::new("claim-stable").unwrap(),
        "alice".into(),
        "owns".into(),
        "bicycle".into(),
        "+".into(),
        vec![],
        EpistemicStatus::Observed,
        TimeValue::Unknown,
        vec![evidence("claim-evidence-1")],
        vec![ProvenanceRef::new("claim-provenance-1").unwrap()],
        "2026-12-01T00:00:00Z".into(),
        "initial assertion".into(),
        vec![scope],
    )
    .unwrap()
}

#[cfg(feature = "dev-baseline")]
const TEST_DECISION_ISSUER: &str = memory_domain::I_DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_DECISION_ISSUER: &str = "i-owner-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_ATTESTOR_ISSUER: &str = memory_domain::I_DEV_BASELINE_ATTESTOR;
#[cfg(not(feature = "dev-baseline"))]
const TEST_ATTESTOR_ISSUER: &str = "i-attestor-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_COMMIT_ISSUER: &str = memory_domain::DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_COMMIT_ISSUER: &str = "d-owner-proxy/prod-v1";

fn fact_revision(
    fact: &str,
    revision: &str,
    claim_revision: &str,
    scope: ScopeRef,
) -> FactRevision {
    let attestor = memory_domain::AttestorRef::from_issued_data(memory_domain::AttestorData {
        attestation_id: OpaqueId::new("att-1").unwrap(),
        issuer: memory_domain::IssuerId::new(TEST_ATTESTOR_ISSUER).unwrap(),
        subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
        issued_at: "2026-12-01T10:00:00Z".into(),
    })
    .unwrap();
    let decision = memory_domain::AuthorizationDecisionRef::from_issued_data(
        memory_domain::AuthorizationDecisionData {
            decision_id: OpaqueId::new("dec-1").unwrap(),
            issuer: memory_domain::IssuerId::new(TEST_DECISION_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("b".repeat(64)).unwrap(),
            issued_at: "2026-12-01T10:00:00Z".into(),
            decision_kind: memory_domain::AuthorizationDecisionKind::Approved,
        },
    )
    .unwrap();
    let commit =
        memory_domain::CanonicalCommitRef::from_issued_data(memory_domain::CanonicalCommitData {
            commit_id: OpaqueId::new("commit-1").unwrap(),
            issuer: memory_domain::IssuerId::new(TEST_COMMIT_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("c".repeat(64)).unwrap(),
            issued_at: "2026-12-01T10:00:00Z".into(),
        })
        .unwrap();
    FactRevision::initial(
        FactRef::new(fact).unwrap(),
        FactRevisionRef::new(revision).unwrap(),
        vec![ClaimRevisionRef::new(claim_revision).unwrap()],
        vec![evidence("fact-evidence-1")],
        vec![ProvenanceRef::new("fact-provenance-1").unwrap()],
        scope,
        attestor,
        decision,
        "independent_review".into(),
        "1.0".into(),
        FactOutcome::Attested,
        "reviewed exact claim revision".into(),
        commit,
        None,
    )
    .unwrap()
}

fn member(revision: &str, claim_revision: &str, scope: ScopeRef) -> ConflictMember {
    ConflictMember {
        fact_revision_ref: Some(FactRevisionRef::new(revision).unwrap()),
        claim_revision_ref: Some(ClaimRevisionRef::new(claim_revision).unwrap()),
        scope,
        evidence_refs: vec![evidence("member-evidence")],
        recorded_at: TimeValue::Instant("2026-12-01T10:00:00Z".into()),
    }
}

fn adjudication(scope: ScopeRef, winner: Option<&str>) -> ConflictAdjudication {
    ConflictAdjudication {
        adjudicator: ActorRef::new("authorized-adjudicator").unwrap(),
        scope,
        winning_revision: winner.map(|value| FactRevisionRef::new(value).unwrap()),
        rationale: "Evidence reviewed; decision explicitly recorded".into(),
        canonical_commit_id: id("canonical-commit-1"),
        evidence_refs: vec![evidence("adjudication-evidence")],
        valid_time: Some(TemporalRef {
            occurred_at: TimeValue::Instant("2026-12-01T10:00:00Z".into()),
            valid_time: TimeValue::Instant("2026-12-01T00:00:00Z".into()),
        }),
        adjudicated_at: TimeValue::Instant("2026-12-01T10:00:00Z".into()),
    }
}

fn open_conflict(id_value: &str) -> ConflictSet {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new(id_value).unwrap();

    registry
        .create(
            conflict_id.clone(),
            scope("s1"),
            TimeValue::Instant("2026-12-01T09:00:00Z".into()),
        )
        .unwrap();

    registry
        .add_member(
            &conflict_id,
            member("fact-revision-1", "claim-revision-1", scope("s1")),
        )
        .unwrap();

    registry.get(&conflict_id).unwrap().clone()
}

fn adjudicated_conflict(id_value: &str) -> ConflictSet {
    let mut conflict = open_conflict(id_value);

    conflict
        .adjudicate(adjudication(scope("s1"), Some("fact-revision-1")))
        .unwrap();

    conflict
}

fn closed_conflict(id_value: &str) -> ConflictSet {
    let mut conflict = adjudicated_conflict(id_value);

    conflict
        .close(TimeValue::Instant("2026-12-01T11:00:00Z".into()))
        .unwrap();

    conflict
}

fn supersedes() -> TypedSupersedes {
    TypedSupersedes::new(
        SupersedesId::new("supersedes-14").unwrap(),
        FactRevisionRef::new("predecessor-revision").unwrap(),
        FactRevisionRef::new("successor-revision").unwrap(),
        scope("s1"),
        Some(TemporalRef {
            occurred_at: TimeValue::Instant("2026-12-01T12:00:00Z".into()),
            valid_time: TimeValue::Instant("2026-12-01T00:00:00Z".into()),
        }),
        ActorRef::new("authorized-adjudicator").unwrap(),
        "The successor explicitly replaces the predecessor".into(),
        id("canonical-commit-14"),
        vec![evidence("supersedes-evidence")],
    )
    .unwrap()
}

#[test]
fn e2e_12_candidate_preserves_claim_revision_and_evidence_traceability() {
    let claim = claim_revision("claim-revision-12", scope("s1"));

    assert_eq!(claim.revision_ref().as_str(), "claim-revision-12");
    assert_eq!(claim.evidence_refs().len(), 1);
    assert_eq!(claim.evidence_refs()[0].as_str(), "claim-evidence-1");
    assert_eq!(claim.provenance_refs()[0].as_str(), "claim-provenance-1");

    let candidate = CandidateProposition {
        proposition_id: CandidatePropositionId::new("candidate-12").unwrap(),
        scope: scope("s1"),
        subject: "alice".into(),
        predicate: "owns".into(),
        object_digest: "sha256:object-digest".into(),
        claim_revision_ref: claim.revision_ref().clone(),
        valid_time: None,
        evidence_refs: claim.evidence_refs().to_vec(),
    };

    assert!(candidate.validate().is_ok());
    assert_eq!(candidate.claim_revision_ref, *claim.revision_ref());
    assert_eq!(candidate.evidence_refs, claim.evidence_refs());

    let fact = fact_revision(
        "fact-12",
        "fact-revision-12",
        "claim-revision-12",
        scope("s1"),
    );

    assert!(fact.validate().is_ok());
    assert_eq!(fact.revision_ref().as_str(), "fact-revision-12");
    assert_eq!(
        fact.claim_revision_refs(),
        &[ClaimRevisionRef::new("claim-revision-12").unwrap()]
    );
    assert_eq!(fact.evidence_refs()[0].as_str(), "fact-evidence-1");
    assert_eq!(fact.provenance_refs()[0].as_str(), "fact-provenance-1");
}

#[test]
fn e2e_12_candidate_rejects_missing_required_fields_and_evidence() {
    let mut candidate = CandidateProposition {
        proposition_id: CandidatePropositionId::new("candidate-invalid").unwrap(),
        scope: scope("s1"),
        subject: "alice".into(),
        predicate: "owns".into(),
        object_digest: "digest".into(),
        claim_revision_ref: ClaimRevisionRef::new("claim-revision").unwrap(),
        valid_time: None,
        evidence_refs: vec![evidence("e1")],
    };

    assert!(candidate.validate().is_ok());

    candidate.subject.clear();
    assert_eq!(
        candidate.validate(),
        Err(DomainError::EmptyRequiredField("subject"))
    );

    candidate.subject = "alice".into();
    candidate.evidence_refs.clear();

    assert_eq!(candidate.validate(), Err(DomainError::MissingFactEvidence));
}

#[test]
fn e2e_12_candidate_deserialization_rejects_invalid_json() {
    let candidate = CandidateProposition {
        proposition_id: CandidatePropositionId::new("candidate-json").unwrap(),
        scope: scope("s1"),
        subject: "alice".into(),
        predicate: "owns".into(),
        object_digest: "digest".into(),
        claim_revision_ref: ClaimRevisionRef::new("claim-revision").unwrap(),
        valid_time: None,
        evidence_refs: vec![evidence("e1")],
    };

    let mut value = serde_json::to_value(candidate).unwrap();
    value["subject"] = json!(" ");

    assert!(
        serde_json::from_value::<CandidateProposition>(value).is_err(),
        "invalid CandidateProposition must fail during deserialization"
    );
}

#[test]
fn e2e_12_conflict_member_deserialization_rejects_missing_revision() {
    let mut value =
        serde_json::to_value(member("fact-revision-1", "claim-revision-1", scope("s1"))).unwrap();

    value["fact_revision_ref"] = Value::Null;
    value["claim_revision_ref"] = Value::Null;

    assert!(
        serde_json::from_value::<ConflictMember>(value).is_err(),
        "member without revision references must fail during deserialization"
    );
}

#[test]
fn e2e_12_conflict_adjudication_deserialization_rejects_missing_evidence() {
    let mut value = serde_json::to_value(adjudication(scope("s1"), None)).unwrap();

    value["evidence_refs"] = json!([]);

    assert!(
        serde_json::from_value::<ConflictAdjudication>(value).is_err(),
        "adjudication without evidence must fail during deserialization"
    );
}

#[test]
fn e2e_13_conflict_set_retains_all_competing_members() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-13").unwrap();

    registry
        .create(
            conflict_id.clone(),
            scope("s1"),
            TimeValue::Instant("2026-12-01T09:00:00Z".into()),
        )
        .unwrap();

    assert_eq!(registry.len(), 1);

    let first = member("fact-revision-1", "claim-revision-1", scope("s1"));
    let second = member("fact-revision-2", "claim-revision-2", scope("s1"));

    registry.add_member(&conflict_id, first.clone()).unwrap();
    registry.add_member(&conflict_id, second.clone()).unwrap();

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.status(), &ConflictSetStatus::Open);
    assert_eq!(conflict.members().len(), 2);
    assert_eq!(conflict.members()[0], first);
    assert_eq!(conflict.members()[1], second);

    assert_eq!(
        conflict.members()[0].fact_revision_ref,
        Some(FactRevisionRef::new("fact-revision-1").unwrap())
    );
    assert_eq!(
        conflict.members()[1].fact_revision_ref,
        Some(FactRevisionRef::new("fact-revision-2").unwrap())
    );

    assert!(conflict.validate().is_ok());
}

#[test]
fn e2e_13_duplicate_members_are_rejected_without_mutation() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-duplicate").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    let first = member("fact-revision-1", "claim-revision-1", scope("s1"));

    registry.add_member(&conflict_id, first.clone()).unwrap();

    assert_eq!(
        registry.add_member(&conflict_id, first),
        Err(DomainError::InvalidParent)
    );

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.members().len(), 1);
    assert!(conflict.validate().is_ok());
}

#[test]
fn e2e_13_cross_scope_members_are_rejected_without_mutation() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-scope").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    registry
        .add_member(
            &conflict_id,
            member("fact-revision-1", "claim-revision-1", scope("s1")),
        )
        .unwrap();

    let result = registry.add_member(
        &conflict_id,
        member("fact-revision-2", "claim-revision-2", scope("s2")),
    );

    assert_eq!(result, Err(DomainError::CrossScopeReference));

    let conflict = registry.get(&conflict_id).unwrap();
    assert_eq!(conflict.members().len(), 1);
    assert_eq!(conflict.members()[0].scope, scope("s1"));
}

#[test]
fn e2e_13_authoritative_adjudication_requires_reason_evidence_and_commit() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-adjudication").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    registry
        .add_member(
            &conflict_id,
            member("fact-revision-1", "claim-revision-1", scope("s1")),
        )
        .unwrap();

    let mut missing_reason = adjudication(scope("s1"), Some("fact-revision-1"));
    missing_reason.rationale.clear();

    assert_eq!(
        registry.adjudicate(&conflict_id, missing_reason),
        Err(DomainError::EmptyRequiredField("rationale"))
    );

    let mut missing_evidence = adjudication(scope("s1"), Some("fact-revision-1"));
    missing_evidence.evidence_refs.clear();

    assert_eq!(
        registry.adjudicate(&conflict_id, missing_evidence),
        Err(DomainError::MissingFactEvidence)
    );

    // Empty canonical_commit_id is now rejected directly at the serde boundary.
    assert!(serde_json::from_str::<OpaqueId>("\"\"").is_err());

    let invalid_winner = adjudication(scope("s1"), Some("not-a-member"));

    assert_eq!(
        registry.adjudicate(&conflict_id, invalid_winner),
        Err(DomainError::InvalidParent)
    );

    let conflict = registry.get(&conflict_id).unwrap();
    assert_eq!(conflict.status(), &ConflictSetStatus::Open);
    assert!(conflict.adjudications().is_empty());

    registry
        .adjudicate(
            &conflict_id,
            adjudication(scope("s1"), Some("fact-revision-1")),
        )
        .unwrap();

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.status(), &ConflictSetStatus::Adjudicated);
    assert_eq!(conflict.adjudications().len(), 1);
    assert_eq!(
        conflict.adjudications()[0].winning_revision,
        Some(FactRevisionRef::new("fact-revision-1").unwrap())
    );
    assert!(conflict.validate().is_ok());
}

#[test]
fn e2e_13_adjudication_without_winner_is_explicit_and_valid() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-no-winner").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    registry
        .add_member(
            &conflict_id,
            member("fact-revision-1", "claim-revision-1", scope("s1")),
        )
        .unwrap();

    registry
        .adjudicate(&conflict_id, adjudication(scope("s1"), None))
        .unwrap();

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.status(), &ConflictSetStatus::Adjudicated);
    assert_eq!(conflict.adjudications()[0].winning_revision, None);
    assert!(conflict.validate().is_ok());
}

#[test]
fn e2e_13_empty_conflict_set_cannot_be_adjudicated() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-empty").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    assert_eq!(
        registry.adjudicate(&conflict_id, adjudication(scope("s1"), None)),
        Err(DomainError::MissingFactEvidence)
    );

    assert_eq!(
        registry.get(&conflict_id).unwrap().status(),
        &ConflictSetStatus::Open
    );
}

#[test]
fn e2e_13_closed_conflict_set_rejects_all_lifecycle_mutations() {
    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-closed").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    registry
        .add_member(
            &conflict_id,
            member("fact-revision-1", "claim-revision-1", scope("s1")),
        )
        .unwrap();

    registry
        .adjudicate(
            &conflict_id,
            adjudication(scope("s1"), Some("fact-revision-1")),
        )
        .unwrap();

    registry
        .close(
            &conflict_id,
            TimeValue::Instant("2026-12-01T11:00:00Z".into()),
        )
        .unwrap();

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.status(), &ConflictSetStatus::Closed);
    assert!(conflict.is_closed());
    assert!(conflict.validate().is_ok());

    assert_eq!(
        registry.add_member(
            &conflict_id,
            member("fact-revision-2", "claim-revision-2", scope("s1")),
        ),
        Err(DomainError::InvalidMergeState)
    );

    assert_eq!(
        registry.adjudicate(
            &conflict_id,
            adjudication(scope("s1"), Some("fact-revision-1")),
        ),
        Err(DomainError::InvalidMergeState)
    );

    assert_eq!(
        registry.close(&conflict_id, TimeValue::Unknown),
        Err(DomainError::InvalidMergeState)
    );

    let conflict = registry.get(&conflict_id).unwrap();

    assert_eq!(conflict.status(), &ConflictSetStatus::Closed);
    assert_eq!(conflict.members().len(), 1);
    assert_eq!(conflict.adjudications().len(), 1);
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_invalid_open_state() {
    let mut value = serde_json::to_value(adjudicated_conflict("invalid-open")).unwrap();

    value["status"] = json!("Open");
    value["members"] = json!([]);

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "Open conflict set with adjudications must not have empty members"
    );
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_invalid_adjudicated_state() {
    let mut value = serde_json::to_value(open_conflict("invalid-adjudicated")).unwrap();

    value["status"] = json!("Adjudicated");

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "Adjudicated conflict set must contain exactly one adjudication"
    );
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_invalid_closed_state() {
    let mut value = serde_json::to_value(closed_conflict("invalid-closed")).unwrap();

    value["closed_at"] = Value::Null;

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "Closed conflict set must have closed_at"
    );
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_cross_scope_aggregate() {
    let mut value = serde_json::to_value(open_conflict("cross-scope-json")).unwrap();

    value["members"][0]["scope"] = serde_json::to_value(scope("s2")).unwrap();

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "cross-scope aggregate must fail during deserialization"
    );
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_adjudicated_empty_members() {
    let mut value = serde_json::to_value(
        ConflictSet::new(
            ConflictSetId::new("empty-adjudicated-json").unwrap(),
            scope("s1"),
            TimeValue::Unknown,
        )
        .unwrap(),
    )
    .unwrap();

    value["status"] = json!("Adjudicated");
    value["adjudications"] =
        json!([serde_json::to_value(adjudication(scope("s1"), None)).unwrap()]);

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "an adjudicated conflict set must retain at least one member"
    );
}

#[test]
fn e2e_13_conflict_set_deserialization_rejects_duplicate_members() {
    let first = member("fact-revision-1", "claim-revision-1", scope("s1"));
    let mut value = serde_json::to_value(open_conflict("duplicate-json")).unwrap();

    value["members"] = json!([
        serde_json::to_value(first.clone()).unwrap(),
        serde_json::to_value(first).unwrap()
    ]);

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "persisted duplicate members must be rejected"
    );
}

#[test]
fn e2e_14_typed_supersedes_binds_both_revision_identities() {
    let relation = supersedes();

    assert!(relation.validate().is_ok());
    assert_eq!(relation.predecessor().as_str(), "predecessor-revision");
    assert_eq!(relation.successor().as_str(), "successor-revision");
    assert_ne!(relation.predecessor(), relation.successor());
    assert_eq!(relation.scope(), &scope("s1"));
    assert_eq!(
        relation.canonical_commit_id().as_str(),
        "canonical-commit-14"
    );
    assert_eq!(
        relation.adjudicator().actor_id.as_str(),
        "authorized-adjudicator"
    );
    assert_eq!(relation.evidence_refs().len(), 1);
    assert_eq!(
        relation.rationale(),
        "The successor explicitly replaces the predecessor"
    );
    assert!(relation.valid_time().is_some());
    assert_eq!(relation.supersedes_id().as_str(), "supersedes-14");
}

#[test]
fn e2e_14_typed_supersedes_rejects_self_supersession() {
    let revision = FactRevisionRef::new("same-revision").unwrap();

    let result = TypedSupersedes::new(
        SupersedesId::new("self-supersedes").unwrap(),
        revision.clone(),
        revision,
        scope("s1"),
        None,
        ActorRef::new("adjudicator").unwrap(),
        "Invalid self replacement".into(),
        id("canonical-commit"),
        vec![evidence("e1")],
    );

    assert_eq!(result, Err(DomainError::InvalidParent));
}

#[test]
fn e2e_14_typed_supersedes_rejects_self_supersession_during_deserialization() {
    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["successor"] = value["predecessor"].clone();

    assert!(
        serde_json::from_value::<TypedSupersedes>(value).is_err(),
        "self-supersession must fail during deserialization"
    );
}

#[test]
fn e2e_14_typed_supersedes_rejects_missing_rationale_during_deserialization() {
    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["rationale"] = json!(" ");

    assert!(
        serde_json::from_value::<TypedSupersedes>(value).is_err(),
        "missing rationale must fail during deserialization"
    );
}

#[test]
fn e2e_14_typed_supersedes_rejects_missing_evidence_during_deserialization() {
    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["evidence_refs"] = json!([]);

    assert!(
        serde_json::from_value::<TypedSupersedes>(value).is_err(),
        "missing evidence must fail during deserialization"
    );
}

#[test]
fn e2e_14_typed_supersedes_rejects_empty_canonical_commit() {
    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["canonical_commit_id"] = json!("");

    assert!(
        serde_json::from_value::<TypedSupersedes>(value).is_err(),
        "empty canonical commit must fail during deserialization"
    );
}

#[test]
fn e2e_14_typed_supersedes_rejects_empty_revision_references() {
    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["predecessor"] = json!("");

    assert!(serde_json::from_value::<TypedSupersedes>(value).is_err());

    let relation = supersedes();
    let mut value = serde_json::to_value(relation).unwrap();

    value["successor"] = json!("");

    assert!(serde_json::from_value::<TypedSupersedes>(value).is_err());
}

#[test]
fn e2e_13_duplicate_revision_identity_is_rejected_despite_different_evidence_and_recorded_at() {
    let first = member("fact-revision-1", "claim-revision-1", scope("s1"));

    let mut same_revision_different_metadata = first.clone();
    same_revision_different_metadata.evidence_refs = vec![evidence("different-evidence")];
    same_revision_different_metadata.recorded_at =
        TimeValue::Instant("2026-12-02T10:00:00Z".into());

    let mut registry = ConflictSetRegistry::new();
    let conflict_id = ConflictSetId::new("conflict-duplicate-revision-identity").unwrap();

    registry
        .create(conflict_id.clone(), scope("s1"), TimeValue::Unknown)
        .unwrap();

    registry.add_member(&conflict_id, first.clone()).unwrap();

    assert_eq!(
        registry.add_member(&conflict_id, same_revision_different_metadata.clone()),
        Err(DomainError::InvalidParent)
    );

    let conflict = registry.get(&conflict_id).unwrap();
    assert_eq!(conflict.members().len(), 1);
    assert_eq!(conflict.members()[0], first);
    assert!(conflict.validate().is_ok());

    let mut value =
        serde_json::to_value(open_conflict("duplicate-revision-identity-json")).unwrap();

    value["members"] = json!([
        serde_json::to_value(first).unwrap(),
        serde_json::to_value(same_revision_different_metadata).unwrap()
    ]);

    assert!(
        serde_json::from_value::<ConflictSet>(value).is_err(),
        "members with identical revision references must be rejected even when evidence or recorded_at differs"
    );
}
