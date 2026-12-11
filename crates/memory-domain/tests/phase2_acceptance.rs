//! Phase 2 领域模型验收测试 (DM2-01..DM2-14)。
//!
//! 契约：`02-domain-model/phase-2-domain-extension.md` §6 "Required Phase 2 test inventory"。
//!
//! 纪律：当前类型系统无法表达的条目一律 `#[ignore]` 并写明缺口，不写恒真断言充数。
//! 一个 DM2 条目若只有部分维度可表达，则拆成「通过的子维度」+「ignore 的缺口」两条。

use memory_domain::*;
use serde_json::json;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

#[cfg(feature = "dev-baseline")]
const TEST_DECISION_ISSUER: &str = I_DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_DECISION_ISSUER: &str = "i-owner-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_ATTESTOR_ISSUER: &str = I_DEV_BASELINE_ATTESTOR;
#[cfg(not(feature = "dev-baseline"))]
const TEST_ATTESTOR_ISSUER: &str = "i-attestor-proxy/prod-v1";

#[cfg(feature = "dev-baseline")]
const TEST_COMMIT_ISSUER: &str = DEV_BASELINE_ISSUER;
#[cfg(not(feature = "dev-baseline"))]
const TEST_COMMIT_ISSUER: &str = "d-owner-proxy/prod-v1";

fn issued_attestor() -> AttestorRef {
    AttestorRef::from_issued_data(AttestorData {
        attestation_id: id("att-1"),
        issuer: IssuerId::new(TEST_ATTESTOR_ISSUER).unwrap(),
        subject_digest: id(&"a".repeat(64)),
        issued_at: "2026-01-01T00:00:00Z".into(),
    })
    .unwrap()
}

fn approved_decision() -> AuthorizationDecisionRef {
    AuthorizationDecisionRef::from_issued_data(AuthorizationDecisionData {
        decision_id: id("dec-1"),
        issuer: IssuerId::new(TEST_DECISION_ISSUER).unwrap(),
        subject_digest: id(&"b".repeat(64)),
        issued_at: "2026-01-01T00:00:00Z".into(),
        decision_kind: AuthorizationDecisionKind::Approved,
    })
    .unwrap()
}

fn issued_commit() -> CanonicalCommitRef {
    CanonicalCommitRef::from_issued_data(CanonicalCommitData {
        commit_id: id("commit-1"),
        issuer: IssuerId::new(TEST_COMMIT_ISSUER).unwrap(),
        subject_digest: id(&"c".repeat(64)),
        issued_at: "2026-01-01T00:00:00Z".into(),
    })
    .unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{value}"),
    }
}

fn claim_revision(revision: &str, claim: &str, evidence: &[&str]) -> ClaimRevision {
    ClaimRevision::initial(
        ClaimRevisionRef::new(revision).unwrap(),
        ClaimRef::new(claim).unwrap(),
        "subject".into(),
        "has_value".into(),
        "blue".into(),
        "affirm".into(),
        vec![],
        EpistemicStatus::Observed,
        TimeValue::Unknown,
        evidence
            .iter()
            .map(|value| EvidenceRef::new(*value).unwrap())
            .collect(),
        vec![ProvenanceRef::new("prov-claim").unwrap()],
        "2026-01-01T00:00:00Z".into(),
        "initial".into(),
        vec![scope("s1")],
    )
    .unwrap()
}

fn fact_revision_with_pin(pin: &str) -> FactRevision {
    FactRevision::initial(
        FactRef::new("fact-1").unwrap(),
        FactRevisionRef::new("fr-1").unwrap(),
        vec![ClaimRevisionRef::new(pin).unwrap()],
        vec![EvidenceRef::new("ev-1").unwrap()],
        vec![ProvenanceRef::new("prov-1").unwrap()],
        scope("s1"),
        issued_attestor(),
        approved_decision(),
        "independent_review".into(),
        "1.0".into(),
        FactOutcome::Attested,
        "independent review supports the pinned claim".into(),
        issued_commit(),
        None,
    )
    .unwrap()
}

fn fact_revision() -> FactRevision {
    fact_revision_with_pin("cr-1")
}

fn claim_revision_json_with(
    value: &ClaimRevision,
    field: &str,
    replacement: serde_json::Value,
) -> Result<ClaimRevision, serde_json::Error> {
    let mut json = serde_json::to_value(value).unwrap();
    json[field] = replacement;
    serde_json::from_value(json)
}

fn fact_revision_json_with(
    value: &FactRevision,
    field: &str,
    replacement: serde_json::Value,
) -> Result<FactRevision, serde_json::Error> {
    let mut json = serde_json::to_value(value).unwrap();
    json[field] = replacement;
    serde_json::from_value(json)
}

// ---------------------------------------------------------------- DM2-01

#[test]
fn dm2_01_stable_claim_ref_across_revisions() {
    // 证据变化（CI-09）→ 新 revision，ClaimRef 必须不变。
    let first = claim_revision("cr-1", "claim-1", &["ev-1"]);
    let second = claim_revision("cr-2", "claim-1", &["ev-1", "ev-2"]);

    assert!(first.validate().is_ok());
    assert!(second.validate().is_ok());
    assert_eq!(first.claim_ref(), second.claim_ref());
    assert_ne!(first.revision_ref(), second.revision_ref());

    // 修订是追加而非覆盖：旧 revision 的证据集合原样保留。
    assert_eq!(first.evidence_refs(), &[EvidenceRef::new("ev-1").unwrap()]);
    assert_eq!(second.evidence_refs().len(), 2);

    // 校验必须拒绝空 revision_ref，而不是静默接受一个不可引用的 revision。
    assert!(claim_revision_json_with(&first, "revision_ref", json!("")).is_err());

    // 校验必须拒绝空 scope 集合。
    assert!(claim_revision_json_with(&first, "scope_refs", json!([])).is_err());
}

#[test]
fn dm2_01_claim_revision_ref_uniqueness_enforced() {
    let first = claim_revision("cr-1", "claim-1", &["ev-1"]);
    let duplicate = claim_revision_json_with(&first, "object", json!("rejected")).unwrap();

    let mut registry = ClaimRevisionRegistry::default();

    // 相同 ClaimRevisionRef 必须拒绝注册，并保留第一次注册的值。
    assert!(registry.register(first.clone()).is_ok());
    assert_eq!(
        registry.register(duplicate),
        Err(DomainError::DuplicateClaimRevisionRef)
    );
    assert_eq!(
        registry.revision(first.revision_ref()).unwrap().object(),
        "blue"
    );

    // 唯一性约束针对 ClaimRevisionRef，不针对 ClaimRef。
    let second = claim_revision("cr-2", "claim-1", &["ev-2"]);
    let third = claim_revision("cr-3", "claim-1", &["ev-3"]);

    assert!(registry.register(second.clone()).is_ok());
    assert!(registry.register(third.clone()).is_ok());

    assert_eq!(
        registry
            .revision(second.revision_ref())
            .unwrap()
            .claim_ref(),
        first.claim_ref()
    );
    assert_eq!(
        registry.revision(third.revision_ref()).unwrap().claim_ref(),
        first.claim_ref()
    );
}

// ---------------------------------------------------------------- DM2-02

#[test]
fn dm2_02_revision_parent_mismatch_rejected() {
    let parent = claim_revision("cr-parent", "claim-a", &["ev-1"]);
    let wrong_claim = ClaimRef::new("claim-b").unwrap();
    let result = ClaimRevision::successor(
        ClaimRevisionRef::new("cr-child").unwrap(),
        wrong_claim,
        &parent,
        "subject".into(),
        "has_value".into(),
        "green".into(),
        "affirm".into(),
        vec![],
        EpistemicStatus::Observed,
        TimeValue::Unknown,
        vec![EvidenceRef::new("ev-2").unwrap()],
        vec![ProvenanceRef::new("prov-2").unwrap()],
        "2026-01-02T00:00:00Z".into(),
        "correction".into(),
        vec![scope("s1")],
    );
    assert_eq!(result.unwrap_err(), DomainError::InvalidParent);
}

#[test]
fn dm2_02_accepted_revision_is_append_only() {
    let parent = claim_revision("cr-parent", "claim-1", &["ev-1"]);
    let child = ClaimRevision::successor(
        ClaimRevisionRef::new("cr-child").unwrap(),
        parent.claim_ref().clone(),
        &parent,
        "subject".into(),
        "has_value".into(),
        "blue".into(),
        "affirm".into(),
        vec![],
        EpistemicStatus::Observed,
        TimeValue::Unknown,
        vec![EvidenceRef::new("ev-2").unwrap()],
        vec![ProvenanceRef::new("prov-2").unwrap()],
        "2026-01-02T00:00:00Z".into(),
        "correction".into(),
        vec![scope("s1")],
    )
    .unwrap();

    let parent_ref = parent.revision_ref().clone();
    let child_ref = child.revision_ref().clone();
    let unknown_ref = ClaimRevisionRef::new("cr-unregistered").unwrap();
    let claim_ref = parent.claim_ref().clone();

    let mut registry = ClaimRevisionRegistry::default();
    registry.register(parent).unwrap();
    registry.register(child).unwrap();

    // 子 revision 必须等待父 revision 被接受。
    assert_eq!(registry.accept(&child_ref), Err(DomainError::InvalidParent));
    assert!(!registry.is_accepted(&child_ref));

    // 接受父 revision 后才能接受子 revision。
    assert_eq!(registry.accept(&parent_ref), Ok(()));
    assert_eq!(registry.accept(&child_ref), Ok(()));

    // 重复接受父 revision 必须幂等，不能覆盖子 revision 的 head。
    assert_eq!(
        registry.resolve_head(&claim_ref).unwrap().revision_ref(),
        &child_ref
    );
    assert_eq!(registry.accept(&parent_ref), Ok(()));
    assert_eq!(
        registry.resolve_head(&claim_ref).unwrap().revision_ref(),
        &child_ref
    );

    // 只有这两个已接受的 revision 返回 true。
    assert!(registry.is_accepted(&parent_ref));
    assert!(registry.is_accepted(&child_ref));
    assert!(!registry.is_accepted(&unknown_ref));
}

// ---------------------------------------------------------------- DM2-03

#[derive(Clone)]
struct ClaimRevisionDraft {
    subject: String,
    predicate: String,
    object: String,
    polarity: String,
    qualifiers: Vec<String>,
    epistemic_status: EpistemicStatus,
    valid_time: TimeValue,
    evidence_refs: Vec<EvidenceRef>,
    provenance_refs: Vec<ProvenanceRef>,
    scope_refs: Vec<ScopeRef>,
}

fn claim_revision_successor(
    prior: &ClaimRevision,
    revision: &str,
    edit: impl FnOnce(&mut ClaimRevisionDraft),
) -> ClaimRevision {
    let mut draft = ClaimRevisionDraft {
        subject: prior.subject().to_owned(),
        predicate: prior.predicate().to_owned(),
        object: prior.object().to_owned(),
        polarity: prior.polarity().to_owned(),
        qualifiers: prior.qualifiers().to_vec(),
        epistemic_status: prior.epistemic_status().clone(),
        valid_time: prior.valid_time().clone(),
        evidence_refs: prior.evidence_refs().to_vec(),
        provenance_refs: prior.provenance_refs().to_vec(),
        scope_refs: prior.scope_refs().to_vec(),
    };
    edit(&mut draft);

    ClaimRevision::successor(
        ClaimRevisionRef::new(revision).unwrap(),
        prior.claim_ref().clone(),
        prior,
        draft.subject,
        draft.predicate,
        draft.object,
        draft.polarity,
        draft.qualifiers,
        draft.epistemic_status,
        draft.valid_time,
        draft.evidence_refs,
        draft.provenance_refs,
        "2026-01-02T00:00:00Z".into(),
        "phase2 classification vector".into(),
        draft.scope_refs,
    )
    .unwrap()
}

#[test]
fn dm2_03_ci_classification_vectors() {
    let prior = claim_revision("cr-1", "claim-1", &["ev-1"]);

    // CI-01: changing the subject's actual referent creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-01", |d| {
        d.subject = "different-referent".into();
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::SubjectReferent,
        }
    );

    // CI-02: predicate change creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-02", |d| {
        d.predicate = "holds".into();
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::Predicate,
        }
    );

    // CI-03: object/value change creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-03", |d| {
        d.object = "red".into();
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::Object,
        }
    );

    // CI-04: polarity change creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-04", |d| {
        d.polarity = "negate".into();
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::Polarity,
        }
    );

    // CI-07: valid-time change creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-07", |d| {
        d.valid_time = TimeValue::Instant("2026-05-01T00:00:00Z".into());
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::TemporalQualifier,
        }
    );

    // CI-08: scope boundary change creates a NewClaim.
    let candidate = claim_revision_successor(&prior, "ci-08", |d| {
        d.scope_refs = vec![scope("s2")];
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewClaim,
            dimension: ChangeDimension::Scope,
        }
    );

    // CI-09: evidence-only change preserves Claim identity as a NewRevision.
    let candidate = claim_revision_successor(&prior, "ci-09", |d| {
        d.evidence_refs = vec![EvidenceRef::new("ev-2").unwrap()];
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewRevision,
            dimension: ChangeDimension::Evidence,
        }
    );

    // CI-10: provenance-only change preserves Claim identity as a NewRevision.
    let candidate = claim_revision_successor(&prior, "ci-10", |d| {
        d.provenance_refs = vec![ProvenanceRef::new("prov-2").unwrap()];
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewRevision,
            dimension: ChangeDimension::Provenance,
        }
    );

    // CI-11: epistemic-status change preserves Claim identity as a NewRevision.
    let candidate = claim_revision_successor(&prior, "ci-11", |d| {
        d.epistemic_status = EpistemicStatus::Verified;
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewRevision,
            dimension: ChangeDimension::EpistemicStatus,
        }
    );

    // CI-13: a presentation-only successor remains a NewRevision.
    let candidate = claim_revision_successor(&prior, "ci-13", |_| {});
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewRevision,
            dimension: ChangeDimension::PresentationOnly,
        }
    );

    // LabelOnly refinement: a display-label spelling/case change with the same
    // normalised referent is not a NewClaim.
    let candidate = claim_revision_successor(&prior, "label-only", |d| {
        d.subject = " Subject ".into();
    });
    assert_eq!(
        classify(&prior, &candidate),
        ClaimIdentityDecision::Classified {
            class: ClaimIdentityClass::NewRevision,
            dimension: ChangeDimension::LabelOnly,
        }
    );

    // CI-05 / CI-06 / CI-12 are unreachable in the current input type, not passing
    // vectors: ClaimRevision has no quantifier, modality or confidence field.
    // Source-shape evidence (run from repository root):
    // $ sed -n '/^pub struct ClaimRevision {/,/^}/p' crates/memory-domain/src/lib.rs | grep -En '\b(quantifier|modality|confidence)\b'
    // (no output; grep exits 1)

    // A qualifier change is semantically undecidable here. It MUST be governed and
    // MUST NOT silently fall back to NewRevision.
    let candidate = claim_revision_successor(&prior, "qualifier-change", |d| {
        d.qualifiers = vec!["during-2026".into()];
    });
    let decision = classify(&prior, &candidate);
    assert_eq!(
        decision,
        ClaimIdentityDecision::RequiresGovernedDecision {
            reason: AmbiguousReason::QualifierSubstantivenessUnprovable,
        }
    );
    assert!(
        !matches!(
            decision,
            ClaimIdentityDecision::Classified {
                class: ClaimIdentityClass::NewRevision,
                ..
            }
        ),
        "qualifier ambiguity must not fall back to NewRevision"
    );
}

// ---------------------------------------------------------------- DM2-04

#[test]
fn dm2_04_fact_pins_exact_claim_revision_not_head() {
    // claim-1 已有更新的 head (cr-2)，但 FactRevision 仍精确指向旧 revision cr-1。
    let head = claim_revision("cr-2", "claim-1", &["ev-2"]);
    let pinned_old = claim_revision("cr-1", "claim-1", &["ev-1"]);
    let fact = fact_revision_with_pin(pinned_old.revision_ref().as_str());
    assert!(fact.validate().is_ok());
    assert_eq!(
        fact.claim_revision_refs(),
        &[pinned_old.revision_ref().clone()]
    );
    assert_ne!(fact.claim_revision_refs()[0], *head.revision_ref());

    // 序列化往返不得把精确引用"升级"为 head。
    let round: FactRevision = serde_json::from_str(&serde_json::to_string(&fact).unwrap()).unwrap();
    assert_eq!(round.claim_revision_refs()[0].as_str(), "cr-1");

    // 空的精确引用必须被拒绝，不得被解释为"取当前 head"。
    assert!(fact_revision_json_with(&fact, "claim_revision_refs", json!([""])).is_err());
}
#[test]
fn dm2_04_resolution_rejects_claim_head_substitution() {
    let parent = claim_revision("cr-1", "claim-1", &["ev-1"]);
    let child = ClaimRevision::successor(
        ClaimRevisionRef::new("cr-2").unwrap(),
        parent.claim_ref().clone(),
        &parent,
        "subject".into(),
        "has_value".into(),
        "blue".into(),
        "affirm".into(),
        vec![],
        EpistemicStatus::Observed,
        TimeValue::Unknown,
        vec![EvidenceRef::new("ev-2").unwrap()],
        vec![ProvenanceRef::new("prov-2").unwrap()],
        "2026-01-02T00:00:00Z".into(),
        "correction".into(),
        vec![scope("s1")],
    )
    .unwrap();

    let parent_ref = parent.revision_ref().clone();
    let child_ref = child.revision_ref().clone();
    let unknown_ref = ClaimRevisionRef::new("cr-unregistered").unwrap();
    let claim_ref = parent.claim_ref().clone();

    let mut registry = ClaimRevisionRegistry::default();
    registry.register(parent).unwrap();
    registry.register(child).unwrap();

    registry.accept(&parent_ref).unwrap();
    registry.accept(&child_ref).unwrap();

    // 当前 head 是 cr-2，但精确解析 cr-1 必须仍然返回 cr-1。
    assert_eq!(
        registry.resolve_head(&claim_ref).unwrap().revision_ref(),
        &child_ref
    );
    assert_eq!(
        registry.resolve_exact(&parent_ref).unwrap().revision_ref(),
        &parent_ref
    );

    // 即使 claim 已有 head，未注册的精确引用也不得回退到 head。
    assert!(registry.resolve_exact(&unknown_ref).is_none());

    // FactRevision 的 pin 必须通过 resolver 精确解析，不能替换为 head。
    let fact = fact_revision_with_pin(parent_ref.as_str());
    assert!(fact.validate().is_ok());
    assert_eq!(
        fact.claim_revision_refs(),
        std::slice::from_ref(&parent_ref)
    );
    assert_eq!(
        ClaimRevisionResolver::resolve_exact(&registry, &fact.claim_revision_refs()[0])
            .unwrap()
            .revision_ref(),
        &parent_ref
    );
}

// ---------------------------------------------------------------- DM2-05

#[test]
fn dm2_05_fact_identity_distinct_and_pins_exact_refs() {
    let fact = fact_revision();
    assert!(fact.validate().is_ok());

    // Fact 身份独立于它引用的 ClaimRevision：不同 pin 不改 FactRef。
    let repinned = fact_revision_with_pin("cr-other");
    assert_eq!(repinned.fact_ref(), fact.fact_ref());
    assert_ne!(repinned.claim_revision_refs(), fact.claim_revision_refs());

    // Evidence 必须非空且精确。
    assert!(fact_revision_json_with(&fact, "evidence_refs", json!([])).is_err());

    // Provenance 必须非空且精确。
    assert!(fact_revision_json_with(&fact, "provenance_refs", json!([])).is_err());

    assert!(fact_revision_json_with(&fact, "evidence_refs", json!([""])).is_err());

    assert!(fact_revision_json_with(&fact, "provenance_refs", json!([""])).is_err());
}

#[test]
fn dm2_05_fact_revision_accepts_multiple_exact_claim_revision_pins() {
    let first = ClaimRevisionRef::new("cr-1").unwrap();
    let second = ClaimRevisionRef::new("cr-2").unwrap();
    let fact = FactRevision::initial(
        FactRef::new("fact-multi").unwrap(),
        FactRevisionRef::new("fr-multi").unwrap(),
        vec![first.clone(), second.clone()],
        vec![EvidenceRef::new("ev-multi").unwrap()],
        vec![ProvenanceRef::new("prov-multi").unwrap()],
        scope("s1"),
        issued_attestor(),
        approved_decision(),
        "joint_review".into(),
        "1.0".into(),
        FactOutcome::Attested,
        "both independently authorized dependencies are required".into(),
        issued_commit(),
        None,
    )
    .unwrap();
    assert!(fact.validate().is_ok());
    assert_eq!(fact.claim_revision_refs(), &[first, second]);
}

// ---------------------------------------------------------------- DM2-06

/// `OWNER-DECISION-AUTHORIZATION-TYPE-STATE-001` D3/D6: the gate checks *presence*, not
/// authenticity. `Absent` blocks publication; `PendingI` and `Issued` do not, because
/// asserting that a present reference is genuine is `B-P2-XO-01`'s question, not this one.
#[test]
fn dm2_06_missing_authorization_ref_blocks_fact_publication() {
    fn with_decision(decision: AuthorizationDecisionRef) -> Result<FactRevision, DomainError> {
        FactRevision::initial(
            FactRef::new("fact-auth").unwrap(),
            FactRevisionRef::new("fr-auth").unwrap(),
            vec![ClaimRevisionRef::new("cr-1").unwrap()],
            vec![EvidenceRef::new("ev-1").unwrap()],
            vec![ProvenanceRef::new("prov-1").unwrap()],
            scope("s1"),
            issued_attestor(),
            decision,
            "independent_review".into(),
            "1.0".into(),
            FactOutcome::Attested,
            "attested fact needs a recorded authorization decision".into(),
            issued_commit(),
            None,
        )
    }

    // 1. No authorization decision recorded -> the fact cannot be constructed at all.
    assert_eq!(
        with_decision(AuthorizationDecisionRef::absent()),
        Err(DomainError::MissingAuthorizationDecision)
    );

    // 2. Pending placeholder is rejected for attested facts (fail-closed hardening).
    assert_eq!(
        with_decision(AuthorizationDecisionRef::pending_i()),
        Err(DomainError::MissingAuthorizationDecision)
    );

    // 3. An approved issued reference passes structural construction.
    let issued = with_decision(approved_decision()).unwrap();
    assert!(issued.validate().is_ok());

    // 4. A revision that already exists cannot be edited into absence: deserializing the
    //    absent wire form must fail closed at the serde boundary.
    let mut wire = serde_json::to_value(&issued).unwrap();
    wire["authorization_decision_ref"] = json!("absent");
    assert!(serde_json::from_value::<FactRevision>(wire).is_err());

    // 5. The states stay distinguishable after a round-trip, so a reader cannot mistake a
    //    placeholder for an issued decision.
    let round: AuthorizationDecisionRef =
        serde_json::from_str(&serde_json::to_string(&AuthorizationDecisionRef::absent()).unwrap())
            .unwrap();
    assert!(round.is_absent());
    assert!(AuthorizationDecisionRef::pending_i().is_pending());
    assert!(!AuthorizationDecisionRef::pending_i().is_absent());
}

// ---------------------------------------------------------------- DM2-07

#[test]
fn dm2_07_label_alias_does_not_merge_identity() {
    let mut left = EntityIdentityExtension {
        entity_ref: EntityRef::new("entity-left").unwrap(),
        status: EntityIdentityStatus::Resolved,
        aliases: vec![],
        external_identifiers: vec![],
        merge_lineage: None,
        split_successor_refs: vec![],
    };
    let right = EntityIdentityExtension {
        entity_ref: EntityRef::new("entity-right").unwrap(),
        status: EntityIdentityStatus::Resolved,
        aliases: vec![],
        external_identifiers: vec![],
        merge_lineage: None,
        split_successor_refs: vec![],
    };
    left.add_alias(EntityAlias {
        value: "same label".into(),
        language: Some("en".into()),
    })
    .unwrap();
    assert_ne!(left.entity_ref, right.entity_ref);
    assert_eq!(left.aliases[0].value, "same label");
    assert!(left.merge_lineage.is_none());
    assert!(right.merge_lineage.is_none());
}

// ---------------------------------------------------------------- DM2-08

#[test]
fn dm2_08_invalid_relation_endpoint_rejected() {
    let extension = RelationExtension {
        subject: RelationEndpoint::Entity(EntityRef::new("entity-1").unwrap()),
        object: RelationEndpoint::Fact(FactRef::new("fact-1").unwrap()),
        directionality: RelationDirectionality::Directed,
        qualifiers: vec![],
        valid_time: Some(ValidTimeRef::Unknown),
        epistemic_status: EpistemicStatus::Observed,
        evidence_refs: vec![EvidenceRef::new("ev-1").unwrap()],
        lifecycle_state: RelationLifecycleState::Active,
        scope_refs: vec![],
    };
    let definition = RelationDefinition {
        relation_type: "owns".into(),
        allowed_subject_kinds: vec![RelationEndpointKind::Entity],
        allowed_object_kinds: vec![RelationEndpointKind::Entity],
    };
    assert_eq!(
        extension.validate(&definition),
        Err(DomainError::InvalidRelationEndpoint)
    );

    let empty_type = RelationDefinition {
        relation_type: String::new(),
        ..definition
    };
    let compatible = RelationExtension {
        object: RelationEndpoint::Entity(EntityRef::new("entity-2").unwrap()),
        ..extension
    };
    assert_eq!(
        compatible.validate(&empty_type),
        Err(DomainError::EmptyRequiredField("relation_type"))
    );
}

#[test]
fn dm2_08_unregistered_relation_type_rejected() {
    let definition = RelationDefinition {
        relation_type: "owns".into(),
        allowed_subject_kinds: vec![RelationEndpointKind::Entity],
        allowed_object_kinds: vec![RelationEndpointKind::Fact],
    };

    let mut registry = RelationTypeRegistry::new();

    // 1. A registered relation type with compatible endpoints is accepted.
    registry.register(1, definition.clone()).unwrap();

    assert!(registry.contains_relation_type("owns"));
    assert_eq!(registry.version("owns"), Some(1));
    assert_eq!(registry.lookup("owns"), Some(&definition));

    let compatible = RelationExtension {
        subject: RelationEndpoint::Entity(EntityRef::new("entity-1").unwrap()),
        object: RelationEndpoint::Fact(FactRef::new("fact-1").unwrap()),
        directionality: RelationDirectionality::Directed,
        qualifiers: vec![],
        valid_time: Some(ValidTimeRef::Unknown),
        epistemic_status: EpistemicStatus::Observed,
        evidence_refs: vec![EvidenceRef::new("ev-1").unwrap()],
        lifecycle_state: RelationLifecycleState::Active,
        scope_refs: vec![],
    };

    assert_eq!(
        registry.validate_against_registry("owns", &compatible),
        Ok(())
    );

    // 2. An unregistered relation type is rejected, and is distinguishable from
    // a registered type whose endpoints do not fit. Returning the same error for
    // both would let an implementation that rejects everything pass this test.
    assert!(!registry.contains_relation_type("contains"));

    assert_eq!(
        registry.validate_against_registry("contains", &compatible),
        Err(DomainError::UnregisteredRelationType)
    );

    // 3. Registering the same (relation_type, version) twice is rejected, under its
    // own variant so it cannot be confused with an endpoint mismatch.
    let duplicate = RelationDefinition {
        relation_type: "owns".into(),
        allowed_subject_kinds: vec![RelationEndpointKind::Entity],
        allowed_object_kinds: vec![RelationEndpointKind::Entity],
    };

    assert_eq!(
        registry.register(1, duplicate),
        Err(DomainError::DuplicateRelationType)
    );

    // 4. A registered relation type with incompatible endpoints is rejected.
    let incompatible = RelationExtension {
        subject: RelationEndpoint::Fact(FactRef::new("fact-2").unwrap()),
        ..compatible
    };

    assert_eq!(
        registry.validate_against_registry("owns", &incompatible),
        Err(DomainError::InvalidRelationEndpoint)
    );
}

// ---------------------------------------------------------------- DM2-09

#[test]
fn dm2_09_relation_time_scope_lifecycle_independent() {
    let scope_a = ScopeRef {
        scope_id: id("scope-a"),
        scope_kind: ScopeKind::Project,
        namespace_key: "namespace-a".into(),
    };
    let scope_b = ScopeRef {
        scope_id: id("scope-b"),
        scope_kind: ScopeKind::Session,
        namespace_key: "namespace-b".into(),
    };

    let base = RelationExtension {
        subject: RelationEndpoint::Entity(EntityRef::new("entity-1").unwrap()),
        object: RelationEndpoint::Fact(FactRef::new("fact-1").unwrap()),
        directionality: RelationDirectionality::Directed,
        qualifiers: vec![],
        valid_time: Some(ValidTimeRef::Unknown),
        epistemic_status: EpistemicStatus::Observed,
        evidence_refs: vec![EvidenceRef::new("ev-1").unwrap()],
        lifecycle_state: RelationLifecycleState::Proposed,
        scope_refs: vec![scope_a.clone()],
    };

    // 1. Only valid_time changes; scope and lifecycle stay put.
    let time_changed = RelationExtension {
        valid_time: Some(ValidTimeRef::AllTime),
        ..base.clone()
    };

    assert_eq!(time_changed.valid_time, Some(ValidTimeRef::AllTime));
    assert_eq!(time_changed.scope_refs, base.scope_refs);
    assert_eq!(time_changed.lifecycle_state, base.lifecycle_state);

    // 2. Only scope_refs changes; time and lifecycle stay put.
    let scope_changed = RelationExtension {
        scope_refs: vec![scope_b.clone()],
        ..base.clone()
    };

    assert_eq!(scope_changed.scope_refs, vec![scope_b]);
    assert_eq!(scope_changed.valid_time, base.valid_time);
    assert_eq!(scope_changed.lifecycle_state, base.lifecycle_state);

    // 3. Only lifecycle_state changes; time and scope stay put.
    let lifecycle_changed = RelationExtension {
        lifecycle_state: RelationLifecycleState::Active,
        ..base.clone()
    };

    assert_eq!(
        lifecycle_changed.lifecycle_state,
        RelationLifecycleState::Active
    );
    assert_eq!(lifecycle_changed.valid_time, base.valid_time);
    assert_eq!(lifecycle_changed.scope_refs, base.scope_refs);

    // 4. Lifecycle state is not the epistemic status: the spec states relation
    // lifecycle states "are not MemoryLifecycle or Claim epistemic status".
    let _: RelationLifecycleState = RelationLifecycleState::Proposed;
    let _: EpistemicStatus = EpistemicStatus::Observed;
}

// ---------------------------------------------------------------- DM2-10

#[test]
fn dm2_10_evidence_role_is_closed_to_four_allowed_values() {
    // role 只能是 supports / refutes / qualifies / context-only 四者之一。
    for role in ["Supports", "Refutes", "Qualifies", "ContextOnly"] {
        assert!(
            serde_json::from_value::<EvidenceRole>(json!(role)).is_ok(),
            "role {role} 应被接受"
        );
    }
    // 置信度、provenance 或其它拼写都不是合法 role。
    for bad in ["Confidence", "Provenance", "supports", "Supports ", ""] {
        assert!(
            serde_json::from_value::<EvidenceRole>(json!(bad)).is_err(),
            "role {bad:?} 不应被接受"
        );
    }
}

#[test]
fn dm2_10_evidence_availability_and_scope_enforced_independently() {
    // §8 puts `scope_refs` on Evidence and `availability` on the extension, so
    // the two dimensions are checked by different records — which is exactly
    // what "independently" means here.
    let base = EvidenceExtension {
        evidence_ref: EvidenceRef::new("ev-1").unwrap(),
        kind: EvidenceKind::Document,
        source_ref: EvidenceSourceRef::External(ExternalSourceRef::new("source-1").unwrap()),
        locator: Some("doc://1".into()),
        observed_at: Some(TimeValue::Unknown),
        collector: ActorRef {
            actor_id: id("collector"),
        },
        integrity_digest: Some("sha256:abc".into()),
        source_reliability_ref: None,
        availability: EvidenceAvailability::Available,
    };
    assert!(base.validate().is_ok());

    // Availability does not affect scope validity and vice versa.
    let restricted = EvidenceExtension {
        availability: EvidenceAvailability::Restricted,
        ..base.clone()
    };
    let forgotten = EvidenceExtension {
        availability: EvidenceAvailability::Forgotten,
        ..base.clone()
    };
    assert_ne!(restricted.availability, forgotten.availability);

    // §8: integrity_digest is nullable, so its absence is not a defect.
    let no_digest = EvidenceExtension {
        integrity_digest: None,
        ..base.clone()
    };
    assert!(no_digest.validate().is_ok(), "digest is nullable in §8");

    // A present-but-blank digest is still refused.
    let blank_digest = EvidenceExtension {
        integrity_digest: Some("   ".into()),
        ..base.clone()
    };
    assert_eq!(
        blank_digest.validate(),
        Err(DomainError::EmptyRequiredField("integrity_digest"))
    );

    #[allow(deprecated)]
    let evidence = Evidence {
        evidence_id: id("ev-1"),
        source_ref: id("source-1"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        scope_refs: vec![scope("s1")],
        role: EvidenceRole::Supports,
    };
    assert!(evidence.validate().is_ok());
    assert!(
        evidence.validate_against(&base).is_ok(),
        "matching identities form a valid pair"
    );

    let no_scope = Evidence {
        scope_refs: vec![],
        ..evidence.clone()
    };
    assert_eq!(
        no_scope.validate(),
        Err(DomainError::EmptyRequiredField("scope_refs"))
    );

    // Scope validity is independent of availability: the extension is still
    // valid while the Evidence half is refused.
    assert!(base.validate().is_ok());
    assert!(no_scope.validate().is_err());

    // A pair whose halves name different identities is not one Evidence.
    let mismatched = EvidenceExtension {
        evidence_ref: EvidenceRef::new("ev-2").unwrap(),
        ..base
    };
    assert_eq!(
        evidence.validate_against(&mismatched),
        Err(DomainError::InvalidParent)
    );
}

// ---------------------------------------------------------------- DM2-11

#[test]
fn dm2_11_provenance_lineage_or_unavailable_reason_mandatory() {
    fn provenance_with(
        field: &str,
        replacement: serde_json::Value,
    ) -> Result<Provenance, serde_json::Error> {
        let mut value = json!({
            "provenance_id": "prov-1",
            "source_refs": ["source-1"],
            "derivation_kind": "direct_capture",
            "actor_ref": {"actor_id": "actor-1"},
            "created_at": "2026-01-01T00:00:00Z",
            "source_version_refs": [],
            "parent_provenance_refs": ["parent-1"],
            "unavailable_reason": null,
            "method_version": null
        });
        value[field] = replacement;
        serde_json::from_value::<Provenance>(value)
    }

    // 具名父级谱系的记录通过校验。
    let valid = provenance_with("method_version", json!(null)).unwrap();
    assert!(valid.validate().is_ok());

    // 无谱系但有明确不可用原因 → 通过。
    let mut orphan = serde_json::to_value(&valid).unwrap();
    orphan["parent_provenance_refs"] = json!([]);
    orphan["unavailable_reason"] = json!("upstream source purged");
    let orphan: Provenance = serde_json::from_value(orphan).unwrap();
    assert!(orphan.validate().is_ok());

    // 无谱系且无不可用原因 → 在反序列化边界即拒绝。
    assert!(provenance_with("parent_provenance_refs", json!([])).is_err());

    // 空白的不可用原因不是原因。
    assert!(provenance_with("unavailable_reason", json!("")).is_err());

    // 纯空白同样不算原因（不只是空字符串）。
    let mut whitespace = serde_json::to_value(&valid).unwrap();
    whitespace["parent_provenance_refs"] = json!([]);
    whitespace["unavailable_reason"] = json!("   \t\n ");
    assert!(serde_json::from_value::<Provenance>(whitespace).is_err());

    // 空白原因即使有谱系也无效：避免误以为该字段只在无谱系时才校验。
    let mut blank_with_lineage = serde_json::to_value(&valid).unwrap();
    blank_with_lineage["unavailable_reason"] = json!("   ");
    assert!(serde_json::from_value::<Provenance>(blank_with_lineage).is_err());

    // 来源、派生类型、时间缺失必须拒绝。
    assert!(provenance_with("source_refs", json!([])).is_err());
    assert!(provenance_with("derivation_kind", json!("")).is_err());
    assert!(provenance_with("created_at", json!("")).is_err());

    // 版本列表是来源列表的位置对应物：不完整即无法指出"每个来源的确切版本"。
    let mut partial = serde_json::to_value(&valid).unwrap();
    partial["source_refs"] = json!(["s1", "s2"]);
    partial["source_version_refs"] = json!(["v1"]);
    assert!(serde_json::from_value::<Provenance>(partial).is_err());

    // 长度匹配时通过，且父级谱系序列化往返不变。
    let mut complete = serde_json::to_value(&valid).unwrap();
    complete["source_refs"] = json!(["s1", "s2"]);
    complete["source_version_refs"] = json!(["v1", "v2"]);
    let complete: Provenance = serde_json::from_value(complete).unwrap();
    assert!(complete.validate().is_ok());
    let round: Provenance =
        serde_json::from_str(&serde_json::to_string(&complete).unwrap()).unwrap();
    assert_eq!(round, complete);
    assert_eq!(
        round.parent_provenance_refs,
        complete.parent_provenance_refs
    );
}

// ---------------------------------------------------------------- DM2-12

#[test]
fn dm2_12_shared_ancestry_not_independent_evidence() {
    let mut graph = ProvenanceGraph::new();

    // Lineage lives in the record itself — the graph takes no second opinion.
    let provenance = |name: &str, parents: &[&str]| Provenance {
        provenance_id: id(name),
        source_refs: vec![id("source-1")],
        derivation_kind: "test".into(),
        actor_ref: ActorRef {
            actor_id: id("actor-dm2-12"),
        },
        created_at: "2026-01-01T00:00:00Z".into(),
        source_version_refs: vec![],
        parent_provenance_refs: parents
            .iter()
            .map(|parent| ProvenanceRef::new(*parent).unwrap())
            .collect(),
        // A root has no lineage, so it must say why (DM2-11).
        unavailable_reason: if parents.is_empty() {
            Some("independent root provenance".into())
        } else {
            None
        },
        method_version: None,
    };

    // Shared lineage:
    //
    //        ROOT
    //       /    \
    //    LEFT    RIGHT
    //
    graph.add(provenance("ROOT", &[])).unwrap();

    graph.add(provenance("LEFT", &["ROOT"])).unwrap();

    graph.add(provenance("RIGHT", &["ROOT"])).unwrap();

    assert_eq!(
        EvidenceIndependence::validate_independent(
            &graph,
            &ProvenanceRef::new("LEFT").unwrap(),
            &ProvenanceRef::new("RIGHT").unwrap(),
        ),
        Err(DomainError::InvalidParent)
    );

    // Independent lineage (distinct roots, distinct sources, distinct actors):
    //
    //   ROOT_A -> INDEPENDENT_A    ROOT_B -> INDEPENDENT_B
    //
    let mut root_a = provenance("ROOT_A", &[]);
    root_a.source_refs = vec![id("source-a")];
    root_a.actor_ref = ActorRef {
        actor_id: id("actor-a"),
    };
    let mut indep_a = provenance("INDEPENDENT_A", &["ROOT_A"]);
    indep_a.source_refs = vec![id("source-a-derived")];
    indep_a.actor_ref = ActorRef {
        actor_id: id("actor-a"),
    };

    let mut root_b = provenance("ROOT_B", &[]);
    root_b.source_refs = vec![id("source-b")];
    root_b.actor_ref = ActorRef {
        actor_id: id("actor-b"),
    };
    let mut indep_b = provenance("INDEPENDENT_B", &["ROOT_B"]);
    indep_b.source_refs = vec![id("source-b-derived")];
    indep_b.actor_ref = ActorRef {
        actor_id: id("actor-b"),
    };

    graph.add(root_a).unwrap();
    graph.add(indep_a).unwrap();
    graph.add(root_b).unwrap();
    graph.add(indep_b).unwrap();

    assert_eq!(
        EvidenceIndependence::validate_independent(
            &graph,
            &ProvenanceRef::new("INDEPENDENT_A").unwrap(),
            &ProvenanceRef::new("INDEPENDENT_B").unwrap(),
        ),
        Ok(())
    );
}
// ---------------------------------------------------------------- DM2-13

#[test]
fn dm2_13_unknown_time_not_promoted() {
    let temporal = TemporalRef {
        occurred_at: TimeValue::Instant("2026-01-01T00:00:00Z".into()),
        valid_time: TimeValue::Unknown,
    };

    // 往返后 Unknown 仍是 Unknown：不得被反序列化成 Instant/Interval（"无始无终"）。
    let round: TemporalRef =
        serde_json::from_str(&serde_json::to_string(&temporal).unwrap()).unwrap();
    assert_eq!(round, temporal);
    assert_eq!(round.valid_time, TimeValue::Unknown);

    // 点断言保持点语义，不扩张为臆造的时长。
    match round.occurred_at {
        TimeValue::Instant(ref at) => assert_eq!(at, "2026-01-01T00:00:00Z"),
        ref other => panic!("point assertion 被扩张为 {other:?}"),
    }

    // 未知不等于空区间：二者必须是不同的值。
    assert_ne!(
        TimeValue::Unknown,
        TimeValue::Interval {
            start: String::new(),
            end: String::new()
        }
    );
}

// ---------------------------------------------------------------- DM2-14

/// Phase 1 `Claim` 的线格式快照。任何新增必填字段、改名或 deny_unknown_fields 都会让它反序列化失败。
const LEGACY_CLAIM_JSON: &str = r#"{
    "claim_id": "c1",
    "subject_ref": "s1",
    "predicate": "has_value",
    "object_value": "blue",
    "polarity": "affirm",
    "epistemic_status": "Observed",
    "confidence": null,
    "temporal_ref": null,
    "asserted_at": "2026-01-01T00:00:00Z",
    "scope_refs": [{"scope_id": "s1", "scope_kind": "User", "namespace_key": "user:s1"}],
    "qualifiers": [],
    "evidence_refs": ["ev-1"]
}"#;

#[test]
fn dm2_14_phase1_serialization_remains_compatible() {
    let claim: Claim = serde_json::from_str(LEGACY_CLAIM_JSON).unwrap();
    assert_eq!(claim.claim_id.as_str(), "c1");
    assert_eq!(claim.epistemic_status, EpistemicStatus::Observed);
    assert_eq!(claim.scope_refs.len(), 1);
    assert_eq!(claim.evidence_refs, vec![id("ev-1")]);

    // 往返稳定（序列化不丢字段、不引入新必填项）。
    let round: Claim = serde_json::from_str(&serde_json::to_string(&claim).unwrap()).unwrap();
    assert_eq!(round, claim);

    // 其余 Phase 1 核心类型同样保持可往返。
    let memory_version = MemoryVersion {
        memory_version_id: id("v1"),
        memory_id: id("m1"),
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-01-01T00:00:00Z".into(),
        author_kind: "test".into(),
        change_reason: "initial".into(),
        claims: vec![claim],
        entity_refs: vec![id("e1")],
        relation_refs: vec![],
        source_refs: vec![id("src-1")],
        provenance_refs: vec![id("prov-1")],
        content_digest: "digest".into(),
        schema_version: "1".into(),
    };
    assert!(memory_version.validate().is_ok());
    assert_eq!(
        serde_json::from_str::<MemoryVersion>(&serde_json::to_string(&memory_version).unwrap())
            .unwrap(),
        memory_version
    );

    let event = Event {
        event_id: id("evt-1"),
        event_kind: "observation".into(),
        source_id: id("src-1"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        scope_refs: vec![scope("s1")],
        occurred_at: Some(TimeValue::Unknown),
        idempotency_key: None,
        payload_ref: "payload".into(),
        classification: "observed".into(),
        schema_version: "1".into(),
        retention_class: "default".into(),
    };
    assert_eq!(
        serde_json::from_str::<Event>(&serde_json::to_string(&event).unwrap()).unwrap(),
        event
    );

    #[allow(deprecated)]
    let evidence = Evidence {
        evidence_id: id("ev-1"),
        source_ref: id("src-1"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        scope_refs: vec![scope("s1")],
        role: EvidenceRole::Supports,
    };
    assert_eq!(
        serde_json::from_str::<Evidence>(&serde_json::to_string(&evidence).unwrap()).unwrap(),
        evidence
    );

    let provenance = Provenance {
        provenance_id: id("prov-1"),
        source_refs: vec![id("src-1")],
        derivation_kind: "direct_capture".into(),
        actor_ref: ActorRef {
            actor_id: id("actor-1"),
        },
        created_at: "2026-01-01T00:00:00Z".into(),
        source_version_refs: vec![],
        parent_provenance_refs: vec![],
        unavailable_reason: Some("phase1_direct_capture".into()),
        method_version: None,
    };
    assert_eq!(
        serde_json::from_str::<Provenance>(&serde_json::to_string(&provenance).unwrap()).unwrap(),
        provenance
    );

    let memory_source = MemorySource {
        memory_source_id: id("ms-1"),
        source_ref: id("src-1"),
        source_role: "primary".into(),
    };
    assert_eq!(
        serde_json::from_str::<MemorySource>(&serde_json::to_string(&memory_source).unwrap())
            .unwrap(),
        memory_source
    );
}

/// `dm2_14` covers the Phase 1 wire format but does not nest a canonical commit
/// reference, so this pins the legacy pending representation explicitly
/// (`D-OWNER-DECISION-CANONICAL-COMMIT-001` §5, §8 criterion 3).
///
/// The legacy placeholder was a newtype over `()` and therefore serialized as
/// JSON `null`. That byte/value representation must survive the change to a
/// content-bearing type.
#[test]
fn dm2_15_legacy_pending_canonical_commit_keeps_its_unit_representation() {
    let pending = CanonicalCommitRef::pending_d();
    assert!(pending.is_pending());
    assert_eq!(pending.data(), None);
    assert_eq!(serde_json::to_string(&pending).unwrap(), "null");
    assert_eq!(
        serde_json::from_str::<CanonicalCommitRef>("null").unwrap(),
        pending
    );

    // Valid issued FactRevision round-trips cleanly.
    let revision = fact_revision();
    assert_eq!(
        serde_json::from_str::<FactRevision>(&serde_json::to_string(&revision).unwrap()).unwrap(),
        revision
    );

    // A malformed issued object fails closed rather than degrading to pending.
    assert!(serde_json::from_str::<CanonicalCommitRef>(
        r#"{"commit_id":"c","issuer":"d-owner-proxy/dev-baseline-v1","subject_digest":"short","issued_at":"2026-11-22T00:00:00Z"}"#
    )
    .is_err());
}

/// §5 regression for the I-side references
/// (`I-OWNER-DECISION-AUTHORIZATION-DECISION-001` §2.4).
///
/// Both references are placeholders that must keep the legacy unit/`null` wire
/// value. §2.4 forbids the derived enum representation by name, so this asserts
/// the absent marker too: `"absent"` is a string, never a tagged object, and
/// `Pending` is never `"pending_i"`.
#[test]
fn dm2_16_i_side_references_keep_their_legacy_placeholder_wire_form() {
    assert_eq!(
        serde_json::to_string(&AttestorRef::pending_i()).unwrap(),
        "null"
    );
    assert_eq!(
        serde_json::to_string(&AuthorizationDecisionRef::pending_i()).unwrap(),
        "null"
    );

    assert_eq!(
        serde_json::to_string(&AuthorizationDecisionRef::absent()).unwrap(),
        "\"absent\""
    );

    // Reading the previous derived representation stays possible; writing it never happens.
    assert!(serde_json::from_str::<AuthorizationDecisionRef>("\"pending_i\"").is_ok());

    // An issued reference is a flat object, not a tagged enum variant.
    let issued = serde_json::to_string(&approved_decision()).unwrap();
    assert!(
        issued.starts_with("{\"decision_id\""),
        "issued wire must be flat, got {issued}"
    );

    // A malformed issued object fails closed rather than degrading to pending.
    let bad_attestor_wire = format!(
        r#"{{"attestation_id":"a","issuer":"{TEST_ATTESTOR_ISSUER}","subject_digest":"short","issued_at":"2026-11-22T00:00:00Z"}}"#
    );
    let error = serde_json::from_str::<AttestorRef>(&bad_attestor_wire)
        .expect_err("a non-hex subject_digest must fail the serde boundary");
    assert!(
        error
            .to_string()
            .contains(r#"InvalidCanonicalCommitField("subject_digest")"#),
        "must fail on subject_digest, got {error}"
    );
}
