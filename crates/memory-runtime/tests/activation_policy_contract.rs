use std::collections::BTreeSet;

use memory_runtime::activation_policy::{
    ActivationAuditRecord, ActivationCandidate, ActivationDecision, ActivationFeatures,
    ActivationGateContext, ActivationOutcome, ActivationPolicyConfig, ActivationPolicyEngine,
    ActivationReasonCode, CommitCursorAuthority,
};
use memory_runtime::{CanonicalCommitCursor, ForgetFenceCursor, PermissionEpoch};

fn config() -> ActivationPolicyConfig {
    ActivationPolicyConfig {
        policy_id: "activation-baseline".to_owned(),
        policy_version: "1".to_owned(),
        recommend_now_threshold_milli: 700,
        defer_threshold_milli: 400,
        max_risk_for_auto_inject_milli: 700,
        remaining_token_budget: 100,
    }
}

fn engine() -> ActivationPolicyEngine {
    ActivationPolicyEngine::new(config()).expect("valid policy configuration")
}

fn gate() -> ActivationGateContext {
    ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(7),
        CanonicalCommitCursor::new(100),
        CommitCursorAuthority::RequirePositive,
        ForgetFenceCursor::new(20),
        BTreeSet::new(),
        memory_runtime::GapState::KnownNoGap,
        true,
        1_000,
    )
}

fn candidate(memory_id: &str) -> ActivationCandidate {
    ActivationCandidate {
        memory_id: memory_id.to_owned(),
        version_id: format!("{memory_id}-v1"),
        scope_id: "memory:read".to_owned(),
        canonical_cursor: CanonicalCommitCursor::new(100),
        forget_fence_cursor: Some(ForgetFenceCursor::new(20)),
        permission_epoch: PermissionEpoch::new(7),
        conflict_set_id: None,
        evaluated_at_unix_secs: 1_000,
        expires_at_unix_secs: None,
        features: ActivationFeatures {
            semantic_relevance_milli: 1_000,
            entity_match_milli: 1_000,
            temporal_relevance_milli: 1_000,
            decision_impact_milli: 1_000,
            risk_sensitivity_milli: 0,
            confidence_milli: 1_000,
            source_trust_milli: 1_000,
            evidence_balance: 1_000,
            estimated_tokens: 10,
            already_in_context: false,
            has_unresolved_conflict: false,
            lifecycle_eligible: true,
            requires_explicit_recall: false,
        },
    }
}

fn assert_reason(decision: &ActivationDecision, expected: ActivationReasonCode) {
    assert!(
        decision.reason_codes.contains(&expected),
        "expected reason {expected:?}, got {:?}",
        decision.reason_codes
    );
}

#[test]
fn forget_fence_overrides_maximum_relevance() {
    let engine = engine();
    let mut candidate = candidate("memory-fenced");
    let gate = gate().with_fenced_memory_id("memory-fenced");

    candidate.features.semantic_relevance_milli = 1_000;
    candidate.features.confidence_milli = 1_000;
    candidate.features.decision_impact_milli = 1_000;

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::ForgetFenced);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn permission_epoch_mismatch_fails_closed() {
    let engine = engine();
    let mut candidate = candidate("memory-old-epoch");
    candidate.permission_epoch = PermissionEpoch::new(6);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::PermissionEpochMismatch);
}

#[test]
fn scope_denial_fails_closed() {
    let engine = engine();
    let mut candidate = candidate("memory-other-scope");
    candidate.scope_id = "memory:private".to_owned();

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::ScopeDenied);
}

#[test]
fn commit_cursor_ahead_of_required_cursor_fails_closed() {
    let engine = engine();
    let mut candidate = candidate("memory-future");
    candidate.canonical_cursor = CanonicalCommitCursor::new(101);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn index_gap_fails_closed_before_candidate_scoring() {
    let engine = engine();
    let candidate = candidate("memory-index-gap");
    let gate = gate().with_verified_index_gap_state(memory_runtime::GapState::KnownGap);

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::IndexGapOrUnverified);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn expired_candidate_is_excluded_at_expiry_boundary() {
    let engine = engine();
    let mut candidate = candidate("memory-expired");
    candidate.expires_at_unix_secs = Some(1_000);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::ExpiredFreshness);
}

#[test]
fn unresolved_conflict_is_preserved_and_high_risk_requires_recall() {
    let engine = engine();
    let mut candidate = candidate("memory-disputed");
    candidate.conflict_set_id = Some("conflict-42".to_owned());
    candidate.features.has_unresolved_conflict = true;
    candidate.features.risk_sensitivity_milli = 701;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
    assert_reason(&decision, ActivationReasonCode::UnresolvedConflictPreserved);
    assert_reason(&decision, ActivationReasonCode::HighRiskRequiresRecall);
    assert_eq!(
        decision.conflict_warning.as_deref(),
        Some(
            "Unresolved conflict set conflict-42 is preserved; \
             this policy does not select a winning claim."
        )
    );
}

#[test]
fn explicit_recall_requirement_prevents_automatic_recommendation() {
    let engine = engine();
    let mut candidate = candidate("memory-explicit-recall");
    candidate.features.requires_explicit_recall = true;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
    assert_reason(&decision, ActivationReasonCode::ExplicitRecallRequired);
}

#[test]
fn batch_evaluation_consumes_budget_and_records_audit_trail() {
    let mut policy = config();
    policy.remaining_token_budget = 15;
    let engine = ActivationPolicyEngine::new(policy).expect("valid policy configuration");

    let mut first = candidate("memory-first");
    first.features.estimated_tokens = 10;

    let mut second = candidate("memory-second");
    second.features.estimated_tokens = 10;

    let decisions = engine.evaluate_batch(&[first, second], &gate());

    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].outcome, ActivationOutcome::RecommendNow);
    assert_reason(&decisions[0], ActivationReasonCode::AuthorizedAndRelevant);

    assert_eq!(decisions[1].outcome, ActivationOutcome::RecommendDeferred);
    assert_reason(&decisions[1], ActivationReasonCode::OverBudgetDeferred);

    let audit: Vec<ActivationAuditRecord> = decisions
        .iter()
        .map(ActivationDecision::to_audit_record)
        .collect();

    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].policy_id, "activation-baseline");
    assert_eq!(audit[0].policy_version, "1");
    assert_eq!(audit[0].memory_id, "memory-first");
    assert_eq!(audit[0].version_id, "memory-first-v1");
    assert_eq!(audit[0].outcome, ActivationOutcome::RecommendNow);
    assert_eq!(audit[0].estimated_tokens, 10);
    assert_eq!(audit[0].permission_epoch, PermissionEpoch::new(7));
    assert_eq!(
        audit[0].forget_fence_cursor,
        Some(ForgetFenceCursor::new(20))
    );
    assert_eq!(audit[0].evaluated_at_unix_secs, 1_000);
    assert_eq!(audit[1].outcome, ActivationOutcome::RecommendDeferred);
}

#[test]
fn duplicate_is_deferred_without_consuming_batch_budget() {
    let mut policy = config();
    policy.remaining_token_budget = 10;
    let engine = ActivationPolicyEngine::new(policy).expect("valid policy configuration");

    let mut duplicate = candidate("memory-duplicate");
    duplicate.features.already_in_context = true;
    duplicate.features.estimated_tokens = 10;

    let mut next = candidate("memory-next");
    next.features.estimated_tokens = 10;

    let decisions = engine.evaluate_batch(&[duplicate, next], &gate());

    assert_eq!(decisions[0].outcome, ActivationOutcome::RecommendDeferred);
    assert_reason(
        &decisions[0],
        ActivationReasonCode::DuplicateAlreadyInContext,
    );
    assert_eq!(decisions[1].outcome, ActivationOutcome::RecommendNow);
}

#[test]
fn low_relevance_candidate_is_excluded() {
    let engine = engine();
    let mut candidate = candidate("memory-irrelevant");
    candidate.features.semantic_relevance_milli = 0;
    candidate.features.entity_match_milli = 0;
    candidate.features.temporal_relevance_milli = 0;
    candidate.features.decision_impact_milli = 0;
    candidate.features.confidence_milli = 0;
    candidate.features.source_trust_milli = 0;
    candidate.features.evidence_balance = -1_000;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::LowRelevanceExcluded);
}

#[test]
fn invalid_threshold_order_is_rejected() {
    let mut policy = config();
    policy.defer_threshold_milli = 800;
    policy.recommend_now_threshold_milli = 700;

    assert!(ActivationPolicyEngine::new(policy).is_err());
}

#[test]
fn unknown_authority_fails_closed_before_index_and_scoring() {
    let engine = engine();
    let candidate = candidate("memory-unknown-authority");
    let gate = gate().with_authority_verified(false);

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::AuthorityUnknown);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn required_candidate_fence_proof_cannot_be_missing() {
    let engine = engine();
    let mut candidate = candidate("memory-no-fence-proof");
    candidate.forget_fence_cursor = None;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::MissingFenceProof);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn candidate_fence_cursor_behind_active_cursor_fails_closed() {
    let engine = engine();
    let mut candidate = candidate("memory-fence-behind");
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(19));

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::ForgetFenced);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn candidate_fence_cursor_equal_to_active_cursor_is_retained() {
    let engine = engine();
    let mut candidate = candidate("memory-fence-equal");
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(20));

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
}

#[test]
fn candidate_fence_cursor_ahead_of_active_cursor_fails_closed() {
    let engine = engine();
    let mut candidate = candidate("memory-fence-ahead");
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(21));

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::ForgetFenced);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn blank_candidate_identity_fields_fail_closed() {
    let engine = engine();

    for field in ["memory_id", "version_id", "scope_id"] {
        let mut candidate = candidate("memory-invalid-identity");

        match field {
            "memory_id" => candidate.memory_id = "  ".to_owned(),
            "version_id" => candidate.version_id = "\t".to_owned(),
            "scope_id" => candidate.scope_id = "".to_owned(),
            _ => unreachable!(),
        }

        let decision = engine.evaluate_candidate(&candidate, &gate());

        assert_eq!(
            decision.outcome,
            ActivationOutcome::Exclude,
            "field {field}"
        );
        assert_reason(&decision, ActivationReasonCode::InvalidCandidateIdentity);
        assert_eq!(decision.score_milli, 0);
    }
}

#[test]
fn exact_recommendation_and_risk_threshold_boundaries_are_inclusive() {
    let mut policy = config();
    policy.recommend_now_threshold_milli = 700;
    policy.max_risk_for_auto_inject_milli = 700;
    let engine = ActivationPolicyEngine::new(policy).unwrap();

    let mut candidate = candidate("memory-exact-threshold");
    candidate.features.semantic_relevance_milli = 800;
    candidate.features.entity_match_milli = 700;
    candidate.features.temporal_relevance_milli = 700;
    candidate.features.decision_impact_milli = 800;
    candidate.features.confidence_milli = 700;
    candidate.features.source_trust_milli = 700;
    candidate.features.evidence_balance = 400;
    candidate.features.risk_sensitivity_milli = 700;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.score_milli, 700);
    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
    assert!(!decision
        .reason_codes
        .contains(&ActivationReasonCode::HighRiskRequiresRecall));
}

#[test]
fn unknown_zero_commit_cursor_fails_closed_even_when_required_cursor_is_zero() {
    let engine = engine();
    let mut candidate = candidate("memory-unknown-zero-cursor");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    let gate = gate().with_commit_cursor_authority(
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::RequirePositive,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn known_empty_initial_store_allows_zero_cursor_through_normal_scoring() {
    let engine = engine();
    let mut candidate = candidate("memory-known-empty-store");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    candidate.permission_epoch = PermissionEpoch::new(0);
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(0));

    let gate = ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(0),
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::KnownEmptyInitialStore,
        ForgetFenceCursor::new(0),
        BTreeSet::new(),
        memory_runtime::GapState::KnownNoGap,
        true,
        1_000,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert!(decision.score_milli >= 700);
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
}

#[test]
fn known_empty_initial_store_requires_verified_authority() {
    let engine = engine();
    let mut candidate = candidate("memory-unverified-empty-store");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    candidate.permission_epoch = PermissionEpoch::new(0);
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(0));

    let gate = ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(0),
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::KnownEmptyInitialStore,
        ForgetFenceCursor::new(0),
        BTreeSet::new(),
        memory_runtime::GapState::KnownNoGap,
        false,
        1_000,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::AuthorityUnknown);
}

#[test]
fn known_empty_initial_store_rejects_index_gap() {
    let engine = engine();
    let mut candidate = candidate("memory-empty-store-index-gap");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    candidate.permission_epoch = PermissionEpoch::new(0);
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(0));

    let gate = ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(0),
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::KnownEmptyInitialStore,
        ForgetFenceCursor::new(0),
        BTreeSet::new(),
        memory_runtime::GapState::KnownGap,
        true,
        1_000,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::IndexGapOrUnverified);
}

#[test]
fn known_empty_initial_store_rejects_nonzero_authority_watermarks() {
    let engine = engine();
    let mut candidate = candidate("memory-empty-store-nonzero-watermark");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    candidate.permission_epoch = PermissionEpoch::new(0);
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(1));

    let gate = ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(0),
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::KnownEmptyInitialStore,
        ForgetFenceCursor::new(1),
        BTreeSet::new(),
        memory_runtime::GapState::KnownNoGap,
        true,
        1_000,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn known_empty_initial_store_preserves_over_budget_deferral() {
    let mut policy = config();
    policy.remaining_token_budget = 5;
    let engine = ActivationPolicyEngine::new(policy).unwrap();
    let mut candidate = candidate("memory-empty-store-over-budget");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);
    candidate.permission_epoch = PermissionEpoch::new(0);
    candidate.forget_fence_cursor = Some(ForgetFenceCursor::new(0));

    let gate = ActivationGateContext::new(
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(0),
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::KnownEmptyInitialStore,
        ForgetFenceCursor::new(0),
        BTreeSet::new(),
        memory_runtime::GapState::KnownNoGap,
        true,
        1_000,
    );

    let decision = engine.evaluate_candidate(&candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::RecommendDeferred);
    assert!(decision.score_milli >= 700);
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
    assert_reason(&decision, ActivationReasonCode::OverBudgetDeferred);
}

#[test]
fn zero_token_estimate_fails_closed() {
    let mut policy = config();
    policy.remaining_token_budget = 100;
    let engine = ActivationPolicyEngine::new(policy).unwrap();

    let mut candidate = candidate("memory-zero-token");
    candidate.features.estimated_tokens = 0;

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_eq!(decision.estimated_tokens, 0);
    assert_reason(&decision, ActivationReasonCode::InvalidTokenEstimate);
}

#[test]
fn commit_cursor_behind_required_cursor_is_covered_by_frontier() {
    let engine = engine();
    let mut candidate = candidate("memory-covered-by-frontier");
    candidate.canonical_cursor = CanonicalCommitCursor::new(99);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert!(!decision
        .reason_codes
        .contains(&ActivationReasonCode::CommitCursorLag));
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
}

#[test]
fn unknown_zero_commit_cursor_fails_closed_when_required_cursor_is_positive() {
    let engine = engine();
    let mut candidate = candidate("memory-future");
    candidate.canonical_cursor = CanonicalCommitCursor::new(0);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn committed_within_snapshot_allows_multiple_distinct_positive_cursors() {
    let engine = engine();
    let gate = gate().with_commit_cursor_authority(
        CanonicalCommitCursor::new(5),
        CommitCursorAuthority::RequireCommittedWithinSnapshot {
            snapshot_cursor: CanonicalCommitCursor::new(11),
        },
    );

    for cursor in [10, 11] {
        let mut candidate = candidate(&format!("memory-cursor-{cursor}"));
        candidate.canonical_cursor = CanonicalCommitCursor::new(cursor);

        let decision = engine.evaluate_candidate(&candidate, &gate);

        assert_eq!(
            decision.outcome,
            ActivationOutcome::RecommendNow,
            "cursor {cursor}"
        );
    }
}

#[test]
fn committed_within_snapshot_rejects_zero_above_snapshot_and_lagging_snapshot() {
    let engine = engine();

    let gate = gate().with_commit_cursor_authority(
        CanonicalCommitCursor::new(11),
        CommitCursorAuthority::RequireCommittedWithinSnapshot {
            snapshot_cursor: CanonicalCommitCursor::new(11),
        },
    );

    for (name, cursor) in [("zero", 0), ("above-snapshot", 12)] {
        let mut candidate = candidate(&format!("memory-{name}"));
        candidate.canonical_cursor = CanonicalCommitCursor::new(cursor);

        let decision = engine.evaluate_candidate(&candidate, &gate);

        assert_eq!(decision.outcome, ActivationOutcome::Exclude, "{name}");
        assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
    }

    // A candidate below the required cursor is still covered by the
    // authoritative snapshot frontier.
    let mut covered_candidate = candidate("memory-covered-by-snapshot");
    covered_candidate.canonical_cursor = CanonicalCommitCursor::new(10);

    let decision = engine.evaluate_candidate(&covered_candidate, &gate);

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert!(!decision
        .reason_codes
        .contains(&ActivationReasonCode::CommitCursorLag));

    // A snapshot behind the required authoritative cursor is contradictory.
    let lagging_gate = gate.clone().with_commit_cursor_authority(
        CanonicalCommitCursor::new(11),
        CommitCursorAuthority::RequireCommittedWithinSnapshot {
            snapshot_cursor: CanonicalCommitCursor::new(10),
        },
    );
    let mut candidate = candidate("memory-lagging-snapshot");
    candidate.canonical_cursor = CanonicalCommitCursor::new(10);

    let decision = engine.evaluate_candidate(&candidate, &lagging_gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn require_positive_frontier_covers_candidate_below_frontier() {
    let engine = engine();
    let mut candidate = candidate("memory-below-frontier");
    candidate.canonical_cursor = CanonicalCommitCursor::new(90);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert!(!decision
        .reason_codes
        .contains(&ActivationReasonCode::CommitCursorLag));
    assert_reason(&decision, ActivationReasonCode::AuthorizedAndRelevant);
}

#[test]
fn require_positive_frontier_accepts_equal_cursor_and_zero_frontier_fails_closed() {
    let engine = engine();

    let mut equal_candidate = candidate("memory-equal-frontier");
    equal_candidate.canonical_cursor = CanonicalCommitCursor::new(100);

    let decision = engine.evaluate_candidate(&equal_candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::RecommendNow);
    assert!(!decision
        .reason_codes
        .contains(&ActivationReasonCode::CommitCursorLag));

    // Zero frontier under RequirePositive must fail closed even for positive candidates.
    let no_frontier_gate = gate().with_commit_cursor_authority(
        CanonicalCommitCursor::new(0),
        CommitCursorAuthority::RequirePositive,
    );

    let mut positive_candidate = candidate("memory-positive-without-frontier");
    positive_candidate.canonical_cursor = CanonicalCommitCursor::new(5);

    let decision = engine.evaluate_candidate(&positive_candidate, &no_frontier_gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);

    // An unknown zero candidate cursor must still fail closed.
    let mut unknown_candidate = candidate("memory-zero-without-frontier");
    unknown_candidate.canonical_cursor = CanonicalCommitCursor::new(0);

    let decision = engine.evaluate_candidate(&unknown_candidate, &no_frontier_gate);

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
}

#[test]
fn require_positive_frontier_rejects_candidate_above_frontier() {
    let engine = engine();
    let mut candidate = candidate("memory-above-frontier");
    candidate.canonical_cursor = CanonicalCommitCursor::new(101);

    let decision = engine.evaluate_candidate(&candidate, &gate());

    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::CommitCursorLag);
    assert_eq!(decision.score_milli, 0);
}

#[test]
fn future_evaluation_timestamp_fails_closed() {
    let engine = engine();
    let mut c = candidate("memory-future-ts");
    c.evaluated_at_unix_secs = 1_001;

    let decision = engine.evaluate_candidate(&c, &gate());
    assert_eq!(decision.outcome, ActivationOutcome::Exclude);
    assert_reason(&decision, ActivationReasonCode::FutureEvaluationTimestamp);
}

#[test]
fn unresolved_conflict_alone_forces_explicit_recall() {
    let engine = engine();
    let mut c = candidate("memory-conflict-only");
    c.features.has_unresolved_conflict = true;
    c.features.risk_sensitivity_milli = 0;

    let decision = engine.evaluate_candidate(&c, &gate());
    assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
    assert_reason(&decision, ActivationReasonCode::UnresolvedConflictPreserved);
}

#[test]
fn low_source_trust_forces_explicit_recall() {
    let engine = engine();
    let mut c = candidate("memory-low-trust");
    c.features.source_trust_milli = 200;

    let decision = engine.evaluate_candidate(&c, &gate());
    assert_eq!(decision.outcome, ActivationOutcome::RequireExplicitRecall);
    assert_reason(&decision, ActivationReasonCode::LowTrustRequiresRecall);
}

#[test]
fn batch_budget_allocation_is_deterministic_by_score_regardless_of_input_order() {
    let mut policy = config();
    policy.remaining_token_budget = 10;
    let engine = ActivationPolicyEngine::new(policy).unwrap();

    let mut lower = candidate("memory-a-lower");
    lower.features.semantic_relevance_milli = 700;
    lower.features.estimated_tokens = 10;

    let mut higher = candidate("memory-z-higher");
    higher.features.semantic_relevance_milli = 1_000;
    higher.features.estimated_tokens = 10;

    let decisions = engine.evaluate_batch(&[lower, higher], &gate());
    assert_eq!(decisions[0].memory_id, "memory-a-lower");
    assert_eq!(decisions[0].outcome, ActivationOutcome::RecommendDeferred);
    assert_reason(&decisions[0], ActivationReasonCode::OverBudgetDeferred);

    assert_eq!(decisions[1].memory_id, "memory-z-higher");
    assert_eq!(decisions[1].outcome, ActivationOutcome::RecommendNow);
}
