use std::collections::BTreeSet;

use crate::{CanonicalCommitCursor, ForgetFenceCursor, GapState, PermissionEpoch};

/// Authority basis for interpreting a zero canonical commit cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitCursorAuthority {
    /// A positive canonical commit cursor is required.
    RequirePositive,
    /// Both authoritative stores were read successfully and confirmed
    /// that the initial store has no canonical commits, forget fences,
    /// or permission epochs.
    KnownEmptyInitialStore,
    /// A committed cursor must be positive and within the verified snapshot.
    RequireCommittedWithinSnapshot {
        snapshot_cursor: CanonicalCommitCursor,
    },
}

/// The policy's recommendation for an authorized activation candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationOutcome {
    RecommendNow,
    RecommendDeferred,
    Exclude,
    RequireExplicitRecall,
}

/// Stable reason codes suitable for audit records and downstream handling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationReasonCode {
    AuthorizedAndRelevant,
    AuthorityUnknown,
    MissingFenceProof,
    InvalidCandidateIdentity,
    ForgetFenced,
    PermissionEpochMismatch,
    ScopeDenied,
    CommitCursorLag,
    IndexGapOrUnverified,
    IndexGapStateUnknown,
    LifecycleIneligible,
    ExpiredFreshness,
    InvalidTokenEstimate,
    FutureEvaluationTimestamp,
    ExplicitRecallRequired,
    HighRiskRequiresRecall,
    LowTrustRequiresRecall,
    UnresolvedConflictPreserved,
    DuplicateAlreadyInContext,
    OverBudgetDeferred,
    LowRelevanceExcluded,
}

/// Minimum source trust (in milli-units) required before a candidate may be
/// automatically injected (`RecommendNow`). Candidates below this threshold
/// require explicit recall.
pub const MIN_SOURCE_TRUST_FOR_AUTO_INJECT_MILLI: u16 = 500;

/// Deterministic feature snapshot for one activation candidate.
///
/// Score fields use milli-units. Values above 1,000 are clamped during
/// scoring so malformed feature values cannot overflow or increase a score.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ActivationFeatures {
    pub semantic_relevance_milli: u16,
    pub entity_match_milli: u16,
    pub temporal_relevance_milli: u16,
    pub decision_impact_milli: u16,
    pub risk_sensitivity_milli: u16,
    pub confidence_milli: u16,
    pub source_trust_milli: u16,
    pub evidence_balance: i32,
    pub estimated_tokens: usize,
    pub already_in_context: bool,
    pub has_unresolved_conflict: bool,
    pub lifecycle_eligible: bool,
    pub requires_explicit_recall: bool,
}

/// An exact candidate/version and its read-only activation features.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationCandidate {
    pub memory_id: String,
    pub version_id: String,
    pub scope_id: String,
    pub canonical_cursor: CanonicalCommitCursor,
    pub forget_fence_cursor: Option<ForgetFenceCursor>,
    pub permission_epoch: PermissionEpoch,
    pub conflict_set_id: Option<String>,
    pub evaluated_at_unix_secs: u64,
    pub expires_at_unix_secs: Option<u64>,
    pub features: ActivationFeatures,
}

/// Authority and freshness boundary for a single evaluation batch.
///
/// All fields are private so callers must construct gate contexts through the
/// validated constructor and cannot disable fail-closed fence proof checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationGateContext {
    required_scopes: BTreeSet<String>,
    required_permission_epoch: PermissionEpoch,
    required_commit_cursor: CanonicalCommitCursor,
    commit_cursor_authority: CommitCursorAuthority,
    active_forget_fence_cursor: ForgetFenceCursor,
    fenced_memory_ids: BTreeSet<String>,
    verified_index_gap_state: GapState,
    authority_verified: bool,
    now_unix_secs: u64,
}

impl ActivationGateContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        required_scopes: BTreeSet<String>,
        required_permission_epoch: PermissionEpoch,
        required_commit_cursor: CanonicalCommitCursor,
        commit_cursor_authority: CommitCursorAuthority,
        active_forget_fence_cursor: ForgetFenceCursor,
        fenced_memory_ids: BTreeSet<String>,
        verified_index_gap_state: GapState,
        authority_verified: bool,
        now_unix_secs: u64,
    ) -> Self {
        Self {
            required_scopes,
            required_permission_epoch,
            required_commit_cursor,
            commit_cursor_authority,
            active_forget_fence_cursor,
            fenced_memory_ids,
            verified_index_gap_state,
            authority_verified,
            now_unix_secs,
        }
    }

    pub fn required_scopes(&self) -> &BTreeSet<String> {
        &self.required_scopes
    }

    pub fn required_permission_epoch(&self) -> PermissionEpoch {
        self.required_permission_epoch
    }

    pub fn required_commit_cursor(&self) -> CanonicalCommitCursor {
        self.required_commit_cursor
    }

    pub fn commit_cursor_authority(&self) -> CommitCursorAuthority {
        self.commit_cursor_authority
    }

    pub fn active_forget_fence_cursor(&self) -> ForgetFenceCursor {
        self.active_forget_fence_cursor
    }

    pub fn fenced_memory_ids(&self) -> &BTreeSet<String> {
        &self.fenced_memory_ids
    }

    pub fn verified_index_gap_state(&self) -> GapState {
        self.verified_index_gap_state
    }

    pub fn authority_verified(&self) -> bool {
        self.authority_verified
    }

    pub fn now_unix_secs(&self) -> u64 {
        self.now_unix_secs
    }

    pub fn with_fenced_memory_id(mut self, memory_id: impl Into<String>) -> Self {
        self.fenced_memory_ids.insert(memory_id.into());
        self
    }

    pub fn with_verified_index_gap_state(mut self, gap_state: GapState) -> Self {
        self.verified_index_gap_state = gap_state;
        self
    }

    pub fn with_authority_verified(mut self, authority_verified: bool) -> Self {
        self.authority_verified = authority_verified;
        self
    }

    pub fn with_commit_cursor_authority(
        mut self,
        required_commit_cursor: CanonicalCommitCursor,
        commit_cursor_authority: CommitCursorAuthority,
    ) -> Self {
        self.required_commit_cursor = required_commit_cursor;
        self.commit_cursor_authority = commit_cursor_authority;
        self
    }
}

/// Versioned deterministic policy configuration.
///
/// The weights used by this implementation are a baseline, not normative
/// architecture constants. Thresholds and the risk ceiling are configurable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationPolicyConfig {
    pub policy_id: String,
    pub policy_version: String,
    pub recommend_now_threshold_milli: u16,
    pub defer_threshold_milli: u16,
    pub max_risk_for_auto_inject_milli: u16,
    pub remaining_token_budget: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActivationPolicyConfigError {
    EmptyPolicyId,
    EmptyPolicyVersion,
    ScoreOutOfRange,
    DeferThresholdAboveRecommendNow,
}

impl ActivationPolicyConfig {
    /// Validate policy identity and all configured milli-unit values.
    pub fn validate(&self) -> Result<(), ActivationPolicyConfigError> {
        if self.policy_id.trim().is_empty() {
            return Err(ActivationPolicyConfigError::EmptyPolicyId);
        }
        if self.policy_version.trim().is_empty() {
            return Err(ActivationPolicyConfigError::EmptyPolicyVersion);
        }
        if self.recommend_now_threshold_milli > 1_000
            || self.defer_threshold_milli > 1_000
            || self.max_risk_for_auto_inject_milli > 1_000
        {
            return Err(ActivationPolicyConfigError::ScoreOutOfRange);
        }
        if self.defer_threshold_milli > self.recommend_now_threshold_milli {
            return Err(ActivationPolicyConfigError::DeferThresholdAboveRecommendNow);
        }
        Ok(())
    }
}

/// Immutable activation decision returned to the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationDecision {
    pub policy_id: String,
    pub policy_version: String,
    pub memory_id: String,
    pub version_id: String,
    pub outcome: ActivationOutcome,
    pub reason_codes: Vec<ActivationReasonCode>,
    pub score_milli: u16,
    pub conflict_warning: Option<String>,
    pub estimated_tokens: usize,
    pub permission_epoch: PermissionEpoch,
    pub forget_fence_cursor: Option<ForgetFenceCursor>,
    pub evaluated_at_unix_secs: u64,
}

impl ActivationDecision {
    /// Produce a stable audit snapshot of this decision.
    pub fn to_audit_record(&self) -> ActivationAuditRecord {
        ActivationAuditRecord {
            policy_id: self.policy_id.clone(),
            policy_version: self.policy_version.clone(),
            memory_id: self.memory_id.clone(),
            version_id: self.version_id.clone(),
            outcome: self.outcome,
            reason_codes: self.reason_codes.clone(),
            score_milli: self.score_milli,
            conflict_warning: self.conflict_warning.clone(),
            estimated_tokens: self.estimated_tokens,
            permission_epoch: self.permission_epoch,
            forget_fence_cursor: self.forget_fence_cursor,
            evaluated_at_unix_secs: self.evaluated_at_unix_secs,
        }
    }
}

/// Append-only audit representation of an activation decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationAuditRecord {
    pub policy_id: String,
    pub policy_version: String,
    pub memory_id: String,
    pub version_id: String,
    pub outcome: ActivationOutcome,
    pub reason_codes: Vec<ActivationReasonCode>,
    pub score_milli: u16,
    pub conflict_warning: Option<String>,
    pub estimated_tokens: usize,
    pub permission_epoch: PermissionEpoch,
    pub forget_fence_cursor: Option<ForgetFenceCursor>,
    pub evaluated_at_unix_secs: u64,
}

/// Deterministic activation policy evaluator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationPolicyEngine {
    config: ActivationPolicyConfig,
}

impl ActivationPolicyEngine {
    pub fn new(config: ActivationPolicyConfig) -> Result<Self, ActivationPolicyConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Evaluate one candidate against the configured token budget.
    ///
    /// This method does not mutate the engine's configuration. Batch callers
    /// should use `evaluate_batch` to share and consume one budget.
    pub fn evaluate_candidate(
        &self,
        candidate: &ActivationCandidate,
        gate: &ActivationGateContext,
    ) -> ActivationDecision {
        self.evaluate_with_budget(candidate, gate, self.config.remaining_token_budget)
    }

    /// Evaluate candidates in deterministic priority order (score descending,
    /// then memory_id ascending, then version_id ascending) against one shared
    /// token budget, returning decisions aligned to the input slice order.
    ///
    /// Only `RecommendNow` decisions consume budget. Deferred, excluded, and
    /// explicit-recall decisions do not consume it.
    pub fn evaluate_batch(
        &self,
        candidates: &[ActivationCandidate],
        gate: &ActivationGateContext,
    ) -> Vec<ActivationDecision> {
        let mut order: Vec<(usize, bool, std::cmp::Reverse<u16>, &str, &str)> = candidates
            .iter()
            .enumerate()
            .map(|(idx, candidate)| {
                let failed = Self::fail_closed_reason(candidate, gate).is_some();
                let score = if failed {
                    0
                } else {
                    Self::weighted_score_milli(&candidate.features)
                };
                (
                    idx,
                    failed,
                    std::cmp::Reverse(score),
                    candidate.memory_id.as_str(),
                    candidate.version_id.as_str(),
                )
            })
            .collect();
        order.sort_by(|a, b| (a.1, a.2, a.3, a.4).cmp(&(b.1, b.2, b.3, b.4)));

        let mut remaining_budget = self.config.remaining_token_budget;
        let mut decisions: Vec<Option<ActivationDecision>> = vec![None; candidates.len()];

        for (idx, _, _, _, _) in order {
            let candidate = &candidates[idx];
            let decision = self.evaluate_with_budget(candidate, gate, remaining_budget);

            if decision.outcome == ActivationOutcome::RecommendNow {
                remaining_budget = remaining_budget.saturating_sub(decision.estimated_tokens);
            }

            decisions[idx] = Some(decision);
        }

        decisions
            .into_iter()
            .map(|decision| decision.expect("every input candidate is evaluated"))
            .collect()
    }

    fn evaluate_with_budget(
        &self,
        candidate: &ActivationCandidate,
        gate: &ActivationGateContext,
        remaining_token_budget: usize,
    ) -> ActivationDecision {
        // Priority 1: hard authority, index, lifecycle, and freshness gates.
        // These gates always precede scoring, conflict handling, and budget.
        if let Some(reason) = Self::fail_closed_reason(candidate, gate) {
            return self.make_decision(
                candidate,
                ActivationOutcome::Exclude,
                vec![reason],
                0,
                None,
            );
        }

        let score_milli = Self::weighted_score_milli(&candidate.features);
        let mut reason_codes = Vec::new();

        // Priority 2: preserve unresolved conflict information. This is
        // deliberately not a truth adjudication or winner-selection step.
        let conflict_warning = if candidate.features.has_unresolved_conflict {
            reason_codes.push(ActivationReasonCode::UnresolvedConflictPreserved);
            Some(match candidate.conflict_set_id.as_deref() {
                Some(conflict_set_id) => format!(
                    "Unresolved conflict set {conflict_set_id} is preserved; \
                     this policy does not select a winning claim."
                ),
                None => "An unresolved conflict is present; this policy does not \
                     select a winning claim."
                    .to_owned(),
            })
        } else {
            None
        };

        let explicit_recall_required = candidate.features.requires_explicit_recall;
        let high_risk =
            candidate.features.risk_sensitivity_milli > self.config.max_risk_for_auto_inject_milli;
        let unresolved_conflict = candidate.features.has_unresolved_conflict;

        if explicit_recall_required {
            reason_codes.push(ActivationReasonCode::ExplicitRecallRequired);
        }
        if high_risk {
            reason_codes.push(ActivationReasonCode::HighRiskRequiresRecall);
        }
        if explicit_recall_required || high_risk || unresolved_conflict {
            return self.make_decision(
                candidate,
                ActivationOutcome::RequireExplicitRecall,
                reason_codes,
                score_milli,
                conflict_warning,
            );
        }

        // Priority 3: duplicate handling precedes score-based exclusion.
        if candidate.features.already_in_context {
            reason_codes.push(ActivationReasonCode::DuplicateAlreadyInContext);
            return self.make_decision(
                candidate,
                ActivationOutcome::RecommendDeferred,
                reason_codes,
                score_milli,
                conflict_warning,
            );
        }

        if score_milli < self.config.defer_threshold_milli {
            reason_codes.push(ActivationReasonCode::LowRelevanceExcluded);
            return self.make_decision(
                candidate,
                ActivationOutcome::Exclude,
                reason_codes,
                score_milli,
                conflict_warning,
            );
        }

        if candidate.features.source_trust_milli < MIN_SOURCE_TRUST_FOR_AUTO_INJECT_MILLI {
            reason_codes.push(ActivationReasonCode::LowTrustRequiresRecall);
            return self.make_decision(
                candidate,
                ActivationOutcome::RequireExplicitRecall,
                reason_codes,
                score_milli,
                conflict_warning,
            );
        }

        reason_codes.push(ActivationReasonCode::AuthorizedAndRelevant);

        if score_milli >= self.config.recommend_now_threshold_milli {
            if candidate.features.estimated_tokens > remaining_token_budget {
                reason_codes.push(ActivationReasonCode::OverBudgetDeferred);
                return self.make_decision(
                    candidate,
                    ActivationOutcome::RecommendDeferred,
                    reason_codes,
                    score_milli,
                    conflict_warning,
                );
            }

            return self.make_decision(
                candidate,
                ActivationOutcome::RecommendNow,
                reason_codes,
                score_milli,
                conflict_warning,
            );
        }

        self.make_decision(
            candidate,
            ActivationOutcome::RecommendDeferred,
            reason_codes,
            score_milli,
            conflict_warning,
        )
    }

    fn candidate_cursor_exceeds_frontier(
        candidate: CanonicalCommitCursor,
        frontier: CanonicalCommitCursor,
    ) -> bool {
        candidate.cmp_same_partition(frontier).is_gt()
    }

    fn fail_closed_reason(
        candidate: &ActivationCandidate,
        gate: &ActivationGateContext,
    ) -> Option<ActivationReasonCode> {
        if candidate.memory_id.trim().is_empty()
            || candidate.version_id.trim().is_empty()
            || candidate.scope_id.trim().is_empty()
        {
            return Some(ActivationReasonCode::InvalidCandidateIdentity);
        }

        if !gate.authority_verified {
            return Some(ActivationReasonCode::AuthorityUnknown);
        }

        match gate.verified_index_gap_state {
            GapState::KnownNoGap => {}
            GapState::KnownGap => {
                return Some(ActivationReasonCode::IndexGapOrUnverified);
            }
            GapState::Unknown => {
                return Some(ActivationReasonCode::IndexGapStateUnknown);
            }
        }

        if candidate.forget_fence_cursor.is_none() {
            return Some(ActivationReasonCode::MissingFenceProof);
        }

        if gate.fenced_memory_ids.contains(&candidate.memory_id)
            || candidate
                .forget_fence_cursor
                .is_some_and(|cursor| cursor != gate.active_forget_fence_cursor)
        {
            return Some(ActivationReasonCode::ForgetFenced);
        }

        if candidate.permission_epoch != gate.required_permission_epoch {
            return Some(ActivationReasonCode::PermissionEpochMismatch);
        }

        if !gate.required_scopes.contains(&candidate.scope_id) {
            return Some(ActivationReasonCode::ScopeDenied);
        }

        match gate.commit_cursor_authority {
            CommitCursorAuthority::RequirePositive => {
                if candidate.canonical_cursor == CanonicalCommitCursor::new(0)
                    || gate.required_commit_cursor == CanonicalCommitCursor::new(0)
                    || Self::candidate_cursor_exceeds_frontier(
                        candidate.canonical_cursor,
                        gate.required_commit_cursor,
                    )
                {
                    return Some(ActivationReasonCode::CommitCursorLag);
                }
            }
            CommitCursorAuthority::KnownEmptyInitialStore => {
                let verified_empty_store = gate.authority_verified
                    && gate.required_commit_cursor == CanonicalCommitCursor::new(0)
                    && gate.active_forget_fence_cursor == ForgetFenceCursor::new(0)
                    && gate.required_permission_epoch == PermissionEpoch::new(0);

                if candidate.canonical_cursor == CanonicalCommitCursor::new(0) {
                    if !verified_empty_store {
                        return Some(ActivationReasonCode::CommitCursorLag);
                    }
                } else if gate.required_commit_cursor != CanonicalCommitCursor::new(0)
                    && Self::candidate_cursor_exceeds_frontier(
                        candidate.canonical_cursor,
                        gate.required_commit_cursor,
                    )
                {
                    return Some(ActivationReasonCode::CommitCursorLag);
                }

                // A verified empty initial store is the only case in which
                // a zero candidate cursor is accepted.
            }
            CommitCursorAuthority::RequireCommittedWithinSnapshot { snapshot_cursor } => {
                if snapshot_cursor == CanonicalCommitCursor::new(0)
                    || snapshot_cursor
                        .cmp_same_partition(gate.required_commit_cursor)
                        .is_lt()
                {
                    return Some(ActivationReasonCode::CommitCursorLag);
                }

                if candidate.canonical_cursor == CanonicalCommitCursor::new(0) {
                    return Some(ActivationReasonCode::CommitCursorLag);
                }

                if Self::candidate_cursor_exceeds_frontier(
                    candidate.canonical_cursor,
                    snapshot_cursor,
                ) {
                    return Some(ActivationReasonCode::CommitCursorLag);
                }
            }
        }

        if !candidate.features.lifecycle_eligible {
            return Some(ActivationReasonCode::LifecycleIneligible);
        }

        if candidate.features.estimated_tokens == 0 {
            return Some(ActivationReasonCode::InvalidTokenEstimate);
        }

        if candidate.evaluated_at_unix_secs > gate.now_unix_secs {
            return Some(ActivationReasonCode::FutureEvaluationTimestamp);
        }

        if candidate
            .expires_at_unix_secs
            .is_some_and(|expires_at| expires_at <= gate.now_unix_secs)
        {
            return Some(ActivationReasonCode::ExpiredFreshness);
        }

        None
    }

    /// Compute a deterministic 0..=1000 weighted baseline score.
    ///
    /// Weights are provisional and sum to 1,000:
    /// semantic 250, entity 100, temporal 100, decision impact 150,
    /// confidence 100, source trust 100, evidence 100, and inverse risk 100.
    ///
    /// Evidence balance is mapped from [-1000, 1000] to [0, 1000].
    /// Risk is a score penalty; the independent explicit-recall gate above
    /// still prevents high-risk candidates from being auto-injected.
    fn weighted_score_milli(features: &ActivationFeatures) -> u16 {
        let semantic = u64::from(features.semantic_relevance_milli.min(1_000));
        let entity = u64::from(features.entity_match_milli.min(1_000));
        let temporal = u64::from(features.temporal_relevance_milli.min(1_000));
        let impact = u64::from(features.decision_impact_milli.min(1_000));
        let confidence = u64::from(features.confidence_milli.min(1_000));
        let trust = u64::from(features.source_trust_milli.min(1_000));
        let risk = u64::from(features.risk_sensitivity_milli.min(1_000));

        let evidence_balance = features.evidence_balance.clamp(-1_000, 1_000);
        let evidence = ((evidence_balance + 1_000) / 2) as u64;
        let inverse_risk = 1_000 - risk;

        let weighted_sum = semantic * 250
            + entity * 100
            + temporal * 100
            + impact * 150
            + confidence * 100
            + trust * 100
            + evidence * 100
            + inverse_risk * 100;

        (weighted_sum / 1_000) as u16
    }

    fn make_decision(
        &self,
        candidate: &ActivationCandidate,
        outcome: ActivationOutcome,
        reason_codes: Vec<ActivationReasonCode>,
        score_milli: u16,
        conflict_warning: Option<String>,
    ) -> ActivationDecision {
        ActivationDecision {
            policy_id: self.config.policy_id.clone(),
            policy_version: self.config.policy_version.clone(),
            memory_id: candidate.memory_id.clone(),
            version_id: candidate.version_id.clone(),
            outcome,
            reason_codes,
            score_milli,
            conflict_warning,
            estimated_tokens: candidate.features.estimated_tokens,
            permission_epoch: candidate.permission_epoch,
            forget_fence_cursor: candidate.forget_fence_cursor,
            evaluated_at_unix_secs: candidate.evaluated_at_unix_secs,
        }
    }
}
