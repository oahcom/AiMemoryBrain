//! Obligation enforcement for the authorization boundary.
//!
//! `09-security-governance/principal-actor-and-authorization-contract.md` §4
//! carries `obligations[]` on every `PolicyDecision`; §4.2 denies on missing
//! facts. An obligation is a condition of the decision, never an advisory, so
//! the boundary must attest the work it performed and every carried obligation
//! must match. Claims live in [`CapabilityClaimedObligations`], proof in
//! [`BoundaryAttestation`], and only proof is accepted. Unknown obligations
//! fail closed on both sides.

use std::collections::BTreeSet;
use std::fmt;

/// Placeholder emitted into audit records in place of minimized content.
const MINIMIZED_AUDIT_PLACEHOLDER: &str = "[minimized]";

// ---------------------------------------------------------------------------
// Obligations
// ---------------------------------------------------------------------------

/// An obligation attached to a `PolicyDecision`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Obligation {
    /// The boundary must write an audit record for the operation.
    AuditRequired,
    /// The resource is under retention / legal hold; no destructive or
    /// disclosure-widening operation may proceed.
    RetentionHold,
    /// Only minimized (redacted) content may be disclosed or logged.
    Minimize,
    /// A separate human or authority approval must exist before the operation.
    ApprovalRequired,
    /// An obligation this build does not understand. It is never skipped.
    Unrecognized(String),
}

impl Obligation {
    /// A name safe to place in an audit record or error message. For
    /// `Unrecognized`, the policy-supplied name is surfaced so the operator can
    /// see what the boundary refused to guess at.
    pub fn name(&self) -> &str {
        match self {
            Self::AuditRequired => "audit-required",
            Self::RetentionHold => "retention-hold",
            Self::Minimize => "minimize",
            Self::ApprovalRequired => "approval-required",
            Self::Unrecognized(name) => name,
        }
    }

    fn is_recognized(&self) -> bool {
        !matches!(self, Self::Unrecognized(_))
    }
}

impl fmt::Display for Obligation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// The obligation set carried by a decision. Deduplicated and ordered so that
/// enforcement and audit output are deterministic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObligationSet {
    obligations: BTreeSet<Obligation>,
}

impl ObligationSet {
    pub fn new(obligations: impl IntoIterator<Item = Obligation>) -> Self {
        Self {
            obligations: obligations.into_iter().collect(),
        }
    }

    pub fn obligations(&self) -> impl Iterator<Item = &Obligation> {
        self.obligations.iter()
    }

    pub fn contains(&self, obligation: &Obligation) -> bool {
        self.obligations.contains(obligation)
    }

    /// First unrecognized obligation, if any. Callers must not filter these
    /// out: an unknown obligation is an unresolved fact.
    fn unrecognized(&self) -> Option<&str> {
        self.obligations
            .iter()
            .find(|obligation| !obligation.is_recognized())
            .map(Obligation::name)
    }
}

/// What the resource boundary attests it actually did for a decision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BoundaryAttestation {
    satisfied: BTreeSet<Obligation>,
}

impl BoundaryAttestation {
    /// `satisfied` is what the boundary performed, not what the decision asked
    /// for. An empty attestation satisfies nothing.
    pub fn attest(satisfied: impl IntoIterator<Item = Obligation>) -> Self {
        Self {
            satisfied: satisfied.into_iter().collect(),
        }
    }

    fn satisfies(&self, obligation: &Obligation) -> bool {
        self.satisfied.contains(obligation)
    }

    fn unrecognized(&self) -> Option<&str> {
        self.satisfied
            .iter()
            .find(|obligation| !obligation.is_recognized())
            .map(Obligation::name)
    }
}

/// Obligations a capability claims about itself. Deliberately distinct from
/// [`BoundaryAttestation`] and with no conversion into it: a capability cannot
/// certify its own compliance, and a boundary that accepted this type would be
/// letting the decision grade its own homework.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityClaimedObligations {
    claimed: ObligationSet,
}

impl CapabilityClaimedObligations {
    pub fn new(claimed: impl IntoIterator<Item = Obligation>) -> Self {
        Self {
            claimed: ObligationSet::new(claimed),
        }
    }

    pub fn claimed(&self) -> &ObligationSet {
        &self.claimed
    }
}

/// Everything that can go wrong while enforcing obligations. All variants are
/// denials; there is no warning path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObligationError {
    /// The decision requires this obligation and the boundary did not attest it.
    Unsatisfied(Obligation),
    /// An obligation name outside this build's vocabulary. Never skipped.
    Unrecognized(String),
}

impl fmt::Display for ObligationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsatisfied(obligation) => {
                write!(formatter, "obligation unsatisfied: {obligation}")
            }
            Self::Unrecognized(name) => {
                write!(formatter, "unrecognized obligation, failing closed: {name}")
            }
        }
    }
}

impl std::error::Error for ObligationError {}

/// Proof that a decision's obligations were enforced at the boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObligationReceipt {
    satisfied: ObligationSet,
}

impl ObligationReceipt {
    pub fn satisfied(&self) -> &ObligationSet {
        &self.satisfied
    }

    /// Renders caller-supplied detail for an audit record. When the decision
    /// carried [`Obligation::Minimize`], the original detail is replaced by a
    /// fixed placeholder, so audit never becomes the leak that minimization
    /// was supposed to prevent.
    pub fn audit_detail<'a>(&self, detail: &'a str) -> &'a str {
        if self.satisfied.contains(&Obligation::Minimize) {
            MINIMIZED_AUDIT_PLACEHOLDER
        } else {
            detail
        }
    }
}

// ---------------------------------------------------------------------------
// Enforcement
// ---------------------------------------------------------------------------

/// Enforces every obligation of a decision against the boundary's own
/// attestation.
///
/// Conjunction, not disjunction: all obligations must be attested. Unknown
/// obligations on either side fail closed. An empty obligation set has no
/// requirements and is allowed.
pub fn enforce_obligations(
    required: &ObligationSet,
    attestation: &BoundaryAttestation,
) -> Result<ObligationReceipt, ObligationError> {
    if let Some(name) = required.unrecognized() {
        return Err(ObligationError::Unrecognized(name.to_owned()));
    }

    // A boundary attesting to an obligation this build cannot evaluate is
    // claiming unverifiable compliance. That is uncertainty, not proof.
    if let Some(name) = attestation.unrecognized() {
        return Err(ObligationError::Unrecognized(name.to_owned()));
    }

    for obligation in required.obligations() {
        if !attestation.satisfies(obligation) {
            return Err(ObligationError::Unsatisfied(obligation.clone()));
        }
    }

    Ok(ObligationReceipt {
        satisfied: required.clone(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_RECOGNIZED: [Obligation; 4] = [
        Obligation::AuditRequired,
        Obligation::RetentionHold,
        Obligation::Minimize,
        Obligation::ApprovalRequired,
    ];

    #[test]
    fn obligation_all_recognized_obligations_are_enforced_together() {
        let required = ObligationSet::new(ALL_RECOGNIZED);
        let attestation = BoundaryAttestation::attest(ALL_RECOGNIZED);

        let receipt = enforce_obligations(&required, &attestation)
            .expect("every obligation was attested by the boundary");

        assert_eq!(receipt.satisfied(), &required);
        assert_eq!(receipt.satisfied().obligations().count(), 4);
    }

    #[test]
    fn obligation_unsatisfied_obligation_is_rejected_not_warned() {
        for missing in &ALL_RECOGNIZED {
            let required = ObligationSet::new(ALL_RECOGNIZED);
            let attestation = BoundaryAttestation::attest(
                ALL_RECOGNIZED
                    .into_iter()
                    .filter(|obligation| obligation != missing),
            );

            assert_eq!(
                enforce_obligations(&required, &attestation),
                Err(ObligationError::Unsatisfied(missing.clone())),
                "missing {missing} must deny"
            );
        }
    }

    #[test]
    fn obligation_multiple_obligations_are_conjunctive() {
        let required = ObligationSet::new([
            Obligation::AuditRequired,
            Obligation::RetentionHold,
            Obligation::Minimize,
        ]);

        // Two of three is not enough.
        assert_eq!(
            enforce_obligations(
                &required,
                &BoundaryAttestation::attest([Obligation::AuditRequired, Obligation::Minimize])
            ),
            Err(ObligationError::Unsatisfied(Obligation::RetentionHold))
        );

        assert!(enforce_obligations(
            &required,
            &BoundaryAttestation::attest([
                Obligation::AuditRequired,
                Obligation::RetentionHold,
                Obligation::Minimize,
            ])
        )
        .is_ok());
    }

    #[test]
    fn obligation_unrecognized_required_obligation_fails_closed() {
        let future = Obligation::Unrecognized("future-encryption".to_owned());

        // Even an attestation that repeats the unknown name is not evidence.
        assert_eq!(
            enforce_obligations(
                &ObligationSet::new([Obligation::AuditRequired, future.clone()]),
                &BoundaryAttestation::attest([Obligation::AuditRequired, future])
            ),
            Err(ObligationError::Unrecognized(
                "future-encryption".to_owned()
            ))
        );
    }

    #[test]
    fn obligation_unrecognized_attestation_fails_closed() {
        assert_eq!(
            enforce_obligations(
                &ObligationSet::new([Obligation::AuditRequired]),
                &BoundaryAttestation::attest([
                    Obligation::AuditRequired,
                    Obligation::Unrecognized("future-encryption".to_owned()),
                ])
            ),
            Err(ObligationError::Unrecognized(
                "future-encryption".to_owned()
            ))
        );
    }

    #[test]
    fn obligation_capability_self_claim_does_not_satisfy() {
        let required = ObligationSet::new([Obligation::Minimize]);
        let claimed = CapabilityClaimedObligations::new([Obligation::Minimize]);

        // The capability claims the obligation; the boundary attests nothing.
        assert_eq!(claimed.claimed(), &required);
        assert_eq!(
            enforce_obligations(&required, &BoundaryAttestation::default()),
            Err(ObligationError::Unsatisfied(Obligation::Minimize))
        );
    }

    #[test]
    fn obligation_empty_set_allows() {
        let receipt = enforce_obligations(
            &ObligationSet::new(Vec::new()),
            &BoundaryAttestation::default(),
        )
        .expect("no obligations means no extra requirement");

        assert_eq!(receipt.satisfied().obligations().count(), 0);
    }

    #[test]
    fn obligation_set_deduplicates_and_orders() {
        let set = ObligationSet::new([
            Obligation::Minimize,
            Obligation::AuditRequired,
            Obligation::Minimize,
        ]);

        let names: Vec<&str> = set.obligations().map(Obligation::name).collect();

        assert_eq!(names, vec!["audit-required", "minimize"]);
    }

    #[test]
    fn obligation_minimize_redacts_audit_detail() {
        let receipt = enforce_obligations(
            &ObligationSet::new([Obligation::AuditRequired, Obligation::Minimize]),
            &BoundaryAttestation::attest([Obligation::AuditRequired, Obligation::Minimize]),
        )
        .expect("both obligations attested");

        let original = "subject=alice note=chronic-illness-detail";
        let audit_only = enforce_obligations(
            &ObligationSet::new([Obligation::AuditRequired]),
            &BoundaryAttestation::attest([Obligation::AuditRequired]),
        )
        .expect("audit obligation attested");

        assert_eq!(receipt.audit_detail(original), MINIMIZED_AUDIT_PLACEHOLDER);
        assert!(!receipt
            .audit_detail(original)
            .contains("chronic-illness-detail"));
        // Without Minimize the same detail is untouched.
        assert_eq!(audit_only.audit_detail(original), original);
    }
}
