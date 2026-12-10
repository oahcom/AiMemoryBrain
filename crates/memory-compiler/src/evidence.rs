//! MC-03 Evidence Manager.
//!
//! Normative source: `02-domain-model/core-entities.md` §8 (Evidence)
//! and `02-domain-model/phase-2-domain-extension.md` §3.5 (Evidence).
//!
//! This module manages evidence registration and attachment eligibility.
//! It does not assess truth, infer source reliability, calculate independent
//! support, or maintain a second provenance/ancestry model.
//!
//! Evidence identity, role, and scope are owned by the domain `Evidence`.
//! Source details and availability are owned by `EvidenceExtension`.
//! `Evidence::validate_against` is the domain enforcement point for the
//! relationship between those two records.
//!
//! Four invariants drive the design:
//!
//! 1. **Re-registration is idempotent.** Registering the same Evidence and
//!    extension under the same identity yields `AlreadyPresent`; a different
//!    payload under that identity is rejected.
//! 2. **Domain validation is authoritative.** The registry validates the
//!    Evidence and its extension through `Evidence::validate_against`.
//! 3. **Unavailable evidence is not attachable.** Restricted, unavailable,
//!    and forgotten evidence are deferred with an explicit reason.
//! 4. **Provenance validation belongs to the Domain layer.** This registry
//!    does not duplicate provenance validation, store provenance records,
//!    or maintain a parallel ancestry graph.

use std::collections::{BTreeMap, BTreeSet};

use memory_domain::{
    scope_set_contains_all, DomainError, Evidence, EvidenceAvailability, EvidenceExtension,
    OpaqueId, ScopeRef,
};

// ---------------------------------------------------------------------------
// Registration outcomes

/// Why an Evidence record was not added to the registry.
///
/// Every variant is a decision, not a failure: the caller keeps the record
/// and decides what to do. Nothing here mutates canonical state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceRejection {
    /// The Evidence or its extension violates a domain invariant.
    InvalidRecord(DomainError),
    /// Same identity, different content. Registering both would make the
    /// evidence identity ambiguous, so the second record is refused.
    IdentityConflict { evidence_id: OpaqueId },
    /// Once an evidence ID is marked forgotten, it can never be resurrected
    /// back to an attachable or non-forgotten state.
    ForgottenCannotResurrect { evidence_id: OpaqueId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistrationOutcome {
    Registered,
    AlreadyPresent,
    Rejected(EvidenceRejection),
}

// ---------------------------------------------------------------------------
// Registry

/// A registered Evidence record and its domain extension.
///
/// The Evidence owns its identity, role, and scope. The extension owns the
/// source details and availability. The registry does not introduce another
/// representation of either record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceEntry {
    pub evidence: Evidence,
    pub extension: EvidenceExtension,
}

/// An append-only Evidence registry.
///
/// Entries are keyed by the canonical `Evidence.evidence_id`. Re-registering
/// an identical entry is idempotent; a different entry under the same ID is
/// rejected rather than overwriting the original.
#[derive(Clone, Debug, Default)]
pub struct EvidenceRegistry {
    evidence: BTreeMap<OpaqueId, EvidenceEntry>,
    forgotten_ids: BTreeSet<OpaqueId>,
}

impl EvidenceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an Evidence record and its extension.
    ///
    /// The domain's `validate_against` method is the single validation
    /// authority for the Evidence/extension pair.
    pub fn register_evidence(
        &mut self,
        evidence: Evidence,
        extension: EvidenceExtension,
    ) -> RegistrationOutcome {
        if let Err(error) = evidence.validate_against(&extension) {
            return RegistrationOutcome::Rejected(EvidenceRejection::InvalidRecord(error));
        }

        let evidence_id = evidence.evidence_id.clone();
        if self.forgotten_ids.contains(&evidence_id)
            && extension.availability != EvidenceAvailability::Forgotten
        {
            return RegistrationOutcome::Rejected(EvidenceRejection::ForgottenCannotResurrect {
                evidence_id,
            });
        }

        let is_forgotten = extension.availability == EvidenceAvailability::Forgotten;
        let entry = EvidenceEntry {
            evidence,
            extension,
        };

        if let Some(existing) = self.evidence.get(&evidence_id) {
            return if existing == &entry {
                RegistrationOutcome::AlreadyPresent
            } else {
                RegistrationOutcome::Rejected(EvidenceRejection::IdentityConflict { evidence_id })
            };
        }

        self.evidence.insert(evidence_id.clone(), entry);
        if is_forgotten {
            self.forgotten_ids.insert(evidence_id);
        }
        RegistrationOutcome::Registered
    }

    /// Irreversibly mark an evidence identity as forgotten under a forget fence.
    ///
    /// If the evidence is already registered, its availability transitions
    /// monotonically to `EvidenceAvailability::Forgotten`. Future attempts to
    /// register or replay this identity as non-forgotten are rejected.
    pub fn mark_forgotten(&mut self, evidence_id: &OpaqueId) -> bool {
        let newly_forgotten = self.forgotten_ids.insert(evidence_id.clone());
        if let Some(entry) = self.evidence.get_mut(evidence_id) {
            entry.extension.availability = EvidenceAvailability::Forgotten;
        }
        newly_forgotten
    }

    /// Return a registered Evidence entry by its canonical identity.
    pub fn get_evidence(&self, id: &OpaqueId) -> Option<&EvidenceEntry> {
        self.evidence.get(id)
    }

    /// Whether an Evidence identity is registered.
    pub fn contains_evidence(&self, id: &OpaqueId) -> bool {
        self.evidence.contains_key(id)
    }

    /// Number of registered Evidence entries.
    pub fn evidence_count(&self) -> usize {
        self.evidence.len()
    }

    /// Decide whether a Claim may cite this Evidence.
    ///
    /// Restricted, unavailable, and forgotten evidence is deferred. The
    /// registry retains the record and reports why it cannot be attached.
    pub fn attachment_decision(&self, evidence_id: &OpaqueId) -> AttachmentDecision {
        let Some(entry) = self.evidence.get(evidence_id) else {
            return AttachmentDecision::UnknownEvidence {
                evidence_id: evidence_id.clone(),
            };
        };

        match &entry.extension.availability {
            EvidenceAvailability::Available => AttachmentDecision::Defer {
                reason: "scope required: evidence attachment requires scope verification".into(),
            },
            EvidenceAvailability::Unavailable => AttachmentDecision::Defer {
                reason: "unavailable: source payload is not retained".into(),
            },
            // No scope comparison happens here: this function is given only an
            // evidence id, so claiming the evidence is narrower than the citing
            // Claim would assert something it never checked.
            EvidenceAvailability::Restricted => AttachmentDecision::Defer {
                reason: "restricted: evidence is not currently attachable".into(),
            },
            EvidenceAvailability::Forgotten => AttachmentDecision::Defer {
                reason: "forgotten: source was erased under a forget fence".into(),
            },
        }
    }

    pub fn attachment_decision_for_scopes(
        &self,
        evidence_id: &OpaqueId,
        required_scopes: &[ScopeRef],
    ) -> AttachmentDecision {
        let Some(entry) = self.evidence.get(evidence_id) else {
            return AttachmentDecision::UnknownEvidence {
                evidence_id: evidence_id.clone(),
            };
        };

        match &entry.extension.availability {
            EvidenceAvailability::Unavailable => {
                return AttachmentDecision::Defer {
                    reason: "unavailable: source payload is not retained".into(),
                };
            }
            EvidenceAvailability::Restricted => {
                return AttachmentDecision::Defer {
                    reason: "restricted: evidence is not currently attachable".into(),
                };
            }
            EvidenceAvailability::Forgotten => {
                return AttachmentDecision::Defer {
                    reason: "forgotten: source was erased under a forget fence".into(),
                };
            }
            EvidenceAvailability::Available => {}
        }

        if required_scopes.is_empty() {
            return AttachmentDecision::Defer {
                reason: "scope required: citing claim must declare at least one valid scope".into(),
            };
        }

        if required_scopes
            .iter()
            .any(|scope| scope.validate().is_err())
        {
            return AttachmentDecision::Defer {
                reason: "invalid scope: required scope failed domain validation".into(),
            };
        }

        if !scope_set_contains_all(&entry.evidence.scope_refs, required_scopes) {
            return AttachmentDecision::Defer {
                reason: "scope mismatch: evidence scope set does not cover all citing claim scopes"
                    .into(),
            };
        }

        AttachmentDecision::Attach
    }

    /// Decide whether a Claim may cite this Evidence while also enforcing
    /// authoritative permission epoch freshness and forget-fence suppression.
    pub fn attachment_decision_with_authority(
        &self,
        evidence_id: &OpaqueId,
        required_scopes: &[ScopeRef],
        observed_permission_epoch: u64,
        authoritative_permission_epoch: u64,
        forget_fence_active: bool,
    ) -> AttachmentDecision {
        if forget_fence_active {
            return AttachmentDecision::Defer {
                reason: "forget fence active: evidence attachment suppressed".into(),
            };
        }
        if observed_permission_epoch < authoritative_permission_epoch {
            return AttachmentDecision::Defer {
                reason: "stale permission epoch: observed epoch trails authoritative epoch".into(),
            };
        }
        if self.forgotten_ids.contains(evidence_id) {
            return AttachmentDecision::Defer {
                reason: "forgotten: source was erased under a forget fence".into(),
            };
        }
        self.attachment_decision_for_scopes(evidence_id, required_scopes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttachmentDecision {
    Attach,
    Defer { reason: String },
    UnknownEvidence { evidence_id: OpaqueId },
}
