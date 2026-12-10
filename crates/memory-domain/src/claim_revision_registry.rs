use std::collections::{BTreeMap, BTreeSet};

use crate::{
    claim_identity, AmbiguousReason, ChangeDimension, ClaimIdentityClass, ClaimIdentityDecision,
    ClaimRef, ClaimRevision, ClaimRevisionRef, DomainError, ProvenanceGraph,
};

/// Deterministic registry of [`ClaimRevision`] records.
///
/// Uses `BTreeMap`/`BTreeSet` internally for deterministic iteration and
/// enforces:
/// - `revision.validate()` on registration and acceptance,
/// - `claim_identity::classify()` on successor acceptance (prevents silently
///   merging a semantically different proposition into an existing `ClaimRef`),
/// - head-CAS protection against a second `initial` revision overwriting an
///   existing or `Retracted` head (OWNER_RULING_20261201 ruling 3),
/// - accepted-only resolution in [`Self::resolve_exact`].
#[derive(Debug, Default)]
pub struct ClaimRevisionRegistry {
    revisions: BTreeMap<ClaimRevisionRef, ClaimRevision>,
    accepted: BTreeSet<ClaimRevisionRef>,
    heads: BTreeMap<ClaimRef, ClaimRevisionRef>,
}

pub trait ClaimRevisionResolver {
    fn resolve_exact(&self, revision_ref: &ClaimRevisionRef) -> Option<&ClaimRevision>;
    fn resolve_head(&self, claim_ref: &ClaimRef) -> Option<&ClaimRevision>;
}

impl ClaimRevisionRegistry {
    pub fn register(&mut self, revision: ClaimRevision) -> Result<(), DomainError> {
        revision.validate()?;
        let revision_ref = revision.revision_ref().clone();

        if self.revisions.contains_key(&revision_ref) {
            return Err(DomainError::DuplicateClaimRevisionRef);
        }

        self.revisions.insert(revision_ref, revision);
        Ok(())
    }

    pub fn accept(&mut self, revision_ref: &ClaimRevisionRef) -> Result<(), DomainError> {
        self.accept_inner(revision_ref, None)
    }

    /// Accepts a registered revision while verifying reinstatement provenance
    /// independence against `graph` (blocking wrapper-ID Sybil reinstatement).
    pub fn accept_with_provenance_graph(
        &mut self,
        revision_ref: &ClaimRevisionRef,
        graph: &ProvenanceGraph,
    ) -> Result<(), DomainError> {
        self.accept_inner(revision_ref, Some(graph))
    }

    fn accept_inner(
        &mut self,
        revision_ref: &ClaimRevisionRef,
        graph: Option<&ProvenanceGraph>,
    ) -> Result<(), DomainError> {
        let revision = self
            .revisions
            .get(revision_ref)
            .ok_or(DomainError::UnknownClaimRevision)?;

        revision.validate()?;

        if self.accepted.contains(revision_ref) {
            return Ok(());
        }

        let claim_ref = revision.claim_ref().clone();

        match revision.parent_revision_ref() {
            None => {
                // Head-CAS: a second initial revision cannot overwrite an
                // already-accepted head (especially a Retracted head).
                if let Some(existing_head_ref) = self.heads.get(&claim_ref) {
                    if let Some(existing_head) = self.revisions.get(existing_head_ref) {
                        if existing_head.epistemic_status().is_retracted() {
                            return Err(DomainError::ReinstatementRequiresAppend);
                        }
                    }
                    return Err(DomainError::InvalidParent);
                }
            }
            Some(parent_ref) => {
                if !self.accepted.contains(parent_ref) {
                    return Err(DomainError::InvalidParent);
                }

                let parent = self
                    .revisions
                    .get(parent_ref)
                    .ok_or(DomainError::InvalidParent)?;

                // Wire claim_identity::classify(): substantive proposition
                // changes (NewClaim) or ambiguous changes cannot silently reuse
                // the same ClaimRef.
                match claim_identity::classify(parent, revision) {
                    ClaimIdentityDecision::Classified {
                        class: ClaimIdentityClass::NewRevision,
                        ..
                    } => {}
                    ClaimIdentityDecision::RequiresGovernedDecision {
                        reason: AmbiguousReason::MultipleSubstantiveDimensions { dimensions },
                    } if dimensions.iter().all(|dim| {
                        matches!(
                            dim,
                            ChangeDimension::Evidence
                                | ChangeDimension::Provenance
                                | ChangeDimension::EpistemicStatus
                                | ChangeDimension::ConfidenceAssessment
                                | ChangeDimension::PresentationOnly
                                | ChangeDimension::LabelOnly
                        )
                    }) => {}
                    ClaimIdentityDecision::Classified {
                        class: ClaimIdentityClass::NewClaim,
                        ..
                    }
                    | ClaimIdentityDecision::RequiresGovernedDecision { .. } => {
                        return Err(DomainError::ClaimIdentityMismatch);
                    }
                }

                // OWNER_RULING_20261201 ruling 3: reviving a retracted revision
                // is append-only and must carry genuinely new provenance.
                if parent.epistemic_status().is_retracted()
                    && revision.epistemic_status().is_active()
                {
                    let has_new_literal = revision
                        .provenance_refs()
                        .iter()
                        .any(|candidate| !parent.provenance_refs().contains(candidate));
                    if !has_new_literal {
                        return Err(DomainError::ReinstatementRequiresNewProvenance);
                    }

                    // When a provenance graph is supplied, require at least one
                    // new provenance ref whose ancestry does not share any
                    // ancestor with the retracted parent's provenance refs.
                    if let Some(graph) = graph {
                        let mut has_independent = false;
                        for candidate in revision.provenance_refs() {
                            if parent.provenance_refs().contains(candidate) {
                                continue;
                            }
                            let mut shares_any = false;
                            for old in parent.provenance_refs() {
                                if candidate == old || graph.shares_ancestor(candidate, old)? {
                                    shares_any = true;
                                    break;
                                }
                            }
                            if !shares_any {
                                has_independent = true;
                                break;
                            }
                        }
                        if !has_independent {
                            return Err(DomainError::ReinstatementRequiresNewProvenance);
                        }
                    }
                }
            }
        }

        self.accepted.insert(revision_ref.clone());
        self.heads.insert(claim_ref, revision_ref.clone());

        Ok(())
    }

    /// Names the forbidden operation: rewriting an existing revision's status
    /// back to active. Never mutates registry state.
    pub fn reinstate_in_place(
        &mut self,
        revision_ref: &ClaimRevisionRef,
    ) -> Result<(), DomainError> {
        if !self.revisions.contains_key(revision_ref) {
            return Err(DomainError::UnknownClaimRevision);
        }

        Err(DomainError::ReinstatementRequiresAppend)
    }

    pub fn is_accepted(&self, revision_ref: &ClaimRevisionRef) -> bool {
        self.accepted.contains(revision_ref)
    }

    /// Returns any registered revision (including unaccepted drafts).
    pub fn revision(&self, revision_ref: &ClaimRevisionRef) -> Option<&ClaimRevision> {
        self.revisions.get(revision_ref)
    }

    /// Returns an unaccepted draft revision if registered and not yet accepted.
    pub fn resolve_draft(&self, revision_ref: &ClaimRevisionRef) -> Option<&ClaimRevision> {
        if self.accepted.contains(revision_ref) {
            None
        } else {
            self.revisions.get(revision_ref)
        }
    }

    pub fn resolve_head(&self, claim_ref: &ClaimRef) -> Option<&ClaimRevision> {
        self.heads
            .get(claim_ref)
            .and_then(|revision_ref| self.revisions.get(revision_ref))
    }

    /// Resolves an exact revision only if it has been accepted.
    pub fn resolve_exact(&self, revision_ref: &ClaimRevisionRef) -> Option<&ClaimRevision> {
        if self.accepted.contains(revision_ref) {
            self.revisions.get(revision_ref)
        } else {
            None
        }
    }
}

impl ClaimRevisionResolver for ClaimRevisionRegistry {
    fn resolve_exact(&self, revision_ref: &ClaimRevisionRef) -> Option<&ClaimRevision> {
        self.resolve_exact(revision_ref)
    }

    fn resolve_head(&self, claim_ref: &ClaimRef) -> Option<&ClaimRevision> {
        self.resolve_head(claim_ref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActorRef, EpistemicStatus, OpaqueId, Provenance, ProvenanceRef, ScopeKind, ScopeRef,
        TimeValue,
    };

    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new("scope-1").unwrap(),
            scope_kind: ScopeKind::User,
            namespace_key: "user:scope-1".into(),
        }
    }

    fn initial(revision: &str, claim: &str) -> ClaimRevision {
        ClaimRevision::initial(
            ClaimRevisionRef::new(revision).unwrap(),
            ClaimRef::new(claim).unwrap(),
            "subject".into(),
            "predicate".into(),
            "object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "2026-01-01T00:00:00Z".into(),
            "initial".into(),
            vec![scope()],
        )
        .unwrap()
    }

    fn successor_same_proposition(revision: &str, parent: &ClaimRevision) -> ClaimRevision {
        ClaimRevision::successor(
            ClaimRevisionRef::new(revision).unwrap(),
            parent.claim_ref().clone(),
            parent,
            parent.subject().to_owned(),
            parent.predicate().to_owned(),
            parent.object().to_owned(),
            parent.polarity().to_owned(),
            parent.qualifiers().to_vec(),
            EpistemicStatus::Verified,
            parent.valid_time().clone(),
            parent.evidence_refs().to_vec(),
            parent.provenance_refs().to_vec(),
            "2026-01-02T00:00:00Z".into(),
            "status-update".into(),
            parent.scope_refs().to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn duplicate_revision_ref_is_rejected_and_first_value_survives() {
        let first = initial("revision-1", "claim-1");
        let duplicate = ClaimRevision::initial(
            ClaimRevisionRef::new("revision-1").unwrap(),
            ClaimRef::new("claim-1").unwrap(),
            "subject".into(),
            "predicate".into(),
            "first value".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "2026-01-01T00:00:00Z".into(),
            "initial".into(),
            vec![scope()],
        )
        .unwrap();

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(first).unwrap();

        assert_eq!(
            registry.register(duplicate),
            Err(DomainError::DuplicateClaimRevisionRef)
        );
        assert_eq!(
            registry
                .revision(&ClaimRevisionRef::new("revision-1").unwrap())
                .unwrap()
                .object(),
            "object"
        );
    }

    #[test]
    fn object_change_successor_is_rejected_as_claim_identity_mismatch() {
        let parent = initial("rev-1", "claim-1");
        let mutated_object = ClaimRevision::successor(
            ClaimRevisionRef::new("rev-2").unwrap(),
            parent.claim_ref().clone(),
            &parent,
            "subject".into(),
            "predicate".into(),
            "completely-different-object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "2026-01-02T00:00:00Z".into(),
            "attempted-overwrite".into(),
            vec![scope()],
        )
        .unwrap();

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(parent).unwrap();
        registry.register(mutated_object).unwrap();
        registry
            .accept(&ClaimRevisionRef::new("rev-1").unwrap())
            .unwrap();

        assert_eq!(
            registry.accept(&ClaimRevisionRef::new("rev-2").unwrap()),
            Err(DomainError::ClaimIdentityMismatch)
        );
        assert_eq!(
            registry
                .resolve_head(&ClaimRef::new("claim-1").unwrap())
                .unwrap()
                .revision_ref()
                .as_str(),
            "rev-1"
        );
    }

    #[test]
    fn second_initial_cannot_overwrite_retracted_head() {
        let retracted = ClaimRevision::initial(
            ClaimRevisionRef::new("rev-1").unwrap(),
            ClaimRef::new("claim-1").unwrap(),
            "subject".into(),
            "predicate".into(),
            "object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Retracted,
            TimeValue::Unknown,
            vec![],
            vec![ProvenanceRef::new("p-old").unwrap()],
            "2026-01-01T00:00:00Z".into(),
            "retracted".into(),
            vec![scope()],
        )
        .unwrap();
        let second_initial = initial("rev-2", "claim-1");

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(retracted).unwrap();
        registry.register(second_initial).unwrap();
        registry
            .accept(&ClaimRevisionRef::new("rev-1").unwrap())
            .unwrap();

        assert_eq!(
            registry.accept(&ClaimRevisionRef::new("rev-2").unwrap()),
            Err(DomainError::ReinstatementRequiresAppend)
        );
    }

    #[test]
    fn wrapper_provenance_id_sharing_old_ancestor_is_rejected_on_reinstatement() {
        let mut graph = ProvenanceGraph::new();
        let make_prov = |id: &str, parents: &[&str]| Provenance {
            provenance_id: OpaqueId::new(id).unwrap(),
            source_refs: vec![OpaqueId::new(format!("src-{id}")).unwrap()],
            derivation_kind: "test".into(),
            actor_ref: ActorRef {
                actor_id: OpaqueId::new(format!("actor-{id}")).unwrap(),
            },
            created_at: "2026-01-01T00:00:00Z".into(),
            source_version_refs: vec![],
            parent_provenance_refs: parents
                .iter()
                .map(|p| ProvenanceRef::new(*p).unwrap())
                .collect(),
            unavailable_reason: if parents.is_empty() {
                Some("root".into())
            } else {
                None
            },
            method_version: None,
        };
        graph.add(make_prov("p-old", &[])).unwrap();
        graph.add(make_prov("p-wrapper", &["p-old"])).unwrap();
        graph.add(make_prov("p-independent", &[])).unwrap();

        let retracted = ClaimRevision::initial(
            ClaimRevisionRef::new("rev-1").unwrap(),
            ClaimRef::new("claim-1").unwrap(),
            "subject".into(),
            "predicate".into(),
            "object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Retracted,
            TimeValue::Unknown,
            vec![],
            vec![ProvenanceRef::new("p-old").unwrap()],
            "2026-01-01T00:00:00Z".into(),
            "retracted".into(),
            vec![scope()],
        )
        .unwrap();

        let wrapper_revive = ClaimRevision::successor(
            ClaimRevisionRef::new("rev-2").unwrap(),
            retracted.claim_ref().clone(),
            &retracted,
            "subject".into(),
            "predicate".into(),
            "object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![ProvenanceRef::new("p-wrapper").unwrap()],
            "2026-01-02T00:00:00Z".into(),
            "wrapper-reinstatement".into(),
            vec![scope()],
        )
        .unwrap();

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(retracted).unwrap();
        registry.register(wrapper_revive).unwrap();
        registry
            .accept_with_provenance_graph(&ClaimRevisionRef::new("rev-1").unwrap(), &graph)
            .unwrap();

        assert_eq!(
            registry.accept_with_provenance_graph(&ClaimRevisionRef::new("rev-2").unwrap(), &graph),
            Err(DomainError::ReinstatementRequiresNewProvenance)
        );
    }

    #[test]
    fn resolve_exact_returns_none_for_unaccepted_drafts() {
        let draft = initial("revision-draft", "claim-1");
        let draft_ref = ClaimRevisionRef::new("revision-draft").unwrap();

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(draft).unwrap();

        assert!(registry.resolve_exact(&draft_ref).is_none());
        assert!(registry.resolve_draft(&draft_ref).is_some());

        registry.accept(&draft_ref).unwrap();
        assert!(registry.resolve_exact(&draft_ref).is_some());
        assert!(registry.resolve_draft(&draft_ref).is_none());
    }

    #[test]
    fn child_cannot_be_accepted_before_parent_and_head_advances() {
        let parent = initial("revision-parent", "claim-1");
        let child = successor_same_proposition("revision-child", &parent);

        let mut registry = ClaimRevisionRegistry::default();
        registry.register(child).unwrap();
        registry.register(parent).unwrap();

        let parent_ref = ClaimRevisionRef::new("revision-parent").unwrap();
        let child_ref = ClaimRevisionRef::new("revision-child").unwrap();
        let claim_ref = ClaimRef::new("claim-1").unwrap();

        assert_eq!(registry.accept(&child_ref), Err(DomainError::InvalidParent));
        assert!(!registry.is_accepted(&child_ref));

        registry.accept(&parent_ref).unwrap();
        registry.accept(&child_ref).unwrap();

        assert_eq!(
            registry.resolve_head(&claim_ref).unwrap().revision_ref(),
            &child_ref
        );
        assert_eq!(
            registry.resolve_exact(&parent_ref).unwrap().revision_ref(),
            &parent_ref
        );
    }
}
