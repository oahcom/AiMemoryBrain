use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::{
    ActorRef, ClaimRevisionRef, DomainError, EvidenceRef, FactRevisionRef, OpaqueId, ScopeRef,
    TemporalRef, TimeValue,
};

/// Stable identity of a conflict set.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash,
)]
#[serde(try_from = "String", into = "String")]
pub struct ConflictSetId(OpaqueId);

impl ConflictSetId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self(OpaqueId::new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        validate_id(&self.0)
    }
}

impl TryFrom<String> for ConflictSetId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ConflictSetId> for String {
    fn from(value: ConflictSetId) -> Self {
        value.0.as_str().to_owned()
    }
}

/// Stable identity of an E-side candidate proposition.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash,
)]
#[serde(try_from = "String", into = "String")]
pub struct CandidatePropositionId(OpaqueId);

impl CandidatePropositionId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self(OpaqueId::new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        validate_id(&self.0)
    }
}

impl TryFrom<String> for CandidatePropositionId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<CandidatePropositionId> for String {
    fn from(value: CandidatePropositionId) -> Self {
        value.0.as_str().to_owned()
    }
}

/// Stable identity of a typed cross-object supersession relation.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash,
)]
#[serde(try_from = "String", into = "String")]
pub struct SupersedesId(OpaqueId);

impl SupersedesId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self(OpaqueId::new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        validate_id(&self.0)
    }
}

impl TryFrom<String> for SupersedesId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SupersedesId> for String {
    fn from(value: SupersedesId) -> Self {
        value.0.as_str().to_owned()
    }
}

fn validate_id(id: &OpaqueId) -> Result<(), DomainError> {
    if id.as_str().trim().is_empty() {
        Err(DomainError::EmptyId)
    } else {
        Ok(())
    }
}

fn validate_text(value: &str, field: &'static str) -> Result<(), DomainError> {
    if value.trim().is_empty() {
        Err(DomainError::EmptyRequiredField(field))
    } else {
        Ok(())
    }
}

fn validate_evidence_refs(refs: &[EvidenceRef]) -> Result<(), DomainError> {
    if refs.is_empty() {
        return Err(DomainError::MissingFactEvidence);
    }

    for evidence in refs {
        evidence.validate()?;
    }

    Ok(())
}

fn validate_temporal_ref(value: &TemporalRef) -> Result<(), DomainError> {
    validate_time_value(&value.occurred_at)?;
    validate_time_value(&value.valid_time)
}

fn validate_time_value(value: &TimeValue) -> Result<(), DomainError> {
    match value {
        TimeValue::Instant(value) => validate_text(value, "temporal_instant"),
        TimeValue::Interval { start, end } => {
            validate_text(start, "temporal_interval_start")?;
            validate_text(end, "temporal_interval_end")
        }
        TimeValue::Unknown => Ok(()),
    }
}

/// An E-side proposition candidate.
///
/// A candidate is not itself an adjudicated Fact. It records a proposed
/// proposition together with the exact ClaimRevision and evidence that
/// support its consideration.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct CandidateProposition {
    pub proposition_id: CandidatePropositionId,
    pub scope: ScopeRef,
    pub subject: String,
    pub predicate: String,
    pub object_digest: String,
    pub claim_revision_ref: ClaimRevisionRef,
    pub valid_time: Option<TemporalRef>,
    pub evidence_refs: Vec<EvidenceRef>,
}

#[derive(Deserialize)]
struct CandidatePropositionRaw {
    proposition_id: CandidatePropositionId,
    scope: ScopeRef,
    subject: String,
    predicate: String,
    object_digest: String,
    claim_revision_ref: ClaimRevisionRef,
    valid_time: Option<TemporalRef>,
    evidence_refs: Vec<EvidenceRef>,
}

impl<'de> serde::Deserialize<'de> for CandidateProposition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = CandidatePropositionRaw::deserialize(deserializer)?;

        let value = Self {
            proposition_id: raw.proposition_id,
            scope: raw.scope,
            subject: raw.subject,
            predicate: raw.predicate,
            object_digest: raw.object_digest,
            claim_revision_ref: raw.claim_revision_ref,
            valid_time: raw.valid_time,
            evidence_refs: raw.evidence_refs,
        };

        value
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("{err:?}")))?;
        Ok(value)
    }
}

impl CandidateProposition {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.proposition_id.validate()?;
        self.scope.validate()?;

        validate_text(&self.subject, "subject")?;
        validate_text(&self.predicate, "predicate")?;
        validate_text(&self.object_digest, "object_digest")?;

        self.claim_revision_ref.validate()?;
        validate_evidence_refs(&self.evidence_refs)?;

        if let Some(valid_time) = &self.valid_time {
            validate_temporal_ref(valid_time)?;
        }

        Ok(())
    }
}

/// Lifecycle of a conflict set.
///
/// The only permitted transitions are:
///
/// Open -> Adjudicated -> Closed
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum ConflictSetStatus {
    Open,
    Adjudicated,
    Closed,
}

/// One competing interpretation retained by a ConflictSet.
///
/// Both revision references are optional because a member may originate
/// from either a FactRevision, a ClaimRevision, or both.
///
/// At least one revision reference is required.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct ConflictMember {
    pub fact_revision_ref: Option<FactRevisionRef>,
    pub claim_revision_ref: Option<ClaimRevisionRef>,
    pub scope: ScopeRef,
    pub evidence_refs: Vec<EvidenceRef>,
    pub recorded_at: TimeValue,
}

#[derive(Deserialize)]
struct ConflictMemberRaw {
    fact_revision_ref: Option<FactRevisionRef>,
    claim_revision_ref: Option<ClaimRevisionRef>,
    scope: ScopeRef,
    evidence_refs: Vec<EvidenceRef>,
    recorded_at: TimeValue,
}

impl<'de> serde::Deserialize<'de> for ConflictMember {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = ConflictMemberRaw::deserialize(deserializer)?;

        let value = Self {
            fact_revision_ref: raw.fact_revision_ref,
            claim_revision_ref: raw.claim_revision_ref,
            scope: raw.scope,
            evidence_refs: raw.evidence_refs,
            recorded_at: raw.recorded_at,
        };

        value
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("{err:?}")))?;
        Ok(value)
    }
}

impl ConflictMember {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.fact_revision_ref.is_none() && self.claim_revision_ref.is_none() {
            return Err(DomainError::EmptyRequiredField("revision_reference"));
        }

        if let Some(reference) = &self.fact_revision_ref {
            reference.validate()?;
        }

        if let Some(reference) = &self.claim_revision_ref {
            reference.validate()?;
        }

        self.scope.validate()?;
        validate_evidence_refs(&self.evidence_refs)?;
        validate_time_value(&self.recorded_at)?;

        Ok(())
    }
}

/// Authoritative decision concerning a conflict set.
///
/// `winning_revision == None` explicitly represents an adjudication
/// without selecting a winning FactRevision.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct ConflictAdjudication {
    pub adjudicator: ActorRef,
    pub scope: ScopeRef,
    pub winning_revision: Option<FactRevisionRef>,
    pub rationale: String,
    pub canonical_commit_id: OpaqueId,
    pub evidence_refs: Vec<EvidenceRef>,
    pub valid_time: Option<TemporalRef>,
    pub adjudicated_at: TimeValue,
}

#[derive(Deserialize)]
struct ConflictAdjudicationRaw {
    adjudicator: ActorRef,
    scope: ScopeRef,
    winning_revision: Option<FactRevisionRef>,
    rationale: String,
    canonical_commit_id: OpaqueId,
    evidence_refs: Vec<EvidenceRef>,
    valid_time: Option<TemporalRef>,
    adjudicated_at: TimeValue,
}

impl<'de> serde::Deserialize<'de> for ConflictAdjudication {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = ConflictAdjudicationRaw::deserialize(deserializer)?;

        let value = Self {
            adjudicator: raw.adjudicator,
            scope: raw.scope,
            winning_revision: raw.winning_revision,
            rationale: raw.rationale,
            canonical_commit_id: raw.canonical_commit_id,
            evidence_refs: raw.evidence_refs,
            valid_time: raw.valid_time,
            adjudicated_at: raw.adjudicated_at,
        };

        value
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("{err:?}")))?;
        Ok(value)
    }
}

impl ConflictAdjudication {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.adjudicator.validate()?;
        self.scope.validate()?;

        validate_text(&self.rationale, "rationale")?;
        validate_id(&self.canonical_commit_id)?;
        validate_evidence_refs(&self.evidence_refs)?;
        validate_time_value(&self.adjudicated_at)?;

        if let Some(reference) = &self.winning_revision {
            reference.validate()?;
        }

        if let Some(valid_time) = &self.valid_time {
            validate_temporal_ref(valid_time)?;
        }

        Ok(())
    }
}

/// A conflict set preserves every competing member until an explicit
/// authoritative adjudication.
///
/// Members are append-only. No operation silently replaces a competing
/// member based on insertion time or identifier.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct ConflictSet {
    conflict_set_id: ConflictSetId,
    scope: ScopeRef,
    status: ConflictSetStatus,
    members: Vec<ConflictMember>,
    adjudications: Vec<ConflictAdjudication>,
    created_at: TimeValue,
    closed_at: Option<TimeValue>,
}

#[derive(Deserialize)]
struct ConflictSetRaw {
    conflict_set_id: ConflictSetId,
    scope: ScopeRef,
    status: ConflictSetStatus,
    members: Vec<ConflictMember>,
    adjudications: Vec<ConflictAdjudication>,
    created_at: TimeValue,
    closed_at: Option<TimeValue>,
}

impl<'de> serde::Deserialize<'de> for ConflictSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = ConflictSetRaw::deserialize(deserializer)?;

        let value = Self {
            conflict_set_id: raw.conflict_set_id,
            scope: raw.scope,
            status: raw.status,
            members: raw.members,
            adjudications: raw.adjudications,
            created_at: raw.created_at,
            closed_at: raw.closed_at,
        };

        value
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("{err:?}")))?;
        Ok(value)
    }
}

impl ConflictSet {
    pub fn new(
        conflict_set_id: ConflictSetId,
        scope: ScopeRef,
        created_at: TimeValue,
    ) -> Result<Self, DomainError> {
        conflict_set_id.validate()?;
        scope.validate()?;
        validate_time_value(&created_at)?;

        Ok(Self {
            conflict_set_id,
            scope,
            status: ConflictSetStatus::Open,
            members: Vec::new(),
            adjudications: Vec::new(),
            created_at,
            closed_at: None,
        })
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        self.conflict_set_id.validate()?;
        self.scope.validate()?;
        validate_time_value(&self.created_at)?;

        for (index, member) in self.members.iter().enumerate() {
            member.validate()?;

            if member.scope != self.scope {
                return Err(DomainError::CrossScopeReference);
            }

            let member_identity = (
                member.fact_revision_ref.as_ref(),
                member.claim_revision_ref.as_ref(),
            );

            if self.members[..index].iter().any(|previous| {
                (
                    previous.fact_revision_ref.as_ref(),
                    previous.claim_revision_ref.as_ref(),
                ) == member_identity
            }) {
                return Err(DomainError::InvalidMergeState);
            }
        }

        for adjudication in &self.adjudications {
            adjudication.validate()?;

            if adjudication.scope != self.scope {
                return Err(DomainError::CrossScopeReference);
            }

            if let Some(winner) = &adjudication.winning_revision {
                if !self
                    .members
                    .iter()
                    .any(|member| member.fact_revision_ref.as_ref() == Some(winner))
                {
                    return Err(DomainError::InvalidParent);
                }
            }
        }

        match &self.status {
            ConflictSetStatus::Open => {
                if self.closed_at.is_some() {
                    return Err(DomainError::InvalidMergeState);
                }
            }
            ConflictSetStatus::Adjudicated => {
                if self.members.is_empty() {
                    return Err(DomainError::MissingFactEvidence);
                }

                if self.adjudications.is_empty() || self.closed_at.is_some() {
                    return Err(DomainError::InvalidMergeState);
                }
            }
            ConflictSetStatus::Closed => {
                if self.members.is_empty() {
                    return Err(DomainError::MissingFactEvidence);
                }

                if self.adjudications.is_empty() || self.closed_at.is_none() {
                    return Err(DomainError::InvalidMergeState);
                }
            }
        }

        if let Some(closed_at) = &self.closed_at {
            validate_time_value(closed_at)?;
        }

        Ok(())
    }

    /// Appends a competing member without removing or replacing existing
    /// members.
    ///
    /// Only Open conflict sets accept new members.
    pub fn add_member(&mut self, member: ConflictMember) -> Result<(), DomainError> {
        self.validate()?;
        self.ensure_open()?;

        member.validate()?;

        if member.scope != self.scope {
            return Err(DomainError::CrossScopeReference);
        }

        let member_identity = (
            member.fact_revision_ref.as_ref(),
            member.claim_revision_ref.as_ref(),
        );

        if self.members.iter().any(|existing| {
            (
                existing.fact_revision_ref.as_ref(),
                existing.claim_revision_ref.as_ref(),
            ) == member_identity
        }) {
            return Err(DomainError::InvalidParent);
        }

        self.members.push(member);

        Ok(())
    }

    /// Executes one authoritative adjudication.
    ///
    /// A winner, when supplied, must identify a FactRevision already
    /// retained as a member of this conflict set.
    pub fn adjudicate(&mut self, adjudication: ConflictAdjudication) -> Result<(), DomainError> {
        self.validate()?;
        self.ensure_open()?;

        if self.members.is_empty() {
            return Err(DomainError::MissingFactEvidence);
        }

        adjudication.validate()?;

        if adjudication.scope != self.scope {
            return Err(DomainError::CrossScopeReference);
        }

        if let Some(winner) = &adjudication.winning_revision {
            if !self
                .members
                .iter()
                .any(|member| member.fact_revision_ref.as_ref() == Some(winner))
            {
                return Err(DomainError::InvalidParent);
            }
        }

        self.adjudications.push(adjudication);
        self.status = ConflictSetStatus::Adjudicated;

        Ok(())
    }

    /// Reopens an `Adjudicated` conflict set for multi-round AGM belief
    /// revision when new competing evidence arrives.
    ///
    /// Closed conflict sets cannot be reopened.
    pub fn reopen(&mut self) -> Result<(), DomainError> {
        self.validate()?;
        if self.status != ConflictSetStatus::Adjudicated {
            return Err(DomainError::InvalidMergeState);
        }
        self.status = ConflictSetStatus::Open;
        Ok(())
    }

    /// Closes an already adjudicated conflict set.
    ///
    /// Closing an Open set is prohibited: the domain requires an explicit
    /// adjudication before the lifecycle can terminate.
    pub fn close(&mut self, closed_at: TimeValue) -> Result<(), DomainError> {
        self.validate()?;

        if self.status != ConflictSetStatus::Adjudicated {
            return Err(DomainError::InvalidMergeState);
        }

        validate_time_value(&closed_at)?;

        self.closed_at = Some(closed_at);
        self.status = ConflictSetStatus::Closed;

        Ok(())
    }

    pub fn conflict_set_id(&self) -> &ConflictSetId {
        &self.conflict_set_id
    }

    pub fn status(&self) -> &ConflictSetStatus {
        &self.status
    }

    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }

    pub fn created_at(&self) -> &TimeValue {
        &self.created_at
    }

    pub fn closed_at(&self) -> Option<&TimeValue> {
        self.closed_at.as_ref()
    }

    pub fn members(&self) -> &[ConflictMember] {
        &self.members
    }

    pub fn adjudications(&self) -> &[ConflictAdjudication] {
        &self.adjudications
    }

    pub fn ensure_open(&self) -> Result<(), DomainError> {
        if self.status != ConflictSetStatus::Open {
            return Err(DomainError::InvalidMergeState);
        }

        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.status == ConflictSetStatus::Closed
    }
}

/// In-memory registry for conflict sets.
///
/// This registry is a domain aggregate helper, not a persistence layer.
/// It guarantees uniqueness of registered ConflictSet IDs and delegates
/// lifecycle validation to the aggregate.
#[derive(Clone, Debug, Default)]
pub struct ConflictSetRegistry {
    conflict_sets: BTreeMap<ConflictSetId, ConflictSet>,
}

impl ConflictSetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(
        &mut self,
        conflict_set_id: ConflictSetId,
        scope: ScopeRef,
        created_at: TimeValue,
    ) -> Result<(), DomainError> {
        conflict_set_id.validate()?;

        if self.conflict_sets.contains_key(&conflict_set_id) {
            return Err(DomainError::InvalidParent);
        }

        let conflict_set = ConflictSet::new(conflict_set_id.clone(), scope, created_at)?;

        self.conflict_sets.insert(conflict_set_id, conflict_set);

        Ok(())
    }

    pub fn get(&self, id: &ConflictSetId) -> Option<&ConflictSet> {
        self.conflict_sets.get(id)
    }

    pub fn get_mut(&mut self, id: &ConflictSetId) -> Option<&mut ConflictSet> {
        self.conflict_sets.get_mut(id)
    }

    pub fn add_member(
        &mut self,
        id: &ConflictSetId,
        member: ConflictMember,
    ) -> Result<(), DomainError> {
        self.conflict_sets
            .get_mut(id)
            .ok_or(DomainError::InvalidParent)?
            .add_member(member)
    }

    pub fn adjudicate(
        &mut self,
        id: &ConflictSetId,
        adjudication: ConflictAdjudication,
    ) -> Result<(), DomainError> {
        self.conflict_sets
            .get_mut(id)
            .ok_or(DomainError::InvalidParent)?
            .adjudicate(adjudication)
    }

    pub fn close(&mut self, id: &ConflictSetId, closed_at: TimeValue) -> Result<(), DomainError> {
        self.conflict_sets
            .get_mut(id)
            .ok_or(DomainError::InvalidParent)?
            .close(closed_at)
    }

    pub fn len(&self) -> usize {
        self.conflict_sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conflict_sets.is_empty()
    }
}

/// A typed cross-object supersession relation.
///
/// This relation is distinct from MemoryLifecycle::Superseded:
/// it explicitly connects two FactRevision identities and records the
/// scope, temporal qualification, adjudicator, rationale, evidence and
/// Canonical Commit identity of the replacement decision.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct TypedSupersedes {
    supersedes_id: SupersedesId,
    predecessor: FactRevisionRef,
    successor: FactRevisionRef,
    scope: ScopeRef,
    valid_time: Option<TemporalRef>,
    adjudicator: ActorRef,
    rationale: String,
    canonical_commit_id: OpaqueId,
    evidence_refs: Vec<EvidenceRef>,
}

#[derive(Deserialize)]
struct TypedSupersedesRaw {
    supersedes_id: SupersedesId,
    predecessor: FactRevisionRef,
    successor: FactRevisionRef,
    scope: ScopeRef,
    valid_time: Option<TemporalRef>,
    adjudicator: ActorRef,
    rationale: String,
    canonical_commit_id: OpaqueId,
    evidence_refs: Vec<EvidenceRef>,
}

impl<'de> serde::Deserialize<'de> for TypedSupersedes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = TypedSupersedesRaw::deserialize(deserializer)?;

        let value = Self {
            supersedes_id: raw.supersedes_id,
            predecessor: raw.predecessor,
            successor: raw.successor,
            scope: raw.scope,
            valid_time: raw.valid_time,
            adjudicator: raw.adjudicator,
            rationale: raw.rationale,
            canonical_commit_id: raw.canonical_commit_id,
            evidence_refs: raw.evidence_refs,
        };

        value
            .validate()
            .map_err(|err| serde::de::Error::custom(format!("{err:?}")))?;
        Ok(value)
    }
}

impl TypedSupersedes {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        supersedes_id: SupersedesId,
        predecessor: FactRevisionRef,
        successor: FactRevisionRef,
        scope: ScopeRef,
        valid_time: Option<TemporalRef>,
        adjudicator: ActorRef,
        rationale: String,
        canonical_commit_id: OpaqueId,
        evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, DomainError> {
        let value = Self {
            supersedes_id,
            predecessor,
            successor,
            scope,
            valid_time,
            adjudicator,
            rationale,
            canonical_commit_id,
            evidence_refs,
        };

        value.validate()?;

        Ok(value)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        self.supersedes_id.validate()?;
        self.predecessor.validate()?;
        self.successor.validate()?;

        if self.predecessor == self.successor {
            return Err(DomainError::InvalidParent);
        }

        self.scope.validate()?;
        self.adjudicator.validate()?;

        validate_text(&self.rationale, "rationale")?;
        validate_id(&self.canonical_commit_id)?;
        validate_evidence_refs(&self.evidence_refs)?;

        if let Some(valid_time) = &self.valid_time {
            validate_temporal_ref(valid_time)?;
        }

        Ok(())
    }

    pub fn supersedes_id(&self) -> &SupersedesId {
        &self.supersedes_id
    }

    pub fn predecessor(&self) -> &FactRevisionRef {
        &self.predecessor
    }

    pub fn successor(&self) -> &FactRevisionRef {
        &self.successor
    }

    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }

    pub fn valid_time(&self) -> Option<&TemporalRef> {
        self.valid_time.as_ref()
    }

    pub fn adjudicator(&self) -> &ActorRef {
        &self.adjudicator
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    pub fn canonical_commit_id(&self) -> &OpaqueId {
        &self.canonical_commit_id
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
}

/// Deterministic multi-hop cycle-checked graph of [`TypedSupersedes`] relations.
///
/// Rejects any `TypedSupersedes` edge that would form a direct or multi-hop
/// cycle (`A -> B -> C -> A`) using an explicit-stack iterative reachability
/// check (zero recursion).
#[derive(Clone, Debug, Default)]
pub struct TypedSupersedesGraph {
    edges_by_predecessor: BTreeMap<FactRevisionRef, BTreeSet<FactRevisionRef>>,
    relations: BTreeMap<SupersedesId, TypedSupersedes>,
}

impl TypedSupersedesGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, relation: TypedSupersedes) -> Result<(), DomainError> {
        relation.validate()?;

        if self.relations.contains_key(relation.supersedes_id()) {
            return Err(DomainError::InvalidParent);
        }

        if self.can_reach(relation.successor(), relation.predecessor()) {
            return Err(DomainError::CycleDetected);
        }

        self.edges_by_predecessor
            .entry(relation.predecessor().clone())
            .or_default()
            .insert(relation.successor().clone());
        self.relations
            .insert(relation.supersedes_id().clone(), relation);
        Ok(())
    }

    fn can_reach(&self, start: &FactRevisionRef, target: &FactRevisionRef) -> bool {
        let mut visited: BTreeSet<&FactRevisionRef> = BTreeSet::new();
        let mut stack: Vec<&FactRevisionRef> = vec![start];

        while let Some(current) = stack.pop() {
            if current == target {
                return true;
            }
            if !visited.insert(current) {
                continue;
            }
            if let Some(nexts) = self.edges_by_predecessor.get(current) {
                for next in nexts {
                    stack.push(next);
                }
            }
        }
        false
    }

    pub fn len(&self) -> usize {
        self.relations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relations.is_empty()
    }
}
