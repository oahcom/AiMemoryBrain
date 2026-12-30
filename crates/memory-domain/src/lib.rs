//! Phase 1 canonical memory domain types.
//! 领域层保持纯 Rust、无存储/网络/LLM 依赖。

use std::collections::BTreeMap;

mod claim_identity;
mod claim_revision_registry;
pub use claim_identity::*;
pub use claim_revision_registry::*;

mod canonical_commit;
pub use canonical_commit::*;

mod domain_value_objects;
pub use domain_value_objects::*;

mod authorization;
pub use authorization::*;

mod relation_registry;
pub use relation_registry::*;

mod provenance_graph;
pub use provenance_graph::*;

mod trust;
pub use trust::*;

pub mod conversation;

/// Maximum UTF-8 byte length permitted for [`OpaqueId`] and derived identifiers.
pub const MAX_IDENTIFIER_BYTES: usize = 256;

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) fn validate_identifier_str(value: &str) -> Result<(), DomainError> {
    if value.is_empty() || value.trim().is_empty() {
        return Err(DomainError::EmptyId);
    }
    if value.len() > MAX_IDENTIFIER_BYTES
        || value.trim() != value
        || value
            .chars()
            .any(|c| c.is_ascii_control() || is_bidi_control(c))
    {
        return Err(DomainError::InvalidIdentifier);
    }
    Ok(())
}

#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct OpaqueId(String);

impl OpaqueId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        validate_identifier_str(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for OpaqueId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<OpaqueId> for String {
    fn from(value: OpaqueId) -> Self {
        value.0
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum DomainError {
    EmptyId,
    InvalidIdentifier,
    EmptyRequiredField(&'static str),
    InvalidVersionNumber,
    InvalidParent,
    StaleVersion,
    CrossScopeReference,
    MissingOutcomeEvidence,
    ConflictingIdempotencyPayload,
    MissingClaimRevision,
    MissingFactEvidence,
    MissingFactProvenance,
    MissingAuthorizationDecision,
    MissingRevisionReason,
    MissingIdentityLineage,
    /// §3.6: a derived record must name its lineage or say why it cannot.
    /// A cross-field invariant, not a missing required field — the parent list
    /// is legitimately allowed to be empty when a reason is given.
    IncompleteProvenanceLineage,
    InvalidRelationEndpoint,
    UnregisteredRelationType,
    DuplicateRelationType,
    InvalidMergeState,
    DuplicateClaimRevisionRef,
    UnknownClaimRevision,
    InvalidCanonicalCommitField(&'static str),
    /// OWNER_RULING_20261201 ruling 3: a retracted revision cannot be revived by
    /// rewriting its status. Reinstatement is an appended successor revision.
    ReinstatementRequiresAppend,
    /// OWNER_RULING_20261201 ruling 3: the appended reinstatement must carry at
    /// least one provenance reference its retracted predecessor does not have.
    ReinstatementRequiresNewProvenance,
    /// 6x6 lifecycle state machine violation (e.g., Forgotten -> Active).
    IllegalLifecycleTransition {
        from: MemoryLifecycle,
        to: MemoryLifecycle,
    },
    /// Provenance node is not registered in the provenance graph.
    UnknownProvenance,
    /// Provenance graph exceeded configured node, edge, or depth bounds.
    GraphLimitExceeded,
    /// Claim revision changed substantive proposition identity and cannot share a ClaimRef.
    ClaimIdentityMismatch,
    /// Directed relation or supersession graph contains a cycle.
    CycleDetected,
    /// Confidence basis-points value exceeded `0..=10_000`.
    InvalidConfidenceBound,
}

impl std::fmt::Display for DomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DomainError {}

/// Issuer identity shared by D and I. Validated by the `OpaqueId` convention,
/// not by an allowlist: whether an issuer is trusted is decided when a record
/// is validated (`D-OWNER-DECISION-CANONICAL-COMMIT-001` §4.2,
/// `I-OWNER-DECISION-AUTHORIZATION-DECISION-001` §2.2 requires one shared type).
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct IssuerId(OpaqueId);

impl IssuerId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self(OpaqueId::new(value)?))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for IssuerId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<IssuerId> for String {
    fn from(value: IssuerId) -> Self {
        value.0.into()
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "ScopeRefWire")]
pub struct ScopeRef {
    pub scope_id: OpaqueId,
    pub scope_kind: ScopeKind,
    pub namespace_key: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeRefWire {
    scope_id: OpaqueId,
    scope_kind: ScopeKind,
    namespace_key: String,
}

impl TryFrom<ScopeRefWire> for ScopeRef {
    type Error = DomainError;
    fn try_from(wire: ScopeRefWire) -> Result<Self, Self::Error> {
        Self::new(wire.scope_id, wire.scope_kind, wire.namespace_key)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum ScopeKind {
    User,
    Project,
    Agent,
    AgentInstance,
    Task,
    Session,
    Environment,
    System,
}

impl ScopeRef {
    pub fn new(
        scope_id: OpaqueId,
        scope_kind: ScopeKind,
        namespace_key: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let scope = Self {
            scope_id,
            scope_kind,
            namespace_key: namespace_key.into(),
        };
        scope.validate()?;
        Ok(scope)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        validate_identifier_str(self.scope_id.as_str())?;
        if self.namespace_key.trim().is_empty() {
            return Err(DomainError::EmptyRequiredField("namespace_key"));
        }
        if self.namespace_key.len() > MAX_IDENTIFIER_BYTES
            || self.namespace_key.trim() != self.namespace_key
            || self
                .namespace_key
                .chars()
                .any(|c| c.is_ascii_control() || is_bidi_control(c))
        {
            return Err(DomainError::InvalidIdentifier);
        }
        Ok(())
    }
}

impl Event {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.event_kind.is_empty() {
            return Err(DomainError::EmptyRequiredField("event_kind"));
        }
        if self.payload_ref.is_empty() {
            return Err(DomainError::EmptyRequiredField("payload_ref"));
        }
        if self.classification.is_empty() {
            return Err(DomainError::EmptyRequiredField("classification"));
        }
        if self.schema_version.is_empty() {
            return Err(DomainError::EmptyRequiredField("schema_version"));
        }
        if self.retention_class.is_empty() {
            return Err(DomainError::EmptyRequiredField("retention_class"));
        }
        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs"));
        }
        self.scope_refs.iter().try_for_each(ScopeRef::validate)
    }
}

impl Claim {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.predicate.is_empty() {
            return Err(DomainError::EmptyRequiredField("predicate"));
        }
        if self.object_value.is_empty() {
            return Err(DomainError::EmptyRequiredField("object_value"));
        }
        if self.polarity.is_empty() {
            return Err(DomainError::EmptyRequiredField("polarity"));
        }
        if self.asserted_at.is_empty() {
            return Err(DomainError::EmptyRequiredField("asserted_at"));
        }
        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs"));
        }
        self.scope_refs.iter().try_for_each(ScopeRef::validate)
    }
}

impl Memory {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.memory_kind.is_empty() {
            return Err(DomainError::EmptyRequiredField("memory_kind"));
        }
        if self.retention_class.is_empty() {
            return Err(DomainError::EmptyRequiredField("retention_class"));
        }
        if self.sensitivity.is_empty() {
            return Err(DomainError::EmptyRequiredField("sensitivity"));
        }
        if self.created_at.is_empty() {
            return Err(DomainError::EmptyRequiredField("created_at"));
        }
        if self.updated_at.is_empty() {
            return Err(DomainError::EmptyRequiredField("updated_at"));
        }
        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs"));
        }
        self.scope_refs.iter().try_for_each(ScopeRef::validate)
    }
}

impl MemoryVersion {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.version_number == 0 {
            return Err(DomainError::InvalidVersionNumber);
        }
        if self.created_at.is_empty() {
            return Err(DomainError::EmptyRequiredField("created_at"));
        }
        if self.author_kind.is_empty() {
            return Err(DomainError::EmptyRequiredField("author_kind"));
        }
        if self.change_reason.is_empty() {
            return Err(DomainError::EmptyRequiredField("change_reason"));
        }
        if self.content_digest.is_empty() {
            return Err(DomainError::EmptyRequiredField("content_digest"));
        }
        if self.schema_version.is_empty() {
            return Err(DomainError::EmptyRequiredField("schema_version"));
        }
        self.claims.iter().try_for_each(Claim::validate)?;
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "ActorRefWire")]
pub struct ActorRef {
    pub actor_id: OpaqueId,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorRefWire {
    actor_id: OpaqueId,
}

impl TryFrom<ActorRefWire> for ActorRef {
    type Error = DomainError;
    fn try_from(wire: ActorRefWire) -> Result<Self, Self::Error> {
        let actor = Self {
            actor_id: wire.actor_id,
        };
        actor.validate()?;
        Ok(actor)
    }
}

impl ActorRef {
    pub fn new(actor_id: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            actor_id: OpaqueId::new(actor_id)?,
        })
    }

    /// The field stays public for existing struct-literal callers, so serde can
    /// still carry an empty id here: re-check before trusting an actor.
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_identifier_str(self.actor_id.as_str())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum TimeValue {
    Instant(String),
    Interval { start: String, end: String },
    Unknown,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct TemporalRef {
    pub occurred_at: TimeValue,
    pub valid_time: TimeValue,
}

/// Four-endpoint bitemporal bounds: event validity `[valid_from, valid_to)` and
/// system ingestion/recording `[recorded_from, recorded_to)`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "BitemporalBoundsWire")]
pub struct BitemporalBounds {
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub recorded_from: String,
    pub recorded_to: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BitemporalBoundsWire {
    valid_from: String,
    valid_to: Option<String>,
    recorded_from: String,
    recorded_to: Option<String>,
}

impl TryFrom<BitemporalBoundsWire> for BitemporalBounds {
    type Error = DomainError;
    fn try_from(wire: BitemporalBoundsWire) -> Result<Self, Self::Error> {
        let bounds = Self {
            valid_from: wire.valid_from,
            valid_to: wire.valid_to,
            recorded_from: wire.recorded_from,
            recorded_to: wire.recorded_to,
        };
        bounds.validate()?;
        Ok(bounds)
    }
}

impl BitemporalBounds {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_rfc3339_utc(&self.valid_from) {
            return Err(DomainError::InvalidCanonicalCommitField("valid_from"));
        }
        if let Some(end) = &self.valid_to {
            if !is_rfc3339_utc(end) || end.as_str() < self.valid_from.as_str() {
                return Err(DomainError::InvalidCanonicalCommitField("valid_to"));
            }
        }
        if !is_rfc3339_utc(&self.recorded_from) {
            return Err(DomainError::InvalidCanonicalCommitField("recorded_from"));
        }
        if let Some(end) = &self.recorded_to {
            if !is_rfc3339_utc(end) || end.as_str() < self.recorded_from.as_str() {
                return Err(DomainError::InvalidCanonicalCommitField("recorded_to"));
            }
        }
        Ok(())
    }
}

/// Evaluates whether two validated [`BitemporalBounds`] overlap on valid time.
pub fn evaluate_temporal_overlap(
    left: &BitemporalBounds,
    right: &BitemporalBounds,
) -> Result<bool, DomainError> {
    left.validate()?;
    right.validate()?;

    let left_before_right = left
        .valid_to
        .as_deref()
        .is_some_and(|l_end| l_end <= right.valid_from.as_str());
    let right_before_left = right
        .valid_to
        .as_deref()
        .is_some_and(|r_end| r_end <= left.valid_from.as_str());

    Ok(!left_before_right && !right_before_left)
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "EventWire")]
pub struct Event {
    pub event_id: OpaqueId,
    pub event_kind: String,
    pub source_id: OpaqueId,
    pub recorded_at: String,
    pub scope_refs: Vec<ScopeRef>,
    pub occurred_at: Option<TimeValue>,
    pub idempotency_key: Option<String>,
    pub payload_ref: String,
    pub classification: String,
    pub schema_version: String,
    pub retention_class: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EventWire {
    event_id: OpaqueId,
    event_kind: String,
    source_id: OpaqueId,
    recorded_at: String,
    scope_refs: Vec<ScopeRef>,
    occurred_at: Option<TimeValue>,
    idempotency_key: Option<String>,
    payload_ref: String,
    classification: String,
    schema_version: String,
    retention_class: String,
}

impl TryFrom<EventWire> for Event {
    type Error = DomainError;
    fn try_from(w: EventWire) -> Result<Self, Self::Error> {
        let event = Self {
            event_id: w.event_id,
            event_kind: w.event_kind,
            source_id: w.source_id,
            recorded_at: w.recorded_at,
            scope_refs: w.scope_refs,
            occurred_at: w.occurred_at,
            idempotency_key: w.idempotency_key,
            payload_ref: w.payload_ref,
            classification: w.classification,
            schema_version: w.schema_version,
            retention_class: w.retention_class,
        };
        event.validate()?;
        Ok(event)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "ClaimWire")]
pub struct Claim {
    pub claim_id: OpaqueId,
    pub subject_ref: OpaqueId,
    pub predicate: String,
    pub object_value: String,
    pub polarity: String,
    pub epistemic_status: EpistemicStatus,
    pub confidence: Option<String>,
    pub temporal_ref: Option<TemporalRef>,
    pub asserted_at: String,
    pub scope_refs: Vec<ScopeRef>,
    pub qualifiers: Vec<String>,
    pub evidence_refs: Vec<OpaqueId>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimWire {
    claim_id: OpaqueId,
    subject_ref: OpaqueId,
    predicate: String,
    object_value: String,
    polarity: String,
    epistemic_status: EpistemicStatus,
    confidence: Option<String>,
    temporal_ref: Option<TemporalRef>,
    asserted_at: String,
    scope_refs: Vec<ScopeRef>,
    qualifiers: Vec<String>,
    evidence_refs: Vec<OpaqueId>,
}

impl TryFrom<ClaimWire> for Claim {
    type Error = DomainError;
    fn try_from(w: ClaimWire) -> Result<Self, Self::Error> {
        let claim = Self {
            claim_id: w.claim_id,
            subject_ref: w.subject_ref,
            predicate: w.predicate,
            object_value: w.object_value,
            polarity: w.polarity,
            epistemic_status: w.epistemic_status,
            confidence: w.confidence,
            temporal_ref: w.temporal_ref,
            asserted_at: w.asserted_at,
            scope_refs: w.scope_refs,
            qualifiers: w.qualifiers,
            evidence_refs: w.evidence_refs,
        };
        claim.validate()?;
        Ok(claim)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EpistemicStatus {
    Observed,
    Reported,
    Inferred,
    Verified,
    Disputed,
    Retracted,
}

impl EpistemicStatus {
    /// `Retracted` is the only status that records a withdrawal.
    pub fn is_retracted(&self) -> bool {
        matches!(self, Self::Retracted)
    }

    /// Every status other than `Retracted` asserts the claim is still present.
    pub fn is_active(&self) -> bool {
        !self.is_retracted()
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct Entity {
    pub entity_id: OpaqueId,
    pub entity_type: String,
    pub canonical_label: String,
    pub scope_refs: Vec<ScopeRef>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct Relation {
    pub relation_id: OpaqueId,
    pub relation_type: String,
    pub subject_ref: OpaqueId,
    pub object_ref: OpaqueId,
    pub scope_refs: Vec<ScopeRef>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "EvidenceWire")]
pub struct Evidence {
    pub evidence_id: OpaqueId,
    pub source_ref: OpaqueId,
    pub recorded_at: String,
    pub scope_refs: Vec<ScopeRef>,
    #[deprecated(note = "use EvidenceLink to bind role per claim/fact target")]
    pub role: EvidenceRole,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceWire {
    evidence_id: OpaqueId,
    source_ref: OpaqueId,
    recorded_at: String,
    scope_refs: Vec<ScopeRef>,
    role: EvidenceRole,
}

impl TryFrom<EvidenceWire> for Evidence {
    type Error = DomainError;
    #[allow(deprecated)]
    fn try_from(w: EvidenceWire) -> Result<Self, Self::Error> {
        let ev = Self {
            evidence_id: w.evidence_id,
            source_ref: w.source_ref,
            recorded_at: w.recorded_at,
            scope_refs: w.scope_refs,
            role: w.role,
        };
        ev.validate()?;
        Ok(ev)
    }
}

/// Independent relation entity binding one [`EvidenceRef`] to a specific
/// claim or fact target with its own [`EvidenceRole`] and weight.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "EvidenceLinkWire")]
pub struct EvidenceLink {
    pub link_id: OpaqueId,
    pub target_ref: OpaqueId,
    pub evidence_ref: EvidenceRef,
    pub role: EvidenceRole,
    pub weight: ConfidenceBasisPoints,
    pub recorded_at: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceLinkWire {
    link_id: OpaqueId,
    target_ref: OpaqueId,
    evidence_ref: EvidenceRef,
    role: EvidenceRole,
    weight: ConfidenceBasisPoints,
    recorded_at: String,
}

impl TryFrom<EvidenceLinkWire> for EvidenceLink {
    type Error = DomainError;
    fn try_from(w: EvidenceLinkWire) -> Result<Self, Self::Error> {
        let link = Self {
            link_id: w.link_id,
            target_ref: w.target_ref,
            evidence_ref: w.evidence_ref,
            role: w.role,
            weight: w.weight,
            recorded_at: w.recorded_at,
        };
        link.validate()?;
        Ok(link)
    }
}

impl EvidenceLink {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_identifier_str(self.link_id.as_str())?;
        validate_identifier_str(self.target_ref.as_str())?;
        self.evidence_ref.validate()?;
        if !is_rfc3339_utc(&self.recorded_at) {
            return Err(DomainError::InvalidCanonicalCommitField("recorded_at"));
        }
        Ok(())
    }
}

/// Explicit append-only link recording reinstatement of a retracted revision
/// backed by independent new provenance.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReinstatementLink {
    pub retracted_revision_ref: ClaimRevisionRef,
    pub reinstated_revision_ref: ClaimRevisionRef,
    pub independent_provenance_ref: ProvenanceRef,
    pub recorded_at: String,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EvidenceRole {
    Supports,
    Refutes,
    Qualifies,
    ContextOnly,
}

impl Evidence {
    /// Constructs an [`Evidence`] record without touching the deprecated
    /// `role` field directly. Bind per-target roles via [`EvidenceLink`].
    #[allow(deprecated)]
    pub fn new(
        evidence_id: OpaqueId,
        source_ref: OpaqueId,
        recorded_at: impl Into<String>,
        scope_refs: Vec<ScopeRef>,
    ) -> Self {
        Self {
            evidence_id,
            source_ref,
            recorded_at: recorded_at.into(),
            scope_refs,
            role: EvidenceRole::Supports,
        }
    }

    /// Constructs an [`Evidence`] record with an explicit legacy
    /// [`EvidenceRole`] for backwards-compatible callers and identity tests.
    #[allow(deprecated)]
    pub fn with_legacy_role(
        evidence_id: OpaqueId,
        source_ref: OpaqueId,
        recorded_at: impl Into<String>,
        scope_refs: Vec<ScopeRef>,
        role: EvidenceRole,
    ) -> Self {
        Self {
            evidence_id,
            source_ref,
            recorded_at: recorded_at.into(),
            scope_refs,
            role,
        }
    }

    /// Returns the legacy [`EvidenceRole`] carried on this record.
    #[allow(deprecated)]
    pub fn legacy_role(&self) -> EvidenceRole {
        self.role.clone()
    }

    /// §3.5 / §8: every Evidence has one stable identity, one typed source
    /// reference, at least one ScopeRef and a recorded-at value.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.evidence_id.as_str().is_empty() {
            return Err(DomainError::EmptyId);
        }
        if self.source_ref.as_str().is_empty() {
            return Err(DomainError::EmptyId);
        }
        if self.recorded_at.trim().is_empty() {
            return Err(DomainError::EmptyRequiredField("recorded_at"));
        }
        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs"));
        }
        self.scope_refs.iter().try_for_each(ScopeRef::validate)
    }

    /// The domain enforcement point for the Evidence/extension pair.
    ///
    /// The two records model one identity in two halves, so a pair whose
    /// identities disagree would let one object claim to be two Evidence
    /// records. `InvalidParent` is reused rather than adding a variant that
    /// only this check would ever construct.
    pub fn validate_against(&self, extension: &EvidenceExtension) -> Result<(), DomainError> {
        self.validate()?;
        extension.validate()?;
        if self.evidence_id.as_str() != extension.evidence_ref.as_str() {
            return Err(DomainError::InvalidParent);
        }
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "ProvenanceWire")]
pub struct Provenance {
    pub provenance_id: OpaqueId,
    pub source_refs: Vec<OpaqueId>,
    pub derivation_kind: String,
    pub actor_ref: ActorRef,
    pub created_at: String,
    pub source_version_refs: Vec<OpaqueId>,
    pub parent_provenance_refs: Vec<ProvenanceRef>,
    pub unavailable_reason: Option<String>,
    pub method_version: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceWire {
    provenance_id: OpaqueId,
    source_refs: Vec<OpaqueId>,
    derivation_kind: String,
    actor_ref: ActorRef,
    created_at: String,
    source_version_refs: Vec<OpaqueId>,
    parent_provenance_refs: Vec<ProvenanceRef>,
    unavailable_reason: Option<String>,
    method_version: Option<String>,
}

impl TryFrom<ProvenanceWire> for Provenance {
    type Error = DomainError;
    fn try_from(w: ProvenanceWire) -> Result<Self, Self::Error> {
        let prov = Self {
            provenance_id: w.provenance_id,
            source_refs: w.source_refs,
            derivation_kind: w.derivation_kind,
            actor_ref: w.actor_ref,
            created_at: w.created_at,
            source_version_refs: w.source_version_refs,
            parent_provenance_refs: w.parent_provenance_refs,
            unavailable_reason: w.unavailable_reason,
            method_version: w.method_version,
        };
        prov.validate()?;
        Ok(prov)
    }
}

impl Provenance {
    /// A derived record must either name its lineage or say why it cannot.
    ///
    /// `source_version_refs` is positional over `source_refs`: when present it
    /// must be complete, because a partial list cannot identify "the exact
    /// version of each versioned source" (phase-2-domain-extension.md §3.6).
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.provenance_id.as_str().is_empty() {
            return Err(DomainError::EmptyId);
        }
        for (field, value) in [
            ("derivation_kind", &self.derivation_kind),
            ("created_at", &self.created_at),
        ] {
            if value.is_empty() {
                return Err(DomainError::EmptyRequiredField(field));
            }
        }
        if self.source_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("source_refs"));
        }
        // An explicitly supplied reason must contain meaningful text.
        if self
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| reason.trim().is_empty())
        {
            return Err(DomainError::EmptyRequiredField("unavailable_reason"));
        }
        // Either lineage or an explicit explanation of its absence is mandatory.
        if self.parent_provenance_refs.is_empty() && self.unavailable_reason.is_none() {
            return Err(DomainError::IncompleteProvenanceLineage);
        }
        if !self.source_version_refs.is_empty()
            && self.source_version_refs.len() != self.source_refs.len()
        {
            return Err(DomainError::InvalidVersionNumber);
        }
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct MemorySource {
    pub memory_source_id: OpaqueId,
    pub source_ref: OpaqueId,
    pub source_role: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "MemoryVersionWire")]
pub struct MemoryVersion {
    pub memory_version_id: OpaqueId,
    pub memory_id: OpaqueId,
    pub version_number: u64,
    pub parent_version_id: Option<OpaqueId>,
    pub created_at: String,
    pub author_kind: String,
    pub change_reason: String,
    pub claims: Vec<Claim>,
    pub entity_refs: Vec<OpaqueId>,
    pub relation_refs: Vec<OpaqueId>,
    pub source_refs: Vec<OpaqueId>,
    pub provenance_refs: Vec<OpaqueId>,
    pub content_digest: String,
    pub schema_version: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryVersionWire {
    memory_version_id: OpaqueId,
    memory_id: OpaqueId,
    version_number: u64,
    parent_version_id: Option<OpaqueId>,
    created_at: String,
    author_kind: String,
    change_reason: String,
    claims: Vec<Claim>,
    entity_refs: Vec<OpaqueId>,
    relation_refs: Vec<OpaqueId>,
    source_refs: Vec<OpaqueId>,
    provenance_refs: Vec<OpaqueId>,
    content_digest: String,
    schema_version: String,
}

impl TryFrom<MemoryVersionWire> for MemoryVersion {
    type Error = DomainError;
    fn try_from(w: MemoryVersionWire) -> Result<Self, Self::Error> {
        let version = Self {
            memory_version_id: w.memory_version_id,
            memory_id: w.memory_id,
            version_number: w.version_number,
            parent_version_id: w.parent_version_id,
            created_at: w.created_at,
            author_kind: w.author_kind,
            change_reason: w.change_reason,
            claims: w.claims,
            entity_refs: w.entity_refs,
            relation_refs: w.relation_refs,
            source_refs: w.source_refs,
            provenance_refs: w.provenance_refs,
            content_digest: w.content_digest,
            schema_version: w.schema_version,
        };
        version.validate()?;
        Ok(version)
    }
}

impl MemoryVersion {
    pub fn validate_successor(&self, current: &MemoryVersion) -> Result<(), DomainError> {
        if self.memory_id != current.memory_id {
            return Err(DomainError::InvalidParent);
        }
        let expected_version = current
            .version_number
            .checked_add(1)
            .ok_or(DomainError::InvalidVersionNumber)?;
        if self.version_number != expected_version {
            return Err(DomainError::InvalidVersionNumber);
        }
        if self.parent_version_id.as_ref() != Some(&current.memory_version_id) {
            return Err(DomainError::InvalidParent);
        }
        Ok(())
    }
}

/// Canonical memory aggregate.
///
/// `lifecycle_state` is private so external callers cannot directly rewrite
/// `MemoryLifecycle::Forgotten` back to `Active`. Transitions must go through
/// [`Memory::transition_lifecycle`].
///
/// ```compile_fail
/// use memory_domain::{Memory, MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
/// let scope = ScopeRef {
///     scope_id: OpaqueId::new("s").unwrap(),
///     scope_kind: ScopeKind::User,
///     namespace_key: "user:s".into(),
/// };
/// let mut m = Memory::new(
///     OpaqueId::new("m").unwrap(),
///     "semantic".into(),
///     vec![scope],
///     None,
///     MemoryLifecycle::Forgotten,
///     "standard".into(),
///     "low".into(),
///     "2026-01-01T00:00:00Z".into(),
///     "2026-01-01T00:00:00Z".into(),
/// ).unwrap();
/// m.lifecycle_state = MemoryLifecycle::Active;
/// ```
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "MemoryWire")]
pub struct Memory {
    pub memory_id: OpaqueId,
    pub memory_kind: String,
    pub scope_refs: Vec<ScopeRef>,
    pub current_version_id: Option<OpaqueId>,
    lifecycle_state: MemoryLifecycle,
    pub retention_class: String,
    pub sensitivity: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryWire {
    memory_id: OpaqueId,
    memory_kind: String,
    scope_refs: Vec<ScopeRef>,
    current_version_id: Option<OpaqueId>,
    lifecycle_state: MemoryLifecycle,
    retention_class: String,
    sensitivity: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<MemoryWire> for Memory {
    type Error = DomainError;
    fn try_from(w: MemoryWire) -> Result<Self, Self::Error> {
        Self::new(
            w.memory_id,
            w.memory_kind,
            w.scope_refs,
            w.current_version_id,
            w.lifecycle_state,
            w.retention_class,
            w.sensitivity,
            w.created_at,
            w.updated_at,
        )
    }
}

impl Memory {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        memory_id: OpaqueId,
        memory_kind: String,
        scope_refs: Vec<ScopeRef>,
        current_version_id: Option<OpaqueId>,
        lifecycle_state: MemoryLifecycle,
        retention_class: String,
        sensitivity: String,
        created_at: String,
        updated_at: String,
    ) -> Result<Self, DomainError> {
        let memory = Self {
            memory_id,
            memory_kind,
            scope_refs,
            current_version_id,
            lifecycle_state,
            retention_class,
            sensitivity,
            created_at,
            updated_at,
        };
        memory.validate()?;
        Ok(memory)
    }

    /// Constructs a `Memory` without running field validation (used only for
    /// constructing negative-test fixtures in tests or storage adapters that
    /// explicitly call `validate()` afterward).
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_unchecked(
        memory_id: OpaqueId,
        memory_kind: String,
        scope_refs: Vec<ScopeRef>,
        current_version_id: Option<OpaqueId>,
        lifecycle_state: MemoryLifecycle,
        retention_class: String,
        sensitivity: String,
        created_at: String,
        updated_at: String,
    ) -> Self {
        Self {
            memory_id,
            memory_kind,
            scope_refs,
            current_version_id,
            lifecycle_state,
            retention_class,
            sensitivity,
            created_at,
            updated_at,
        }
    }

    pub const fn lifecycle_state(&self) -> MemoryLifecycle {
        self.lifecycle_state
    }

    /// Advances the memory lifecycle according to the 6x6 transition matrix.
    ///
    /// `Forgotten` is an irreversible absorbing state: any transition out of
    /// `Forgotten` returns `Err(DomainError::IllegalLifecycleTransition)`.
    pub fn transition_lifecycle(&mut self, next: MemoryLifecycle) -> Result<(), DomainError> {
        if !self.lifecycle_state.can_transition_to(next) {
            return Err(DomainError::IllegalLifecycleTransition {
                from: self.lifecycle_state,
                to: next,
            });
        }
        self.lifecycle_state = next;
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum MemoryLifecycle {
    Candidate,
    Consolidated,
    Active,
    Superseded,
    Archived,
    Forgotten,
}

impl MemoryLifecycle {
    /// 6x6 canonical lifecycle state-machine transition matrix.
    ///
    /// `Forgotten` is an irreversible absorbing state (Invariant I-06).
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            // Reflexive transitions are idempotent no-ops.
            (Self::Candidate, Self::Candidate)
            | (Self::Consolidated, Self::Consolidated)
            | (Self::Active, Self::Active)
            | (Self::Superseded, Self::Superseded)
            | (Self::Archived, Self::Archived)
            | (Self::Forgotten, Self::Forgotten) => true,
            // Candidate transitions
            (
                Self::Candidate,
                Self::Consolidated | Self::Active | Self::Archived | Self::Forgotten,
            ) => true,
            // Consolidated transitions
            (
                Self::Consolidated,
                Self::Active | Self::Superseded | Self::Archived | Self::Forgotten,
            ) => true,
            // Active transitions
            (Self::Active, Self::Superseded | Self::Archived | Self::Forgotten) => true,
            // Superseded transitions
            (Self::Superseded, Self::Archived | Self::Forgotten) => true,
            // Archived transitions (re-activation or irreversible forget)
            (Self::Archived, Self::Active | Self::Forgotten) => true,
            // Forgotten is strictly absorbing; all other edges are forbidden.
            _ => false,
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct ContextEntry {
    pub entry_id: OpaqueId,
    pub context_id: OpaqueId,
    pub memory_version_id: OpaqueId,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct MemoryContext {
    pub context_id: OpaqueId,
    pub scope_refs: Vec<ScopeRef>,
    pub context_version: u64,
    pub entries: Vec<ContextEntry>,
}

impl MemoryContext {
    pub fn remove_entry(&mut self, entry_id: &OpaqueId) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| &entry.entry_id != entry_id);
        before != self.entries.len()
    }
}

pub fn scopes_intersect(left: &[ScopeRef], right: &[ScopeRef]) -> bool {
    left.iter().any(|l| right.iter().any(|r| l == r))
}

/// Returns true only when every required ScopeRef is present by full canonical identity.
pub fn scope_set_contains_all(container: &[ScopeRef], required: &[ScopeRef]) -> bool {
    required
        .iter()
        .all(|item| container.iter().any(|candidate| candidate == item))
}

pub fn validate_cross_scope_reference(
    source_scopes: &[ScopeRef],
    target_scopes: &[ScopeRef],
    explicitly_shared: bool,
) -> Result<(), DomainError> {
    if explicitly_shared || scopes_intersect(source_scopes, target_scopes) {
        Ok(())
    } else {
        Err(DomainError::CrossScopeReference)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyRecord {
    pub key: String,
    pub payload_digest: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
pub struct IdempotencyIndex {
    records: BTreeMap<String, String>,
}

impl IdempotencyIndex {
    pub fn accept(&mut self, key: &str, payload_digest: &str) -> Result<bool, DomainError> {
        match self.records.get(key) {
            None => {
                self.records
                    .insert(key.to_owned(), payload_digest.to_owned());
                Ok(true)
            }
            Some(existing) if existing == payload_digest => Ok(false),
            Some(_) => Err(DomainError::ConflictingIdempotencyPayload),
        }
    }
}

pub fn validate_outcome_claim(
    classification: &str,
    evidence_refs: &[OpaqueId],
) -> Result<(), DomainError> {
    let normalized = classification.trim().to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "planned" | "predicted" | "attempted" | "intent" | "pending_action"
    ) && evidence_refs.is_empty()
    {
        return Err(DomainError::MissingOutcomeEvidence);
    }
    Ok(())
}

#[doc = r#"Claim and Fact references are intentionally incompatible.
```compile_fail
use memory_domain::{ClaimRef, FactRef};
let claim: ClaimRef = FactRef::new("f").unwrap();
```"#]
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct ClaimRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct ClaimRevisionRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct FactRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct FactRevisionRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct EvidenceRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct ProvenanceRef(OpaqueId);
macro_rules! ref_ctor { ($($t:ty),*) => {$(
impl $t {
 pub fn new(v: impl Into<String>) -> Result<Self, DomainError> { Ok(Self(OpaqueId::new(v)?)) }
 pub fn as_str(&self)->&str { self.0.as_str() }
 pub fn validate(&self)->Result<(), DomainError> {
  validate_identifier_str(self.0.as_str())
 }
}
impl TryFrom<String> for $t {
 type Error = DomainError;
 fn try_from(v: String) -> Result<Self, Self::Error> { Self::new(v) }
}
impl From<$t> for String {
 fn from(v: $t) -> Self { v.0.into() }
}
)*};}
ref_ctor!(
    ClaimRef,
    ClaimRevisionRef,
    FactRef,
    FactRevisionRef,
    EvidenceRef,
    ProvenanceRef
);

#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct EntityRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct EventRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct ExternalSourceRef(OpaqueId);
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd,
)]
#[serde(try_from = "String", into = "String")]
pub struct MemoryRef(OpaqueId);
ref_ctor!(EntityRef, EventRef, ExternalSourceRef, MemoryRef);

/// NOT DEFINED: awaiting I. Placeholder only; security identity semantics are not inferred.
/// `pending_i()` is public and any caller can create this placeholder. It is not proof of
/// an attestor identity. This known temporary construction window closes only when I
/// defines the contract and the placeholder is replaced by a validated, non-forgeable ref.
/// The canonical commit reference is defined by `D-OWNER-DECISION-CANONICAL-COMMIT-001`
/// and lives in [`canonical_commit`]. A reference is a candidate only: it confers no
/// authority and cannot validate without the durable `canonical_commits` record.
#[doc = r#"The state field is private; external callers cannot fabricate an issued reference.
`!` coerces to `CanonicalCommitRefState`, so the literal fails on field privacy (E0451),
not on an argument-type mismatch.
```compile_fail
use memory_domain::CanonicalCommitRef;
let _ = CanonicalCommitRef { state: unreachable!() };
```"#]
pub use canonical_commit::CanonicalCommitRef;

#[doc = r#"Immutable revision fields are private; corrections append successors.
```compile_fail
use memory_domain::{ClaimRevision, ClaimRef, ClaimRevisionRef, EpistemicStatus, OpaqueId, ScopeKind, ScopeRef, TimeValue};
let mut r=ClaimRevision::initial(ClaimRevisionRef::new("r").unwrap(),ClaimRef::new("c").unwrap(),"s".into(),"p".into(),"o".into(),"+".into(),vec![],EpistemicStatus::Observed,TimeValue::Unknown,vec![],vec![],"t".into(),"initial".into(),vec![ScopeRef { scope_id: OpaqueId::new("s").unwrap(), scope_kind: ScopeKind::User, namespace_key: "user:s".into() }]).unwrap();
r.predicate=String::from("mutated");
```"#]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "ClaimRevisionWire")]
pub struct ClaimRevision {
    revision_ref: ClaimRevisionRef,
    claim_ref: ClaimRef,
    parent_revision_ref: Option<ClaimRevisionRef>,
    subject: String,
    predicate: String,
    object: String,
    polarity: String,
    qualifiers: Vec<String>,
    epistemic_status: EpistemicStatus,
    valid_time: TimeValue,
    evidence_refs: Vec<EvidenceRef>,
    provenance_refs: Vec<ProvenanceRef>,
    asserted_at: String,
    revision_reason: String,
    scope_refs: Vec<ScopeRef>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRevisionWire {
    revision_ref: ClaimRevisionRef,
    claim_ref: ClaimRef,
    parent_revision_ref: Option<ClaimRevisionRef>,
    subject: String,
    predicate: String,
    object: String,
    polarity: String,
    qualifiers: Vec<String>,
    epistemic_status: EpistemicStatus,
    valid_time: TimeValue,
    evidence_refs: Vec<EvidenceRef>,
    provenance_refs: Vec<ProvenanceRef>,
    asserted_at: String,
    revision_reason: String,
    scope_refs: Vec<ScopeRef>,
}

impl TryFrom<ClaimRevisionWire> for ClaimRevision {
    type Error = DomainError;
    fn try_from(w: ClaimRevisionWire) -> Result<Self, Self::Error> {
        let rev = Self {
            revision_ref: w.revision_ref,
            claim_ref: w.claim_ref,
            parent_revision_ref: w.parent_revision_ref,
            subject: w.subject,
            predicate: w.predicate,
            object: w.object,
            polarity: w.polarity,
            qualifiers: w.qualifiers,
            epistemic_status: w.epistemic_status,
            valid_time: w.valid_time,
            evidence_refs: w.evidence_refs,
            provenance_refs: w.provenance_refs,
            asserted_at: w.asserted_at,
            revision_reason: w.revision_reason,
            scope_refs: w.scope_refs,
        };
        rev.validate()?;
        Ok(rev)
    }
}
impl ClaimRevision {
    #[allow(clippy::too_many_arguments)]
    pub fn initial(
        revision_ref: ClaimRevisionRef,
        claim_ref: ClaimRef,
        subject: String,
        predicate: String,
        object: String,
        polarity: String,
        qualifiers: Vec<String>,
        epistemic_status: EpistemicStatus,
        valid_time: TimeValue,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        asserted_at: String,
        revision_reason: String,
        scope_refs: Vec<ScopeRef>,
    ) -> Result<Self, DomainError> {
        Self::new(
            revision_ref,
            claim_ref,
            None,
            subject,
            predicate,
            object,
            polarity,
            qualifiers,
            epistemic_status,
            valid_time,
            evidence_refs,
            provenance_refs,
            asserted_at,
            revision_reason,
            scope_refs,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn successor(
        revision_ref: ClaimRevisionRef,
        claim_ref: ClaimRef,
        parent: &ClaimRevision,
        subject: String,
        predicate: String,
        object: String,
        polarity: String,
        qualifiers: Vec<String>,
        epistemic_status: EpistemicStatus,
        valid_time: TimeValue,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        asserted_at: String,
        revision_reason: String,
        scope_refs: Vec<ScopeRef>,
    ) -> Result<Self, DomainError> {
        Self::new(
            revision_ref,
            claim_ref,
            Some(parent),
            subject,
            predicate,
            object,
            polarity,
            qualifiers,
            epistemic_status,
            valid_time,
            evidence_refs,
            provenance_refs,
            asserted_at,
            revision_reason,
            scope_refs,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn new(
        revision_ref: ClaimRevisionRef,
        claim_ref: ClaimRef,
        parent: Option<&ClaimRevision>,
        subject: String,
        predicate: String,
        object: String,
        polarity: String,
        qualifiers: Vec<String>,
        epistemic_status: EpistemicStatus,
        valid_time: TimeValue,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        asserted_at: String,
        revision_reason: String,
        scope_refs: Vec<ScopeRef>,
    ) -> Result<Self, DomainError> {
        let parent_revision_ref = parent.map(|p| p.revision_ref.clone());
        if let Some(p) = parent {
            if p.claim_ref != claim_ref {
                return Err(DomainError::InvalidParent);
            }
        }
        let value = Self {
            revision_ref,
            claim_ref,
            parent_revision_ref,
            subject,
            predicate,
            object,
            polarity,
            qualifiers,
            epistemic_status,
            valid_time,
            evidence_refs,
            provenance_refs,
            asserted_at,
            revision_reason,
            scope_refs,
        };
        value.validate()?;
        Ok(value)
    }
    /// Re-check a deserialized revision against its resolved parent. Serde can
    /// materialize private fields without invoking constructors, so repository
    /// loaders must call this after resolving the parent reference.
    pub fn validate_parent(&self, parent: Option<&ClaimRevision>) -> Result<(), DomainError> {
        match (&self.parent_revision_ref, parent) {
            (None, None) => Ok(()),
            (Some(expected), Some(actual))
                if expected == &actual.revision_ref && self.claim_ref == actual.claim_ref =>
            {
                Ok(())
            }
            _ => Err(DomainError::InvalidParent),
        }
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        for (field, value) in [
            ("subject", &self.subject),
            ("predicate", &self.predicate),
            ("object", &self.object),
            ("polarity", &self.polarity),
            ("asserted_at", &self.asserted_at),
            ("revision_reason", &self.revision_reason),
        ] {
            if value.is_empty() {
                return Err(DomainError::EmptyRequiredField(field));
            }
        }
        self.claim_ref.validate()?;
        self.revision_ref.validate()?;
        if self.scope_refs.is_empty() {
            return Err(DomainError::EmptyRequiredField("scope_refs"));
        }
        self.scope_refs.iter().try_for_each(ScopeRef::validate)?;
        self.evidence_refs
            .iter()
            .try_for_each(EvidenceRef::validate)?;
        self.provenance_refs
            .iter()
            .try_for_each(ProvenanceRef::validate)?;
        Ok(())
    }
    pub fn revision_ref(&self) -> &ClaimRevisionRef {
        &self.revision_ref
    }
    pub fn claim_ref(&self) -> &ClaimRef {
        &self.claim_ref
    }
    pub fn parent_revision_ref(&self) -> Option<&ClaimRevisionRef> {
        self.parent_revision_ref.as_ref()
    }
    pub fn predicate(&self) -> &str {
        &self.predicate
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn object(&self) -> &str {
        &self.object
    }
    pub fn polarity(&self) -> &str {
        &self.polarity
    }
    pub fn qualifiers(&self) -> &[String] {
        &self.qualifiers
    }
    pub fn epistemic_status(&self) -> &EpistemicStatus {
        &self.epistemic_status
    }
    pub fn valid_time(&self) -> &TimeValue {
        &self.valid_time
    }
    pub fn scope_refs(&self) -> &[ScopeRef] {
        &self.scope_refs
    }
    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
    pub fn provenance_refs(&self) -> &[ProvenanceRef] {
        &self.provenance_refs
    }
}

#[doc = "Confidence or Verified status alone cannot create a Fact; an attested initial revision is required. A `compile_fail` doctest cannot express this: the rule is a returned `Err`, asserted by `fact_rejects_a_revision_that_already_has_a_parent`."]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "FactWire")]
pub struct Fact {
    fact_ref: FactRef,
    initial_revision: Box<FactRevision>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FactWire {
    fact_ref: FactRef,
    initial_revision: Box<FactRevision>,
}

impl TryFrom<FactWire> for Fact {
    type Error = DomainError;
    fn try_from(w: FactWire) -> Result<Self, Self::Error> {
        Self::new(w.fact_ref, *w.initial_revision)
    }
}
impl Fact {
    pub fn new(fact_ref: FactRef, initial_revision: FactRevision) -> Result<Self, DomainError> {
        if initial_revision.fact_ref != fact_ref || initial_revision.parent_revision_ref.is_some() {
            return Err(DomainError::InvalidParent);
        }
        Ok(Self {
            fact_ref,
            initial_revision: Box::new(initial_revision),
        })
    }
    pub fn fact_ref(&self) -> &FactRef {
        &self.fact_ref
    }
    pub fn initial_revision(&self) -> &FactRevision {
        &self.initial_revision
    }
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum FactOutcome {
    Attested,
    Corrected,
    Revoked,
    Withdrawn,
}
/// A FactRevision pins one or more exact ClaimRevisionRef values.
/// This Vec is required by domain-model-overview.md §8.1, item 3 (Shared Fact visibility):
/// "A FactRevision linked to multiple ClaimRevisions may remain visible only if every disclosed dependency is independently authorized and not suppressed by an applicable Forget decision."
/// The multi-Claim dependency contract requires a set; validate() rejects an empty set.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(try_from = "FactRevisionWire")]
pub struct FactRevision {
    fact_ref: FactRef,
    revision_ref: FactRevisionRef,
    parent_revision_ref: Option<FactRevisionRef>,
    claim_revision_refs: Vec<ClaimRevisionRef>,
    evidence_refs: Vec<EvidenceRef>,
    provenance_refs: Vec<ProvenanceRef>,
    scope_ref: ScopeRef,
    attestor_ref: AttestorRef,
    authorization_decision_ref: AuthorizationDecisionRef,
    attestation_method_id: String,
    attestation_method_version: String,
    outcome: FactOutcome,
    rationale: String,
    canonical_commit_ref: CanonicalCommitRef,
    correction_or_revocation_reason: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FactRevisionWire {
    fact_ref: FactRef,
    revision_ref: FactRevisionRef,
    parent_revision_ref: Option<FactRevisionRef>,
    claim_revision_refs: Vec<ClaimRevisionRef>,
    evidence_refs: Vec<EvidenceRef>,
    provenance_refs: Vec<ProvenanceRef>,
    scope_ref: ScopeRef,
    attestor_ref: AttestorRef,
    authorization_decision_ref: AuthorizationDecisionRef,
    attestation_method_id: String,
    attestation_method_version: String,
    outcome: FactOutcome,
    rationale: String,
    canonical_commit_ref: CanonicalCommitRef,
    correction_or_revocation_reason: Option<String>,
}

impl TryFrom<FactRevisionWire> for FactRevision {
    type Error = DomainError;
    fn try_from(w: FactRevisionWire) -> Result<Self, Self::Error> {
        let rev = Self {
            fact_ref: w.fact_ref,
            revision_ref: w.revision_ref,
            parent_revision_ref: w.parent_revision_ref,
            claim_revision_refs: w.claim_revision_refs,
            evidence_refs: w.evidence_refs,
            provenance_refs: w.provenance_refs,
            scope_ref: w.scope_ref,
            attestor_ref: w.attestor_ref,
            authorization_decision_ref: w.authorization_decision_ref,
            attestation_method_id: w.attestation_method_id,
            attestation_method_version: w.attestation_method_version,
            outcome: w.outcome,
            rationale: w.rationale,
            canonical_commit_ref: w.canonical_commit_ref,
            correction_or_revocation_reason: w.correction_or_revocation_reason,
        };
        rev.validate()?;
        Ok(rev)
    }
}
impl FactRevision {
    #[allow(clippy::too_many_arguments)]
    pub fn initial(
        fact_ref: FactRef,
        revision_ref: FactRevisionRef,
        claim_revision_refs: Vec<ClaimRevisionRef>,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        scope_ref: ScopeRef,
        attestor_ref: AttestorRef,
        authorization_decision_ref: AuthorizationDecisionRef,
        attestation_method_id: String,
        attestation_method_version: String,
        outcome: FactOutcome,
        rationale: String,
        canonical_commit_ref: CanonicalCommitRef,
        correction_or_revocation_reason: Option<String>,
    ) -> Result<Self, DomainError> {
        Self::new(
            fact_ref,
            revision_ref,
            None,
            claim_revision_refs,
            evidence_refs,
            provenance_refs,
            scope_ref,
            attestor_ref,
            authorization_decision_ref,
            attestation_method_id,
            attestation_method_version,
            outcome,
            rationale,
            canonical_commit_ref,
            correction_or_revocation_reason,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn successor(
        fact_ref: FactRef,
        revision_ref: FactRevisionRef,
        parent: &FactRevision,
        claim_revision_refs: Vec<ClaimRevisionRef>,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        scope_ref: ScopeRef,
        attestor_ref: AttestorRef,
        authorization_decision_ref: AuthorizationDecisionRef,
        attestation_method_id: String,
        attestation_method_version: String,
        outcome: FactOutcome,
        rationale: String,
        canonical_commit_ref: CanonicalCommitRef,
        correction_or_revocation_reason: Option<String>,
    ) -> Result<Self, DomainError> {
        Self::new(
            fact_ref,
            revision_ref,
            Some(parent),
            claim_revision_refs,
            evidence_refs,
            provenance_refs,
            scope_ref,
            attestor_ref,
            authorization_decision_ref,
            attestation_method_id,
            attestation_method_version,
            outcome,
            rationale,
            canonical_commit_ref,
            correction_or_revocation_reason,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn new(
        fact_ref: FactRef,
        revision_ref: FactRevisionRef,
        parent: Option<&FactRevision>,
        claim_revision_refs: Vec<ClaimRevisionRef>,
        evidence_refs: Vec<EvidenceRef>,
        provenance_refs: Vec<ProvenanceRef>,
        scope_ref: ScopeRef,
        attestor_ref: AttestorRef,
        authorization_decision_ref: AuthorizationDecisionRef,
        attestation_method_id: String,
        attestation_method_version: String,
        outcome: FactOutcome,
        rationale: String,
        canonical_commit_ref: CanonicalCommitRef,
        correction_or_revocation_reason: Option<String>,
    ) -> Result<Self, DomainError> {
        let parent_revision_ref = parent.map(|p| p.revision_ref.clone());
        if let Some(p) = parent {
            if p.fact_ref != fact_ref {
                return Err(DomainError::InvalidParent);
            }
        }
        let value = Self {
            fact_ref,
            revision_ref,
            parent_revision_ref,
            claim_revision_refs,
            evidence_refs,
            provenance_refs,
            scope_ref,
            attestor_ref,
            authorization_decision_ref,
            attestation_method_id,
            attestation_method_version,
            outcome,
            rationale,
            canonical_commit_ref,
            correction_or_revocation_reason,
        };
        value.validate()?;
        Ok(value)
    }
    /// Re-check a deserialized FactRevision against its resolved parent.
    pub fn validate_parent(&self, parent: Option<&FactRevision>) -> Result<(), DomainError> {
        match (&self.parent_revision_ref, parent) {
            (None, None) => Ok(()),
            (Some(expected), Some(actual))
                if expected == &actual.revision_ref && self.fact_ref == actual.fact_ref =>
            {
                Ok(())
            }
            _ => Err(DomainError::InvalidParent),
        }
    }
    /// Structural validation cannot distinguish a real I-issued attestor/authorization
    /// reference from public pending_i() placeholders, nor a D-issued commit from
    /// pending_d(). A FactRevision using placeholders can therefore validate today.
    /// This known temporary construction window closes only after I and D freeze their
    /// contracts and the placeholders are replaced with validated, non-forgeable refs.
    /// Ok(()) here is not evidence of authorization or canonical acceptance.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.fact_ref.validate()?;
        self.revision_ref.validate()?;
        if let Some(parent) = &self.parent_revision_ref {
            parent.validate()?;
        }
        if self.claim_revision_refs.is_empty() {
            return Err(DomainError::MissingClaimRevision);
        }
        if self.evidence_refs.is_empty() {
            return Err(DomainError::MissingFactEvidence);
        }
        if self.provenance_refs.is_empty() {
            return Err(DomainError::MissingFactProvenance);
        }
        // Publication gate: reject Absent, Pending, Unbound, and non-Approved decisions.
        if !self.authorization_decision_ref.is_approved() {
            return Err(DomainError::MissingAuthorizationDecision);
        }
        // Publication gate: reject Pending attestor placeholder.
        if self.attestor_ref.is_pending() {
            return Err(DomainError::MissingAuthorizationDecision);
        }
        // Publication gate: reject Pending canonical commit placeholder.
        if self.canonical_commit_ref.is_pending() {
            return Err(DomainError::InvalidCanonicalCommitField(
                "canonical_commit_ref",
            ));
        }
        self.claim_revision_refs
            .iter()
            .try_for_each(ClaimRevisionRef::validate)?;
        self.evidence_refs
            .iter()
            .try_for_each(EvidenceRef::validate)?;
        self.provenance_refs
            .iter()
            .try_for_each(ProvenanceRef::validate)?;
        self.scope_ref.validate()?;
        for (n, v) in [
            ("attestation_method_id", &self.attestation_method_id),
            (
                "attestation_method_version",
                &self.attestation_method_version,
            ),
            ("rationale", &self.rationale),
        ] {
            if v.is_empty() {
                return Err(DomainError::EmptyRequiredField(n));
            }
        }
        if (self.parent_revision_ref.is_some()
            || matches!(
                self.outcome,
                FactOutcome::Corrected | FactOutcome::Revoked | FactOutcome::Withdrawn
            ))
            && self
                .correction_or_revocation_reason
                .as_deref()
                .unwrap_or("")
                .is_empty()
        {
            return Err(DomainError::MissingRevisionReason);
        }
        Ok(())
    }
    pub fn fact_ref(&self) -> &FactRef {
        &self.fact_ref
    }
    pub fn revision_ref(&self) -> &FactRevisionRef {
        &self.revision_ref
    }
    pub fn claim_revision_refs(&self) -> &[ClaimRevisionRef] {
        &self.claim_revision_refs
    }
    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
    pub fn provenance_refs(&self) -> &[ProvenanceRef] {
        &self.provenance_refs
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EntityIdentityStatus {
    Provisional,
    Resolved,
    Merged,
    Split,
    Retired,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct EntityAlias {
    pub value: String,
    pub language: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct ScopedExternalIdentifier {
    pub namespace: String,
    pub value: String,
    pub scope_ref: ScopeRef,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct EntityMergeLineage {
    pub predecessor_refs: Vec<EntityRef>,
    pub successor_ref: EntityRef,
    pub reason: String,
}
/// Sidecar keeps Phase 1 Entity struct literals source-compatible.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct EntityIdentityExtension {
    pub entity_ref: EntityRef,
    pub status: EntityIdentityStatus,
    pub aliases: Vec<EntityAlias>,
    pub external_identifiers: Vec<ScopedExternalIdentifier>,
    pub merge_lineage: Option<EntityMergeLineage>,
    pub split_successor_refs: Vec<EntityRef>,
}
impl EntityIdentityExtension {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.aliases.iter().any(|a| a.value.is_empty()) {
            return Err(DomainError::EmptyRequiredField("alias"));
        }
        if self
            .external_identifiers
            .iter()
            .any(|i| i.namespace.is_empty() || i.value.is_empty())
        {
            return Err(DomainError::EmptyRequiredField("external_identifier"));
        }
        if self.status == EntityIdentityStatus::Merged {
            let l = self
                .merge_lineage
                .as_ref()
                .ok_or(DomainError::MissingIdentityLineage)?;
            if l.successor_ref == self.entity_ref
                || !l.predecessor_refs.contains(&self.entity_ref)
                || l.reason.is_empty()
            {
                return Err(DomainError::MissingIdentityLineage);
            }
        }
        if self.status == EntityIdentityStatus::Split && self.split_successor_refs.is_empty() {
            return Err(DomainError::MissingIdentityLineage);
        }
        Ok(())
    }
    pub fn add_alias(&mut self, a: EntityAlias) -> Result<(), DomainError> {
        if a.value.is_empty() {
            return Err(DomainError::EmptyRequiredField("alias"));
        }
        self.aliases.push(a);
        Ok(())
    }
    /// Merge this predecessor identity into a distinct resolved successor.
    /// Historical identity remains intact; aliases and scoped external identifiers
    /// are copied to the successor before this identity records its redirect.
    pub fn merge_into(
        &mut self,
        successor: &mut EntityIdentityExtension,
        reason: &str,
    ) -> Result<(), DomainError> {
        if self.entity_ref == successor.entity_ref
            || self.status != EntityIdentityStatus::Resolved
            || successor.status != EntityIdentityStatus::Resolved
            || reason.is_empty()
            || self.merge_lineage.is_some()
            || successor.merge_lineage.is_some()
        {
            return Err(DomainError::InvalidMergeState);
        }
        self.validate()?;
        successor.validate()?;
        for alias in &self.aliases {
            if !successor.aliases.contains(alias) {
                successor.aliases.push(alias.clone());
            }
        }
        for identifier in &self.external_identifiers {
            if !successor.external_identifiers.contains(identifier) {
                successor.external_identifiers.push(identifier.clone());
            }
        }
        self.status = EntityIdentityStatus::Merged;
        self.merge_lineage = Some(EntityMergeLineage {
            predecessor_refs: vec![self.entity_ref.clone()],
            successor_ref: successor.entity_ref.clone(),
            reason: reason.to_owned(),
        });
        self.validate()?;
        successor.validate()
    }
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum RelationEndpoint {
    Entity(EntityRef),
    Claim(ClaimRef),
    Fact(FactRef),
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum RelationEndpointKind {
    Entity,
    Claim,
    Fact,
}
impl RelationEndpoint {
    pub fn kind(&self) -> RelationEndpointKind {
        match self {
            Self::Entity(_) => RelationEndpointKind::Entity,
            Self::Claim(_) => RelationEndpointKind::Claim,
            Self::Fact(_) => RelationEndpointKind::Fact,
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum RelationDirectionality {
    Directed,
    Undirected,
    Symmetric,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum RelationLifecycleState {
    Proposed,
    Active,
    Superseded,
    Retracted,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum ValidTimeRef {
    Unknown,
    Bounded(TimeValue),
    AllTime,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct RelationDefinition {
    pub relation_type: String,
    pub allowed_subject_kinds: Vec<RelationEndpointKind>,
    pub allowed_object_kinds: Vec<RelationEndpointKind>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct RelationExtension {
    pub subject: RelationEndpoint,
    pub object: RelationEndpoint,
    pub directionality: RelationDirectionality,
    pub qualifiers: Vec<String>,
    pub valid_time: Option<ValidTimeRef>,
    pub epistemic_status: EpistemicStatus,
    pub evidence_refs: Vec<EvidenceRef>,
    pub lifecycle_state: RelationLifecycleState,
    pub scope_refs: Vec<ScopeRef>,
}
impl RelationExtension {
    /// Registry-dependent endpoint compatibility cannot be expressed in static Rust types.
    pub fn validate(&self, d: &RelationDefinition) -> Result<(), DomainError> {
        if !d.allowed_subject_kinds.contains(&self.subject.kind())
            || !d.allowed_object_kinds.contains(&self.object.kind())
        {
            return Err(DomainError::InvalidRelationEndpoint);
        }
        if d.relation_type.is_empty() {
            return Err(DomainError::EmptyRequiredField("relation_type"));
        }
        Ok(())
    }
    pub fn valid_time_or_unknown(&self) -> ValidTimeRef {
        self.valid_time.clone().unwrap_or(ValidTimeRef::Unknown)
    }
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EvidenceKind {
    Document,
    Message,
    Observation,
    Record,
    Dataset,
    Other(String),
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EvidenceSourceRef {
    Event(EventRef),
    Memory(MemoryRef),
    External(ExternalSourceRef),
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EvidenceAvailability {
    Available,
    Restricted,
    Unavailable,
    Forgotten,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct EvidenceExtension {
    pub evidence_ref: EvidenceRef,
    pub kind: EvidenceKind,
    pub source_ref: EvidenceSourceRef,
    pub locator: Option<String>,
    pub observed_at: Option<TimeValue>,
    pub collector: ActorRef,
    /// §8 `integrity_digest`: `String, nullable`. `None` means no digest is
    /// available; it is never a reason to fabricate one.
    pub integrity_digest: Option<String>,
    /// §8 `source_reliability_ref`: `OpaqueId, nullable` — a reference to a
    /// *separate* source assessment. It is not a score and says nothing about
    /// whether the evidence is true.
    pub source_reliability_ref: Option<OpaqueId>,
    pub availability: EvidenceAvailability,
}
impl EvidenceExtension {
    /// Scope is not validated here: §8 defines `scope_refs` as an `Evidence`
    /// field, so `Evidence::validate()` is its only authority.
    ///
    /// Every reference is re-validated even though the constructors reject
    /// empty values, because serde derives `Deserialize` for these types and
    /// bypasses the constructors: a payload can carry `""` straight into a
    /// field that no constructor would ever have produced.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.evidence_ref.validate()?;

        match &self.source_ref {
            EvidenceSourceRef::Event(reference) => reference.validate()?,
            EvidenceSourceRef::Memory(reference) => reference.validate()?,
            EvidenceSourceRef::External(reference) => reference.validate()?,
        }

        if self.collector.actor_id.as_str().is_empty() {
            return Err(DomainError::EmptyId);
        }

        if self
            .source_reliability_ref
            .as_ref()
            .is_some_and(|reference| reference.as_str().is_empty())
        {
            return Err(DomainError::EmptyId);
        }

        if self
            .integrity_digest
            .as_deref()
            .is_some_and(|digest| digest.trim().is_empty())
        {
            return Err(DomainError::EmptyRequiredField("integrity_digest"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn scope(value: &str) -> ScopeRef {
        ScopeRef {
            scope_id: id(value),
            scope_kind: ScopeKind::User,
            namespace_key: format!("user:{value}"),
        }
    }

    #[test]
    fn dm2_01_claim_revision_parent_must_belong_to_same_claim() {
        let ca = ClaimRef::new("ca").unwrap();
        let cb = ClaimRef::new("cb").unwrap();
        let parent = ClaimRevision::initial(
            ClaimRevisionRef::new("r1").unwrap(),
            ca.clone(),
            "s".into(),
            "p".into(),
            "o".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t1".into(),
            "initial".into(),
            vec![scope("s")],
        )
        .unwrap();
        let bad = ClaimRevision::successor(
            ClaimRevisionRef::new("r2").unwrap(),
            cb,
            &parent,
            "s".into(),
            "p".into(),
            "o".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t2".into(),
            "correction".into(),
            vec![scope("s")],
        );
        assert_eq!(bad.unwrap_err(), DomainError::InvalidParent);
    }
    #[test]
    fn dm2_02_claim_revision_is_append_only_and_immutable() {
        let first = ClaimRevision::initial(
            ClaimRevisionRef::new("r1").unwrap(),
            ClaimRef::new("c").unwrap(),
            "s".into(),
            "p".into(),
            "old".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t1".into(),
            "initial".into(),
            vec![scope("s")],
        )
        .unwrap();
        let parent_bytes = serde_json::to_vec(&first).unwrap();
        let next = ClaimRevision::successor(
            ClaimRevisionRef::new("r2").unwrap(),
            first.claim_ref().clone(),
            &first,
            "s".into(),
            "p".into(),
            "new".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t2".into(),
            "correction".into(),
            vec![scope("s")],
        )
        .unwrap();
        assert_eq!(next.parent_revision_ref(), Some(first.revision_ref()));
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            parent_bytes,
            "appending a correction must leave every serialized parent field byte-identical"
        );
    }
    #[test]
    fn dm2_03_fact_refs_are_distinct_and_fact_pins_exact_claim_revision() {
        let pinned = ClaimRevisionRef::new("cr1").unwrap();
        let fact_ref = FactRef::new("f").unwrap();
        let evidence = EvidenceRef::new("e").unwrap();
        let provenance = ProvenanceRef::new("p").unwrap();
        let rev = FactRevision::initial(
            fact_ref.clone(),
            FactRevisionRef::new("fr1").unwrap(),
            vec![pinned.clone()],
            vec![evidence.clone()],
            vec![provenance.clone()],
            scope("s"),
            issued_attestor_ref(),
            approved_authorization_decision_ref(),
            "method".into(),
            "v1".into(),
            FactOutcome::Attested,
            "reason".into(),
            issued_canonical_commit_ref(),
            None,
        )
        .unwrap();
        let fact = Fact::new(fact_ref, rev).unwrap();
        let _head = ClaimRevisionRef::new("cr2").unwrap();
        assert_eq!(fact.initial_revision().claim_revision_refs(), &[pinned]);
        assert_eq!(fact.initial_revision().evidence_refs(), &[evidence]);
        assert_eq!(fact.initial_revision().provenance_refs(), &[provenance]);
    }
    #[test]
    fn fact_rejects_a_revision_that_already_has_a_parent() {
        let fact_ref = FactRef::new("f").unwrap();
        let initial = FactRevision::initial(
            fact_ref.clone(),
            FactRevisionRef::new("fr1").unwrap(),
            vec![ClaimRevisionRef::new("cr1").unwrap()],
            vec![EvidenceRef::new("e1").unwrap()],
            vec![ProvenanceRef::new("p1").unwrap()],
            scope("s"),
            issued_attestor_ref(),
            approved_authorization_decision_ref(),
            "method".into(),
            "v1".into(),
            FactOutcome::Attested,
            "initial".into(),
            issued_canonical_commit_ref(),
            None,
        )
        .unwrap();
        let successor = FactRevision::successor(
            fact_ref.clone(),
            FactRevisionRef::new("fr2").unwrap(),
            &initial,
            vec![ClaimRevisionRef::new("cr1").unwrap()],
            vec![EvidenceRef::new("e2").unwrap()],
            vec![ProvenanceRef::new("p2").unwrap()],
            scope("s"),
            issued_attestor_ref(),
            approved_authorization_decision_ref(),
            "method".into(),
            "v1".into(),
            FactOutcome::Corrected,
            "corrected".into(),
            issued_canonical_commit_ref(),
            Some("correction".into()),
        )
        .unwrap();
        assert_eq!(
            Fact::new(fact_ref, successor).unwrap_err(),
            DomainError::InvalidParent
        );
    }
    #[test]
    fn dm2_09_fact_pinning_does_not_follow_claim_head_after_append() {
        let claim_ref = ClaimRef::new("claim").unwrap();
        let first = ClaimRevision::initial(
            ClaimRevisionRef::new("claim-r1").unwrap(),
            claim_ref.clone(),
            "subject".into(),
            "has_value".into(),
            "v1".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t1".into(),
            "initial".into(),
            vec![scope("s")],
        )
        .unwrap();
        let first_bytes = serde_json::to_vec(&first).unwrap();
        let fact_ref = FactRef::new("fact").unwrap();
        let fact_revision = FactRevision::initial(
            fact_ref.clone(),
            FactRevisionRef::new("fact-r1").unwrap(),
            vec![first.revision_ref().clone()],
            vec![EvidenceRef::new("evidence").unwrap()],
            vec![ProvenanceRef::new("provenance").unwrap()],
            scope("s"),
            issued_attestor_ref(),
            approved_authorization_decision_ref(),
            "review".into(),
            "1".into(),
            FactOutcome::Attested,
            "attested against claim-r1".into(),
            issued_canonical_commit_ref(),
            None,
        )
        .unwrap();
        let fact = Fact::new(fact_ref, fact_revision).unwrap();

        let second = ClaimRevision::successor(
            ClaimRevisionRef::new("claim-r2").unwrap(),
            claim_ref,
            &first,
            "subject".into(),
            "has_value".into(),
            "v2".into(),
            "+".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "t2".into(),
            "correction".into(),
            vec![scope("s")],
        )
        .unwrap();
        let mut history = vec![first.clone()];
        history.push(second.clone());

        let pinned_ref = &fact.initial_revision().claim_revision_refs()[0];
        assert_eq!(pinned_ref, first.revision_ref());
        assert_eq!(second.parent_revision_ref(), Some(first.revision_ref()));
        let resolved = history
            .iter()
            .find(|revision| revision.revision_ref() == pinned_ref)
            .unwrap();
        assert_eq!(
            serde_json::to_vec(resolved).unwrap(),
            first_bytes,
            "Fact must resolve its exact pinned ClaimRevision, not the Claim head"
        );
        assert_ne!(history.last().unwrap().revision_ref(), pinned_ref);
    }

    #[test]
    fn dm2_04_fact_cannot_be_constructed_without_claim_evidence_provenance() {
        let r = FactRevision::initial(
            FactRef::new("f").unwrap(),
            FactRevisionRef::new("fr").unwrap(),
            vec![],
            vec![],
            vec![],
            scope("s"),
            AttestorRef::pending_i(),
            AuthorizationDecisionRef::pending_i(),
            "m".into(),
            "v1".into(),
            FactOutcome::Attested,
            "why".into(),
            CanonicalCommitRef::pending_d(),
            None,
        );
        assert_eq!(r.unwrap_err(), DomainError::MissingClaimRevision);
        let no_evidence = FactRevision::initial(
            FactRef::new("f").unwrap(),
            FactRevisionRef::new("fr2").unwrap(),
            vec![ClaimRevisionRef::new("cr").unwrap()],
            vec![],
            vec![ProvenanceRef::new("p").unwrap()],
            scope("s"),
            AttestorRef::pending_i(),
            AuthorizationDecisionRef::pending_i(),
            "m".into(),
            "v1".into(),
            FactOutcome::Attested,
            "why".into(),
            CanonicalCommitRef::pending_d(),
            None,
        );
        assert_eq!(no_evidence.unwrap_err(), DomainError::MissingFactEvidence);
        let no_provenance = FactRevision::initial(
            FactRef::new("f").unwrap(),
            FactRevisionRef::new("fr3").unwrap(),
            vec![ClaimRevisionRef::new("cr").unwrap()],
            vec![EvidenceRef::new("e").unwrap()],
            vec![],
            scope("s"),
            AttestorRef::pending_i(),
            AuthorizationDecisionRef::pending_i(),
            "m".into(),
            "v1".into(),
            FactOutcome::Attested,
            "why".into(),
            CanonicalCommitRef::pending_d(),
            None,
        );
        assert_eq!(
            no_provenance.unwrap_err(),
            DomainError::MissingFactProvenance
        );
    }
    #[test]
    fn dm2_05_entity_merge_requires_successor_lineage_but_alias_does_not() {
        let scope_ref = scope("s");
        let alias = EntityAlias {
            value: "legacy label".into(),
            language: Some("en".into()),
        };
        let external = ScopedExternalIdentifier {
            namespace: "registry".into(),
            value: "A-17".into(),
            scope_ref: scope_ref.clone(),
        };
        let mut a = EntityIdentityExtension {
            entity_ref: EntityRef::new("entity-a").unwrap(),
            status: EntityIdentityStatus::Resolved,
            aliases: vec![alias.clone()],
            external_identifiers: vec![external.clone()],
            merge_lineage: None,
            split_successor_refs: vec![],
        };
        let mut b = EntityIdentityExtension {
            entity_ref: EntityRef::new("entity-b").unwrap(),
            status: EntityIdentityStatus::Resolved,
            aliases: vec![EntityAlias {
                value: "canonical B".into(),
                language: None,
            }],
            external_identifiers: vec![],
            merge_lineage: None,
            split_successor_refs: vec![],
        };

        // A label-only alias addition is not an identity merge.
        a.add_alias(EntityAlias {
            value: "another alias".into(),
            language: None,
        })
        .unwrap();
        assert_eq!(a.status, EntityIdentityStatus::Resolved);

        a.merge_into(&mut b, "duplicate identity resolved").unwrap();
        assert_eq!(a.status, EntityIdentityStatus::Merged);
        let lineage = a.merge_lineage.as_ref().unwrap();
        assert_eq!(lineage.successor_ref, b.entity_ref);
        assert!(lineage.predecessor_refs.contains(&a.entity_ref));
        assert!(
            b.merge_lineage.is_none(),
            "successor B must not point back to A as its successor"
        );
        assert!(
            b.aliases.contains(&alias),
            "source aliases must remain reachable from merged identity B"
        );
        assert!(
            b.external_identifiers.contains(&external),
            "source external identifiers must be migrated to B"
        );
        assert!(a.validate().is_ok());
        assert!(b.validate().is_ok());

        let mut split = a.clone();
        split.status = EntityIdentityStatus::Split;
        split.merge_lineage = None;
        assert_eq!(split.validate(), Err(DomainError::MissingIdentityLineage));
        split.split_successor_refs = vec![EntityRef::new("entity-c").unwrap()];
        assert!(split.validate().is_ok());
    }
    #[test]
    fn dm2_06_relation_endpoint_kind_is_checked_against_definition() {
        let r = RelationExtension {
            subject: RelationEndpoint::Entity(EntityRef::new("e").unwrap()),
            object: RelationEndpoint::Claim(ClaimRef::new("c").unwrap()),
            directionality: RelationDirectionality::Directed,
            qualifiers: vec![],
            valid_time: None,
            epistemic_status: EpistemicStatus::Observed,
            evidence_refs: vec![],
            lifecycle_state: RelationLifecycleState::Proposed,
            scope_refs: vec![],
        };
        let d = RelationDefinition {
            relation_type: "owns".into(),
            allowed_subject_kinds: vec![RelationEndpointKind::Entity],
            allowed_object_kinds: vec![RelationEndpointKind::Entity],
        };
        assert_eq!(r.validate(&d), Err(DomainError::InvalidRelationEndpoint));
    }
    #[test]
    fn dm2_07_evidence_extension_requires_integrity_and_scope() {
        // §8 splits the two dimensions: digest lives on the extension (nullable),
        // scope lives on Evidence (required). Each half is checked on its own.
        let e = EvidenceExtension {
            evidence_ref: EvidenceRef::new("e").unwrap(),
            kind: EvidenceKind::Document,
            source_ref: EvidenceSourceRef::Event(EventRef::new("ev").unwrap()),
            locator: None,
            observed_at: None,
            collector: ActorRef {
                actor_id: id("collector"),
            },
            integrity_digest: Some("sha256:x".into()),
            source_reliability_ref: None,
            availability: EvidenceAvailability::Available,
        };
        assert!(e.validate().is_ok());

        // Nullable digest: absence is legal and must not be treated as a defect.
        let mut without_digest = e.clone();
        without_digest.integrity_digest = None;
        assert_eq!(without_digest.validate(), Ok(()));

        // Present but blank is not a digest.
        let mut blank = e.clone();
        blank.integrity_digest = Some(String::new());
        assert_eq!(
            blank.validate(),
            Err(DomainError::EmptyRequiredField("integrity_digest"))
        );

        #[allow(deprecated)]
        let evidence = Evidence {
            evidence_id: id("e"),
            source_ref: id("ev"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            scope_refs: vec![scope("s")],
            role: EvidenceRole::Supports,
        };
        assert!(evidence.validate().is_ok());
        let no_scope = Evidence {
            scope_refs: vec![],
            ..evidence
        };
        assert_eq!(
            no_scope.validate(),
            Err(DomainError::EmptyRequiredField("scope_refs"))
        );
    }
    #[test]
    fn dm2_08_unknown_valid_time_is_not_timeless() {
        let r = RelationExtension {
            subject: RelationEndpoint::Entity(EntityRef::new("e").unwrap()),
            object: RelationEndpoint::Entity(EntityRef::new("e2").unwrap()),
            directionality: RelationDirectionality::Directed,
            qualifiers: vec![],
            valid_time: None,
            epistemic_status: EpistemicStatus::Observed,
            evidence_refs: vec![],
            lifecycle_state: RelationLifecycleState::Active,
            scope_refs: vec![],
        };
        assert_eq!(r.valid_time_or_unknown(), ValidTimeRef::Unknown);
        assert_ne!(r.valid_time_or_unknown(), ValidTimeRef::AllTime);
    }

    fn claim(value: &str, scope_refs: Vec<ScopeRef>) -> Claim {
        Claim {
            claim_id: id(value),
            subject_ref: id("subject"),
            predicate: "has_value".into(),
            object_value: value.into(),
            polarity: "affirm".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "now".into(),
            scope_refs,
            qualifiers: vec![],
            evidence_refs: vec![id("evidence")],
        }
    }

    #[test]
    fn dm01_objects_are_independent_types() {
        let event = Event {
            event_id: id("event"),
            event_kind: "observation".into(),
            source_id: id("source"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            scope_refs: vec![scope("s1")],
            occurred_at: None,
            idempotency_key: None,
            payload_ref: "payload".into(),
            classification: "observed".into(),
            schema_version: "1".into(),
            retention_class: "default".into(),
        };
        let memory = Memory {
            memory_id: id("memory"),
            scope_refs: vec![scope("s1")],
            current_version_id: None,
            memory_kind: "knowledge".into(),
            lifecycle_state: MemoryLifecycle::Candidate,
            retention_class: "default".into(),
            sensitivity: "normal".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        assert_eq!(event.event_id.as_str(), "event");
        assert_eq!(memory.memory_id.as_str(), "memory");
    }

    #[test]
    fn dm02_version_is_immutable_and_successor_validates_parent() {
        let memory_id = id("memory");
        let first = MemoryVersion {
            memory_version_id: id("v1"),
            memory_id: memory_id.clone(),
            version_number: 1,
            parent_version_id: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            author_kind: "test".into(),
            change_reason: "initial".into(),
            claims: vec![],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            content_digest: "digest-v1".into(),
            schema_version: "1".into(),
        };
        let second = MemoryVersion {
            memory_version_id: id("v2"),
            memory_id,
            version_number: 2,
            parent_version_id: Some(id("v1")),
            ..first.clone()
        };
        assert!(second.validate_successor(&first).is_ok());
        assert_eq!(first.version_number, 1);
    }

    #[test]
    fn dm03_stale_parent_is_rejected() {
        let current = MemoryVersion {
            memory_version_id: id("v2"),
            memory_id: id("memory"),
            version_number: 2,
            parent_version_id: Some(id("v1")),
            created_at: "now".into(),
            author_kind: "test".into(),
            change_reason: "update".into(),
            claims: vec![],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            content_digest: "digest".into(),
            schema_version: "1".into(),
        };
        let stale = MemoryVersion {
            memory_version_id: id("v3"),
            memory_id: id("memory"),
            version_number: 3,
            parent_version_id: Some(id("v1")),
            created_at: "now".into(),
            author_kind: "test".into(),
            change_reason: "update".into(),
            claims: vec![],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            content_digest: "digest".into(),
            schema_version: "1".into(),
        };
        assert_eq!(
            stale.validate_successor(&current),
            Err(DomainError::InvalidParent)
        );
    }

    #[test]
    fn dm04_claim_status_is_separate_from_memory_lifecycle() {
        let c = claim("claim", vec![scope("s1")]);
        let m = Memory {
            memory_id: id("memory"),
            scope_refs: vec![scope("s1")],
            memory_kind: "knowledge".into(),
            current_version_id: None,
            lifecycle_state: MemoryLifecycle::Active,
            retention_class: "default".into(),
            sensitivity: "normal".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        assert_eq!(c.epistemic_status, EpistemicStatus::Observed);
        assert_eq!(m.lifecycle_state, MemoryLifecycle::Active);
    }

    #[test]
    fn dm05_scope_isolation_requires_overlap_or_explicit_share() {
        let left = vec![scope("a")];
        let right = vec![scope("b")];
        assert_eq!(
            validate_cross_scope_reference(&left, &right, false),
            Err(DomainError::CrossScopeReference)
        );
        assert!(validate_cross_scope_reference(&left, &right, true).is_ok());
    }

    #[test]
    fn dm06_provenance_is_explicit() {
        let p = Provenance {
            provenance_id: id("p1"),
            source_refs: vec![id("source")],
            derivation_kind: "direct_capture".into(),
            actor_ref: ActorRef {
                actor_id: id("actor"),
            },
            created_at: "now".into(),
            source_version_refs: vec![],
            parent_provenance_refs: vec![],
            unavailable_reason: None,
            method_version: None,
        };
        assert_eq!(p.source_refs.len(), 1);
    }

    #[test]
    fn dm07_context_removal_does_not_mutate_memory() {
        let memory_version_id = id("v1");
        let mut context = MemoryContext {
            context_id: id("ctx"),
            scope_refs: vec![scope("s1")],
            context_version: 1,
            entries: vec![ContextEntry {
                entry_id: id("entry"),
                context_id: id("ctx"),
                memory_version_id: memory_version_id.clone(),
            }],
        };
        let memory = Memory {
            memory_id: id("memory"),
            scope_refs: vec![scope("s1")],
            memory_kind: "knowledge".into(),
            current_version_id: Some(memory_version_id),
            lifecycle_state: MemoryLifecycle::Active,
            retention_class: "default".into(),
            sensitivity: "normal".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        assert!(context.remove_entry(&id("entry")));
        assert!(context.entries.is_empty());
        assert!(memory.current_version_id.is_some());
    }

    #[test]
    fn dm08_validation_has_no_external_dependencies() {
        assert!(OpaqueId::new("ok").is_ok());
        assert_eq!(OpaqueId::new(""), Err(DomainError::EmptyId));
    }

    #[test]
    fn dm09_domain_types_do_not_require_storage_or_network() {
        let _: Memory = Memory {
            memory_id: id("memory"),
            memory_kind: "knowledge".into(),
            scope_refs: vec![scope("s1")],
            current_version_id: None,
            lifecycle_state: MemoryLifecycle::Candidate,
            retention_class: "default".into(),
            sensitivity: "normal".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
    }

    #[test]
    fn dm08_required_domain_fields_are_enforced() {
        let valid_scope = scope("s1");
        assert!(valid_scope.validate().is_ok());

        let mut invalid_scope = valid_scope.clone();
        invalid_scope.namespace_key.clear();
        assert_eq!(
            invalid_scope.validate(),
            Err(DomainError::EmptyRequiredField("namespace_key"))
        );

        let mut event = Event {
            event_id: id("event"),
            event_kind: "observation".into(),
            source_id: id("source"),
            recorded_at: "now".into(),
            scope_refs: vec![scope("s1")],
            occurred_at: None,
            idempotency_key: None,
            payload_ref: "payload".into(),
            classification: "observed".into(),
            schema_version: "1".into(),
            retention_class: "default".into(),
        };
        assert!(event.validate().is_ok());
        event.classification.clear();
        assert_eq!(
            event.validate(),
            Err(DomainError::EmptyRequiredField("classification"))
        );

        let mut c = claim("claim", vec![scope("s1")]);
        assert!(c.validate().is_ok());
        c.asserted_at.clear();
        assert_eq!(
            c.validate(),
            Err(DomainError::EmptyRequiredField("asserted_at"))
        );
    }

    #[test]
    fn dm09_memory_and_version_required_fields_are_enforced() {
        let mut memory = Memory {
            memory_id: id("memory"),
            memory_kind: "knowledge".into(),
            scope_refs: vec![scope("s1")],
            current_version_id: None,
            lifecycle_state: MemoryLifecycle::Candidate,
            retention_class: "default".into(),
            sensitivity: "normal".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        assert!(memory.validate().is_ok());
        memory.memory_kind.clear();
        assert_eq!(
            memory.validate(),
            Err(DomainError::EmptyRequiredField("memory_kind"))
        );

        let version = MemoryVersion {
            memory_version_id: id("v1"),
            memory_id: id("memory"),
            version_number: 1,
            parent_version_id: None,
            created_at: "now".into(),
            author_kind: "test".into(),
            change_reason: "initial".into(),
            claims: vec![],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            content_digest: "digest".into(),
            schema_version: "1".into(),
        };
        assert!(version.validate().is_ok());
    }

    #[test]
    fn dm10_idempotency_and_outcome_rules_are_deterministic() {
        let mut index = IdempotencyIndex::default();
        assert_eq!(index.accept("k", "digest"), Ok(true));
        assert_eq!(index.accept("k", "digest"), Ok(false));
        assert_eq!(
            index.accept("k", "other"),
            Err(DomainError::ConflictingIdempotencyPayload)
        );
        assert_eq!(
            validate_outcome_claim("planned", &[]),
            Err(DomainError::MissingOutcomeEvidence)
        );
        assert!(validate_outcome_claim("outcome", &[]).is_ok());
    }
    #[test]
    fn scope_identity_requires_id_kind_and_namespace_to_match() {
        let canonical = scope("same-id");
        let mut other_namespace = canonical.clone();
        other_namespace.namespace_key = "project:same-id".into();
        let mut other_kind = canonical.clone();
        other_kind.scope_kind = ScopeKind::Project;

        assert!(scopes_intersect(
            std::slice::from_ref(&canonical),
            std::slice::from_ref(&canonical)
        ));
        assert!(!scopes_intersect(
            std::slice::from_ref(&canonical),
            std::slice::from_ref(&other_namespace)
        ));
        assert!(!scopes_intersect(
            std::slice::from_ref(&canonical),
            std::slice::from_ref(&other_kind)
        ));
    }

    fn claim_revision_fixture() -> ClaimRevision {
        ClaimRevision::initial(
            ClaimRevisionRef::new("claim-revision-1").unwrap(),
            ClaimRef::new("claim-stable").unwrap(),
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
            vec![scope("s1")],
        )
        .unwrap()
    }

    fn issued_attestor_ref() -> AttestorRef {
        AttestorRef::from_issued_data(AttestorData {
            attestation_id: OpaqueId::new("att-test-1").unwrap(),
            issuer: IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap(),
            subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
            issued_at: "2026-01-01T00:00:00Z".into(),
        })
        .unwrap()
    }

    fn approved_authorization_decision_ref() -> AuthorizationDecisionRef {
        AuthorizationDecisionRef::from_issued_data(AuthorizationDecisionData {
            decision_id: OpaqueId::new("dec-test-1").unwrap(),
            issuer: IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("b".repeat(64)).unwrap(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            decision_kind: AuthorizationDecisionKind::Approved,
        })
        .unwrap()
    }

    fn issued_canonical_commit_ref() -> CanonicalCommitRef {
        CanonicalCommitRef::from_issued_data(CanonicalCommitData {
            commit_id: OpaqueId::new("commit-test-1").unwrap(),
            issuer: IssuerId::new(DEV_BASELINE_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("c".repeat(64)).unwrap(),
            issued_at: "2026-01-01T00:00:00Z".into(),
        })
        .unwrap()
    }

    fn fact_revision_fixture() -> FactRevision {
        FactRevision::initial(
            FactRef::new("fact-1").unwrap(),
            FactRevisionRef::new("fact-revision-1").unwrap(),
            vec![ClaimRevisionRef::new("claim-revision-1").unwrap()],
            vec![EvidenceRef::new("evidence-1").unwrap()],
            vec![ProvenanceRef::new("provenance-1").unwrap()],
            scope("s1"),
            issued_attestor_ref(),
            approved_authorization_decision_ref(),
            "independent_review".into(),
            "1.0".into(),
            FactOutcome::Attested,
            "reviewed exact claim revision".into(),
            issued_canonical_commit_ref(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn claim_ref_constructs_and_validates() {
        let value = ClaimRef::new("claim-stable").unwrap();
        assert_eq!(value.as_str(), "claim-stable");
        assert!(value.validate().is_ok());
    }

    #[test]
    fn claim_ref_rejects_empty_id() {
        assert_eq!(ClaimRef::new(""), Err(DomainError::EmptyId));
        assert!(serde_json::from_str::<ClaimRef>("\"\"").is_err());
    }

    #[test]
    fn claim_revision_ref_constructs_and_validates() {
        let value = ClaimRevisionRef::new("claim-revision").unwrap();
        assert_eq!(value.as_str(), "claim-revision");
        assert!(value.validate().is_ok());
    }

    #[test]
    fn claim_revision_ref_rejects_empty_id() {
        assert_eq!(ClaimRevisionRef::new(""), Err(DomainError::EmptyId));
        assert!(serde_json::from_str::<ClaimRevisionRef>("\"\"").is_err());
    }

    #[test]
    fn fact_ref_constructs_and_validates_independently() {
        let value = FactRef::new("fact-independent").unwrap();
        assert_eq!(value.as_str(), "fact-independent");
        assert!(value.validate().is_ok());
        assert_ne!(value.as_str(), "claim-independent");
    }

    #[test]
    fn fact_ref_rejects_empty_id() {
        assert_eq!(FactRef::new(""), Err(DomainError::EmptyId));
        assert!(serde_json::from_str::<FactRef>("\"\"").is_err());
    }

    #[test]
    fn fact_revision_ref_constructs_and_validates_independently() {
        let value = FactRevisionRef::new("fact-revision-independent").unwrap();
        assert_eq!(value.as_str(), "fact-revision-independent");
        assert!(value.validate().is_ok());
        assert_ne!(value.as_str(), "claim-revision-independent");
    }

    #[test]
    fn fact_revision_ref_rejects_empty_id() {
        assert_eq!(FactRevisionRef::new(""), Err(DomainError::EmptyId));
        assert!(serde_json::from_str::<FactRevisionRef>("\"\"").is_err());
    }

    #[test]
    fn claim_revision_constructs_and_preserves_stable_identity_across_revisions() {
        let first = claim_revision_fixture();
        let second = ClaimRevision::successor(
            ClaimRevisionRef::new("claim-revision-2").unwrap(),
            first.claim_ref().clone(),
            &first,
            "subject".into(),
            "predicate".into(),
            "corrected object".into(),
            "affirm".into(),
            vec![],
            EpistemicStatus::Observed,
            TimeValue::Unknown,
            vec![],
            vec![],
            "2026-01-02T00:00:00Z".into(),
            "correction".into(),
            vec![scope("s1")],
        )
        .unwrap();
        assert!(first.validate().is_ok());
        assert!(second.validate().is_ok());
        assert_eq!(first.claim_ref(), second.claim_ref());
        assert_ne!(first.revision_ref(), second.revision_ref());
        assert_eq!(second.parent_revision_ref(), Some(first.revision_ref()));
    }

    #[test]
    fn claim_revision_rejects_empty_scope_and_empty_reference() {
        let mut missing_scope = claim_revision_fixture();
        missing_scope.scope_refs.clear();
        assert_eq!(
            missing_scope.validate(),
            Err(DomainError::EmptyRequiredField("scope_refs"))
        );

        assert!(serde_json::from_str::<ClaimRef>("\"\"").is_err());

        let mut empty_subject = claim_revision_fixture();
        empty_subject.subject.clear();
        assert_eq!(
            empty_subject.validate(),
            Err(DomainError::EmptyRequiredField("subject"))
        );

        assert!(serde_json::from_str::<EvidenceRef>("\"\"").is_err());
    }

    #[test]
    fn fact_revision_constructs_and_binds_exact_claim_revision_and_authorization() {
        let revision = fact_revision_fixture();
        assert!(revision.validate().is_ok());
        assert_eq!(
            revision.claim_revision_refs(),
            &[ClaimRevisionRef::new("claim-revision-1").unwrap()]
        );
        assert!(revision.authorization_decision_ref.is_approved());
        assert_eq!(revision.fact_ref().as_str(), "fact-1");
    }

    #[test]
    fn fact_revision_rejects_missing_method_scope_and_empty_references() {
        let mut missing_method = fact_revision_fixture();
        missing_method.attestation_method_id.clear();
        assert_eq!(
            missing_method.validate(),
            Err(DomainError::EmptyRequiredField("attestation_method_id"))
        );

        let mut missing_method_version = fact_revision_fixture();
        missing_method_version.attestation_method_version.clear();
        assert_eq!(
            missing_method_version.validate(),
            Err(DomainError::EmptyRequiredField(
                "attestation_method_version"
            ))
        );

        let mut missing_scope = fact_revision_fixture();
        missing_scope.scope_ref.namespace_key.clear();
        assert_eq!(
            missing_scope.validate(),
            Err(DomainError::EmptyRequiredField("namespace_key"))
        );

        assert!(serde_json::from_str::<ClaimRevisionRef>("\"\"").is_err());

        // An empty authorization ID is no longer representable by this unit placeholder
        // (and there is no string constructor); the public pending value is covered separately.
        let mut missing_evidence = fact_revision_fixture();
        missing_evidence.evidence_refs.clear();
        assert_eq!(
            missing_evidence.validate(),
            Err(DomainError::MissingFactEvidence)
        );

        let mut missing_provenance = fact_revision_fixture();
        missing_provenance.provenance_refs.clear();
        assert_eq!(
            missing_provenance.validate(),
            Err(DomainError::MissingFactProvenance)
        );
    }

    #[test]
    fn fact_with_placeholder_attestor_authorization_or_commit_is_rejected() {
        let mut pending_attestor = fact_revision_fixture();
        pending_attestor.attestor_ref = AttestorRef::pending_i();
        assert_eq!(
            pending_attestor.validate(),
            Err(DomainError::MissingAuthorizationDecision)
        );

        let mut pending_auth = fact_revision_fixture();
        pending_auth.authorization_decision_ref = AuthorizationDecisionRef::pending_i();
        assert_eq!(
            pending_auth.validate(),
            Err(DomainError::MissingAuthorizationDecision)
        );

        let mut denied_auth = fact_revision_fixture();
        denied_auth.authorization_decision_ref =
            AuthorizationDecisionRef::from_issued_data(AuthorizationDecisionData {
                decision_id: OpaqueId::new("dec-denied").unwrap(),
                issuer: IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
                subject_digest: OpaqueId::new("d".repeat(64)).unwrap(),
                issued_at: "2026-01-01T00:00:00Z".into(),
                decision_kind: AuthorizationDecisionKind::Denied,
            })
            .unwrap();
        assert_eq!(
            denied_auth.validate(),
            Err(DomainError::MissingAuthorizationDecision)
        );

        let mut pending_commit = fact_revision_fixture();
        pending_commit.canonical_commit_ref = CanonicalCommitRef::pending_d();
        assert_eq!(
            pending_commit.validate(),
            Err(DomainError::InvalidCanonicalCommitField(
                "canonical_commit_ref"
            ))
        );
    }

    #[test]
    fn all_macro_generated_refs_reject_empty_id() {
        // Exercise every type emitted by ref_ctor!, not only the four legacy refs.
        assert_eq!(ClaimRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(ClaimRevisionRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(FactRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(FactRevisionRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(EvidenceRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(ProvenanceRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(EntityRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(EventRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(ExternalSourceRef::new(""), Err(DomainError::EmptyId));
        assert_eq!(MemoryRef::new(""), Err(DomainError::EmptyId));
    }
}

pub mod conflict_set;
pub use conflict_set::*;
