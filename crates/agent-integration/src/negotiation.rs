//! Deterministic, in-process Session H negotiation reference model.
//!
//! This module models schema-version agreement, message correlation,
//! owner-defined idempotency, acknowledgements, conformance decisions,
//! and fail-closed tier degradation.
//! It does not define BMCP wire encoding, authentication, network transport,
//! or production Adapter registration.

use super::{authorize, AdapterError, AdapterOperation, CapabilityTier};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum permitted message-ID length, measured in ASCII bytes.
pub const MESSAGE_ID_MAX_LEN: usize = 128;

/// Minimum permitted message-ID length, measured in ASCII bytes.
pub const MESSAGE_ID_MIN_LEN: usize = 1;

/// Maximum permitted length of each idempotency namespace dimension,
/// measured in UTF-8 bytes.
pub const IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN: usize = 256;

/// Schema version used by the local deterministic negotiation registry.
pub type NegotiationSchemaVersion = u32;

/// Stable correlation ID supplied by the caller.
///
/// This identifier correlates requests, responses and acknowledgements.
/// It is not an idempotency identity.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MessageId(String);

impl MessageId {
    pub fn new(value: impl Into<String>) -> Result<Self, AdapterError> {
        let value = value.into();
        let bytes = value.as_bytes();

        if value.trim().is_empty() {
            return Err(AdapterError::InvalidNegotiationMessageId {
                reason: "message ID must not be empty",
            });
        }
        if bytes.len() < MESSAGE_ID_MIN_LEN {
            return Err(AdapterError::InvalidNegotiationMessageId {
                reason: "message ID must not be empty",
            });
        }
        if bytes.len() > MESSAGE_ID_MAX_LEN {
            return Err(AdapterError::InvalidNegotiationMessageId {
                reason: "message ID exceeds MESSAGE_ID_MAX_LEN",
            });
        }
        if !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
            return Err(AdapterError::InvalidNegotiationMessageId {
                reason: "message ID must contain only visible ASCII bytes",
            });
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), AdapterError> {
        Self::new(self.0.clone()).map(|_| ())
    }
}

/// Owner-defined five-dimensional idempotency identity.
///
/// Agent and Session are request/authorization attributes, not implicit
/// namespace dimensions. Message IDs and trace IDs are not idempotency keys.
///
/// All dimensions must be non-empty and must not exceed
/// IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN UTF-8 bytes.
///
/// Fields are private so callers cannot bypass constructor validation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IdempotencyNamespace {
    authority_ref: String,
    tenant_or_scope_ref: String,
    operation_kind: String,
    key_profile: String,
    idempotency_key: String,
}

impl IdempotencyNamespace {
    pub fn new(
        authority_ref: impl Into<String>,
        tenant_or_scope_ref: impl Into<String>,
        operation_kind: impl Into<String>,
        key_profile: impl Into<String>,
        idempotency_key: impl Into<String>,
    ) -> Result<Self, AdapterError> {
        let namespace = Self {
            authority_ref: authority_ref.into(),
            tenant_or_scope_ref: tenant_or_scope_ref.into(),
            operation_kind: operation_kind.into(),
            key_profile: key_profile.into(),
            idempotency_key: idempotency_key.into(),
        };

        namespace.validate()?;
        Ok(namespace)
    }

    pub fn authority_ref(&self) -> &str {
        &self.authority_ref
    }

    pub fn tenant_or_scope_ref(&self) -> &str {
        &self.tenant_or_scope_ref
    }

    pub fn operation_kind(&self) -> &str {
        &self.operation_kind
    }

    pub fn key_profile(&self) -> &str {
        &self.key_profile
    }

    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    fn validate(&self) -> Result<(), AdapterError> {
        for value in [
            &self.authority_ref,
            &self.tenant_or_scope_ref,
            &self.operation_kind,
            &self.key_profile,
            &self.idempotency_key,
        ] {
            if value.trim().is_empty() {
                return Err(AdapterError::InvalidNegotiationRequest {
                    reason: "idempotency namespace dimensions must not be empty",
                });
            }

            if value.len() > IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN {
                return Err(AdapterError::InvalidNegotiationRequest {
                    reason: "idempotency namespace dimension exceeds IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN",
                });
            }
        }

        Ok(())
    }
}

/// Adapter declaration submitted to the Session H reference model.
///
/// `supported_operations` is a declaration, not proof that those operations
/// passed conformance. `schema_version` must exactly match the registry's
/// configured version.
///
/// Fields are private so struct literals cannot bypass validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiationRequest {
    message_id: MessageId,
    idempotency: IdempotencyNamespace,
    adapter_id: String,
    claimed_tier: CapabilityTier,
    supported_operations: Vec<AdapterOperation>,
    schema_version: NegotiationSchemaVersion,
}

impl NegotiationRequest {
    pub fn new(
        message_id: MessageId,
        idempotency: IdempotencyNamespace,
        adapter_id: impl Into<String>,
        claimed_tier: CapabilityTier,
        supported_operations: Vec<AdapterOperation>,
        schema_version: NegotiationSchemaVersion,
    ) -> Result<Self, AdapterError> {
        let request = Self {
            message_id,
            idempotency,
            adapter_id: adapter_id.into(),
            claimed_tier,
            supported_operations,
            schema_version,
        };

        request.validate()?;
        Ok(request)
    }

    pub fn message_id(&self) -> &MessageId {
        &self.message_id
    }

    pub fn idempotency(&self) -> &IdempotencyNamespace {
        &self.idempotency
    }

    pub fn adapter_id(&self) -> &str {
        &self.adapter_id
    }

    pub fn claimed_tier(&self) -> CapabilityTier {
        self.claimed_tier
    }

    pub fn supported_operations(&self) -> &[AdapterOperation] {
        &self.supported_operations
    }

    pub fn schema_version(&self) -> NegotiationSchemaVersion {
        self.schema_version
    }

    /// Deterministic SHA-256 fingerprint of the semantic declaration fields
    /// (excluding correlation `message_id`), used to detect conflicting replays
    /// under the same `IdempotencyNamespace`.
    pub fn declaration_fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-integration/negotiation-declaration/v1");
        let append = |h: &mut Sha256, bytes: &[u8]| {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        };
        append(&mut hasher, self.adapter_id.as_bytes());
        let tier_tag: u8 = match self.claimed_tier {
            CapabilityTier::Tier1 => 1,
            CapabilityTier::Tier2 => 2,
            CapabilityTier::Tier3 => 3,
        };
        append(&mut hasher, &[tier_tag]);
        append(&mut hasher, &self.schema_version.to_be_bytes());
        let mut op_tags: Vec<u8> = self
            .supported_operations
            .iter()
            .map(|op| match op {
                AdapterOperation::SubmitScopedTelemetry => 1,
                AdapterOperation::RequestActiveRecall => 2,
                AdapterOperation::InsertMiddlewareMemorySlot => 3,
                AdapterOperation::AttestMiddlewareApplication => 4,
                AdapterOperation::ObserveFullInferenceBoundary => 5,
                AdapterOperation::ApplyFullBoundaryMemory => 6,
                AdapterOperation::AttestFullBoundaryApplication => 7,
                AdapterOperation::ReconcileSnapshotAndDelta => 8,
            })
            .collect();
        op_tags.sort_unstable();
        append(&mut hasher, &op_tags);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn validate(&self) -> Result<(), AdapterError> {
        self.message_id.validate()?;
        self.idempotency.validate()?;

        if self.adapter_id.trim().is_empty() {
            return Err(AdapterError::EmptyIdentity {
                field: "negotiation.adapter_id",
            });
        }

        if self.supported_operations.is_empty() {
            return Err(AdapterError::InvalidNegotiationRequest {
                reason: "supported_operations must not be empty",
            });
        }

        for (index, operation) in self.supported_operations.iter().enumerate() {
            if self.supported_operations[..index].contains(operation) {
                return Err(AdapterError::InvalidNegotiationRequest {
                    reason: "supported_operations contains a duplicate operation",
                });
            }
        }

        // Preserve the established crate-level tier enforcement.
        // Do not duplicate or infer the operation-to-tier mapping here.
        for operation in &self.supported_operations {
            authorize(self.claimed_tier, *operation)?;
        }

        Ok(())
    }
}

/// Result of submitting a negotiation request.
///
/// `message_id` identifies the session associated with the logical
/// operation. On replay, this is the first registered session's ID,
/// not necessarily the incoming request's correlation ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmitOutcome {
    pub message_id: MessageId,
    pub replayed: bool,
}

/// Acknowledgement states are intentionally distinct from conformance states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcknowledgementStatus {
    Received,
    Accepted,
    Rejected,
}

/// Acknowledgement correlated to one negotiation message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acknowledgement {
    pub message_id: MessageId,
    pub status: AcknowledgementStatus,
}

impl Acknowledgement {
    pub fn validate_for(&self, session: &NegotiationSession) -> Result<(), AdapterError> {
        if self.message_id != session.request.message_id {
            return Err(AdapterError::InvalidAcknowledgement {
                reason: "acknowledgement message ID does not match the request",
            });
        }

        let expected = match session.state {
            HandshakeState::Proposed => AcknowledgementStatus::Received,
            HandshakeState::Accepted => AcknowledgementStatus::Accepted,
            HandshakeState::Rejected { .. } => AcknowledgementStatus::Rejected,
        };

        if self.status != expected {
            return Err(AdapterError::InvalidAcknowledgement {
                reason: "acknowledgement status does not match handshake state",
            });
        }

        Ok(())
    }
}

/// Structured conformance rejection codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectionCode {
    MissingConformanceEvidence,
    ConformanceFailed,
}

/// Structured reason attached to every rejected handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejectionReason {
    pub code: RejectionCode,
    pub detail: String,
}

impl RejectionReason {
    pub fn new(code: RejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// Evidence-backed maximum tier demonstrated by the Adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceEvidence {
    pub supported_tier: CapabilityTier,
    pub evidence_id: String,
}

impl ConformanceEvidence {
    pub fn new(
        supported_tier: CapabilityTier,
        evidence_id: impl Into<String>,
    ) -> Result<Self, AdapterError> {
        let evidence_id = evidence_id.into();
        if evidence_id.trim().is_empty() {
            return Err(AdapterError::EmptyIdentity {
                field: "negotiation.conformance_evidence_id",
            });
        }

        Ok(Self {
            supported_tier,
            evidence_id,
        })
    }
}

/// Observable conformance-handshake state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HandshakeState {
    Proposed,
    Accepted,
    Rejected { reason: RejectionReason },
}

/// Explicit record of a tier reduction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Degradation {
    pub from_tier: CapabilityTier,
    pub to_tier: CapabilityTier,
    pub reason: RejectionReason,
}

/// Result returned after conformance evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiationResponse {
    pub message_id: MessageId,
    pub schema_version: NegotiationSchemaVersion,
    pub state: HandshakeState,
    pub negotiated_tier: Option<CapabilityTier>,
    pub degradation: Option<Degradation>,
}

/// One deterministic negotiation attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiationSession {
    request: NegotiationRequest,
    state: HandshakeState,
    effective_tier: Option<CapabilityTier>,
    evidence: Option<ConformanceEvidence>,
    degradation: Option<Degradation>,
}

impl NegotiationSession {
    fn proposed(request: NegotiationRequest) -> Self {
        Self {
            request,
            state: HandshakeState::Proposed,
            effective_tier: None,
            evidence: None,
            degradation: None,
        }
    }

    pub fn request(&self) -> &NegotiationRequest {
        &self.request
    }

    pub fn state(&self) -> &HandshakeState {
        &self.state
    }

    pub fn effective_tier(&self) -> Option<CapabilityTier> {
        self.effective_tier
    }

    pub fn degradation(&self) -> Option<&Degradation> {
        self.degradation.as_ref()
    }

    pub fn acknowledgement(&self) -> Acknowledgement {
        let status = match self.state {
            HandshakeState::Proposed => AcknowledgementStatus::Received,
            HandshakeState::Accepted => AcknowledgementStatus::Accepted,
            HandshakeState::Rejected { .. } => AcknowledgementStatus::Rejected,
        };

        Acknowledgement {
            message_id: self.request.message_id.clone(),
            status,
        }
    }

    /// Complete Proposed -> Accepted or Proposed -> Rejected.
    ///
    /// When evidence is absent, the handshake fails closed to `Rejected` with
    /// `effective_tier = None` and `degradation = None`. A rejected handshake
    /// is never assigned `Tier3` and authorizes no operations.
    ///
    /// When evidence supports a weaker tier than claimed, the handshake is
    /// Accepted at the weaker tier and records the reduction explicitly.
    pub fn complete_conformance(
        &mut self,
        evidence: Option<ConformanceEvidence>,
    ) -> Result<NegotiationResponse, AdapterError> {
        if self.state != HandshakeState::Proposed {
            return Err(AdapterError::HandshakeAlreadyCompleted);
        }

        match evidence {
            None => {
                let reason = RejectionReason::new(
                    RejectionCode::MissingConformanceEvidence,
                    "no conformance evidence was supplied",
                );
                self.degradation = None;
                self.effective_tier = None;
                self.state = HandshakeState::Rejected { reason };
            }
            Some(evidence) => {
                let claimed = self.request.claimed_tier;
                let evidenced = evidence.supported_tier;

                let effective = if claimed >= evidenced {
                    claimed
                } else {
                    evidenced
                };

                if effective != claimed {
                    let reason = RejectionReason::new(
                        RejectionCode::ConformanceFailed,
                        format!(
                            "claimed tier {:?} exceeds evidence-supported tier {:?}",
                            claimed, evidenced
                        ),
                    );
                    self.degradation = Some(Degradation {
                        from_tier: claimed,
                        to_tier: effective,
                        reason,
                    });
                }

                self.effective_tier = Some(effective);
                self.evidence = Some(evidence);
                self.state = HandshakeState::Accepted;
            }
        }

        Ok(self.response())
    }

    /// Explicitly reject a Proposed handshake with a structured reason.
    ///
    /// Fails closed: `effective_tier` and `degradation` remain `None`.
    pub fn reject(&mut self, reason: RejectionReason) -> Result<NegotiationResponse, AdapterError> {
        if self.state != HandshakeState::Proposed {
            return Err(AdapterError::HandshakeAlreadyCompleted);
        }

        self.degradation = None;
        self.effective_tier = None;
        self.state = HandshakeState::Rejected { reason };

        Ok(self.response())
    }

    /// Authorize an operation only after an Accepted, evidence-backed
    /// handshake, only if it was declared, and only at the effective tier.
    pub fn authorize_operation(&self, operation: AdapterOperation) -> Result<(), AdapterError> {
        if self.state != HandshakeState::Accepted || self.evidence.is_none() {
            return Err(AdapterError::MissingConformanceEvidence);
        }

        if !self.request.supported_operations.contains(&operation) {
            return Err(AdapterError::OperationNotDeclared);
        }

        let actual = self
            .effective_tier
            .ok_or(AdapterError::MissingConformanceEvidence)?;

        authorize(actual, operation)
    }

    fn response(&self) -> NegotiationResponse {
        NegotiationResponse {
            message_id: self.request.message_id.clone(),
            schema_version: self.request.schema_version,
            state: self.state.clone(),
            negotiated_tier: if self.state == HandshakeState::Accepted {
                self.effective_tier
            } else {
                None
            },
            degradation: self.degradation.clone(),
        }
    }
}

/// Deterministic registry for one configured negotiation schema version.
///
/// Message IDs are correlation identifiers. Logical-operation deduplication
/// is exclusively keyed by the owner-defined five-dimensional namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiationRegistry {
    schema_version: NegotiationSchemaVersion,
    sessions: BTreeMap<MessageId, NegotiationSession>,
    idempotency_index: BTreeMap<IdempotencyNamespace, MessageId>,
}

impl NegotiationRegistry {
    pub fn new(schema_version: NegotiationSchemaVersion) -> Self {
        Self {
            schema_version,
            sessions: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
        }
    }

    pub fn schema_version(&self) -> NegotiationSchemaVersion {
        self.schema_version
    }

    /// Submit a negotiation request using its owner-defined idempotency
    /// namespace.
    ///
    /// 1. Same message ID and identical request: return the existing session
    ///    as a replay without modifying it.
    /// 2. Same message ID but different request: return
    ///    DuplicateNegotiationMessageId.
    /// 3. Different message ID but identical idempotency namespace: return
    ///    the first session as a replay without modifying it.
    ///
    /// All input invariants are revalidated before registry mutation.
    /// The namespace index is populated only when a new session is inserted.
    pub fn submit(&mut self, request: NegotiationRequest) -> Result<SubmitOutcome, AdapterError> {
        request.validate()?;

        if request.schema_version != self.schema_version {
            return Err(AdapterError::UnsupportedNegotiationSchema {
                expected: self.schema_version,
                received: request.schema_version,
            });
        }

        if let Some(existing) = self.sessions.get(&request.message_id) {
            if existing.request == request {
                return Ok(SubmitOutcome {
                    message_id: existing.request.message_id.clone(),
                    replayed: true,
                });
            }

            return Err(AdapterError::DuplicateNegotiationMessageId {
                message_id: request.message_id.as_str().to_owned(),
            });
        }

        if let Some(first_message_id) = self.idempotency_index.get(&request.idempotency) {
            if let Some(existing) = self.sessions.get(first_message_id) {
                if existing.request.declaration_fingerprint() != request.declaration_fingerprint() {
                    return Err(AdapterError::ReplayDeclarationMismatch {
                        message_id: first_message_id.as_str().to_owned(),
                    });
                }
            }
            return Ok(SubmitOutcome {
                message_id: first_message_id.clone(),
                replayed: true,
            });
        }

        let message_id = request.message_id.clone();
        let namespace = request.idempotency.clone();

        self.sessions
            .insert(message_id.clone(), NegotiationSession::proposed(request));
        self.idempotency_index.insert(namespace, message_id.clone());

        Ok(SubmitOutcome {
            message_id,
            replayed: false,
        })
    }

    /// Compatibility entry point returning the associated session ID.
    ///
    /// Call `submit` when the caller needs to distinguish a replay from
    /// a newly registered logical operation.
    pub fn propose(&mut self, request: NegotiationRequest) -> Result<MessageId, AdapterError> {
        self.submit(request).map(|outcome| outcome.message_id)
    }

    pub fn session(&self, message_id: &MessageId) -> Option<&NegotiationSession> {
        self.sessions.get(message_id)
    }

    pub fn session_mut(&mut self, message_id: &MessageId) -> Option<&mut NegotiationSession> {
        self.sessions.get_mut(message_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_namespace() -> IdempotencyNamespace {
        IdempotencyNamespace::new("authority", "tenant", "operation", "profile", "key")
            .expect("valid namespace")
    }

    fn valid_request() -> NegotiationRequest {
        NegotiationRequest::new(
            MessageId::new("message-test").expect("valid ID"),
            valid_namespace(),
            "adapter-test",
            CapabilityTier::Tier1,
            vec![AdapterOperation::SubmitScopedTelemetry],
            1,
        )
        .expect("valid request")
    }

    #[test]
    fn negotiation_submit_rejects_bypassed_invalid_request() {
        let mut registry = NegotiationRegistry::new(1);
        let mut request = valid_request();

        request.supported_operations.clear();

        assert_eq!(
            registry.submit(request),
            Err(AdapterError::InvalidNegotiationRequest {
                reason: "supported_operations must not be empty",
            })
        );
        assert!(registry.sessions.is_empty());
        assert!(registry.idempotency_index.is_empty());
    }

    #[test]
    fn negotiation_submit_rejects_bypassed_duplicate_operations() {
        let mut registry = NegotiationRegistry::new(1);
        let mut request = valid_request();
        request.supported_operations = vec![
            AdapterOperation::SubmitScopedTelemetry,
            AdapterOperation::SubmitScopedTelemetry,
        ];

        assert_eq!(
            registry.submit(request),
            Err(AdapterError::InvalidNegotiationRequest {
                reason: "supported_operations contains a duplicate operation",
            })
        );
        assert!(registry.sessions.is_empty());
    }

    #[test]
    fn negotiation_submit_rejects_bypassed_invalid_namespace() {
        let mut registry = NegotiationRegistry::new(1);
        let mut request = valid_request();
        request.idempotency.authority_ref = "   ".to_owned();

        assert_eq!(
            registry.submit(request),
            Err(AdapterError::InvalidNegotiationRequest {
                reason: "idempotency namespace dimensions must not be empty",
            })
        );
        assert!(registry.sessions.is_empty());
    }

    #[test]
    fn negotiation_submit_rejects_bypassed_whitespace_message_id() {
        let mut registry = NegotiationRegistry::new(1);
        let mut request = valid_request();
        request.message_id = MessageId("   ".to_owned());

        assert_eq!(
            registry.submit(request),
            Err(AdapterError::InvalidNegotiationMessageId {
                reason: "message ID must not be empty",
            })
        );
        assert!(registry.sessions.is_empty());
    }
}
