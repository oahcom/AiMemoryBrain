//! Backend-neutral durable Event Store contract.
//! 事件接收是持久化边界，不等于编译或 Canonical Memory Commit。

use memory_domain::{OpaqueId, ScopeRef, TimeValue};

/// Maximum byte length permitted for event-store identifier and metadata strings.
pub const MAX_IDENTIFIER_BYTES: usize = 512;

/// Validates an identifier or metadata string at the Event Store boundary.
///
/// Rejects empty/whitespace-only strings, lengths exceeding [`MAX_IDENTIFIER_BYTES`],
/// C0/C1 control characters, BiDi override/isolate controls, and Unicode Tag characters.
pub fn validate_identifier_str(value: &str) -> Result<(), EventStoreError> {
    if value.trim().is_empty() || value.len() > MAX_IDENTIFIER_BYTES {
        return Err(EventStoreError::InvalidEnvelope);
    }
    if value.chars().any(is_disallowed_control_or_bidi) {
        return Err(EventStoreError::InvalidEnvelope);
    }
    Ok(())
}

/// Returns true if `c` is a C0/C1 control character, BiDi control, or Unicode Tag.
pub fn is_disallowed_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        || matches!(c, '\u{E0000}'..='\u{E007F}')
}

/// Validates a `ScopeRef` including control-character, BiDi, and length checks.
pub fn validate_scope_ref(scope: &ScopeRef) -> Result<(), EventStoreError> {
    scope
        .validate()
        .map_err(|_| EventStoreError::ScopeMismatch)?;
    validate_identifier_str(scope.scope_id.as_str()).map_err(|_| EventStoreError::ScopeMismatch)?;
    validate_identifier_str(&scope.namespace_key).map_err(|_| EventStoreError::ScopeMismatch)?;
    Ok(())
}

/// Validates every field of an `EventEnvelope` at the Event Store boundary.
pub fn validate_event_envelope(envelope: &EventEnvelope) -> Result<(), EventStoreError> {
    validate_identifier_str(&envelope.event_kind)?;
    validate_identifier_str(&envelope.source_type)?;
    validate_identifier_str(envelope.source_id.as_str())?;
    validate_identifier_str(envelope.producer_actor_ref.as_str())?;
    validate_identifier_str(&envelope.payload_ref)?;
    validate_identifier_str(&envelope.payload_digest)?;
    validate_identifier_str(&envelope.idempotency_key)?;
    validate_identifier_str(&envelope.retention_class)?;
    validate_identifier_str(envelope.correlation_id.as_str())?;
    if envelope.scope_refs.is_empty() {
        return Err(EventStoreError::InvalidEnvelope);
    }
    for scope in &envelope.scope_refs {
        validate_scope_ref(scope).map_err(|_| EventStoreError::InvalidEnvelope)?;
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum EventClassification {
    Observed,
    Reported,
    Planned,
    Predicted,
    Attempted,
    Outcome,
    Administrative,
    Unknown,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct EventEnvelope {
    pub event_kind: String,
    pub source_type: String,
    pub source_id: OpaqueId,
    pub producer_actor_ref: OpaqueId,
    pub scope_refs: Vec<ScopeRef>,
    pub event_time: Option<TimeValue>,
    pub payload_ref: String,
    pub payload_digest: String,
    pub classification: EventClassification,
    pub idempotency_key: String,
    pub retention_class: String,
    pub correlation_id: OpaqueId,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct AcceptedReceipt {
    pub event_id: OpaqueId,
    pub receipt_id: OpaqueId,
    pub accepted_at: String,
    pub payload_digest: String,
    pub processing_state: ProcessingState,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Eq, PartialEq)]
pub enum ProcessingState {
    Pending,
    Suppressed,
    Processing,
    Compiled,
    DeadLetter,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventStoreError {
    CapacityUnavailable,
    IdempotencyConflict,
    ScopeMismatch,
    PermissionDenied,
    InvalidEnvelope,
    PayloadIntegrityMismatch,
    NotFoundOrNotVisible,
    TransactionUnavailable,
    /// Accepted events are durable. Any attempt to overwrite or delete an
    /// accepted event must fail closed.
    EventImmutable,
}

pub trait EventStore {
    /// Accepts an event as a durable, append-only operation.
    ///
    /// The implementation must validate the acceptance scope and envelope
    /// before writing. An invalid or mismatched scope must be rejected.
    ///
    /// Events are appended in a strictly increasing, contiguous sequence
    /// beginning at 1. Accepted events must never be overwritten or deleted.
    ///
    /// The idempotency identity is the pair
    /// `(producer_actor_ref, idempotency_key)`. Repeating that identity with
    /// the same payload digest must return the original receipt, preserving
    /// its event ID, receipt ID, acceptance time, and processing state.
    /// Repeating it with a different digest must return
    /// `EventStoreError::IdempotencyConflict` without modifying the original.
    ///
    /// The event classification and all other envelope fields must be
    /// persisted unchanged.
    ///
    /// A failed acceptance must have no partial side effects: it must not
    /// append an event, consume a sequence number, or modify existing events.
    fn accept(
        &mut self,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError>;

    /// Returns the original acceptance receipt when the event exists and is
    /// visible within the supplied scope.
    ///
    /// Repeated identical queries must return identical results. An event
    /// that does not exist or is outside the requested scope must return
    /// `Ok(None)` without disclosing its existence.
    ///
    /// Reading an event must not modify its envelope, classification,
    /// receipt, sequence number, or processing state.
    fn status(
        &self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<AcceptedReceipt>, EventStoreError>;

    /// Returns the original acceptance receipt for an existing event visible
    /// within the supplied scope.
    ///
    /// Replay is an idempotent read of the original acceptance, not a new
    /// acceptance or a request to execute processing again. It must preserve
    /// the original event ID, receipt ID, acceptance time, and processing
    /// state.
    ///
    /// Repeated replay requests must return the same receipt without
    /// appending events, changing sequence numbers, or modifying persisted
    /// envelope fields. An event that does not exist or is not visible must
    /// return `EventStoreError::NotFoundOrNotVisible`.
    fn replay(
        &mut self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{OpaqueId, ScopeKind};

    fn id(v: &str) -> OpaqueId {
        OpaqueId::new(v).unwrap()
    }
    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: id("s1"),
            scope_kind: ScopeKind::User,
            namespace_key: "user:s1".into(),
        }
    }

    #[test]
    fn accepted_receipt_is_not_a_compilation_receipt() {
        let receipt = AcceptedReceipt {
            event_id: id("e1"),
            receipt_id: id("r1"),
            accepted_at: "now".into(),
            payload_digest: "d1".into(),
            processing_state: ProcessingState::Pending,
        };
        assert_eq!(receipt.processing_state, ProcessingState::Pending);
    }

    #[test]
    fn envelope_requires_explicit_scope_and_idempotency_identity() {
        let envelope = EventEnvelope {
            event_kind: "observation".into(),
            source_type: "test".into(),
            source_id: id("source"),
            producer_actor_ref: id("actor"),
            scope_refs: vec![scope()],
            event_time: None,
            payload_ref: "payload".into(),
            payload_digest: "digest".into(),
            classification: EventClassification::Observed,
            idempotency_key: "op1".into(),
            retention_class: "default".into(),
            correlation_id: id("corr"),
        };
        assert_eq!(envelope.scope_refs.len(), 1);
        assert!(!envelope.idempotency_key.is_empty());
    }

    #[test]
    fn validate_identifier_rejects_control_bidi_unicode_tags_and_oversized() {
        assert_eq!(validate_identifier_str("ok-id_123:abc"), Ok(()));
        assert_eq!(
            validate_identifier_str("   "),
            Err(EventStoreError::InvalidEnvelope)
        );
        assert_eq!(
            validate_identifier_str("bad\x00id"),
            Err(EventStoreError::InvalidEnvelope)
        );
        assert_eq!(
            validate_identifier_str("bad\u{202E}bidi"),
            Err(EventStoreError::InvalidEnvelope)
        );
        assert_eq!(
            validate_identifier_str("bad\u{2066}isolate"),
            Err(EventStoreError::InvalidEnvelope)
        );
        assert_eq!(
            validate_identifier_str("bad\u{E0001}tag"),
            Err(EventStoreError::InvalidEnvelope)
        );
        let too_long = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
        assert_eq!(
            validate_identifier_str(&too_long),
            Err(EventStoreError::InvalidEnvelope)
        );
    }
}

pub mod acceptance;
pub use acceptance::{decide_acceptance, AcceptanceDecision, ExistingAcceptance};

pub mod admission;
pub mod compiler_input;
pub mod publication_fence;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod uow_ports;
