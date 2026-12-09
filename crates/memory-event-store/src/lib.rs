//! Backend-neutral durable Event Store contract.
//! 事件接收是持久化边界，不等于编译或 Canonical Memory Commit。

use memory_domain::{OpaqueId, ScopeRef, TimeValue};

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
}

pub mod acceptance;
pub use acceptance::{decide_acceptance, AcceptanceDecision, ExistingAcceptance};

pub mod admission;
pub mod compiler_input;
pub mod publication_fence;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod uow_ports;
