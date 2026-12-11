//! Lines: 206 — pure preflight for EventStore acceptance; persistence remains backend-owned.
use memory_domain::{scopes_intersect, OpaqueId, ScopeRef};

use crate::{
    validate_event_envelope, validate_scope_ref, AcceptedReceipt, EventEnvelope, EventStoreError,
};

/// One existing idempotency record supplied by the authoritative backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExistingAcceptance {
    pub producer_actor_ref: OpaqueId,
    pub idempotency_key: String,
    pub payload_digest: String,
    pub receipt: AcceptedReceipt,
}

/// A new append or an exact replay of the original acceptance receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptanceDecision {
    Append,
    Replay(AcceptedReceipt),
}

/// Validates the envelope and resolves its idempotency identity without I/O.
///
/// `authorized_scope` must already have been authorized by the caller's policy
/// boundary. This function checks its structure and intersection only. The
/// backend must make this decision and the append/unique-key write atomic.
pub fn decide_acceptance(
    envelope: &EventEnvelope,
    authorized_scope: &[ScopeRef],
    existing: &[ExistingAcceptance],
) -> Result<AcceptanceDecision, EventStoreError> {
    if authorized_scope.is_empty()
        || authorized_scope
            .iter()
            .any(|scope| validate_scope_ref(scope).is_err())
    {
        return Err(EventStoreError::ScopeMismatch);
    }

    validate_event_envelope(envelope)?;

    if !scopes_intersect(&envelope.scope_refs, authorized_scope) {
        return Err(EventStoreError::ScopeMismatch);
    }

    let mut match_record = None;
    for record in existing.iter().filter(|record| {
        record.producer_actor_ref == envelope.producer_actor_ref
            && record.idempotency_key == envelope.idempotency_key
    }) {
        if match_record.is_some() {
            return Err(EventStoreError::TransactionUnavailable);
        }
        match_record = Some(record);
    }

    match match_record {
        None => Ok(AcceptanceDecision::Append),
        Some(record) if record.payload_digest == envelope.payload_digest => {
            Ok(AcceptanceDecision::Replay(record.receipt.clone()))
        }
        Some(_) => Err(EventStoreError::IdempotencyConflict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventClassification, ProcessingState};

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid test id")
    }

    fn scope(value: &str) -> ScopeRef {
        ScopeRef {
            scope_id: id(value),
            scope_kind: memory_domain::ScopeKind::User,
            namespace_key: format!("user:{value}"),
        }
    }

    fn envelope(key: &str, digest: &str, scope_name: &str) -> EventEnvelope {
        EventEnvelope {
            event_kind: "observation".into(),
            source_type: "test".into(),
            source_id: id("source"),
            producer_actor_ref: id("actor"),
            scope_refs: vec![scope(scope_name)],
            event_time: None,
            payload_ref: "payload-ref".into(),
            payload_digest: digest.into(),
            classification: EventClassification::Observed,
            idempotency_key: key.into(),
            retention_class: "default".into(),
            correlation_id: id("correlation"),
        }
    }

    fn prior(key: &str, digest: &str) -> ExistingAcceptance {
        ExistingAcceptance {
            producer_actor_ref: id("actor"),
            idempotency_key: key.into(),
            payload_digest: digest.into(),
            receipt: AcceptedReceipt {
                event_id: id("event-1"),
                receipt_id: id("receipt-1"),
                accepted_at: "accepted-at".into(),
                payload_digest: digest.into(),
                processing_state: ProcessingState::Pending,
            },
        }
    }

    #[test]
    fn new_valid_identity_is_appendable() {
        assert_eq!(
            decide_acceptance(&envelope("key", "digest", "s1"), &[scope("s1")], &[]),
            Ok(AcceptanceDecision::Append)
        );
    }

    #[test]
    fn same_actor_key_and_digest_replays_original_receipt() {
        let record = prior("key", "digest");
        assert_eq!(
            decide_acceptance(
                &envelope("key", "digest", "s1"),
                &[scope("s1")],
                std::slice::from_ref(&record)
            ),
            Ok(AcceptanceDecision::Replay(record.receipt))
        );
    }

    #[test]
    fn same_actor_key_with_different_digest_conflicts() {
        assert_eq!(
            decide_acceptance(
                &envelope("key", "changed", "s1"),
                &[scope("s1")],
                &[prior("key", "digest")]
            ),
            Err(EventStoreError::IdempotencyConflict)
        );
    }

    #[test]
    fn scope_is_checked_before_idempotency_replay() {
        assert_eq!(
            decide_acceptance(
                &envelope("key", "digest", "other"),
                &[scope("s1")],
                &[prior("key", "digest")]
            ),
            Err(EventStoreError::ScopeMismatch)
        );
    }

    #[test]
    fn empty_or_invalid_authorized_scope_fails_closed() {
        assert_eq!(
            decide_acceptance(&envelope("key", "digest", "s1"), &[], &[]),
            Err(EventStoreError::ScopeMismatch)
        );
        let invalid = ScopeRef {
            scope_id: id("s1"),
            scope_kind: memory_domain::ScopeKind::User,
            namespace_key: String::new(),
        };
        assert_eq!(
            decide_acceptance(&envelope("key", "digest", "s1"), &[invalid], &[]),
            Err(EventStoreError::ScopeMismatch)
        );
    }

    #[test]
    fn malformed_envelope_fails_closed() {
        let mut item = envelope("key", "digest", "s1");
        item.payload_digest.clear();
        assert_eq!(
            decide_acceptance(&item, &[scope("s1")], &[]),
            Err(EventStoreError::InvalidEnvelope)
        );
    }

    #[test]
    fn duplicate_identity_in_existing_snapshot_fails_closed() {
        assert_eq!(
            decide_acceptance(
                &envelope("key", "digest", "s1"),
                &[scope("s1")],
                &[prior("key", "digest"), prior("key", "digest")]
            ),
            Err(EventStoreError::TransactionUnavailable)
        );
    }

    #[test]
    fn control_chars_and_bidi_in_envelope_or_scope_fail_closed() {
        let mut item = envelope("key\x00bad", "digest", "s1");
        assert_eq!(
            decide_acceptance(&item, &[scope("s1")], &[]),
            Err(EventStoreError::InvalidEnvelope)
        );

        item.idempotency_key = "key".into();
        item.source_id = OpaqueId::new("src\u{202E}bidi").unwrap();
        assert_eq!(
            decide_acceptance(&item, &[scope("s1")], &[]),
            Err(EventStoreError::InvalidEnvelope)
        );

        let bad_scope = ScopeRef {
            scope_id: id("s1"),
            scope_kind: memory_domain::ScopeKind::User,
            namespace_key: "user:\u{E0001}s1".into(),
        };
        assert_eq!(
            decide_acceptance(&envelope("key", "digest", "s1"), &[bad_scope], &[]),
            Err(EventStoreError::ScopeMismatch)
        );
    }
}
