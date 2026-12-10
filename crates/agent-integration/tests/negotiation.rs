use agent_integration::negotiation::{
    AcknowledgementStatus, ConformanceEvidence, HandshakeState, IdempotencyNamespace, MessageId,
    NegotiationRegistry, NegotiationRequest, RejectionCode, RejectionReason, SubmitOutcome,
    IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN, MESSAGE_ID_MAX_LEN,
};
use agent_integration::{AdapterError, AdapterOperation, CapabilityTier};

const SCHEMA_VERSION: u32 = 1;

fn all_operations() -> Vec<AdapterOperation> {
    vec![
        AdapterOperation::SubmitScopedTelemetry,
        AdapterOperation::RequestActiveRecall,
        AdapterOperation::InsertMiddlewareMemorySlot,
        AdapterOperation::AttestMiddlewareApplication,
        AdapterOperation::ObserveFullInferenceBoundary,
        AdapterOperation::ApplyFullBoundaryMemory,
        AdapterOperation::AttestFullBoundaryApplication,
        AdapterOperation::ReconcileSnapshotAndDelta,
    ]
}

fn tier_two_operations() -> Vec<AdapterOperation> {
    vec![
        AdapterOperation::SubmitScopedTelemetry,
        AdapterOperation::RequestActiveRecall,
        AdapterOperation::InsertMiddlewareMemorySlot,
        AdapterOperation::AttestMiddlewareApplication,
    ]
}

fn tier_three_operations() -> Vec<AdapterOperation> {
    vec![
        AdapterOperation::SubmitScopedTelemetry,
        AdapterOperation::RequestActiveRecall,
    ]
}

fn namespace(key: &str) -> IdempotencyNamespace {
    IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "negotiation.submit",
        "profile-v1",
        key,
    )
    .expect("valid idempotency namespace")
}

fn request(
    message_id: &str,
    tier: CapabilityTier,
    operations: Vec<AdapterOperation>,
) -> NegotiationRequest {
    request_with_namespace(message_id, namespace("operation-test"), tier, operations)
}

fn request_with_namespace(
    message_id: &str,
    idempotency: IdempotencyNamespace,
    tier: CapabilityTier,
    operations: Vec<AdapterOperation>,
) -> NegotiationRequest {
    NegotiationRequest::new(
        MessageId::new(message_id).expect("valid message ID"),
        idempotency,
        "adapter-test",
        tier,
        operations,
        SCHEMA_VERSION,
    )
    .expect("valid negotiation request")
}

fn tier_one_evidence() -> ConformanceEvidence {
    ConformanceEvidence::new(CapabilityTier::Tier1, "evidence-tier-1").expect("valid evidence")
}

fn tier_two_evidence() -> ConformanceEvidence {
    ConformanceEvidence::new(CapabilityTier::Tier2, "evidence-tier-2").expect("valid evidence")
}

#[test]
fn proposed_handshake_is_accepted_with_matching_conformance_evidence() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let outcome = registry
        .submit(request(
            "message-accepted-1",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    assert!(!outcome.replayed);
    let message_id = outcome.message_id;
    let session = registry.session_mut(&message_id).expect("session exists");

    assert_eq!(session.state(), &HandshakeState::Proposed);
    let received_ack = session.acknowledgement();
    assert_eq!(received_ack.status, AcknowledgementStatus::Received);
    received_ack
        .validate_for(session)
        .expect("Received acknowledgement matches Proposed");

    let response = session
        .complete_conformance(Some(tier_one_evidence()))
        .expect("conformance completion");

    assert_eq!(response.state, HandshakeState::Accepted);
    assert_eq!(response.negotiated_tier, Some(CapabilityTier::Tier1));
    assert_eq!(response.degradation, None);
    assert_eq!(session.state(), &HandshakeState::Accepted);

    let accepted_ack = session.acknowledgement();
    assert_eq!(accepted_ack.status, AcknowledgementStatus::Accepted);
    accepted_ack
        .validate_for(session)
        .expect("Accepted acknowledgement matches Accepted");

    for operation in all_operations() {
        assert_eq!(session.authorize_operation(operation), Ok(()));
    }
}

#[test]
fn rejection_contains_structured_reason_and_cannot_be_silently_accepted() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let message_id = registry
        .propose(request(
            "message-rejected-1",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    let session = registry.session_mut(&message_id).expect("session exists");

    let reason = RejectionReason::new(
        RejectionCode::ConformanceFailed,
        "the required inference boundary attestation was not demonstrated",
    );

    let response = session.reject(reason.clone()).expect("explicit rejection");

    assert_eq!(
        response.state,
        HandshakeState::Rejected {
            reason: reason.clone()
        }
    );
    assert_eq!(response.negotiated_tier, None);
    assert_eq!(session.effective_tier(), None);
    assert_eq!(response.degradation, None);
    assert_eq!(session.degradation(), None);

    let rejected_ack = session.acknowledgement();
    assert_eq!(rejected_ack.status, AcknowledgementStatus::Rejected);
    rejected_ack
        .validate_for(session)
        .expect("Rejected acknowledgement matches Rejected");

    assert_eq!(
        session.complete_conformance(Some(tier_one_evidence())),
        Err(AdapterError::HandshakeAlreadyCompleted)
    );

    assert_eq!(
        session.authorize_operation(AdapterOperation::SubmitScopedTelemetry),
        Err(AdapterError::MissingConformanceEvidence)
    );
}

#[test]
fn missing_conformance_evidence_rejects_fail_closed_without_tier_three() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let message_id = registry
        .propose(request(
            "message-no-evidence",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    let session = registry.session_mut(&message_id).expect("session exists");

    let response = session
        .complete_conformance(None)
        .expect("missing evidence becomes explicit rejection");

    match response.state {
        HandshakeState::Rejected { reason } => {
            assert_eq!(reason.code, RejectionCode::MissingConformanceEvidence);
            assert!(!reason.detail.is_empty());
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    assert_eq!(session.effective_tier(), None);
    assert_eq!(response.degradation, None);
    assert_eq!(session.degradation(), None);
    assert_eq!(response.negotiated_tier, None);

    for operation in all_operations() {
        assert_eq!(
            session.authorize_operation(operation),
            Err(AdapterError::MissingConformanceEvidence)
        );
    }
}

#[test]
fn message_id_rejects_empty_value() {
    assert_eq!(
        MessageId::new(""),
        Err(AdapterError::InvalidNegotiationMessageId {
            reason: "message ID must not be empty"
        })
    );
}

#[test]
fn message_id_rejects_whitespace_only_value() {
    assert_eq!(
        MessageId::new("   "),
        Err(AdapterError::InvalidNegotiationMessageId {
            reason: "message ID must not be empty"
        })
    );
}

#[test]
fn message_id_rejects_value_over_maximum_length() {
    let value = "x".repeat(MESSAGE_ID_MAX_LEN + 1);

    assert_eq!(
        MessageId::new(value),
        Err(AdapterError::InvalidNegotiationMessageId {
            reason: "message ID exceeds MESSAGE_ID_MAX_LEN"
        })
    );
}

#[test]
fn message_id_rejects_non_ascii_value() {
    assert_eq!(
        MessageId::new("message-é"),
        Err(AdapterError::InvalidNegotiationMessageId {
            reason: "message ID must contain only visible ASCII bytes"
        })
    );
}

#[test]
fn message_id_rejects_control_characters() {
    assert_eq!(
        MessageId::new("message\nid"),
        Err(AdapterError::InvalidNegotiationMessageId {
            reason: "message ID must contain only visible ASCII bytes"
        })
    );
}

#[test]
fn message_id_accepts_visible_ascii_at_maximum_length() {
    let value = "x".repeat(MESSAGE_ID_MAX_LEN);
    let id = MessageId::new(value.clone()).expect("maximum length is valid");

    assert_eq!(id.as_str(), value);
}

#[test]
fn claimed_tier_above_evidence_is_accepted_only_at_evidence_supported_tier() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let message_id = registry
        .propose(request(
            "message-tier-reduction",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    let session = registry.session_mut(&message_id).expect("session exists");

    let response = session
        .complete_conformance(Some(tier_two_evidence()))
        .expect("evidence-backed tier reduction");

    assert_eq!(response.state, HandshakeState::Accepted);
    assert_eq!(response.negotiated_tier, Some(CapabilityTier::Tier2));

    let degradation = response
        .degradation
        .expect("higher claim must be explicitly reduced");
    assert_eq!(degradation.from_tier, CapabilityTier::Tier1);
    assert_eq!(degradation.to_tier, CapabilityTier::Tier2);
    assert_eq!(degradation.reason.code, RejectionCode::ConformanceFailed);

    for operation in [
        AdapterOperation::ObserveFullInferenceBoundary,
        AdapterOperation::ApplyFullBoundaryMemory,
        AdapterOperation::AttestFullBoundaryApplication,
        AdapterOperation::ReconcileSnapshotAndDelta,
    ] {
        assert_eq!(
            session.authorize_operation(operation),
            Err(AdapterError::TierInsufficient {
                required: CapabilityTier::Tier1,
                actual: CapabilityTier::Tier2,
            })
        );
    }

    for operation in tier_two_operations() {
        assert_eq!(session.authorize_operation(operation), Ok(()));
    }
}

#[test]
fn tier_two_degradation_rejects_every_tier_one_only_operation() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let message_id = registry
        .propose(request(
            "message-tier-two",
            CapabilityTier::Tier2,
            tier_two_operations(),
        ))
        .expect("proposal accepted");

    let session = registry.session_mut(&message_id).expect("session exists");

    session
        .complete_conformance(Some(tier_two_evidence()))
        .expect("Tier2 conformance accepted");

    let tier_one_only_operations = [
        AdapterOperation::ObserveFullInferenceBoundary,
        AdapterOperation::ApplyFullBoundaryMemory,
        AdapterOperation::AttestFullBoundaryApplication,
        AdapterOperation::ReconcileSnapshotAndDelta,
    ];

    for operation in tier_one_only_operations {
        assert_eq!(
            session.authorize_operation(operation),
            Err(AdapterError::OperationNotDeclared)
        );
    }
}

#[test]
fn tier_three_effective_tier_cannot_execute_tier_two_or_tier_one_operations() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let message_id = registry
        .propose(request(
            "message-tier-three",
            CapabilityTier::Tier3,
            tier_three_operations(),
        ))
        .expect("proposal accepted");

    let session = registry.session_mut(&message_id).expect("session exists");

    let evidence =
        ConformanceEvidence::new(CapabilityTier::Tier3, "evidence-tier-3").expect("valid evidence");

    session
        .complete_conformance(Some(evidence))
        .expect("Tier3 conformance accepted");

    for operation in tier_three_operations() {
        assert_eq!(session.authorize_operation(operation), Ok(()));
    }

    for operation in [
        AdapterOperation::InsertMiddlewareMemorySlot,
        AdapterOperation::AttestMiddlewareApplication,
        AdapterOperation::ObserveFullInferenceBoundary,
        AdapterOperation::ApplyFullBoundaryMemory,
        AdapterOperation::AttestFullBoundaryApplication,
        AdapterOperation::ReconcileSnapshotAndDelta,
    ] {
        assert_eq!(
            session.authorize_operation(operation),
            Err(AdapterError::OperationNotDeclared)
        );
    }
}

#[test]
fn lower_tier_cannot_execute_operation_even_when_request_can_name_it() {
    assert_eq!(
        NegotiationRequest::new(
            MessageId::new("message-invalid-tier-claim").expect("valid ID"),
            namespace("invalid-tier-operation"),
            "adapter-test",
            CapabilityTier::Tier3,
            vec![AdapterOperation::ApplyFullBoundaryMemory],
            SCHEMA_VERSION,
        ),
        Err(AdapterError::TierInsufficient {
            required: CapabilityTier::Tier1,
            actual: CapabilityTier::Tier3,
        })
    );
}

#[test]
fn same_message_id_same_declaration_is_an_idempotent_replay() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let first_request = request(
        "message-replay-same",
        CapabilityTier::Tier1,
        all_operations(),
    );

    let first = registry
        .submit(first_request.clone())
        .expect("first submission accepted");

    assert_eq!(
        first,
        SubmitOutcome {
            message_id: MessageId::new("message-replay-same").expect("valid ID"),
            replayed: false,
        }
    );

    let session = registry
        .session(&first.message_id)
        .expect("original session exists")
        .clone();

    let replay = registry
        .submit(first_request)
        .expect("identical request is a replay");

    assert_eq!(
        replay,
        SubmitOutcome {
            message_id: first.message_id.clone(),
            replayed: true,
        }
    );

    assert_eq!(
        registry.session(&first.message_id),
        Some(&session),
        "replay must not modify the existing session"
    );
}

#[test]
fn same_message_id_different_request_is_rejected() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    registry
        .submit(request(
            "message-conflict",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    let conflicting = request(
        "message-conflict",
        CapabilityTier::Tier1,
        tier_two_operations(),
    );

    assert_eq!(
        registry.submit(conflicting),
        Err(AdapterError::DuplicateNegotiationMessageId {
            message_id: "message-conflict".to_owned(),
        })
    );
}

#[test]
fn same_message_id_different_declaration_is_rejected() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    let first = request("message-conflict", CapabilityTier::Tier1, all_operations());

    registry.submit(first).expect("first submission accepted");

    let conflicting = request(
        "message-conflict",
        CapabilityTier::Tier1,
        tier_two_operations(),
    );

    assert_eq!(
        registry.submit(conflicting),
        Err(AdapterError::DuplicateNegotiationMessageId {
            message_id: "message-conflict".to_owned(),
        })
    );
}

#[test]
fn same_message_id_different_idempotency_namespace_is_rejected() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    registry
        .submit(request_with_namespace(
            "message-namespace-conflict",
            namespace("operation-first"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    let conflicting = request_with_namespace(
        "message-namespace-conflict",
        namespace("operation-second"),
        CapabilityTier::Tier1,
        all_operations(),
    );

    assert_eq!(
        registry.submit(conflicting),
        Err(AdapterError::DuplicateNegotiationMessageId {
            message_id: "message-namespace-conflict".to_owned(),
        })
    );
}

#[test]
fn same_namespace_different_message_id_returns_first_session() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    let first = registry
        .submit(request_with_namespace(
            "message-first",
            namespace("logical-operation-1"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    assert!(!first.replayed);

    let original_session = registry
        .session(&first.message_id)
        .expect("first session exists")
        .clone();

    let replay = registry
        .submit(request_with_namespace(
            "message-second",
            namespace("logical-operation-1"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("same namespace is a replay");

    assert_eq!(
        replay,
        SubmitOutcome {
            message_id: first.message_id.clone(),
            replayed: true,
        }
    );

    assert!(registry
        .session(&MessageId::new("message-second").expect("valid ID"))
        .is_none());

    assert_eq!(registry.session(&first.message_id), Some(&original_session));
}

#[test]
fn different_message_id_same_namespace_returns_first_session_as_replay() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    let first = registry
        .submit(request_with_namespace(
            "message-first",
            namespace("logical-operation-1"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    assert!(!first.replayed);

    let original_session = registry
        .session(&first.message_id)
        .expect("first session exists")
        .clone();

    let replay = registry
        .submit(request_with_namespace(
            "message-second",
            namespace("logical-operation-1"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("same namespace is a replay");

    assert_eq!(
        replay,
        SubmitOutcome {
            message_id: first.message_id.clone(),
            replayed: true,
        }
    );

    assert!(registry
        .session(&MessageId::new("message-second").expect("valid ID"))
        .is_none());

    assert_eq!(registry.session(&first.message_id), Some(&original_session));
}

#[test]
fn namespace_replay_does_not_depend_on_message_id() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    let first = registry
        .submit(request_with_namespace(
            "correlation-a",
            namespace("logical-operation-correlation"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    let replay = registry
        .submit(request_with_namespace(
            "correlation-b",
            namespace("logical-operation-correlation"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("namespace identifies the same logical operation");

    assert_eq!(replay.message_id, first.message_id);
    assert!(replay.replayed);
}

#[test]
fn idempotency_namespace_rejects_each_invalid_dimension() {
    let invalid_values = ["", "   ", "\t"];

    for invalid in invalid_values {
        assert!(IdempotencyNamespace::new(
            invalid,
            "tenant-test",
            "operation",
            "profile-v1",
            "key-test",
        )
        .is_err());

        assert!(IdempotencyNamespace::new(
            "authority-test",
            invalid,
            "operation",
            "profile-v1",
            "key-test",
        )
        .is_err());

        assert!(IdempotencyNamespace::new(
            "authority-test",
            "tenant-test",
            invalid,
            "profile-v1",
            "key-test",
        )
        .is_err());

        assert!(IdempotencyNamespace::new(
            "authority-test",
            "tenant-test",
            "operation",
            invalid,
            "key-test",
        )
        .is_err());

        assert!(IdempotencyNamespace::new(
            "authority-test",
            "tenant-test",
            "operation",
            "profile-v1",
            invalid,
        )
        .is_err());
    }

    let oversized = "x".repeat(IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN + 1);

    assert!(IdempotencyNamespace::new(
        oversized.clone(),
        "tenant-test",
        "operation",
        "profile-v1",
        "key-test",
    )
    .is_err());

    assert!(IdempotencyNamespace::new(
        "authority-test",
        oversized.clone(),
        "operation",
        "profile-v1",
        "key-test",
    )
    .is_err());

    assert!(IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        oversized.clone(),
        "profile-v1",
        "key-test",
    )
    .is_err());

    assert!(IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "operation",
        oversized.clone(),
        "key-test",
    )
    .is_err());

    assert!(IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "operation",
        "profile-v1",
        oversized,
    )
    .is_err());
}

#[test]
fn idempotency_namespace_dimensions_are_independent() {
    let baseline = namespace("key-1");

    let changed_authority = IdempotencyNamespace::new(
        "authority-other",
        "tenant-test",
        "negotiation.submit",
        "profile-v1",
        "key-1",
    )
    .expect("valid namespace");

    let changed_tenant = IdempotencyNamespace::new(
        "authority-test",
        "tenant-other",
        "negotiation.submit",
        "profile-v1",
        "key-1",
    )
    .expect("valid namespace");

    let changed_operation = IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "negotiation.other",
        "profile-v1",
        "key-1",
    )
    .expect("valid namespace");

    let changed_profile = IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "negotiation.submit",
        "profile-v2",
        "key-1",
    )
    .expect("valid namespace");

    let changed_key = namespace("key-2");

    let variants = [
        changed_authority,
        changed_tenant,
        changed_operation,
        changed_profile,
        changed_key,
    ];

    for variant in variants {
        assert_ne!(baseline, variant);
    }
}

#[test]
fn idempotency_namespace_rejects_empty_dimension() {
    assert!(IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "",
        "profile-v1",
        "key-test",
    )
    .is_err());
}

#[test]
fn idempotency_namespace_rejects_whitespace_only_dimension() {
    assert!(IdempotencyNamespace::new(
        "authority-test",
        "   ",
        "operation",
        "profile-v1",
        "key-test",
    )
    .is_err());
}

#[test]
fn idempotency_namespace_rejects_dimension_over_maximum_length() {
    let oversized = "x".repeat(IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN + 1);

    assert!(IdempotencyNamespace::new(
        "authority-test",
        "tenant-test",
        "operation",
        "profile-v1",
        oversized,
    )
    .is_err());
}

#[test]
fn idempotency_namespace_accepts_dimension_at_maximum_length() {
    let maximum = "x".repeat(IDEMPOTENCY_NAMESPACE_FIELD_MAX_LEN);

    assert!(IdempotencyNamespace::new(
        maximum,
        "tenant-test",
        "operation",
        "profile-v1",
        "key-test",
    )
    .is_ok());
}

#[test]
fn schema_version_mismatch_is_rejected_before_registration() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let wrong_version_request = NegotiationRequest::new(
        MessageId::new("message-wrong-schema").expect("valid ID"),
        namespace("wrong-schema-operation"),
        "adapter-test",
        CapabilityTier::Tier1,
        all_operations(),
        SCHEMA_VERSION + 1,
    )
    .expect("request shape is valid");

    assert_eq!(
        registry.submit(wrong_version_request),
        Err(AdapterError::UnsupportedNegotiationSchema {
            expected: SCHEMA_VERSION,
            received: SCHEMA_VERSION + 1,
        })
    );
}

#[test]
fn acknowledgement_with_wrong_status_is_rejected() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let outcome = registry
        .submit(request(
            "message-ack-status",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    let session = registry
        .session(&outcome.message_id)
        .expect("session exists");

    let invalid_ack = agent_integration::negotiation::Acknowledgement {
        message_id: outcome.message_id.clone(),
        status: AcknowledgementStatus::Accepted,
    };

    assert_eq!(
        invalid_ack.validate_for(session),
        Err(AdapterError::InvalidAcknowledgement {
            reason: "acknowledgement status does not match handshake state"
        })
    );
}

#[test]
fn acknowledgement_with_wrong_message_id_is_rejected() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);
    let outcome = registry
        .submit(request(
            "message-ack-correlation",
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("proposal accepted");

    let session = registry
        .session(&outcome.message_id)
        .expect("session exists");

    let invalid_ack = agent_integration::negotiation::Acknowledgement {
        message_id: MessageId::new("different-message").expect("valid ID"),
        status: AcknowledgementStatus::Received,
    };

    assert_eq!(
        invalid_ack.validate_for(session),
        Err(AdapterError::InvalidAcknowledgement {
            reason: "acknowledgement message ID does not match the request"
        })
    );
}

#[test]
fn same_namespace_different_declaration_is_rejected_as_replay_mismatch() {
    let mut registry = NegotiationRegistry::new(SCHEMA_VERSION);

    let first = registry
        .submit(request_with_namespace(
            "message-orig",
            namespace("logical-op-fingerprint"),
            CapabilityTier::Tier1,
            all_operations(),
        ))
        .expect("first submission accepted");

    let original_session = registry
        .session(&first.message_id)
        .expect("original session exists")
        .clone();

    let tampered = request_with_namespace(
        "message-tampered",
        namespace("logical-op-fingerprint"),
        CapabilityTier::Tier2,
        tier_two_operations(),
    );

    assert_eq!(
        registry.submit(tampered),
        Err(AdapterError::ReplayDeclarationMismatch {
            message_id: "message-orig".to_owned(),
        })
    );
    assert!(registry
        .session(&MessageId::new("message-tampered").expect("valid ID"))
        .is_none());
    assert_eq!(registry.session(&first.message_id), Some(&original_session));
}
