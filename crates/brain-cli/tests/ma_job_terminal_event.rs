use memory_domain::{OpaqueId, ScopeKind, ScopeRef, TimeValue};
use memory_event_store::{
    AcceptedReceipt, EventClassification, EventEnvelope, EventStore, EventStoreError,
    ProcessingState,
};
use memory_event_store_sqlite::SqliteEventStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

struct MaJobTerminalEvent {
    job_id: String,
    terminal_state: String,
    exit_code: Option<i32>,
    finished_at: String,
}

struct MappedMaJobTerminalEvent {
    envelope: EventEnvelope,
    serialized_payload: String,
}

fn opaque_id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test ID must be valid")
}

fn test_scope() -> ScopeRef {
    ScopeRef {
        scope_id: opaque_id("scope-ma-job-terminal"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:ma-job-terminal-tests".to_owned(),
    }
}

fn payload_digest(payload: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(payload))
}

fn map_ma_job_terminal(event: &MaJobTerminalEvent) -> MappedMaJobTerminalEvent {
    let payload = json!({
        "job_id": event.job_id,
        "terminal_state": event.terminal_state,
        "exit_code": event.exit_code,
        "finished_at": event.finished_at,
    });
    let serialized_payload =
        serde_json::to_string(&payload).expect("terminal payload must serialize");
    let digest = payload_digest(serialized_payload.as_bytes());

    MappedMaJobTerminalEvent {
        envelope: EventEnvelope {
            event_kind: "job.terminal".to_owned(),
            source_type: "ma".to_owned(),
            source_id: opaque_id(&event.job_id),
            producer_actor_ref: opaque_id("ma:job-runner"),
            scope_refs: vec![test_scope()],
            event_time: Some(TimeValue::Instant(event.finished_at.clone())),
            payload_ref: format!("ma://payloads/{digest}"),
            payload_digest: digest,
            classification: EventClassification::Outcome,
            idempotency_key: format!("ma:job.terminal:{}", event.job_id),
            retention_class: "operational".to_owned(),
            correlation_id: opaque_id(&format!("ma-job:{}", event.job_id)),
        },
        serialized_payload,
    }
}

fn terminal_event() -> MaJobTerminalEvent {
    MaJobTerminalEvent {
        job_id: "job-1944-001".to_owned(),
        terminal_state: "succeeded".to_owned(),
        exit_code: Some(0),
        finished_at: "2026-12-02T11:45:00Z".to_owned(),
    }
}

fn assert_same_receipt(left: &AcceptedReceipt, right: &AcceptedReceipt) {
    assert_eq!(left.event_id.as_str(), right.event_id.as_str());
    assert_eq!(left.receipt_id.as_str(), right.receipt_id.as_str());
    assert_eq!(left.accepted_at, right.accepted_at);
    assert_eq!(left.payload_digest, right.payload_digest);
    assert!(matches!(
        (&left.processing_state, &right.processing_state),
        (ProcessingState::Pending, ProcessingState::Pending)
    ));
}

#[test]
fn ma_job_terminal_event_maps_to_outcome_envelope() {
    let event = terminal_event();
    let mapped = map_ma_job_terminal(&event);
    let envelope = mapped.envelope;

    assert_eq!(envelope.event_kind, "job.terminal");
    assert_eq!(envelope.classification, EventClassification::Outcome);
    assert_eq!(envelope.source_type, "ma");
    assert_eq!(envelope.source_id.as_str(), event.job_id);
    assert_eq!(envelope.producer_actor_ref.as_str(), "ma:job-runner");
    assert_eq!(envelope.scope_refs.len(), 1);
    assert_eq!(
        envelope.scope_refs[0].scope_id.as_str(),
        "scope-ma-job-terminal"
    );
    assert!(matches!(
        envelope.event_time,
        Some(TimeValue::Instant(ref value)) if value == &event.finished_at
    ));
    assert!(envelope.payload_ref.starts_with("ma://payloads/sha256:"));
    assert!(envelope.payload_digest.starts_with("sha256:"));
    assert_eq!(
        envelope.idempotency_key,
        format!("ma:job.terminal:{}", event.job_id)
    );
    assert_eq!(envelope.retention_class, "operational");
    assert_eq!(
        envelope.correlation_id.as_str(),
        format!("ma-job:{}", event.job_id)
    );
}

#[test]
fn ma_job_terminal_payload_is_serialized_and_sha256_bound() {
    let event = terminal_event();
    let mapped = map_ma_job_terminal(&event);
    let payload: Value = serde_json::from_str(&mapped.serialized_payload)
        .expect("serialized terminal payload must be valid JSON");

    assert_eq!(payload["job_id"], event.job_id);
    assert_eq!(payload["terminal_state"], event.terminal_state);
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(payload["finished_at"], event.finished_at);
    assert_eq!(
        mapped.envelope.payload_digest,
        payload_digest(mapped.serialized_payload.as_bytes())
    );
    assert_eq!(
        mapped.envelope.payload_ref,
        format!("ma://payloads/{}", mapped.envelope.payload_digest)
    );
}

#[test]
fn ma_job_terminal_event_is_accepted_and_queryable() {
    let scope = test_scope();
    let mapped = map_ma_job_terminal(&terminal_event());
    let expected_digest = mapped.envelope.payload_digest.clone();
    let mut store = SqliteEventStore::in_memory().expect("in-memory event store must open");

    let receipt = EventStore::accept(&mut store, mapped.envelope, std::slice::from_ref(&scope))
        .expect("mapped terminal event must be accepted");

    assert!(matches!(receipt.processing_state, ProcessingState::Pending));
    assert_eq!(receipt.payload_digest, expected_digest);

    let status = store
        .status(&receipt.event_id, &[scope])
        .expect("status query must succeed")
        .expect("accepted event must be queryable");
    assert_same_receipt(&receipt, &status);
}

#[test]
fn ma_job_terminal_event_acceptance_is_idempotent_and_rejects_digest_conflicts() {
    let scope = test_scope();
    let event = terminal_event();
    let first_envelope = map_ma_job_terminal(&event).envelope;
    let duplicate_envelope = map_ma_job_terminal(&event).envelope;
    let mut store = SqliteEventStore::in_memory().expect("in-memory event store must open");

    let first = EventStore::accept(&mut store, first_envelope, std::slice::from_ref(&scope))
        .expect("first terminal event acceptance must succeed");
    let duplicate =
        EventStore::accept(&mut store, duplicate_envelope, std::slice::from_ref(&scope))
            .expect("identical terminal event acceptance must be idempotent");

    assert_same_receipt(&first, &duplicate);

    let conflicting_event = MaJobTerminalEvent {
        terminal_state: "failed".to_owned(),
        exit_code: Some(1),
        ..event
    };
    let conflicting_envelope = map_ma_job_terminal(&conflicting_event).envelope;
    assert_eq!(
        EventStore::accept(&mut store, conflicting_envelope, &[scope]),
        Err(EventStoreError::IdempotencyConflict)
    );
}
