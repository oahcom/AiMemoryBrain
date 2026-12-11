//! Compiler ingestion adapter over the real SQLite outbox.
//!
//! RT-19 removed the compiler's SQLite dependency, so these two real-store
//! tests live in the composition root while the adapter itself stays in the
//! compiler, generic over the `CompileIntent` port.

use memory_compiler::{accepted_event_from, CompilerError, IngestionStage};
use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::{PayloadEventStoreExt, SqliteEventStore};
use sha2::{Digest, Sha256};

fn raw_payload_digest(payload: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(payload.as_bytes()))
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifier should be valid")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:scope-1".into(),
    }
}

fn envelope(payload: &[u8]) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "compiler-test".into(),
        source_id: id("source-1"),
        producer_actor_ref: id("actor-1"),
        scope_refs: vec![scope()],
        event_time: None,
        payload_ref: "payload://source-1".into(),
        payload_digest: raw_payload_digest(
            std::str::from_utf8(payload).expect("test payload is utf-8"),
        ),
        classification: EventClassification::Observed,
        idempotency_key: "compile-test-1".into(),
        retention_class: "default".into(),
        correlation_id: id("correlation-1"),
    }
}

fn envelope_with_raw_payload_digest(payload: &[u8]) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "compiler-test".into(),
        source_id: id("source-1"),
        producer_actor_ref: id("actor-1"),
        scope_refs: vec![scope()],
        event_time: None,
        payload_ref: "payload://source-1".into(),
        payload_digest: format!("sha256:{:x}", Sha256::digest(payload)),
        classification: EventClassification::Observed,
        idempotency_key: "compile-test-1".into(),
        retention_class: "default".into(),
        correlation_id: id("correlation-1"),
    }
}

/// The positive path: accept, read the outbox, adapt, ingest. Every digest
/// the compiler sees must be the one the store issued, not one computed
/// alongside it.
#[test]
fn outbox_adapter_builds_accepted_event_from_real_acceptance() {
    let mut store = SqliteEventStore::in_memory().expect("store should open");
    let payload = b"A durable observation for compiler ingestion.";

    let receipt = store
        .accept_with_payload(envelope(payload), payload, &[scope()])
        .expect("accept should succeed");

    let pending = store
        .pending_compile_intents()
        .expect("outbox read should succeed");
    assert_eq!(pending.len(), 1);

    let accepted = accepted_event_from(&pending[0]).expect("adapter should accept real intent");

    assert_eq!(accepted.payload_digest, receipt.payload_digest);
    assert_eq!(accepted.receipt_id.0, receipt.receipt_id.as_str());
    assert_eq!(accepted.event_id.0, receipt.event_id.as_str());
    assert!(accepted.compile_intent_durable);

    let ingested = IngestionStage::run(accepted, 1).expect("ingestion should accept the event");
    assert_eq!(ingested.payload_digest, receipt.payload_digest);
}

/// Genuinely non-UTF-8 bytes can be accepted and retrieved intact, but
/// the compiler adapter rejects them rather than decoding them lossily.
#[test]
fn outbox_adapter_rejects_non_utf8_payload() {
    let mut store = SqliteEventStore::in_memory().expect("store should open");
    let payload = &[0xff, 0xfe];

    store
        .accept_with_payload(
            envelope_with_raw_payload_digest(payload),
            payload,
            &[scope()],
        )
        .expect("accept should succeed");

    let pending = store
        .pending_compile_intents()
        .expect("outbox read should succeed");

    assert_eq!(
        accepted_event_from(&pending[0]),
        Err(CompilerError::InvalidPayloadEncoding)
    );
}
