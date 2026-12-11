use memory_domain::{scopes_intersect, OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{
    AcceptedReceipt, EventClassification, EventEnvelope, EventStore, EventStoreError,
    ProcessingState,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct StreamEntry {
    sequence: u64,
    envelope: EventEnvelope,
    receipt: AcceptedReceipt,
}

struct StoredEvent {
    sequence: u64,
    envelope: EventEnvelope,
    receipt: AcceptedReceipt,
}

struct InMemoryEventStore {
    events: Vec<StoredEvent>,
}

impl InMemoryEventStore {
    fn new() -> Self {
        Self { events: Vec::new() }
    }

    fn overwrite(
        &mut self,
        _event_id: &OpaqueId,
        _envelope: EventEnvelope,
    ) -> Result<(), EventStoreError> {
        Err(EventStoreError::EventImmutable)
    }

    fn remove(&mut self, _event_id: &OpaqueId) -> Result<(), EventStoreError> {
        Err(EventStoreError::EventImmutable)
    }
}

trait AppendOnlyView {
    fn sequence_of(&self, event_id: &OpaqueId) -> Option<u64>;

    fn envelope_of(&self, event_id: &OpaqueId) -> Option<EventEnvelope>;

    fn stream(&self, scope: &[ScopeRef]) -> Vec<StreamEntry>;
}

impl AppendOnlyView for InMemoryEventStore {
    fn sequence_of(&self, event_id: &OpaqueId) -> Option<u64> {
        self.events
            .iter()
            .find(|entry| &entry.receipt.event_id == event_id)
            .map(|entry| entry.sequence)
    }

    fn envelope_of(&self, event_id: &OpaqueId) -> Option<EventEnvelope> {
        self.events
            .iter()
            .find(|entry| &entry.receipt.event_id == event_id)
            .map(|entry| entry.envelope.clone())
    }

    fn stream(&self, scope: &[ScopeRef]) -> Vec<StreamEntry> {
        self.events
            .iter()
            .filter(|entry| scopes_intersect(&entry.envelope.scope_refs, scope))
            .map(|entry| StreamEntry {
                sequence: entry.sequence,
                envelope: entry.envelope.clone(),
                receipt: entry.receipt.clone(),
            })
            .collect()
    }
}

impl EventStore for InMemoryEventStore {
    fn accept(
        &mut self,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        if scope.is_empty() || scope.iter().any(|item| item.validate().is_err()) {
            return Err(EventStoreError::ScopeMismatch);
        }

        if envelope.event_kind.is_empty()
            || envelope.source_type.is_empty()
            || envelope.payload_ref.is_empty()
            || envelope.payload_digest.is_empty()
            || envelope.idempotency_key.is_empty()
            || envelope.retention_class.is_empty()
            || envelope.scope_refs.is_empty()
        {
            return Err(EventStoreError::InvalidEnvelope);
        }

        if !scopes_intersect(&envelope.scope_refs, scope) {
            return Err(EventStoreError::ScopeMismatch);
        }

        if let Some(existing) = self.events.iter().find(|entry| {
            entry.envelope.producer_actor_ref == envelope.producer_actor_ref
                && entry.envelope.idempotency_key == envelope.idempotency_key
        }) {
            if existing.envelope.payload_digest == envelope.payload_digest {
                return Ok(existing.receipt.clone());
            }

            return Err(EventStoreError::IdempotencyConflict);
        }

        let sequence = self.events.len() as u64 + 1;

        let receipt = AcceptedReceipt {
            event_id: id(&format!("event-{sequence}")),
            receipt_id: id(&format!("receipt-{sequence}")),
            accepted_at: format!("accepted-{sequence}"),
            payload_digest: envelope.payload_digest.clone(),
            processing_state: ProcessingState::Pending,
        };

        self.events.push(StoredEvent {
            sequence,
            envelope,
            receipt: receipt.clone(),
        });

        Ok(receipt)
    }

    fn status(
        &self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<AcceptedReceipt>, EventStoreError> {
        Ok(self
            .events
            .iter()
            .find(|entry| {
                &entry.receipt.event_id == event_id
                    && scopes_intersect(&entry.envelope.scope_refs, scope)
            })
            .map(|entry| entry.receipt.clone()))
    }

    fn replay(
        &mut self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        self.status(event_id, scope)?
            .ok_or(EventStoreError::NotFoundOrNotVisible)
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(name: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(name),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{name}"),
    }
}

fn envelope(key: &str, digest: &str, classification: EventClassification) -> EventEnvelope {
    envelope_for_scope(key, digest, classification, "s1")
}

fn envelope_for_scope(
    key: &str,
    digest: &str,
    classification: EventClassification,
    scope_name: &str,
) -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "test".into(),
        source_id: id("source"),
        producer_actor_ref: id("actor"),
        scope_refs: vec![scope(scope_name)],
        event_time: None,
        payload_ref: "payload".into(),
        payload_digest: digest.into(),
        classification,
        idempotency_key: key.into(),
        retention_class: "default".into(),
        correlation_id: id("correlation"),
    }
}

fn observed(key: &str, digest: &str) -> EventEnvelope {
    envelope(key, digest, EventClassification::Observed)
}

fn accepted(
    store: &mut InMemoryEventStore,
    event: EventEnvelope,
    scopes: &[ScopeRef],
) -> AcceptedReceipt {
    store.accept(event, scopes).unwrap()
}

#[test]
fn accepted_events_are_immutable_and_failed_mutations_preserve_the_stream() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let original = observed("op1", "digest1");
    let receipt = accepted(&mut store, original.clone(), &scopes);

    let before = store.stream(&scopes);
    let before_count = before.len();
    let before_digest = before[0].receipt.payload_digest.clone();
    let before_classification = before[0].envelope.classification.clone();
    let before_sequence = before[0].sequence;

    assert_eq!(
        store.overwrite(&receipt.event_id, observed("op1", "changed")),
        Err(EventStoreError::EventImmutable)
    );

    assert_eq!(store.stream(&scopes), before);
    assert_eq!(store.stream(&scopes).len(), before_count);
    assert_eq!(
        store.stream(&scopes)[0].receipt.payload_digest,
        before_digest
    );
    assert_eq!(
        store.stream(&scopes)[0].envelope.classification,
        before_classification
    );
    assert_eq!(store.stream(&scopes)[0].sequence, before_sequence);

    assert_eq!(
        store.remove(&receipt.event_id),
        Err(EventStoreError::EventImmutable)
    );

    assert_eq!(store.stream(&scopes), before);
}

#[test]
fn event_sequences_start_at_one_and_increase_contiguously() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let first = accepted(&mut store, observed("op1", "d1"), &scopes);
    let second = accepted(&mut store, observed("op2", "d2"), &scopes);
    let third = accepted(&mut store, observed("op3", "d3"), &scopes);

    assert_eq!(store.sequence_of(&first.event_id), Some(1));
    assert_eq!(store.sequence_of(&second.event_id), Some(2));
    assert_eq!(store.sequence_of(&third.event_id), Some(3));

    let stream = store.stream(&scopes);

    assert_eq!(stream.len(), 3);
    assert_eq!(
        stream
            .iter()
            .map(|entry| entry.sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[test]
fn identical_idempotency_keys_and_digests_return_the_original_receipt() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let original = accepted(&mut store, observed("op1", "digest1"), &scopes);
    let before = store.stream(&scopes);

    let duplicate = accepted(&mut store, observed("op1", "digest1"), &scopes);

    assert_eq!(duplicate, original);
    assert_eq!(store.stream(&scopes), before);
    assert_eq!(store.stream(&scopes).len(), 1);
    assert_eq!(store.sequence_of(&original.event_id), Some(1));
}

#[test]
fn conflicting_idempotency_digests_are_rejected_without_overwriting() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let original = accepted(&mut store, observed("op1", "original"), &scopes);
    let before = store.stream(&scopes);

    assert_eq!(
        store.accept(observed("op1", "different"), &scopes),
        Err(EventStoreError::IdempotencyConflict)
    );

    assert_eq!(store.stream(&scopes), before);
    assert_eq!(store.stream(&scopes).len(), 1);
    assert_eq!(store.stream(&scopes)[0].receipt.payload_digest, "original");
    assert_eq!(store.sequence_of(&original.event_id), Some(1));
}

#[test]
fn repeated_status_queries_return_identical_results() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let receipt = accepted(&mut store, observed("op1", "d1"), &scopes);

    let first = store.status(&receipt.event_id, &scopes).unwrap();
    let second = store.status(&receipt.event_id, &scopes).unwrap();
    let third = store.status(&receipt.event_id, &scopes).unwrap();

    assert_eq!(first, Some(receipt.clone()));
    assert_eq!(second, first);
    assert_eq!(third, first);
}

#[test]
fn out_of_order_scope_events_have_stable_independent_streams() {
    let mut store = InMemoryEventStore::new();

    let scope_a = vec![scope("a")];
    let scope_b = vec![scope("b")];

    accepted(
        &mut store,
        envelope_for_scope("op-b1", "db1", EventClassification::Reported, "b"),
        &scope_b,
    );

    accepted(
        &mut store,
        envelope_for_scope("op-a1", "da1", EventClassification::Observed, "a"),
        &scope_a,
    );

    accepted(
        &mut store,
        envelope_for_scope("op-b2", "db2", EventClassification::Planned, "b"),
        &scope_b,
    );

    accepted(
        &mut store,
        envelope_for_scope("op-a2", "da2", EventClassification::Outcome, "a"),
        &scope_a,
    );

    let a_first = store.stream(&scope_a);
    let b_first = store.stream(&scope_b);

    assert_eq!(a_first.len(), 2);
    assert_eq!(b_first.len(), 2);

    assert_eq!(a_first[0].envelope.idempotency_key, "op-a1");
    assert_eq!(a_first[1].envelope.idempotency_key, "op-a2");
    assert_eq!(b_first[0].envelope.idempotency_key, "op-b1");
    assert_eq!(b_first[1].envelope.idempotency_key, "op-b2");

    assert_eq!(store.stream(&scope_a), a_first);
    assert_eq!(store.stream(&scope_b), b_first);
    assert_eq!(store.stream(&scope_a), a_first);
    assert_eq!(store.stream(&scope_b), b_first);
}

#[test]
fn all_event_classifications_are_persisted_without_modification() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    let classifications = [
        EventClassification::Observed,
        EventClassification::Reported,
        EventClassification::Planned,
        EventClassification::Predicted,
        EventClassification::Attempted,
        EventClassification::Outcome,
        EventClassification::Administrative,
        EventClassification::Unknown,
    ];

    let mut receipts = Vec::new();

    for (index, classification) in classifications.iter().enumerate() {
        let event = observed(&format!("op{index}"), &format!("d{index}"));
        let mut event = event;
        event.classification = classification.clone();

        receipts.push(accepted(&mut store, event, &scopes));
    }

    assert_eq!(store.stream(&scopes).len(), classifications.len());

    for (index, expected) in classifications.iter().enumerate() {
        let event_id = &receipts[index].event_id;

        assert_eq!(
            store.envelope_of(event_id).unwrap().classification,
            *expected
        );

        let first = store.envelope_of(event_id).unwrap();
        let second = store.envelope_of(event_id).unwrap();
        let third = store.envelope_of(event_id).unwrap();

        assert_eq!(first, second);
        assert_eq!(second, third);
        assert_eq!(first.classification, *expected);
    }
}

#[test]
fn replaying_a_stream_into_a_new_store_preserves_original_receipts_and_order() {
    let mut source = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    accepted(
        &mut source,
        envelope("op1", "d1", EventClassification::Observed),
        &scopes,
    );

    accepted(
        &mut source,
        envelope("op2", "d2", EventClassification::Reported),
        &scopes,
    );

    accepted(
        &mut source,
        envelope("op3", "d3", EventClassification::Administrative),
        &scopes,
    );

    let source_stream = source.stream(&scopes);
    let mut restored = InMemoryEventStore::new();

    // Both stores use deterministic acceptance timestamps and identities
    // derived from their contiguous sequence numbers. Therefore the complete
    // receipts, including accepted_at, can be compared field by field.
    for entry in &source_stream {
        let receipt = accepted(&mut restored, entry.envelope.clone(), &scopes);

        assert_eq!(receipt, entry.receipt);
    }

    assert_eq!(restored.stream(&scopes), source_stream);

    let restored_before = restored.stream(&scopes);

    for entry in &source_stream {
        let receipt = accepted(&mut restored, entry.envelope.clone(), &scopes);

        assert_eq!(receipt, entry.receipt);
    }

    assert_eq!(restored.stream(&scopes), restored_before);
    assert_eq!(restored.stream(&scopes), source_stream);
}

#[test]
fn empty_acceptance_scope_is_rejected() {
    let mut store = InMemoryEventStore::new();

    assert_eq!(
        store.accept(observed("op1", "d1"), &[]),
        Err(EventStoreError::ScopeMismatch)
    );

    assert!(store.stream(&[scope("s1")]).is_empty());
}

#[test]
fn disjoint_acceptance_scopes_are_rejected() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s2")];

    assert_eq!(
        store.accept(observed("op1", "d1"), &scopes),
        Err(EventStoreError::ScopeMismatch)
    );

    assert!(store.stream(&scopes).is_empty());
}

#[test]
fn empty_idempotency_keys_are_rejected() {
    let mut store = InMemoryEventStore::new();
    let scopes = vec![scope("s1")];

    assert_eq!(
        store.accept(observed("", "d1"), &scopes),
        Err(EventStoreError::InvalidEnvelope)
    );

    assert!(store.stream(&scopes).is_empty());
}

#[test]
fn cross_scope_status_is_hidden_and_replay_fails_closed() {
    let mut store = InMemoryEventStore::new();

    let owner_scope = vec![scope("owner")];
    let other_scope = vec![scope("other")];

    let receipt = accepted(
        &mut store,
        envelope_for_scope("op1", "d1", EventClassification::Observed, "owner"),
        &owner_scope,
    );

    assert_eq!(store.status(&receipt.event_id, &other_scope), Ok(None));

    assert_eq!(
        store.replay(&receipt.event_id, &other_scope),
        Err(EventStoreError::NotFoundOrNotVisible)
    );

    assert_eq!(
        store.status(&receipt.event_id, &owner_scope),
        Ok(Some(receipt))
    );
}
