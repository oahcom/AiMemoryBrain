use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{
    AcceptedReceipt, EventClassification, EventEnvelope, EventStore, EventStoreError,
};
use memory_event_store_sqlite::SqliteEventStore;
use memory_storage::{
    ChangePage, CommitReceipt, CommitRequest, CommitSequence, MemoryStorage, PrepareRequest,
    PreparedCommitReceipt, PublicationState, StorageError,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{ComposedCommit, ComposedMemoryStore, CompositionError};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: "composition-contract".into(),
    }
}

fn memory(memory_id: &str, scope_ref: ScopeRef) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "semantic".into(),
        scope_refs: vec![scope_ref],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "2026-11-21T00:00:00Z".into(),
        updated_at: "2026-11-21T00:00:00Z".into(),
    }
}

fn revision(
    memory_id: &str,
    version_id: &str,
    version_number: u64,
    parent_version_id: Option<&str>,
) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number,
        parent_version_id: parent_version_id.map(id),
        created_at: "2026-11-21T00:01:00Z".into(),
        author_kind: "integration-test".into(),
        change_reason: "composition contract".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("content-{version_id}"),
        schema_version: "1".into(),
    }
}

fn envelope(key: &str, payload_digest: &str, scope_ref: &ScopeRef) -> EventEnvelope {
    EventEnvelope {
        event_kind: "memory.revision.committed".into(),
        source_type: "integration-test".into(),
        source_id: id("composition-source"),
        producer_actor_ref: id("composition-producer"),
        scope_refs: vec![scope_ref.clone()],
        event_time: None,
        payload_ref: format!("payload:{key}"),
        payload_digest: payload_digest.into(),
        classification: EventClassification::Observed,
        idempotency_key: key.into(),
        retention_class: "default".into(),
        correlation_id: id("caller-correlation"),
    }
}

fn composed_commit(
    memory_id: &str,
    version_id: &str,
    version_number: u64,
    parent_version_id: Option<&str>,
    key: &str,
    digest: &str,
    scope_ref: &ScopeRef,
) -> ComposedCommit {
    ComposedCommit {
        memory_id: id(memory_id),
        expected_current_version: parent_version_id.map(id),
        revision: revision(memory_id, version_id, version_number, parent_version_id),
        publication_id: format!("publication-{key}"),
        generation: version_number,
        idempotency_key: key.into(),
        request_digest: digest.into(),
        envelope: envelope(key, &format!("payload-{key}"), scope_ref),
    }
}

#[derive(Clone)]
struct TestStorage {
    inner: Rc<RefCell<SqliteMemoryStorage>>,
    fail_prepare: Rc<Cell<bool>>,
    fail_publish: Rc<Cell<bool>>,
}

impl TestStorage {
    fn new(inner: SqliteMemoryStorage) -> Self {
        Self {
            inner: Rc::new(RefCell::new(inner)),
            fail_prepare: Rc::new(Cell::new(false)),
            fail_publish: Rc::new(Cell::new(false)),
        }
    }
}

impl MemoryStorage for TestStorage {
    fn create_memory(&mut self, memory: Memory, scope: &[ScopeRef]) -> Result<(), StorageError> {
        self.inner.borrow_mut().create_memory(memory, scope)
    }

    fn read_current(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError> {
        self.inner.borrow().read_current(memory_id, scope)
    }

    fn read_memory(
        &self,
        memory_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<Memory>, StorageError> {
        self.inner.borrow().read_memory(memory_id, scope)
    }

    fn read_version(
        &self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<MemoryVersion>, StorageError> {
        self.inner
            .borrow()
            .read_version(memory_id, version_id, scope)
    }

    fn commit_version(
        &mut self,
        request: CommitRequest,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        self.inner.borrow_mut().commit_version(request, scope)
    }

    fn prepare_version(
        &mut self,
        request: PrepareRequest,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError> {
        if self.fail_prepare.get() {
            return Err(StorageError::TransactionUnavailable);
        }
        self.inner.borrow_mut().prepare_version(request, scope)
    }

    fn commit_version_with_trust(
        &mut self,
        request: CommitRequest,
        trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        self.inner
            .borrow_mut()
            .commit_version_with_trust(request, trust, scope)
    }

    fn prepare_version_with_trust(
        &mut self,
        request: PrepareRequest,
        trust: memory_domain::ContentTrustState,
        scope: &[ScopeRef],
    ) -> Result<PreparedCommitReceipt, StorageError> {
        if self.fail_prepare.get() {
            return Err(StorageError::TransactionUnavailable);
        }
        self.inner
            .borrow_mut()
            .prepare_version_with_trust(request, trust, scope)
    }

    fn read_content_trust(
        &self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<memory_domain::ContentTrustState>, StorageError> {
        self.inner
            .borrow()
            .read_content_trust(memory_id, version_id, scope)
    }

    fn publish_prepared(
        &mut self,
        publication_id: &str,
        expected_current_version: Option<OpaqueId>,
        scope: &[ScopeRef],
    ) -> Result<CommitReceipt, StorageError> {
        if self.fail_publish.get() {
            return Err(StorageError::TransactionUnavailable);
        }
        self.inner
            .borrow_mut()
            .publish_prepared(publication_id, expected_current_version, scope)
    }

    fn publication_state(
        &self,
        publication_id: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<PublicationState>, StorageError> {
        self.inner.borrow().publication_state(publication_id, scope)
    }

    fn forget_memory(
        &mut self,
        memory_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        self.inner
            .borrow_mut()
            .forget_memory(memory_id, reason_digest, scope)
    }

    fn forget_version(
        &mut self,
        memory_id: &OpaqueId,
        version_id: &OpaqueId,
        reason_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<i64, StorageError> {
        self.inner
            .borrow_mut()
            .forget_version(memory_id, version_id, reason_digest, scope)
    }

    fn list_changes(
        &self,
        after: Option<CommitSequence>,
        scope: &[ScopeRef],
        limit: usize,
    ) -> Result<ChangePage, StorageError> {
        self.inner.borrow().list_changes(after, scope, limit)
    }

    fn resolve_idempotency(
        &self,
        idempotency_key: &str,
        request_digest: &str,
        scope: &[ScopeRef],
    ) -> Result<Option<CommitReceipt>, StorageError> {
        self.inner
            .borrow()
            .resolve_idempotency(idempotency_key, request_digest, scope)
    }
}

#[derive(Clone)]
struct TestEventStore {
    inner: Rc<RefCell<SqliteEventStore>>,
    fail_accept: Rc<Cell<bool>>,
    accept_calls: Rc<Cell<usize>>,
    accepted_event_ids: Rc<RefCell<Vec<OpaqueId>>>,
}

impl TestEventStore {
    fn new(inner: SqliteEventStore) -> Self {
        Self {
            inner: Rc::new(RefCell::new(inner)),
            fail_accept: Rc::new(Cell::new(false)),
            accept_calls: Rc::new(Cell::new(0)),
            accepted_event_ids: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl EventStore for TestEventStore {
    fn accept(
        &mut self,
        envelope: EventEnvelope,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        self.accept_calls.set(self.accept_calls.get() + 1);

        if self.fail_accept.get() {
            return Err(EventStoreError::CapacityUnavailable);
        }

        let receipt = self.inner.borrow_mut().accept(envelope, scope)?;
        self.accepted_event_ids
            .borrow_mut()
            .push(receipt.event_id.clone());
        Ok(receipt)
    }

    fn status(
        &self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<Option<AcceptedReceipt>, EventStoreError> {
        self.inner.borrow().status(event_id, scope)
    }

    fn replay(
        &mut self,
        event_id: &OpaqueId,
        scope: &[ScopeRef],
    ) -> Result<AcceptedReceipt, EventStoreError> {
        self.inner.borrow_mut().replay(event_id, scope)
    }
}

struct Fixture {
    store: ComposedMemoryStore<TestStorage, TestEventStore>,
    storage: TestStorage,
    events: TestEventStore,
    scope: ScopeRef,
}

fn fixture(memory_id: &str, scope_id: &str) -> Fixture {
    let scope_ref = scope(scope_id);

    let mut sqlite_storage = SqliteMemoryStorage::in_memory().unwrap();
    sqlite_storage
        .create_memory(
            memory(memory_id, scope_ref.clone()),
            std::slice::from_ref(&scope_ref),
        )
        .unwrap();

    let storage = TestStorage::new(sqlite_storage);
    let events = TestEventStore::new(SqliteEventStore::in_memory().unwrap());

    Fixture {
        store: ComposedMemoryStore::new(storage.clone(), events.clone()),
        storage,
        events,
        scope: scope_ref,
    }
}

fn changes(storage: &TestStorage, scope_ref: &ScopeRef) -> Vec<memory_storage::ChangeRecord> {
    storage
        .list_changes(None, std::slice::from_ref(scope_ref), usize::MAX)
        .unwrap()
        .records
}

#[test]
fn normal_composed_commit_aligns_storage_event_and_read_receipts() {
    let mut fixture = fixture("memory-normal", "scope-normal");
    let commit = composed_commit(
        "memory-normal",
        "version-normal",
        1,
        None,
        "key-normal",
        "digest-normal",
        &fixture.scope,
    );

    let receipt = fixture
        .store
        .commit(commit, std::slice::from_ref(&fixture.scope))
        .unwrap();

    let records = changes(&fixture.storage, &fixture.scope);
    assert_eq!(records.len(), 1);
    assert_eq!(receipt.version_id, records[0].version_id);
    assert_eq!(receipt.commit_sequence, records[0].commit_sequence);

    let view = fixture
        .store
        .read_composed(&id("memory-normal"), std::slice::from_ref(&fixture.scope))
        .unwrap()
        .unwrap();

    assert_eq!(view.version.memory_version_id, receipt.version_id);
    assert_eq!(view.commit_sequence, receipt.commit_sequence);
    assert_eq!(view.events, vec![receipt.event.clone()]);

    assert_eq!(
        fixture
            .events
            .inner
            .borrow()
            .status(
                &receipt.event.event_id,
                std::slice::from_ref(&fixture.scope),
            )
            .unwrap(),
        Some(receipt.event)
    );
}

#[test]
fn prepare_failure_does_not_call_event_store_or_publish_a_revision() {
    let mut fixture = fixture("memory-prepare-failure", "scope-prepare-failure");
    fixture.storage.fail_prepare.set(true);

    let result = fixture.store.commit(
        composed_commit(
            "memory-prepare-failure",
            "version-prepare-failure",
            1,
            None,
            "key-prepare-failure",
            "digest-prepare-failure",
            &fixture.scope,
        ),
        std::slice::from_ref(&fixture.scope),
    );

    assert_eq!(
        result,
        Err(CompositionError::Storage(
            StorageError::TransactionUnavailable
        ))
    );

    assert_eq!(
        fixture
            .storage
            .read_current(
                &id("memory-prepare-failure"),
                std::slice::from_ref(&fixture.scope),
            )
            .unwrap(),
        None
    );

    assert!(fixture
        .store
        .read_composed(
            &id("memory-prepare-failure"),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap()
        .is_none());

    assert_eq!(fixture.events.accept_calls.get(), 0);
    assert!(changes(&fixture.storage, &fixture.scope).is_empty());
}

#[test]
fn accept_failure_keeps_prepared_revision_hidden_and_retry_publishes_once() {
    let mut fixture = fixture("memory-accept-failure", "scope-accept-failure");
    fixture.events.fail_accept.set(true);

    let commit = composed_commit(
        "memory-accept-failure",
        "version-accept-failure",
        1,
        None,
        "key-accept-failure",
        "digest-accept-failure",
        &fixture.scope,
    );

    assert_eq!(
        fixture
            .store
            .commit(commit.clone(), std::slice::from_ref(&fixture.scope)),
        Err(CompositionError::Event(
            EventStoreError::CapacityUnavailable
        ))
    );

    assert_eq!(
        fixture
            .storage
            .read_current(
                &id("memory-accept-failure"),
                std::slice::from_ref(&fixture.scope),
            )
            .unwrap(),
        None
    );

    assert!(changes(&fixture.storage, &fixture.scope).is_empty());

    fixture.events.fail_accept.set(false);

    let receipt = fixture
        .store
        .commit(commit, std::slice::from_ref(&fixture.scope))
        .unwrap();

    assert_eq!(receipt.version_id, id("version-accept-failure"));
    assert_eq!(changes(&fixture.storage, &fixture.scope).len(), 1);
}

#[test]
fn publish_failure_leaves_event_unclaimed_and_retry_reuses_event() {
    let mut fixture = fixture("memory-publish-failure", "scope-publish-failure");
    fixture.storage.fail_publish.set(true);

    let commit = composed_commit(
        "memory-publish-failure",
        "version-publish-failure",
        1,
        None,
        "key-publish-failure",
        "digest-publish-failure",
        &fixture.scope,
    );

    assert_eq!(
        fixture
            .store
            .commit(commit.clone(), std::slice::from_ref(&fixture.scope)),
        Err(CompositionError::Storage(
            StorageError::TransactionUnavailable
        ))
    );

    let first_event_id = fixture
        .events
        .accepted_event_ids
        .borrow()
        .first()
        .cloned()
        .unwrap();

    assert_eq!(
        fixture
            .events
            .inner
            .borrow()
            .status(&first_event_id, std::slice::from_ref(&fixture.scope),)
            .unwrap()
            .unwrap()
            .processing_state,
        memory_event_store::ProcessingState::Pending
    );

    assert!(fixture
        .store
        .read_composed(
            &id("memory-publish-failure"),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap()
        .is_none());

    fixture.storage.fail_publish.set(false);

    let receipt = fixture
        .store
        .commit(commit, std::slice::from_ref(&fixture.scope))
        .unwrap();

    assert_eq!(receipt.event.event_id, first_event_id);
    assert_eq!(receipt.version_id, id("version-publish-failure"));
    assert_eq!(changes(&fixture.storage, &fixture.scope).len(), 1);

    let view = fixture
        .store
        .read_composed(
            &id("memory-publish-failure"),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap()
        .unwrap();

    assert_eq!(view.events.len(), 1);
    assert_eq!(view.events[0].event_id, first_event_id);
}

#[test]
fn duplicate_key_is_idempotent_and_digest_conflict_changes_nothing() {
    let mut fixture = fixture("memory-idempotency", "scope-idempotency");

    let commit = composed_commit(
        "memory-idempotency",
        "version-idempotency",
        1,
        None,
        "key-idempotency",
        "digest-idempotency",
        &fixture.scope,
    );

    let first = fixture
        .store
        .commit(commit.clone(), std::slice::from_ref(&fixture.scope))
        .unwrap();

    let second = fixture
        .store
        .commit(commit, std::slice::from_ref(&fixture.scope))
        .unwrap();

    assert_eq!(first, second);
    assert_eq!(changes(&fixture.storage, &fixture.scope).len(), 1);

    let accepted_ids = fixture.events.accepted_event_ids.borrow();
    assert_eq!(accepted_ids.len(), 2);
    assert_eq!(accepted_ids[0], accepted_ids[1]);
    drop(accepted_ids);

    let conflict = composed_commit(
        "memory-idempotency",
        "version-idempotency-conflict",
        1,
        None,
        "key-idempotency",
        "different-digest",
        &fixture.scope,
    );

    assert_eq!(
        fixture
            .store
            .commit(conflict, std::slice::from_ref(&fixture.scope)),
        Err(CompositionError::Storage(StorageError::IdempotencyConflict))
    );

    assert_eq!(changes(&fixture.storage, &fixture.scope).len(), 1);

    let current = fixture
        .storage
        .read_current(
            &id("memory-idempotency"),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap()
        .unwrap();

    assert_eq!(current.memory_version_id, id("version-idempotency"));
    assert_eq!(fixture.events.accepted_event_ids.borrow().len(), 2);
}

#[test]
fn successive_commits_read_only_the_events_for_the_current_sequence() {
    let mut fixture = fixture("memory-successive", "scope-successive");

    let first = fixture
        .store
        .commit(
            composed_commit(
                "memory-successive",
                "version-successive-1",
                1,
                None,
                "key-successive-1",
                "digest-successive-1",
                &fixture.scope,
            ),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap();

    let second = fixture
        .store
        .commit(
            composed_commit(
                "memory-successive",
                "version-successive-2",
                2,
                Some("version-successive-1"),
                "key-successive-2",
                "digest-successive-2",
                &fixture.scope,
            ),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap();

    assert!(first.commit_sequence < second.commit_sequence);

    let view = fixture
        .store
        .read_composed(
            &id("memory-successive"),
            std::slice::from_ref(&fixture.scope),
        )
        .unwrap()
        .unwrap();

    assert_eq!(view.commit_sequence, second.commit_sequence);
    assert_eq!(view.version.memory_version_id, id("version-successive-2"));
    assert_eq!(view.events.len(), 1);
    assert_eq!(view.events[0].event_id, second.event.event_id);
}

#[test]
fn reconstructed_facade_recovers_publish_failure_using_the_same_receipts() {
    let mut fixture = fixture("memory-recovery", "scope-recovery");
    fixture.storage.fail_publish.set(true);

    let commit = composed_commit(
        "memory-recovery",
        "version-recovery",
        1,
        None,
        "key-recovery",
        "digest-recovery",
        &fixture.scope,
    );

    assert_eq!(
        fixture
            .store
            .commit(commit.clone(), std::slice::from_ref(&fixture.scope)),
        Err(CompositionError::Storage(
            StorageError::TransactionUnavailable
        ))
    );

    let first_event_id = fixture
        .events
        .accepted_event_ids
        .borrow()
        .first()
        .cloned()
        .unwrap();

    let (storage, events) = fixture.store.into_parts();

    storage.fail_publish.set(false);

    let mut recovered = ComposedMemoryStore::new(storage, events);

    let receipt = recovered
        .commit(commit, std::slice::from_ref(&fixture.scope))
        .unwrap();

    assert_eq!(receipt.event.event_id, first_event_id);
    assert_eq!(receipt.version_id, id("version-recovery"));

    let view = recovered
        .read_composed(&id("memory-recovery"), std::slice::from_ref(&fixture.scope))
        .unwrap()
        .unwrap();

    assert_eq!(view.version.memory_version_id, receipt.version_id);
    assert_eq!(view.commit_sequence, receipt.commit_sequence);
    assert_eq!(view.events.len(), 1);
    assert_eq!(view.events[0].event_id, first_event_id);

    let (storage, events) = recovered.into_parts();

    assert_eq!(changes(&storage, &fixture.scope).len(), 1);
    assert_eq!(events.accepted_event_ids.borrow().len(), 2);
    assert_eq!(
        events.accepted_event_ids.borrow()[0],
        events.accepted_event_ids.borrow()[1]
    );
}
