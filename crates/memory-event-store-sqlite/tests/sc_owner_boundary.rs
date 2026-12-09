use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_event_store::{EventClassification, EventEnvelope, EventStore, ProcessingState};
use memory_event_store_sqlite::SqliteEventStore;
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("owner-scope"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:owner-scope".into(),
    }
}

fn temp_db_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();

    std::env::temp_dir().join(format!("sc-{label}-{}-{nonce}.sqlite", std::process::id()))
}

fn remove_db_files(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.display()));
    let _ = fs::remove_file(format!("{}-shm", path.display()));
}

fn envelope() -> EventEnvelope {
    EventEnvelope {
        event_kind: "observation".into(),
        source_type: "integration-test".into(),
        source_id: id("source-15"),
        producer_actor_ref: id("actor-15"),
        scope_refs: vec![scope()],
        event_time: None,
        payload_ref: "payload-15".into(),
        payload_digest: "caller-supplied-payload-digest".into(),
        classification: EventClassification::Observed,
        idempotency_key: "sc15-accept".into(),
        retention_class: "default".into(),
        correlation_id: id("correlation-15"),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id("m1"),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version() -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id("v1"),
        memory_id: id("m1"),
        version_number: 1,
        parent_version_id: None,
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "storage commit".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: "storage-content-digest".into(),
        schema_version: "1".into(),
    }
}

#[test]
fn sc_15_event_acceptance_is_not_a_storage_commit() {
    let event_path = temp_db_path("sc15-event");
    let storage_path = temp_db_path("sc15-storage");

    remove_db_files(&event_path);
    remove_db_files(&storage_path);

    let mut event_store = SqliteEventStore::open(&event_path).expect("open event store");

    let mut storage = SqliteMemoryStorage::open(&storage_path).expect("open memory storage");

    let accepted = event_store
        .accept(envelope(), &[scope()])
        .expect("accept event");

    assert_eq!(accepted.processing_state, ProcessingState::Pending);
    assert!(!accepted.event_id.as_str().is_empty());
    assert!(!accepted.receipt_id.as_str().is_empty());

    assert_eq!(
        event_store
            .status(&accepted.event_id, &[scope()])
            .expect("read event status")
            .expect("accepted event remains visible")
            .processing_state,
        ProcessingState::Pending
    );

    // E acceptance does not create a canonical Memory or MemoryVersion.
    assert_eq!(
        storage
            .read_memory(&id("m1"), &[scope()])
            .expect("read absent memory"),
        None
    );

    assert_eq!(
        storage
            .read_version(&id("m1"), &id("v1"), &[scope()])
            .expect("read absent version"),
        None
    );

    storage
        .create_memory(memory(), &[scope()])
        .expect("create canonical memory");

    let committed = storage
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version(),
                idempotency_key: "sc15-storage-commit".into(),
                request_digest: "sc15-storage-request".into(),
            },
            &[scope()],
        )
        .expect("commit canonical memory version");

    assert_eq!(committed.memory_id, id("m1"));
    assert_eq!(committed.resulting_version_id, id("v1"));

    // A Storage receipt cannot promote or otherwise mutate E's state.
    let status_after_commit = event_store
        .status(&accepted.event_id, &[scope()])
        .expect("read event status after storage commit")
        .expect("event remains visible");

    assert_eq!(
        status_after_commit.processing_state,
        ProcessingState::Pending
    );
    assert_eq!(status_after_commit, accepted);

    drop(storage);
    drop(event_store);

    remove_db_files(&event_path);
    remove_db_files(&storage_path);
}

#[test]
#[ignore = "SC-16: memory-context has no Applied state and no API that could promote G state from a storage receipt"]
fn sc_16_storage_receipt_is_not_a_delivery_or_applied_decision() {
    panic!("SC-16 requires an Applied state and a G ownership boundary API");
}

#[test]
#[ignore = "SC-17: no GID/COC coordinator, no cross-store prepare/terminal record and no terminal-decision authority exists in crates"]
fn sc_17_cross_resource_gid_has_no_single_terminal_authority() {
    panic!("SC-17 requires a cross-resource coordinator and durable terminal-decision authority");
}
