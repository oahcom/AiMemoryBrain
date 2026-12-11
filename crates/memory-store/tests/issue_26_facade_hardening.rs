use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::PrepareRequest;
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, MemoryStoreError};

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

fn memory(memory_id: &str, lifecycle: MemoryLifecycle, scope_ref: &ScopeRef) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope_ref.clone()],
        current_version_id: None,
        lifecycle_state: lifecycle,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-10T00:00:00Z".into(),
        updated_at: "2026-12-10T00:00:00Z".into(),
    }
}

fn version(memory_id: &str, version_id: &str, scope_ref: &ScopeRef) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-12-10T00:00:01Z".into(),
        author_kind: "test".into(),
        change_reason: "test".into(),
        claims: vec![Claim {
            claim_id: id(&format!("claim-{version_id}")),
            subject_ref: id("subject-1"),
            predicate: "notes".into(),
            object_value: "body".into(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "2026-12-10T00:00:01Z".into(),
            scope_refs: vec![scope_ref.clone()],
            qualifiers: vec![],
            evidence_refs: vec![],
        }],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("digest-{version_id}"),
        schema_version: "1".into(),
    }
}

#[test]
fn create_memory_rejects_forgotten_initial_lifecycle() {
    let storage = SqliteMemoryStorage::in_memory().expect("in-memory sqlite");
    let mut store = MemoryStore::new(storage);
    let s = scope("tenant-a");

    let err = store
        .create_memory(
            memory("m-forgotten", MemoryLifecycle::Forgotten, &s),
            std::slice::from_ref(&s),
        )
        .expect_err("Forgotten initial lifecycle must be rejected");
    assert_eq!(err, MemoryStoreError::InvalidInitialLifecycle);
}

#[test]
fn prepare_version_enforces_symmetric_validation_and_identity_match() {
    let storage = SqliteMemoryStorage::in_memory().expect("in-memory sqlite");
    let mut store = MemoryStore::new(storage);
    let s = scope("tenant-a");

    store
        .create_memory(
            memory("m1", MemoryLifecycle::Active, &s),
            std::slice::from_ref(&s),
        )
        .expect("create m1");

    let err = store
        .prepare_version(
            PrepareRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version("m-other", "v1", &s),
                publication_id: "pub-1".into(),
                generation: 1,
                idempotency_key: "k1".into(),
                request_digest: "d1".into(),
            },
            std::slice::from_ref(&s),
        )
        .expect_err("mismatched memory_id must fail");
    assert_eq!(err, MemoryStoreError::MemoryIdentityMismatch);
}
