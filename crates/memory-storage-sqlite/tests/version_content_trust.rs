//! `RT-17` (`#2184`) storage-side evidence: a content trust declaration is
//! written in the same unit of work as its version, read back truthfully, and
//! never resurrected after a forget fence.
//!
//! These tests lock the L2 contract only. They do not claim any RT gate passes;
//! `check_rt_gates.py` decides that, and this PR does not register RT-17.

use std::path::PathBuf;

use memory_domain::{
    ContentTrust, ContentTrustState, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind,
    ScopeRef, TaintSet,
};
use memory_storage::{CommitRequest, MemoryStorage, PrepareRequest, PublicationState};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;

const MEMORY_ID: &str = "rt17-memory";

struct Fixture {
    store: SqliteMemoryStorage,
    path: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rt17-trust-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let store = SqliteMemoryStorage::open(&path).expect("open store");
    Fixture { store, path }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt17-scope"),
        scope_kind: ScopeKind::Project,
        namespace_key: "rt17".into(),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id(MEMORY_ID),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-04T00:00:00Z".into(),
        updated_at: "2026-12-04T00:00:00Z".into(),
    }
}

fn version(number: u64, parent: Option<&str>) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(&format!("rt17-v{number}")),
        memory_id: id(MEMORY_ID),
        version_number: number,
        parent_version_id: parent.map(id),
        created_at: "2026-12-04T00:00:00Z".into(),
        author_kind: "test".into(),
        change_reason: "rt17".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("rt17-digest-{number}"),
        schema_version: "1".into(),
    }
}

fn commit_request(number: u64, parent: Option<&str>) -> CommitRequest {
    CommitRequest {
        memory_id: id(MEMORY_ID),
        expected_current_version: parent.map(id),
        new_version: version(number, parent),
        idempotency_key: format!("rt17-commit-{number}"),
        request_digest: format!("rt17-commit-digest-{number}"),
    }
}

fn prepare_request(number: u64, parent: Option<&str>) -> PrepareRequest {
    PrepareRequest {
        memory_id: id(MEMORY_ID),
        expected_current_version: parent.map(id),
        new_version: version(number, parent),
        idempotency_key: format!("rt17-prepare-{number}"),
        request_digest: format!("rt17-prepare-digest-{number}"),
        publication_id: format!("rt17-publication-{number}"),
        generation: 1,
    }
}

fn seeded(label: &str) -> Fixture {
    let mut fixture = fixture(label);
    fixture
        .store
        .create_memory(memory(), &[scope()])
        .expect("seed memory");
    fixture
}

fn count(fixture: &Fixture, sql: &str) -> i64 {
    Connection::open(&fixture.path)
        .expect("direct connection")
        .query_row(sql, [], |row| row.get(0))
        .unwrap_or_else(|error| panic!("query {sql}: {error}"))
}

fn read_back(fixture: &Fixture, version: &str) -> Option<ContentTrustState> {
    fixture
        .store
        .read_content_trust(&id(MEMORY_ID), &id(version), &[scope()])
        .expect("read content trust")
}

#[test]
fn trust_row_is_written_in_the_same_uow_as_the_version() {
    let mut fixture = seeded("t1");
    let declared = ContentTrustState::new(ContentTrust::Unverified, TaintSet::untrusted_source());

    fixture
        .store
        .commit_version_with_trust(commit_request(1, None), declared, &[scope()])
        .expect("commit with trust");

    assert_eq!(count(&fixture, "SELECT count(*) FROM versions"), 1);
    assert_eq!(
        count(&fixture, "SELECT count(*) FROM version_content_trust"),
        1
    );

    let connection = Connection::open(&fixture.path).expect("direct connection");
    let (version_id, declared_by, declared_at): (String, String, String) = connection
        .query_row(
            "SELECT version_id, declared_by, declared_at FROM version_content_trust",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("trust row");
    assert_eq!(version_id, "rt17-v1");
    assert_eq!(declared_by, "commit_version");
    assert!(!declared_at.is_empty());
}

#[test]
fn undeclared_version_reads_back_as_none_not_clean() {
    let mut fixture = seeded("t2");

    fixture
        .store
        .commit_version(commit_request(1, None), &[scope()])
        .expect("commit without declaration");

    assert_eq!(read_back(&fixture, "rt17-v1"), None);
}

#[test]
fn declared_clean_survives_read_and_is_not_inflated() {
    let mut fixture = seeded("t3");
    let declared = ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean());

    fixture
        .store
        .commit_version_with_trust(commit_request(1, None), declared, &[scope()])
        .expect("commit clean");

    let stored = read_back(&fixture, "rt17-v1").expect("declaration is stored");
    assert_eq!(stored.trust, ContentTrust::Trusted);
    assert!(!stored.taint.is_tainted());
}

#[test]
fn forget_hides_the_trust_declaration_with_the_version() {
    let mut fixture = seeded("t4");
    let declared = ContentTrustState::new(
        ContentTrust::Unverified,
        TaintSet {
            untrusted_source: true,
            derived_from_untrusted: true,
        },
    );

    fixture
        .store
        .commit_version_with_trust(commit_request(1, None), declared, &[scope()])
        .expect("commit tainted");
    assert_eq!(read_back(&fixture, "rt17-v1"), Some(declared));

    fixture
        .store
        .forget_version(&id(MEMORY_ID), &id("rt17-v1"), "rt17-reason", &[scope()])
        .expect("forget version");

    assert_eq!(read_back(&fixture, "rt17-v1"), None);
    assert_eq!(
        fixture
            .store
            .read_version(&id(MEMORY_ID), &id("rt17-v1"), &[scope()])
            .expect("read version"),
        None
    );
}

#[test]
fn prepare_path_also_records_trust_before_publication() {
    let mut fixture = seeded("t5");
    let declared = ContentTrustState::new(ContentTrust::Unverified, TaintSet::untrusted_source());

    fixture
        .store
        .prepare_version_with_trust(prepare_request(1, None), declared, &[scope()])
        .expect("prepare with trust");

    assert_eq!(count(&fixture, "SELECT count(*) FROM versions"), 1);
    // The declaration is durable before publication; the visibility-filtered
    // read stays `None` until the version itself is published.
    assert_eq!(
        count(&fixture, "SELECT count(*) FROM version_content_trust"),
        1
    );
    assert_eq!(read_back(&fixture, "rt17-v1"), None);
    assert_eq!(
        fixture
            .store
            .publication_state("rt17-publication-1", &[scope()])
            .expect("publication state"),
        Some(PublicationState::PreparedHidden)
    );
    assert_eq!(
        fixture
            .store
            .read_version(&id(MEMORY_ID), &id("rt17-v1"), &[scope()])
            .expect("read hidden version"),
        None
    );

    fixture
        .store
        .publish_prepared("rt17-publication-1", None, &[scope()])
        .expect("publish");

    assert_eq!(read_back(&fixture, "rt17-v1"), Some(declared));
    assert!(fixture
        .store
        .read_version(&id(MEMORY_ID), &id("rt17-v1"), &[scope()])
        .expect("read published version")
        .is_some());
}
