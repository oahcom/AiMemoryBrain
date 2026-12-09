//! Storage consumes D Authority values instead of minting them locally
//! (#2181 / NT-01 / Owner Ruling U-05).
//!
//! Each assertion drives the public `MemoryStorage` surface and inspects the
//! database through a second connection, so it observes what actually landed on
//! disk rather than what the adapter claims.

use std::path::PathBuf;

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;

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

impl Fixture {
    fn reader(&self) -> Connection {
        Connection::open(&self.path).expect("open read connection")
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "authority-cursor-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let store = SqliteMemoryStorage::open(&path).expect("open store");
    Fixture { store, path }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("s1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:s1".into(),
    }
}

fn memory(memory_id: &str) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version(memory_id: &str, version_id: &str, number: u64, parent: Option<&str>) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number: number,
        parent_version_id: parent.map(id),
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "test".into(),
        claims: vec![Claim {
            claim_id: id(&format!("claim-{version_id}")),
            subject_ref: id("subject-1"),
            predicate: "notes".into(),
            object_value: format!("value-{version_id}"),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "now".into(),
            scope_refs: vec![scope()],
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

fn commit(
    store: &mut SqliteMemoryStorage,
    memory_id: &str,
    version_id: &str,
    number: u64,
    parent: Option<&str>,
) -> Result<memory_storage::CommitReceipt, StorageError> {
    store.commit_version(
        CommitRequest {
            memory_id: id(memory_id),
            expected_current_version: parent.map(id),
            new_version: version(memory_id, version_id, number, parent),
            idempotency_key: format!("{version_id}-op"),
            request_digest: format!("{version_id}-digest"),
        },
        &[scope()],
    )
}

fn count(connection: &Connection, sql: &str) -> i64 {
    connection.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// The commit sequence is the value D Authority allocated, not
/// `MAX(commit_log.commit_sequence) + 1`.
#[test]
fn commit_uses_authority_cursor_and_equals_authority_value() {
    let mut fx = fixture("commit-authority");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();

    let first = commit(&mut fx.store, "m1", "v1", 1, None).unwrap();
    let second = commit(&mut fx.store, "m1", "v2", 2, Some("v1")).unwrap();

    assert_eq!(first.commit_sequence.0, 1);
    assert_eq!(second.commit_sequence.0, 2);

    let authority: i64 = fx
        .reader()
        .query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        authority, 2,
        "the last receipt must equal the D cursor it consumed"
    );
}

/// No D commit authority => the commit fails closed and writes nothing.
#[test]
fn commit_fails_closed_without_commit_authority() {
    let mut fx = fixture("commit-absent");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();

    fx.reader()
        .execute("DELETE FROM canonical_commit_authority", [])
        .unwrap();

    let error = commit(&mut fx.store, "m1", "v1", 1, None).unwrap_err();
    assert_eq!(error, StorageError::InvalidSchema);

    let reader = fx.reader();
    assert_eq!(count(&reader, "SELECT COUNT(*) FROM commit_log"), 0);
    assert_eq!(count(&reader, "SELECT COUNT(*) FROM versions"), 0);
    let current: Option<String> = reader
        .query_row(
            "SELECT current_version_id FROM memories WHERE memory_id = 'm1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(current, None, "no version pointer may be advanced");
}

/// The forget fence lives only in D authority; no legacy projection row.
#[test]
fn forget_projects_authority_generation() {
    let mut fx = fixture("forget-authority");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();
    commit(&mut fx.store, "m1", "v1", 1, None).unwrap();

    let sequence = fx
        .store
        .forget_memory(&id("m1"), "reason-forget", &[scope()])
        .unwrap();

    let reader = fx.reader();
    let (generation, cursor): (i64, i64) = reader
        .query_row(
            "SELECT d_fence_generation, d_commit_cursor
             FROM authoritative_canonical_fences
             WHERE target_kind = 'Memory' AND target_id = 'm1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        sequence, generation,
        "the returned fence sequence must be the D generation"
    );
    assert_eq!(cursor, 1, "the fence is recorded against the D cursor");

    // The legacy `canonical_forget_fences` projection is retired on this path:
    // D authority is the only fence record.
    assert_eq!(
        count(&reader, "SELECT COUNT(*) FROM canonical_forget_fences"),
        0,
        "forget must not write the legacy fence projection"
    );
}

/// No D commit authority => forget fails closed and writes nothing.
#[test]
fn forget_fails_closed_without_commit_authority() {
    let mut fx = fixture("forget-absent");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();

    fx.reader()
        .execute("DELETE FROM canonical_commit_authority", [])
        .unwrap();

    let error = fx
        .store
        .forget_memory(&id("m1"), "reason-forget", &[scope()])
        .unwrap_err();
    assert_eq!(error, StorageError::InvalidSchema);

    let reader = fx.reader();
    assert_eq!(
        count(&reader, "SELECT COUNT(*) FROM canonical_forget_fences"),
        0
    );
    assert_eq!(
        count(
            &reader,
            "SELECT COUNT(*) FROM authoritative_canonical_fences"
        ),
        0
    );
    let lifecycle: String = reader
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = 'm1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        lifecycle.contains("Active"),
        "a rejected forget must not flip the lifecycle"
    );
}

/// Existing commit-log rows keep their sequences and values across a forget.
#[test]
fn legacy_commit_log_rows_survive_forget() {
    let mut fx = fixture("legacy-rows");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();
    commit(&mut fx.store, "m1", "v1", 1, None).unwrap();
    commit(&mut fx.store, "m1", "v2", 2, Some("v1")).unwrap();

    let before: Vec<(i64, String, String)> = {
        let reader = fx.reader();
        let mut statement = reader
            .prepare("SELECT commit_sequence, memory_id, version_id FROM commit_log ORDER BY 1")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };

    fx.store
        .forget_version(&id("m1"), &id("v2"), "reason-version", &[scope()])
        .unwrap();

    let after: Vec<(i64, String, String)> = {
        let reader = fx.reader();
        let mut statement = reader
            .prepare("SELECT commit_sequence, memory_id, version_id FROM commit_log ORDER BY 1")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };

    assert_eq!(before, after, "forget must never rewrite commit_log rows");
}

/// A D cursor that collides with a legacy commit row rolls the whole unit of
/// work back, including the cursor allocation.
#[test]
fn commit_sequence_collision_rolls_back_everything() {
    let mut fx = fixture("collision");
    fx.store.create_memory(memory("m1"), &[scope()]).unwrap();
    commit(&mut fx.store, "m1", "v1", 1, None).unwrap();

    fx.reader()
        .execute(
            "UPDATE canonical_commit_authority SET max_d_commit_cursor = 0 WHERE singleton = 1",
            [],
        )
        .unwrap();

    let error = commit(&mut fx.store, "m1", "v2", 2, Some("v1")).unwrap_err();
    assert_eq!(
        error,
        StorageError::InvalidReference,
        "the colliding sequence is rejected by the versions UNIQUE constraint"
    );

    let reader = fx.reader();
    assert_eq!(
        count(&reader, "SELECT COUNT(*) FROM commit_log"),
        1,
        "the legacy row stays the only commit row"
    );
    assert_eq!(count(&reader, "SELECT COUNT(*) FROM versions"), 1);
    let current: Option<String> = reader
        .query_row(
            "SELECT current_version_id FROM memories WHERE memory_id = 'm1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(current.as_deref(), Some("v1"));
    let cursor: i64 = reader
        .query_row(
            "SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        cursor, 0,
        "the cursor allocation must roll back with the work"
    );
}
