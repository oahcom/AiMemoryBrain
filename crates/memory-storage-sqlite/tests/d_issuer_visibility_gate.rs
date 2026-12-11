// §6.4 Entry 1 regression guard: Storage must enforce D-issued Fence values
// across read visibility paths. This test is expected to PASS; it is not
// evidence of a current implementation violation.

use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::authority::{DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::{
    AuthoritativeCanonicalFence, CanonicalFenceTargetKind, SqliteMemoryStorage,
};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: format!("user:{value}"),
    }
}

fn memory() -> Memory {
    Memory {
        memory_id: id("m1"),
        memory_kind: "knowledge".into(),
        scope_refs: vec![scope("s1")],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Candidate,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "now".into(),
        updated_at: "now".into(),
    }
}

fn version_for(memory_id: &str, idv: &str, n: u64, parent: Option<&str>) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(idv),
        memory_id: id(memory_id),
        version_number: n,
        parent_version_id: parent.map(id),
        created_at: "now".into(),
        author_kind: "test".into(),
        change_reason: "test".into(),
        claims: vec![],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![],
        provenance_refs: vec![],
        content_digest: format!("digest-{idv}"),
        schema_version: "1".into(),
    }
}

#[allow(dead_code)]
fn fence(
    memory_id: &str,
    generation: u64,
    cursor: u64,
    epoch: u64,
    reason_digest: &str,
) -> AuthoritativeCanonicalFence {
    AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id(memory_id),
        memory_id: id(memory_id),
        d_fence_generation: generation,
        d_commit_cursor: cursor,
        i_permission_epoch: epoch,
        reason_digest: reason_digest.into(),
    }
}

#[test]
fn d_issued_fence_must_gate_reads() {
    let path = std::env::temp_dir().join(format!("d-issuer-gate-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut storage = SqliteMemoryStorage::open(&path).unwrap();
    let scopes = [scope("s1")];

    storage.create_memory(memory(), &scopes).unwrap();

    storage
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version_for("m1", "v1", 1, None),
                idempotency_key: "commit-v1".into(),
                request_digest: "sha256:commit-v1".into(),
            },
            &scopes,
        )
        .unwrap();

    let auth_conn = rusqlite::Connection::open(&path).unwrap();
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id("m1"),
            memory_id: id("m1"),
            reason_digest: "sha256:d".into(),
        },
    )
    .unwrap();

    let read = storage.read_memory(&id("m1"), &scopes);

    assert_eq!(
        read,
        Ok(None),
        "A D-issued canonical Fence must prevent read_memory from exposing the fenced memory"
    ); // GREEN-WHEN: already satisfied by authoritative Fence enforcement in read visibility paths.
}

#[test]
fn legacy_only_fence_is_not_promoted_to_d_authority() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "d-issuer-visibility-{}-{nonce}.sqlite",
        std::process::id()
    ));

    let mut storage = SqliteMemoryStorage::open(&path).unwrap();
    let scopes = [scope("s1")];
    storage.create_memory(memory(), &scopes).unwrap();

    {
        let conn = rusqlite::Connection::open(&path).expect("open raw connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");
        conn.execute(
            "INSERT INTO canonical_forget_fences
                (target_kind, target_id, fence_sequence, reason_digest, recorded_at)
             VALUES ('Memory', 'm1', 9, 'legacy', '2026-12-03T00:00:00Z')",
            [],
        )
        .expect("insert legacy fence");

        assert!(
            !DAuthorityPort::is_fenced(
                &SqliteDAuthority,
                &conn,
                CanonicalFenceTargetKind::Memory,
                "m1"
            )
            .unwrap(),
            "a legacy canonical_forget_fences row must not answer the D authority question"
        );
    }

    {
        let conn = rusqlite::Connection::open(&path).expect("open verification connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");

        let authoritative: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences",
                [],
                |row| row.get(0),
            )
            .expect("count authoritative fences");
        let generation: i64 = conn
            .query_row(
                "SELECT max_d_fence_generation FROM canonical_authority_watermarks
                 WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .expect("read watermark");

        assert_eq!(authoritative, 0, "legacy fence must not create a D fence");
        assert_eq!(
            generation, 0,
            "legacy fence must not advance the D watermark"
        );
    }

    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(name));
    }
}

#[test]
fn forget_version_fences_only_that_version_and_the_sibling_version_stays_readable() {
    let path = std::env::temp_dir().join(format!("d-issuer-ver-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut storage = SqliteMemoryStorage::open(&path).unwrap();
    let scopes = [scope("s1")];

    storage.create_memory(memory(), &scopes).unwrap();
    storage
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version_for("m1", "version-1", 1, None),
                idempotency_key: "ver-1".into(),
                request_digest: "sha256:ver-1".into(),
            },
            &scopes,
        )
        .unwrap();
    storage
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: Some(id("version-1")),
                new_version: version_for("m1", "version-2", 2, Some("version-1")),
                idempotency_key: "ver-2".into(),
                request_digest: "sha256:ver-2".into(),
            },
            &scopes,
        )
        .unwrap();

    let auth_conn = rusqlite::Connection::open(&path).unwrap();
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Version,
            target_id: id("version-1"),
            memory_id: id("m1"),
            reason_digest: "sha256:forget-version-1".into(),
        },
    )
    .expect("advance version fence");

    assert_eq!(
        storage.read_version(&id("m1"), &id("version-1"), &scopes),
        Ok(None)
    );
    let sibling = storage
        .read_version(&id("m1"), &id("version-2"), &scopes)
        .expect("sibling version read succeeds")
        .expect("sibling version stays readable after its parent is fenced");
    assert_eq!(sibling.memory_version_id, id("version-2"));
}
