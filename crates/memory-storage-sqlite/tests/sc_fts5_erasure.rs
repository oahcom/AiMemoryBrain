use memory_domain::{
    CanonicalCommitCursor, Claim, EpistemicStatus, ForgetFenceCursor, LifecycleEventCursor, Memory,
    MemoryLifecycle, MemoryVersion, OpaqueId, PermissionEpoch, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, IndexAuthoritySnapshot, MemoryStorage, StorageError};
use memory_storage_sqlite::fts5::{
    Fts5ConsistencyMode, Fts5SearchCompleteness, Fts5SearchRequest, IndexPartitionKind,
    IndexWatermark,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("fts-scope"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:fts-scope".into(),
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

fn search(
    store: &SqliteMemoryStorage,
    query: &str,
) -> Result<memory_storage_sqlite::fts5::Fts5SearchResponse, StorageError> {
    store.search_fts5(
        &Fts5SearchRequest {
            partition_id: "p".into(),
            query: query.into(),
            limit: 20,
            consistency: Fts5ConsistencyMode::Strict,
        },
        &[scope()],
    )
}

#[test]
fn fts5_forget_erasure_purges_index_and_payload() {
    let path = temp_db_path("fts5-erasure");
    remove_db_files(&path);

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();

    let token = format!("SC_FTS5_SECRET_{nonce}");

    {
        let mut store = SqliteMemoryStorage::open(&path).expect("open file-backed store");

        let memory = Memory::from_parts_unchecked(
            id("m1"),
            "knowledge".into(),
            vec![scope()],
            None,
            MemoryLifecycle::Candidate,
            "default".into(),
            "normal".into(),
            "now".into(),
            "now".into(),
        );

        store
            .create_memory(memory, &[scope()])
            .expect("create memory");

        let claim = Claim {
            claim_id: id("claim-fts"),
            subject_ref: id("subject-fts"),
            predicate: "contains_secret_marker".into(),
            object_value: token.clone(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "now".into(),
            scope_refs: vec![scope()],
            qualifiers: vec![],
            evidence_refs: vec![],
        };

        let version = MemoryVersion {
            memory_version_id: id("v1"),
            memory_id: id("m1"),
            version_number: 1,
            parent_version_id: None,
            created_at: "now".into(),
            author_kind: "test".into(),
            change_reason: "fts erasure evidence".into(),
            claims: vec![claim],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![],
            provenance_refs: vec![],
            content_digest: "fts-content-digest".into(),
            schema_version: "1".into(),
        };

        store
            .commit_version(
                CommitRequest {
                    memory_id: id("m1"),
                    expected_current_version: None,
                    new_version: version,
                    idempotency_key: "fts-erasure-commit".into(),
                    request_digest: "fts-erasure-request".into(),
                },
                &[scope()],
            )
            .expect("commit token-bearing version");

        store
            .upsert_fts5_entry("m1", "v1", &token, &[scope()])
            .expect("insert token into FTS index");

        // FTS_SCHEMA_VERSION is private in the adapter. The verified schema
        // version is "2" (external-content), so the test supplies that
        // literal explicitly.
        store
            .advance_fts5_watermark_with_authority(
                &IndexWatermark {
                    partition_id: "p".into(),
                    partition_kind: IndexPartitionKind::Fts5,
                    applied_through: CanonicalCommitCursor::new(1),
                    applied_fence_cursor: None,
                    permission_epoch: None,
                    applied_lifecycle_cursor: Some(LifecycleEventCursor::new(1)),
                    index_generation: 1,
                    schema_version: Some("2".into()),
                    has_gap: false,
                },
                Some(&IndexAuthoritySnapshot {
                    applied_fence_cursor: ForgetFenceCursor::new(0),
                    permission_epoch: PermissionEpoch::new(1),
                    verified_generation: 1,
                    has_gap: false,
                }),
            )
            .expect("advance index watermark");

        let before = search(&store, &token).expect("strict search before Forget");
        assert_eq!(before.completeness, Fts5SearchCompleteness::Complete);
        assert_eq!(before.hits.len(), 1);
        assert_eq!(before.hits[0].memory_id, "m1");
        assert_eq!(before.hits[0].version_id, "v1");

        assert_eq!(
            seed_and_forget_authorized(
                &mut store,
                &path,
                &id("m1"),
                "forget-reason",
                &[scope()],
                "nonce-sc-fts5"
            ),
            1
        );

        store
            .advance_fts5_watermark_with_authority(
                &IndexWatermark {
                    partition_id: "p".into(),
                    partition_kind: IndexPartitionKind::Fts5,
                    applied_through: CanonicalCommitCursor::new(1),
                    applied_fence_cursor: None,
                    permission_epoch: None,
                    applied_lifecycle_cursor: Some(LifecycleEventCursor::new(1)),
                    index_generation: 2,
                    schema_version: Some("2".into()),
                    has_gap: false,
                },
                Some(&IndexAuthoritySnapshot {
                    applied_fence_cursor: ForgetFenceCursor::new(1),
                    permission_epoch: PermissionEpoch::new(1),
                    verified_generation: 2,
                    has_gap: false,
                }),
            )
            .expect("publish post-forget partition authority");

        let after_forget = search(&store, &token).expect("strict search after Forget");
        assert_eq!(after_forget.hits.len(), 0);

        assert_eq!(
            store
                .read_current(&id("m1"), &[scope()])
                .expect("read forgotten current"),
            None
        );

        store
            .rebuild_fts5_index_with_authority(
                "p",
                1,
                1,
                Some(&IndexAuthoritySnapshot {
                    applied_fence_cursor: ForgetFenceCursor::new(1),
                    permission_epoch: PermissionEpoch::new(1),
                    verified_generation: 3,
                    has_gap: false,
                }),
            )
            .expect("rebuild index after Forget");

        let after_rebuild = search(&store, &token).expect("strict search after rebuild");
        assert_eq!(after_rebuild.hits.len(), 0);
    }

    {
        let connection = Connection::open(&path).expect("open raw database");

        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .expect("checkpoint and vacuum");

        drop(connection);
    }

    let bytes = fs::read(&path).expect("read compacted database");
    let database_text = String::from_utf8_lossy(&bytes);

    // Forget now tombstones the canonical version payload in the same
    // transaction, so no plaintext survives a compacted database file.
    assert!(
        !database_text.contains(&token),
        "the canonical version payload still physically contains the forgotten token"
    );

    remove_db_files(&path);
}

#[test]
fn fts5_index_is_external_content() {
    let store = SqliteMemoryStorage::in_memory().expect("open store");

    let connection = Connection::open_in_memory().expect("open independent SQLite connection");
    let _ = connection;

    drop(store);

    // The public adapter does not expose its Connection. Open a file-backed
    // adapter so the schema can be inspected through a second connection.
    let path = temp_db_path("fts5-ddl");
    remove_db_files(&path);

    let store = SqliteMemoryStorage::open(&path).expect("open file-backed store");
    drop(store);

    let connection = Connection::open(&path).expect("open raw schema connection");

    let ddl: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='memories_fts'",
            [],
            |row| row.get(0),
        )
        .expect("read FTS5 DDL");

    println!("memories_fts DDL: {ddl}");

    assert!(
        ddl.to_lowercase().contains("content='fts5_documents'"),
        "FTS5 admission requires an external-content index over fts5_documents"
    );

    // The owner ruling admits FTS5 only as an external-content index.
    // External-content DDL is asserted above; erasure consistency is proven
    // separately in tests/fts5_erasure_consistency.rs.

    drop(connection);
    remove_db_files(&path);
}

fn seed_and_forget_authorized(
    store: &mut memory_storage_sqlite::SqliteMemoryStorage,
    db_path: &std::path::Path,
    memory_id: &memory_domain::OpaqueId,
    reason_digest: &str,
    scope: &[memory_domain::ScopeRef],
    nonce: &str,
) -> i64 {
    let _ = scope;
    let conn = rusqlite::Connection::open(db_path).expect("open auth conn");
    conn.execute(
        "INSERT OR IGNORE INTO memory_transport_identities
         (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
         VALUES ('test-principal', 'test-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
        [],
    )
    .expect("insert identity");
    conn.execute(
        "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch)
         VALUES ('test-principal', 'test-tenant', 'memory', 1)",
        [],
    )
    .expect("insert epoch");
    conn.execute(
        "INSERT OR IGNORE INTO memory_authorization_grants
         (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
         VALUES ('test-principal', 'test-tenant', 'memory', 'memory:forget', 1, 'active')",
        [],
    )
    .expect("insert grant");
    drop(conn);
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{}", memory_id.as_str()),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "test-principal",
        tenant_id: "test-tenant",
        nonce,
        required_scopes: &required,
    };
    store
        .forget_t1_authorized(memory_id, reason_digest, scope, &auth)
        .expect("forget_t1_authorized")
}
