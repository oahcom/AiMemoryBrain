use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::authority::{AdvanceFenceRequest, DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::fts5::{
    erase_and_reindex_in_tx, rebuild_fts5_index_in_tx, rebuild_fts5_index_with_authority_in_tx,
    upsert_fts5_entry_in_tx, Fts5ConsistencyMode, Fts5SearchRequest,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::{Connection, OptionalExtension};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid ID")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("rt02-scope"),
        scope_kind: ScopeKind::Project,
        namespace_key: "ns-rt02".to_owned(),
    }
}

struct Fixture {
    path: PathBuf,
    store: SqliteMemoryStorage,
}

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rt02-{}-{nonce}.sqlite", std::process::id()));
        let store = SqliteMemoryStorage::open(&path).expect("open database");
        Self { path, store }
    }

    fn count_document(&self, memory_id: &str) -> i64 {
        let connection = Connection::open(&self.path).expect("open count connection");
        connection
            .query_row(
                "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
                [memory_id],
                |row| row.get(0),
            )
            .expect("count FTS documents")
    }

    fn count_document_in_partition(&self, partition_id: &str, memory_id: &str) -> i64 {
        let connection = Connection::open(&self.path).expect("open partition count connection");
        connection
            .query_row(
                "SELECT COUNT(*) FROM fts5_documents WHERE partition_id = ?1 AND memory_id = ?2",
                [partition_id, memory_id],
                |row| row.get(0),
            )
            .expect("count FTS documents in partition")
    }

    fn insert_local_projection(&self, memory_id: &str) {
        let connection = Connection::open(&self.path).expect("open projection connection");
        connection
            .execute(
                "INSERT INTO canonical_forget_fences
                 (target_kind, target_id, fence_sequence, reason_digest, recorded_at)
                 VALUES ('Memory', ?1, 1, 'local-only-reason', 'now')",
                [memory_id],
            )
            .expect("insert local projection only");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn seed(store: &mut SqliteMemoryStorage, memory_id: &str, token: &str) {
    let memory_id = id(memory_id);
    let version_id = id(&format!("{}-v1", memory_id.as_str()));
    let scopes = [scope()];

    store
        .create_memory(
            Memory::from_parts_unchecked(
                memory_id.clone(),
                "knowledge".to_owned(),
                scopes.to_vec(),
                None,
                MemoryLifecycle::Active,
                "default".to_owned(),
                "normal".to_owned(),
                "now".to_owned(),
                "now".to_owned(),
            ),
            &scopes,
        )
        .expect("create memory");

    store
        .commit_version(
            CommitRequest {
                memory_id: memory_id.clone(),
                expected_current_version: None,
                new_version: MemoryVersion {
                    memory_version_id: version_id.clone(),
                    memory_id: memory_id.clone(),
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "now".to_owned(),
                    author_kind: "test".to_owned(),
                    change_reason: "test".to_owned(),
                    claims: vec![Claim {
                        claim_id: id(&format!("claim-{}", version_id.as_str())),
                        subject_ref: id("rt02-subject"),
                        predicate: "contains".to_owned(),
                        object_value: token.to_owned(),
                        polarity: "positive".to_owned(),
                        epistemic_status: EpistemicStatus::Observed,
                        confidence: None,
                        temporal_ref: None,
                        asserted_at: "now".to_owned(),
                        scope_refs: scopes.to_vec(),
                        qualifiers: vec![],
                        evidence_refs: vec![],
                    }],
                    entity_refs: vec![],
                    relation_refs: vec![],
                    source_refs: vec![],
                    provenance_refs: vec![],
                    content_digest: format!("digest-{}", version_id.as_str()),
                    schema_version: "1".to_owned(),
                },
                idempotency_key: format!("{}-op", memory_id.as_str()),
                request_digest: format!("{}-digest", memory_id.as_str()),
            },
            &scopes,
        )
        .expect("commit version");
}

fn add_d_fence(tx: &mut memory_storage_sqlite::uow::ActiveWriteTx<'_>, memory_id: &str) {
    use memory_event_store::uow_ports::CanonicalCommitPort;
    use memory_storage_sqlite::uow_ports::SqliteCanonicalCommit;

    let authority = SqliteDAuthority;
    let _ = SqliteCanonicalCommit
        .advance_commit_cursor(tx)
        .expect("advance D commit cursor");

    authority
        .advance_fence_for_target_in_tx(
            tx,
            &AdvanceFenceRequest {
                target_kind: memory_storage_sqlite::CanonicalFenceTargetKind::Memory,
                target_id: id(memory_id),
                memory_id: id(memory_id),
                reason_digest: format!("d-fence-{memory_id}"),
            },
        )
        .expect("advance authoritative D fence");
}

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "rt02-partition".to_owned(),
        query: query.to_owned(),
        limit: 50,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

fn local_projection_neither_vetoes_writes_nor_authorizes_erasure() {
    let mut fixture = Fixture::new();
    seed(&mut fixture.store, "m-local", "rt02localtoken");
    fixture.insert_local_projection("m-local");

    // Transactional insert, followed by conflict/replacement.
    {
        let mut tx = fixture.store.begin_write().expect("begin insert UoW");
        assert_eq!(
            upsert_fts5_entry_in_tx(
                &mut tx,
                &SqliteDAuthority,
                "m-local",
                "m-local-v1",
                "rt02localtoken",
                &[scope()],
            ),
            Ok(())
        );
        tx.commit().expect("commit transactional insert");
    }
    assert_eq!(fixture.count_document("m-local"), 1);

    {
        let mut tx = fixture.store.begin_write().expect("begin replacement UoW");
        assert_eq!(
            upsert_fts5_entry_in_tx(
                &mut tx,
                &SqliteDAuthority,
                "m-local",
                "m-local-v1",
                "rt02localtoken transactional replacement",
                &[scope()],
            ),
            Ok(())
        );
        tx.commit().expect("commit transactional replacement");
    }
    assert_eq!(fixture.count_document("m-local"), 1);

    // Public insert, followed by conflict/replacement.
    assert_eq!(
        fixture
            .store
            .upsert_fts5_entry("m-local", "m-local-v1", "rt02localtoken", &[scope()],),
        Ok(())
    );
    assert_eq!(
        fixture.store.upsert_fts5_entry(
            "m-local",
            "m-local-v1",
            "rt02localtoken public replacement",
            &[scope()],
        ),
        Ok(())
    );
    assert_eq!(fixture.count_document("m-local"), 1);

    // Exercise ordinary rebuild APIs.
    {
        let mut tx = fixture.store.begin_write().expect("begin rebuild UoW");
        rebuild_fts5_index_in_tx(&mut tx, &SqliteDAuthority, "rt02-partition", 0, 0)
            .expect("transactional rebuild");
        tx.commit().expect("commit rebuild");
    }
    fixture
        .store
        .rebuild_fts5_index("rt02-partition", 0, 0)
        .expect("public rebuild");

    // Exercise both authority-aware rebuild APIs without a supplied snapshot.
    {
        let mut tx = fixture
            .store
            .begin_write()
            .expect("begin authority-aware rebuild UoW");
        rebuild_fts5_index_with_authority_in_tx(
            &mut tx,
            &SqliteDAuthority,
            "rt02-partition",
            0,
            0,
            None,
        )
        .expect("transactional authority-aware rebuild without snapshot");
        tx.commit().expect("commit authority-aware rebuild");
    }
    fixture
        .store
        .rebuild_fts5_index_with_authority("rt02-partition", 0, 0, None)
        .expect("public authority-aware rebuild without snapshot");

    assert_eq!(
        fixture.count_document_in_partition("rt02-partition", "m-local"),
        1
    );
    assert_eq!(fixture.count_document_in_partition("default", "m-local"), 1);

    // A local projection alone must not authorize erasure.
    {
        let mut tx = fixture.store.begin_write().expect("begin erase UoW");
        assert_eq!(
            erase_and_reindex_in_tx(&mut tx, &SqliteDAuthority, &[id("m-local")]),
            Ok(0)
        );
        tx.commit().expect("commit no-op erase");
    }
    assert_eq!(fixture.store.erase_and_reindex(&[id("m-local")]), Ok(0));
    assert_eq!(
        fixture.count_document_in_partition("rt02-partition", "m-local"),
        1
    );
}

fn authoritative_d_fence_gates_writes_rebuild_and_erasure() {
    let mut fixture = Fixture::new();
    seed(&mut fixture.store, "m-d-fenced", "rt02dfencedtoken");

    fixture
        .store
        .upsert_fts5_entry(
            "m-d-fenced",
            "m-d-fenced-v1",
            "rt02dfencedtoken",
            &[scope()],
        )
        .expect("initial FTS write");
    assert_eq!(fixture.count_document("m-d-fenced"), 1);

    {
        let mut tx = fixture.store.begin_write().expect("begin fence UoW");
        add_d_fence(&mut tx, "m-d-fenced");
        tx.commit().expect("commit D fence");
    }

    let connection = Connection::open(&fixture.path).expect("open verification connection");
    let local_fence: Option<i64> = connection
        .query_row(
            "SELECT fence_sequence FROM canonical_forget_fences
             WHERE target_kind = 'Memory' AND target_id = 'm-d-fenced'",
            [],
            |row| row.get(0),
        )
        .optional()
        .expect("query local projection");
    assert_eq!(local_fence, None);
    drop(connection);

    // A new document and a replacement of the existing document must both fail.
    {
        let mut tx = fixture
            .store
            .begin_write()
            .expect("begin denied insert UoW");
        assert_eq!(
            upsert_fts5_entry_in_tx(
                &mut tx,
                &SqliteDAuthority,
                "m-d-fenced",
                "m-d-fenced-late-insert",
                "late insert",
                &[scope()],
            ),
            Err(StorageError::Forgotten)
        );
        drop(tx);
    }
    assert_eq!(
        fixture.store.upsert_fts5_entry(
            "m-d-fenced",
            "m-d-fenced-late-insert",
            "late insert",
            &[scope()],
        ),
        Err(StorageError::Forgotten)
    );

    {
        let mut tx = fixture
            .store
            .begin_write()
            .expect("begin denied replacement UoW");
        assert_eq!(
            upsert_fts5_entry_in_tx(
                &mut tx,
                &SqliteDAuthority,
                "m-d-fenced",
                "m-d-fenced-v1",
                "attempted transactional replacement",
                &[scope()],
            ),
            Err(StorageError::Forgotten)
        );
        drop(tx);
    }
    assert_eq!(
        fixture.store.upsert_fts5_entry(
            "m-d-fenced",
            "m-d-fenced-v1",
            "attempted public replacement",
            &[scope()],
        ),
        Err(StorageError::Forgotten)
    );
    assert_eq!(
        fixture.count_document("m-d-fenced"),
        1,
        "denied writes must preserve the existing document"
    );

    // The authoritative D fence permits erasure through the public API.
    assert_eq!(fixture.store.erase_and_reindex(&[id("m-d-fenced")]), Ok(1));
    assert_eq!(fixture.count_document("m-d-fenced"), 0);

    // Ordinary and authority-aware rebuilds must never resurrect the D-fenced document.
    {
        let mut tx = fixture.store.begin_write().expect("begin rebuild UoW");
        rebuild_fts5_index_in_tx(&mut tx, &SqliteDAuthority, "rt02-partition", 0, 0)
            .expect("transactional rebuild after D fence");
        tx.commit().expect("commit rebuild after D fence");
    }
    fixture
        .store
        .rebuild_fts5_index("rt02-partition", 0, 0)
        .expect("public rebuild after D fence");

    {
        let mut tx = fixture
            .store
            .begin_write()
            .expect("begin authority-aware rebuild UoW");
        rebuild_fts5_index_with_authority_in_tx(
            &mut tx,
            &SqliteDAuthority,
            "rt02-partition",
            0,
            0,
            None,
        )
        .expect("transactional authority-aware rebuild after D fence");
        tx.commit().expect("commit authority-aware rebuild");
    }
    fixture
        .store
        .rebuild_fts5_index_with_authority("rt02-partition", 0, 0, None)
        .expect("public authority-aware rebuild after D fence");

    assert_eq!(
        fixture.count_document("m-d-fenced"),
        0,
        "rebuilds must never resurrect the fenced document"
    );

    // Exercise transactional erasure as an idempotent no-op afterwards.
    {
        let mut tx = fixture.store.begin_write().expect("begin final erase UoW");
        assert_eq!(
            erase_and_reindex_in_tx(&mut tx, &SqliteDAuthority, &[id("m-d-fenced")]),
            Ok(0)
        );
        tx.commit().expect("commit final no-op erase");
    }
    assert_eq!(fixture.count_document("m-d-fenced"), 0);
}

#[test]
fn rt02_d_fence_advanced_in_same_tx_fails_closed() {
    let mut store = SqliteMemoryStorage::in_memory().expect("in-memory storage");
    let scope = scope();
    let memory = Memory::from_parts_unchecked(
        id("m1"),
        "note".into(),
        vec![scope.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".into(),
        "normal".into(),
        "2026-12-02T00:00:00Z".into(),
        "2026-12-02T00:00:00Z".into(),
    );
    store
        .create_memory(memory, std::slice::from_ref(&scope))
        .expect("seed memory");

    let authority = SqliteDAuthority;
    let mut tx = store.begin_write().expect("begin unit of work");
    authority
        .advance_fence(
            &mut tx,
            &memory_storage_sqlite::AuthoritativeCanonicalFence {
                target_kind: memory_storage_sqlite::CanonicalFenceTargetKind::Memory,
                target_id: id("m1"),
                memory_id: id("m1"),
                d_fence_generation: 1,
                d_commit_cursor: 10,
                i_permission_epoch: 1,
                reason_digest: "rt02-reason-digest".into(),
            },
        )
        .expect("advance D fence in tx");

    assert_eq!(
        upsert_fts5_entry_in_tx(
            &mut tx,
            &authority,
            "m1",
            "v-m1-late",
            "late projection",
            std::slice::from_ref(&scope),
        ),
        Err(StorageError::Forgotten)
    );

    tx.commit().expect("commit");
    let response = store
        .search_fts5(&request("late"), std::slice::from_ref(&scope))
        .unwrap_or_else(|error| panic!("search must not fail: {error:?}"));
    assert!(
        response.hits.is_empty(),
        "committed D fence must suppress FTS hits"
    );
}

#[test]
fn rt02_every_fts_write_gated_by_d_authority_not_local_projection() {
    local_projection_neither_vetoes_writes_nor_authorizes_erasure();
    authoritative_d_fence_gates_writes_rebuild_and_erasure();
}
