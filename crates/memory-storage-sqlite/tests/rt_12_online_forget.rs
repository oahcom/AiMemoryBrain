//! RT-12 — `Online Forget`.
//!
//! The chain under test is the production one:
//! `forget_t1` → D fence forward (`authoritative_canonical_fences` +
//! `canonical_authority_watermarks`) → index invalidation
//! (`fts5_documents`) → payload tombstone → durable `forget_cleanup_tasks`
//! enqueue, all in one write transaction; then `forget_t2` reclaims and clears
//! the debt.
//!
//! Every step is asserted on observable database state, and the retired
//! `canonical_forget_fences` projection must gain no row at any step.
//!
//! `forget_t2` needs real files for the canary scan; the fixture therefore uses
//! a file database throughout.

use std::time::{Duration, Instant};

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::forget::RetrievalMode;
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};
use memory_storage_sqlite::SqliteMemoryStorage;
use rusqlite::Connection;

const MEMORY: &str = "rt12-memory";
const VERSION: &str = "rt12-memory-v1";
const CANARY: &str = "CANARY-RT12-ONLINE-4f19";

struct Fixture {
    store: SqliteMemoryStorage,
    path: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(name));
        }
    }
}

fn fixture(label: &str) -> Fixture {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rt12-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let mut store = SqliteMemoryStorage::open(&path).expect("open store");
    seed(&mut store);
    Fixture { store, path }
}

impl Fixture {
    fn raw(&self) -> Connection {
        let conn = Connection::open(&self.path).expect("open raw connection");
        conn.busy_timeout(Duration::from_secs(5))
            .expect("set busy timeout");
        conn
    }

    fn count(&self, sql: &str) -> i64 {
        self.raw().query_row(sql, [], |row| row.get(0)).expect(sql)
    }

    fn scalar(&self, sql: &str) -> i64 {
        self.raw()
            .query_row(sql, [], |row| row.get(0))
            .expect("scalar")
    }

    fn authoritative_fences(&self, target_id: &str) -> i64 {
        self.raw()
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences WHERE target_id = ?1",
                [target_id],
                |row| row.get(0),
            )
            .expect("count authoritative fences")
    }

    fn legacy_fences(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM canonical_forget_fences")
    }

    fn cleanup_state(&self) -> Option<(i64, String)> {
        self.raw()
            .query_row(
                "SELECT fence_sequence, state FROM forget_cleanup_tasks WHERE memory_id = ?1",
                [MEMORY],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok()
    }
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

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "partition-rt12".into(),
        query: query.to_owned(),
        limit: 10,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

fn seed(store: &mut SqliteMemoryStorage) {
    let scopes = [scope()];
    store
        .create_memory(
            Memory {
                memory_id: id(MEMORY),
                memory_kind: "knowledge".into(),
                scope_refs: scopes.to_vec(),
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "default".into(),
                sensitivity: "normal".into(),
                created_at: "now".into(),
                updated_at: "now".into(),
            },
            &scopes,
        )
        .expect("create memory");

    store
        .commit_version(
            CommitRequest {
                memory_id: id(MEMORY),
                expected_current_version: None,
                new_version: MemoryVersion {
                    memory_version_id: id(VERSION),
                    memory_id: id(MEMORY),
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "now".into(),
                    author_kind: "test".into(),
                    change_reason: "test".into(),
                    claims: vec![Claim {
                        claim_id: id("claim-rt12"),
                        subject_ref: id("subject-1"),
                        predicate: "notes".into(),
                        object_value: CANARY.to_owned(),
                        polarity: "positive".into(),
                        epistemic_status: EpistemicStatus::Observed,
                        confidence: None,
                        temporal_ref: None,
                        asserted_at: "now".into(),
                        scope_refs: scopes.to_vec(),
                        qualifiers: vec![],
                        evidence_refs: vec![],
                    }],
                    entity_refs: vec![],
                    relation_refs: vec![],
                    source_refs: vec![],
                    provenance_refs: vec![],
                    content_digest: "digest-rt12".into(),
                    schema_version: "1".into(),
                },
                idempotency_key: "rt12-op1".into(),
                request_digest: "rt12-d1".into(),
            },
            &scopes,
        )
        .expect("commit version");

    store
        .upsert_fts5_entry(MEMORY, VERSION, CANARY, &scopes)
        .expect("index fts5 entry");
}

fn indexed_documents(fx: &Fixture) -> i64 {
    fx.raw()
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
            [MEMORY],
            |row| row.get(0),
        )
        .expect("count fts5 documents")
}

#[test]
fn t1_moves_every_observable_state_in_one_commit() {
    let mut fx = fixture("state");
    let scopes = [scope()];

    // Pre-state: visible, indexed, unfenced, no cleanup debt.
    assert_eq!(fx.authoritative_fences(MEMORY), 0);
    assert_eq!(fx.legacy_fences(), 0);
    assert_eq!(fx.cleanup_state(), None);
    assert_eq!(indexed_documents(&fx), 1);
    assert_eq!(
        fx.store
            .search_fts5(&request("CANARY"), &scopes)
            .expect("baseline search")
            .hits
            .len(),
        1,
        "the search used below must be able to find the target before T1"
    );
    assert_eq!(
        fx.scalar(
            "SELECT max_d_fence_generation FROM canonical_authority_watermarks WHERE singleton = 1"
        ),
        0
    );
    let cursor_before =
        fx.scalar("SELECT max_d_commit_cursor FROM canonical_commit_authority WHERE singleton = 1");

    let generation = fx
        .store
        .forget_t1(&id(MEMORY), "rt12-reason", &scopes)
        .expect("forget_t1");
    assert_eq!(generation, 1, "the first D fence generation is 1");

    // D fence forward.
    let (kind, fence_generation, fence_cursor, epoch): (String, i64, i64, i64) = fx
        .raw()
        .query_row(
            "SELECT target_kind, d_fence_generation, d_commit_cursor, i_permission_epoch
             FROM authoritative_canonical_fences WHERE target_id = ?1",
            [MEMORY],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("read D fence row");
    assert_eq!(kind, "Memory");
    assert_eq!(fence_generation, 1);
    assert_eq!(
        (fence_cursor, epoch),
        (cursor_before, 1),
        "the fence records the D cursor it was written against and a nonzero permission epoch"
    );
    assert_eq!(
        fx.scalar(
            "SELECT max_d_fence_generation FROM canonical_authority_watermarks WHERE singleton = 1"
        ),
        1
    );
    assert_eq!(
        fx.scalar(
            "SELECT max_i_permission_epoch FROM canonical_authority_watermarks WHERE singleton = 1"
        ),
        1
    );

    // Projection + payload: lifecycle flips, claims are stripped.
    let memory_json: String = fx
        .raw()
        .query_row(
            "SELECT memory_json FROM memories WHERE memory_id = ?1",
            [MEMORY],
            |row| row.get(0),
        )
        .expect("read memory row");
    assert!(memory_json.contains("\"lifecycle_state\":\"Forgotten\""));
    let version_json: String = fx
        .raw()
        .query_row(
            "SELECT version_json FROM versions WHERE version_id = ?1",
            [VERSION],
            |row| row.get(0),
        )
        .expect("read version row");
    assert!(
        version_json.contains("\"claims\":[]"),
        "T1 must tombstone the payload in the same transaction: {version_json}"
    );

    // Index invalidation + durable cleanup debt.
    assert_eq!(indexed_documents(&fx), 0, "T1 erases the index documents");
    assert_eq!(
        fx.cleanup_state(),
        Some((1, "pending".to_owned())),
        "T1 must enqueue the T2 debt with the D generation"
    );
    assert_eq!(
        fx.store.pending_forget_cleanup().unwrap().len(),
        1,
        "exactly one pending task"
    );

    // The retired projection gains no row.
    assert_eq!(fx.legacy_fences(), 0, "no canonical_forget_fences insert");

    // Visibility is gone on every read path, in the same breath.
    assert!(fx
        .store
        .search_fts5(&request("CANARY"), &scopes)
        .unwrap()
        .hits
        .is_empty());
    assert!(fx
        .store
        .retrieve(RetrievalMode::Fts5, &request("CANARY"), &scopes)
        .unwrap()
        .hits
        .is_empty());
    assert_eq!(fx.store.read_memory(&id(MEMORY), &scopes), Ok(None));
    assert_eq!(fx.store.read_current(&id(MEMORY), &scopes), Ok(None));
}

#[test]
fn t1_is_online_while_an_old_reader_snapshot_is_open() {
    let mut fx = fixture("online");
    let scopes = [scope()];

    let pages_before = fx.scalar("PRAGMA page_count");
    let hits_before = fx.store.canary_hits(CANARY.as_bytes()).unwrap();
    assert!(hits_before > 0, "the canary must be on disk before T1");

    // A reader that started before the forget keeps its snapshot open.
    let reader = Connection::open(&fx.path).expect("open snapshot reader");
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM memories;")
        .expect("open read snapshot");

    let started = Instant::now();
    let generation = fx
        .store
        .forget_t1(&id(MEMORY), "rt12-online", &scopes)
        .expect("forget_t1 must not wait for the open reader");
    let elapsed = started.elapsed();
    eprintln!("online: forget_t1 took {elapsed:?} with an open snapshot");

    assert_eq!(generation, 1);
    assert!(
        elapsed < Duration::from_secs(2),
        "T1 must complete online, not wait for a reader or a checkpoint: {elapsed:?}"
    );

    // The old snapshot still sees the pre-forget world: no global lock-out.
    let snapshot_documents: i64 = reader
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
            [MEMORY],
            |row| row.get(0),
        )
        .expect("read from the old snapshot");
    assert_eq!(snapshot_documents, 1);
    reader.execute_batch("COMMIT").expect("close snapshot");

    // A fresh connection sees the committed forget, and nothing was reclaimed.
    let fresh = Connection::open(&fx.path).expect("open fresh connection");
    let fresh_documents: i64 = fresh
        .query_row(
            "SELECT COUNT(*) FROM fts5_documents WHERE memory_id = ?1",
            [MEMORY],
            |row| row.get(0),
        )
        .expect("read from a fresh connection");
    assert_eq!(fresh_documents, 0);
    assert!(
        fx.store.canary_hits(CANARY.as_bytes()).unwrap() > 0,
        "T1 is a visibility change; physical reclaim belongs to T2"
    );
    assert_eq!(
        fx.scalar("PRAGMA page_count"),
        pages_before,
        "T1 must not run VACUUM (page count is a cheap no-rewrite probe)"
    );
}

#[test]
fn t2_finalizes_the_debt_and_zeroes_the_canary() {
    let mut fx = fixture("t2");
    let scopes = [scope()];

    fx.store
        .forget_t1(&id(MEMORY), "rt12-t2", &scopes)
        .expect("forget_t1");

    let outcome = fx
        .store
        .forget_t2(&id(MEMORY), CANARY.as_bytes())
        .expect("forget_t2");

    eprintln!("t2: outcome={outcome:?}");
    assert_eq!(outcome.canary_hits, 0, "zero canary hits is the only pass");
    assert_eq!(
        outcome.erased_documents, 0,
        "T1 already erased the documents; T2 reports no new erasures"
    );
    assert_eq!(
        fx.cleanup_state(),
        Some((1, "done".to_owned())),
        "T2 must mark the durable task done"
    );
    assert!(fx.store.pending_forget_cleanup().unwrap().is_empty());
    assert_eq!(
        fx.store.fts5_indexed_match_count("CANARY").unwrap(),
        0,
        "the token must not survive in the index"
    );
    assert_eq!(fx.legacy_fences(), 0, "T2 writes no legacy projection row");
}

#[test]
fn t1_is_idempotent_on_the_d_path_and_keeps_the_projection_empty() {
    let mut fx = fixture("idempotent");
    let scopes = [scope()];

    assert_eq!(fx.store.forget_t1(&id(MEMORY), "rt12-once", &scopes), Ok(1));
    assert_eq!(
        fx.store.forget_t1(&id(MEMORY), "rt12-once", &scopes),
        Ok(1),
        "the D short-circuit returns the recorded generation"
    );

    assert_eq!(fx.authoritative_fences(MEMORY), 1, "one D fence row only");
    assert_eq!(fx.legacy_fences(), 0);
    assert_eq!(
        fx.scalar(
            "SELECT max_d_fence_generation FROM canonical_authority_watermarks WHERE singleton = 1"
        ),
        1,
        "an idempotent replay must not advance the watermark"
    );
    assert_eq!(
        fx.store.pending_forget_cleanup().unwrap().len(),
        1,
        "the replay must not duplicate the cleanup debt"
    );
}

#[test]
fn a_rejected_t1_leaves_no_trace() {
    let mut fx = fixture("rejected");
    let scopes = [scope()];

    assert_eq!(
        fx.store.forget_t1(&id(MEMORY), "", &scopes),
        Err(StorageError::InvalidSchema)
    );

    assert_eq!(fx.authoritative_fences(MEMORY), 0);
    assert_eq!(fx.legacy_fences(), 0);
    assert_eq!(fx.cleanup_state(), None);
    assert_eq!(indexed_documents(&fx), 1);
    assert!(fx
        .store
        .read_memory(&id(MEMORY), &scopes)
        .unwrap()
        .is_some());
}
