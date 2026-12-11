//! RT-02 — `FTS/production read path gated by D authority`.
//!
//! What this file pins today, against the implementation as it stands on
//! `origin/main`:
//!
//! * The production FTS read path (`search_fts5` / `retrieve(Fts5)`) and every
//!   storage read path (`read_memory`, `read_current`, `read_version`) hide a
//!   target once `authoritative_canonical_fences` holds a row for it. With a
//!   row inserted directly the lifecycle still reads `Active` and the FTS index
//!   still matches the document, so the hiding is done by the D fence gate on
//!   the read path, not by lifecycle rewriting or index deletion.
//! * The FTS write path (`upsert_fts5_entry`) asks only the D authority
//!   (`deny_if_d_fenced`), so a legacy `canonical_forget_fences` row cannot veto
//!   a write, and a D fence denies it with `StorageError::Forgotten`.
//! * The read path is a deny-only union (D fence OR legacy projection). When a
//!   legacy row exists and no D row does, the read path still hides the target
//!   (fail-closed, strictly more restrictive than D alone) while
//!   `DAuthorityPort::is_fenced` answers `false` and the write path is allowed.
//!   The legacy row never *grants* visibility and never answers the D question.
//!
//! Nothing here claims RT-02 passes; only a recorded `--run` may.

use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::authority::{DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::forget::RetrievalMode;
use memory_storage_sqlite::fts5::{Fts5ConsistencyMode, Fts5SearchRequest};
use memory_storage_sqlite::{
    AuthoritativeCanonicalFence, CanonicalFenceTargetKind, SqliteMemoryStorage,
};
use rusqlite::Connection;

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
        "rt02-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let store = SqliteMemoryStorage::open(&path).expect("open store");
    Fixture { store, path }
}

impl Fixture {
    fn raw(&self) -> Connection {
        let conn = Connection::open(&self.path).expect("open raw connection");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");
        conn
    }

    /// Records a D fence row the way the D authority stores it, without the
    /// additional payload/index work a full forget entry point performs.
    fn insert_d_fence(&self, kind: &str, target_id: &str, generation: i64) {
        self.raw()
            .execute(
                "INSERT INTO authoritative_canonical_fences (
                     target_kind, target_id, d_fence_generation, d_commit_cursor,
                     i_permission_epoch, reason_digest, recorded_at
                 ) VALUES (?1, ?2, ?3, 1, 1, 'sha256:rt02', '2026-12-03T00:00:00Z')",
                rusqlite::params![kind, target_id, generation],
            )
            .expect("insert authoritative fence row");
    }

    fn memory_json(&self, memory_id: &str) -> String {
        self.raw()
            .query_row(
                "SELECT memory_json FROM memories WHERE memory_id = ?1",
                [memory_id],
                |row| row.get(0),
            )
            .expect("read memory row")
    }
}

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

fn request(query: &str) -> Fts5SearchRequest {
    Fts5SearchRequest {
        partition_id: "partition-rt02".into(),
        query: query.to_owned(),
        limit: 20,
        consistency: Fts5ConsistencyMode::NonStrict,
    }
}

#[allow(dead_code)]
fn fence(kind: CanonicalFenceTargetKind, target_id: &str) -> AuthoritativeCanonicalFence {
    AuthoritativeCanonicalFence {
        target_kind: kind,
        target_id: id(target_id),
        memory_id: id("rt02-writer"),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "sha256:rt02".into(),
    }
}

/// Seeds one memory + version + FTS5 document carrying `token`.
fn seed(fx: &mut Fixture, memory_id: &str, token: &str) -> (OpaqueId, OpaqueId) {
    let memory_id = id(memory_id);
    let version_id = id(&format!("{}-v1", memory_id.as_str()));
    let scopes = [scope("s1")];

    fx.store
        .create_memory(
            Memory {
                memory_id: memory_id.clone(),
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

    fx.store
        .commit_version(
            CommitRequest {
                memory_id: memory_id.clone(),
                expected_current_version: None,
                new_version: MemoryVersion {
                    memory_version_id: version_id.clone(),
                    memory_id: memory_id.clone(),
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "now".into(),
                    author_kind: "test".into(),
                    change_reason: "test".into(),
                    claims: vec![Claim {
                        claim_id: id(&format!("claim-{}", version_id.as_str())),
                        subject_ref: id("subject-1"),
                        predicate: "notes".into(),
                        object_value: token.to_owned(),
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
                    content_digest: format!("digest-{}", version_id.as_str()),
                    schema_version: "1".into(),
                },
                idempotency_key: format!("{}-op1", memory_id.as_str()),
                request_digest: format!("{}-d1", memory_id.as_str()),
            },
            &scopes,
        )
        .expect("commit version");

    fx.store
        .upsert_fts5_entry(memory_id.as_str(), version_id.as_str(), token, &scopes)
        .expect("index fts5 entry");

    (memory_id, version_id)
}

fn visible(fx: &Fixture, query: &str) -> Vec<String> {
    fx.store
        .search_fts5(&request(query), &[scope("s1")])
        .expect("search_fts5")
        .hits
        .into_iter()
        .map(|hit| hit.memory_id)
        .collect()
}

#[test]
fn unfenced_target_is_visible_on_every_production_read_path() {
    let mut fx = fixture("unfenced");
    let (memory_id, version_id) = seed(&mut fx, "rt02-open", "rt02opentoken");
    let scopes = [scope("s1")];

    assert_eq!(visible(&fx, "rt02opentoken"), vec!["rt02-open"]);

    let response = fx
        .store
        .retrieve(RetrievalMode::Fts5, &request("rt02opentoken"), &scopes)
        .expect("retrieve fts5");
    assert_eq!(response.hits.len(), 1);

    assert!(fx.store.read_memory(&memory_id, &scopes).unwrap().is_some());
    assert!(fx
        .store
        .read_current(&memory_id, &scopes)
        .unwrap()
        .is_some());
    assert!(fx
        .store
        .read_version(&memory_id, &version_id, &scopes)
        .unwrap()
        .is_some());
}

#[test]
fn d_authority_fence_row_alone_hides_the_read_path() {
    let mut fx = fixture("memory-fence");
    let (memory_id, version_id) = seed(&mut fx, "rt02-fenced", "rt02fencedtoken");
    let scopes = [scope("s1")];

    fx.insert_d_fence("Memory", "rt02-fenced", 1);

    // The gate is the D fence, not a rewrite: lifecycle and index are untouched.
    assert!(
        fx.memory_json("rt02-fenced")
            .contains("\"lifecycle_state\":\"Active\""),
        "the fixture must keep the lifecycle Active so the read gate is the only cause"
    );
    assert_eq!(
        fx.store
            .fts5_indexed_match_count("rt02fencedtoken")
            .unwrap(),
        1,
        "the FTS index still holds the document; only the read path may gate it"
    );
    {
        let conn = fx.raw();
        assert!(
            DAuthorityPort::is_fenced(
                &SqliteDAuthority,
                &conn,
                CanonicalFenceTargetKind::Memory,
                "rt02-fenced"
            )
            .unwrap(),
            "the D authority must answer the fence question from its own table"
        );
        let legacy: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM canonical_forget_fences
                 WHERE target_id = 'rt02-fenced'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy, 0, "no legacy projection row exists in this fixture");
    }

    assert!(
        visible(&fx, "rt02fencedtoken").is_empty(),
        "D fence must hide the target on search_fts5"
    );
    assert!(fx
        .store
        .retrieve(RetrievalMode::Fts5, &request("rt02fencedtoken"), &scopes)
        .expect("retrieve fts5")
        .hits
        .is_empty());
    assert!(fx
        .store
        .retrieve(
            RetrievalMode::LexicalFallback,
            &request("rt02fencedtoken"),
            &scopes
        )
        .expect("retrieve fallback")
        .hits
        .is_empty());
    assert_eq!(fx.store.read_memory(&memory_id, &scopes), Ok(None));
    assert_eq!(fx.store.read_current(&memory_id, &scopes), Ok(None));
    assert_eq!(
        fx.store.read_version(&memory_id, &version_id, &scopes),
        Ok(None)
    );

    // The write path asks the D authority too.
    assert_eq!(
        fx.store
            .upsert_fts5_entry("rt02-fenced", "rt02-fenced-v2", "late write", &scopes),
        Err(StorageError::Forgotten)
    );
}

#[test]
fn version_fence_row_hides_only_the_fenced_version() {
    let mut fx = fixture("version-fence");
    let (memory_id, version_id) = seed(&mut fx, "rt02-version", "rt02versiontoken");
    let scopes = [scope("s1")];

    fx.insert_d_fence("Version", "rt02-version-v1", 1);

    assert_eq!(
        fx.store.read_version(&memory_id, &version_id, &scopes),
        Ok(None)
    );
    assert_eq!(fx.store.read_current(&memory_id, &scopes), Ok(None));
    assert!(
        visible(&fx, "rt02versiontoken").is_empty(),
        "a fenced Version must not be readable through the FTS path"
    );
    assert!(
        fx.store.read_memory(&memory_id, &scopes).unwrap().is_some(),
        "a Version fence must not hide the surviving Memory projection"
    );
}

#[test]
fn production_fence_writer_retires_the_target_in_the_same_transaction() {
    let mut fx = fixture("writer-fence");
    let (memory_id, version_id) = seed(&mut fx, "rt02-writer", "rt02writertoken");
    let scopes = [scope("s1")];

    {
        let conn = fx.raw();
        conn.execute(
            "INSERT OR IGNORE INTO memory_transport_identities
             (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
             VALUES ('rt02-principal', 'rt02-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
            [],
        )
        .expect("insert identity");
        conn.execute(
            "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch)
             VALUES ('rt02-principal', 'rt02-tenant', 'memory', 1)",
            [],
        )
        .expect("insert epoch");
        conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants
             (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
             VALUES ('rt02-principal', 'rt02-tenant', 'memory', 'memory:forget', 1, 'active')",
            [],
        )
        .expect("insert grant");
    }
    let required = vec![
        "memory:forget".to_owned(),
        "memory:forget:rt02-writer".to_owned(),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "rt02-principal",
        tenant_id: "rt02-tenant",
        nonce: "nonce-rt02-writer",
        required_scopes: &required,
    };
    fx.store
        .forget_t1_authorized(&memory_id, "sha256:rt02-writer", &scopes, &auth)
        .expect("forget_t1_authorized");

    // The production entry point is a full forget, not a bare fence row.
    assert!(fx
        .memory_json("rt02-writer")
        .contains("\"lifecycle_state\":\"Forgotten\""));
    assert_eq!(
        fx.store
            .fts5_indexed_match_count("rt02writertoken")
            .unwrap(),
        0
    );
    assert!(visible(&fx, "rt02writertoken").is_empty());
    assert_eq!(fx.store.read_memory(&memory_id, &scopes), Ok(None));
    assert_eq!(
        fx.store.read_version(&memory_id, &version_id, &scopes),
        Ok(None)
    );
}

#[test]
fn legacy_projection_row_alone_never_answers_the_d_authority_question() {
    let mut fx = fixture("legacy-only");
    let (memory_id, _) = seed(&mut fx, "rt02-legacy", "rt02legacytoken");
    let scopes = [scope("s1")];

    {
        let conn = fx.raw();
        conn.execute(
            "INSERT INTO canonical_forget_fences
                (target_kind, target_id, fence_sequence, reason_digest, recorded_at)
             VALUES ('Memory', 'rt02-legacy', 7, 'legacy', '2026-12-03T00:00:00Z')",
            [],
        )
        .expect("insert legacy projection row");

        assert!(
            !DAuthorityPort::is_fenced(
                &SqliteDAuthority,
                &conn,
                CanonicalFenceTargetKind::Memory,
                "rt02-legacy"
            )
            .unwrap(),
            "a legacy canonical_forget_fences row must not answer the D question"
        );
        let authoritative: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM authoritative_canonical_fences
                 WHERE target_id = 'rt02-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(authoritative, 0, "no D row was created");
    }

    // Write path: D-only verdict, so the local projection cannot veto a write.
    assert!(
        fx.store
            .upsert_fts5_entry("rt02-legacy", "rt02-legacy-v2", "rt02legacytoken2", &scopes)
            .is_ok(),
        "the FTS write path must not let the legacy projection self-decide"
    );

    // Read path: deny-only union, strictly more restrictive than D alone.
    assert!(
        visible(&fx, "rt02legacytoken").is_empty(),
        "read path must fail closed on a legacy-only fence row"
    );
    assert_eq!(
        fx.store.read_memory(&memory_id, &scopes),
        Ok(None),
        "read_memory must fail closed on a legacy-only fence row"
    );
}
