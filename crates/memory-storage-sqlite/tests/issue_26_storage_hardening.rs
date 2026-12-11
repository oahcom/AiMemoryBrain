use memory_domain::{
    ActorRef, Claim, EpistemicStatus, EvidenceRef, FactRevisionRef, Memory, MemoryLifecycle,
    MemoryVersion, OpaqueId, ScopeKind, ScopeRef, SupersedesId, TypedSupersedes,
};
use memory_storage::{CommitRequest, CommitSequence, MemoryStorage, PrepareRequest, StorageError};
use memory_storage_sqlite::authority::{DAuthorityPort, SqliteDAuthority};
use memory_storage_sqlite::conflict_store::SqliteConflictStore;
use memory_storage_sqlite::identity_authority::ScopeRequirement;
use memory_storage_sqlite::recovery_cas::{CasHwmCarrier, FileCasHwmCarrier};
use memory_storage_sqlite::{
    AppliedPosition, ParticipantIdentity, ProjectionExternalDecision, ProjectionGateReason,
    RecoveryProfile, ReplicaServingDecision, SqliteMemoryStorage, TerminalDecision,
    CURRENT_SCHEMA_VERSION,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn temp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "issue26-{label}-{}-{}.sqlite",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn cleanup(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    let _ = std::fs::remove_file(format!("{}-journal", path.display()));
}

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

fn memory(memory_id: &str, scopes: Vec<ScopeRef>) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "knowledge".into(),
        scope_refs: scopes,
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-10T00:00:00Z".into(),
        updated_at: "2026-12-10T00:00:00Z".into(),
    }
}

fn version(
    memory_id: &str,
    version_id: &str,
    version_number: u64,
    parent: Option<&str>,
    object_value: &str,
    scopes: Vec<ScopeRef>,
) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number,
        parent_version_id: parent.map(id),
        created_at: "2026-12-10T00:00:01Z".into(),
        author_kind: "test".into(),
        change_reason: "test".into(),
        claims: vec![Claim {
            claim_id: id(&format!("claim-{version_id}")),
            subject_ref: id("subject-1"),
            predicate: "notes".into(),
            object_value: object_value.to_owned(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Observed,
            confidence: None,
            temporal_ref: None,
            asserted_at: "2026-12-10T00:00:01Z".into(),
            scope_refs: scopes,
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
fn schema_version_is_stamped_and_future_version_fails_closed() {
    let db = temp_path("schema-version");
    {
        let _store = SqliteMemoryStorage::open(&db).expect("open initializes schema");
    }

    let conn = Connection::open(&db).expect("open raw sqlite");
    let user_version: i32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("read user_version");
    assert_eq!(user_version, CURRENT_SCHEMA_VERSION);

    let migration_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("read schema_migrations");
    assert!(migration_rows >= 1);

    conn.execute_batch("PRAGMA user_version = 99;")
        .expect("bump future user_version");
    drop(conn);

    assert_eq!(
        SqliteMemoryStorage::open(&db).err(),
        Some(StorageError::InvalidSchema)
    );
    cleanup(&db);
}

#[cfg(unix)]
#[test]
fn open_rejects_symlink_database_and_symlink_wal_sidecar() {
    use std::os::unix::fs::symlink;

    let real_db = temp_path("symlink-real");
    let link_db = temp_path("symlink-link");
    {
        let _store = SqliteMemoryStorage::open(&real_db).expect("seed real db");
    }
    symlink(&real_db, &link_db).expect("create db symlink");
    assert_eq!(
        SqliteMemoryStorage::open(&link_db).err(),
        Some(StorageError::InvalidReference)
    );
    let _ = std::fs::remove_file(&link_db);

    let sidecar_db = temp_path("symlink-wal-db");
    let decoy = temp_path("symlink-wal-target");
    std::fs::write(&decoy, b"decoy").expect("create decoy target");
    let wal_path = PathBuf::from(format!("{}-wal", sidecar_db.display()));
    symlink(&decoy, &wal_path).expect("create wal symlink");
    assert_eq!(
        SqliteMemoryStorage::open(&sidecar_db).err(),
        Some(StorageError::InvalidReference)
    );

    let _ = std::fs::remove_file(&wal_path);
    let _ = std::fs::remove_file(&decoy);
    cleanup(&sidecar_db);
    cleanup(&real_db);
}

#[test]
fn canonical_commit_cursor_tracks_normal_commits_with_zero_forget_fences() {
    let db = temp_path("cursor-no-fences");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");
    let s = scope("tenant-a");

    store
        .create_memory(memory("m1", vec![s.clone()]), std::slice::from_ref(&s))
        .expect("create memory");
    let v1 = version("m1", "v1", 1, None, "alpha", vec![s.clone()]);
    let r1 = store
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: v1,
                idempotency_key: "k1".into(),
                request_digest: "d1".into(),
            },
            std::slice::from_ref(&s),
        )
        .expect("commit v1");
    assert_eq!(r1.commit_sequence, CommitSequence(1));

    let raw = Connection::open(&db).expect("open raw");
    let cursor = SqliteDAuthority
        .read_canonical_commit_cursor(&raw)
        .expect("read canonical cursor");
    assert_eq!(cursor, 1);

    drop(raw);
    drop(store);
    cleanup(&db);
}

#[test]
fn crash_recovery_detects_prepared_hidden_unknown_and_commit_log_gap() {
    let db = temp_path("crash-recovery");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");
    let s = scope("tenant-a");
    store
        .create_memory(memory("m1", vec![s.clone()]), std::slice::from_ref(&s))
        .expect("create memory");

    let mut prev: Option<OpaqueId> = None;
    let mut expected_seqs = Vec::new();
    for idx in 1..=10u64 {
        let vid = format!("v{idx}");
        let receipt = store
            .commit_version(
                CommitRequest {
                    memory_id: id("m1"),
                    expected_current_version: prev.clone(),
                    new_version: version(
                        "m1",
                        &vid,
                        idx,
                        prev.as_ref().map(|p| p.as_str()),
                        &format!("body-{idx}"),
                        vec![s.clone()],
                    ),
                    idempotency_key: format!("k-{idx}"),
                    request_digest: format!("d-{idx}"),
                },
                std::slice::from_ref(&s),
            )
            .expect("commit version");
        assert_eq!(receipt.commit_sequence, CommitSequence(idx));
        expected_seqs.push(idx);
        prev = Some(id(&vid));
    }

    let profile = RecoveryProfile::strict_local();
    let report = store
        .reconcile_recovery(&expected_seqs, profile)
        .expect("reconcile healthy db");
    assert!(report.integrity_ok);
    assert!(report.lost_committed_sequences.is_empty());
    assert!(!report.has_commit_log_gap);
    assert_eq!(report.unresolved_prepared_count, 0);
    assert_eq!(report.reconciliation_steps, 0);

    // Prepare a hidden version without a terminal GID decision -> Unknown prepared count == 1.
    store
        .prepare_version(
            PrepareRequest {
                memory_id: id("m1"),
                expected_current_version: prev.clone(),
                new_version: version(
                    "m1",
                    "v11-hidden",
                    11,
                    Some("v10"),
                    "pending",
                    vec![s.clone()],
                ),
                publication_id: "pub-11".into(),
                generation: 11,
                idempotency_key: "k-11".into(),
                request_digest: "d-11".into(),
            },
            std::slice::from_ref(&s),
        )
        .expect("prepare hidden version");

    let report_pending = store
        .reconcile_recovery(&expected_seqs, profile)
        .expect("reconcile with prepared hidden");
    assert_eq!(report_pending.unresolved_prepared_count, 1);
    assert!(report_pending.reconciliation_steps >= 1);

    // Inject a commit_log sequence gap and verify gap detection.
    drop(store);
    {
        let raw = Connection::open(&db).expect("open raw");
        raw.execute("DELETE FROM commit_log WHERE commit_sequence = 5", [])
            .expect("delete middle commit_log row");
    }
    let mut reopened = SqliteMemoryStorage::open(&db).expect("reopen");
    let report_gap = reopened
        .reconcile_recovery(&expected_seqs, profile)
        .expect("reconcile with gap");
    assert!(report_gap.has_commit_log_gap);

    drop(reopened);
    cleanup(&db);
}

#[test]
fn restore_fenced_persists_across_reopen_and_tombstone_ttl_invariant_is_enforced() {
    assert_eq!(
        SqliteMemoryStorage::validate_tombstone_retention_invariant(0, 100),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(
        SqliteMemoryStorage::validate_tombstone_retention_invariant(100, 0),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(
        SqliteMemoryStorage::validate_tombstone_retention_invariant(100, 100),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(
        SqliteMemoryStorage::validate_tombstone_retention_invariant(99, 100),
        Err(StorageError::InvalidSchema)
    );
    assert_eq!(
        SqliteMemoryStorage::validate_tombstone_retention_invariant(101, 100),
        Ok(())
    );

    let db = temp_path("restore-fenced");
    {
        let mut store = SqliteMemoryStorage::open(&db).expect("open store");
        assert!(!store.is_restore_fenced().expect("initial serving"));
        store
            .set_restore_fenced("candidate failed verification")
            .expect("set restore fenced");
        assert!(store.is_restore_fenced().expect("fenced before drop"));
    }
    {
        let reopened = SqliteMemoryStorage::open(&db).expect("reopen store");
        assert!(reopened
            .is_restore_fenced()
            .expect("fenced persists across reopen"));
    }

    let missing_cas = temp_path("missing-cas");
    let carrier = FileCasHwmCarrier::open_existing(&missing_cas);
    assert!(carrier.load().is_err());

    cleanup(&db);
}

#[test]
fn gid_ledger_immutability_triggers_and_terminal_authority_guards() {
    let db = temp_path("gid-hardening");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");

    // 0-participant terminal decision rejected.
    assert_eq!(
        store.record_terminal_decision("gid-zero", TerminalDecision::Commit, "auth-1", 1),
        Err(StorageError::InvalidSchema)
    );

    let p1 = ParticipantIdentity {
        gid: "gid-imm".into(),
        participant_id: "store-a".into(),
        participant_tuple_digest: "dig-a".into(),
    };
    store
        .record_participant_prepare(&p1)
        .expect("prepare participant");
    store
        .record_terminal_decision("gid-imm", TerminalDecision::Commit, "auth-1", 1)
        .expect("record terminal");

    // Post-terminal participant insert for a new participant must be rejected.
    let p2 = ParticipantIdentity {
        gid: "gid-imm".into(),
        participant_id: "store-b".into(),
        participant_tuple_digest: "dig-b".into(),
    };
    assert_eq!(
        store.record_participant_prepare(&p2),
        Err(StorageError::PublicationStateConflict)
    );

    // SQL-level UPDATE and DELETE on gid_terminal_decisions must be blocked by triggers.
    let raw = Connection::open(&db).expect("open raw");
    assert!(raw
        .execute(
            "UPDATE gid_terminal_decisions SET decision = 'abort' WHERE gid = 'gid-imm'",
            []
        )
        .is_err());
    assert!(raw
        .execute(
            "DELETE FROM gid_terminal_decisions WHERE gid = 'gid-imm'",
            []
        )
        .is_err());

    // Witness with 0 participants is rejected by cross-store resolution.
    let db_witness = temp_path("gid-witness-empty");
    let witness_store = SqliteMemoryStorage::open(&db_witness).expect("open witness");
    let authority_replay = store.replay_gid("gid-imm").expect("replay authority");
    let empty_witness = witness_store.replay_gid("gid-imm").expect("replay witness");
    assert_eq!(
        SqliteMemoryStorage::resolve_gid_terminal_authority(&authority_replay, &[empty_witness]),
        Err(StorageError::InvalidSchema)
    );

    drop(raw);
    drop(witness_store);
    drop(store);
    cleanup(&db);
    cleanup(&db_witness);
}

#[test]
fn identity_authority_strict_all_of_and_epoch_enforcement() {
    let db = temp_path("identity-strict");
    let _store = SqliteMemoryStorage::open(&db).expect("open store");
    let conn = Connection::open(&db).expect("open raw sqlite");
    SqliteMemoryStorage::init_identity_authority_schema(&conn).expect("init identity schema");

    conn.execute(
        "INSERT INTO memory_transport_identities
            (principal_id, tenant_id, principal_class, status, created_at)
         VALUES ('p1', 't1', 'service', 'active', '2026-12-10T00:00:00Z')",
        [],
    )
    .expect("insert identity");
    conn.execute(
        "INSERT INTO memory_authorization_epochs
            (principal_id, tenant_id, grant_domain, epoch)
         VALUES ('p1', 't1', 'memory', 3)",
        [],
    )
    .expect("insert epoch");
    conn.execute(
        "INSERT INTO memory_authorization_grants
            (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
         VALUES ('p1', 't1', 'memory', 'scope-a', 3, 'active')",
        [],
    )
    .expect("insert grant");

    assert_eq!(
        SqliteMemoryStorage::authorize_forget_strict_in_tx(
            &conn,
            "p1",
            "t1",
            "nonce-1",
            3,
            &["scope-a".into(), "scope-b".into()],
            ScopeRequirement::AllOf,
        ),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        SqliteMemoryStorage::authorize_forget_strict_in_tx(
            &conn,
            "p1",
            "t1",
            "nonce-2",
            2,
            &["scope-a".into()],
            ScopeRequirement::AllOf,
        ),
        Err(StorageError::PermissionDenied)
    );
    assert_eq!(
        SqliteMemoryStorage::authorize_forget_strict_in_tx(
            &conn,
            "p1",
            "t1",
            "nonce-3",
            3,
            &["scope-a".into()],
            ScopeRequirement::AllOf,
        ),
        Ok(())
    );

    drop(conn);
    cleanup(&db);
}

#[test]
fn replica_visibility_detects_same_sequence_fork_digest() {
    let db = temp_path("replica-fork");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");
    let pos = AppliedPosition {
        commit_sequence: 5,
        d_fence_generation: 2,
        i_permission_epoch: 1,
    };
    store
        .record_replica_applied_position("replica-1", pos)
        .expect("record applied position");

    assert_eq!(
        store
            .replica_serving_decision_verified("replica-1", pos, "digest-fork", "digest-auth")
            .expect("verified decision"),
        ReplicaServingDecision::DenyForkDetected
    );
    assert_eq!(
        store
            .replica_serving_decision_verified("replica-1", pos, "digest-auth", "digest-auth")
            .expect("verified decision matching"),
        ReplicaServingDecision::Serve
    );

    drop(store);
    cleanup(&db);
}

#[test]
fn projection_gate_strict_subset_and_opaque_denial_and_missing_d_authority() {
    let db = temp_path("projection-gate");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");
    let public_scope = scope("public");
    let secret_scope = scope("secret");

    // Missing projection fails closed as Missing.
    let missing = store
        .projection_gate("proj-1", 0, 0, std::slice::from_ref(&public_scope))
        .expect("gate decision");
    assert!(!missing.may_serve);
    assert_eq!(missing.reason, ProjectionGateReason::Missing);

    // Perform a commit so canonical commit cursor >= 1.
    store
        .create_memory(
            memory("m1", vec![public_scope.clone(), secret_scope.clone()]),
            &[public_scope.clone(), secret_scope.clone()],
        )
        .expect("create memory");
    store
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version(
                    "m1",
                    "v1",
                    1,
                    None,
                    "content",
                    vec![public_scope.clone(), secret_scope.clone()],
                ),
                idempotency_key: "k1".into(),
                request_digest: "d1".into(),
            },
            &[public_scope.clone(), secret_scope.clone()],
        )
        .expect("commit v1");

    // Record projection scoped to [public, secret].
    store
        .record_projection(
            "proj-1",
            1,
            1,
            0,
            "digest-1",
            &[public_scope.clone(), secret_scope.clone()],
        )
        .expect("record projection");

    // Passing required_d_commit_cursor = 0 when D authority cursor > 0 fails as MissingDAuthority.
    let missing_d = store
        .projection_gate(
            "proj-1",
            0,
            0,
            &[public_scope.clone(), secret_scope.clone()],
        )
        .expect("gate decision zero cursor");
    assert!(!missing_d.may_serve);
    assert_eq!(missing_d.reason, ProjectionGateReason::MissingDAuthority);

    // Partial caller scope [public] must be rejected as Underscoped (strict subset containment).
    let partial = store
        .projection_gate("proj-1", 1, 0, std::slice::from_ref(&public_scope))
        .expect("partial scope gate");
    assert!(!partial.may_serve);
    assert_eq!(partial.reason, ProjectionGateReason::Underscoped);

    // Opaque external gate returns identical DenyOpaque for Missing and Underscoped.
    assert_eq!(
        store
            .projection_gate_opaque("proj-missing", 1, 0, std::slice::from_ref(&public_scope))
            .expect("opaque missing"),
        ProjectionExternalDecision::DenyOpaque
    );
    assert_eq!(
        store
            .projection_gate_opaque("proj-1", 1, 0, std::slice::from_ref(&public_scope))
            .expect("opaque underscoped"),
        ProjectionExternalDecision::DenyOpaque
    );
    assert_eq!(
        store
            .projection_gate_opaque("proj-1", 1, 0, &[public_scope, secret_scope])
            .expect("opaque full"),
        ProjectionExternalDecision::Serve
    );

    drop(store);
    cleanup(&db);
}

#[test]
fn fts5_secure_delete_and_version_t2_erasure_preserve_sibling_and_vectors() {
    let db = temp_path("version-t2");
    let mut store = SqliteMemoryStorage::open(&db).expect("open store");
    let s = scope("tenant-a");

    {
        let raw = Connection::open(&db).expect("open raw");
        let secure_del: i64 = raw
            .query_row(
                "SELECT v FROM memories_fts_config WHERE k = 'secure-delete'",
                [],
                |row| row.get(0),
            )
            .expect("read fts5 secure-delete");
        assert_eq!(secure_del, 1);
    }

    let canary = "CANARY_SECRET_V1_998877665544";
    store
        .create_memory(memory("m1", vec![s.clone()]), std::slice::from_ref(&s))
        .expect("create memory");
    store
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: None,
                new_version: version("m1", "v1", 1, None, canary, vec![s.clone()]),
                idempotency_key: "k1".into(),
                request_digest: "d1".into(),
            },
            std::slice::from_ref(&s),
        )
        .expect("commit v1");
    store
        .commit_version(
            CommitRequest {
                memory_id: id("m1"),
                expected_current_version: Some(id("v1")),
                new_version: version(
                    "m1",
                    "v2",
                    2,
                    Some("v1"),
                    "SAFE_SIBLING_V2",
                    vec![s.clone()],
                ),
                idempotency_key: "k2".into(),
                request_digest: "d2".into(),
            },
            std::slice::from_ref(&s),
        )
        .expect("commit v2");

    {
        let raw = Connection::open(&db).expect("open raw");
        raw.execute_batch(
            "CREATE TABLE IF NOT EXISTS vector_documents (
                memory_id TEXT NOT NULL,
                version_id TEXT NOT NULL,
                embedding_blob BLOB NOT NULL,
                dimensions INTEGER NOT NULL,
                scope_json TEXT NOT NULL,
                commit_cursor INTEGER NOT NULL,
                fence_cursor INTEGER NOT NULL
            );",
        )
        .expect("create vector_documents table");
        raw.execute(
            "INSERT INTO vector_documents
                (memory_id, version_id, embedding_blob, dimensions, scope_json, commit_cursor, fence_cursor)
             VALUES ('m1', 'v1', X'0000803F', 1, '[\"tenant-a\"]', 1, 0),
                    ('m1', 'v2', X'0000803F', 1, '[\"tenant-a\"]', 2, 0)",
            [],
        )
        .expect("seed vector_documents");
    }

    store
        .forget_version(
            &id("m1"),
            &id("v1"),
            "erasure-test",
            std::slice::from_ref(&s),
        )
        .expect("t1 forget v1");
    let outcome = store
        .forget_version_t2(&id("m1"), &id("v1"), canary.as_bytes())
        .expect("t2 forget v1");
    assert_eq!(outcome.canary_hits, 0);

    let v2_read = store
        .read_version(&id("m1"), &id("v2"), std::slice::from_ref(&s))
        .expect("read v2")
        .expect("v2 still present");
    assert_eq!(v2_read.claims[0].object_value, "SAFE_SIBLING_V2");

    let raw = Connection::open(&db).expect("open raw");
    let v1_vec_count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM vector_documents WHERE memory_id = 'm1' AND version_id = 'v1'",
            [],
            |row| row.get(0),
        )
        .expect("count v1 vectors");
    let v2_vec_count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM vector_documents WHERE memory_id = 'm1' AND version_id = 'v2'",
            [],
            |row| row.get(0),
        )
        .expect("count v2 vectors");
    assert_eq!(v1_vec_count, 0);
    assert_eq!(v2_vec_count, 1);

    drop(raw);
    drop(store);
    cleanup(&db);
}

#[test]
fn conflict_store_uses_indexed_queries_without_full_table_scan() {
    let db = temp_path("conflict-index");
    let mut store = SqliteConflictStore::open(&db).expect("open conflict store");
    let edge = TypedSupersedes::new(
        SupersedesId::new("sup-1").unwrap(),
        FactRevisionRef::new("c1").unwrap(),
        FactRevisionRef::new("c2").unwrap(),
        scope("tenant-a"),
        None,
        ActorRef::new("actor-owner").unwrap(),
        "c1 superseded by c2".into(),
        id("canonical-1"),
        vec![EvidenceRef::new("ev-1").unwrap()],
    )
    .unwrap();
    store.record_supersedes(&edge).expect("record supersedes");

    let raw = Connection::open(&db).expect("open raw");
    for sql in [
        "EXPLAIN QUERY PLAN SELECT supersedes_id, predecessor_id, successor_id, relation_json FROM typed_supersedes WHERE supersedes_id = 'sup-1'",
        "EXPLAIN QUERY PLAN SELECT supersedes_id, predecessor_id, successor_id, relation_json FROM typed_supersedes WHERE predecessor_id = 'c1' ORDER BY supersedes_id ASC",
    ] {
        let mut stmt = raw.prepare(sql).expect("prepare explain");
        let details: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .expect("query explain")
            .collect::<Result<_, _>>()
            .expect("collect explain");
        assert!(
            details.iter().all(|d| !d.contains("SCAN typed_supersedes")),
            "expected indexed lookup, got plan: {details:?}"
        );
    }

    drop(raw);
    drop(store);
    cleanup(&db);
}
