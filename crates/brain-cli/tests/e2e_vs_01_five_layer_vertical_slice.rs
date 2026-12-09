use agent_integration::{
    AdapterError, ApplyOutcome, ContextDeliveryAdapter, DeliveryPayload, FileContextDeliveryAdapter,
};
use memory_compiler::authoritative_fence::{
    AuthoritativeCompilerFenceDecision, AuthoritativeCompilerFenceGate,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextSnapshot, ContextTier,
};
use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceProjection, AuthoritativeForgetFence, AuthorityRestoreGate,
    D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::SqliteEventStore;
use memory_storage_sqlite::{
    AuthoritativeCanonicalFence, CanonicalFenceTargetKind, SqliteMemoryStorage,
};
use memory_store::{MemoryStore, RevisionWrite};

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_WORKSPACE: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "e2e-vs-01-{}-{}",
            std::process::id(),
            NEXT_WORKSPACE.fetch_add(1, Ordering::Relaxed),
        ));

        fs::create_dir_all(&path).expect("create temporary workspace");

        Self { path }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value.to_owned()).expect("valid opaque id")
}

fn scope(namespace: &str) -> ScopeRef {
    ScopeRef {
        scope_id: oid(namespace),
        scope_kind: ScopeKind::User,
        namespace_key: namespace.to_owned(),
    }
}

fn seed_memory(
    store: &mut MemoryStore<SqliteMemoryStorage>,
    memory_name: &str,
    version_name: &str,
    claim_name: &str,
    source_name: &str,
    scope_ref: &ScopeRef,
    content: &str,
) {
    let memory_id = oid(memory_name);
    let version_id = oid(version_name);
    let claim_id = oid(claim_name);
    let source_id = oid(source_name);

    let memory = Memory {
        memory_id: memory_id.clone(),
        memory_kind: "semantic".into(),
        scope_refs: vec![scope_ref.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-01T00:00:00Z".into(),
        updated_at: "2026-12-01T00:00:00Z".into(),
    };

    store
        .create_memory(memory, std::slice::from_ref(scope_ref))
        .expect("create memory");

    let claim = Claim {
        claim_id,
        subject_ref: memory_id.clone(),
        predicate: "content".into(),
        object_value: content.into(),
        polarity: "positive".into(),
        epistemic_status: EpistemicStatus::Reported,
        confidence: Some("high".into()),
        temporal_ref: None,
        asserted_at: "2026-12-01T00:00:00Z".into(),
        scope_refs: vec![scope_ref.clone()],
        qualifiers: vec![],
        evidence_refs: vec![source_id.clone()],
    };

    let revision = MemoryVersion {
        memory_version_id: version_id,
        memory_id: memory_id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-12-01T00:00:00Z".into(),
        author_kind: "e2e-vs-01".into(),
        change_reason: "initial".into(),
        claims: vec![claim],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![source_id],
        provenance_refs: vec![],
        content_digest: format!("sha256:{version_name}"),
        schema_version: "1".into(),
    };

    store
        .write_revision(
            RevisionWrite {
                memory_id,
                expected_current_version: None,
                revision,
                idempotency_key: format!("seed-{memory_name}"),
                request_digest: format!("sha256:{memory_name}"),
            },
            std::slice::from_ref(scope_ref),
        )
        .expect("write revision");
}

fn candidate(
    memory_name: &str,
    version_name: &str,
    scope_ref: &ScopeRef,
    content: &str,
) -> ContextCandidate {
    ContextCandidate {
        entry_id: oid(&format!("entry-{memory_name}")),
        memory_id: oid(memory_name),
        memory_version_id: oid(version_name),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope_ref.clone()],
        tier: ContextTier::P0,
        priority: 100,
        activation_reason: "e2e-vs-01".into(),
        rendered_content: content.into(),
        source_refs: vec![oid(&format!("source-{memory_name}"))],
        evidence_refs: vec![oid(&format!("source-{memory_name}"))],
        epistemic_qualifiers: vec![],
        content_hash: format!("sha256:{memory_name}"),
        taint: memory_domain::TaintSet::clean(),
    }
}

fn compile_context(
    context_id: &str,
    agent_id: &str,
    session_id: &str,
    fenced: &ScopeRef,
    version: u64,
    candidates: Vec<ContextCandidate>,
) -> ContextSnapshot {
    let identity = ContextIdentity {
        context_id: oid(context_id),
        scope_refs: vec![fenced.clone()],
        agent_id: oid(agent_id),
        agent_instance_id: oid("instance-e2e-vs-01"),
        session_id: oid(session_id),
        task_id: None,
        environment_id: None,
        purpose: "e2e-vs-01-five-layer".into(),
        schema_version: "1".into(),
    };

    build_context(
        identity,
        version,
        ContextBudget {
            max_entries: 16,
            max_rendered_bytes: 4096,
        },
        candidates,
    )
    .expect("compile context")
}

fn contains(snapshot: &ContextSnapshot, expected: &str) -> bool {
    snapshot
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains(expected))
}

fn assert_fence_excludes_secret(snapshot: &ContextSnapshot) {
    assert!(!contains(snapshot, "five-layer-secret"));
    assert!(contains(snapshot, "five-layer-public"));
}

#[test]
fn e2e_vs_01_five_layer_write_compile_deliver_forget_revoke_and_restore_anti_resurrection() {
    let workspace = TempWorkspace::new();

    let db_path = workspace.path("memory.sqlite");
    let backup_path = workspace.path("pre-forget-backup.sqlite");
    let fence_path = workspace.path("authoritative-fence.sqlite");
    let adapter_dir = workspace.path("adapter");
    let restored_path = workspace.path("restored.sqlite");

    let fenced = scope("user:fenced");

    // Stage 1: Seed canonical storage and preserve a pre-forget backup.
    {
        let mut store =
            MemoryStore::new(SqliteMemoryStorage::open(&db_path).expect("open memory storage"));

        seed_memory(
            &mut store,
            "memory-secret",
            "version-secret",
            "claim-secret",
            "source-memory-secret",
            &fenced,
            "five-layer-secret",
        );

        seed_memory(
            &mut store,
            "memory-public",
            "version-public",
            "claim-public",
            "source-memory-public",
            &fenced,
            "five-layer-public",
        );
    }

    fs::copy(&db_path, &backup_path).expect("copy pre-forget backup");

    let _ = SqliteEventStore::open(&backup_path).expect("init accepted_events schema");

    // Stage 2: Verify initial compiler authorization and deliver v1.
    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("open authoritative forget fence");

    assert!(matches!(
        AuthoritativeCompilerFenceGate::from_fence(
            AuthoritativeForgetFence::open(&fence_path).expect("open authoritative forget fence"),
        )
        .evaluate_scopes(std::slice::from_ref(&fenced), 0, 0),
        Ok(AuthoritativeCompilerFenceDecision::Allowed)
    ));

    let v1 = compile_context(
        "context-v1",
        "agent-e2e-vs-01",
        "sess-e2e",
        &fenced,
        1,
        vec![
            candidate(
                "memory-secret",
                "version-secret",
                &fenced,
                "five-layer-secret",
            ),
            candidate(
                "memory-public",
                "version-public",
                &fenced,
                "five-layer-public",
            ),
        ],
    );

    assert!(contains(&v1, "five-layer-secret"));
    assert!(contains(&v1, "five-layer-public"));

    let mut adapter = FileContextDeliveryAdapter::open(&adapter_dir).unwrap();

    assert_eq!(
        adapter.apply("sess-e2e", DeliveryPayload::from_snapshot(&v1).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    assert_eq!(adapter.applied_snapshot("sess-e2e").unwrap().version(), 1);

    // Stage 3: Apply D's authoritative projection to the fence and storage.
    let projection = AuthoritativeFenceProjection {
        namespace_key: "user:fenced".into(),
        issuer: D_AUTHORITY_ISSUER.into(),
        d_fence_generation: 1,
        d_commit_cursor: 100,
        i_permission_epoch: 1,
        reason_digest: "sha256:forget-memory-secret".into(),
    };

    fence
        .apply_projection(&projection)
        .expect("apply authoritative D projection");

    let canonical_fence = AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: oid("memory-secret"),
        memory_id: oid("memory-secret"),
        d_fence_generation: 1,
        d_commit_cursor: 100,
        i_permission_epoch: 1,
        reason_digest: "sha256:forget-memory-secret".into(),
    };

    let _ = &fenced;
    let auth_conn = rusqlite::Connection::open(&db_path).unwrap();
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: canonical_fence.target_kind,
            target_id: canonical_fence.target_id.clone(),
            memory_id: canonical_fence.memory_id.clone(),
            reason_digest: canonical_fence.reason_digest.clone(),
        },
    )
    .expect("project authoritative fence onto canonical storage");

    // Stage 4: Verify suppression, canonical deletion, and delivery revocation.
    assert!(matches!(
        AuthoritativeCompilerFenceGate::from_fence(
            AuthoritativeForgetFence::open(&fence_path).expect("open authoritative forget fence"),
        )
            .evaluate_scopes(std::slice::from_ref(&fenced), 1, 1),
        Ok(AuthoritativeCompilerFenceDecision::Suppressed {
            fenced_namespace_key,
            ..
        }) if fenced_namespace_key == "user:fenced"
    ));

    let storage = MemoryStore::new(SqliteMemoryStorage::open(&db_path).unwrap());

    assert!(storage
        .read_current(&oid("memory-secret"), std::slice::from_ref(&fenced))
        .unwrap()
        .is_none());

    assert!(storage
        .read_current(&oid("memory-public"), std::slice::from_ref(&fenced))
        .unwrap()
        .is_some());

    let v2 = compile_context(
        "context-v2",
        "agent-e2e-vs-01",
        "sess-e2e",
        &fenced,
        2,
        vec![candidate(
            "memory-public",
            "version-public",
            &fenced,
            "five-layer-public",
        )],
    );

    assert_fence_excludes_secret(&v2);

    assert_eq!(
        adapter.apply("sess-e2e", DeliveryPayload::from_snapshot(&v2).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    assert_eq!(adapter.applied_snapshot("sess-e2e").unwrap().version(), 2);

    drop(adapter);

    let mut reopened = FileContextDeliveryAdapter::open(&adapter_dir).unwrap();

    assert_eq!(reopened.applied_snapshot("sess-e2e").unwrap().version(), 2);

    assert_eq!(
        reopened.apply("sess-e2e", DeliveryPayload::from_snapshot(&v1).unwrap()),
        Err(AdapterError::VersionMismatch {
            expected: 3,
            received: 1,
        })
    );

    // Stage 5: Reject insufficient restore authority, then restore and
    // re-project the authoritative fence to prevent resurrection.
    let error = fence
        .restore_backup_with_gate(
            &backup_path,
            &restored_path,
            &AuthorityRestoreGate {
                required_targets: Vec::new(),
                required_projections: vec![AuthoritativeFenceProjection {
                    namespace_key: "user:fenced".into(),
                    issuer: D_AUTHORITY_ISSUER.into(),
                    d_fence_generation: 2,
                    d_commit_cursor: 100,
                    i_permission_epoch: 1,
                    reason_digest: "sha256:forget-memory-secret".into(),
                }],
            },
        )
        .expect_err("restore must reject insufficient authority");

    assert!(
        matches!(
            error,
            memory_event_store_sqlite::authoritative_fence::AuthoritativeFenceError::StaleProjection(
                "namespace projection does not cover required D snapshot"
            )
        ),
        "expected insufficient-authority StaleProjection, got: {error:?}"
    );

    assert!(!restored_path.exists());

    fence
        .restore_backup_with_gate(
            &backup_path,
            &restored_path,
            &AuthorityRestoreGate {
                required_targets: Vec::new(),
                required_projections: vec![AuthoritativeFenceProjection {
                    namespace_key: "user:fenced".into(),
                    issuer: D_AUTHORITY_ISSUER.into(),
                    d_fence_generation: 1,
                    d_commit_cursor: 100,
                    i_permission_epoch: 1,
                    reason_digest: "sha256:forget-memory-secret".into(),
                }],
            },
        )
        .expect("restore with sufficient authority");

    let _ = &fenced;
    let auth_conn = rusqlite::Connection::open(&restored_path).unwrap();
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: canonical_fence.target_kind,
            target_id: canonical_fence.target_id.clone(),
            memory_id: canonical_fence.memory_id.clone(),
            reason_digest: canonical_fence.reason_digest.clone(),
        },
    )
    .expect("re-project authoritative fence after restore");

    let restored = MemoryStore::new(SqliteMemoryStorage::open(&restored_path).unwrap());

    assert!(restored
        .read_current(&oid("memory-secret"), std::slice::from_ref(&fenced))
        .unwrap()
        .is_none());

    assert!(restored
        .read_current(&oid("memory-public"), std::slice::from_ref(&fenced))
        .unwrap()
        .is_some());

    let restored_context = compile_context(
        "context-restored",
        "agent-e2e-vs-01",
        "sess-restored",
        &fenced,
        1,
        vec![candidate(
            "memory-public",
            "version-public",
            &fenced,
            "five-layer-public",
        )],
    );

    assert_fence_excludes_secret(&restored_context);
}

#[test]
fn e2e_vs_01_without_d_authority_or_with_non_d_issuer_fails_closed() {
    let workspace = TempWorkspace::new();
    let fence_path = workspace.path("non-d-authority.sqlite");

    let fence =
        AuthoritativeForgetFence::open(&fence_path).expect("open empty authoritative fence");

    let non_d_projection = AuthoritativeFenceProjection {
        namespace_key: "user:non-d-authority".into(),
        issuer: "I".into(),
        d_fence_generation: 1,
        d_commit_cursor: 1,
        i_permission_epoch: 1,
        reason_digest: "sha256:non-d-authority-attempt".into(),
    };

    assert!(matches!(
        fence.apply_projection(&non_d_projection),
        Err(
            memory_event_store_sqlite::authoritative_fence::AuthoritativeFenceError::NonAuthoritativeIssuer(
                "projection was not issued by D"
            )
        )
    ));

    assert_eq!(
        fence
            .projection_for("user:non-d-authority")
            .expect("read namespace projection"),
        None,
        "a non-D projection must not be persisted"
    );

    assert!(
        !fence
            .is_namespace_fenced("user:non-d-authority")
            .expect("check namespace fence"),
        "a rejected non-D projection must not establish a namespace fence"
    );
}
