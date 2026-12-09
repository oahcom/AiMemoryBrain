//! End-to-end D authoritative-fence suppression through Context Compilation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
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

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    dir: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "authoritative-context-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temporary directory");
        Self { dir }
    }

    fn database_path(&self) -> PathBuf {
        self.dir.join("memory.sqlite")
    }

    fn backup_path(&self) -> PathBuf {
        self.dir.join("pre-forget-backup.sqlite")
    }

    fn restored_path(&self) -> PathBuf {
        self.dir.join("restored.sqlite")
    }

    fn fence_path(&self) -> PathBuf {
        self.dir.join("authoritative-fence.sqlite")
    }

    fn store(&self) -> MemoryStore<SqliteMemoryStorage> {
        MemoryStore::new(
            SqliteMemoryStorage::open(self.database_path()).expect("open SQLite storage"),
        )
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifiers are non-empty")
}

fn scope(namespace: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(&format!("scope-{namespace}")),
        scope_kind: ScopeKind::User,
        namespace_key: namespace.to_owned(),
    }
}

fn identity(s: &ScopeRef) -> ContextIdentity {
    let suffix = s.namespace_key.replace(':', "-");
    ContextIdentity {
        context_id: id(&format!("context-{suffix}")),
        scope_refs: vec![s.clone()],
        agent_id: id("agent-authoritative-fence"),
        agent_instance_id: id("agent-instance-authoritative-fence"),
        session_id: id("session-authoritative-fence"),
        task_id: None,
        environment_id: None,
        purpose: "authoritative-fence-context-e2e".into(),
        schema_version: "1".into(),
    }
}

fn memory(memory_id: &str, s: &ScopeRef) -> Memory {
    Memory {
        memory_id: id(memory_id),
        memory_kind: "semantic".into(),
        scope_refs: vec![s.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "default".into(),
        sensitivity: "normal".into(),
        created_at: "2026-12-01T00:00:00Z".into(),
        updated_at: "2026-12-01T00:00:00Z".into(),
    }
}

fn revision(memory_id: &str, version_id: &str, content: &str, s: &ScopeRef) -> MemoryVersion {
    MemoryVersion {
        memory_version_id: id(version_id),
        memory_id: id(memory_id),
        version_number: 1,
        parent_version_id: None,
        created_at: "2026-12-01T00:00:00Z".into(),
        author_kind: "authoritative-fence-e2e".into(),
        change_reason: "initial revision".into(),
        claims: vec![Claim {
            claim_id: id(&format!("claim-{version_id}")),
            subject_ref: id("subject-authoritative-fence"),
            predicate: "content".into(),
            object_value: content.into(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Reported,
            confidence: Some("high".into()),
            temporal_ref: None,
            asserted_at: "2026-12-01T00:00:00Z".into(),
            scope_refs: vec![s.clone()],
            qualifiers: vec![],
            evidence_refs: vec![id(&format!("source-{version_id}"))],
        }],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![id(&format!("source-{version_id}"))],
        provenance_refs: vec![],
        content_digest: format!("sha256:{version_id}"),
        schema_version: "1".into(),
    }
}

fn seed(
    store: &mut MemoryStore<SqliteMemoryStorage>,
    memory_id: &str,
    version_id: &str,
    content: &str,
    s: &ScopeRef,
) {
    store
        .create_memory(memory(memory_id, s), std::slice::from_ref(s))
        .expect("create memory");

    store
        .write_revision(
            RevisionWrite {
                memory_id: id(memory_id),
                expected_current_version: None,
                revision: revision(memory_id, version_id, content, s),
                idempotency_key: format!("op-{version_id}"),
                request_digest: format!("request-{version_id}"),
            },
            std::slice::from_ref(s),
        )
        .expect("write revision");
}

fn compile(
    store: &MemoryStore<SqliteMemoryStorage>,
    memory_id: &str,
    s: &ScopeRef,
) -> memory_context::ContextSnapshot {
    let current = store
        .read_current(&id(memory_id), std::slice::from_ref(s))
        .expect("read current revision");

    let candidates = current
        .map(|current| {
            let claim = current.claims.first().expect("revision has a claim");
            vec![ContextCandidate {
                entry_id: claim.claim_id.clone(),
                memory_id: current.memory_id.clone(),
                memory_version_id: current.memory_version_id.clone(),
                memory_lifecycle: MemoryLifecycle::Active,
                scope_refs: claim.scope_refs.clone(),
                tier: ContextTier::P0,
                priority: 100,
                activation_reason: "authoritative fence fixture".into(),
                rendered_content: format!("{} {}", claim.predicate, claim.object_value),
                source_refs: current.source_refs.clone(),
                evidence_refs: claim.evidence_refs.clone(),
                epistemic_qualifiers: vec![],
                content_hash: current.content_digest.clone(),
                taint: memory_domain::TaintSet::clean(),
            }]
        })
        .unwrap_or_default();

    build_context(
        identity(s),
        1,
        ContextBudget {
            max_entries: 16,
            max_rendered_bytes: 4096,
        },
        candidates,
    )
    .expect("build context")
}

fn apply_storage_fence(
    db_path: &Path,
    memory_id: &str,
    fenced: &ScopeRef,
    d_fence_generation: u64,
    d_commit_cursor: u64,
    i_permission_epoch: u64,
    reason_digest: &str,
) {
    let canonical_fence = AuthoritativeCanonicalFence {
        target_kind: CanonicalFenceTargetKind::Memory,
        target_id: id(memory_id),
        memory_id: id(memory_id),
        d_fence_generation,
        d_commit_cursor,
        i_permission_epoch,
        reason_digest: reason_digest.to_owned(),
    };

    let _ = (canonical_fence, fenced);
    let auth_conn = rusqlite::Connection::open(db_path).expect("open auth conn");
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: id(memory_id),
            memory_id: id(memory_id),
            reason_digest: reason_digest.to_owned(),
        },
    )
    .expect("advance authoritative fence in memory storage");
}

fn apply_event_fence(
    fence: &AuthoritativeForgetFence,
    namespace_key: &str,
    d_fence_generation: u64,
    d_commit_cursor: u64,
    i_permission_epoch: u64,
    reason_digest: &str,
) {
    fence
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: namespace_key.to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation,
            d_commit_cursor,
            i_permission_epoch,
            reason_digest: reason_digest.to_owned(),
        })
        .expect("apply authoritative fence projection");
}

#[test]
fn d_authoritative_fence_suppresses_fenced_memory_from_compiled_context() {
    let temp = TempDb::new("suppression");
    let db_path = temp.database_path();

    let fenced = scope("user:fenced");
    let clean = scope("user:clean");

    let mut store = temp.store();
    seed(
        &mut store,
        "memory-fenced",
        "version-fenced",
        "top-secret-payload",
        &fenced,
    );
    seed(
        &mut store,
        "memory-clean",
        "version-clean",
        "public-payload",
        &clean,
    );

    assert!(store
        .read_current(&id("memory-fenced"), std::slice::from_ref(&fenced))
        .expect("read fenced memory")
        .is_some());
    assert!(store
        .read_current(&id("memory-clean"), std::slice::from_ref(&clean))
        .expect("read clean memory")
        .is_some());

    let baseline_fenced = compile(&store, "memory-fenced", &fenced);
    let baseline_clean = compile(&store, "memory-clean", &clean);

    assert!(baseline_fenced
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains("top-secret-payload")));
    assert!(baseline_clean
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains("public-payload")));

    let fence =
        AuthoritativeForgetFence::open(temp.fence_path()).expect("open authoritative event fence");

    apply_event_fence(
        &fence,
        "user:fenced",
        1,
        10,
        1,
        "sha256:authoritative-context-1",
    );

    apply_storage_fence(
        &db_path,
        "memory-fenced",
        &fenced,
        1,
        10,
        1,
        "sha256:authoritative-context-1",
    );

    assert!(fence
        .is_namespace_fenced("user:fenced")
        .expect("check namespace fence"));

    assert!(store
        .read_current(&id("memory-fenced"), std::slice::from_ref(&fenced))
        .expect("read fenced memory after forget")
        .is_none());

    assert!(store
        .read_current(&id("memory-clean"), std::slice::from_ref(&clean))
        .expect("read clean memory after forget")
        .is_some());

    let fenced_context = compile(&store, "memory-fenced", &fenced);
    let clean_context = compile(&store, "memory-clean", &clean);

    assert!(fenced_context.entries.is_empty());
    assert!(clean_context
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains("public-payload")));
}

#[test]
fn restored_pre_forget_backup_cannot_resurrect_fenced_memory_in_context() {
    let temp = TempDb::new("resurrection");
    let db_path = temp.database_path();
    let backup_path = temp.backup_path();
    let restored_path = temp.restored_path();

    let fenced = scope("user:fenced");
    let clean = scope("user:clean");

    {
        let mut store = temp.store();
        seed(
            &mut store,
            "memory-resurrection",
            "version-resurrection",
            "resurrection-secret",
            &fenced,
        );
        seed(
            &mut store,
            "memory-surviving",
            "version-surviving",
            "surviving-public",
            &clean,
        );

        assert!(store
            .read_current(&id("memory-resurrection"), std::slice::from_ref(&fenced))
            .expect("read resurrection memory before backup")
            .is_some());
        assert!(store
            .read_current(&id("memory-surviving"), std::slice::from_ref(&clean))
            .expect("read surviving memory before backup")
            .is_some());
    }

    std::fs::copy(&db_path, &backup_path).expect("copy pre-forget SQLite backup");

    let _ = SqliteEventStore::open(&backup_path).expect("init event store schema in combined db");

    let fence =
        AuthoritativeForgetFence::open(temp.fence_path()).expect("open authoritative event fence");

    apply_event_fence(
        &fence,
        "user:fenced",
        2,
        20,
        2,
        "sha256:authoritative-context-2",
    );

    fence
        .restore_backup_with_gate(
            &backup_path,
            &restored_path,
            &AuthorityRestoreGate {
                required_targets: Vec::new(),
                required_projections: vec![AuthoritativeFenceProjection {
                    namespace_key: "user:fenced".to_owned(),
                    issuer: D_AUTHORITY_ISSUER.to_owned(),
                    d_fence_generation: 2,
                    d_commit_cursor: 20,
                    i_permission_epoch: 2,
                    reason_digest: "sha256:authoritative-context-2".to_owned(),
                }],
            },
        )
        .expect("restore backup with authoritative gate");

    apply_storage_fence(
        &restored_path,
        "memory-resurrection",
        &fenced,
        2,
        20,
        2,
        "sha256:authoritative-context-2",
    );

    let restored_store = MemoryStore::new(
        SqliteMemoryStorage::open(&restored_path).expect("open restored SQLite storage"),
    );

    assert!(restored_store
        .read_current(&id("memory-resurrection"), std::slice::from_ref(&fenced))
        .expect("read resurrection memory after restore")
        .is_none());

    assert!(restored_store
        .read_current(&id("memory-surviving"), std::slice::from_ref(&clean))
        .expect("read surviving memory after restore")
        .is_some());

    let resurrection_context = compile(&restored_store, "memory-resurrection", &fenced);
    let surviving_context = compile(&restored_store, "memory-surviving", &clean);

    assert!(resurrection_context.entries.is_empty());
    assert!(surviving_context
        .entries
        .iter()
        .any(|entry| entry.rendered_content.contains("surviving-public")));
}

#[test]
fn stale_restore_gate_is_rejected_before_restoring_context_storage() {
    let temp = TempDb::new("stale-gate");
    let db_path = temp.database_path();
    let backup_path = temp.backup_path();
    let restored_path = temp.restored_path();

    let fenced = scope("user:fenced");

    {
        let mut store = temp.store();
        seed(
            &mut store,
            "memory-stale-gate",
            "version-stale-gate",
            "stale-gate-secret",
            &fenced,
        );
    }

    std::fs::copy(&db_path, &backup_path).expect("copy valid SQLite backup");

    let fence =
        AuthoritativeForgetFence::open(temp.fence_path()).expect("open authoritative event fence");

    apply_event_fence(
        &fence,
        "user:fenced",
        3,
        30,
        2,
        "sha256:authoritative-context-3",
    );

    let result = fence.restore_backup_with_gate(
        &backup_path,
        &restored_path,
        &AuthorityRestoreGate {
            required_targets: Vec::new(),
            required_projections: vec![AuthoritativeFenceProjection {
                namespace_key: "user:fenced".to_owned(),
                issuer: D_AUTHORITY_ISSUER.to_owned(),
                d_fence_generation: 4,
                d_commit_cursor: 30,
                i_permission_epoch: 2,
                reason_digest: "sha256:authoritative-context-4".to_owned(),
            }],
        },
    );

    assert!(
        result.is_err(),
        "a stale restore gate must reject the backup"
    );
    assert!(
        !restored_path.exists(),
        "a rejected restore must not create the destination database"
    );
}
