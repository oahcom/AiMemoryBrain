use agent_integration::{
    AdapterError, ApplyOutcome, ContextDeliveryAdapter, DeliveryPayload,
    FileContextDeliveryAdapter, InMemoryContextDeliveryAdapter,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX epoch")
            .as_nanos();

        let counter = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);

        let path = std::env::temp_dir().join(format!(
            "authoritative-forget-delivery-{}-{timestamp}-{counter}",
            std::process::id()
        ));

        fs::create_dir(&path).expect("temporary directory must be created");

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("fixture ID must be valid")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:forget-delivery-test".into(),
    }
}

fn identity() -> ContextIdentity {
    ContextIdentity {
        context_id: id("context-1"),
        scope_refs: vec![scope()],
        agent_id: id("agent-1"),
        agent_instance_id: id("agent-instance-1"),
        session_id: id("sess"),
        task_id: None,
        environment_id: None,
        purpose: "authoritative forget delivery revocation".into(),
        schema_version: "1".into(),
    }
}

fn candidate(memory_id: &str, entry_id: &str, content: &str) -> ContextCandidate {
    ContextCandidate {
        entry_id: id(entry_id),
        memory_id: id(memory_id),
        memory_version_id: id(&format!("{memory_id}-version-1")),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope()],
        tier: ContextTier::P0,
        priority: 100,
        activation_reason: "fixture".into(),
        rendered_content: content.into(),
        source_refs: vec![id("source-1")],
        evidence_refs: vec![id("evidence-1")],
        epistemic_qualifiers: vec![],
        content_hash: format!("sha256:{memory_id}"),
        taint: memory_domain::TaintSet::clean(),
    }
}

fn budget() -> ContextBudget {
    ContextBudget {
        max_entries: 8,
        max_rendered_bytes: 4096,
    }
}

fn pre_forget_snapshot() -> memory_context::ContextSnapshot {
    build_context(
        identity(),
        1,
        budget(),
        vec![
            candidate("memory-secret", "entry-secret", "secret-before-forget"),
            candidate("memory-public", "entry-public", "public-survives"),
        ],
    )
    .expect("pre-forget snapshot must build")
}

fn post_forget_snapshot() -> memory_context::ContextSnapshot {
    build_context(
        identity(),
        2,
        budget(),
        vec![candidate(
            "memory-public",
            "entry-public",
            "public-survives",
        )],
    )
    .expect("post-forget snapshot must build")
}

fn skipped_version_snapshot() -> memory_context::ContextSnapshot {
    build_context(
        identity(),
        3,
        budget(),
        vec![candidate(
            "memory-public",
            "entry-public",
            "public-survives",
        )],
    )
    .expect("version-3 snapshot must build")
}

#[test]
fn forget_recompiled_snapshot_supersedes_prior_delivery_and_blocks_stale_replay() {
    let s1 = pre_forget_snapshot();
    let s2 = post_forget_snapshot();

    assert_eq!(s1.context_version, 1);
    assert_eq!(s1.entries.len(), 2);

    assert_eq!(s2.context_version, 2);
    assert_eq!(s2.entries.len(), 1);
    assert_eq!(s2.entries[0].memory_id, id("memory-public"));

    let mut adapter = InMemoryContextDeliveryAdapter::default();

    assert_eq!(
        adapter.apply("sess", DeliveryPayload::from_snapshot(&s1).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    assert_eq!(
        adapter.apply("sess", DeliveryPayload::from_snapshot(&s2).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    assert_eq!(adapter.applied_snapshot("sess").unwrap().version(), 2);

    assert_eq!(
        adapter.apply("sess", DeliveryPayload::from_snapshot(&s1).unwrap()),
        Err(AdapterError::VersionMismatch {
            expected: 3,
            received: 1,
        })
    );

    assert_eq!(adapter.applied_snapshot("sess").unwrap().version(), 2);
}

#[test]
fn file_adapter_persists_post_forget_version_and_rejects_pre_forget_replay_after_restart() {
    let temp_dir = TempDir::new();
    let s1 = pre_forget_snapshot();
    let s2 = post_forget_snapshot();

    {
        let mut adapter = FileContextDeliveryAdapter::open(temp_dir.path())
            .expect("open file context delivery adapter");

        assert_eq!(
            adapter.apply("sess", DeliveryPayload::from_snapshot(&s1).unwrap()),
            Ok(ApplyOutcome::MaterializedLocally)
        );

        assert_eq!(
            adapter.apply("sess", DeliveryPayload::from_snapshot(&s2).unwrap()),
            Ok(ApplyOutcome::MaterializedLocally)
        );

        assert_eq!(adapter.applied_snapshot("sess").unwrap().version(), 2);
    }

    // A fresh adapter instance simulates a process restart.
    let mut restarted_adapter = FileContextDeliveryAdapter::open(temp_dir.path())
        .expect("open file context delivery adapter");

    assert_eq!(
        restarted_adapter
            .applied_snapshot("sess")
            .expect("persisted post-forget snapshot must survive restart")
            .version(),
        2
    );

    assert_eq!(
        restarted_adapter.apply("sess", DeliveryPayload::from_snapshot(&s1).unwrap()),
        Err(AdapterError::VersionMismatch {
            expected: 3,
            received: 1,
        })
    );

    assert_eq!(
        restarted_adapter
            .applied_snapshot("sess")
            .expect("post-forget snapshot must remain applied")
            .version(),
        2
    );
}

#[test]
fn skipped_version_after_forget_is_rejected_fail_closed() {
    let s1 = pre_forget_snapshot();
    let s3 = skipped_version_snapshot();

    assert_eq!(s1.context_version, 1);
    assert_eq!(s3.context_version, 3);

    let mut adapter = InMemoryContextDeliveryAdapter::default();

    assert_eq!(
        adapter.apply("sess", DeliveryPayload::from_snapshot(&s1).unwrap()),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    assert_eq!(
        adapter.apply("sess", DeliveryPayload::from_snapshot(&s3).unwrap()),
        Err(AdapterError::VersionGap {
            current: 1,
            received: 3,
        })
    );

    assert_eq!(adapter.applied_snapshot("sess").unwrap().version(), 1);
}
