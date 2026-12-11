use agent_integration::{
    ApplyOutcome, ContextDeliveryAdapter, DeliveryPayload, FileContextDeliveryAdapter,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agent-integration-persist-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test root");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn session_path(&self, session: &str) -> PathBuf {
        self.0.join(format!("{session}.json"))
    }

    fn replace_record_with_directory(&self, session: &str) {
        let path = self.session_path(session);
        if path.is_dir() {
            fs::remove_dir_all(&path).expect("remove previous record directory");
        } else if path.exists() {
            fs::remove_file(&path).expect("remove session record");
        }
        fs::create_dir(&path).expect("create blocking session directory");
    }

    fn remove_blocking_directory(&self, session: &str) {
        fs::remove_dir_all(self.session_path(session)).expect("remove blocking session directory");
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid fixture id")
}

fn payload(version: u64) -> DeliveryPayload {
    let scope = ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:test".into(),
    };

    let snapshot = build_context(
        ContextIdentity {
            context_id: id("context-1"),
            scope_refs: vec![scope.clone()],
            agent_id: id("agent-1"),
            agent_instance_id: id("instance-1"),
            session_id: id("session-1"),
            task_id: None,
            environment_id: None,
            purpose: "persistence failure test".into(),
            schema_version: "1".into(),
        },
        version,
        ContextBudget {
            max_entries: 8,
            max_rendered_bytes: 4096,
        },
        vec![ContextCandidate {
            entry_id: id(&format!("entry-{version}")),
            memory_id: id("memory-1"),
            memory_version_id: id(&format!("memory-version-{version}")),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![scope],
            tier: ContextTier::P0,
            priority: 0,
            activation_reason: "test".into(),
            rendered_content: format!("version-{version}"),
            source_refs: vec![id("source-1")],
            evidence_refs: vec![],
            epistemic_qualifiers: vec![],
            content_hash: format!("hash-{version}"),
            taint: memory_domain::TaintSet::clean(),
        }],
    )
    .expect("build valid snapshot");

    DeliveryPayload::from_snapshot(&snapshot).expect("build delivery payload")
}

#[test]
fn apply_failure_does_not_commit_memory_state() {
    let root = TestRoot::new();
    let mut adapter = FileContextDeliveryAdapter::open(root.path()).unwrap();

    root.replace_record_with_directory("session-a");

    assert!(adapter.apply("session-a", payload(1)).is_err());
    assert!(adapter.applied_snapshot("session-a").is_none());

    root.remove_blocking_directory("session-a");

    assert_eq!(
        adapter.apply("session-a", payload(1)),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    assert_eq!(
        adapter
            .applied_snapshot("session-a")
            .map(DeliveryPayload::version),
        Some(1)
    );
}

#[test]
fn clear_failure_preserves_the_previous_applied_snapshot() {
    let root = TestRoot::new();
    let mut adapter = FileContextDeliveryAdapter::open(root.path()).unwrap();

    assert_eq!(
        adapter.apply("session-b", payload(1)),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    root.replace_record_with_directory("session-b");

    assert!(adapter.clear("session-b").is_err());
    assert_eq!(
        adapter
            .applied_snapshot("session-b")
            .map(DeliveryPayload::version),
        Some(1)
    );

    root.remove_blocking_directory("session-b");

    assert_eq!(
        adapter.apply("session-b", payload(2)),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    assert_eq!(
        adapter
            .applied_snapshot("session-b")
            .map(DeliveryPayload::version),
        Some(2)
    );
}

#[test]
fn disconnect_failure_preserves_connection_and_allows_next_apply() {
    let root = TestRoot::new();
    let mut adapter = FileContextDeliveryAdapter::open(root.path()).unwrap();

    assert_eq!(
        adapter.apply("session-c", payload(1)),
        Ok(ApplyOutcome::MaterializedLocally)
    );

    root.replace_record_with_directory("session-c");

    assert!(adapter.disconnect("session-c").is_err());
    assert_eq!(
        adapter
            .applied_snapshot("session-c")
            .map(DeliveryPayload::version),
        Some(1)
    );

    root.remove_blocking_directory("session-c");

    assert_eq!(
        adapter.apply("session-c", payload(2)),
        Ok(ApplyOutcome::MaterializedLocally)
    );
    assert_eq!(
        adapter
            .applied_snapshot("session-c")
            .map(DeliveryPayload::version),
        Some(2)
    );
}
