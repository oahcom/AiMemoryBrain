//! `brain forget-t2` is the consumer `forget_cleanup_tasks` was missing.
//!
//! T1 records a durable pending task; without a verb to execute it the debt
//! accumulates forever. These tests drive the binary and check both the report
//! and the exit code. The canary travels in `change_reason`, the one payload
//! field a caller can set without inventing claims.

use memory_domain::{Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

const CANARY: &str = "ZZLEAKPROBEZZ";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("brain-cli-t2-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn store_path(&self) -> PathBuf {
        self.0.join("memory.sqlite")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifiers are non-empty")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-forget-t2"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:forget-t2".into(),
    }
}

fn seed(store_path: &Path, memory_id: &str, canary: &str) -> ScopeRef {
    let s = scope();
    let scope_slice = std::slice::from_ref(&s);
    let version_id = format!("{memory_id}-v1");
    let mut store = MemoryStore::new(SqliteMemoryStorage::open(store_path).expect("open store"));

    store
        .create_memory(
            Memory {
                memory_id: id(memory_id),
                memory_kind: "semantic".into(),
                scope_refs: vec![s.clone()],
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "default".into(),
                sensitivity: "normal".into(),
                created_at: "2026-12-03T00:00:00Z".into(),
                updated_at: "2026-12-03T00:00:00Z".into(),
            },
            scope_slice,
        )
        .expect("create memory");

    store
        .write_revision(
            RevisionWrite {
                memory_id: id(memory_id),
                expected_current_version: None,
                revision: MemoryVersion {
                    memory_version_id: id(&version_id),
                    memory_id: id(memory_id),
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "2026-12-03T00:00:00Z".into(),
                    author_kind: "forget-t2-test".into(),
                    change_reason: canary.to_owned(),
                    claims: vec![],
                    entity_refs: vec![],
                    relation_refs: vec![],
                    source_refs: vec![id(&format!("source-{version_id}"))],
                    provenance_refs: vec![],
                    content_digest: format!("sha256:{version_id}"),
                    schema_version: "1".into(),
                },
                idempotency_key: format!("op-{version_id}"),
                request_digest: format!("request-{version_id}"),
            },
            scope_slice,
        )
        .expect("write revision");

    s
}

/// Applies the authoritative fence the way the library forget facade does.
fn fence(store_path: &Path, memory_id: &str, s: &ScopeRef) {
    {
        let auth_conn = rusqlite::Connection::open(store_path).expect("open auth conn");
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_transport_identities (principal_id, tenant_id, principal_class, status, created_at, revoked_at) VALUES ('t2-principal', 't2-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch) VALUES ('t2-principal', 't2-tenant', 'memory', 1)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants (principal_id, tenant_id, grant_domain, scope_id, epoch, status) VALUES ('t2-principal', 't2-tenant', 'memory', 'memory:forget', 1, 'active')",
            [],
        ).unwrap();
    }
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{memory_id}"),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "t2-principal",
        tenant_id: "t2-tenant",
        nonce: &format!("nonce-t2-{memory_id}"),
        required_scopes: &required,
    };
    SqliteMemoryStorage::open(store_path)
        .expect("open store")
        .forget_t1_authorized(
            &id(memory_id),
            "sha256:t2-fence",
            std::slice::from_ref(s),
            &auth,
        )
        .expect("forget_t1_authorized");
}

/// Is the durable T2 debt for `memory_id` still open?
fn is_pending(store_path: &Path, memory_id: &str) -> bool {
    SqliteMemoryStorage::open(store_path)
        .expect("open store")
        .pending_forget_cleanup()
        .expect("read pending cleanup")
        .iter()
        .any(|task| task.memory_id == memory_id)
}

fn forget_t2(store_path: &Path, memory_id: &str, canary: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brain"))
        .args(["forget-t2", "--store"])
        .arg(store_path)
        .args(["--forget", memory_id, "--canary", canary])
        .output()
        .expect("execute brain forget-t2")
}

#[test]
fn forget_t2_reports_the_verdict_and_finishes_the_task() {
    let directory = TestDirectory::new();
    let store_path = directory.store_path();
    let s = seed(&store_path, "memory-t2", CANARY);

    fence(&store_path, "memory-t2", &s);
    assert!(
        is_pending(&store_path, "memory-t2"),
        "T1 must leave the cleanup debt for T2 to consume"
    );

    let output = forget_t2(&store_path, "memory-t2", CANARY);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(
        output.status.code(),
        Some(0),
        "T2 must exit 0:\n{}\n{stdout}",
        String::from_utf8_lossy(&output.stderr)
    );
    for expected in [
        "forget_t2:",
        "  memory_id: memory-t2",
        "  fence_sequence: 1",
        "  erased_documents: 0",
        "  canary_hits: 0",
        "  cleanup_state: done",
        "  artifact_purge: verified",
        "  durability_claim: L3_SQLITE_ARTIFACT_PURGE",
    ] {
        assert!(
            stdout.contains(expected),
            "stdout must report `{expected}`:\n{stdout}"
        );
    }
    assert!(
        !is_pending(&store_path, "memory-t2"),
        "T2 must clear the debt"
    );
}

#[test]
fn forget_t2_exits_nonzero_and_keeps_the_task_pending_when_the_canary_survives() {
    let directory = TestDirectory::new();
    let store_path = directory.store_path();
    let s = seed(&store_path, "memory-t2-a", CANARY);
    // A second memory keeps the same bytes alive. The probe is a veto, so this
    // is a failed T2 even though the forgotten memory's own rows are gone.
    seed(&store_path, "memory-t2-b", CANARY);
    fence(&store_path, "memory-t2-a", &s);

    let output = forget_t2(&store_path, "memory-t2-a", CANARY);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a canary hit must exit 1:\n{stdout}"
    );
    assert!(
        !stdout.contains("  canary_hits: 0"),
        "the report must not claim a clean canary:\n{stdout}"
    );
    assert!(
        stdout.contains("  cleanup_state: pending")
            && stdout.contains("  artifact_purge: unverified"),
        "an unfinished T2 must say so:\n{stdout}"
    );
    assert!(
        is_pending(&store_path, "memory-t2-a"),
        "the task must not be marked done"
    );
}

#[test]
fn forget_t2_rejects_a_memory_that_was_never_fenced() {
    let directory = TestDirectory::new();
    let store_path = directory.store_path();
    seed(&store_path, "memory-t2-unfenced", CANARY);

    let output = forget_t2(&store_path, "memory-t2-unfenced", CANARY);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("forget-t2 failed"),
        "stderr must name the failure:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "a refused T2 must print no report"
    );
}
