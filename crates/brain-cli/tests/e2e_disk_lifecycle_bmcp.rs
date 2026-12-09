//! Pillar 4 real on-disk end-to-end lifecycle & BMCP ingress test (#2690).
//!
//! Exercises the real filesystem, SQLite persistence across process/handle
//! boundaries, revision consolidation, context compilation + file delivery,
//! and real BMCP JSON-RPC ingress without mocked storage:
//!   1. `brain compile --store <disk.sqlite>` ingests a real event fixture and
//!      persists memory + claim to a real SQLite database on disk.
//!   2. Reopening `<disk.sqlite>` in a fresh `MemoryStore` reads back the
//!      persisted memory & revision, writes a consolidated v2 revision, drops
//!      the handle, and reopens from disk again to verify durable persistence.
//!   3. Compiles a `ContextSnapshot` from the reopened disk revision and
//!      delivers it via `FileContextDeliveryAdapter` to a real directory.
//!   4. Exercises real `bmcp_server::handle_request_body` ingress for
//!      `initialize`, `tools/list`, `protocol.diagnostics`,
//!      `memory.search_candidates`, and `memory.read_verified`.

use agent_integration::{ContextDeliveryAdapter, DeliveryPayload, FileContextDeliveryAdapter};
use bmcp_server::RequestOutcome;
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{
    Claim, EpistemicStatus, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef, TaintSet,
};
use memory_storage_sqlite::SqliteMemoryStorage;
use memory_store::{MemoryStore, RevisionWrite};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const MEMORY_ID: &str = "memory-demo-001";
const VERSION_1_ID: &str = "memory-version-demo-001";
const VERSION_2_ID: &str = "memory-version-demo-002";

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct DiskWorkspace {
    root: PathBuf,
}

impl DiskWorkspace {
    fn new() -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "brain-e2e-disk-lifecycle-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp disk workspace");
        Self { root }
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("memory.sqlite")
    }

    fn context_out_path(&self) -> PathBuf {
        self.root.join("compiled-context.json")
    }

    fn delivery_dir(&self) -> PathBuf {
        self.root.join("delivery")
    }

    fn fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("event.json")
    }
}

impl Drop for DiskWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid non-empty OpaqueId")
}

fn demo_scope() -> ScopeRef {
    ScopeRef {
        scope_id: oid("scope-demo"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:demo".into(),
    }
}

fn bmcp_call(request: &str) -> Value {
    let body = match bmcp_server::handle_request_body(request.as_bytes()) {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded from bmcp_server, got {other:?}"),
    };
    assert!(
        !body.contains('\n') && !body.contains('\r'),
        "BMCP response must be single-line JSON: {body}"
    );
    serde_json::from_str(&body)
        .unwrap_or_else(|err| panic!("invalid JSON from bmcp_server ({err}): {body}"))
}

#[test]
fn disk_sqlite_ingest_reopen_consolidate_deliver_and_bmcp_ingress() {
    let ws = DiskWorkspace::new();
    let db_path = ws.db_path();
    let context_out = ws.context_out_path();
    let scope = demo_scope();

    // 1. Real CLI process ingests event fixture and persists to real SQLite file on disk.
    let output = Command::new(env!("CARGO_BIN_EXE_brain"))
        .arg("compile")
        .arg("--input")
        .arg(DiskWorkspace::fixture_path())
        .arg("--store")
        .arg(&db_path)
        .arg("--out")
        .arg(&context_out)
        .output()
        .expect("run brain compile --store");

    assert_eq!(
        output.status.code(),
        Some(0),
        "brain compile --store failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(db_path.is_file(), "SQLite database must exist on disk");
    assert!(
        fs::metadata(&db_path).expect("stat db").len() > 0,
        "SQLite database must be non-empty"
    );

    // 2. Reopen SQLite from disk in a fresh MemoryStore, verify v1, write consolidated v2.
    {
        let mut store =
            MemoryStore::new(SqliteMemoryStorage::open(&db_path).expect("reopen sqlite (pass 1)"));
        let mem = store
            .read_memory(&oid(MEMORY_ID), std::slice::from_ref(&scope))
            .expect("read_memory")
            .expect("persisted memory must survive process exit");
        assert_eq!(mem.current_version_id, Some(oid(VERSION_1_ID)));

        let v1 = store
            .read_revision(
                &oid(MEMORY_ID),
                &oid(VERSION_1_ID),
                std::slice::from_ref(&scope),
            )
            .expect("read_revision v1")
            .expect("persisted v1 revision must exist");
        assert_eq!(v1.claims.len(), 1);
        assert_eq!(v1.claims[0].predicate, "uses");

        let consolidated_claim = Claim {
            claim_id: oid("claim-consolidated-002"),
            subject_ref: oid(MEMORY_ID),
            predicate: "uses".into(),
            object_value: "a governed memory context (consolidated on disk)".into(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Verified,
            confidence: Some("high".into()),
            temporal_ref: None,
            asserted_at: "2026-12-04T06:00:00Z".into(),
            scope_refs: vec![scope.clone()],
            qualifiers: vec![],
            evidence_refs: vec![oid("source-consolidated-002")],
        };

        let v2 = MemoryVersion {
            memory_version_id: oid(VERSION_2_ID),
            memory_id: oid(MEMORY_ID),
            version_number: 2,
            parent_version_id: Some(oid(VERSION_1_ID)),
            created_at: "2026-12-04T06:00:00Z".into(),
            author_kind: "disk-e2e-consolidator".into(),
            change_reason: "pillar4-disk-consolidation".into(),
            claims: vec![consolidated_claim],
            entity_refs: vec![],
            relation_refs: vec![],
            source_refs: vec![oid("source-consolidated-002")],
            provenance_refs: vec![],
            content_digest: "sha256:disk-e2e-v2".into(),
            schema_version: "1".into(),
        };

        store
            .write_revision(
                RevisionWrite {
                    memory_id: oid(MEMORY_ID),
                    expected_current_version: Some(oid(VERSION_1_ID)),
                    revision: v2,
                    idempotency_key: "disk-e2e-consolidate-v2".into(),
                    request_digest: "sha256:disk-e2e-req-v2".into(),
                },
                std::slice::from_ref(&scope),
            )
            .expect("write consolidated v2 revision to disk");
    }

    // 3. Reopen SQLite from disk a second time to prove v2 durability, then compile & deliver.
    let reopened_store =
        MemoryStore::new(SqliteMemoryStorage::open(&db_path).expect("reopen sqlite (pass 2)"));
    let mem_after = reopened_store
        .read_memory(&oid(MEMORY_ID), std::slice::from_ref(&scope))
        .expect("read_memory after reopen")
        .expect("memory must still exist after second reopen");
    assert_eq!(mem_after.current_version_id, Some(oid(VERSION_2_ID)));

    let v2_after = reopened_store
        .read_revision(
            &oid(MEMORY_ID),
            &oid(VERSION_2_ID),
            std::slice::from_ref(&scope),
        )
        .expect("read_revision v2 after reopen")
        .expect("v2 revision must survive handle close + reopen");
    let rendered = format!(
        "{} {}",
        v2_after.claims[0].predicate, v2_after.claims[0].object_value
    );
    assert!(rendered.contains("consolidated on disk"));

    let snapshot = build_context(
        ContextIdentity {
            context_id: oid("context-disk-e2e-002"),
            scope_refs: vec![scope.clone()],
            agent_id: oid("agent-disk-e2e"),
            agent_instance_id: oid("instance-disk-e2e"),
            session_id: oid("session-disk-e2e"),
            task_id: None,
            environment_id: None,
            purpose: "pillar4-disk-e2e".into(),
            schema_version: "1".into(),
        },
        1,
        ContextBudget {
            max_entries: 16,
            max_rendered_bytes: 4096,
        },
        vec![ContextCandidate {
            entry_id: oid("entry-disk-e2e-v2"),
            memory_id: oid(MEMORY_ID),
            memory_version_id: oid(VERSION_2_ID),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![scope.clone()],
            tier: ContextTier::P0,
            priority: 100,
            activation_reason: "pillar4-disk-e2e".into(),
            rendered_content: rendered.clone(),
            source_refs: vec![oid("source-consolidated-002")],
            evidence_refs: vec![oid("source-consolidated-002")],
            epistemic_qualifiers: vec![],
            content_hash: "sha256:disk-e2e-v2".into(),
            taint: TaintSet::clean(),
        }],
    )
    .expect("build ContextSnapshot from disk revision");

    assert_eq!(snapshot.entries.len(), 1);
    assert!(snapshot.entries[0]
        .rendered_content
        .contains("consolidated on disk"));

    let mut adapter = FileContextDeliveryAdapter::open(ws.delivery_dir())
        .expect("open FileContextDeliveryAdapter on disk");
    let payload = DeliveryPayload::from_snapshot(&snapshot)
        .expect("create DeliveryPayload from ContextSnapshot");
    adapter
        .apply("session-disk-e2e", payload)
        .expect("deliver ContextSnapshot to disk via FileContextDeliveryAdapter");
    drop(adapter);
    let reopened_adapter = FileContextDeliveryAdapter::open(ws.delivery_dir())
        .expect("reopen FileContextDeliveryAdapter from disk");
    assert_eq!(
        reopened_adapter
            .applied_snapshot("session-disk-e2e")
            .expect("read applied snapshot after reopen")
            .version(),
        1
    );

    // 4. Real BMCP JSON-RPC ingress round-trip (initialize -> tools/list -> tools/call).
    let init = bmcp_call(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(
        init.pointer("/result/serverInfo/name"),
        Some(&Value::String("bmcp-server".into()))
    );

    let list = bmcp_call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    assert_eq!(
        list.pointer("/result/tools")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(4)
    );

    let diag = bmcp_call(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"protocol.diagnostics","arguments":{}}}"#,
    );
    assert!(
        diag.get("result").is_some(),
        "protocol.diagnostics must return result: {diag}"
    );

    // Unauthenticated calls MUST fail closed with MCP isError=true and Unauthenticated payload.
    let search = bmcp_call(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{}}}"#,
    );
    assert_eq!(
        search
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(Value::as_bool),
        Some(true),
        "unauthenticated memory.search_candidates must fail closed with isError=true: {search}"
    );
    assert!(
        search.to_string().contains("Unauthenticated"),
        "unauthenticated memory.search_candidates must report Unauthenticated: {search}"
    );

    let read_verified = bmcp_call(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"memory.read_verified","arguments":{}}}"#,
    );
    assert_eq!(
        read_verified
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(Value::as_bool),
        Some(true),
        "unauthenticated memory.read_verified must fail closed with isError=true: {read_verified}"
    );
    assert!(
        read_verified.to_string().contains("Unauthenticated"),
        "unauthenticated memory.read_verified must report Unauthenticated: {read_verified}"
    );
}
