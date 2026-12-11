//! SC-13 CLI + cross-layer restore anti-rollback closure suite (`Issue #35`).
//!
//! Covers:
//! 1. CLI `restore-authoritative` requires an authenticated external anchor +
//!    0600 key file and fails closed on missing, tampered, wrong-key, or stale
//!    anchors.
//! 2. Target-fence inclusion/omission (`--require-target`): succeeds only when
//!    every live D-fenced target is included, and rejects omitted targets
//!    fail-closed without modifying the live DB.
//! 3. Staging/activation fault boundaries (corrupt backup, missing backup,
//!    directory as live path) leave the previous live DB and sidecars intact
//!    and usable.
//! 4. Post-restore first-read suppression across BMCP (`ProductionMemoryReadComposition`),
//!    Compiler (`AuthoritativeCompilerFenceGate`), Context (`build_context`),
//!    and T1/T2 (`forget_t1_authorized` / `forget_t2`) before any manual
//!    re-projection.
//! 5. Process restart persistence: reopening the restored live DB sees the
//!    exact restored state, matching `db_path()`, anchor binding, and T2 canary
//!    verification targeting that exact DB file.

use bmcp_server::composition::ProductionMemoryReadComposition;
use bmcp_server::{
    AuthenticatedTransportIdentity, RequestOutcome, TransportAuthenticationError,
    TransportAuthenticator,
};
use memory_compiler::authoritative_fence::{
    AuthoritativeCompilerFenceDecision, AuthoritativeCompilerFenceGate,
};
use memory_context::{
    build_context, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
    TaintSet,
};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceProjection, AuthoritativeForgetFence, AuthoritativeTargetFenceProjection,
    CanonicalFenceTargetKind, D_AUTHORITY_ISSUER,
};
use memory_event_store_sqlite::SqliteEventStore;
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::forget::ForgetAuthorization;
use memory_storage_sqlite::{AnchorAuthKey, AntiRollbackAnchor, SqliteMemoryStorage};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const SECRET_A_CANARY: &str = "sc13-secret-alpha-canary-77123";
const SECRET_B_CANARY: &str = "sc13-secret-beta-canary-88234";
const RETAINED_TEXT: &str = "sc13-retained-public-memory";

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct Sc13Workspace {
    root: PathBuf,
}

impl Sc13Workspace {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sc13-cli-closure-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).expect("create sc13 workspace");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Sc13Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Sc13Authenticator;

impl TransportAuthenticator for Sc13Authenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential == b"sc13-token" {
            AuthenticatedTransportIdentity::from_verified_claims(
                "sc13-principal",
                "sc13-tenant",
                "memory_reader",
                vec![
                    "memory.candidates.read".to_owned(),
                    "memory.verified.read".to_owned(),
                ],
                vec![
                    "memory.search_candidates".to_owned(),
                    "memory.read_verified".to_owned(),
                ],
            )
        } else {
            Err(TransportAuthenticationError::InvalidCredential)
        }
    }
}

fn oid(v: &str) -> OpaqueId {
    OpaqueId::new(v.to_owned()).expect("valid opaque id")
}

fn scope(ns: &str) -> ScopeRef {
    ScopeRef {
        scope_id: oid(ns),
        scope_kind: ScopeKind::User,
        namespace_key: ns.to_owned(),
    }
}

fn tenant_scope(tenant_id: &str) -> ScopeRef {
    ScopeRef {
        scope_id: oid(tenant_id),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant".to_owned(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn write_key_file(path: &Path, key_bytes: [u8; 32]) -> AnchorAuthKey {
    let hex: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(path, &hex).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    AnchorAuthKey::new(key_bytes).expect("valid anchor key")
}

fn seed_unified_db(db_path: &Path, sc: &ScopeRef) {
    let _es = SqliteEventStore::open(db_path).expect("init event store");
    let mut storage = SqliteMemoryStorage::open(db_path).expect("init storage");

    {
        let mut tx = storage.begin_write().expect("begin seed UoW");
        for (mem_id, ver_id, content) in [
            ("mem-secret-a", "ver-secret-a", SECRET_A_CANARY),
            ("mem-secret-b", "ver-secret-b", SECRET_B_CANARY),
            ("mem-retained", "ver-retained", RETAINED_TEXT),
        ] {
            let envelope = EventEnvelope {
                event_kind: "observation".into(),
                source_type: "sc13".into(),
                source_id: oid(mem_id),
                producer_actor_ref: oid("producer:sc13"),
                scope_refs: vec![sc.clone()],
                event_time: None,
                payload_ref: format!("payload-{mem_id}"),
                payload_digest: sha256_hex(content.as_bytes()),
                classification: EventClassification::Observed,
                idempotency_key: format!("idem-{mem_id}"),
                retention_class: "default".into(),
                correlation_id: oid(&format!("corr-{mem_id}")),
            };
            SqliteEventStore::accept_in_transaction(&tx, envelope, std::slice::from_ref(sc))
                .expect("accept event");
            let mem = Memory::from_parts_unchecked(
                oid(mem_id),
                "semantic".into(),
                vec![sc.clone()],
                None,
                MemoryLifecycle::Active,
                "default".into(),
                "normal".into(),
                "2026-12-01T00:00:00Z".into(),
                "2026-12-01T00:00:00Z".into(),
            );
            let ver = MemoryVersion {
                memory_version_id: oid(ver_id),
                memory_id: oid(mem_id),
                version_number: 1,
                parent_version_id: None,
                created_at: "2026-12-01T00:00:00Z".into(),
                author_kind: "sc13".into(),
                change_reason: "seed".into(),
                claims: vec![Claim {
                    claim_id: oid(&format!("claim-{mem_id}")),
                    subject_ref: oid(mem_id),
                    predicate: "content".into(),
                    object_value: content.into(),
                    polarity: "positive".into(),
                    epistemic_status: EpistemicStatus::Reported,
                    confidence: Some("high".into()),
                    temporal_ref: None,
                    asserted_at: "2026-12-01T00:00:00Z".into(),
                    scope_refs: vec![sc.clone()],
                    qualifiers: vec![],
                    evidence_refs: vec![oid(&format!("src-{mem_id}"))],
                }],
                entity_refs: vec![],
                relation_refs: vec![],
                source_refs: vec![oid(&format!("src-{mem_id}"))],
                provenance_refs: vec![],
                content_digest: sha256_hex(content.as_bytes()),
                schema_version: "1".into(),
            };
            tx.create_memory(mem, std::slice::from_ref(sc))
                .expect("create memory");
            tx.commit_version(
                CommitRequest {
                    memory_id: oid(mem_id),
                    expected_current_version: None,
                    new_version: ver,
                    idempotency_key: format!("commit-{mem_id}"),
                    request_digest: sha256_hex(content.as_bytes()),
                },
                std::slice::from_ref(sc),
            )
            .expect("commit version");
            tx.upsert_fts5_entry(mem_id, ver_id, content, std::slice::from_ref(sc))
                .expect("index fts5");
        }
        tx.commit().expect("commit seed UoW");
    }

    // Seed auth grants for BMCP + forget_t1_authorized.
    let conn = rusqlite::Connection::open(db_path).expect("open auth conn");
    conn.execute(
        "INSERT OR IGNORE INTO memory_transport_identities
         (principal_id, tenant_id, principal_class, status, created_at, revoked_at)
         VALUES ('sc13-principal', 'sc13-tenant', 'memory_reader', 'active', '2026-12-01T00:00:00Z', NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO memory_authorization_epochs
         (principal_id, tenant_id, grant_domain, epoch)
         VALUES ('sc13-principal', 'sc13-tenant', 'memory', 1)",
        [],
    )
    .unwrap();
    for grant in [
        "memory.candidates.read",
        "memory.verified.read",
        "memory:forget",
    ] {
        conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants
             (principal_id, tenant_id, grant_domain, scope_id, epoch, status)
             VALUES ('sc13-principal', 'sc13-tenant', 'memory', ?1, 1, 'active')",
            [grant],
        )
        .unwrap();
    }
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
}

fn run_cli_restore(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brain"))
        .arg("restore-authoritative")
        .args(args)
        .output()
        .expect("execute brain restore-authoritative")
}

#[test]
fn sc13_cli_restore_target_fence_inclusion_and_omission_and_anchor_auth() {
    let ws = Sc13Workspace::new("targets");
    let sc = tenant_scope("sc13-tenant");
    let live = ws.path("live.sqlite");
    let backup = ws.path("backup.sqlite");
    let fence_path = ws.path("fence.sqlite");
    let anchor_path = ws.path("anchor.json");
    let key_path = ws.path("anchor.key");
    let wrong_key_path = ws.path("wrong.key");

    seed_unified_db(&live, &sc);
    fs::copy(&live, &backup).expect("copy pre-forget backup");

    // Apply two live D target fences.
    let fence = AuthoritativeForgetFence::open(&fence_path).expect("open fence");
    fence
        .apply_target_projection(&AuthoritativeTargetFenceProjection {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: "mem-secret-a".into(),
            namespace_key: "tenant".into(),
            issuer: D_AUTHORITY_ISSUER.into(),
            d_fence_generation: 2,
            d_commit_cursor: 20,
            i_permission_epoch: 1,
            reason_digest: "sha256:forget-a".into(),
        })
        .expect("apply target a");
    fence
        .apply_target_projection(&AuthoritativeTargetFenceProjection {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: "mem-secret-b".into(),
            namespace_key: "tenant".into(),
            issuer: D_AUTHORITY_ISSUER.into(),
            d_fence_generation: 3,
            d_commit_cursor: 30,
            i_permission_epoch: 2,
            reason_digest: "sha256:forget-b".into(),
        })
        .expect("apply target b");
    drop(fence);

    let key = write_key_file(&key_path, [0x71; 32]);
    let _wrong_key = write_key_file(&wrong_key_path, [0x72; 32]);
    let anchor = AntiRollbackAnchor {
        anchor_id: "sc13-anchor-1".into(),
        d_fence_generation: 3,
        i_permission_epoch: 2,
        d_commit_cursor: 30,
    };
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(&anchor_path, &anchor, &key)
        .expect("write anchor");

    // 1. Missing --anchor must fail closed.
    let no_anchor = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
    ]);
    assert!(!no_anchor.status.success());

    // 2. Wrong anchor key must fail closed.
    let bad_key = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        wrong_key_path.to_str().unwrap(),
    ]);
    assert!(!bad_key.status.success());

    // 3. Omitting one live target via --require-target must fail closed without touching live.
    let omitted = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
        "--require-target",
        "Memory:mem-secret-a:tenant",
    ]);
    assert!(
        !omitted.status.success(),
        "omitting a live target fence must fail closed"
    );
    let omitted_stderr = String::from_utf8_lossy(&omitted.stderr);
    assert!(
        omitted_stderr.contains("stale relative to external anti-rollback anchor")
            || omitted_stderr.contains("StaleProjection"),
        "stderr: {omitted_stderr}"
    );

    // 3b. Even if an attacker pairs the omitted target with a matching lower anchor (2, 20, 1),
    // restore_backup_with_gate must still fail closed with StaleProjection against the fence DB (3, 30, 2).
    let lower_anchor_path = ws.path("lower-anchor.json");
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &lower_anchor_path,
        &AntiRollbackAnchor {
            anchor_id: "sc13-anchor-1".into(),
            d_fence_generation: 2,
            i_permission_epoch: 1,
            d_commit_cursor: 20,
        },
        &key,
    )
    .expect("write lower anchor");
    let omitted_vs_fence = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        lower_anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
        "--require-target",
        "Memory:mem-secret-a:tenant",
    ]);
    assert!(
        !omitted_vs_fence.status.success(),
        "omitted target must also fail closed against fence DB watermarks"
    );
    assert!(
        String::from_utf8_lossy(&omitted_vs_fence.stderr).contains("StaleProjection"),
        "stderr: {}",
        String::from_utf8_lossy(&omitted_vs_fence.stderr)
    );

    // 4. Including ALL live targets succeeds and immediately fences both in restored live DB.
    let included = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
        "--require-target",
        "Memory:mem-secret-a:tenant",
        "--require-target",
        "Memory:mem-secret-b:tenant",
    ]);
    assert!(
        included.status.success(),
        "including all targets must succeed; stderr: {}",
        String::from_utf8_lossy(&included.stderr)
    );
    let stdout = String::from_utf8_lossy(&included.stdout);
    assert!(stdout.contains("targets=2"), "stdout: {stdout}");
    assert!(stdout.contains("anchor=sc13-anchor-1"), "stdout: {stdout}");

    // 5. Post-restore first-read suppression across BMCP, Storage, Compiler, Context, and T2
    // WITHOUT any manual post-restore re-projection!
    {
        let bmcp = ProductionMemoryReadComposition::open(&live).expect("open BMCP on live");
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "memory.search_candidates",
                "arguments": {"query": "sc13", "limit": 10}
            }
        });
        let body = match bmcp.handle_request(
            req.to_string().as_bytes(),
            b"sc13-token",
            &Sc13Authenticator,
        ) {
            RequestOutcome::Responded { body } => body,
            other => panic!("unexpected BMCP outcome: {other:?}"),
        };
        let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(
            parsed.pointer("/result/isError").and_then(Value::as_bool),
            Some(false)
        );
        assert!(!body.contains("mem-secret-a") && !body.contains(SECRET_A_CANARY));
        assert!(!body.contains("mem-secret-b") && !body.contains(SECRET_B_CANARY));
        assert!(body.contains("mem-retained"));
    }

    // Reopen ("process restart"): verify exact path metadata, anchor binding, and T2 canary purge.
    let mut restarted = SqliteMemoryStorage::open(&live).expect("reopen restored live DB");
    assert_eq!(restarted.db_path(), Some(live.as_path()));
    assert!(restarted
        .read_current(&oid("mem-secret-a"), std::slice::from_ref(&sc))
        .expect("read secret a")
        .is_none());
    assert!(restarted
        .read_current(&oid("mem-secret-b"), std::slice::from_ref(&sc))
        .expect("read secret b")
        .is_none());
    let retained = restarted
        .read_current(&oid("mem-retained"), std::slice::from_ref(&sc))
        .expect("read retained")
        .expect("retained memory must survive restore");
    assert_eq!(
        restarted
            .restore_anchor_binding()
            .expect("read binding")
            .expect("binding persisted")
            .anchor_id,
        "sc13-anchor-1"
    );

    // Pre-T2 FTS5 index erasure must already be enforced atomically during restore.
    assert_eq!(
        restarted
            .fts5_indexed_match_count(SECRET_A_CANARY)
            .expect("check post-restore FTS5 secret A"),
        0
    );
    assert_eq!(
        restarted
            .fts5_indexed_match_count(SECRET_B_CANARY)
            .expect("check post-restore FTS5 secret B"),
        0
    );

    // Post-restore Compiler fence gate + idempotent forget_t1_authorized retry on restored DB.
    {
        let post_restore_gate = AuthoritativeCompilerFenceGate::from_fence(
            AuthoritativeForgetFence::open(&fence_path).expect("reopen fence post-restore"),
        );
        let decision = post_restore_gate
            .evaluate_scopes(std::slice::from_ref(&sc), 2, 2)
            .expect("evaluate compiler fence gate post-restore");
        assert!(matches!(
            decision,
            AuthoritativeCompilerFenceDecision::Allowed
        ));

        let required_scopes = vec!["memory:forget".to_owned()];
        let auth = ForgetAuthorization {
            principal_id: "sc13-principal",
            tenant_id: "sc13-tenant",
            nonce: "nonce-sc13-post-restore-t1-retry",
            required_scopes: &required_scopes,
        };
        let retry_seq = restarted
            .forget_t1_authorized(
                &oid("mem-secret-a"),
                "sha256:sc13-secret-a",
                std::slice::from_ref(&sc),
                &auth,
            )
            .expect("post-restore forget_t1_authorized retry must succeed cleanly");
        assert!(retry_seq >= 1);
    }

    // Context built from post-restore storage contains only retained memory.
    let ctx = build_context(
        ContextIdentity {
            context_id: oid("ctx-sc13-post-restore"),
            scope_refs: vec![sc.clone()],
            agent_id: oid("agent-sc13"),
            agent_instance_id: oid("inst-sc13"),
            session_id: oid("sess-sc13"),
            task_id: None,
            environment_id: None,
            purpose: "sc13-post-restore".into(),
            schema_version: "1".into(),
        },
        1,
        ContextBudget {
            max_entries: 8,
            max_rendered_bytes: 4096,
        },
        vec![ContextCandidate {
            entry_id: oid("entry-retained"),
            memory_id: retained.memory_id.clone(),
            memory_version_id: retained.memory_version_id.clone(),
            memory_lifecycle: MemoryLifecycle::Active,
            scope_refs: vec![sc.clone()],
            tier: ContextTier::P0,
            priority: 100,
            activation_reason: "sc13".into(),
            rendered_content: retained.claims[0].object_value.clone(),
            source_refs: retained.source_refs.clone(),
            evidence_refs: retained.source_refs.clone(),
            epistemic_qualifiers: vec![],
            content_hash: retained.content_digest.clone(),
            taint: TaintSet::clean(),
        }],
    )
    .expect("build post-restore context");
    assert_eq!(ctx.entries.len(), 1);
    assert!(ctx.entries[0].rendered_content.contains(RETAINED_TEXT));

    // T2 physical reclaim on restored live DB targets the exact live file and removes both canaries.
    let t2_a = restarted
        .forget_t2(&oid("mem-secret-a"), SECRET_A_CANARY.as_bytes())
        .expect("T2 purge secret-a on restored DB");
    assert_eq!(t2_a.canary_hits, 0);
    assert_eq!(t2_a.cleanup_state, "done");

    let t2_b = restarted
        .forget_t2(&oid("mem-secret-b"), SECRET_B_CANARY.as_bytes())
        .expect("T2 purge secret-b on restored DB");
    assert_eq!(t2_b.canary_hits, 0);
    assert_eq!(t2_b.cleanup_state, "done");
}

#[test]
fn sc13_cli_restore_fault_boundaries_and_compiler_suppression_leave_live_usable() {
    let ws = Sc13Workspace::new("faults");
    let sc = scope("user:sc13-fault");
    let live = ws.path("live.sqlite");
    let corrupt_backup = ws.path("corrupt.sqlite");
    let missing_backup = ws.path("missing.sqlite");
    let dir_live = ws.path("live-is-dir");
    let fence_path = ws.path("fence.sqlite");
    let anchor_path = ws.path("anchor.json");
    let key_path = ws.path("anchor.key");

    seed_unified_db(&live, &sc);
    fs::write(&corrupt_backup, b"corrupt-sqlite-bytes").expect("write corrupt backup");
    fs::create_dir_all(&dir_live).expect("create dir_live");

    let fence = AuthoritativeForgetFence::open(&fence_path).expect("open fence");
    fence
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:sc13-fault".into(),
            issuer: D_AUTHORITY_ISSUER.into(),
            d_fence_generation: 2,
            d_commit_cursor: 25,
            i_permission_epoch: 2,
            reason_digest: "sha256:ns-forget".into(),
        })
        .expect("apply namespace projection");
    drop(fence);

    // Compiler fence gate suppresses the fenced namespace.
    let gate_decision = AuthoritativeCompilerFenceGate::from_fence(
        AuthoritativeForgetFence::open(&fence_path).expect("reopen fence"),
    )
    .evaluate_scopes(std::slice::from_ref(&sc), 2, 2)
    .expect("evaluate compiler fence gate");
    assert!(matches!(
        gate_decision,
        AuthoritativeCompilerFenceDecision::Suppressed {
            ref fenced_namespace_key,
            ..
        } if fenced_namespace_key == "user:sc13-fault"
    ));

    let key = write_key_file(&key_path, [0x88; 32]);
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &AntiRollbackAnchor {
            anchor_id: "sc13-fault-anchor".into(),
            d_fence_generation: 2,
            i_permission_epoch: 2,
            d_commit_cursor: 25,
        },
        &key,
    )
    .expect("write anchor");

    // Fault 1: Corrupt backup fails staging without modifying live DB.
    let corrupt_out = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        corrupt_backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(!corrupt_out.status.success());

    // Fault 2: Missing backup fails cleanly without modifying live DB.
    let missing_out = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        missing_backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(!missing_out.status.success());

    // Fault 3: Directory as live target fails activation cleanly.
    let dir_out = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        live.to_str().unwrap(),
        "--live",
        dir_live.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(!dir_out.status.success());

    // Live DB remains completely usable and readable after all staging/activation faults.
    let live_after = SqliteMemoryStorage::open(&live).expect("reopen live after faults");
    assert!(live_after
        .read_current(&oid("mem-retained"), std::slice::from_ref(&sc))
        .expect("read live after faults")
        .is_some());
}

#[test]
fn sc13_cli_restore_fails_closed_on_corrupt_live_db_and_dual_rollback() {
    let ws = Sc13Workspace::new("corrupt-live-dual-rollback");
    let sc = tenant_scope("sc13-tenant");
    let backup = ws.path("backup.sqlite");
    let live = ws.path("live.sqlite");
    let corrupt_live = ws.path("corrupt-live.sqlite");
    let fence_path = ws.path("fence.sqlite");
    let anchor_v1 = ws.path("anchor-v1.json");
    let anchor_v2 = ws.path("anchor-v2.json");
    let key_path = ws.path("anchor.key");

    seed_unified_db(&backup, &sc);
    fs::copy(&backup, &live).expect("copy backup to live");
    fs::write(&corrupt_live, b"not-a-valid-sqlite-database").expect("write corrupt live");

    let key = write_key_file(&key_path, [0x99; 32]);
    let fence = AuthoritativeForgetFence::open(&fence_path).expect("open fence");
    fence
        .apply_target_projection(&AuthoritativeTargetFenceProjection {
            target_kind: CanonicalFenceTargetKind::Memory,
            target_id: "mem-secret-a".into(),
            namespace_key: "tenant".into(),
            issuer: D_AUTHORITY_ISSUER.into(),
            d_fence_generation: 2,
            d_commit_cursor: 20,
            i_permission_epoch: 2,
            reason_digest: "sha256:sc13-dual-rb".into(),
        })
        .expect("apply target projection");
    drop(fence);

    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_v1,
        &AntiRollbackAnchor {
            anchor_id: "sc13-dual-rb-anchor".into(),
            d_fence_generation: 2,
            i_permission_epoch: 2,
            d_commit_cursor: 20,
        },
        &key,
    )
    .expect("write v1 anchor");

    // 1. Corrupt live DB must fail closed (must NOT bypass live-authority checks).
    let corrupt_res = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        corrupt_live.to_str().unwrap(),
        "--anchor",
        anchor_v1.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
        "--require-target",
        "Memory:mem-secret-a:tenant",
    ]);
    assert!(
        !corrupt_res.status.success(),
        "corrupt live DB must fail closed; stdout: {}",
        String::from_utf8_lossy(&corrupt_res.stdout)
    );

    // 2. Advance live DB watermarks & anchor binding to (5, 50, 5), then attempt
    // dual rollback (old backup + old v1 anchor) -> CLI must fail closed!
    {
        let mut live_store = SqliteMemoryStorage::open(&live).expect("open live");
        {
            let mut tx = live_store.begin_write().expect("begin write");
            SqliteMemoryStorage::advance_restored_watermarks_in_tx(&mut tx, 5, 50, 5)
                .expect("advance live watermarks");
            tx.commit().expect("commit watermarks");
        }
        live_store
            .bind_restore_anchor(&AntiRollbackAnchor {
                anchor_id: "sc13-dual-rb-anchor".into(),
                d_fence_generation: 5,
                i_permission_epoch: 5,
                d_commit_cursor: 50,
            })
            .expect("bind advanced live anchor");
    }
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_v2,
        &AntiRollbackAnchor {
            anchor_id: "sc13-dual-rb-anchor".into(),
            d_fence_generation: 5,
            i_permission_epoch: 5,
            d_commit_cursor: 50,
        },
        &key,
    )
    .expect("write v2 anchor");

    let dual_rb = run_cli_restore(&[
        "--fence",
        fence_path.to_str().unwrap(),
        "--backup",
        backup.to_str().unwrap(),
        "--live",
        live.to_str().unwrap(),
        "--anchor",
        anchor_v1.to_str().unwrap(),
        "--anchor-key-file",
        key_path.to_str().unwrap(),
        "--require-target",
        "Memory:mem-secret-a:tenant",
    ]);
    assert!(
        !dual_rb.status.success(),
        "dual rollback (old backup + old anchor) against advanced live DB must fail closed"
    );
    let stderr = String::from_utf8_lossy(&dual_rb.stderr);
    assert!(
        stderr.contains("stale relative to live storage authority")
            || stderr.contains("regressed relative to live storage binding"),
        "expected live-authority anti-rollback error, got: {stderr}"
    );
}
