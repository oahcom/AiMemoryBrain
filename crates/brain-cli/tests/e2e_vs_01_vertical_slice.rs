use agent_integration::{
    ApplyOutcome, ContextDeliveryAdapter, DeliveryPayload, InMemoryContextDeliveryAdapter,
};
use memory_context::{
    build_context, content_hash_for, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_event_store::{EventClassification, EventEnvelope};
use memory_event_store_sqlite::{
    authoritative_fence::{
        AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
        AuthorityRestoreGate, D_AUTHORITY_ISSUER,
    },
    PayloadEventStoreExt, SqliteEventStore,
};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

fn temp_path(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    std::env::temp_dir().join(format!("{name}-{}-{nonce}.sqlite", std::process::id()))
}

fn opaque(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque id")
}

fn scope(namespace_key: &str) -> ScopeRef {
    ScopeRef {
        scope_id: opaque(namespace_key),
        scope_kind: ScopeKind::User,
        namespace_key: namespace_key.to_owned(),
    }
}

fn commit_memory(
    storage: &mut SqliteMemoryStorage,
    memory_id: &str,
    namespace_key: &str,
    text: &str,
) {
    let scope_ref = scope(namespace_key);
    let memory_id = opaque(memory_id);
    let now = "2026-11-30T00:00:00Z".to_owned();
    let source_ref = opaque(&format!("src-{}", memory_id.as_str()));
    let claim = Claim {
        claim_id: opaque(&format!("claim-{}", memory_id.as_str())),
        subject_ref: memory_id.clone(),
        predicate: "contains".to_owned(),
        object_value: text.to_owned(),
        polarity: "positive".into(),
        epistemic_status: EpistemicStatus::Reported,
        confidence: Some("high".into()),
        temporal_ref: None,
        asserted_at: now.clone(),
        scope_refs: vec![scope_ref.clone()],
        qualifiers: vec![],
        evidence_refs: vec![source_ref.clone()],
    };
    let content_digest = format!("sha256:{:x}", Sha256::digest(text.as_bytes()));
    let version = MemoryVersion {
        memory_version_id: opaque(&format!("version-{}", memory_id.as_str())),
        memory_id: memory_id.clone(),
        version_number: 1,
        parent_version_id: None,
        created_at: now.clone(),
        author_kind: "user".to_owned(),
        change_reason: "initial".to_owned(),
        claims: vec![claim],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![source_ref],
        provenance_refs: vec![],
        content_digest: content_digest.clone(),
        schema_version: "1".into(),
    };
    let memory = Memory::from_parts_unchecked(
        memory_id.clone(),
        "fact".to_owned(),
        vec![scope_ref.clone()],
        None,
        MemoryLifecycle::Active,
        "standard".to_owned(),
        "normal".to_owned(),
        now.clone(),
        now,
    );
    let request = CommitRequest {
        memory_id,
        expected_current_version: None,
        new_version: version,
        idempotency_key: format!("commit-{text}"),
        request_digest: content_digest,
    };
    storage
        .create_memory(memory, std::slice::from_ref(&scope_ref))
        .expect("create memory");
    storage
        .commit_version(request, &[scope_ref])
        .expect("commit memory");
}

#[test]
fn e2e_vs_01_canonical_context_delivery_and_authoritative_forget_suppression() {
    let path = temp_path("vs01-canonical");
    let secret_scope = scope("user:alice");
    let public_scope = scope("user:bob");
    let mut storage = SqliteMemoryStorage::open(&path).expect("open storage");

    commit_memory(&mut storage, "m-secret", "user:alice", "secret material");
    commit_memory(&mut storage, "m-public", "user:bob", "public material");

    let secret_id = opaque("m-secret");
    let version_id = opaque("version-m-secret");
    let rendered = "secret material".to_owned();
    let source_ref = opaque("src-m-secret");
    let candidate = ContextCandidate {
        entry_id: opaque("entry-secret"),
        memory_id: secret_id.clone(),
        memory_version_id: version_id.clone(),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![secret_scope.clone()],
        tier: ContextTier::P0,
        priority: 0,
        activation_reason: "relevant".to_owned(),
        content_hash: content_hash_for(&rendered),
        rendered_content: rendered,
        source_refs: vec![source_ref.clone()],
        evidence_refs: vec![source_ref],
        epistemic_qualifiers: vec![],
        taint: memory_domain::TaintSet::clean(),
    };
    let identity = ContextIdentity {
        context_id: opaque("context-vs-01"),
        scope_refs: vec![secret_scope.clone()],
        agent_id: opaque("agent-vs-01"),
        agent_instance_id: opaque("instance-vs-01"),
        session_id: opaque("session-vs-01"),
        task_id: None,
        environment_id: None,
        purpose: "e2e vertical slice".to_owned(),
        schema_version: "1".into(),
    };
    let snapshot = build_context(
        identity,
        1,
        ContextBudget {
            max_entries: 16,
            max_rendered_bytes: 65_536,
        },
        vec![candidate],
    )
    .expect("build context snapshot");
    let mut adapter = InMemoryContextDeliveryAdapter::default();
    assert_eq!(
        adapter
            .apply(
                "session-vs-01",
                DeliveryPayload::from_snapshot(&snapshot).expect("payload"),
            )
            .expect("deliver snapshot"),
        ApplyOutcome::MaterializedLocally
    );
    assert_eq!(
        adapter
            .applied_snapshot("session-vs-01")
            .expect("applied payload")
            .content()
            .as_bytes(),
        snapshot.serialize().expect("serialize snapshot").as_bytes(),
        "delivered content must equal the source snapshot serialization"
    );

    {
        let auth_conn = rusqlite::Connection::open(&path).expect("open auth conn");
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_transport_identities (principal_id, tenant_id, principal_class, status, created_at, revoked_at) VALUES ('vs01-principal', 'vs01-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch) VALUES ('vs01-principal', 'vs01-tenant', 'memory', 1)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants (principal_id, tenant_id, grant_domain, scope_id, epoch, status) VALUES ('vs01-principal', 'vs01-tenant', 'memory', 'memory:forget', 1, 'active')",
            [],
        ).unwrap();
    }
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{}", secret_id.as_str()),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "vs01-principal",
        tenant_id: "vs01-tenant",
        nonce: "nonce-vs01-ctx",
        required_scopes: &required,
    };
    storage
        .forget_t1_authorized(
            &secret_id,
            "sha256:forget-secret",
            std::slice::from_ref(&secret_scope),
            &auth,
        )
        .expect("forget secret memory");

    assert!(storage
        .read_current(&secret_id, std::slice::from_ref(&secret_scope))
        .expect("read secret current")
        .is_none());
    assert!(storage
        .read_memory(&secret_id, std::slice::from_ref(&secret_scope))
        .expect("read secret memory")
        .is_none());
    assert!(storage
        .read_version(&secret_id, &version_id, std::slice::from_ref(&secret_scope))
        .expect("read secret version")
        .is_none());
    assert!(storage
        .list_changes(None, std::slice::from_ref(&secret_scope), 100)
        .expect("list secret changes")
        .records
        .is_empty());

    let public_id = opaque("m-public");
    assert!(storage
        .read_current(&public_id, std::slice::from_ref(&public_scope))
        .expect("read public current")
        .is_some());

    drop(storage);
    let _ = fs::remove_file(path);
}

fn event_envelope(namespace: &str, id: &str, payload: &[u8]) -> EventEnvelope {
    EventEnvelope {
        event_kind: "memory.created".to_owned(),
        source_type: "memory".to_owned(),
        source_id: opaque(id),
        producer_actor_ref: opaque("actor-e2e"),
        scope_refs: vec![scope(namespace)],
        event_time: None,
        payload_ref: format!("payload:{id}"),
        payload_digest: format!("sha256:{:x}", Sha256::digest(payload)),
        classification: EventClassification::Observed,
        idempotency_key: format!("event-{id}"),
        retention_class: "standard".to_owned(),
        correlation_id: opaque(&format!("correlation-{id}")),
    }
}

#[test]
fn e2e_vs_01_event_store_backup_restore_enforces_authoritative_anti_resurrection() {
    let live = temp_path("vs01-live");
    let backup = temp_path("vs01-backup");
    let fence_path = temp_path("vs01-fence");
    let alice = scope("user:alice");
    let bob = scope("user:bob");

    let mut store = SqliteEventStore::open(&live).expect("open live event store");
    let alice_payload = br#"{"memory":"alice-secret"}"#;
    let bob_payload = br#"{"memory":"bob-public"}"#;
    store
        .accept_with_payload(
            event_envelope("user:alice", "event-alice", alice_payload),
            alice_payload,
            std::slice::from_ref(&alice),
        )
        .expect("append alice event");
    store
        .accept_with_payload(
            event_envelope("user:bob", "event-bob", bob_payload),
            bob_payload,
            std::slice::from_ref(&bob),
        )
        .expect("append bob event");
    drop(store);

    fs::copy(&live, &backup).expect("copy checkpointed live database");

    let fence_store =
        AuthoritativeForgetFence::open(&fence_path).expect("open authoritative fence store");
    fence_store
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:alice".to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 5,
            d_commit_cursor: 100,
            i_permission_epoch: 3,
            reason_digest: "sha256:forget-alice".to_owned(),
        })
        .expect("apply authoritative projection");

    let stale_gate = AuthorityRestoreGate {
        required_targets: Vec::new(),
        required_projections: vec![AuthoritativeFenceProjection {
            namespace_key: "user:alice".to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 6,
            d_commit_cursor: 100,
            i_permission_epoch: 3,
            reason_digest: "sha256:forget-alice".to_owned(),
        }],
    };
    assert!(matches!(
        fence_store.restore_backup_with_gate(&backup, &live, &stale_gate),
        Err(AuthoritativeFenceError::StaleProjection(_))
    ));

    let valid_gate = AuthorityRestoreGate {
        required_targets: Vec::new(),
        required_projections: vec![AuthoritativeFenceProjection {
            namespace_key: "user:alice".to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 5,
            d_commit_cursor: 100,
            i_permission_epoch: 3,
            reason_digest: "sha256:forget-alice".to_owned(),
        }],
    };
    assert_eq!(
        fence_store
            .restore_backup_with_gate(&backup, &live, &valid_gate)
            .expect("restore with authoritative gate"),
        1
    );

    let restored = SqliteEventStore::open(&live).expect("reopen restored event store");
    let events = restored
        .read_after(0, 100, &[alice.clone(), bob.clone()])
        .expect("read restored events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].envelope.scope_refs[0].namespace_key, "user:bob");

    drop(restored);
    drop(fence_store);
    for path in [&live, &backup, &fence_path] {
        let _ = fs::remove_file(path);
    }
}

#[test]
fn e2e_vs_01_cli_forget_authoritative_is_reachable_and_fails_closed_on_regression() {
    let store_path = temp_path("cli-authoritative-forget-store");
    let secret_scope_path = temp_path("cli-authoritative-forget-secret-scope.json");

    let secret_scope = scope("user:alice");

    let secret_scope_bytes =
        serde_json::to_vec(&vec![secret_scope.clone()]).expect("serialize secret scope");

    fs::write(&secret_scope_path, secret_scope_bytes).expect("write secret scope file");

    {
        let mut storage = SqliteMemoryStorage::open(&store_path).expect("open seed store");

        commit_memory(&mut storage, "m-secret", "user:alice", "secret material");
    }

    // Stale/regression input must be rejected at the process boundary.
    // No operator-supplied D values may reach storage.
    let output = Command::new(env!("CARGO_BIN_EXE_brain"))
        .args([
            "forget-authoritative",
            "--store",
            store_path.to_str().expect("store path"),
            "--scope",
            secret_scope_path.to_str().expect("secret scope path"),
            "--forget",
            "m-secret",
            "--d-fence-generation",
            "4",
            "--d-commit-cursor",
            "101",
            "--i-permission-epoch",
            "3",
            "--forget-reason",
            "sha256:cli-auth-forget",
        ])
        .output()
        .expect("invoke authoritative forget CLI");

    assert!(
        !output.status.success(),
        "operator-supplied D authority values must be rejected"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stderr.contains("U-05 §3.1"),
        "rejection must identify U-05 §3.1; stderr: {stderr}"
    );

    assert!(
        stderr.contains("D signing channel"),
        "rejection must explain that a D signing channel is required; stderr: {stderr}"
    );

    {
        let storage = SqliteMemoryStorage::open(&store_path)
            .expect("reopen store after rejected authoritative forget");

        assert!(
            storage
                .read_current(&opaque("m-secret"), std::slice::from_ref(&secret_scope),)
                .expect("read secret memory after rejected authoritative forget")
                .is_some(),
            "rejected authoritative forget must leave the target Memory readable"
        );
    }

    fs::remove_file(&secret_scope_path).expect("remove secret scope file");
    fs::remove_file(&store_path).expect("remove SQLite store");

    let wal_path = PathBuf::from(format!("{}-wal", store_path.display()));
    let shm_path = PathBuf::from(format!("{}-shm", store_path.display()));

    let _ = fs::remove_file(wal_path);
    let _ = fs::remove_file(shm_path);
}

#[test]
fn e2e_vs_01_cli_restore_authoritative_enforces_gate_and_anti_resurrection() {
    let live = temp_path("cli-restore-live");
    let backup = temp_path("cli-restore-backup");
    let fence_path = temp_path("cli-restore-fence");

    let alice = scope("user:alice");
    let bob = scope("user:bob");
    let alice_payload = br#"{"memory":"alice-cli"}"#;
    let bob_payload = br#"{"memory":"bob-cli"}"#;

    let mut store = SqliteEventStore::open(&live).expect("open live store");
    store
        .accept_with_payload(
            event_envelope("user:alice", "cli-alice", alice_payload),
            alice_payload,
            std::slice::from_ref(&alice),
        )
        .expect("seed alice");
    store
        .accept_with_payload(
            event_envelope("user:bob", "cli-bob", bob_payload),
            bob_payload,
            std::slice::from_ref(&bob),
        )
        .expect("seed bob");
    drop(store);

    std::fs::copy(&live, &backup).expect("copy backup");

    let fence = AuthoritativeForgetFence::open(&fence_path).expect("open authoritative fence");
    fence
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:alice".to_owned(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 5,
            d_commit_cursor: 100,
            i_permission_epoch: 3,
            reason_digest: "sha256:cli-restore-forget".to_owned(),
        })
        .expect("apply forget projection");
    drop(fence);

    let anchor_path = temp_path("vs01-cli-anchor");
    let key_path = temp_path("vs01-cli-anchor-key");
    let key_bytes = [0x5Au8; 32];
    let key_hex: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(&key_path, &key_hex).expect("write anchor key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 anchor key");
    }
    let anchor_key =
        memory_storage_sqlite::AnchorAuthKey::new(key_bytes).expect("valid anchor key");
    SqliteMemoryStorage::write_authenticated_anti_rollback_anchor(
        &anchor_path,
        &memory_storage_sqlite::AntiRollbackAnchor {
            anchor_id: "vs01-cli-anchor-1".to_owned(),
            d_fence_generation: 5,
            i_permission_epoch: 3,
            d_commit_cursor: 100,
        },
        &anchor_key,
    )
    .expect("write authenticated anchor");

    let accepted = Command::new(env!("CARGO_BIN_EXE_brain"))
        .args([
            "restore-authoritative",
            "--fence",
            fence_path.to_str().expect("fence path"),
            "--backup",
            backup.to_str().expect("backup path"),
            "--live",
            live.to_str().expect("live path"),
            "--anchor",
            anchor_path.to_str().expect("anchor path"),
            "--anchor-key-file",
            key_path.to_str().expect("anchor key path"),
        ])
        .output()
        .expect("run authorized restore");

    assert!(
        accepted.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(String::from_utf8_lossy(&accepted.stdout)
        .contains("authoritative restore applied: purged=1"));

    let restored = SqliteEventStore::open(&live).expect("reopen live store");
    let events = restored
        .read_after(0, 100, &[alice, bob])
        .expect("read restored events");

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].envelope.scope_refs[0].namespace_key, "user:bob");

    drop(restored);

    for path in [&live, &backup, &fence_path, &anchor_path, &key_path] {
        let _ = std::fs::remove_file(path);
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(sidecar));
        }
    }
}
