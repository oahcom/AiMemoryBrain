use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_event_store_sqlite::authoritative_fence::{
    AuthoritativeFenceError, AuthoritativeFenceProjection, AuthoritativeForgetFence,
    AuthorityRestoreGate, D_AUTHORITY_ISSUER,
};
use memory_storage::{CommitRequest, MemoryStorage, StorageError};
use memory_storage_sqlite::{CanonicalFenceTargetKind, SqliteMemoryStorage};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("brain-f-tc-{name}-{}.sqlite", std::process::id()))
}

fn opaque(value: &str) -> OpaqueId {
    OpaqueId::new(value.to_string()).expect("valid opaque ID")
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: opaque(value),
        scope_kind: ScopeKind::User,
        namespace_key: value.to_string(),
    }
}

fn digest(value: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(value.as_bytes()))
}

fn cleanup(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = fs::remove_file(path.with_extension("sqlite-shm"));
}

fn memory(memory_id: &OpaqueId, s: &ScopeRef) -> Memory {
    let now = "2026-11-30T00:00:00Z".to_string();
    Memory {
        memory_id: memory_id.clone(),
        memory_kind: "fact".into(),
        scope_refs: vec![s.clone()],
        current_version_id: None,
        lifecycle_state: MemoryLifecycle::Active,
        retention_class: "standard".into(),
        sensitivity: "normal".into(),
        created_at: now.clone(),
        updated_at: now,
    }
}

fn version(
    memory_id: &OpaqueId,
    version_id: &OpaqueId,
    version_number: u64,
    parent_version_id: Option<OpaqueId>,
    s: &ScopeRef,
    text: &str,
) -> MemoryVersion {
    let now = "2026-11-30T00:00:00Z".to_string();
    let claim_id = opaque(&format!("claim-{}", version_id.as_str()));
    let src = opaque(&format!("source-{}", version_id.as_str()));
    let d = digest(text);

    MemoryVersion {
        memory_version_id: version_id.clone(),
        memory_id: memory_id.clone(),
        version_number,
        parent_version_id,
        created_at: now.clone(),
        author_kind: "user".into(),
        change_reason: "test".into(),
        claims: vec![Claim {
            claim_id,
            subject_ref: memory_id.clone(),
            predicate: "p".into(),
            object_value: text.into(),
            polarity: "positive".into(),
            epistemic_status: EpistemicStatus::Reported,
            confidence: Some("high".into()),
            temporal_ref: None,
            asserted_at: now.clone(),
            scope_refs: vec![s.clone()],
            qualifiers: vec![],
            evidence_refs: vec![src.clone()],
        }],
        entity_refs: vec![],
        relation_refs: vec![],
        source_refs: vec![src],
        provenance_refs: vec![],
        content_digest: d.clone(),
        schema_version: "1".into(),
    }
}

fn commit_memory(
    storage: &mut SqliteMemoryStorage,
    memory_id: &OpaqueId,
    s: &ScopeRef,
    version_id: &OpaqueId,
    version_number: u64,
    parent: Option<OpaqueId>,
    text: &str,
) {
    let m = memory(memory_id, s);
    let v = version(
        memory_id,
        version_id,
        version_number,
        parent.clone(),
        s,
        text,
    );
    let d = digest(text);

    if version_number == 1 {
        storage
            .create_memory(m, std::slice::from_ref(s))
            .expect("create memory");
    }

    let req = CommitRequest {
        memory_id: memory_id.clone(),
        expected_current_version: parent,
        new_version: v,
        idempotency_key: format!("idem-{}", version_id.as_str()),
        request_digest: d,
    };

    storage
        .commit_version(req, std::slice::from_ref(s))
        .expect("commit version");
}

#[test]
fn f_tc_04_version_level_authoritative_forget_isolates_sibling_version() {
    let path = temp_path("version-isolation");
    let s = scope("user:carol");
    let memory_id = opaque("m-ver");
    let v1 = opaque("v-ver-1");
    let v2 = opaque("v-ver-2");

    let mut storage = SqliteMemoryStorage::open(&path).expect("open store");

    commit_memory(&mut storage, &memory_id, &s, &v1, 1, None, "version one");
    commit_memory(
        &mut storage,
        &memory_id,
        &s,
        &v2,
        2,
        Some(v1.clone()),
        "version two",
    );

    let auth_conn = rusqlite::Connection::open(&path).expect("open auth conn");
    memory_storage_sqlite::authority::DAuthorityPort::advance_fence_for_target(
        &memory_storage_sqlite::authority::SqliteDAuthority,
        &auth_conn,
        &memory_storage_sqlite::authority::AdvanceFenceRequest {
            target_kind: CanonicalFenceTargetKind::Version,
            target_id: v1.clone(),
            memory_id: memory_id.clone(),
            reason_digest: digest("forget-v1"),
        },
    )
    .expect("forget v1");

    assert!(storage
        .read_version(&memory_id, &v1, std::slice::from_ref(&s))
        .expect("read v1")
        .is_none());

    assert!(storage
        .read_version(&memory_id, &v2, std::slice::from_ref(&s))
        .expect("read v2")
        .is_some());

    assert!(storage
        .read_current(&memory_id, std::slice::from_ref(&s))
        .expect("read current")
        .is_some());

    drop(storage);
    cleanup(&path);
}

#[test]
fn f_tc_05_post_forget_commit_against_forgotten_memory_fails_closed() {
    let path = temp_path("post-forget");
    let s = scope("user:carol");
    let memory_id = opaque("m-lock");
    let v1 = opaque("v-lock-1");
    let v2 = opaque("v-lock-2");

    let mut storage = SqliteMemoryStorage::open(&path).expect("open store");

    commit_memory(&mut storage, &memory_id, &s, &v1, 1, None, "version one");

    {
        let auth_conn = rusqlite::Connection::open(&path).expect("open auth conn");
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_transport_identities (principal_id, tenant_id, principal_class, status, created_at, revoked_at) VALUES ('ftc-principal', 'ftc-tenant', 'service', 'active', '2026-12-03T00:00:00Z', NULL)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR REPLACE INTO memory_authorization_epochs (principal_id, tenant_id, grant_domain, epoch) VALUES ('ftc-principal', 'ftc-tenant', 'memory', 1)",
            [],
        ).unwrap();
        auth_conn.execute(
            "INSERT OR IGNORE INTO memory_authorization_grants (principal_id, tenant_id, grant_domain, scope_id, epoch, status) VALUES ('ftc-principal', 'ftc-tenant', 'memory', 'memory:forget', 1, 'active')",
            [],
        ).unwrap();
    }
    let required = vec![
        "memory:forget".to_owned(),
        format!("memory:forget:{}", memory_id.as_str()),
    ];
    let auth = memory_storage_sqlite::forget::ForgetAuthorization {
        principal_id: "ftc-principal",
        tenant_id: "ftc-tenant",
        nonce: "nonce-ftc-05",
        required_scopes: &required,
    };
    storage
        .forget_t1_authorized(
            &memory_id,
            &digest("lock-memory"),
            std::slice::from_ref(&s),
            &auth,
        )
        .expect("forget memory");

    let v = version(&memory_id, &v2, 2, Some(v1.clone()), &s, "version two");
    let req = CommitRequest {
        memory_id: memory_id.clone(),
        expected_current_version: Some(v1),
        new_version: v,
        idempotency_key: "idem-lock-v2".to_string(),
        request_digest: digest("version two"),
    };

    assert!(matches!(
        storage.commit_version(req, std::slice::from_ref(&s)),
        Err(StorageError::Forgotten)
    ));

    drop(storage);
    cleanup(&path);
}

#[test]
fn f_tc_06_multi_scope_authoritative_restore_enforces_watermarks_and_no_resurrection() {
    let fence_path = temp_path("authority-fence");
    let backup = temp_path("authority-backup");
    let live = temp_path("authority-live");

    fs::write(&backup, b"backup").expect("write backup");
    fs::write(&live, b"live").expect("write live");

    let authority = AuthoritativeForgetFence::open(&fence_path).expect("open authority fence");

    authority
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:alice".into(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 2,
            d_commit_cursor: 20,
            i_permission_epoch: 2,
            reason_digest: digest("alice"),
        })
        .expect("apply alice projection");

    authority
        .apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:dave".into(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 4,
            d_commit_cursor: 40,
            i_permission_epoch: 3,
            reason_digest: digest("dave"),
        })
        .expect("apply dave projection");

    assert!(matches!(
        authority.apply_projection(&AuthoritativeFenceProjection {
            namespace_key: "user:dave".into(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 3,
            d_commit_cursor: 41,
            i_permission_epoch: 3,
            reason_digest: digest("regression"),
        }),
        Err(AuthoritativeFenceError::AuthorityRegression(_))
    ));

    let gate = AuthorityRestoreGate {
        required_targets: Vec::new(),
        required_projections: vec![AuthoritativeFenceProjection {
            namespace_key: "user:alice".into(),
            issuer: D_AUTHORITY_ISSUER.to_owned(),
            d_fence_generation: 5,
            d_commit_cursor: 100,
            i_permission_epoch: 3,
            reason_digest: digest("alice"),
        }],
    };

    assert!(matches!(
        authority.restore_backup_with_gate(&backup, &live, &gate),
        Err(AuthoritativeFenceError::StaleProjection(_))
    ));

    drop(authority);
    cleanup(&fence_path);
    let _ = fs::remove_file(backup);
    let _ = fs::remove_file(live);
}
