use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use memory_authorization::forget_fence::FenceOperation;
use memory_authorization::{
    issue_for_test, AuthorizationEvidence, AuthorizationOperation, PermissionEpoch,
};
use memory_authorization::{
    EpochError, InvalidationEvent, InvalidationSeq, PermissionEpochRegistry, PolicyDomain,
};
use memory_domain::{IssuerId, OpaqueId, ScopeKind, ScopeRef};
use memory_runtime::{
    issue_commit_for_test, issue_fence_for_test, EvidenceVerificationError, VerifiedReadAuthority,
};
use memory_storage_sqlite::{identity_authority::AuthorityLookupError, SqliteMemoryStorage};
use rusqlite::params;

fn database_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after UNIX epoch")
        .as_nanos();

    std::env::temp_dir().join(format!(
        "rt06-{label}-{}-{nonce}.sqlite",
        std::process::id()
    ))
}

fn cleanup_database(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new("scope-1").expect("valid scope ID"),
        scope_kind: ScopeKind::User,
        namespace_key: "user".to_owned(),
    }
}

fn evidence(epoch: u64) -> AuthorizationEvidence {
    issue_for_test(
        "principal-1",
        "tenant-1",
        vec![scope()],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(epoch),
    )
    .expect("test evidence must be minted by the test issuer")
}

fn seed_persisted_authority(path: &PathBuf) {
    drop(SqliteMemoryStorage::open(path).expect("storage schema initialization"));

    let connection = rusqlite::Connection::open(path).expect("open fixture database");

    connection
        .execute(
            "
            INSERT INTO memory_transport_identities (
                principal_id, tenant_id, principal_class, status,
                created_at, revoked_at
            ) VALUES (?1, ?2, 'service', 'active', '2026-12-03T00:00:00Z', NULL)
            ",
            params!["principal-1", "tenant-1"],
        )
        .expect("insert identity");

    connection
        .execute(
            "
            INSERT INTO memory_authorization_epochs (
                principal_id, tenant_id, grant_domain, epoch
            ) VALUES (?1, ?2, 'memory', 7)
            ",
            params!["principal-1", "tenant-1"],
        )
        .expect("insert initial epoch");

    connection
        .execute(
            "
            INSERT INTO memory_authorization_grants (
                principal_id, tenant_id, grant_domain, scope_id, epoch, status
            ) VALUES (?1, ?2, 'memory', ?3, 7, 'active')
            ",
            params!["principal-1", "tenant-1", "scope-1"],
        )
        .expect("insert initial grant");
}

#[test]
fn permission_epoch_is_persisted_across_storage_reopen() {
    let path = database_path("persistence");
    seed_persisted_authority(&path);

    let storage = SqliteMemoryStorage::open(&path).expect("open storage");
    assert_eq!(
        storage
            .read_authorization_snapshot("principal-1", "tenant-1")
            .unwrap()
            .epoch,
        7
    );

    assert_eq!(
        storage
            .advance_authorization_epoch("principal-1", "tenant-1")
            .unwrap(),
        8
    );
    drop(storage);

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen storage");
    let snapshot = reopened
        .read_authorization_snapshot("principal-1", "tenant-1")
        .expect("persisted authority must remain readable");

    assert_eq!(snapshot.epoch, 8);
    assert_eq!(snapshot.scopes.len(), 1);
    assert_eq!(snapshot.scopes[0].scope_id, "scope-1");

    cleanup_database(&path);
}

#[test]
fn stale_authorization_evidence_is_rejected_after_persisted_epoch_advance() {
    let path = database_path("stale-evidence");
    seed_persisted_authority(&path);

    let stale = evidence(7);
    let storage = SqliteMemoryStorage::open(&path).expect("open storage");

    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Ok(())
    );

    assert_eq!(
        storage
            .advance_authorization_epoch("principal-1", "tenant-1")
            .unwrap(),
        8
    );

    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Err(AuthorityLookupError::Stale)
    );

    let current = evidence(8);
    assert_eq!(
        storage.validate_authorization_evidence_current(&current),
        Ok(())
    );

    cleanup_database(&path);
}

#[test]
fn concurrent_epoch_advance_and_evidence_check_fail_closed_after_advance() {
    let path = database_path("concurrent");
    seed_persisted_authority(&path);

    let stale = evidence(7);
    let barrier = Arc::new(Barrier::new(3));

    let advance_path = path.clone();
    let advance_barrier = Arc::clone(&barrier);
    let advance = thread::spawn(move || {
        let storage = SqliteMemoryStorage::open(&advance_path).expect("open advancing connection");
        advance_barrier.wait();
        storage.advance_authorization_epoch("principal-1", "tenant-1")
    });

    let validate_path = path.clone();
    let validate_barrier = Arc::clone(&barrier);
    let validate = thread::spawn(move || {
        let storage =
            SqliteMemoryStorage::open(&validate_path).expect("open validating connection");
        validate_barrier.wait();
        storage.validate_authorization_evidence_current(&stale)
    });

    barrier.wait();

    let advanced_epoch = advance
        .join()
        .expect("advance worker must not panic")
        .expect("serialized epoch advance must succeed");

    let racing_validation = validate.join().expect("validation worker must not panic");

    assert_eq!(advanced_epoch, 8);
    assert!(
        matches!(racing_validation, Ok(()) | Err(AuthorityLookupError::Stale)),
        "concurrent validation must not fail open or corrupt authority: {racing_validation:?}"
    );

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen after concurrent operations");

    assert_eq!(
        reopened.validate_authorization_evidence_current(&evidence(7)),
        Err(AuthorityLookupError::Stale),
        "once epoch 8 is committed, epoch-7 evidence must always fail closed"
    );

    assert_eq!(
        reopened
            .read_authorization_snapshot("principal-1", "tenant-1")
            .unwrap()
            .epoch,
        8
    );

    cleanup_database(&path);
}

#[test]
fn concurrent_advances_are_monotonic_and_grants_follow_the_epoch() {
    let path = database_path("concurrent-advances");
    seed_persisted_authority(&path);

    let barrier = Arc::new(Barrier::new(3));

    let mut workers = Vec::new();
    for _ in 0..2 {
        let worker_path = path.clone();
        let worker_barrier = Arc::clone(&barrier);

        workers.push(thread::spawn(move || {
            let storage =
                SqliteMemoryStorage::open(&worker_path).expect("open advancing connection");
            worker_barrier.wait();
            storage.advance_authorization_epoch("principal-1", "tenant-1")
        }));
    }

    barrier.wait();

    let mut epochs = Vec::new();
    for worker in workers {
        epochs.push(
            worker
                .join()
                .expect("advance worker must not panic")
                .expect("concurrent advance must serialize"),
        );
    }

    epochs.sort_unstable();
    assert_eq!(epochs, vec![8, 9]);

    let reopened = SqliteMemoryStorage::open(&path).expect("reopen after advances");
    let snapshot = reopened
        .read_authorization_snapshot("principal-1", "tenant-1")
        .expect("final authority snapshot must be valid");

    assert_eq!(snapshot.epoch, 9);
    assert_eq!(snapshot.scopes.len(), 1);

    cleanup_database(&path);
}

#[test]
fn rt06_stale_evidence_rejected_and_same_epoch_idempotence_cannot_restore() {
    let path = database_path("stale-idempotence");
    seed_persisted_authority(&path);

    let storage = SqliteMemoryStorage::open(&path).expect("open storage");

    // Step 1: persisted epoch 7 accepts epoch-7 evidence.
    let stale = evidence(7);

    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Ok(())
    );

    // Step 2: advance persisted authority to epoch 8.
    assert_eq!(
        storage.advance_authorization_epoch("principal-1", "tenant-1"),
        Ok(8)
    );

    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Err(AuthorityLookupError::Stale)
    );

    // Independent Evidence-verification check: epoch-7 authorization
    // cannot be combined with epoch-8 fence and commit evidence.
    let fence = issue_fence_for_test(
        memory_authorization::AuthorizationResourceRef::new("memory-1").expect("valid resource"),
        FenceOperation::Write,
        PermissionEpoch::new(8),
        20,
    )
    .expect("valid epoch-8 fence");

    let commit = issue_commit_for_test(
        "memory-1",
        "version-1",
        "idempotency-1",
        "principal-1",
        "tenant-1",
        vec![scope()],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(8),
        20,
        100,
    )
    .expect("valid epoch-8 commit");

    assert_eq!(
        VerifiedReadAuthority::verify(&stale, &fence, &commit),
        Err(EvidenceVerificationError::EpochExpired)
    );

    // Current evidence is accepted repeatedly at epoch 8.
    let current = evidence(8);

    let before = storage
        .read_authorization_snapshot("principal-1", "tenant-1")
        .expect("current authorization snapshot must be readable");
    assert_eq!(before.epoch, 8);
    assert_eq!(before.scopes.len(), 1);
    assert_eq!(before.scopes[0].scope_id, "scope-1");

    assert_eq!(
        storage.validate_authorization_evidence_current(&current),
        Ok(())
    );
    assert_eq!(
        storage.validate_authorization_evidence_current(&current),
        Ok(())
    );
    assert_eq!(
        storage.validate_authorization_evidence_current(&current),
        Ok(())
    );

    let after = storage
        .read_authorization_snapshot("principal-1", "tenant-1")
        .expect("repeated validation must preserve the authorization snapshot");
    assert_eq!(after.epoch, 8);
    assert_eq!(after.scopes.len(), 1);
    assert_eq!(after.scopes[0].scope_id, "scope-1");

    // Same-epoch validation cannot roll back persisted authority.
    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Err(AuthorityLookupError::Stale)
    );

    // Independently exercise the process-local monotonic registry.
    let registry = PermissionEpochRegistry::new();

    let domain = PolicyDomain::new(
        OpaqueId::new("tenant-1").expect("tenant"),
        OpaqueId::new("memory").expect("grant domain"),
        IssuerId::new(memory_domain::I_DEV_BASELINE_ISSUER).expect("issuer"),
    );

    registry
        .register_domain(domain.clone(), PermissionEpoch::new(7))
        .expect("register epoch-7 domain");

    registry
        .advance_epoch(InvalidationEvent {
            domain: domain.clone(),
            epoch: PermissionEpoch::new(8),
            sequence: InvalidationSeq::new(1),
        })
        .expect("advance to epoch 8");

    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(8)),
        Ok(PermissionEpoch::new(8))
    );

    // Same-epoch authorization is idempotent.
    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(8)),
        Ok(PermissionEpoch::new(8))
    );

    // A stale decision cannot restore epoch 7.
    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(7)),
        Err(EpochError::Regression)
    );

    assert_eq!(
        storage.validate_authorization_evidence_current(&stale),
        Err(AuthorityLookupError::Stale)
    );

    cleanup_database(&path);

    println!("RT06_STALE_EVIDENCE_REJECTED");
}
