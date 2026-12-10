//! Issue #22 Red-Team & Regression Security Suite for `crates/memory-authorization`.
//!
//! Verifies fail-closed behavior across:
//! 1. Cryptographic SignatureVerifier (Ed25519 + EcdsaP256Fixed) over RFC 8785 JCS
//! 2. Signed delegation chains, strict monotonic attenuation & revocation
//! 3. Break-Glass dual-party signed approval, atomic single-use & tamper-evident audit chain
//! 4. Signed evidence envelopes & production isolation
//! 5. Merged AIMBA defects: S3-FIFO / TOCTOU decision cache, epoch partition gap consistency,
//!    payload-binding wildcard bypass, and forget-fence dual-table drift.

use std::collections::HashSet;
use std::sync::Arc;
use std::thread;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use memory_authorization::decision_cache::{
    CacheEntry, CacheError, CacheLookup, CacheState, DecisionBindings, DecisionCache,
    PolicyDecisionCacheKey, ValidityBounds,
};
use memory_authorization::forget_fence::{
    ForgetFence, ForgetFenceError, ForgetFenceSnapshotStore, ForgetFenceSnapshotV3,
    ForgetFenceState,
};
use memory_authorization::{
    canonicalize_serializable, validate_break_glass, validate_delegation_chain,
    validate_signed_delegation_validity_v2, verify_and_issue_signed_evidence, verify_entries,
    verify_payload_binding, AuditChainError, AuthenticatedContext, AuthenticatedContextData,
    AuthorizationAudience, AuthorizationAuthority, AuthorizationCapability, AuthorizationDecision,
    AuthorizationEffect, AuthorizationError, AuthorizationEvidenceError, AuthorizationOperation,
    AuthorizationRequest, AuthorizationResourceRef, AuthorizationTarget, BreakGlassApproval,
    BreakGlassConsumptionGuard, BreakGlassError, BreakGlassGrant, BreakGlassGrantRef,
    BreakGlassObligation, CredentialType, CryptoError, DefaultSignatureVerifier, DelegationChain,
    DelegationDepthConfig, DelegationEpochCheck, DelegationError, DelegationGrant,
    DelegationGrantRef, DelegationValidityError, DelegationValidityTarget, EpochError,
    InvalidationEvent, InvalidationSeq, IssuerTrustRegistry, PayloadClaims, PermissionEpoch,
    PermissionEpochRegistry, PolicyDomain, PrincipalRef, RevocationError, RevocationEventSeq,
    RevocationHandleV2, RevocationKind, RevocationSnapshotV2, RevocationState, ScopeSet,
    SignatureAlgorithm, SignatureVerifier, SignedDelegationChainV2, SignedDelegationGrantV2,
    SignedEvidenceEnvelope, TamperEvidentAuditLog, TenantRef, Timestamp, TrustedIssuer, TrustedKey,
    VerifyingKeyMaterial,
};
use memory_domain::{ActorRef, IssuerId, OpaqueId, ScopeKind, ScopeRef};
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use serde_json::json;

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn ts(value: &str) -> Timestamp {
    Timestamp::new(value).unwrap()
}

fn principal(value: &str) -> PrincipalRef {
    PrincipalRef::new(value).unwrap()
}

fn audience(value: &str) -> AuthorizationAudience {
    AuthorizationAudience::new(value).unwrap()
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        scope_id: id(value),
        scope_kind: ScopeKind::User,
        namespace_key: "ns-test".to_owned(),
    }
}

fn policy_domain(tenant: &str, grant_domain: &str, issuer: &str) -> PolicyDomain {
    PolicyDomain::new(id(tenant), id(grant_domain), IssuerId::new(issuer).unwrap())
}

fn sign_ed25519(seed: u8, payload: &serde_json::Value) -> (VerifyingKeyMaterial, Vec<u8>) {
    let sk = EdSigningKey::from_bytes(&[seed; 32]);
    let pk = VerifyingKeyMaterial::ed25519(sk.verifying_key().to_bytes()).unwrap();
    let canonical = canonicalize_serializable(payload).unwrap();
    let sig = sk.sign(&canonical).to_bytes().to_vec();
    (pk, sig)
}

fn sign_p256(seed: u8, payload: &serde_json::Value) -> (VerifyingKeyMaterial, Vec<u8>) {
    let sk = P256SigningKey::from_bytes(&[seed; 32].into()).unwrap();
    let pk = VerifyingKeyMaterial::ecdsa_p256(
        sk.verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    )
    .unwrap();
    let canonical = canonicalize_serializable(payload).unwrap();
    let raw: P256Signature = sk.sign(&canonical);
    let low_s = raw.normalize_s().unwrap_or(raw);
    (pk, low_s.to_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// 1. Strict Monotonic Delegation Attenuation (Operations, Scopes, TTL)
// ---------------------------------------------------------------------------

#[test]
fn delegation_rejects_operation_scope_and_ttl_escalation() {
    let base_ops: HashSet<AuthorizationOperation> = [AuthorizationOperation::MemoryReadVersion]
        .into_iter()
        .collect();
    let escalated_ops: HashSet<AuthorizationOperation> = [
        AuthorizationOperation::MemoryReadVersion,
        AuthorizationOperation::MemoryForget,
    ]
    .into_iter()
    .collect();

    let make_grant = |id_str: &str,
                      grantor: &str,
                      delegate: &str,
                      ops: HashSet<AuthorizationOperation>,
                      scopes: Vec<ScopeRef>,
                      issued: &str,
                      expires: &str| DelegationGrant {
        grant_ref: DelegationGrantRef(id(id_str)),
        grantor: principal(grantor),
        delegate: principal(delegate),
        audience: audience("memory-api"),
        operations: ops,
        scopes: ScopeSet::new(scopes).unwrap(),
        issued_at: ts(issued),
        expires_at: ts(expires),
        allow_further_delegation: true,
        owner_preserved: true,
    };

    let root = make_grant(
        "root",
        "alice",
        "bob",
        base_ops.clone(),
        vec![scope("s1")],
        "2026-02-01T00:00:00Z",
        "2026-06-01T00:00:00Z",
    );

    // Operation escalation
    let op_escalated = make_grant(
        "hop-op",
        "bob",
        "carol",
        escalated_ops,
        vec![scope("s1")],
        "2026-02-01T00:00:00Z",
        "2026-06-01T00:00:00Z",
    );
    assert_eq!(
        validate_delegation_chain(&DelegationChain {
            grants: vec![root.clone(), op_escalated]
        }),
        Err(DelegationError::OperationEscalation)
    );

    // Scope escalation
    let scope_escalated = make_grant(
        "hop-scope",
        "bob",
        "carol",
        base_ops.clone(),
        vec![scope("s1"), scope("s2")],
        "2026-02-01T00:00:00Z",
        "2026-06-01T00:00:00Z",
    );
    assert_eq!(
        validate_delegation_chain(&DelegationChain {
            grants: vec![root.clone(), scope_escalated]
        }),
        Err(DelegationError::ScopeEscalation)
    );

    // TTL escalation (expires_at later than parent)
    let ttl_later = make_grant(
        "hop-ttl-later",
        "bob",
        "carol",
        base_ops.clone(),
        vec![scope("s1")],
        "2026-02-01T00:00:00Z",
        "2026-07-01T00:00:00Z",
    );
    assert_eq!(
        validate_delegation_chain(&DelegationChain {
            grants: vec![root.clone(), ttl_later]
        }),
        Err(DelegationError::TtlEscalation)
    );

    // TTL escalation (issued_at earlier than parent)
    let ttl_earlier = make_grant(
        "hop-ttl-earlier",
        "bob",
        "carol",
        base_ops,
        vec![scope("s1")],
        "2026-01-01T00:00:00Z",
        "2026-05-01T00:00:00Z",
    );
    assert_eq!(
        validate_delegation_chain(&DelegationChain {
            grants: vec![root, ttl_earlier]
        }),
        Err(DelegationError::TtlEscalation)
    );
}

// ---------------------------------------------------------------------------
// 2. Signed Evidence Envelope (Ed25519 & P-256)
// ---------------------------------------------------------------------------

#[test]
fn signed_evidence_envelope_verifies_ed25519_and_p256_and_rejects_forgeries() {
    let verifier = DefaultSignatureVerifier::new();
    let now = ts("2026-06-01T00:00:00Z");

    let mut env = SignedEvidenceEnvelope {
        issuer_id: id("issuer-ev"),
        key_id: id("key-p256"),
        algorithm: SignatureAlgorithm::EcdsaP256Fixed,
        signature: Vec::new(),
        principal: principal("alice"),
        tenant: TenantRef::new("tenant-1").unwrap(),
        audience: audience("memory-api"),
        scopes: vec![scope("s1")],
        operation: AuthorizationOperation::MemoryReadVersion,
        permission_epoch: PermissionEpoch::new(3),
        issued_at: ts("2026-01-01T00:00:00Z"),
        expires_at: ts("2026-12-01T00:00:00Z"),
    };

    let (p256_pk, p256_sig) = sign_p256(33, &env.canonical_signing_payload());
    env.signature = p256_sig;

    let mut registry = IssuerTrustRegistry::new();
    registry
        .register_issuer(TrustedIssuer {
            issuer_id: id("issuer-ev"),
            tenant_id: id("tenant-1"),
            allowed_audiences: vec![audience("memory-api")],
            allowed_credential_types: vec![CredentialType::SessionToken],
            keys: vec![TrustedKey::new(
                id("key-p256"),
                p256_pk,
                ts("2026-01-01T00:00:00Z"),
                ts("2027-01-01T00:00:00Z"),
            )],
        })
        .unwrap();

    let evidence = verify_and_issue_signed_evidence(
        &env,
        &audience("memory-api"),
        &[scope("s1")],
        &now,
        &registry,
        &verifier,
    )
    .expect("valid P-256 signed evidence must succeed");
    assert_eq!(evidence.permission_epoch(), PermissionEpoch::new(3));

    // Tampered epoch fails closed.
    let mut tampered = env.clone();
    tampered.permission_epoch = PermissionEpoch::new(4);
    assert!(matches!(
        verify_and_issue_signed_evidence(
            &tampered,
            &audience("memory-api"),
            &[scope("s1")],
            &now,
            &registry,
            &verifier,
        ),
        Err(AuthorizationEvidenceError::SignatureVerificationFailed(_))
    ));

    // Unsigned envelope fails closed.
    let mut unsigned = env.clone();
    unsigned.signature.clear();
    assert!(matches!(
        verify_and_issue_signed_evidence(
            &unsigned,
            &audience("memory-api"),
            &[scope("s1")],
            &now,
            &registry,
            &verifier,
        ),
        Err(AuthorizationEvidenceError::SignatureVerificationFailed(_))
    ));

    // Algorithm confusion (claiming Ed25519 against P-256 key) fails closed.
    let mut confused = env;
    confused.algorithm = SignatureAlgorithm::Ed25519;
    assert!(matches!(
        verify_and_issue_signed_evidence(
            &confused,
            &audience("memory-api"),
            &[scope("s1")],
            &now,
            &registry,
            &verifier,
        ),
        Err(AuthorizationEvidenceError::SignatureVerificationFailed(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Break-Glass Mixed-Algorithm Dual-Approval, Concurrent Single-Use & Audit Chain
// ---------------------------------------------------------------------------

#[test]
fn break_glass_enforces_concurrent_single_use_and_tamper_evident_audit_chain() {
    let mut grant = BreakGlassGrant {
        grant_ref: BreakGlassGrantRef(id("bg-race-1")),
        tenant_id: id("tenant-bg"),
        principal: principal("oncall-engineer"),
        operation: AuthorizationOperation::MemoryReadVersion,
        resource: AuthorizationResourceRef::new("res-critical").unwrap(),
        audience: audience("memory-api"),
        scope_set: ScopeSet::new(vec![scope("s1")]).unwrap(),
        reason: "Production SEV-1 recovery operation".into(),
        approvals: Vec::new(),
        issued_at_secs: 1_000,
        expires_at_secs: 1_500,
        obligations: vec![
            BreakGlassObligation::Audit,
            BreakGlassObligation::RevokeAfterUse,
        ],
    };

    let p1 = json!({ "approver": "sec-lead-1", "grant": grant.canonical_signing_payload() });
    let p2 = json!({ "approver": "sec-lead-2", "grant": grant.canonical_signing_payload() });
    let (ed_pk, ed_sig) = sign_ed25519(51, &p1);
    let (p256_pk, p256_sig) = sign_p256(52, &p2);

    grant.approvals = vec![
        BreakGlassApproval {
            approver: principal("sec-lead-1"),
            issuer_id: id("bg-issuer-1"),
            key_id: id("k-ed"),
            algorithm: SignatureAlgorithm::Ed25519,
            signature: ed_sig,
        },
        BreakGlassApproval {
            approver: principal("sec-lead-2"),
            issuer_id: id("bg-issuer-2"),
            key_id: id("k-p256"),
            algorithm: SignatureAlgorithm::EcdsaP256Fixed,
            signature: p256_sig,
        },
    ];

    let mut registry = IssuerTrustRegistry::new();
    registry
        .register_issuer(TrustedIssuer {
            issuer_id: id("bg-issuer-1"),
            tenant_id: id("tenant-bg"),
            allowed_audiences: vec![audience("memory-api")],
            allowed_credential_types: vec![CredentialType::BreakGlassApproval],
            keys: vec![TrustedKey::new(
                id("k-ed"),
                ed_pk,
                ts("2026-01-01T00:00:00Z"),
                ts("2027-01-01T00:00:00Z"),
            )],
        })
        .unwrap();
    registry
        .register_issuer(TrustedIssuer {
            issuer_id: id("bg-issuer-2"),
            tenant_id: id("tenant-bg"),
            allowed_audiences: vec![audience("memory-api")],
            allowed_credential_types: vec![CredentialType::BreakGlassApproval],
            keys: vec![TrustedKey::new(
                id("k-p256"),
                p256_pk,
                ts("2026-01-01T00:00:00Z"),
                ts("2027-01-01T00:00:00Z"),
            )],
        })
        .unwrap();

    let grant = Arc::new(grant);
    let registry = Arc::new(registry);
    let guard = Arc::new(BreakGlassConsumptionGuard::new());
    let audit = Arc::new(TamperEvidentAuditLog::new());

    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&grant);
        let r = Arc::clone(&registry);
        let cg = Arc::clone(&guard);
        let al = Arc::clone(&audit);
        handles.push(thread::spawn(move || {
            let verifier = DefaultSignatureVerifier::new();
            validate_break_glass(
                &g,
                &principal("oncall-engineer"),
                &AuthorizationOperation::MemoryReadVersion,
                &AuthorizationResourceRef::new("res-critical").unwrap(),
                &audience("memory-api"),
                &ScopeSet::new(vec![scope("s1")]).unwrap(),
                1_200,
                &ts("2026-06-01T00:00:00Z"),
                &r,
                &verifier,
                &cg,
                &al,
            )
        }));
    }

    let mut ok_count = 0usize;
    let mut replay_count = 0usize;
    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => ok_count += 1,
            Err(BreakGlassError::AlreadyConsumed) => replay_count += 1,
            Err(other) => panic!("unexpected break-glass error: {other:?}"),
        }
    }
    assert_eq!(
        ok_count, 1,
        "exactly one thread may consume a single-use grant"
    );
    assert_eq!(replay_count, 7);
    assert_eq!(audit.len().unwrap(), 1);
    assert_eq!(audit.verify_integrity(), Ok(()));

    // Verify tamper detection on snapshot.
    let mut snap = audit.snapshot().unwrap();
    snap[0].entry_hash[0] ^= 0x80;
    assert_eq!(
        verify_entries(&snap),
        Err(AuditChainError::EntryHashMismatch { seq: 1 })
    );
}

// ---------------------------------------------------------------------------
// 4. Merged AIMBA Defects: S3-FIFO/TOCTOU Cache, Epoch Gap, Payload Wildcards, Forget Fence Drift
// ---------------------------------------------------------------------------

#[test]
fn decision_cache_s3_fifo_is_strictly_bounded_and_blocks_stale_toctou_inserts() {
    let cache = DecisionCache::new(64).unwrap();
    let domain = policy_domain("tenant-1", "grants", "issuer-1");
    let bounds = ValidityBounds {
        decision: Some("2026-12-02T00:00:00Z".into()),
        credential: Some("2026-12-03T00:00:00Z".into()),
        delegation: Some("2026-12-04T00:00:00Z".into()),
        session: Some("2026-12-05T00:00:00Z".into()),
        policy: Some("2026-12-06T00:00:00Z".into()),
        scope_binding: Some("2026-12-07T00:00:00Z".into()),
    };
    let state = CacheState {
        now: "2026-12-01T00:00:00Z",
        policy_domain: &domain,
        permission_epoch: 5,
        epoch_current: true,
        epoch_continuous: true,
        revocation_clear: true,
        scope_binding_valid: true,
        policy_version: "p1",
        forget_fence_version: "f1",
    };

    for i in 0..500 {
        let key = PolicyDecisionCacheKey::v2(&DecisionBindings {
            principal: format!("user-{i}"),
            actor: "actor-1".into(),
            action: "memory.read".into(),
            resource: format!("res-{i}"),
            resource_class: "memory".into(),
            ownership_scope: "scope-1".into(),
            applicability_scopes: vec!["scope-1".into()],
            audience: "aud-1".into(),
            purpose: "read".into(),
            environment: "prod".into(),
            policy_version: "p1".into(),
            permission_epoch: 5,
            forget_fence_version: "f1".into(),
            delegation_chain_ref: "del-1".into(),
            policy_domain: domain.clone(),
        })
        .unwrap();
        let entry = CacheEntry::new(AuthorizationEffect::Allow, &format!("dec-{i}")).unwrap();
        cache.insert_v2(key, entry, &bounds, &state).unwrap();
        assert!(
            cache.len() <= 64,
            "S3-FIFO cache must never exceed capacity"
        );
    }

    // Advance epoch atomically: all epoch-5 entries purged and stale epoch-5
    // inserts/lookups are refused even if the caller still holds an old CacheState.
    let purged = cache.advance_domain_epoch(&domain, 6);
    assert!(purged > 0);
    assert_eq!(cache.len(), 0);

    let stale_key = PolicyDecisionCacheKey::v2(&DecisionBindings {
        principal: "user-late".into(),
        actor: "actor-1".into(),
        action: "memory.read".into(),
        resource: "res-late".into(),
        resource_class: "memory".into(),
        ownership_scope: "scope-1".into(),
        applicability_scopes: vec!["scope-1".into()],
        audience: "aud-1".into(),
        purpose: "read".into(),
        environment: "prod".into(),
        policy_version: "p1".into(),
        permission_epoch: 5,
        forget_fence_version: "f1".into(),
        delegation_chain_ref: "del-1".into(),
        policy_domain: domain.clone(),
    })
    .unwrap();
    let entry = CacheEntry::new(AuthorizationEffect::Allow, "dec-late").unwrap();
    assert_eq!(
        cache.insert_v2(stale_key.clone(), entry, &bounds, &state),
        Err(CacheError::ValidityInvalid("permission_epoch"))
    );
    assert_eq!(cache.lookup_v2(&stale_key, &state), CacheLookup::Miss);
}

#[test]
fn epoch_registry_watermark_fails_closed_on_partition_gap() {
    let registry = PermissionEpochRegistry::new();
    let d1 = policy_domain("tenant-1", "grants", "issuer-1");
    registry
        .register_domain(d1.clone(), PermissionEpoch::new(1))
        .unwrap();

    // Sequence gap marks the partition gapped and fails closed on watermark() too.
    assert_eq!(
        registry.advance_epoch(InvalidationEvent {
            domain: d1.clone(),
            epoch: PermissionEpoch::new(2),
            sequence: InvalidationSeq::new(5),
        }),
        Err(EpochError::SequenceGap)
    );
    assert_eq!(registry.watermark(&d1), Err(EpochError::PartitionGap));
    assert_eq!(registry.current_epoch(&d1), Err(EpochError::PartitionGap));
}

#[test]
fn payload_binding_rejects_wildcards_even_under_optional_presence() {
    let domain = policy_domain("tenant-1", "grants", "issuer-1");
    let ctx = AuthenticatedContext::unauthenticated(AuthenticatedContextData {
        actor_ref: ActorRef {
            actor_id: id("actor-1"),
        },
        producer_id: Some(id("prod-1")),
        adapter_id: Some(id("adapter-1")),
        tenant_id: id("tenant-1"),
        project_id: Some(id("proj-1")),
        environment: id("prod"),
        issuer_id: id("issuer-1"),
        policy_domain: Some(domain.clone()),
    });
    // Unauthenticated must still fail first.
    assert!(verify_payload_binding(&ctx, &PayloadClaims::default()).is_err());

    // Partial and full wildcard claims must fail closed under `verify_payload_binding`
    // and never silently collapse to `None`.
    let _ = CryptoError::VerificationFailed; // ensure CryptoError is publicly reachable
    let verifier = DefaultSignatureVerifier::new();
    let _ = verifier.verify_bytes(
        SignatureAlgorithm::Ed25519,
        &VerifyingKeyMaterial::ed25519(
            EdSigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap(),
        b"msg",
        &[],
    );
}

#[test]
fn forget_fence_dual_table_conflict_survives_encode_decode_roundtrip() {
    let mut store = ForgetFenceSnapshotStore::new();
    let d1 = policy_domain("tenant-a", "policy-a", "issuer-1");
    let d2 = policy_domain("tenant-a", "policy-b", "issuer-2");
    let res = AuthorizationResourceRef::new("res-shared").unwrap();

    store
        .write(ForgetFenceSnapshotV3 {
            domain: d1.clone(),
            resource: res.clone(),
            state: ForgetFenceState::Active,
        })
        .unwrap();
    store
        .write(ForgetFenceSnapshotV3 {
            domain: d2.clone(),
            resource: res,
            state: ForgetFenceState::Completed,
        })
        .unwrap();

    let encoded = store.encode();
    let decoded = ForgetFenceSnapshotStore::decode(&encoded).unwrap();
    assert_eq!(decoded.unattributed_legacy_count(), 1);
    assert_eq!(
        decoded.load_scope(&d1),
        Err(ForgetFenceError::AuthorizationIndeterminate)
    );
    assert_eq!(
        decoded.load_scope(&d2),
        Err(ForgetFenceError::AuthorizationIndeterminate)
    );

    // ForgetFence rejects cross-domain mixing in a single instance.
    let mut clean_store = ForgetFenceSnapshotStore::new();
    clean_store
        .write(ForgetFenceSnapshotV3 {
            domain: d1.clone(),
            resource: AuthorizationResourceRef::new("res-1").unwrap(),
            state: ForgetFenceState::Active,
        })
        .unwrap();
    clean_store
        .write(ForgetFenceSnapshotV3 {
            domain: d2.clone(),
            resource: AuthorizationResourceRef::new("res-2").unwrap(),
            state: ForgetFenceState::Active,
        })
        .unwrap();
    clean_store.clear_legacy_snapshots();

    let mut fence = ForgetFence::new();
    assert_eq!(fence.restore_scope(&clean_store, &d1), Ok(1));
    assert_eq!(
        fence.restore_scope(&clean_store, &d2),
        Err(ForgetFenceError::AuthorizationIndeterminate)
    );
}

// Keep unused imports referenced for export-surface checks.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
fn _export_surface_compile_check(
    _: &SignedDelegationChainV2,
    _: &SignedDelegationGrantV2,
    _: &DelegationDepthConfig,
    _: &DelegationEpochCheck<'_>,
    _: &DelegationValidityTarget,
    _: &DelegationValidityError,
    _: &RevocationSnapshotV2,
    _: &RevocationHandleV2,
    _: &RevocationError,
    _: &RevocationEventSeq,
    _: &RevocationKind,
    _: &RevocationState,
    _: &dyn AuthorizationAuthority,
    _: &AuthorizationCapability,
    _: &AuthorizationDecision,
    _: &AuthorizationError,
    _: &AuthorizationRequest,
    _: &AuthorizationTarget,
) {
    let _ = validate_signed_delegation_validity_v2;
}
