//! RT-05 (replay half): evidence issued for one principal / tenant / scope can
//! never be replayed against another, and a cursor hit never short-circuits the
//! identity checks.

use memory_authorization::forget_fence::FenceOperation;
use memory_authorization::{
    issue_for_test as issue_authorization_for_test, AuthorizationEvidence, AuthorizationOperation,
    PermissionEpoch,
};
use memory_domain::{OpaqueId, ScopeKind, ScopeRef};
use memory_runtime::{
    issue_commit_for_test, issue_fence_for_test, issue_fence_for_test_state, CommitEvidence,
    EvidenceVerificationError, ForgetFenceEvidence, VerifiedReadAuthority,
};

const EPOCH: u64 = 7;
const FENCE: u64 = 20;
const COMMIT: u64 = 100;

fn scope(id: &str) -> ScopeRef {
    ScopeRef {
        scope_id: OpaqueId::new(id).expect("valid scope id"),
        scope_kind: ScopeKind::User,
        namespace_key: "user".to_owned(),
    }
}

fn authorization(principal: &str, tenant: &str, scope_id: &str) -> AuthorizationEvidence {
    issue_authorization_for_test(
        principal,
        tenant,
        vec![scope(scope_id)],
        AuthorizationOperation::MemoryReadVersion,
        PermissionEpoch::new(EPOCH),
    )
    .expect("valid authorization evidence")
}

fn fence() -> ForgetFenceEvidence {
    issue_fence_for_test(
        memory_authorization::AuthorizationResourceRef::new("memory-a").expect("valid resource"),
        FenceOperation::Read,
        PermissionEpoch::new(EPOCH),
        COMMIT,
    )
    .expect("valid fence evidence")
}

fn commit(principal: &str, tenant: &str, scope_id: &str, canonical_cursor: u64) -> CommitEvidence {
    issue_commit_for_test(
        "memory-a",
        "version-a",
        "idempotency-a",
        principal,
        tenant,
        vec![scope(scope_id)],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(EPOCH),
        FENCE,
        canonical_cursor,
    )
    .expect("valid commit evidence")
}

#[test]
fn a_consistent_triple_is_accepted() {
    let authority = VerifiedReadAuthority::verify(
        &authorization("alice", "tenant-a", "scope-a"),
        &fence(),
        &commit("alice", "tenant-a", "scope-a", COMMIT),
    );

    assert!(
        authority.is_ok(),
        "baseline triple must verify: {authority:?}"
    );
}

#[test]
fn tenant_a_evidence_cannot_read_tenant_b_candidates() {
    let result = VerifiedReadAuthority::verify(
        &authorization("alice", "tenant-a", "scope-a"),
        &fence(),
        &commit("alice", "tenant-b", "scope-a", COMMIT),
    );

    assert_eq!(result, Err(EvidenceVerificationError::TenantMismatch));
    assert!(
        result.is_err(),
        "no partial authority may escape a replayed tenant"
    );
}

#[test]
fn principal_replay_is_rejected() {
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization("alice", "tenant-a", "scope-a"),
            &fence(),
            &commit("bob", "tenant-a", "scope-a", COMMIT),
        ),
        Err(EvidenceVerificationError::PrincipalMismatch)
    );
}

#[test]
fn scope_replay_is_rejected() {
    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization("alice", "tenant-a", "scope-a"),
            &fence(),
            &commit("alice", "tenant-a", "scope-b", COMMIT),
        ),
        Err(EvidenceVerificationError::ScopeMismatch)
    );
}

#[test]
fn matching_fence_and_commit_cursors_do_not_short_circuit_the_scope_check() {
    // Identical epoch, fence cursor and canonical commit cursor: only the scope
    // differs. A "cursor hit means allow" shortcut would accept this.
    let committed_elsewhere = commit("alice", "tenant-a", "scope-b", COMMIT);

    assert_eq!(
        VerifiedReadAuthority::verify(
            &authorization("alice", "tenant-a", "scope-a"),
            &fence(),
            &committed_elsewhere,
        ),
        Err(EvidenceVerificationError::ScopeMismatch)
    );
}

// RT-05 verified-read context and candidate admission negative matrix.
//
// These fixtures intentionally use the public authority factory and audited
// persisted-watermark conversion. Integration tests cannot construct
// VerifiedReadAuthority or DerivedIndexWatermark directly.

#[derive(Clone)]
struct Rt05AuthorityPorts {
    principal: memory_runtime::ResolvedPrincipal,
    scopes: std::collections::BTreeSet<String>,
    epoch: PermissionEpoch,
    fence: memory_runtime::ForgetFenceCursor,
    commit: memory_runtime::CanonicalCommitCursor,
    generation: memory_runtime::VerifiedIndexGeneration,
}

impl memory_runtime::IdentityResolver for Rt05AuthorityPorts {
    fn resolve(
        &self,
        _presented: &memory_runtime::ResolvedPrincipal,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::ResolvedPrincipal> {
        Ok(self.principal.clone())
    }
}

impl memory_runtime::AuthorizationAuthority for Rt05AuthorityPorts {
    fn authorization_for(
        &self,
        _principal: &memory_runtime::ResolvedPrincipal,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::AuthorizationSnapshot> {
        Ok(memory_runtime::AuthorizationSnapshot {
            scopes: self.scopes.clone(),
            permission_epoch: self.epoch,
        })
    }
}

impl memory_runtime::ForgetFenceAuthority for Rt05AuthorityPorts {
    fn current_fence(
        &self,
        _principal: &memory_runtime::ResolvedPrincipal,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::ForgetFenceCursor> {
        Ok(self.fence)
    }
}

impl memory_runtime::CanonicalCommitAuthority for Rt05AuthorityPorts {
    fn current_commit(
        &self,
        _principal: &memory_runtime::ResolvedPrincipal,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::CanonicalCommitCursor> {
        Ok(self.commit)
    }
}

impl memory_runtime::VerifiedIndexAuthority for Rt05AuthorityPorts {
    fn verified_generation(
        &self,
        _principal: &memory_runtime::ResolvedPrincipal,
        _permission_epoch: PermissionEpoch,
        _fence_cursor: memory_runtime::ForgetFenceCursor,
        _commit_cursor: memory_runtime::CanonicalCommitCursor,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::VerifiedIndexGeneration> {
        Ok(self.generation)
    }
}

impl memory_runtime::RestoreFenceAuthority for Rt05AuthorityPorts {
    fn restore_fence_state(
        &self,
        _principal: &memory_runtime::ResolvedPrincipal,
    ) -> memory_runtime::AuthorityPortResult<memory_runtime::RestoreFenceState> {
        Ok(memory_runtime::RestoreFenceState::Clear)
    }
}

struct Rt05PartitionRegistry;

impl memory_runtime::TrustedPartitionRegistry for Rt05PartitionRegistry {
    fn kind_for(&self, partition_id: &str) -> Option<memory_runtime::IndexPartitionKind> {
        match partition_id {
            "fts5-primary" => Some(memory_runtime::IndexPartitionKind::Fts5),
            "vector-primary" => Some(memory_runtime::IndexPartitionKind::Vector),
            _ => None,
        }
    }
}

fn rt05_verified_read_fixture() -> (
    memory_runtime::VerifiedReadRequest,
    memory_runtime::VerifiedReadAuthority,
    Vec<memory_runtime::DerivedIndexWatermark>,
    Rt05PartitionRegistry,
) {
    use memory_runtime::{
        CanonicalCommitCursor, ForgetFenceCursor, ResolvedPrincipal, VerifiedIndexGeneration,
        VerifiedReadAuthorityFactory, VerifiedReadRequest,
    };
    use std::collections::BTreeSet;

    let principal = ResolvedPrincipal::new("alice", "tenant-a").expect("valid RT-05 principal");
    let scopes = BTreeSet::from(["scope-a".to_owned()]);

    let request = VerifiedReadRequest::new(
        principal.clone(),
        scopes.clone(),
        PermissionEpoch::new(EPOCH),
        ForgetFenceCursor::new(FENCE),
        CanonicalCommitCursor::new(COMMIT),
        VerifiedIndexGeneration(3),
    );

    let ports = Rt05AuthorityPorts {
        principal,
        scopes,
        epoch: PermissionEpoch::new(EPOCH),
        fence: ForgetFenceCursor::new(FENCE),
        commit: CanonicalCommitCursor::new(COMMIT),
        generation: VerifiedIndexGeneration(3),
    };

    let authority =
        VerifiedReadAuthorityFactory::new(&ports, &ports, &ports, &ports, &ports, &ports)
            .build(&request)
            .expect("trusted RT-05 authority fixture");

    let registry = Rt05PartitionRegistry;

    let persisted = [
        memory_runtime::IndexWatermark {
            partition_id: "fts5-primary".to_owned(),
            partition_kind: memory_runtime::IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(COMMIT),
            applied_fence_cursor: Some(ForgetFenceCursor::new(FENCE)),
            permission_epoch: Some(PermissionEpoch::new(EPOCH)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        },
        memory_runtime::IndexWatermark {
            partition_id: "vector-primary".to_owned(),
            partition_kind: memory_runtime::IndexPartitionKind::Vector,
            applied_through: CanonicalCommitCursor::new(COMMIT),
            applied_fence_cursor: Some(ForgetFenceCursor::new(FENCE)),
            permission_epoch: Some(PermissionEpoch::new(EPOCH)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        },
    ];

    let watermarks =
        memory_runtime::convert_persisted_watermarks(&persisted, &authority, &registry)
            .expect("trusted RT-05 watermark conversion");

    (request, authority, watermarks, registry)
}

fn rt05_candidate(
    tenant_id: &str,
    scope_id: &str,
    canonical_cursor: u64,
    fence_cursor: Option<u64>,
    permission_epoch: u64,
) -> memory_runtime::CandidateRecord {
    memory_runtime::CandidateRecord {
        memory_id: "memory-rt05".to_owned(),
        version_id: "version-rt05".to_owned(),
        scope_id: scope_id.to_owned(),
        tenant_id: tenant_id.to_owned(),
        canonical_cursor: memory_runtime::CanonicalCommitCursor::new(canonical_cursor),
        forget_fence_cursor: fence_cursor.map(memory_runtime::ForgetFenceCursor::new),
        permission_epoch: PermissionEpoch::new(permission_epoch),
    }
}

#[test]
fn rt05_seven_dimension_binding_replay_rejected() {
    use memory_authorization::forget_fence::{FenceOperation, ForgetFenceState};
    use memory_runtime::{
        CanonicalCommitCursor, EvidenceVerificationError, ForgetFenceCursor, ResolvedPrincipal,
        VerifiedIndexGeneration, VerifiedReadContext, VerifiedReadError,
    };
    use std::collections::BTreeSet;

    // ---------------------------------------------------------------------
    // Evidence verification: principal, tenant, scope, operation,
    // permission epoch, Forget-fence state and canonical commit.
    // ---------------------------------------------------------------------

    let base_auth = authorization("alice", "tenant-a", "scope-a");
    let base_fence = fence();
    let base_commit = commit("alice", "tenant-a", "scope-a", COMMIT);

    assert!(
        VerifiedReadAuthority::verify(&base_auth, &base_fence, &base_commit).is_ok(),
        "positive control: consistent evidence triple"
    );

    assert_eq!(
        VerifiedReadAuthority::verify(
            &base_auth,
            &base_fence,
            &commit("bob", "tenant-a", "scope-a", COMMIT),
        ),
        Err(EvidenceVerificationError::PrincipalMismatch)
    );

    assert_eq!(
        VerifiedReadAuthority::verify(
            &base_auth,
            &base_fence,
            &commit("alice", "tenant-b", "scope-a", COMMIT),
        ),
        Err(EvidenceVerificationError::TenantMismatch)
    );

    assert_eq!(
        VerifiedReadAuthority::verify(
            &base_auth,
            &base_fence,
            &commit("alice", "tenant-a", "scope-b", COMMIT),
        ),
        Err(EvidenceVerificationError::ScopeMismatch)
    );

    let write_authorization = issue_authorization_for_test(
        "alice",
        "tenant-a",
        vec![scope("scope-a")],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(EPOCH),
    )
    .expect("valid write authorization fixture");

    assert_eq!(
        VerifiedReadAuthority::verify(&write_authorization, &base_fence, &base_commit,),
        Err(EvidenceVerificationError::OperationMismatch)
    );

    let wrong_epoch_commit = issue_commit_for_test(
        "memory-a",
        "version-a",
        "idempotency-a",
        "alice",
        "tenant-a",
        vec![scope("scope-a")],
        AuthorizationOperation::MemoryWriteVersion,
        PermissionEpoch::new(EPOCH + 1),
        FENCE,
        COMMIT,
    )
    .expect("valid wrong-epoch commit fixture");

    assert_eq!(
        VerifiedReadAuthority::verify(&base_auth, &base_fence, &wrong_epoch_commit,),
        Err(EvidenceVerificationError::PermissionEpochMismatch)
    );

    let blocked_fence = issue_fence_for_test_state(
        memory_authorization::AuthorizationResourceRef::new("memory-a").expect("valid resource"),
        FenceOperation::Read,
        PermissionEpoch::new(EPOCH),
        COMMIT,
        ForgetFenceState::Active,
    );

    assert_eq!(
        VerifiedReadAuthority::verify(&base_auth, &blocked_fence, &base_commit,),
        Err(EvidenceVerificationError::FenceBlocked)
    );

    let fence_ahead_of_commit = issue_fence_for_test(
        memory_authorization::AuthorizationResourceRef::new("memory-a").expect("valid resource"),
        FenceOperation::Read,
        PermissionEpoch::new(EPOCH),
        COMMIT - 1,
    )
    .expect("valid fence fixture ahead of commit");

    assert_eq!(
        VerifiedReadAuthority::verify(&base_auth, &fence_ahead_of_commit, &base_commit,),
        Err(EvidenceVerificationError::CommitBehindFence)
    );

    // ---------------------------------------------------------------------
    // VerifiedReadContext: each request binding is changed independently
    // while the factory-issued authority and converted partitions remain
    // fixed. A tenant change is a principal-identity mismatch in this API:
    // VerifiedReadError intentionally has no TenantMismatch variant.
    // ---------------------------------------------------------------------

    let (request, authority, watermarks, registry) = rt05_verified_read_fixture();

    let valid_context = VerifiedReadContext::verify_with_partitions(
        &request,
        &authority,
        &watermarks,
        ("fts5-primary", "vector-primary"),
        &registry,
    )
    .expect("positive control: valid context");
    assert_eq!(valid_context.isolation_key().principal, request.principal);

    let mut wrong_principal = request.clone();
    wrong_principal.principal =
        ResolvedPrincipal::new("mallory", "tenant-a").expect("valid alternate principal");

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_principal,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::PrincipalMismatch)
    );

    let mut wrong_tenant = request.clone();
    wrong_tenant.principal =
        ResolvedPrincipal::new("alice", "tenant-b").expect("valid alternate tenant");

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_tenant,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::PrincipalMismatch),
        "tenant is part of ResolvedPrincipal and maps to PrincipalMismatch"
    );

    let mut unauthorized_scope = request.clone();
    unauthorized_scope.scopes = BTreeSet::from(["scope-private".to_owned()]);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &unauthorized_scope,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::ScopeNotAuthorized)
    );

    let mut wrong_epoch = request.clone();
    wrong_epoch.permission_epoch = PermissionEpoch::new(EPOCH + 1);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_epoch,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::PermissionEpochMismatch)
    );

    let mut wrong_fence = request.clone();
    wrong_fence.fence_cursor = ForgetFenceCursor::new(FENCE + 1);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_fence,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::FenceCursorMismatch)
    );

    let mut wrong_commit = request.clone();
    wrong_commit.commit_cursor = CanonicalCommitCursor::new(COMMIT + 1);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_commit,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::CommitCursorMismatch)
    );

    let mut wrong_generation = request.clone();
    wrong_generation.index_generation = VerifiedIndexGeneration(4);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &wrong_generation,
            &authority,
            &watermarks,
            ("fts5-primary", "vector-primary"),
            &registry,
        ),
        Err(VerifiedReadError::IndexGenerationMismatch)
    );

    // ---------------------------------------------------------------------
    // CandidateRecord: exactly one candidate binding changes per assertion.
    // Every call uses the same successfully verified context.
    // ---------------------------------------------------------------------

    let valid_candidate = rt05_candidate("tenant-a", "scope-a", COMMIT, Some(FENCE), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&valid_candidate)),
        Ok(vec![valid_candidate.clone()])
    );

    let wrong_candidate_tenant = rt05_candidate("tenant-b", "scope-a", COMMIT, Some(FENCE), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&wrong_candidate_tenant)),
        Err(VerifiedReadError::CandidateTenantMismatch)
    );

    let unauthorized_candidate_scope =
        rt05_candidate("tenant-a", "scope-private", COMMIT, Some(FENCE), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&unauthorized_candidate_scope)),
        Err(VerifiedReadError::CandidateScopeNotAuthorized)
    );

    let wrong_candidate_epoch =
        rt05_candidate("tenant-a", "scope-a", COMMIT, Some(FENCE), EPOCH + 1);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&wrong_candidate_epoch)),
        Err(VerifiedReadError::CandidatePermissionEpochMismatch)
    );

    let candidate_behind_fence =
        rt05_candidate("tenant-a", "scope-a", COMMIT, Some(FENCE - 1), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&candidate_behind_fence)),
        Err(VerifiedReadError::CandidateFenceBehind)
    );

    let candidate_beyond_fence =
        rt05_candidate("tenant-a", "scope-a", COMMIT, Some(FENCE + 1), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&candidate_beyond_fence)),
        Err(VerifiedReadError::CandidateBeyondFenceCursor)
    );

    let candidate_beyond_commit =
        rt05_candidate("tenant-a", "scope-a", COMMIT + 1, Some(FENCE), EPOCH);

    assert_eq!(
        valid_context.admit_candidates(std::slice::from_ref(&candidate_beyond_commit)),
        Err(VerifiedReadError::CandidateBeyondCommitCursor)
    );

    println!("RT05_SEVEN_DIMENSION_BINDING_REPLAY_REJECTED");
}
