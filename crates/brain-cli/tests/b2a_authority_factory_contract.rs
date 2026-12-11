//! Test-only contract fixture for the 2C-B2a authority composition boundary.
//!
//! This is deliberately an integration-test-only in-memory authority.
//! It is NOT a production identity resolver, authorization service,
//! forget-fence authority, canonical-commit authority, or index authority.
//!
//! Production composition must replace these ports with implementations
//! backed by authoritative identity, authorization, D-fence, canonical
//! commit, and verified-index sources. No production code may depend on
//! this fixture.

use memory_runtime::{
    AuthorityPortError, AuthorityPortResult, AuthorizationAuthority, AuthorizationSnapshot,
    CanonicalCommitAuthority, CanonicalCommitCursor, DerivedIndexWatermark, ForgetFenceAuthority,
    ForgetFenceCursor, IdentityResolver, IndexPartitionKind, PermissionEpoch, ResolvedPrincipal,
    RestoreFenceAuthority, RestoreFenceState, TrustedPartitionRegistry, VerifiedIndexAuthority,
    VerifiedIndexGeneration, VerifiedReadAuthority, VerifiedReadAuthorityFactory,
    VerifiedReadContext, VerifiedReadError, VerifiedReadRequest,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Port {
    Identity,
    Authorization,
    ForgetFence,
    CanonicalCommit,
    VerifiedIndex,
    RestoreFence,
}

/// In-memory fixture used only by this integration test.
///
/// The fixture intentionally returns fixed test values. It has no connection
/// to transport credentials, persistent identity records, authorization
/// grants, SQLite fence tables, or real index partitions.
struct InMemoryAuthority {
    failure: Option<(Port, AuthorityPortError)>,
}

impl InMemoryAuthority {
    fn healthy() -> Self {
        Self { failure: None }
    }

    fn failing(port: Port, error: AuthorityPortError) -> Self {
        Self {
            failure: Some((port, error)),
        }
    }

    fn result<T>(&self, port: Port, value: T) -> AuthorityPortResult<T> {
        match self.failure {
            Some((failed_port, error)) if failed_port == port => Err(error),
            _ => Ok(value),
        }
    }

    fn factory(&self) -> VerifiedReadAuthorityFactory<'_> {
        VerifiedReadAuthorityFactory::new(self, self, self, self, self, self)
    }
}

impl IdentityResolver for InMemoryAuthority {
    fn resolve(&self, presented: &ResolvedPrincipal) -> AuthorityPortResult<ResolvedPrincipal> {
        // Test fixture only: echoing the presented identity is not a
        // production identity-resolution operation.
        self.result(Port::Identity, presented.clone())
    }
}

impl AuthorizationAuthority for InMemoryAuthority {
    fn authorization_for(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<AuthorizationSnapshot> {
        self.result(
            Port::Authorization,
            AuthorizationSnapshot {
                scopes: BTreeSet::from(["memory:read".to_owned()]),
                permission_epoch: PermissionEpoch::new(7),
            },
        )
    }
}

impl ForgetFenceAuthority for InMemoryAuthority {
    fn current_fence(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<ForgetFenceCursor> {
        self.result(Port::ForgetFence, ForgetFenceCursor::new(20))
    }
}

impl CanonicalCommitAuthority for InMemoryAuthority {
    fn current_commit(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<CanonicalCommitCursor> {
        self.result(Port::CanonicalCommit, CanonicalCommitCursor::new(100))
    }
}

impl VerifiedIndexAuthority for InMemoryAuthority {
    fn verified_generation(
        &self,
        _principal: &ResolvedPrincipal,
        _permission_epoch: PermissionEpoch,
        _fence_cursor: ForgetFenceCursor,
        _commit_cursor: CanonicalCommitCursor,
    ) -> AuthorityPortResult<VerifiedIndexGeneration> {
        self.result(Port::VerifiedIndex, VerifiedIndexGeneration(3))
    }
}

impl RestoreFenceAuthority for InMemoryAuthority {
    fn restore_fence_state(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<RestoreFenceState> {
        self.result(Port::RestoreFence, RestoreFenceState::Clear)
    }
}

fn request() -> VerifiedReadRequest {
    VerifiedReadRequest::new(
        ResolvedPrincipal::new("test-principal", "test-tenant")
            .expect("test principal and tenant should be syntactically valid"),
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(7),
        ForgetFenceCursor::new(20),
        CanonicalCommitCursor::new(100),
        VerifiedIndexGeneration(3),
    )
}

struct TestPartitionRegistry;

impl TrustedPartitionRegistry for TestPartitionRegistry {
    fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind> {
        match partition_id {
            "fts5-main" => Some(IndexPartitionKind::Fts5),
            "vector-main" => Some(IndexPartitionKind::Vector),
            _ => None,
        }
    }
}

fn matching_watermarks(authority: &VerifiedReadAuthority) -> Vec<DerivedIndexWatermark> {
    let persisted = [
        memory_runtime::IndexWatermark {
            partition_id: "fts5-main".to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: Some(PermissionEpoch::new(7)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        },
        memory_runtime::IndexWatermark {
            partition_id: "vector-main".to_owned(),
            partition_kind: IndexPartitionKind::Vector,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: Some(PermissionEpoch::new(7)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        },
    ];

    memory_runtime::convert_persisted_watermarks(&persisted, authority, &TestPartitionRegistry)
        .expect("trusted authority and registry convert persisted watermarks")
}
#[test]
fn test_only_in_memory_authority_builds_a_complete_matching_snapshot() {
    let ports = InMemoryAuthority::healthy();
    let request = request();

    let authority = ports
        .factory()
        .build(&request)
        .expect("all five healthy test ports should produce a matching authority");

    let context = VerifiedReadContext::verify_with_partitions(
        &request,
        &authority,
        &matching_watermarks(&authority),
        ("fts5-main", "vector-main"),
        &TestPartitionRegistry,
    );
    let context = context.expect("matching authority and partition watermarks should be admitted");
    let isolation_key = context.isolation_key();

    assert_eq!(isolation_key.principal, request.principal);
    assert_eq!(isolation_key.scopes, request.scopes);
    assert_eq!(isolation_key.permission_epoch, request.permission_epoch);
    assert_eq!(isolation_key.fence_cursor, request.fence_cursor);
    assert_eq!(isolation_key.commit_cursor, request.commit_cursor);
    assert_eq!(isolation_key.index_generation, request.index_generation);
}

#[test]
fn every_dimension_mismatch_between_request_and_authority_is_rejected() {
    let ports = InMemoryAuthority::healthy();
    let request = request();
    let authority = ports
        .factory()
        .build(&request)
        .expect("healthy test ports should build an authority");

    let mismatched_requests = [
        VerifiedReadRequest::new(
            ResolvedPrincipal::new("other-principal", "test-tenant")
                .expect("other principal and tenant should be syntactically valid"),
            request.scopes.clone(),
            request.permission_epoch,
            request.fence_cursor,
            request.commit_cursor,
            request.index_generation,
        ),
        VerifiedReadRequest::new(
            request.principal.clone(),
            BTreeSet::from(["memory:write".to_owned()]),
            request.permission_epoch,
            request.fence_cursor,
            request.commit_cursor,
            request.index_generation,
        ),
        VerifiedReadRequest::new(
            request.principal.clone(),
            request.scopes.clone(),
            PermissionEpoch::new(8),
            request.fence_cursor,
            request.commit_cursor,
            request.index_generation,
        ),
        VerifiedReadRequest::new(
            request.principal.clone(),
            request.scopes.clone(),
            request.permission_epoch,
            ForgetFenceCursor::new(21),
            request.commit_cursor,
            request.index_generation,
        ),
        VerifiedReadRequest::new(
            request.principal.clone(),
            request.scopes.clone(),
            request.permission_epoch,
            request.fence_cursor,
            CanonicalCommitCursor::new(101),
            request.index_generation,
        ),
        VerifiedReadRequest::new(
            request.principal.clone(),
            request.scopes.clone(),
            request.permission_epoch,
            request.fence_cursor,
            request.commit_cursor,
            VerifiedIndexGeneration(4),
        ),
    ];

    for mismatched_request in &mismatched_requests {
        assert!(
            VerifiedReadContext::verify_with_partitions(
                mismatched_request,
                &authority,
                &matching_watermarks(&authority),
                ("fts5-main", "vector-main"),
                &TestPartitionRegistry,
            )
            .is_err(),
            "every per-dimension request mismatch must be rejected"
        );
    }
}

#[test]
fn every_authority_port_fails_closed_for_unknown_unavailable_and_invalid() {
    let ports = [
        Port::Identity,
        Port::Authorization,
        Port::ForgetFence,
        Port::CanonicalCommit,
        Port::VerifiedIndex,
        Port::RestoreFence,
    ];

    let failures = [
        (
            AuthorityPortError::Unknown,
            Err(VerifiedReadError::UnknownAuthority),
        ),
        (
            AuthorityPortError::Unavailable,
            Err(VerifiedReadError::AuthorityProvider(
                memory_runtime::AuthorityProviderError::Unavailable,
            )),
        ),
        (
            AuthorityPortError::Invalid,
            Err(VerifiedReadError::AuthorityProvider(
                memory_runtime::AuthorityProviderError::InvalidSnapshot,
            )),
        ),
    ];

    for port in ports {
        for (failure, expected) in &failures {
            let authority = InMemoryAuthority::failing(port, *failure);
            let result = authority.factory().build(&request());

            assert_eq!(
                &result, expected,
                "port {port:?} returning {failure:?} must not produce authority"
            );
        }
    }
}
