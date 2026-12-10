use std::collections::BTreeSet;

use crate::evidence::{encode_canonical_scope, CommitEvidence, ForgetFenceEvidence};

use memory_authorization::forget_fence::{FenceOperation, ForgetFenceState};
use memory_authorization::{AuthorizationEvidence, AuthorizationOperation};

use crate::{CanonicalCommitCursor, ForgetFenceCursor, ResolvedPrincipal, VerifiedReadAuthority};

/// Errors produced by cross-evidence verification.
///
/// Each dimension has an independent failure category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceVerificationError {
    UnknownField,
    MissingField,

    PrincipalMismatch,
    TenantMismatch,
    ScopeMismatch,
    OperationMismatch,
    PermissionEpochMismatch,
    ResourceMismatch,

    EpochExpired,
    FenceBlocked,
    CommitBehindFence,
    InvalidCanonicalCommit,
    InvalidPrincipal,
    InvalidTenant,
}

/// Converts an authorization operation into its Forget fence operation.
fn expected_fence_operation(operation: AuthorizationOperation) -> Option<FenceOperation> {
    match operation {
        AuthorizationOperation::MemoryCreate
        | AuthorizationOperation::MemoryWriteVersion
        | AuthorizationOperation::MemoryPrepareVersion
        | AuthorizationOperation::MemoryPublishPrepared
        | AuthorizationOperation::MemoryResolveIdempotency
        | AuthorizationOperation::MemoryForget
        | AuthorizationOperation::MemoryForgetVersion => Some(FenceOperation::Write),

        AuthorizationOperation::MemoryReadVersion
        | AuthorizationOperation::MemoryReadAggregate
        | AuthorizationOperation::MemoryListChanges
        | AuthorizationOperation::PublicationReadState
        | AuthorizationOperation::EventReadStatus
        | AuthorizationOperation::EventReplay => Some(FenceOperation::Read),
    }
}

fn canonical_scopes_equal(authorization: &AuthorizationEvidence, commit: &CommitEvidence) -> bool {
    let left: BTreeSet<String> = authorization
        .scopes()
        .iter()
        .map(encode_canonical_scope)
        .collect();
    let right: BTreeSet<String> = commit.scopes().iter().map(encode_canonical_scope).collect();

    !left.is_empty() && left == right
}

impl VerifiedReadAuthority {
    /// Verifies authorization, Forget fence and canonical commit evidence.
    ///
    /// This method verifies seven dimensions:
    ///
    /// 1. Principal
    /// 2. Tenant
    /// 3. Scope
    /// 4. Operation
    /// 5. Permission epoch
    /// 6. Forget fence
    /// 7. Canonical commit
    ///
    /// The evidence values must have been minted by their respective
    /// crate-internal trusted issuance paths.
    ///
    /// This method does not establish index-generation binding.
    /// The returned authority therefore always has `index_generation: None`.
    /// Consumers requiring verified indexes must subsequently use
    /// `verify_with_partitions`.
    pub fn verify(
        auth: &AuthorizationEvidence,
        fence: &ForgetFenceEvidence,
        commit: &CommitEvidence,
    ) -> Result<Self, EvidenceVerificationError> {
        if auth.principal().as_str().trim().is_empty()
            || commit.principal().as_str().trim().is_empty()
            || fence.resource().as_str().trim().is_empty()
        {
            return Err(EvidenceVerificationError::MissingField);
        }

        if auth.tenant().as_str().trim().is_empty() || commit.tenant().as_str().trim().is_empty() {
            return Err(EvidenceVerificationError::MissingField);
        }

        if auth.scopes().is_empty() || commit.scopes().is_empty() {
            return Err(EvidenceVerificationError::MissingField);
        }

        if auth.principal() != commit.principal() {
            return Err(EvidenceVerificationError::PrincipalMismatch);
        }

        if auth.tenant() != commit.tenant() {
            return Err(EvidenceVerificationError::TenantMismatch);
        }

        if !canonical_scopes_equal(auth, commit) {
            return Err(EvidenceVerificationError::ScopeMismatch);
        }

        if fence.resource().as_str() != commit.memory_id().as_str() {
            return Err(EvidenceVerificationError::ResourceMismatch);
        }

        // VerifiedReadAuthority authorizes read operations only; the commit
        // evidence records the underlying canonical write commit.
        if expected_fence_operation(auth.operation()) != Some(FenceOperation::Read)
            || fence.operation() != FenceOperation::Read
            || !matches!(
                commit.operation(),
                AuthorizationOperation::MemoryCreate
                    | AuthorizationOperation::MemoryWriteVersion
                    | AuthorizationOperation::MemoryPublishPrepared
            )
        {
            return Err(EvidenceVerificationError::OperationMismatch);
        }

        let auth_epoch = auth.permission_epoch();
        let fence_epoch = fence.permission_epoch();
        let commit_epoch = commit.permission_epoch();

        if auth_epoch != fence_epoch || auth_epoch != commit_epoch {
            if auth_epoch.value() < fence_epoch.value() && auth_epoch.value() < commit_epoch.value()
            {
                return Err(EvidenceVerificationError::EpochExpired);
            }

            return Err(EvidenceVerificationError::PermissionEpochMismatch);
        }

        let state = fence
            .state()
            .ok_or(EvidenceVerificationError::UnknownField)?;

        if state == ForgetFenceState::Unknown {
            return Err(EvidenceVerificationError::UnknownField);
        }

        if state != ForgetFenceState::Inactive {
            return Err(EvidenceVerificationError::FenceBlocked);
        }

        if commit.canonical_commit() == 0 {
            return Err(EvidenceVerificationError::InvalidCanonicalCommit);
        }

        // The Forget fence observation must be at or ahead of the canonical
        // commit being read (`commit.canonical_commit() <= fence.observed_commit()`),
        // otherwise the fence does not cover the commit.
        if commit.canonical_commit() > fence.observed_commit() {
            return Err(EvidenceVerificationError::CommitBehindFence);
        }

        let principal = ResolvedPrincipal::new(auth.principal().as_str(), auth.tenant().as_str())
            .map_err(|_| {
            if auth.principal().as_str().trim().is_empty() {
                EvidenceVerificationError::InvalidPrincipal
            } else {
                EvidenceVerificationError::InvalidTenant
            }
        })?;

        let scopes: BTreeSet<String> = auth.scopes().iter().map(encode_canonical_scope).collect();

        if scopes.is_empty() {
            return Err(EvidenceVerificationError::MissingField);
        }

        Ok(Self::from_bound_evidence(
            principal,
            scopes,
            auth_epoch,
            ForgetFenceCursor::new(commit.observed_fence()),
            CanonicalCommitCursor::new(commit.canonical_commit()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        evidence::{issue_commit_for_test, issue_fence_for_test, issue_fence_for_test_state},
        IndexPartitionKind, TrustedPartitionRegistry, VerifiedIndexGeneration, VerifiedReadContext,
        VerifiedReadError, VerifiedReadRequest,
    };

    use memory_authorization::forget_fence::FenceOperation;
    use memory_authorization::{
        issue_for_test as issue_authorization_for_test, AuthorizationOperation, PermissionEpoch,
    };
    use memory_domain::{OpaqueId, ScopeKind, ScopeRef};

    const EPOCH: u64 = 7;
    const FENCE: u64 = 20;
    const COMMIT: u64 = 100;

    fn scope(id: &str) -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new(id).expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: "user".to_owned(),
        }
    }

    fn auth(
        principal: &str,
        tenant: &str,
        scopes: Vec<ScopeRef>,
        operation: AuthorizationOperation,
        epoch: u64,
    ) -> AuthorizationEvidence {
        issue_authorization_for_test(
            principal,
            tenant,
            scopes,
            operation,
            PermissionEpoch::new(epoch),
        )
        .expect("valid authorization fixture")
    }

    fn fence(operation: FenceOperation, epoch: u64, observed_commit: u64) -> ForgetFenceEvidence {
        issue_fence_for_test(
            memory_authorization::AuthorizationResourceRef::new("memory-a")
                .expect("valid resource"),
            operation,
            PermissionEpoch::new(epoch),
            observed_commit,
        )
        .expect("valid fence fixture")
    }

    fn commit(
        principal: &str,
        tenant: &str,
        scopes: Vec<ScopeRef>,
        operation: AuthorizationOperation,
        epoch: u64,
        observed_fence: u64,
        canonical_commit: u64,
    ) -> CommitEvidence {
        issue_commit_for_test(
            "memory-a",
            "version-a",
            "idempotency-a",
            principal,
            tenant,
            scopes,
            operation,
            PermissionEpoch::new(epoch),
            observed_fence,
            canonical_commit,
        )
        .expect("valid commit fixture")
    }

    fn happy_evidence() -> (AuthorizationEvidence, ForgetFenceEvidence, CommitEvidence) {
        (
            auth(
                "alice",
                "tenant-a",
                vec![scope("scope-a")],
                AuthorizationOperation::MemoryReadVersion,
                EPOCH,
            ),
            fence(FenceOperation::Read, EPOCH, COMMIT),
            commit(
                "alice",
                "tenant-a",
                vec![scope("scope-a")],
                AuthorizationOperation::MemoryWriteVersion,
                EPOCH,
                FENCE,
                COMMIT,
            ),
        )
    }

    #[test]
    fn verify_accepts_three_consistent_evidence_values() {
        let (auth, fence, commit) = happy_evidence();

        assert!(VerifiedReadAuthority::verify(&auth, &fence, &commit).is_ok());
    }

    #[test]
    fn principal_dimension_rejects_mismatch() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "bob",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::PrincipalMismatch)
        );
    }

    #[test]
    fn tenant_dimension_rejects_mismatch() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-b",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::TenantMismatch)
        );
    }

    #[test]
    fn scope_dimension_rejects_mismatch() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-b")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::ScopeMismatch)
        );
    }

    #[test]
    fn operation_dimension_rejects_mismatch() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Write, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::OperationMismatch)
        );
    }

    #[test]
    fn permission_epoch_dimension_rejects_mismatch() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH + 1,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::PermissionEpochMismatch)
        );
    }

    #[test]
    fn forget_fence_dimension_rejects_blocked_state() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );

        let fence = issue_fence_for_test_state(
            memory_authorization::AuthorizationResourceRef::new("memory-a")
                .expect("valid resource"),
            FenceOperation::Read,
            PermissionEpoch::new(EPOCH),
            COMMIT,
            ForgetFenceState::Active,
        );

        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::FenceBlocked)
        );
    }

    #[test]
    fn forget_fence_dimension_rejects_unknown_state() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );

        let fence = issue_fence_for_test_state(
            memory_authorization::AuthorizationResourceRef::new("memory-a")
                .expect("valid resource"),
            FenceOperation::Read,
            PermissionEpoch::new(EPOCH),
            COMMIT,
            ForgetFenceState::Unknown,
        );

        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::UnknownField)
        );
    }

    #[test]
    fn canonical_commit_dimension_rejects_commit_behind_fence() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT - 1);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::CommitBehindFence)
        );
    }

    #[test]
    fn older_epoch_is_expired() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH - 1,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::EpochExpired)
        );
    }

    #[test]
    fn resource_mismatch_between_fence_and_commit_is_rejected() {
        let auth = auth(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = issue_fence_for_test(
            memory_authorization::AuthorizationResourceRef::new("memory-other")
                .expect("valid resource"),
            FenceOperation::Read,
            PermissionEpoch::new(EPOCH),
            COMMIT,
        )
        .expect("valid fence fixture");
        let commit = commit(
            "alice",
            "tenant-a",
            vec![scope("scope-a")],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );

        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::ResourceMismatch)
        );
    }

    #[test]
    fn length_prefixed_canonical_scopes_prevent_delimiter_collision() {
        let left = ScopeRef {
            scope_id: OpaqueId::new("a:b").expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: "c".to_owned(),
        };
        let right = ScopeRef {
            scope_id: OpaqueId::new("a").expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: "b:c".to_owned(),
        };
        let auth = auth(
            "alice",
            "tenant-a",
            vec![left],
            AuthorizationOperation::MemoryReadVersion,
            EPOCH,
        );
        let fence = fence(FenceOperation::Read, EPOCH, COMMIT);
        let commit = commit(
            "alice",
            "tenant-a",
            vec![right],
            AuthorizationOperation::MemoryWriteVersion,
            EPOCH,
            FENCE,
            COMMIT,
        );
        assert_eq!(
            VerifiedReadAuthority::verify(&auth, &fence, &commit),
            Err(EvidenceVerificationError::ScopeMismatch)
        );
    }

    struct EmptyRegistry;

    impl TrustedPartitionRegistry for EmptyRegistry {
        fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind> {
            match partition_id {
                "fts" => Some(IndexPartitionKind::Fts5),
                "vector" => Some(IndexPartitionKind::Vector),
                _ => None,
            }
        }
    }

    #[test]
    fn verified_evidence_does_not_fabricate_index_generation() {
        let (auth, fence, commit) = happy_evidence();
        let authority =
            VerifiedReadAuthority::verify(&auth, &fence, &commit).expect("evidence verification");

        let request = VerifiedReadRequest::new(
            ResolvedPrincipal::new("alice", "tenant-a").expect("valid principal"),
            BTreeSet::from(["User:scope-a:user".to_owned()]),
            PermissionEpoch::new(EPOCH),
            ForgetFenceCursor::new(FENCE),
            CanonicalCommitCursor::new(COMMIT),
            VerifiedIndexGeneration(1),
        );

        let conversion_request = VerifiedReadRequest::new(
            request.principal.clone(),
            request.scopes.clone(),
            request.permission_epoch,
            request.fence_cursor,
            request.commit_cursor,
            VerifiedIndexGeneration(1),
        );
        let conversion_authority = crate::verified_read::test_authority_for(&conversion_request);
        let persisted = [
            crate::IndexWatermark {
                partition_id: "fts".to_owned(),
                partition_kind: IndexPartitionKind::Fts5,
                applied_through: CanonicalCommitCursor::new(COMMIT),
                applied_fence_cursor: Some(ForgetFenceCursor::new(FENCE)),
                permission_epoch: Some(PermissionEpoch::new(EPOCH)),
                applied_lifecycle_cursor: None,
                index_generation: 1,
                schema_version: None,
                has_gap: false,
            },
            crate::IndexWatermark {
                partition_id: "vector".to_owned(),
                partition_kind: IndexPartitionKind::Vector,
                applied_through: CanonicalCommitCursor::new(COMMIT),
                applied_fence_cursor: Some(ForgetFenceCursor::new(FENCE)),
                permission_epoch: Some(PermissionEpoch::new(EPOCH)),
                applied_lifecycle_cursor: None,
                index_generation: 1,
                schema_version: None,
                has_gap: false,
            },
        ];
        let converted =
            crate::convert_persisted_watermarks(&persisted, &conversion_authority, &EmptyRegistry)
                .expect("test authority and registry convert persisted watermarks");

        let result = VerifiedReadContext::verify_with_partitions(
            &request,
            &authority,
            &converted,
            ("fts", "vector"),
            &EmptyRegistry,
        );

        assert_eq!(result, Err(VerifiedReadError::MissingIndexGeneration));
    }
}
