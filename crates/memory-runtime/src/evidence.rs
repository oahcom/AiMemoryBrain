#[cfg(all(feature = "test-fixtures", not(debug_assertions)))]
compile_error!("`test-fixtures` feature must not be enabled in release builds");

use memory_authorization::forget_fence::{
    FenceOperation, ForgetFence, ForgetFenceError, ForgetFenceState,
};
use memory_authorization::{
    AuthorizationCapability, AuthorizationEffect, AuthorizationOperation, AuthorizationResourceRef,
    PermissionEpoch, PrincipalRef, TenantRef,
};
use memory_domain::ScopeRef;

/// Errors encountered while issuing Forget fence evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForgetFenceEvidenceError {
    FenceBlocked,
    FenceUnknown,
    FenceUnavailable,
    InvalidResource,
    InvalidOperation,
    InvalidEpoch,
}

/// Evidence of a complete, non-blocking Forget fence evaluation.
///
/// This type cannot be constructed through a struct literal or deserialized.
///
/// ```compile_fail
/// use memory_runtime::ForgetFenceEvidence;
///
/// let _evidence = ForgetFenceEvidence {
///     resource: todo!(),
///     operation: todo!(),
///     permission_epoch: todo!(),
///     observed_commit: 1,
///     state: todo!(),
/// };
/// ```
///
/// Neither `new_unchecked` nor `From<u64>` exists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetFenceEvidence {
    resource: AuthorizationResourceRef,
    operation: FenceOperation,
    permission_epoch: PermissionEpoch,
    observed_commit: u64,
    state: Option<ForgetFenceState>,
}

impl ForgetFenceEvidence {
    pub(crate) fn mint(
        resource: AuthorizationResourceRef,
        operation: FenceOperation,
        epoch: PermissionEpoch,
        commit_cursor: u64,
        state: ForgetFenceState,
    ) -> Result<Self, ForgetFenceEvidenceError> {
        if state != ForgetFenceState::Inactive {
            return Err(ForgetFenceEvidenceError::FenceBlocked);
        }

        Ok(Self {
            resource,
            operation,
            permission_epoch: epoch,
            observed_commit: commit_cursor,
            state: Some(state),
        })
    }

    /// Evaluates the actual fence before issuing evidence.
    pub fn issue(
        fence: &ForgetFence,
        resource: &AuthorizationResourceRef,
        operation: FenceOperation,
        epoch: PermissionEpoch,
        observed_commit: u64,
    ) -> Result<Self, ForgetFenceEvidenceError> {
        let state = fence
            .effective_state(resource)
            .map_err(|error| match error {
                ForgetFenceError::SourceUnavailable => ForgetFenceEvidenceError::FenceUnavailable,
                _ => ForgetFenceEvidenceError::FenceUnknown,
            })?;

        if state == ForgetFenceState::Unknown {
            return Err(ForgetFenceEvidenceError::FenceUnknown);
        }

        if state.is_blocking() {
            return Err(ForgetFenceEvidenceError::FenceBlocked);
        }

        Self::mint(resource.clone(), operation, epoch, observed_commit, state)
    }

    /// Returns the resource whose fence was evaluated.
    pub fn resource(&self) -> &AuthorizationResourceRef {
        &self.resource
    }

    /// Returns the fence operation.
    pub fn operation(&self) -> FenceOperation {
        self.operation
    }

    /// Returns the permission epoch.
    pub fn permission_epoch(&self) -> PermissionEpoch {
        self.permission_epoch
    }

    /// Returns the commit cursor observed during fence evaluation.
    pub fn observed_commit(&self) -> u64 {
        self.observed_commit
    }

    /// Returns the evaluated state, if present.
    pub fn state(&self) -> Option<ForgetFenceState> {
        self.state
    }
}

/// Errors encountered while issuing canonical commit evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitEvidenceError {
    EmptyScope,
    InvalidScope,
    CapabilityDenied,
    UnauthenticatedPrincipal,
    InvalidOperation,
    EpochMismatch,
    InvalidCommitCursor,
    InvalidReceipt,
    ScopeNotGranted,
}

/// The commit receipt fields consumed when issuing commit evidence.
///
/// This is a consumer-side projection of the storage receipt. It deliberately
/// does not expose storage-specific sequence types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitEvidenceReceipt {
    pub memory_id: memory_domain::OpaqueId,
    pub resulting_version_id: memory_domain::OpaqueId,
    pub idempotency_key: String,
}

/// Evidence tying a canonical storage receipt to an authorization decision.
///
/// Fields are private, and no serde or unchecked constructor is provided.
///
/// ```compile_fail
/// use memory_runtime::CommitEvidence;
///
/// let _evidence = CommitEvidence {
///     memory_id: todo!(),
///     commit_id: todo!(),
///     idempotency_key: String::new(),
///     principal: todo!(),
///     tenant: todo!(),
///     scopes: Vec::new(),
///     operation: todo!(),
///     permission_epoch: todo!(),
///     observed_fence: 0,
///     canonical_commit: 0,
/// };
/// ```
///
/// `From<u64>` and `new_unchecked` are intentionally absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitEvidence {
    memory_id: memory_domain::OpaqueId,
    commit_id: memory_domain::OpaqueId,
    idempotency_key: String,
    principal: PrincipalRef,
    tenant: TenantRef,
    scopes: Vec<ScopeRef>,
    operation: AuthorizationOperation,
    permission_epoch: PermissionEpoch,
    observed_fence: u64,
    canonical_commit: u64,
}

impl CommitEvidence {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint(
        receipt: &CommitEvidenceReceipt,
        principal: PrincipalRef,
        tenant: TenantRef,
        scopes: Vec<ScopeRef>,
        operation: AuthorizationOperation,
        epoch: PermissionEpoch,
        fence_cursor: u64,
        canonical_commit: u64,
    ) -> Result<Self, CommitEvidenceError> {
        if scopes.is_empty() {
            return Err(CommitEvidenceError::EmptyScope);
        }

        for scope in &scopes {
            scope
                .validate()
                .map_err(|_| CommitEvidenceError::InvalidScope)?;
        }

        if receipt.idempotency_key.trim().is_empty() {
            return Err(CommitEvidenceError::InvalidReceipt);
        }

        if canonical_commit == 0 {
            return Err(CommitEvidenceError::InvalidCommitCursor);
        }

        let mut unique = Vec::with_capacity(scopes.len());
        for scope in scopes {
            if !unique.contains(&scope) {
                unique.push(scope);
            }
        }

        Ok(Self {
            memory_id: receipt.memory_id.clone(),
            commit_id: receipt.resulting_version_id.clone(),
            idempotency_key: receipt.idempotency_key.clone(),
            principal,
            tenant,
            scopes: unique,
            operation,
            permission_epoch: epoch,
            observed_fence: fence_cursor,
            canonical_commit,
        })
    }

    /// Issues evidence from commit receipt data and an authorization capability.
    pub fn issue(
        receipt: &CommitEvidenceReceipt,
        capability: &AuthorizationCapability,
        tenant: TenantRef,
        scopes: &[ScopeRef],
        epoch: PermissionEpoch,
        observed_fence: u64,
        canonical_commit: u64,
    ) -> Result<Self, CommitEvidenceError> {
        if capability.effect() != AuthorizationEffect::Allow {
            return Err(CommitEvidenceError::CapabilityDenied);
        }

        if !capability.principal_is_authenticated() {
            return Err(CommitEvidenceError::UnauthenticatedPrincipal);
        }

        if !matches!(
            capability.operation(),
            AuthorizationOperation::MemoryWriteVersion
                | AuthorizationOperation::MemoryPublishPrepared
        ) {
            return Err(CommitEvidenceError::InvalidOperation);
        }

        if capability.permission_epoch() != epoch {
            return Err(CommitEvidenceError::EpochMismatch);
        }

        if scopes.is_empty() {
            return Err(CommitEvidenceError::EmptyScope);
        }

        let requested = memory_authorization::ScopeSet::new(scopes.to_vec())
            .map_err(|_| CommitEvidenceError::InvalidScope)?;

        if !requested.is_subset_of(capability.granted_scope_set()) {
            return Err(CommitEvidenceError::ScopeNotGranted);
        }

        if canonical_commit == 0 {
            return Err(CommitEvidenceError::InvalidCommitCursor);
        }

        if receipt.idempotency_key.trim().is_empty()
            || receipt.memory_id.as_str().trim().is_empty()
            || receipt.resulting_version_id.as_str().trim().is_empty()
        {
            return Err(CommitEvidenceError::InvalidReceipt);
        }

        Self::mint(
            receipt,
            capability.principal().clone(),
            tenant,
            scopes.to_vec(),
            capability.operation(),
            epoch,
            observed_fence,
            canonical_commit,
        )
    }

    /// Returns the memory identity.
    pub fn memory_id(&self) -> &memory_domain::OpaqueId {
        &self.memory_id
    }

    /// Returns the committed version identity.
    pub fn commit_id(&self) -> &memory_domain::OpaqueId {
        &self.commit_id
    }

    /// Returns the storage idempotency key.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Returns the principal.
    pub fn principal(&self) -> &PrincipalRef {
        &self.principal
    }

    /// Returns the tenant.
    pub fn tenant(&self) -> &TenantRef {
        &self.tenant
    }

    /// Returns the scopes.
    pub fn scopes(&self) -> &[ScopeRef] {
        &self.scopes
    }

    /// Returns the operation.
    pub fn operation(&self) -> AuthorizationOperation {
        self.operation
    }

    /// Returns the permission epoch.
    pub fn permission_epoch(&self) -> PermissionEpoch {
        self.permission_epoch
    }

    /// Returns the fence cursor observed by the commit.
    pub fn observed_fence(&self) -> u64 {
        self.observed_fence
    }

    /// Returns the caller-supplied canonical commit cursor.
    ///
    /// This is not inferred from the storage commit sequence.
    pub fn canonical_commit(&self) -> u64 {
        self.canonical_commit
    }

    /// Canonical length-prefixed representation used for cross-evidence scope
    /// comparison, preventing delimiter-collision spoofing.
    pub fn canonical_scopes(&self) -> Vec<String> {
        let mut values: Vec<String> = self.scopes.iter().map(encode_canonical_scope).collect();
        values.sort();
        values.dedup();
        values
    }
}

/// Length-prefixed canonical encoding for a `ScopeRef` to prevent delimiter
/// collision attacks (e.g. `scope_id="a:b", ns="c"` vs `scope_id="a", ns="b:c"`).
pub(crate) fn encode_canonical_scope(scope: &ScopeRef) -> String {
    let kind = format!("{:?}", scope.scope_kind);
    let id = scope.scope_id.as_str();
    let ns = scope.namespace_key.as_str();
    format!(
        "{}:{}:{}:{}:{}:{}",
        kind.len(),
        kind,
        id.len(),
        id,
        ns.len(),
        ns
    )
}

/// Test-only fence evidence issuer.
///
/// Does not evaluate a production Forget fence.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn issue_fence_for_test(
    resource: AuthorizationResourceRef,
    operation: FenceOperation,
    epoch: PermissionEpoch,
    observed_commit: u64,
) -> Result<ForgetFenceEvidence, ForgetFenceEvidenceError> {
    ForgetFenceEvidence::mint(
        resource,
        operation,
        epoch,
        observed_commit,
        ForgetFenceState::Inactive,
    )
}

/// Test-only constructor permitting negative fence-state verification.
///
/// This bypasses production fence evaluation and is available only in test
/// builds or with the non-default `test-fixtures` feature.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn issue_fence_for_test_state(
    resource: AuthorizationResourceRef,
    operation: FenceOperation,
    epoch: PermissionEpoch,
    observed_commit: u64,
    state: ForgetFenceState,
) -> ForgetFenceEvidence {
    ForgetFenceEvidence {
        resource,
        operation,
        permission_epoch: epoch,
        observed_commit,
        state: Some(state),
    }
}

/// Test-only commit evidence issuer.
///
/// Does not require a production authorization capability or storage receipt.
#[cfg(any(test, feature = "test-fixtures"))]
#[allow(clippy::too_many_arguments)]
pub fn issue_commit_for_test(
    memory_id: &str,
    commit_id: &str,
    idempotency_key: &str,
    principal: &str,
    tenant: &str,
    scopes: Vec<ScopeRef>,
    operation: AuthorizationOperation,
    epoch: PermissionEpoch,
    observed_fence: u64,
    canonical_commit: u64,
) -> Result<CommitEvidence, CommitEvidenceError> {
    let receipt = CommitEvidenceReceipt {
        memory_id: memory_domain::OpaqueId::new(memory_id)
            .map_err(|_| CommitEvidenceError::InvalidReceipt)?,
        resulting_version_id: memory_domain::OpaqueId::new(commit_id)
            .map_err(|_| CommitEvidenceError::InvalidReceipt)?,
        idempotency_key: idempotency_key.to_owned(),
    };

    let principal =
        PrincipalRef::new(principal).map_err(|_| CommitEvidenceError::InvalidReceipt)?;
    let tenant = TenantRef::new(tenant).map_err(|_| CommitEvidenceError::InvalidReceipt)?;

    CommitEvidence::mint(
        &receipt,
        principal,
        tenant,
        scopes,
        operation,
        epoch,
        observed_fence,
        canonical_commit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_authorization::PermissionEpoch;
    use memory_domain::{OpaqueId, ScopeKind};

    fn resource() -> AuthorizationResourceRef {
        AuthorizationResourceRef::new("memory-a").expect("valid resource")
    }

    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new("scope-a").expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: "user".to_owned(),
        }
    }

    #[test]
    fn fence_issue_accepts_inactive_fence() {
        let fence = ForgetFence::new();
        let evidence = ForgetFenceEvidence::issue(
            &fence,
            &resource(),
            FenceOperation::Read,
            PermissionEpoch::new(1),
            10,
        )
        .expect("inactive fence");

        assert_eq!(evidence.state(), Some(ForgetFenceState::Inactive));
        assert_eq!(evidence.observed_commit(), 10);
    }

    #[test]
    fn fence_issue_rejects_active_fence() {
        let mut fence = ForgetFence::new();
        fence.set_state(resource(), ForgetFenceState::Active);

        assert_eq!(
            ForgetFenceEvidence::issue(
                &fence,
                &resource(),
                FenceOperation::Read,
                PermissionEpoch::new(1),
                10,
            ),
            Err(ForgetFenceEvidenceError::FenceBlocked)
        );
    }

    #[test]
    fn fence_issue_rejects_completed_fence() {
        let mut fence = ForgetFence::new();
        fence.set_state(resource(), ForgetFenceState::Completed);

        assert_eq!(
            ForgetFenceEvidence::issue(
                &fence,
                &resource(),
                FenceOperation::Read,
                PermissionEpoch::new(1),
                10,
            ),
            Err(ForgetFenceEvidenceError::FenceBlocked)
        );
    }

    #[test]
    fn fence_issue_rejects_unknown_fence() {
        let mut fence = ForgetFence::new();
        fence.set_state(resource(), ForgetFenceState::Unknown);

        assert_eq!(
            ForgetFenceEvidence::issue(
                &fence,
                &resource(),
                FenceOperation::Read,
                PermissionEpoch::new(1),
                10,
            ),
            Err(ForgetFenceEvidenceError::FenceUnknown)
        );
    }

    #[test]
    fn fence_issue_rejects_unavailable_source() {
        let mut fence = ForgetFence::new();
        fence.set_source_unavailable(true);

        assert_eq!(
            ForgetFenceEvidence::issue(
                &fence,
                &resource(),
                FenceOperation::Read,
                PermissionEpoch::new(1),
                10,
            ),
            Err(ForgetFenceEvidenceError::FenceUnavailable)
        );
    }

    #[test]
    fn fixture_commit_rejects_empty_scope() {
        assert_eq!(
            issue_commit_for_test(
                "memory-a",
                "version-a",
                "key-a",
                "alice",
                "tenant-a",
                Vec::new(),
                AuthorizationOperation::MemoryWriteVersion,
                PermissionEpoch::new(1),
                10,
                11,
            ),
            Err(CommitEvidenceError::EmptyScope)
        );
    }

    #[test]
    fn fixture_commit_rejects_zero_cursor() {
        assert_eq!(
            issue_commit_for_test(
                "memory-a",
                "version-a",
                "key-a",
                "alice",
                "tenant-a",
                vec![scope()],
                AuthorizationOperation::MemoryWriteVersion,
                PermissionEpoch::new(1),
                10,
                0,
            ),
            Err(CommitEvidenceError::InvalidCommitCursor)
        );
    }

    #[test]
    fn fixture_commit_issues_valid_evidence() {
        let evidence = issue_commit_for_test(
            "memory-a",
            "version-a",
            "key-a",
            "alice",
            "tenant-a",
            vec![scope()],
            AuthorizationOperation::MemoryWriteVersion,
            PermissionEpoch::new(1),
            10,
            11,
        )
        .expect("valid fixture");

        assert_eq!(evidence.canonical_commit(), 11);
        assert_eq!(evidence.observed_fence(), 10);
    }
}
