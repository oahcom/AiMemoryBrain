use super::{
    private, AuthorityKnowledge, AuthorityProvider, AuthorityProviderError, CanonicalCommitCursor,
    ForgetFenceCursor, PermissionEpoch, ResolvedPrincipal, RestoreFenceState,
    VerifiedAuthorityStamp, VerifiedIndexGeneration, VerifiedReadAuthority, VerifiedReadError,
    VerifiedReadRequest,
};
use std::collections::BTreeSet;

/// A failure returned by a trusted composition-root authority port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityPortError {
    /// The authoritative system cannot establish the requested fact.
    Unknown,
    /// The authoritative system could not be reached or queried.
    Unavailable,
    /// The returned data is malformed or internally inconsistent.
    Invalid,
}

pub type AuthorityPortResult<T> = Result<T, AuthorityPortError>;

/// The authorization facts issued together for one principal snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationSnapshot {
    pub scopes: BTreeSet<String>,
    pub permission_epoch: PermissionEpoch,
}

/// Resolves the presented principal against the authoritative identity system.
///
/// Implementations belong to the trusted application composition root.
pub trait IdentityResolver {
    fn resolve(&self, presented: &ResolvedPrincipal) -> AuthorityPortResult<ResolvedPrincipal>;
}

/// Obtains scopes and permission epoch atomically from the authorization system.
pub trait AuthorizationAuthority {
    fn authorization_for(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<AuthorizationSnapshot>;
}

/// Obtains the current forget-fence cursor for the resolved principal.
pub trait ForgetFenceAuthority {
    fn current_fence(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<ForgetFenceCursor>;
}

/// Obtains the current canonical commit cursor for the resolved principal.
pub trait CanonicalCommitAuthority {
    fn current_commit(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<CanonicalCommitCursor>;
}

/// Obtains the verified index generation for the complete authority snapshot.
///
/// Implementations must not return a cached/default generation when the
/// generation corresponding to the supplied snapshot cannot be established.
pub trait VerifiedIndexAuthority {
    fn verified_generation(
        &self,
        principal: &ResolvedPrincipal,
        permission_epoch: PermissionEpoch,
        fence_cursor: ForgetFenceCursor,
        commit_cursor: CanonicalCommitCursor,
    ) -> AuthorityPortResult<VerifiedIndexGeneration>;
}

/// Obtains the authoritative restore-fence state for the resolved principal.
pub trait RestoreFenceAuthority {
    fn restore_fence_state(
        &self,
        principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<RestoreFenceState>;
}

/// Builds provider-issued verified-read authority from trusted runtime ports.
///
/// The factory does not accept caller-supplied stamps or preassembled authority.
/// It queries every port, creates the private stamp internally, and routes that
/// stamp through `VerifiedReadAuthority::from_provider`.
pub struct VerifiedReadAuthorityFactory<'a> {
    identity: &'a dyn IdentityResolver,
    authorization: &'a dyn AuthorizationAuthority,
    forget_fence: &'a dyn ForgetFenceAuthority,
    canonical_commit: &'a dyn CanonicalCommitAuthority,
    verified_index: &'a dyn VerifiedIndexAuthority,
    restore_fence: &'a dyn RestoreFenceAuthority,
}

impl<'a> VerifiedReadAuthorityFactory<'a> {
    pub fn new(
        identity: &'a dyn IdentityResolver,
        authorization: &'a dyn AuthorizationAuthority,
        forget_fence: &'a dyn ForgetFenceAuthority,
        canonical_commit: &'a dyn CanonicalCommitAuthority,
        verified_index: &'a dyn VerifiedIndexAuthority,
        restore_fence: &'a dyn RestoreFenceAuthority,
    ) -> Self {
        Self {
            identity,
            authorization,
            forget_fence,
            canonical_commit,
            verified_index,
            restore_fence,
        }
    }

    /// Obtains a complete authority snapshot.
    ///
    /// No authority is returned if any port is unknown, unavailable, invalid,
    /// or inconsistent with the requested six-dimensional snapshot.
    pub fn build(
        &self,
        request: &VerifiedReadRequest,
    ) -> Result<VerifiedReadAuthority, VerifiedReadError> {
        let provider = FactoryProvider { factory: self };

        let authority = VerifiedReadAuthority::from_provider(&provider, request)?;

        // from_provider validates the stamp's completeness and its principal
        // and scope syntax. These checks bind the issued snapshot to this
        // request rather than merely accepting a complete but unrelated stamp.
        if authority.principal.as_ref() != Some(&request.principal) {
            return Err(VerifiedReadError::PrincipalMismatch);
        }

        let authoritative_scopes = authority
            .scopes
            .as_ref()
            .ok_or(VerifiedReadError::MissingScopes)?;

        if !request.scopes.is_subset(authoritative_scopes) {
            return Err(VerifiedReadError::ScopeNotAuthorized);
        }

        if authority.permission_epoch != Some(request.permission_epoch) {
            return Err(VerifiedReadError::PermissionEpochMismatch);
        }
        if authority.fence_cursor != Some(request.fence_cursor) {
            return Err(VerifiedReadError::FenceCursorMismatch);
        }
        if authority.commit_cursor != Some(request.commit_cursor) {
            return Err(VerifiedReadError::CommitCursorMismatch);
        }
        if authority.index_generation != Some(request.index_generation) {
            return Err(VerifiedReadError::IndexGenerationMismatch);
        }
        match request.restore_fence_state {
            RestoreFenceState::Clear => {}
            RestoreFenceState::RestoreFenced => return Err(VerifiedReadError::RestoreFenceActive),
            RestoreFenceState::Unknown => return Err(VerifiedReadError::RestoreFenceUnknown),
        }
        if authority.restore_fence_state != Some(request.restore_fence_state) {
            return Err(VerifiedReadError::RestoreFenceMismatch);
        }

        Ok(authority)
    }
}

/// This provider is deliberately private to the runtime module tree.
///
/// Its sealed implementation is the only production bridge from external
/// authority ports to the private VerifiedAuthorityStamp.
struct FactoryProvider<'a, 'b> {
    factory: &'a VerifiedReadAuthorityFactory<'b>,
}

impl private::Sealed for FactoryProvider<'_, '_> {}

impl AuthorityProvider for FactoryProvider<'_, '_> {
    fn issue_snapshot(
        &self,
        request: &VerifiedReadRequest,
    ) -> Result<VerifiedAuthorityStamp, AuthorityProviderError> {
        let identity = match self.factory.identity.resolve(&request.principal) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        if identity.principal_id.trim().is_empty() || identity.tenant_id.trim().is_empty() {
            return Err(AuthorityProviderError::InvalidSnapshot);
        }

        let authorization = match self.factory.authorization.authorization_for(&identity) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        if authorization.scopes.is_empty()
            || authorization
                .scopes
                .iter()
                .any(|scope| scope.trim().is_empty())
        {
            return Err(AuthorityProviderError::InvalidSnapshot);
        }

        let fence_cursor = match self.factory.forget_fence.current_fence(&identity) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        let commit_cursor = match self.factory.canonical_commit.current_commit(&identity) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        let index_generation = match self.factory.verified_index.verified_generation(
            &identity,
            authorization.permission_epoch,
            fence_cursor,
            commit_cursor,
        ) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        let restore_fence_state = match self.factory.restore_fence.restore_fence_state(&identity) {
            Ok(value) => value,
            Err(AuthorityPortError::Unknown) => return Ok(unknown_stamp()),
            Err(AuthorityPortError::Unavailable) => {
                return Err(AuthorityProviderError::Unavailable);
            }
            Err(AuthorityPortError::Invalid) => {
                return Err(AuthorityProviderError::InvalidSnapshot);
            }
        };

        Ok(VerifiedAuthorityStamp {
            knowledge: AuthorityKnowledge::Known,
            principal: Some(identity),
            scopes: Some(authorization.scopes),
            permission_epoch: Some(authorization.permission_epoch),
            fence_cursor: Some(fence_cursor),
            commit_cursor: Some(commit_cursor),
            index_generation: Some(index_generation),
            restore_fence_state: Some(restore_fence_state),
        })
    }
}

fn unknown_stamp() -> VerifiedAuthorityStamp {
    VerifiedAuthorityStamp {
        knowledge: AuthorityKnowledge::Unknown,
        principal: None,
        scopes: None,
        permission_epoch: None,
        fence_cursor: None,
        commit_cursor: None,
        index_generation: None,
        restore_fence_state: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Port {
        Identity,
        Authorization,
        ForgetFence,
        CanonicalCommit,
        VerifiedIndex,
        RestoreFence,
    }

    struct MockPorts {
        failure: Option<(Port, AuthorityPortError)>,
        principal: ResolvedPrincipal,
        authorization: AuthorizationSnapshot,
        fence: ForgetFenceCursor,
        commit: CanonicalCommitCursor,
        generation: VerifiedIndexGeneration,
        restore_fence_state: RestoreFenceState,
    }

    impl MockPorts {
        fn healthy() -> Self {
            Self {
                failure: None,
                principal: ResolvedPrincipal::new("alice", "tenant-a").unwrap(),
                authorization: AuthorizationSnapshot {
                    scopes: BTreeSet::from(["memory:read".to_owned()]),
                    permission_epoch: PermissionEpoch::new(7),
                },
                fence: ForgetFenceCursor::new(20),
                commit: CanonicalCommitCursor::new(100),
                generation: VerifiedIndexGeneration(3),
                restore_fence_state: RestoreFenceState::Clear,
            }
        }

        fn check(&self, port: Port) -> AuthorityPortResult<()> {
            match self.failure {
                Some((failed_port, error)) if failed_port == port => Err(error),
                _ => Ok(()),
            }
        }

        fn factory(&self) -> VerifiedReadAuthorityFactory<'_> {
            VerifiedReadAuthorityFactory::new(self, self, self, self, self, self)
        }

        fn request(&self) -> VerifiedReadRequest {
            self.request_for(&self.principal)
        }

        fn request_for(&self, principal: &ResolvedPrincipal) -> VerifiedReadRequest {
            VerifiedReadRequest::new(
                principal.clone(),
                self.authorization.scopes.clone(),
                self.authorization.permission_epoch,
                self.fence,
                self.commit,
                self.generation,
            )
        }
    }

    impl IdentityResolver for MockPorts {
        fn resolve(
            &self,
            _presented: &ResolvedPrincipal,
        ) -> AuthorityPortResult<ResolvedPrincipal> {
            self.check(Port::Identity)?;
            Ok(self.principal.clone())
        }
    }

    impl AuthorizationAuthority for MockPorts {
        fn authorization_for(
            &self,
            _principal: &ResolvedPrincipal,
        ) -> AuthorityPortResult<AuthorizationSnapshot> {
            self.check(Port::Authorization)?;
            Ok(self.authorization.clone())
        }
    }

    impl ForgetFenceAuthority for MockPorts {
        fn current_fence(
            &self,
            _principal: &ResolvedPrincipal,
        ) -> AuthorityPortResult<ForgetFenceCursor> {
            self.check(Port::ForgetFence)?;
            Ok(self.fence)
        }
    }

    impl CanonicalCommitAuthority for MockPorts {
        fn current_commit(
            &self,
            _principal: &ResolvedPrincipal,
        ) -> AuthorityPortResult<CanonicalCommitCursor> {
            self.check(Port::CanonicalCommit)?;
            Ok(self.commit)
        }
    }

    impl VerifiedIndexAuthority for MockPorts {
        fn verified_generation(
            &self,
            _principal: &ResolvedPrincipal,
            _permission_epoch: PermissionEpoch,
            _fence_cursor: ForgetFenceCursor,
            _commit_cursor: CanonicalCommitCursor,
        ) -> AuthorityPortResult<VerifiedIndexGeneration> {
            self.check(Port::VerifiedIndex)?;
            Ok(self.generation)
        }
    }

    impl RestoreFenceAuthority for MockPorts {
        fn restore_fence_state(
            &self,
            _principal: &ResolvedPrincipal,
        ) -> AuthorityPortResult<RestoreFenceState> {
            self.check(Port::RestoreFence)?;
            Ok(self.restore_fence_state)
        }
    }

    #[test]
    fn factory_builds_authority_matching_all_six_request_dimensions() {
        let ports = MockPorts::healthy();
        let request = ports.request();

        let authority = ports.factory().build(&request).unwrap();

        assert_eq!(authority.knowledge, AuthorityKnowledge::Known);
        assert_eq!(authority.principal.as_ref(), Some(&request.principal));
        assert_eq!(authority.scopes.as_ref(), Some(&request.scopes));
        assert_eq!(authority.permission_epoch, Some(request.permission_epoch));
        assert_eq!(authority.fence_cursor, Some(request.fence_cursor));
        assert_eq!(authority.commit_cursor, Some(request.commit_cursor));
        assert_eq!(authority.index_generation, Some(request.index_generation));
        assert_eq!(
            authority.restore_fence_state,
            Some(RestoreFenceState::Clear)
        );
    }

    #[test]
    fn every_unknown_port_fails_as_unknown_authority() {
        let ports_to_fail = [
            Port::Identity,
            Port::Authorization,
            Port::ForgetFence,
            Port::CanonicalCommit,
            Port::VerifiedIndex,
            Port::RestoreFence,
        ];

        for port in ports_to_fail {
            let mut ports = MockPorts::healthy();
            ports.failure = Some((port, AuthorityPortError::Unknown));

            let result = ports.factory().build(&ports.request());

            assert_eq!(
                result,
                Err(VerifiedReadError::UnknownAuthority),
                "unknown result from {port:?} must fail closed"
            );
        }
    }

    #[test]
    fn every_unavailable_port_fails_without_authority() {
        let ports_to_fail = [
            Port::Identity,
            Port::Authorization,
            Port::ForgetFence,
            Port::CanonicalCommit,
            Port::VerifiedIndex,
            Port::RestoreFence,
        ];

        for port in ports_to_fail {
            let mut ports = MockPorts::healthy();
            ports.failure = Some((port, AuthorityPortError::Unavailable));

            let result = ports.factory().build(&ports.request());

            assert_eq!(
                result,
                Err(VerifiedReadError::AuthorityProvider(
                    AuthorityProviderError::Unavailable
                )),
                "unavailable result from {port:?} must not produce authority"
            );
        }
    }

    #[test]
    fn invalid_port_result_fails_without_authority() {
        let ports_to_fail = [
            Port::Identity,
            Port::Authorization,
            Port::ForgetFence,
            Port::CanonicalCommit,
            Port::VerifiedIndex,
            Port::RestoreFence,
        ];

        for port in ports_to_fail {
            let mut ports = MockPorts::healthy();
            ports.failure = Some((port, AuthorityPortError::Invalid));

            let result = ports.factory().build(&ports.request());

            assert_eq!(
                result,
                Err(VerifiedReadError::AuthorityProvider(
                    AuthorityProviderError::InvalidSnapshot
                )),
                "invalid result from {port:?} must not produce authority"
            );
        }
    }

    #[test]
    fn empty_authorization_scopes_fail_closed() {
        let mut ports = MockPorts::healthy();
        ports.authorization.scopes.clear();

        assert_eq!(
            ports.factory().build(&ports.request()),
            Err(VerifiedReadError::AuthorityProvider(
                AuthorityProviderError::InvalidSnapshot
            ))
        );
    }

    #[test]
    fn principal_mismatch_fails_without_authority() {
        let mut ports = MockPorts::healthy();

        // The request carries the original caller identity.
        let request_principal = ResolvedPrincipal::new("alice", "tenant-a").unwrap();

        // The authoritative identity resolver resolves a different principal.
        ports.principal = ResolvedPrincipal::new("mallory", "tenant-a").unwrap();

        let request = ports.request_for(&request_principal);

        assert_eq!(
            ports.factory().build(&request),
            Err(VerifiedReadError::PrincipalMismatch)
        );
    }

    #[test]
    fn requested_scope_outside_authoritative_scope_fails_closed() {
        let ports = MockPorts::healthy();
        let mut request = ports.request();
        request.scopes.insert("memory:admin".to_owned());

        assert_eq!(
            ports.factory().build(&request),
            Err(VerifiedReadError::ScopeNotAuthorized)
        );
    }
}
