use std::collections::BTreeSet;

/// Identity claims returned only after a transport authenticator has
/// successfully validated transport credentials.
///
/// This is not `AuthenticatedCaller`. The server converts this value into
/// its private dispatch identity after authentication succeeds.
///
/// Implementations of `TransportAuthenticator` are trusted composition-root
/// components. They must derive these claims from verified transport
/// credentials, never from JSON-RPC parameters or tool arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedTransportIdentity {
    pub principal_id: String,
    pub tenant_id: String,
    pub principal_class: String,
    pub scopes: BTreeSet<String>,
    pub capabilities: BTreeSet<String>,
}

impl AuthenticatedTransportIdentity {
    /// Creates identity claims for a trusted authenticator implementation.
    ///
    /// Calling this constructor does not authenticate a user. The caller
    /// must already have validated the transport credential.
    pub fn from_verified_claims(
        principal_id: impl Into<String>,
        tenant_id: impl Into<String>,
        principal_class: impl Into<String>,
        scopes: impl IntoIterator<Item = String>,
        capabilities: impl IntoIterator<Item = String>,
    ) -> Result<Self, TransportAuthenticationError> {
        let principal_id = principal_id.into();
        let tenant_id = tenant_id.into();
        let principal_class = principal_class.into();
        let scopes = scopes.into_iter().collect::<BTreeSet<_>>();
        let capabilities = capabilities.into_iter().collect::<BTreeSet<_>>();

        if principal_id.trim().is_empty()
            || tenant_id.trim().is_empty()
            || principal_class.trim().is_empty()
            || scopes.iter().any(|scope| scope.trim().is_empty())
            || capabilities
                .iter()
                .any(|capability| capability.trim().is_empty())
        {
            return Err(TransportAuthenticationError::InvalidIdentity);
        }

        Ok(Self {
            principal_id,
            tenant_id,
            principal_class,
            scopes,
            capabilities,
        })
    }
}

/// Fail-closed transport authentication failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportAuthenticationError {
    MissingCredential,
    InvalidCredential,
    InvalidIdentity,
    Unavailable,
}

/// Port implemented by the trusted transport/composition layer.
///
/// The credential bytes must originate outside JSON-RPC request parameters.
/// The implementation is responsible for validating the credential and
/// resolving the identity claims from the authoritative identity source.
///
/// There is deliberately no default implementation.
pub trait TransportAuthenticator: Send + Sync {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError>;
}

/// Runs transport authentication and returns no identity on every failure.
///
/// This helper deliberately erases failure distinctions at the dispatch
/// boundary: unauthenticated callers must not learn whether a credential was
/// unknown, invalid, or temporarily unverifiable.
pub(crate) fn authenticate(
    authenticator: &dyn TransportAuthenticator,
    credential: &[u8],
) -> Option<AuthenticatedTransportIdentity> {
    if credential.is_empty() {
        return None;
    }

    authenticator.authenticate(credential).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AcceptingAuthenticator;

    impl TransportAuthenticator for AcceptingAuthenticator {
        fn authenticate(
            &self,
            credential: &[u8],
        ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
            if credential != b"test-transport-credential" {
                return Err(TransportAuthenticationError::InvalidCredential);
            }

            AuthenticatedTransportIdentity::from_verified_claims(
                "principal-test",
                "tenant-test",
                "memory_reader",
                ["memory.candidates.read".to_owned()],
                ["memory.search_candidates".to_owned()],
            )
        }
    }

    #[test]
    fn verified_claims_reject_empty_identity_dimensions() {
        assert_eq!(
            AuthenticatedTransportIdentity::from_verified_claims(
                "",
                "tenant-test",
                "memory_reader",
                ["memory.candidates.read".to_owned()],
                ["memory.search_candidates".to_owned()],
            ),
            Err(TransportAuthenticationError::InvalidIdentity)
        );

        assert_eq!(
            AuthenticatedTransportIdentity::from_verified_claims(
                "principal-test",
                "",
                "memory_reader",
                ["memory.candidates.read".to_owned()],
                ["memory.search_candidates".to_owned()],
            ),
            Err(TransportAuthenticationError::InvalidIdentity)
        );
    }

    #[test]
    fn authenticator_rejects_missing_or_invalid_credentials() {
        let authenticator = AcceptingAuthenticator;

        assert_eq!(authenticate(&authenticator, b""), None);
        assert_eq!(authenticate(&authenticator, b"wrong"), None);
    }

    #[test]
    fn authenticator_returns_identity_only_after_credential_validation() {
        let authenticator = AcceptingAuthenticator;
        let identity = authenticate(&authenticator, b"test-transport-credential").unwrap();

        assert_eq!(identity.principal_id, "principal-test");
        assert_eq!(identity.tenant_id, "tenant-test");
        assert_eq!(identity.principal_class, "memory_reader");
        assert!(identity.scopes.contains("memory.candidates.read"));
        assert!(identity.capabilities.contains("memory.search_candidates"));
    }
}
