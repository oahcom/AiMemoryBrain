use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Identity claims returned only after a transport authenticator has
/// successfully validated transport credentials.
///
/// This is not `AuthenticatedCaller`. The server converts this value into
/// its private dispatch identity after authentication succeeds.
///
/// Implementations of `TransportAuthenticator` are trusted composition-root
/// components. They must derive these claims from verified transport
/// credentials, never from JSON-RPC parameters or tool arguments.
///
/// All fields are private so callers outside this module cannot forge or
/// mutate an identity by bypassing [`Self::from_verified_claims`].
///
/// ```compile_fail
/// use std::collections::BTreeSet;
/// use bmcp_server::AuthenticatedTransportIdentity;
///
/// let _forged = AuthenticatedTransportIdentity {
///     principal_id: "forged".to_owned(),
///     tenant_id: "tenant-a".to_owned(),
///     principal_class: "memory_reader".to_owned(),
///     scopes: BTreeSet::new(),
///     capabilities: BTreeSet::new(),
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedTransportIdentity {
    principal_id: String,
    tenant_id: String,
    principal_class: String,
    scopes: BTreeSet<String>,
    capabilities: BTreeSet<String>,
    issuer_ref: Option<String>,
    audience: Option<String>,
    permission_epoch: Option<u64>,
    expires_at_epoch_ms: Option<u64>,
    request_nonce: Option<String>,
    scope_bindings: BTreeMap<String, String>,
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
            issuer_ref: None,
            audience: None,
            permission_epoch: None,
            expires_at_epoch_ms: None,
            request_nonce: None,
            scope_bindings: BTreeMap::new(),
        })
    }

    /// Creates zero-trust identity claims with full security context metadata
    /// (issuer, audience, permission epoch, expiry, single-use nonce, and
    /// additional scope bindings such as `user`, `project`, or `session`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_verified_claims_with_context(
        principal_id: impl Into<String>,
        tenant_id: impl Into<String>,
        principal_class: impl Into<String>,
        scopes: impl IntoIterator<Item = String>,
        capabilities: impl IntoIterator<Item = String>,
        issuer_ref: Option<String>,
        audience: Option<String>,
        permission_epoch: Option<u64>,
        expires_at_epoch_ms: Option<u64>,
        request_nonce: Option<String>,
        scope_bindings: BTreeMap<String, String>,
    ) -> Result<Self, TransportAuthenticationError> {
        let mut identity = Self::from_verified_claims(
            principal_id,
            tenant_id,
            principal_class,
            scopes,
            capabilities,
        )?;

        if issuer_ref.as_deref().is_some_and(|v| v.trim().is_empty())
            || audience.as_deref().is_some_and(|v| v.trim().is_empty())
            || request_nonce
                .as_deref()
                .is_some_and(|v| v.trim().is_empty())
            || scope_bindings
                .iter()
                .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
        {
            return Err(TransportAuthenticationError::InvalidIdentity);
        }

        identity.issuer_ref = issuer_ref;
        identity.audience = audience;
        identity.permission_epoch = permission_epoch;
        identity.expires_at_epoch_ms = expires_at_epoch_ms;
        identity.request_nonce = request_nonce;
        identity.scope_bindings = scope_bindings;
        Ok(identity)
    }

    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn principal_class(&self) -> &str {
        &self.principal_class
    }

    pub fn scopes(&self) -> &BTreeSet<String> {
        &self.scopes
    }

    pub fn capabilities(&self) -> &BTreeSet<String> {
        &self.capabilities
    }

    pub fn issuer_ref(&self) -> Option<&str> {
        self.issuer_ref.as_deref()
    }

    pub fn audience(&self) -> Option<&str> {
        self.audience.as_deref()
    }

    pub fn permission_epoch(&self) -> Option<u64> {
        self.permission_epoch
    }

    pub fn expires_at_epoch_ms(&self) -> Option<u64> {
        self.expires_at_epoch_ms
    }

    pub fn request_nonce(&self) -> Option<&str> {
        self.request_nonce.as_deref()
    }

    pub fn scope_bindings(&self) -> &BTreeMap<String, String> {
        &self.scope_bindings
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        String,
        String,
        String,
        BTreeSet<String>,
        BTreeSet<String>,
        BTreeMap<String, String>,
    ) {
        (
            self.principal_id,
            self.tenant_id,
            self.principal_class,
            self.scopes,
            self.capabilities,
            self.scope_bindings,
        )
    }
}

/// Fail-closed transport authentication failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportAuthenticationError {
    MissingCredential,
    InvalidCredential,
    InvalidIdentity,
    ExpiredCredential,
    AudienceMismatch,
    EpochRollback,
    ReplayedNonce,
    Unavailable,
}

/// Bounded single-use nonce store to reject credential replays fail-closed.
#[derive(Debug)]
pub struct ReplayGuard {
    max_entries: usize,
    state: Mutex<(VecDeque<String>, HashSet<String>)>,
}

impl ReplayGuard {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            state: Mutex::new((VecDeque::new(), HashSet::new())),
        }
    }

    /// Records `nonce` once; returns `Err(ReplayedNonce)` if already seen or
    /// `Err(InvalidIdentity)` if blank.
    pub fn consume_once(&self, nonce: &str) -> Result<(), TransportAuthenticationError> {
        if nonce.trim().is_empty() {
            return Err(TransportAuthenticationError::InvalidIdentity);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| TransportAuthenticationError::Unavailable)?;
        let (order, seen) = &mut *guard;
        if seen.contains(nonce) {
            return Err(TransportAuthenticationError::ReplayedNonce);
        }
        if order.len() >= self.max_entries {
            if let Some(evicted) = order.pop_front() {
                seen.remove(&evicted);
            }
        }
        let owned = nonce.to_owned();
        order.push_back(owned.clone());
        seen.insert(owned);
        Ok(())
    }
}

/// Zero-trust transport authentication verification policy.
#[derive(Debug, Default)]
pub struct TransportAuthPolicy {
    pub expected_audience: Option<String>,
    pub min_permission_epoch: Option<u64>,
    pub require_expiry: bool,
    pub require_nonce: bool,
    pub replay_guard: Option<ReplayGuard>,
}

impl TransportAuthPolicy {
    pub fn validate(
        &self,
        identity: &AuthenticatedTransportIdentity,
        now_epoch_ms: u64,
    ) -> Result<(), TransportAuthenticationError> {
        if let Some(expected_aud) = self.expected_audience.as_deref() {
            if identity.audience() != Some(expected_aud) {
                return Err(TransportAuthenticationError::AudienceMismatch);
            }
        }

        if let Some(min_epoch) = self.min_permission_epoch {
            match identity.permission_epoch() {
                Some(epoch) if epoch >= min_epoch => {}
                _ => return Err(TransportAuthenticationError::EpochRollback),
            }
        }

        match identity.expires_at_epoch_ms() {
            Some(expires_at) if expires_at <= now_epoch_ms => {
                return Err(TransportAuthenticationError::ExpiredCredential);
            }
            None if self.require_expiry => {
                return Err(TransportAuthenticationError::ExpiredCredential);
            }
            _ => {}
        }

        match identity.request_nonce() {
            Some(nonce) => {
                if let Some(guard) = &self.replay_guard {
                    guard.consume_once(nonce)?;
                }
            }
            None if self.require_nonce => {
                return Err(TransportAuthenticationError::InvalidIdentity);
            }
            None => {}
        }

        Ok(())
    }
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

/// Runs transport authentication and enforces zero-trust policy checks
/// (audience, permission epoch, expiry, and nonce replay). Any failure
/// returns `None` to avoid leaking failure distinctions.
pub(crate) fn authenticate_with_policy(
    authenticator: &dyn TransportAuthenticator,
    credential: &[u8],
    policy: &TransportAuthPolicy,
) -> Option<AuthenticatedTransportIdentity> {
    let identity = authenticate(authenticator, credential)?;
    let now_epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())?;
    policy.validate(&identity, now_epoch_ms).ok()?;
    Some(identity)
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

        assert_eq!(identity.principal_id(), "principal-test");
        assert_eq!(identity.tenant_id(), "tenant-test");
        assert_eq!(identity.principal_class(), "memory_reader");
        assert!(identity.scopes().contains("memory.candidates.read"));
        assert!(identity.capabilities().contains("memory.search_candidates"));
    }

    #[test]
    fn zero_trust_policy_rejects_expired_wrong_audience_epoch_rollback_and_replay() {
        let mut bindings = BTreeMap::new();
        bindings.insert("user".to_owned(), "user-1".to_owned());

        let valid = AuthenticatedTransportIdentity::from_verified_claims_with_context(
            "principal-1",
            "tenant-1",
            "memory_reader",
            ["memory.verified.read".to_owned()],
            ["memory.read_verified".to_owned()],
            Some("issuer-prod".to_owned()),
            Some("bmcp-server".to_owned()),
            Some(5),
            Some(2_000),
            Some("nonce-abc".to_owned()),
            bindings,
        )
        .unwrap();

        let policy = TransportAuthPolicy {
            expected_audience: Some("bmcp-server".to_owned()),
            min_permission_epoch: Some(5),
            require_expiry: true,
            require_nonce: true,
            replay_guard: Some(ReplayGuard::new(16)),
        };

        // First use before expiry succeeds.
        assert_eq!(policy.validate(&valid, 1_500), Ok(()));
        // Replay of the same nonce fails closed.
        assert_eq!(
            policy.validate(&valid, 1_500),
            Err(TransportAuthenticationError::ReplayedNonce)
        );
        // Expired credential fails closed.
        let expired = AuthenticatedTransportIdentity::from_verified_claims_with_context(
            "principal-1",
            "tenant-1",
            "memory_reader",
            ["memory.verified.read".to_owned()],
            ["memory.read_verified".to_owned()],
            Some("issuer-prod".to_owned()),
            Some("bmcp-server".to_owned()),
            Some(5),
            Some(1_000),
            Some("nonce-def".to_owned()),
            BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            policy.validate(&expired, 1_000),
            Err(TransportAuthenticationError::ExpiredCredential)
        );
        // Wrong audience fails closed.
        let wrong_aud = AuthenticatedTransportIdentity::from_verified_claims_with_context(
            "principal-1",
            "tenant-1",
            "memory_reader",
            ["memory.verified.read".to_owned()],
            ["memory.read_verified".to_owned()],
            Some("issuer-prod".to_owned()),
            Some("other-service".to_owned()),
            Some(5),
            Some(2_000),
            Some("nonce-ghi".to_owned()),
            BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            policy.validate(&wrong_aud, 1_500),
            Err(TransportAuthenticationError::AudienceMismatch)
        );
        // Rolled-back permission epoch fails closed.
        let stale_epoch = AuthenticatedTransportIdentity::from_verified_claims_with_context(
            "principal-1",
            "tenant-1",
            "memory_reader",
            ["memory.verified.read".to_owned()],
            ["memory.read_verified".to_owned()],
            Some("issuer-prod".to_owned()),
            Some("bmcp-server".to_owned()),
            Some(4),
            Some(2_000),
            Some("nonce-jkl".to_owned()),
            BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            policy.validate(&stale_epoch, 1_500),
            Err(TransportAuthenticationError::EpochRollback)
        );
    }
}
