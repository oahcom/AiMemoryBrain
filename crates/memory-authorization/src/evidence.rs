#[cfg(all(feature = "test-fixtures", not(any(test, debug_assertions))))]
compile_error!("feature `test-fixtures` must not be enabled in release builds");

use memory_domain::{OpaqueId, ScopeRef};
use serde_json::{json, Value};

use crate::crypto::{SignatureAlgorithm, SignatureVerifier};
use crate::issuer_trust::{CredentialType, IssuerTrustError, IssuerTrustRegistry};
use crate::{
    AuthorizationAudience, AuthorizationCapability, AuthorizationEffect, AuthorizationError,
    AuthorizationOperation, PermissionEpoch, PrincipalRef, ScopeSet, Timestamp,
};

/// Tenant identity bound to authorization evidence.
///
/// This type deliberately has no serde implementation.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TenantRef(OpaqueId);

impl TenantRef {
    /// Creates a validated tenant identity.
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationEvidenceError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(AuthorizationEvidenceError::EmptyTenant);
        }

        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationEvidenceError::EmptyTenant)
    }

    /// Returns the tenant identifier.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Errors encountered while issuing authorization evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationEvidenceError {
    EmptyPrincipal,
    EmptyTenant,
    EmptyScope,
    InvalidScope,
    InvalidOperation,
    UnknownField,
    CapabilityDenied,
    UnauthenticatedPrincipal,
    ExpiredEpoch,
    ScopeNotGranted,
    InvalidCapability,
    SignatureVerificationFailed(IssuerTrustError),
}

impl From<AuthorizationError> for AuthorizationEvidenceError {
    fn from(_: AuthorizationError) -> Self {
        Self::InvalidCapability
    }
}

/// Non-serializable proof of an authorization decision.
///
/// Fields are private. There is deliberately no public constructor,
/// `From<u64>`, `new_unchecked`, or deserialization implementation.
///
/// ```compile_fail
/// use memory_authorization::{AuthorizationEvidence, PermissionEpoch};
///
/// let _evidence = AuthorizationEvidence {
///     principal: todo!(),
///     tenant: todo!(),
///     scopes: todo!(),
///     operation: todo!(),
///     permission_epoch: PermissionEpoch::new(1),
/// };
/// ```
///
/// The following constructor does not exist:
///
/// ```compile_fail
/// use memory_authorization::AuthorizationEvidence;
/// let _ = AuthorizationEvidence::new_unchecked(1);
/// ```
///
/// `From<u64>` is intentionally not implemented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationEvidence {
    principal: PrincipalRef,
    tenant: TenantRef,
    scopes: Vec<ScopeRef>,
    operation: AuthorizationOperation,
    permission_epoch: PermissionEpoch,
}

impl AuthorizationEvidence {
    pub(crate) fn mint(
        principal: PrincipalRef,
        tenant: TenantRef,
        scopes: Vec<ScopeRef>,
        operation: AuthorizationOperation,
        permission_epoch: PermissionEpoch,
    ) -> Result<Self, AuthorizationEvidenceError> {
        if principal.as_str().trim().is_empty() {
            return Err(AuthorizationEvidenceError::EmptyPrincipal);
        }
        if tenant.as_str().trim().is_empty() {
            return Err(AuthorizationEvidenceError::EmptyTenant);
        }
        if scopes.is_empty() {
            return Err(AuthorizationEvidenceError::EmptyScope);
        }

        for scope in &scopes {
            scope
                .validate()
                .map_err(|_| AuthorizationEvidenceError::InvalidScope)?;
        }

        if !matches!(
            operation,
            AuthorizationOperation::MemoryCreate
                | AuthorizationOperation::MemoryWriteVersion
                | AuthorizationOperation::MemoryReadVersion
                | AuthorizationOperation::MemoryReadAggregate
                | AuthorizationOperation::MemoryListChanges
                | AuthorizationOperation::MemoryPrepareVersion
                | AuthorizationOperation::MemoryPublishPrepared
                | AuthorizationOperation::MemoryResolveIdempotency
                | AuthorizationOperation::MemoryForget
                | AuthorizationOperation::MemoryForgetVersion
                | AuthorizationOperation::PublicationReadState
                | AuthorizationOperation::EventReadStatus
                | AuthorizationOperation::EventReplay
        ) {
            return Err(AuthorizationEvidenceError::InvalidOperation);
        }

        let mut unique = Vec::with_capacity(scopes.len());
        for scope in scopes {
            if !unique.contains(&scope) {
                unique.push(scope);
            }
        }

        Ok(Self {
            principal,
            tenant,
            scopes: unique,
            operation,
            permission_epoch,
        })
    }

    /// Returns the authorized principal.
    pub fn principal(&self) -> &PrincipalRef {
        &self.principal
    }

    /// Returns the authorized tenant.
    pub fn tenant(&self) -> &TenantRef {
        &self.tenant
    }

    /// Returns the authorized scopes.
    pub fn scopes(&self) -> &[ScopeRef] {
        &self.scopes
    }

    /// Returns the authorized operation.
    pub fn operation(&self) -> AuthorizationOperation {
        self.operation
    }

    /// Returns the permission epoch.
    pub fn permission_epoch(&self) -> PermissionEpoch {
        self.permission_epoch
    }

    /// Canonical representation used for cross-evidence scope comparison.
    pub fn canonical_scopes(&self) -> Vec<String> {
        let mut values: Vec<String> = self
            .scopes
            .iter()
            .map(|scope| {
                format!(
                    "{:?}:{}:{}",
                    scope.scope_kind,
                    scope.scope_id.as_str(),
                    scope.namespace_key
                )
            })
            .collect();
        values.sort();
        values.dedup();
        values
    }
}

/// Issues evidence from a verified authorization capability.
///
/// The capability must represent an authenticated, unexpired Allow decision,
/// and every required scope must be included in its granted scope set.
pub fn issue_authorization_evidence(
    capability: &AuthorizationCapability,
    tenant: TenantRef,
    required_scopes: &[ScopeRef],
) -> Result<AuthorizationEvidence, AuthorizationEvidenceError> {
    if capability.effect() != AuthorizationEffect::Allow {
        return Err(AuthorizationEvidenceError::CapabilityDenied);
    }

    if !capability.principal_is_authenticated() {
        return Err(AuthorizationEvidenceError::UnauthenticatedPrincipal);
    }

    if required_scopes.is_empty() {
        return Err(AuthorizationEvidenceError::EmptyScope);
    }

    if capability.expires_at() <= capability.issued_at() {
        return Err(AuthorizationEvidenceError::ExpiredEpoch);
    }

    let required = ScopeSet::new(required_scopes.to_vec())
        .map_err(|_| AuthorizationEvidenceError::InvalidScope)?;

    if !required.is_subset_of(capability.granted_scope_set()) {
        return Err(AuthorizationEvidenceError::ScopeNotGranted);
    }

    AuthorizationEvidence::mint(
        capability.principal().clone(),
        tenant,
        required_scopes.to_vec(),
        capability.operation(),
        capability.permission_epoch(),
    )
}

/// Wire envelope carrying signed authorization evidence claims from a trusted
/// issuer. Must be verified cryptographically via [`verify_and_issue_signed_evidence`]
/// before producing an [`AuthorizationEvidence`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedEvidenceEnvelope {
    pub issuer_id: OpaqueId,
    pub key_id: OpaqueId,
    pub algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    pub principal: PrincipalRef,
    pub tenant: TenantRef,
    pub audience: AuthorizationAudience,
    pub scopes: Vec<ScopeRef>,
    pub operation: AuthorizationOperation,
    pub permission_epoch: PermissionEpoch,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

impl SignedEvidenceEnvelope {
    pub fn canonical_signing_payload(&self) -> Value {
        let mut scopes: Vec<String> = self
            .scopes
            .iter()
            .map(|scope| {
                format!(
                    "{:?}:{}:{}",
                    scope.scope_kind,
                    scope.scope_id.as_str(),
                    scope.namespace_key
                )
            })
            .collect();
        scopes.sort();
        scopes.dedup();

        json!({
            "issuer_id": self.issuer_id.as_str(),
            "principal": self.principal.as_str(),
            "tenant": self.tenant.as_str(),
            "audience": self.audience.as_str(),
            "scopes": scopes,
            "operation": format!("{:?}", self.operation),
            "permission_epoch": self.permission_epoch.value(),
            "issued_at": self.issued_at.as_str(),
            "expires_at": self.expires_at.as_str(),
        })
    }
}

/// Verifies a [`SignedEvidenceEnvelope`] cryptographically against
/// [`IssuerTrustRegistry`] and [`SignatureVerifier`] over RFC 8785 JCS and
/// checks temporal validity and required scopes before minting
/// [`AuthorizationEvidence`].
pub fn verify_and_issue_signed_evidence(
    envelope: &SignedEvidenceEnvelope,
    expected_audience: &AuthorizationAudience,
    required_scopes: &[ScopeRef],
    now: &Timestamp,
    trust_registry: &IssuerTrustRegistry,
    verifier: &dyn SignatureVerifier,
) -> Result<AuthorizationEvidence, AuthorizationEvidenceError> {
    if &envelope.audience != expected_audience {
        return Err(AuthorizationEvidenceError::InvalidCapability);
    }
    if envelope.expires_at <= envelope.issued_at
        || now < &envelope.issued_at
        || envelope.expires_at.is_expired_at(now)
    {
        return Err(AuthorizationEvidenceError::ExpiredEpoch);
    }
    if required_scopes.is_empty() {
        return Err(AuthorizationEvidenceError::EmptyScope);
    }
    let granted = ScopeSet::new(envelope.scopes.clone())
        .map_err(|_| AuthorizationEvidenceError::InvalidScope)?;
    let required = ScopeSet::new(required_scopes.to_vec())
        .map_err(|_| AuthorizationEvidenceError::InvalidScope)?;
    if !required.is_subset_of(&granted) {
        return Err(AuthorizationEvidenceError::ScopeNotGranted);
    }

    let tenant_id = OpaqueId::new(envelope.tenant.as_str())
        .map_err(|_| AuthorizationEvidenceError::EmptyTenant)?;
    let payload = envelope.canonical_signing_payload();
    trust_registry
        .verify_signed_jcs(
            verifier,
            &envelope.issuer_id,
            &tenant_id,
            &envelope.audience,
            CredentialType::SessionToken,
            &envelope.key_id,
            envelope.algorithm,
            now,
            &payload,
            &envelope.signature,
        )
        .map_err(AuthorizationEvidenceError::SignatureVerificationFailed)?;

    AuthorizationEvidence::mint(
        envelope.principal.clone(),
        envelope.tenant.clone(),
        required_scopes.to_vec(),
        envelope.operation,
        envelope.permission_epoch,
    )
}

/// Test-only evidence issuer.
///
/// Available only in test builds or with the non-default `test-fixtures`
/// feature enabled.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn issue_for_test(
    principal: &str,
    tenant: &str,
    scopes: Vec<ScopeRef>,
    operation: AuthorizationOperation,
    epoch: PermissionEpoch,
) -> Result<AuthorizationEvidence, AuthorizationEvidenceError> {
    let principal =
        PrincipalRef::new(principal).map_err(|_| AuthorizationEvidenceError::EmptyPrincipal)?;
    let tenant = TenantRef::new(tenant)?;

    AuthorizationEvidence::mint(principal, tenant, scopes, operation, epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{OpaqueId, ScopeKind};

    fn scope() -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new("scope-a").expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: "user".to_owned(),
        }
    }

    #[test]
    fn tenant_rejects_empty_value() {
        assert_eq!(
            TenantRef::new(" "),
            Err(AuthorizationEvidenceError::EmptyTenant)
        );
    }

    #[test]
    fn principal_constructor_rejects_empty_identity() {
        assert_eq!(
            PrincipalRef::new(" "),
            Err(AuthorizationError::PrincipalMismatch)
        );
    }

    #[test]
    fn mint_rejects_empty_scope() {
        let principal = PrincipalRef::new("alice").expect("valid principal");
        let tenant = TenantRef::new("tenant-a").expect("valid tenant");

        assert_eq!(
            AuthorizationEvidence::mint(
                principal,
                tenant,
                Vec::new(),
                AuthorizationOperation::MemoryReadVersion,
                PermissionEpoch::new(1),
            ),
            Err(AuthorizationEvidenceError::EmptyScope)
        );
    }

    #[test]
    fn mint_rejects_invalid_scope() {
        let principal = PrincipalRef::new("alice").expect("valid principal");
        let tenant = TenantRef::new("tenant-a").expect("valid tenant");
        let invalid = ScopeRef {
            scope_id: OpaqueId::new("scope-a").expect("valid ID"),
            scope_kind: ScopeKind::User,
            namespace_key: String::new(),
        };

        assert_eq!(
            AuthorizationEvidence::mint(
                principal,
                tenant,
                vec![invalid],
                AuthorizationOperation::MemoryReadVersion,
                PermissionEpoch::new(1),
            ),
            Err(AuthorizationEvidenceError::InvalidScope)
        );
    }

    #[test]
    fn valid_evidence_preserves_epoch_and_operation() {
        let evidence = issue_for_test(
            "alice",
            "tenant-a",
            vec![scope()],
            AuthorizationOperation::MemoryReadVersion,
            PermissionEpoch::new(7),
        )
        .expect("valid fixture");

        assert_eq!(evidence.permission_epoch().value(), 7);
        assert_eq!(
            evidence.operation(),
            AuthorizationOperation::MemoryReadVersion
        );
    }
}
