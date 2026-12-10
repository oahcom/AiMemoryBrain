//! Fail-closed authorization contract for memory storage and event-store
//! boundaries.
//!
//! This crate is independent of memory-compiler and storage adapters.
//! Capabilities are issued through an AuthorizationAuthority and validated
//! at the resource boundary.
//!
//! Replay protection is instance-scoped. Callers must retain and share the
//! same CapabilityReplayGuard across operations that share a replay domain.

use memory_domain::{
    is_rfc3339_utc, scope_set_contains_all, AuthorizationDecisionRef, OpaqueId, ScopeRef,
};

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

mod sealed {
    pub trait Sealed {}
}

pub mod audit;
pub mod break_glass;
pub mod canonical_json;
pub mod crypto;
pub mod decision_cache;
pub mod delegation;
mod delegation_validity;
pub mod epoch_registry;
pub mod evidence;
pub mod forget_fence;
pub mod issuer_trust;
mod obligation;
pub mod payload_binding;
pub mod revocation;
pub mod scope_binding;

pub use audit::{
    verify_entries, AuditChainEntry, AuditChainError, AuditRecordError, AuthorizationAuditRecord,
    ReasonCode, TamperEvidentAuditLog,
};
pub use break_glass::{
    validate_break_glass, BreakGlassApproval, BreakGlassAuditRecord, BreakGlassConsumptionGuard,
    BreakGlassError, BreakGlassGrant, BreakGlassGrantRef, BreakGlassObligation,
    MAX_BREAK_GLASS_LIFETIME_SECS, MAX_ORDINARY_LEASE_SECS, REQUIRED_APPROVER_COUNT,
};
pub use canonical_json::{
    canonical_digest_sha256, canonicalize_jcs, canonicalize_serializable, hex_encode_32,
    sha256_bytes, CanonicalJsonError,
};
pub use crypto::{
    CryptoError, DefaultSignatureVerifier, SignatureAlgorithm, SignatureVerifier, SignedEnvelope,
    VerifyingKeyMaterial,
};
pub use decision_cache::{
    AuthorizationDecisionCache, CacheEntryValidity, CachedDecisionEffect, DecisionCacheError,
    DecisionCacheKey,
};
pub use delegation::{
    validate_delegation_chain, DelegationChain, DelegationChainV2, DelegationDepthConfig,
    DelegationError, DelegationGrant, DelegationGrantRef, DelegationGrantV2, EffectiveDelegation,
    EffectiveDelegationV2, SignedDelegationChainV2, SignedDelegationGrantV2, MAX_DELEGATION_DEPTH,
    MAX_DELEGATION_HARD_DEPTH,
};
pub use delegation_validity::{
    validate_signed_delegation_validity_v2, DelegationEpochCheck, DelegationValidityError,
    DelegationValidityTarget,
};
pub use epoch_registry::{
    CurrencyAssessment, EpochError, InvalidationEvent, InvalidationSeq, PermissionEpochRegistry,
    PolicyDomain,
};
#[cfg(any(test, feature = "test-fixtures"))]
pub use evidence::issue_for_test;
pub use evidence::{
    issue_authorization_evidence, verify_and_issue_signed_evidence, AuthorizationEvidence,
    AuthorizationEvidenceError, SignedEvidenceEnvelope, TenantRef,
};
pub use forget_fence::{
    FenceAdmissionReceipt, FenceOperation, FenceTimeBounds, ForgetFence, ForgetFenceError,
    ForgetFenceState,
};
pub use issuer_trust::{
    CredentialType, IssuerTrustError, IssuerTrustRegistry, TrustedIssuer, TrustedKey,
};
pub use obligation::{
    enforce_obligations, BoundaryAttestation, CapabilityClaimedObligations, Obligation,
    ObligationError, ObligationReceipt, ObligationSet,
};
pub use payload_binding::{
    verify_payload_binding, AuthenticatedContext, AuthenticatedContextData, PayloadBindingMismatch,
    PayloadClaims,
};
pub use revocation::{
    evaluate_revocation, evaluate_revocation_v2, RevocationBinding, RevocationError,
    RevocationEventSeq, RevocationHandle, RevocationHandleV2, RevocationKind, RevocationSnapshot,
    RevocationSnapshotV2, RevocationState, RevocationVerdict,
};
pub use scope_binding::{
    validate_scope_binding, RequiredDimensions, ScopeBinding, ScopeBindingError, ScopeDimension,
};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationError {
    MissingDecision,
    Denied,
    Indeterminate,
    ScopeNotGranted,
    PrincipalMismatch,
    OperationMismatch,
    ResourceMismatch,
    AudienceMismatch,
    EpochStale,
    DecisionExpired,
    DecisionRevoked,
    ReplayDetected,
    AuthorityUnavailable,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AuthorizationError {}

// ---------------------------------------------------------------------------
// Identifier types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PrincipalRef(OpaqueId);

impl PrincipalRef {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();

        if value.trim().is_empty() {
            return Err(AuthorizationError::PrincipalMismatch);
        }

        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationError::PrincipalMismatch)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeSet {
    scopes: Vec<ScopeRef>,
}

impl ScopeSet {
    pub fn new(scopes: Vec<ScopeRef>) -> Result<Self, AuthorizationError> {
        let mut unique = Vec::with_capacity(scopes.len());

        for scope in scopes {
            scope
                .validate()
                .map_err(|_| AuthorizationError::ScopeNotGranted)?;

            if !unique.contains(&scope) {
                unique.push(scope);
            }
        }

        Ok(Self { scopes: unique })
    }

    pub fn scopes(&self) -> &[ScopeRef] {
        &self.scopes
    }

    /// Returns true only if every required scope is granted.
    pub fn is_subset_of(&self, granted: &ScopeSet) -> bool {
        scope_set_contains_all(&granted.scopes, &self.scopes)
    }

    pub fn contains_all(&self, required: &[ScopeRef]) -> bool {
        scope_set_contains_all(&self.scopes, required)
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}

/// Canonical definition lives in `memory-domain`; this path is kept as a
/// re-export so existing `memory_authorization::PermissionEpoch` callers keep
/// compiling with the same type identity.
pub use memory_domain::PermissionEpoch;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AuthorizationAudience(OpaqueId);

impl AuthorizationAudience {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationError::AudienceMismatch)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PolicyRef(OpaqueId);

impl PolicyRef {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationError::Indeterminate)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RequestContextRef(OpaqueId);

impl RequestContextRef {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationError::Indeterminate)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AuthorizationResourceRef(OpaqueId);

impl AuthorizationResourceRef {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        OpaqueId::new(value)
            .map(Self)
            .map_err(|_| AuthorizationError::ResourceMismatch)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

// ---------------------------------------------------------------------------
// Timestamp
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Timestamp(String);

impl Timestamp {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();

        if !is_rfc3339_utc(&value) {
            return Err(AuthorizationError::Indeterminate);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_expired_at(&self, now: &Timestamp) -> bool {
        self <= now
    }

    fn instant_parts(&self) -> (&str, &str) {
        match self.0.split_once('.') {
            Some((prefix, fraction)) => {
                let fraction = fraction.strip_suffix('Z').unwrap_or(fraction);

                (prefix, fraction.trim_end_matches('0'))
            }
            None => {
                let prefix = self.0.strip_suffix('Z').unwrap_or(&self.0);
                (prefix, "")
            }
        }
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.instant_parts() == other.instant_parts()
    }
}

impl Eq for Timestamp {}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        let (self_prefix, self_fraction) = self.instant_parts();
        let (other_prefix, other_fraction) = other.instant_parts();

        match self_prefix.cmp(other_prefix) {
            Ordering::Equal => self_fraction.cmp(other_fraction),
            ordering => ordering,
        }
    }
}

impl Hash for Timestamp {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (prefix, fraction) = self.instant_parts();
        prefix.hash(state);
        fraction.hash(state);
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AuthorizationOperation {
    MemoryCreate,
    MemoryWriteVersion,
    MemoryReadVersion,
    MemoryReadAggregate,
    MemoryListChanges,
    MemoryPrepareVersion,
    MemoryPublishPrepared,
    MemoryResolveIdempotency,
    MemoryForget,
    MemoryForgetVersion,
    PublicationReadState,
    EventReadStatus,
    EventReplay,
}

/// Canonical persisted scope IDs for the `memory` grant domain.
///
/// Persisted `scope_id` values are opaque strings at the storage boundary, so
/// these constants are the in-tree source of truth a caller must pass down
/// instead of re-typing a literal.
pub mod scope {
    pub const MEMORY_READ: &str = "memory:read";
    pub const MEMORY_WRITE: &str = "memory:write";
    pub const MEMORY_FORGET: &str = "memory:forget";
}

/// Returns whether one persisted grant scope authorizes forgetting `target`.
///
/// The grant table has no target column, so a target-scoped forget grant is
/// encoded in the scope ID: either the bare [`scope::MEMORY_FORGET`] (any
/// target in the tenant) or `memory:forget:<target_id>`.
pub fn forget_scope_matches(scope_id: &str, target: &str) -> bool {
    if target.is_empty() {
        return false;
    }

    match scope_id.strip_prefix(scope::MEMORY_FORGET) {
        Some("") => true,
        Some(rest) => rest.strip_prefix(':') == Some(target),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Authorization request
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationRequest {
    pub principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub requested_scope_set: ScopeSet,
    pub audience: AuthorizationAudience,
    pub request_context: RequestContextRef,
}

impl AuthorizationRequest {
    pub fn new(
        principal: PrincipalRef,
        operation: AuthorizationOperation,
        resource: AuthorizationResourceRef,
        requested_scope_set: ScopeSet,
        audience: AuthorizationAudience,
        request_context: RequestContextRef,
    ) -> Self {
        Self {
            principal,
            operation,
            resource,
            requested_scope_set,
            audience,
            request_context,
        }
    }
}

// ---------------------------------------------------------------------------
// Authorization target
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationTarget {
    pub expected_principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub required_scope_set: ScopeSet,
    pub audience: AuthorizationAudience,
}

impl AuthorizationTarget {
    pub fn new(
        expected_principal: PrincipalRef,
        operation: AuthorizationOperation,
        resource: AuthorizationResourceRef,
        required_scope_set: ScopeSet,
        audience: AuthorizationAudience,
    ) -> Self {
        Self {
            expected_principal,
            operation,
            resource,
            required_scope_set,
            audience,
        }
    }
}

// ---------------------------------------------------------------------------
// Authorization decision
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationEffect {
    Allow,
    Deny,
    Indeterminate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationDecision {
    pub effect: AuthorizationEffect,
    pub principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub granted_scope_set: ScopeSet,
    pub permission_epoch: PermissionEpoch,
    pub decision_ref: AuthorizationDecisionRef,
    pub policy_ref: PolicyRef,
    pub audience: AuthorizationAudience,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub authenticated: bool,
}

impl AuthorizationDecision {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        effect: AuthorizationEffect,
        principal: PrincipalRef,
        operation: AuthorizationOperation,
        resource: AuthorizationResourceRef,
        granted_scope_set: ScopeSet,
        permission_epoch: PermissionEpoch,
        decision_ref: AuthorizationDecisionRef,
        policy_ref: PolicyRef,
        audience: AuthorizationAudience,
        issued_at: Timestamp,
        expires_at: Timestamp,
        authenticated: bool,
    ) -> Result<Self, AuthorizationError> {
        if expires_at <= issued_at {
            return Err(AuthorizationError::DecisionExpired);
        }

        Ok(Self {
            effect,
            principal,
            operation,
            resource,
            granted_scope_set,
            permission_epoch,
            decision_ref,
            policy_ref,
            audience,
            issued_at,
            expires_at,
            authenticated,
        })
    }
}

// ---------------------------------------------------------------------------
// Verified authorization
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthorization {
    decision: AuthorizationDecision,
}

impl VerifiedAuthorization {
    /// Internal constructor. Only the authority trait's default issuance
    /// path may turn a decision into a VerifiedAuthorization.
    fn from_authority_decision(decision: AuthorizationDecision) -> Self {
        Self { decision }
    }

    pub fn effect(&self) -> AuthorizationEffect {
        self.decision.effect
    }

    pub fn into_capability(self) -> AuthorizationCapability {
        AuthorizationCapability {
            principal: self.decision.principal,
            operation: self.decision.operation,
            resource: self.decision.resource,
            granted_scope_set: self.decision.granted_scope_set,
            permission_epoch: self.decision.permission_epoch,
            decision_ref: self.decision.decision_ref,
            policy_ref: self.decision.policy_ref,
            audience: self.decision.audience,
            issued_at: self.decision.issued_at,
            expires_at: self.decision.expires_at,
            effect: self.decision.effect,
            authenticated: self.decision.authenticated,
        }
    }
}

// ---------------------------------------------------------------------------
// Authorization capability
// ---------------------------------------------------------------------------

/// An opaque authorization capability issued from an authority decision.
///
/// Its fields are private and it cannot be constructed with a struct literal.
///
/// ```compile_fail
/// // Expected compiler error: E0451 (private fields).
/// fn main() {
///     let _ = memory_authorization::AuthorizationCapability {
///         principal: todo!(),
///         operation: todo!(),
///         resource: todo!(),
///         granted_scope_set: todo!(),
///         permission_epoch: todo!(),
///         decision_ref: todo!(),
///         policy_ref: todo!(),
///         audience: todo!(),
///         issued_at: todo!(),
///         expires_at: todo!(),
///         effect: todo!(),
///         authenticated: todo!(),
///     };
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationCapability {
    principal: PrincipalRef,
    operation: AuthorizationOperation,
    resource: AuthorizationResourceRef,
    granted_scope_set: ScopeSet,
    permission_epoch: PermissionEpoch,
    decision_ref: AuthorizationDecisionRef,
    policy_ref: PolicyRef,
    audience: AuthorizationAudience,
    issued_at: Timestamp,
    expires_at: Timestamp,
    effect: AuthorizationEffect,
    authenticated: bool,
}

impl AuthorizationCapability {
    pub fn principal(&self) -> &PrincipalRef {
        &self.principal
    }

    pub fn operation(&self) -> AuthorizationOperation {
        self.operation
    }

    pub fn resource(&self) -> &AuthorizationResourceRef {
        &self.resource
    }

    pub fn granted_scope_set(&self) -> &ScopeSet {
        &self.granted_scope_set
    }

    pub fn permission_epoch(&self) -> PermissionEpoch {
        self.permission_epoch
    }

    pub fn decision_ref(&self) -> &AuthorizationDecisionRef {
        &self.decision_ref
    }

    pub fn policy_ref(&self) -> &PolicyRef {
        &self.policy_ref
    }

    pub fn audience(&self) -> &AuthorizationAudience {
        &self.audience
    }

    pub fn issued_at(&self) -> &Timestamp {
        &self.issued_at
    }

    pub fn expires_at(&self) -> &Timestamp {
        &self.expires_at
    }

    pub fn effect(&self) -> AuthorizationEffect {
        self.effect
    }

    pub fn principal_is_authenticated(&self) -> bool {
        self.authenticated
    }
}

// ---------------------------------------------------------------------------
// Instance-scoped replay guard
// ---------------------------------------------------------------------------

/// Instance-scoped decision consumption registry.
///
/// A decision ID can be consumed only once within this guard, regardless
/// of whether a subsequent attempt uses the same resource or another one.
///
/// Different tenants or independent authorization domains must use
/// independently managed guards.
#[derive(Debug, Default)]
pub struct CapabilityReplayGuard {
    consumed: Mutex<BTreeMap<String, String>>,
}

impl CapabilityReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn consume(
        &self,
        decision_id: &str,
        resource: &AuthorizationResourceRef,
    ) -> Result<(), AuthorizationError> {
        let mut consumed = self
            .consumed
            .lock()
            .map_err(|_| AuthorizationError::AuthorityUnavailable)?;

        match consumed.get(decision_id) {
            Some(_) => Err(AuthorizationError::ReplayDetected),
            None => {
                consumed.insert(decision_id.to_owned(), resource.as_str().to_owned());
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Authorization authority port
// ---------------------------------------------------------------------------

/// Authority boundary for authorization decisions.
///
/// Implementors provide raw decisions through [`decide`](Self::decide).
/// The default [`authorize`](Self::authorize) method is the only public
/// issuance path for [`VerifiedAuthorization`].
///
/// External crates cannot call its private constructor directly:
///
/// ```compile_fail
/// // Expected compiler error: E0624 (private associated function).
/// fn main() {
///     let _ = memory_authorization::VerifiedAuthorization::from_authority_decision(
///         todo!(),
///     );
/// }
/// ```
///
/// Downstream crates cannot implement this sealed authority boundary:
///
/// ```compile_fail
/// struct ExternalAuthority;
/// impl memory_authorization::AuthorizationAuthority for ExternalAuthority {
///     fn decide(
///         &self,
///         _: &memory_authorization::AuthorizationRequest,
///     ) -> Result<
///         memory_authorization::AuthorizationDecision,
///         memory_authorization::AuthorizationError,
///     > {
///         todo!()
///     }
///     fn revalidate(
///         &self,
///         _: &memory_authorization::AuthorizationCapability,
///         _: &memory_authorization::AuthorizationTarget,
///     ) -> Result<(), memory_authorization::AuthorizationError> {
///         todo!()
///     }
/// }
/// ```
#[allow(private_bounds)]
pub trait AuthorizationAuthority: sealed::Sealed + Send + Sync {
    /// Produces the raw decision for a request.
    ///
    /// Implementations must bind the authenticated transport principal to
    /// the operation. A caller-constructed ActorRef is not proof of
    /// authentication.
    fn decide(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationDecision, AuthorizationError>;

    /// Obtains a decision and wraps it in the opaque verified type.
    ///
    /// Implementors may override this default method, but they cannot construct
    /// `VerifiedAuthorization` because its issuance constructor is private.
    /// Consequently, an override can only reject authorization; it cannot
    /// mint a verified authorization or widen the issuance path. This is
    /// enforced by Rust's privacy rules at compile time, not by convention.
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<VerifiedAuthorization, AuthorizationError> {
        let decision = self.decide(request)?;
        Ok(VerifiedAuthorization::from_authority_decision(decision))
    }

    fn revalidate(
        &self,
        capability: &AuthorizationCapability,
        target: &AuthorizationTarget,
    ) -> Result<(), AuthorizationError>;

    /// Returns the authoritative `(epoch, sequence)` watermark for the
    /// explicitly supplied policy domain. Implementations must fail closed for
    /// unknown domains rather than guessing a partition.
    fn permission_epoch_high_watermark(
        &self,
        _domain: &PolicyDomain,
    ) -> Result<(PermissionEpoch, InvalidationSeq), AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn is_decision_revoked(
        &self,
        _decision_ref: &AuthorizationDecisionRef,
    ) -> Result<bool, AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn current_time(&self) -> Result<Timestamp, AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }
}

// ---------------------------------------------------------------------------
// Production default: fail closed
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableAuthorizationAuthority;

impl sealed::Sealed for UnavailableAuthorizationAuthority {}

impl AuthorizationAuthority for UnavailableAuthorizationAuthority {
    fn decide(
        &self,
        _request: &AuthorizationRequest,
    ) -> Result<AuthorizationDecision, AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn revalidate(
        &self,
        _capability: &AuthorizationCapability,
        _target: &AuthorizationTarget,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn permission_epoch_high_watermark(
        &self,
        _domain: &PolicyDomain,
    ) -> Result<(PermissionEpoch, InvalidationSeq), AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn is_decision_revoked(
        &self,
        _decision_ref: &AuthorizationDecisionRef,
    ) -> Result<bool, AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }

    fn current_time(&self) -> Result<Timestamp, AuthorizationError> {
        Err(AuthorizationError::AuthorityUnavailable)
    }
}

// ---------------------------------------------------------------------------
// Centralized capability validation
// ---------------------------------------------------------------------------

pub fn validate_capability(
    capability: &AuthorizationCapability,
    target: &AuthorizationTarget,
    domain: &PolicyDomain,
    authority: &dyn AuthorizationAuthority,
    replay_guard: &CapabilityReplayGuard,
) -> Result<(), AuthorizationError> {
    // 1. Absent and Pending references both have no issued decision data.
    if capability.decision_ref.data().is_none() {
        return Err(AuthorizationError::MissingDecision);
    }

    // 2. Only an explicit Allow is admissible.
    match capability.effect {
        AuthorizationEffect::Allow => {}
        AuthorizationEffect::Deny => {
            return Err(AuthorizationError::Denied);
        }
        AuthorizationEffect::Indeterminate => {
            return Err(AuthorizationError::Indeterminate);
        }
    }

    // 3. Principal must be authenticated and match the expected principal.
    if !capability.authenticated || capability.principal != target.expected_principal {
        return Err(AuthorizationError::PrincipalMismatch);
    }

    // 4. Operation must match exactly.
    if capability.operation != target.operation {
        return Err(AuthorizationError::OperationMismatch);
    }

    // 5. Resource must match exactly.
    if capability.resource != target.resource {
        return Err(AuthorizationError::ResourceMismatch);
    }

    // 6. Audience must match exactly.
    if capability.audience != target.audience {
        return Err(AuthorizationError::AudienceMismatch);
    }

    // 7. Empty scope sets cannot authorize access. Every required scope
    // must be present in the granted set; intersection is not sufficient.
    if target.required_scope_set.is_empty()
        || capability.granted_scope_set.is_empty()
        || !target
            .required_scope_set
            .is_subset_of(&capability.granted_scope_set)
    {
        return Err(AuthorizationError::ScopeNotGranted);
    }

    // 8. Check the authoritative epoch high-watermark for the explicitly
    // supplied policy domain. The domain is never inferred from the
    // capability, the principal, or global state.
    let (high_watermark, _sequence) = authority.permission_epoch_high_watermark(domain)?;

    if capability.permission_epoch < high_watermark {
        return Err(AuthorizationError::EpochStale);
    }

    // 8b. Check expiry using the authority's current time.
    let now = authority.current_time()?;

    if capability.expires_at.is_expired_at(&now) {
        return Err(AuthorizationError::DecisionExpired);
    }

    // 9. Check authoritative revocation state.
    if authority.is_decision_revoked(&capability.decision_ref)? {
        return Err(AuthorizationError::DecisionRevoked);
    }

    // 10. Authority performs final revalidation before consuming the
    // decision. A failed revalidation must not burn a valid decision.
    authority.revalidate(capability, target)?;

    // 11. Consume the decision ID exactly once after every other check
    // has succeeded. The placeholder is not an alternate MissingDecision
    // rejection point; the explicit check above owns that error.
    let decision_id = capability
        .decision_ref
        .data()
        .map(|data| data.decision_id.as_str())
        .unwrap_or("<missing-decision>");

    replay_guard.consume(decision_id, &capability.resource)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Optional capability boundary
// ---------------------------------------------------------------------------

pub fn validate_optional_capability(
    capability: Option<&AuthorizationCapability>,
    target: &AuthorizationTarget,
    domain: &PolicyDomain,
    authority: &dyn AuthorizationAuthority,
    replay_guard: &CapabilityReplayGuard,
) -> Result<(), AuthorizationError> {
    let capability = capability.ok_or(AuthorizationError::MissingDecision)?;

    validate_capability(capability, target, domain, authority, replay_guard)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use memory_domain::{
        AuthorizationDecisionData, AuthorizationDecisionKind, AuthorizationDecisionRef, IssuerId,
        OpaqueId, ScopeKind, ScopeRef, I_DEV_BASELINE_ISSUER,
    };

    use std::collections::BTreeSet;
    use std::sync::Mutex;

    const NOW: &str = "2026-11-27T12:00:00Z";
    const LATER: &str = "2026-11-27T13:00:00Z";

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum AuthorityMode {
        Normal,
        Indeterminate,
        Unavailable,
    }

    struct TestAuthority {
        high_watermark: PermissionEpoch,
        other_domain_high_watermark: Option<PermissionEpoch>,
        revoked: BTreeSet<String>,
        mode: AuthorityMode,
        now: Timestamp,
        revalidation_error: Option<AuthorizationError>,
        revalidated: Mutex<usize>,
    }

    impl TestAuthority {
        fn new() -> Self {
            Self {
                high_watermark: PermissionEpoch::new(1),
                other_domain_high_watermark: None,
                revoked: BTreeSet::new(),
                mode: AuthorityMode::Normal,
                now: Timestamp::new(NOW).unwrap(),
                revalidation_error: None,
                revalidated: Mutex::new(0),
            }
        }

        fn unavailable() -> Self {
            let mut authority = Self::new();
            authority.mode = AuthorityMode::Unavailable;
            authority
        }

        fn indeterminate() -> Self {
            let mut authority = Self::new();
            authority.mode = AuthorityMode::Indeterminate;
            authority
        }

        fn revoke(&mut self, decision_id: &str) {
            self.revoked.insert(decision_id.to_owned());
        }

        fn set_high_watermark(&mut self, epoch: u64) {
            self.high_watermark = PermissionEpoch::new(epoch);
        }

        fn set_other_domain_high_watermark(&mut self, epoch: u64) {
            self.other_domain_high_watermark = Some(PermissionEpoch::new(epoch));
        }

        fn decision_is_revoked(&self, decision_ref: &AuthorizationDecisionRef) -> bool {
            decision_ref
                .data()
                .is_some_and(|data| self.revoked.contains(data.decision_id.as_str()))
        }
    }

    impl sealed::Sealed for TestAuthority {}

    impl AuthorizationAuthority for TestAuthority {
        fn decide(
            &self,
            request: &AuthorizationRequest,
        ) -> Result<AuthorizationDecision, AuthorizationError> {
            let effect = match self.mode {
                AuthorityMode::Normal | AuthorityMode::Unavailable => AuthorizationEffect::Allow,
                AuthorityMode::Indeterminate => AuthorizationEffect::Indeterminate,
            };

            let decision_ref =
                make_decision_ref(&format!("decision-{}", request.request_context.as_str()));

            AuthorizationDecision::new(
                effect,
                request.principal.clone(),
                request.operation,
                request.resource.clone(),
                request.requested_scope_set.clone(),
                self.high_watermark,
                decision_ref,
                PolicyRef::new("test-policy").unwrap(),
                request.audience.clone(),
                Timestamp::new(NOW).unwrap(),
                Timestamp::new(LATER).unwrap(),
                true,
            )
        }

        fn revalidate(
            &self,
            _capability: &AuthorizationCapability,
            _target: &AuthorizationTarget,
        ) -> Result<(), AuthorizationError> {
            if self.mode == AuthorityMode::Unavailable {
                return Err(AuthorizationError::AuthorityUnavailable);
            }

            let mut count = self
                .revalidated
                .lock()
                .map_err(|_| AuthorizationError::AuthorityUnavailable)?;

            *count += 1;

            if let Some(error) = &self.revalidation_error {
                return Err(error.clone());
            }

            Ok(())
        }

        fn permission_epoch_high_watermark(
            &self,
            domain: &PolicyDomain,
        ) -> Result<(PermissionEpoch, InvalidationSeq), AuthorizationError> {
            if domain == &policy_domain() {
                return Ok((self.high_watermark, InvalidationSeq::new(0)));
            }

            if domain == &other_policy_domain() {
                if let Some(epoch) = self.other_domain_high_watermark {
                    return Ok((epoch, InvalidationSeq::new(0)));
                }
            }

            Err(AuthorizationError::AuthorityUnavailable)
        }

        fn is_decision_revoked(
            &self,
            decision_ref: &AuthorizationDecisionRef,
        ) -> Result<bool, AuthorizationError> {
            Ok(self.decision_is_revoked(decision_ref))
        }

        fn current_time(&self) -> Result<Timestamp, AuthorizationError> {
            Ok(self.now.clone())
        }
    }

    fn make_decision_ref(id: &str) -> AuthorizationDecisionRef {
        AuthorizationDecisionRef::from_issued_data(AuthorizationDecisionData {
            decision_id: OpaqueId::new(id).unwrap(),
            issuer: IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
            issued_at: NOW.to_owned(),
            decision_kind: AuthorizationDecisionKind::Approved,
        })
        .unwrap()
    }

    fn scope(id: &str) -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new(id).unwrap(),
            scope_kind: ScopeKind::User,
            namespace_key: "test-namespace".to_owned(),
        }
    }

    fn principal() -> PrincipalRef {
        PrincipalRef::new("principal-test").unwrap()
    }

    // Explicit test partitions. Every dimension is a named constant; no
    // domain is derived from a capability or a principal.
    const POLICY_TENANT: &str = "tenant-authz-test";
    const POLICY_GRANT_DOMAIN: &str = "grant-domain-authz-test";
    const POLICY_ISSUER: &str = I_DEV_BASELINE_ISSUER;

    fn policy_domain() -> PolicyDomain {
        PolicyDomain::new(
            OpaqueId::new(POLICY_TENANT).unwrap(),
            OpaqueId::new(POLICY_GRANT_DOMAIN).unwrap(),
            IssuerId::new(POLICY_ISSUER).unwrap(),
        )
    }

    fn other_policy_domain() -> PolicyDomain {
        PolicyDomain::new(
            OpaqueId::new("tenant-authz-other").unwrap(),
            OpaqueId::new("grant-domain-authz-other").unwrap(),
            IssuerId::new(POLICY_ISSUER).unwrap(),
        )
    }

    fn audience() -> AuthorizationAudience {
        AuthorizationAudience::new("memory-storage").unwrap()
    }

    fn resource(id: &str) -> AuthorizationResourceRef {
        AuthorizationResourceRef::new(id).unwrap()
    }

    fn scopes(ids: &[&str]) -> ScopeSet {
        ScopeSet::new(ids.iter().map(|id| scope(id)).collect()).unwrap()
    }

    fn target(resource_id: &str, required_scopes: &[&str]) -> AuthorizationTarget {
        AuthorizationTarget::new(
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource(resource_id),
            scopes(required_scopes),
            audience(),
        )
    }

    fn capability(
        decision_id: &str,
        resource_id: &str,
        granted_scopes: &[&str],
        epoch: u64,
        effect: AuthorizationEffect,
    ) -> AuthorizationCapability {
        let decision = AuthorizationDecision::new(
            effect,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource(resource_id),
            scopes(granted_scopes),
            PermissionEpoch::new(epoch),
            make_decision_ref(decision_id),
            PolicyRef::new("test-policy").unwrap(),
            audience(),
            Timestamp::new(NOW).unwrap(),
            Timestamp::new(LATER).unwrap(),
            true,
        )
        .unwrap();

        VerifiedAuthorization::from_authority_decision(decision).into_capability()
    }

    fn request() -> AuthorizationRequest {
        AuthorizationRequest::new(
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("memory-1"),
            scopes(&["scope-A"]),
            audience(),
            RequestContextRef::new("request-test").unwrap(),
        )
    }

    fn validate(
        capability: &AuthorizationCapability,
        target: &AuthorizationTarget,
        authority: &dyn AuthorizationAuthority,
        guard: &CapabilityReplayGuard,
    ) -> Result<(), AuthorizationError> {
        validate_capability(capability, target, &policy_domain(), authority, guard)
    }

    // 1. Requested scope B is not present in the granted set A.
    #[test]
    fn authz_rejects_scope_not_in_grant() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-scope-001",
            "memory-1",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(&cap, &target("memory-1", &["scope-B"]), &authority, &guard,),
            Err(AuthorizationError::ScopeNotGranted)
        );
    }

    // 2. Resource B cannot be accessed using a capability for resource A.
    #[test]
    fn authz_rejects_cross_scope_resource() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-cross-scope-002",
            "memory-A",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(&cap, &target("memory-B", &["scope-A"]), &authority, &guard,),
            Err(AuthorizationError::ResourceMismatch)
        );
    }

    // 3. The capability epoch is below the authority high-watermark.
    #[test]
    fn authz_rejects_epoch_below_high_watermark() {
        let mut authority = TestAuthority::new();
        authority.set_high_watermark(5);

        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-epoch-003",
            "memory-1",
            &["scope-A"],
            4,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(&cap, &target("memory-1", &["scope-A"]), &authority, &guard,),
            Err(AuthorizationError::EpochStale)
        );
    }

    // 4. The authoritative source reports the decision as revoked.
    #[test]
    fn authz_rejects_revoked_decision() {
        let mut authority = TestAuthority::new();
        authority.revoke("negative-revoked-004");

        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-revoked-004",
            "memory-1",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(&cap, &target("memory-1", &["scope-A"]), &authority, &guard,),
            Err(AuthorizationError::DecisionRevoked)
        );
    }

    // 5. The same decision ID cannot be rebound to a different resource.
    #[test]
    fn authz_rejects_decision_replay_on_other_resource() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let first = capability(
            "negative-replay-005",
            "memory-A",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        let second = capability(
            "negative-replay-005",
            "memory-B",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(
                &first,
                &target("memory-A", &["scope-A"]),
                &authority,
                &guard,
            ),
            Ok(())
        );

        assert_eq!(
            validate(
                &second,
                &target("memory-B", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::ReplayDetected)
        );
    }

    // 6. Reusing the same publication decision is rejected.
    #[test]
    fn authz_rejects_duplicate_publication() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-publication-006",
            "publication-006",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        let publication_target = target("publication-006", &["scope-A"]);

        assert_eq!(
            validate(&cap, &publication_target, &authority, &guard,),
            Ok(())
        );

        assert_eq!(
            validate(&cap, &publication_target, &authority, &guard,),
            Err(AuthorizationError::ReplayDetected)
        );
    }

    // 7. An omitted capability is rejected at the boundary.
    #[test]
    fn authz_rejects_missing_capability() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        assert_eq!(
            validate_optional_capability(
                None,
                &target("memory-1", &["scope-A"]),
                &policy_domain(),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::MissingDecision)
        );
    }

    // 8. An Absent decision reference has no decision data.
    #[test]
    fn authz_rejects_absent_decision_ref() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let decision = AuthorizationDecision::new(
            AuthorizationEffect::Allow,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("memory-absent-008"),
            scopes(&["scope-A"]),
            PermissionEpoch::new(1),
            AuthorizationDecisionRef::absent(),
            PolicyRef::new("test-policy").unwrap(),
            audience(),
            Timestamp::new(NOW).unwrap(),
            Timestamp::new(LATER).unwrap(),
            true,
        )
        .unwrap();

        let cap = VerifiedAuthorization::from_authority_decision(decision).into_capability();

        assert_eq!(
            validate(
                &cap,
                &target("memory-absent-008", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::MissingDecision)
        );
    }

    // 9. An Indeterminate decision cannot authorize access.
    #[test]
    fn authz_rejects_indeterminate_authority() {
        let authority = TestAuthority::indeterminate();
        let guard = CapabilityReplayGuard::new();

        let verified = authority.authorize(&request()).unwrap();
        let cap = verified.into_capability();

        assert_eq!(
            validate(&cap, &target("memory-1", &["scope-A"]), &authority, &guard,),
            Err(AuthorizationError::Indeterminate)
        );
    }

    // 10. An unavailable authority fails closed during capability
    // revalidation. The other authority interfaces remain available.
    #[test]
    fn authz_rejects_unavailable_authority() {
        let authority = TestAuthority::unavailable();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-unavailable-010",
            "memory-unavailable-010",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(
                &cap,
                &target("memory-unavailable-010", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    #[test]
    fn unavailable_production_authority_rejects_authorization() {
        let authority = UnavailableAuthorizationAuthority;

        assert_eq!(
            authority.authorize(&request()).map(|_| ()),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    #[test]
    fn unavailable_production_authority_rejects_revalidation() {
        let authority = UnavailableAuthorizationAuthority;
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "production-unavailable-011",
            "production-memory-011",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(
                &cap,
                &target("production-memory-011", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    #[test]
    fn timestamp_rejects_invalid_calendar_date() {
        assert_eq!(
            Timestamp::new("2026-02-30T12:00:00Z"),
            Err(AuthorizationError::Indeterminate)
        );
    }

    #[test]
    fn timestamp_accepts_valid_utc_value() {
        assert_eq!(Timestamp::new(NOW).unwrap().as_str(), NOW);
    }

    #[test]
    fn scope_set_requires_every_requested_scope() {
        let granted = scopes(&["scope-A", "scope-B"]);
        let requested = scopes(&["scope-A", "scope-B"]);

        assert!(requested.is_subset_of(&granted));

        assert!(!scopes(&["scope-A", "scope-C"]).is_subset_of(&granted));
    }

    #[test]
    fn pending_decision_is_not_proof() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let decision = AuthorizationDecision::new(
            AuthorizationEffect::Allow,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("memory-pending"),
            scopes(&["scope-A"]),
            PermissionEpoch::new(1),
            AuthorizationDecisionRef::pending_i(),
            PolicyRef::new("test-policy").unwrap(),
            audience(),
            Timestamp::new(NOW).unwrap(),
            Timestamp::new(LATER).unwrap(),
            true,
        )
        .unwrap();

        let cap = VerifiedAuthorization::from_authority_decision(decision).into_capability();

        assert_eq!(
            validate(
                &cap,
                &target("memory-pending", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::MissingDecision)
        );
    }

    #[test]
    fn authority_revalidation_error_is_preserved_without_consuming_decision() {
        let mut authority = TestAuthority::new();
        authority.revalidation_error = Some(AuthorizationError::DecisionRevoked);

        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-revalidation-015",
            "memory-revalidation-015",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        let target = target("memory-revalidation-015", &["scope-A"]);

        assert_eq!(
            validate(&cap, &target, &authority, &guard,),
            Err(AuthorizationError::DecisionRevoked)
        );

        // Once revalidation succeeds, the same decision remains usable.
        authority.revalidation_error = None;

        assert_eq!(validate(&cap, &target, &authority, &guard,), Ok(()));

        // A successful validation consumes the decision exactly once.
        assert_eq!(
            validate(&cap, &target, &authority, &guard,),
            Err(AuthorizationError::ReplayDetected)
        );
    }

    #[test]
    fn denied_effect_is_not_allow() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-denied-016",
            "memory-denied-016",
            &["scope-A"],
            1,
            AuthorizationEffect::Deny,
        );

        assert_eq!(
            validate(
                &cap,
                &target("memory-denied-016", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::Denied)
        );
    }

    #[test]
    fn unauthenticated_principal_is_rejected() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let decision = AuthorizationDecision::new(
            AuthorizationEffect::Allow,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("memory-unauthenticated"),
            scopes(&["scope-A"]),
            PermissionEpoch::new(1),
            make_decision_ref("negative-unauthenticated-017"),
            PolicyRef::new("test-policy").unwrap(),
            audience(),
            Timestamp::new(NOW).unwrap(),
            Timestamp::new(LATER).unwrap(),
            false,
        )
        .unwrap();

        let cap = VerifiedAuthorization::from_authority_decision(decision).into_capability();

        assert_eq!(
            validate(
                &cap,
                &target("memory-unauthenticated", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::PrincipalMismatch)
        );
    }

    #[test]
    fn replay_guards_are_instance_isolated() {
        let authority = TestAuthority::new();

        let cap = capability(
            "isolated-decision-018",
            "memory-isolated-018",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        let first_guard = CapabilityReplayGuard::new();
        let second_guard = CapabilityReplayGuard::new();
        let target = target("memory-isolated-018", &["scope-A"]);

        assert_eq!(validate(&cap, &target, &authority, &first_guard), Ok(()));

        assert_eq!(validate(&cap, &target, &authority, &second_guard), Ok(()));

        assert_eq!(
            validate(&cap, &target, &authority, &first_guard),
            Err(AuthorizationError::ReplayDetected)
        );
    }

    #[test]
    fn authz_rejects_empty_required_scope_set() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-empty-required-scope-021",
            "memory-empty-required-scope-021",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(
                &cap,
                &target("memory-empty-required-scope-021", &[]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::ScopeNotGranted)
        );
    }

    #[test]
    fn empty_granted_scope_set_is_not_authorization() {
        let authority = TestAuthority::new();
        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "negative-empty-granted-scope-022",
            "memory-empty-granted-scope-022",
            &[],
            1,
            AuthorizationEffect::Allow,
        );

        assert_eq!(
            validate(
                &cap,
                &target("memory-empty-granted-scope-022", &["scope-A"]),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::ScopeNotGranted)
        );
    }

    #[test]
    fn caller_decision_alone_is_not_a_capability() {
        let caller_decision = AuthorizationDecision::new(
            AuthorizationEffect::Allow,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("memory-1"),
            scopes(&["scope-A"]),
            PermissionEpoch::new(1),
            make_decision_ref("caller-constructed-allow"),
            PolicyRef::new("caller-policy").unwrap(),
            audience(),
            Timestamp::new(NOW).unwrap(),
            Timestamp::new(LATER).unwrap(),
            true,
        )
        .unwrap();

        assert_eq!(caller_decision.effect, AuthorizationEffect::Allow);
        assert!(caller_decision.authenticated);
        assert!(caller_decision.decision_ref.data().is_some());

        let unavailable = UnavailableAuthorizationAuthority;

        assert_eq!(
            unavailable.authorize(&request()).map(|_| ()),
            Err(AuthorizationError::AuthorityUnavailable)
        );

        // A raw caller-created decision has no public conversion path to
        // VerifiedAuthorization or AuthorizationCapability.

        let trusted_authority = TestAuthority::new();
        let verified = trusted_authority.authorize(&request()).unwrap();
        let cap = verified.into_capability();

        assert_eq!(
            validate_capability(
                &cap,
                &target("memory-1", &["scope-A"]),
                &policy_domain(),
                &unavailable,
                &CapabilityReplayGuard::new(),
            ),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    // Criterion 5: the authority watermark query, capability validation, and
    // optional capability validation all use one explicit PolicyDomain, and a
    // cross-domain input fails closed.
    #[test]
    fn authority_watermark_is_partitioned_by_explicit_domain() {
        let mut authority = TestAuthority::new();
        authority.set_other_domain_high_watermark(5);

        assert_eq!(
            authority.permission_epoch_high_watermark(&policy_domain()),
            Ok((PermissionEpoch::new(1), InvalidationSeq::new(0)))
        );
        assert_eq!(
            authority.permission_epoch_high_watermark(&other_policy_domain()),
            Ok((PermissionEpoch::new(5), InvalidationSeq::new(0)))
        );

        let unknown = PolicyDomain::new(
            OpaqueId::new(POLICY_TENANT).unwrap(),
            OpaqueId::new(POLICY_GRANT_DOMAIN).unwrap(),
            IssuerId::new("issuer-unknown").unwrap(),
        );
        assert_eq!(
            authority.permission_epoch_high_watermark(&unknown),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    #[test]
    fn validate_capability_forwards_the_explicit_domain() {
        let mut authority = TestAuthority::new();
        authority.set_other_domain_high_watermark(5);

        let guard = CapabilityReplayGuard::new();

        let in_domain = capability(
            "domain-forward-allow",
            "memory-domain-forward",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );
        assert_eq!(
            validate_capability(
                &in_domain,
                &target("memory-domain-forward", &["scope-A"]),
                &policy_domain(),
                &authority,
                &guard,
            ),
            Ok(())
        );

        // Same capability, different partition: the higher watermark there
        // makes the epoch stale. A caller that inferred the domain could not
        // observe this.
        let cross_domain = capability(
            "domain-forward-cross",
            "memory-domain-forward",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );
        assert_eq!(
            validate_capability(
                &cross_domain,
                &target("memory-domain-forward", &["scope-A"]),
                &other_policy_domain(),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::EpochStale)
        );

        // Unknown domain: fail closed at the watermark query.
        let unregistered = capability(
            "domain-forward-unknown",
            "memory-domain-forward",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );
        let unknown = PolicyDomain::new(
            OpaqueId::new(POLICY_TENANT).unwrap(),
            OpaqueId::new(POLICY_GRANT_DOMAIN).unwrap(),
            IssuerId::new("issuer-unknown").unwrap(),
        );
        assert_eq!(
            validate_capability(
                &unregistered,
                &target("memory-domain-forward", &["scope-A"]),
                &unknown,
                &authority,
                &guard,
            ),
            Err(AuthorizationError::AuthorityUnavailable)
        );
    }

    #[test]
    fn validate_optional_capability_forwards_the_explicit_domain() {
        let mut authority = TestAuthority::new();
        authority.set_other_domain_high_watermark(5);

        let guard = CapabilityReplayGuard::new();

        let cap = capability(
            "domain-optional-allow",
            "memory-domain-optional",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );
        assert_eq!(
            validate_optional_capability(
                Some(&cap),
                &target("memory-domain-optional", &["scope-A"]),
                &policy_domain(),
                &authority,
                &guard,
            ),
            Ok(())
        );

        let cross = capability(
            "domain-optional-cross",
            "memory-domain-optional",
            &["scope-A"],
            1,
            AuthorizationEffect::Allow,
        );
        assert_eq!(
            validate_optional_capability(
                Some(&cross),
                &target("memory-domain-optional", &["scope-A"]),
                &other_policy_domain(),
                &authority,
                &guard,
            ),
            Err(AuthorizationError::EpochStale)
        );
    }

    #[test]
    fn authorization_decision_accepts_same_second_fractional_expiry() {
        let issued_at = Timestamp::new("2026-11-27T12:00:00.10Z").unwrap();
        let expires_at = Timestamp::new("2026-11-27T12:00:00.9Z").unwrap();

        let decision = AuthorizationDecision::new(
            AuthorizationEffect::Allow,
            principal(),
            AuthorizationOperation::MemoryReadVersion,
            resource("mem-1"),
            scopes(&["scope-a"]),
            PermissionEpoch::new(1),
            make_decision_ref("dec-1"),
            PolicyRef::new("test-policy").unwrap(),
            audience(),
            issued_at,
            expires_at,
            true,
        );

        assert!(decision.is_ok());
    }
}

#[cfg(test)]
mod timestamp_instant_tests {
    use super::*;
    use memory_domain::{
        AuthorizationDecisionData, AuthorizationDecisionKind, IssuerId, I_DEV_BASELINE_ISSUER,
    };

    fn ts(value: &str) -> Timestamp {
        Timestamp::new(value).expect("valid RFC3339 UTC timestamp")
    }

    #[test]
    fn timestamp_fractional_ordering_uses_numeric_instant() {
        let later = ts("2026-11-27T12:00:00.9Z");
        let earlier = ts("2026-11-27T12:00:00.10Z");

        assert!(later > earlier);
        assert!(earlier < later);
    }

    #[test]
    fn timestamp_fractional_equivalence_ignores_trailing_zeroes() {
        assert_eq!(ts("2026-11-27T12:00:00.1Z"), ts("2026-11-27T12:00:00.10Z"));

        assert_eq!(ts("2026-11-27T12:00:00Z"), ts("2026-11-27T12:00:00.000Z"));
    }

    #[test]
    fn timestamp_arbitrary_precision_fraction_is_not_truncated() {
        assert!(ts("2026-11-27T12:00:00.100000000002Z") > ts("2026-11-27T12:00:00.100000000001Z"));

        assert!(ts("2026-11-27T12:00:00.100000000001Z") > ts("2026-11-27T12:00:00.1Z"));
    }

    #[test]
    fn timestamp_preserves_original_representation() {
        let timestamp = ts("2026-11-27T12:00:00.100Z");

        assert_eq!(timestamp.as_str(), "2026-11-27T12:00:00.100Z");
    }

    #[test]
    fn timestamp_hash_is_consistent_with_instant_equality() {
        use std::collections::hash_map::DefaultHasher;

        fn hash(value: &Timestamp) -> u64 {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        let first = ts("2026-11-27T12:00:00.1Z");
        let second = ts("2026-11-27T12:00:00.10Z");

        assert_eq!(first, second);
        assert_eq!(hash(&first), hash(&second));
    }

    #[test]
    fn timestamp_expiration_is_false_immediately_before_expiry() {
        let now = ts("2026-11-27T12:00:00.899Z");
        let expires_at = ts("2026-11-27T12:00:00.9Z");

        assert!(!expires_at.is_expired_at(&now));
    }

    #[test]
    fn timestamp_expiration_is_true_at_exact_instant() {
        let now = ts("2026-11-27T12:00:00.90Z");
        let expires_at = ts("2026-11-27T12:00:00.9Z");

        assert!(expires_at.is_expired_at(&now));
    }

    #[test]
    fn timestamp_authorization_decision_issued_before_expiry() {
        let issued_at = ts("2026-11-27T12:00:00.10Z");
        let expires_at = ts("2026-11-27T12:00:00.9Z");
        let make = |issued_at: Timestamp, expires_at: Timestamp| {
            AuthorizationDecision::new(
                AuthorizationEffect::Allow,
                PrincipalRef::new("timestamp-principal").unwrap(),
                AuthorizationOperation::MemoryReadVersion,
                AuthorizationResourceRef::new("timestamp-resource").unwrap(),
                ScopeSet::new(vec![]).unwrap(),
                PermissionEpoch::new(1),
                AuthorizationDecisionRef::from_issued_data(AuthorizationDecisionData {
                    decision_id: OpaqueId::new("timestamp-decision").unwrap(),
                    issuer: IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
                    subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
                    issued_at: issued_at.as_str().to_owned(),
                    decision_kind: AuthorizationDecisionKind::Approved,
                })
                .unwrap(),
                PolicyRef::new("timestamp-policy").unwrap(),
                AuthorizationAudience::new("timestamp-audience").unwrap(),
                issued_at,
                expires_at,
                true,
            )
        };
        assert!(make(issued_at.clone(), expires_at.clone()).is_ok());
        assert_eq!(
            make(ts("2026-11-27T12:00:00.1Z"), ts("2026-11-27T12:00:00.10Z")),
            Err(AuthorizationError::DecisionExpired)
        );
        assert_eq!(
            make(expires_at, issued_at),
            Err(AuthorizationError::DecisionExpired)
        );
    }
}

#[cfg(test)]
mod forget_scope_tests {
    use super::forget_scope_matches;

    #[test]
    fn forget_scope_matches_bare_and_target_scoped_grants_only() {
        assert!(forget_scope_matches("memory:forget", "memory-1"));
        assert!(forget_scope_matches("memory:forget:memory-1", "memory-1"));
        assert!(!forget_scope_matches("memory:forget:memory-2", "memory-1"));
        assert!(!forget_scope_matches("memory:forget-memory-1", "memory-1"));
        assert!(!forget_scope_matches("memory:forget", ""));
        assert!(!forget_scope_matches("memory:read", "memory-1"));
        assert!(!forget_scope_matches("memory:write", "memory-1"));
    }
}
