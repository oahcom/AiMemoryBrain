//! Payload claims versus authentication (contract section 10).
//!
//! Payload `ActorRef`, producer, adapter, tenant, project, environment, policy
//! domain and issuer values are untrusted claims. A match never replaces
//! signature/session verification: no comparison result can be turned into an
//! [`AuthenticatedContext`], and a mismatch is rejected and security-audited.
//!
//! Owner ruling O-5 extends the declaration dimensions by `policy_domain` and
//! `issuer`. The issuer dimension already existed in the v1 model as
//! `issuer_id`, so it is reused rather than duplicated. The policy-domain
//! dimension is the three-dimensional [`PolicyDomain`] (`tenant`,
//! `grant_domain`, `issuer`); epoch and sequence are not repeated here 鈥?they
//! are keyed by that same domain and checked by
//! [`VerifiedTransport::bind_policy_domain`].
//!
//! Two call shapes share this one declaration and comparison model:
//! [`verify_payload_binding`] compares caller-supplied claims directly, and
//! [`VerifiedTransport::attest`] vouches for claims at the transport boundary.
//! Both compare the same [`PayloadClaims`] against the same
//! [`AuthenticatedContext`], and both carry `()` on success.

use crate::PolicyDomain;
use memory_domain::{ActorRef, OpaqueId};

use std::fmt;

/// Number of comparable claim dimensions; the width of [`ClaimField::ALL`].
const DIMENSIONS: usize = 8;

/// One comparable dimension of a payload claim.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ClaimField {
    ActorRef,
    ProducerId,
    AdapterId,
    Tenant,
    Project,
    Environment,
    /// O-5: the three-dimensional policy domain a claim was authorized under.
    PolicyDomain,
    /// O-5: the issuer that signed the claim (the v1 `issuer_id` dimension).
    Issuer,
}

impl ClaimField {
    /// Every dimension a protected boundary must compare.
    pub const ALL: [ClaimField; DIMENSIONS] = [
        ClaimField::ActorRef,
        ClaimField::ProducerId,
        ClaimField::AdapterId,
        ClaimField::Tenant,
        ClaimField::Project,
        ClaimField::Environment,
        ClaimField::PolicyDomain,
        ClaimField::Issuer,
    ];

    /// The claim field name reported by [`PayloadBindingMismatch`].
    pub const fn as_str(self) -> &'static str {
        match self {
            ClaimField::ActorRef => "actor_ref",
            ClaimField::ProducerId => "producer_id",
            ClaimField::AdapterId => "adapter_id",
            ClaimField::Tenant => "tenant_id",
            ClaimField::Project => "project_id",
            ClaimField::Environment => "environment",
            ClaimField::PolicyDomain => "policy_domain",
            ClaimField::Issuer => "issuer_id",
        }
    }
}

/// Blank, wildcard (`*`, `?`), and control-character values are not comparable declarations.
fn normalize(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && !trimmed.contains('*')
        && !trimmed.contains('?')
        && !trimmed.chars().any(char::is_control))
    .then_some(trimmed)
}

/// Identity values supplied by an authentication boundary or untrusted input.
///
/// This data container is not an authentication credential. Constructing it
/// never creates an [`AuthenticatedContext`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedContextData {
    /// Actor identity.
    pub actor_ref: ActorRef,
    /// Producer identity, if declared.
    pub producer_id: Option<OpaqueId>,
    /// Adapter identity, if declared.
    pub adapter_id: Option<OpaqueId>,
    /// Tenant identity.
    pub tenant_id: OpaqueId,
    /// Project identity, if declared.
    pub project_id: Option<OpaqueId>,
    /// Environment identity.
    pub environment: OpaqueId,
    /// Issuer identity.
    pub issuer_id: OpaqueId,
    /// O-5: policy domain, if attested.
    pub policy_domain: Option<PolicyDomain>,
}

/// Verified identity supplied by the authentication boundary.
///
/// Its fields are private so downstream crates cannot forge authentication.
/// Only this crate's verified authentication path can create an authenticated
/// value; [`Self::unauthenticated`] is available for untrusted input.
///
/// ```compile_fail
/// use memory_authorization::AuthenticatedContext;
///
/// let _forged = AuthenticatedContext {
///     authenticated: true,
///     ..unimplemented!()
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedContext {
    authenticated: bool,
    actor_ref: ActorRef,
    producer_id: Option<OpaqueId>,
    adapter_id: Option<OpaqueId>,
    tenant_id: OpaqueId,
    project_id: Option<OpaqueId>,
    environment: OpaqueId,
    issuer_id: OpaqueId,
    /// O-5: the authenticated policy domain, when the transport attested one.
    policy_domain: Option<PolicyDomain>,
}

impl AuthenticatedContext {
    /// Construct an authenticated context only inside this crate's verifier.
    #[must_use]
    pub(crate) fn authenticated(data: AuthenticatedContextData) -> Self {
        Self::new(true, data)
    }

    /// Whether the authentication boundary verified this context.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Authenticated actor reference.
    #[must_use]
    pub const fn actor_ref(&self) -> &ActorRef {
        &self.actor_ref
    }

    /// Authenticated producer identifier, if present.
    #[must_use]
    pub const fn producer_id(&self) -> Option<&OpaqueId> {
        self.producer_id.as_ref()
    }

    /// Authenticated adapter identifier, if present.
    #[must_use]
    pub const fn adapter_id(&self) -> Option<&OpaqueId> {
        self.adapter_id.as_ref()
    }

    /// Authenticated tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &OpaqueId {
        &self.tenant_id
    }

    /// Authenticated project identifier, if present.
    #[must_use]
    pub const fn project_id(&self) -> Option<&OpaqueId> {
        self.project_id.as_ref()
    }

    /// Authenticated environment identifier.
    #[must_use]
    pub const fn environment(&self) -> &OpaqueId {
        &self.environment
    }

    /// Authenticated issuer identifier.
    #[must_use]
    pub const fn issuer_id(&self) -> &OpaqueId {
        &self.issuer_id
    }

    /// Authenticated policy domain, if attested.
    #[must_use]
    pub const fn policy_domain(&self) -> Option<&PolicyDomain> {
        self.policy_domain.as_ref()
    }

    fn new(authenticated: bool, data: AuthenticatedContextData) -> Self {
        Self {
            authenticated,
            actor_ref: data.actor_ref,
            producer_id: data.producer_id,
            adapter_id: data.adapter_id,
            tenant_id: data.tenant_id,
            project_id: data.project_id,
            environment: data.environment,
            issuer_id: data.issuer_id,
            policy_domain: data.policy_domain,
        }
    }

    /// Construct an explicitly unauthenticated context from untrusted values.
    #[must_use]
    pub fn unauthenticated(data: AuthenticatedContextData) -> Self {
        Self::new(false, data)
    }

    fn scalar(&self, field: ClaimField) -> Option<&str> {
        let raw = match field {
            ClaimField::ActorRef => Some(self.actor_ref.actor_id.as_str()),
            ClaimField::ProducerId => self.producer_id.as_ref().map(OpaqueId::as_str),
            ClaimField::AdapterId => self.adapter_id.as_ref().map(OpaqueId::as_str),
            ClaimField::Tenant => Some(self.tenant_id.as_str()),
            ClaimField::Project => self.project_id.as_ref().map(OpaqueId::as_str),
            ClaimField::Environment => Some(self.environment.as_str()),
            ClaimField::Issuer => Some(self.issuer_id.as_str()),
            ClaimField::PolicyDomain => None,
        };
        raw.and_then(normalize)
    }

    fn policy_domain_is_comparable(&self) -> bool {
        self.policy_domain.as_ref().is_some_and(|domain| {
            domain_dimensions(domain)
                .into_iter()
                .all(|v| normalize(v).is_some())
        })
    }
}

fn domain_dimensions(domain: &PolicyDomain) -> [&str; 3] {
    [
        domain.tenant.as_str(),
        domain.grant_domain.as_str(),
        domain.issuer.as_str(),
    ]
}

/// Untrusted identity claims carried by a payload.
#[derive(Clone, Debug, Default)]
pub struct PayloadClaims {
    pub actor_ref: Option<ActorRef>,
    pub producer_id: Option<OpaqueId>,
    pub adapter_id: Option<OpaqueId>,
    pub tenant_id: Option<OpaqueId>,
    pub project_id: Option<OpaqueId>,
    pub environment: Option<OpaqueId>,
    pub issuer_id: Option<OpaqueId>,
    /// O-5: declared policy domain.
    pub policy_domain: Option<PolicyDomain>,
    /// Claim fields this boundary does not recognise; never ignored.
    pub unknown_fields: Vec<String>,
}

impl PayloadClaims {
    /// Claims never authenticate, whatever values they carry.
    pub fn authenticate(&self) -> Result<AuthenticatedContext, BindingError> {
        Err(BindingError::ClaimsAreNotCredentials)
    }

    fn raw_scalar(&self, field: ClaimField) -> Option<&str> {
        match field {
            ClaimField::ActorRef => self.actor_ref.as_ref().map(|actor| actor.actor_id.as_str()),
            ClaimField::ProducerId => self.producer_id.as_ref().map(OpaqueId::as_str),
            ClaimField::AdapterId => self.adapter_id.as_ref().map(OpaqueId::as_str),
            ClaimField::Tenant => self.tenant_id.as_ref().map(OpaqueId::as_str),
            ClaimField::Project => self.project_id.as_ref().map(OpaqueId::as_str),
            ClaimField::Environment => self.environment.as_ref().map(OpaqueId::as_str),
            ClaimField::Issuer => self.issuer_id.as_ref().map(OpaqueId::as_str),
            ClaimField::PolicyDomain => None,
        }
    }
}

/// A payload-binding rejection: field name and reason code only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadBindingMismatch {
    pub field: &'static str,
    pub reason_code: &'static str,
}

impl PayloadBindingMismatch {
    fn unauthenticated() -> Self {
        Self {
            field: "authenticated",
            reason_code: "UNAUTHENTICATED",
        }
    }

    fn identity(field: &'static str) -> Self {
        Self {
            field,
            reason_code: "IDENTITY_MISMATCH",
        }
    }
}

/// Whether an absent claim is a rejection (attested transport) or an
/// unasserted dimension (direct comparison).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Presence {
    Optional,
    Required,
}

fn bind_field(
    context: &AuthenticatedContext,
    claims: &PayloadClaims,
    field: ClaimField,
    presence: Presence,
) -> Result<(), BindingError> {
    if field == ClaimField::PolicyDomain {
        let Some(claim) = claims.policy_domain.as_ref() else {
            return match presence {
                Presence::Optional => Ok(()),
                Presence::Required => Err(BindingError::MissingClaim(ClaimField::PolicyDomain)),
            };
        };

        if !domain_dimensions(claim)
            .into_iter()
            .all(|value| normalize(value).is_some())
        {
            return Err(BindingError::MissingClaim(ClaimField::PolicyDomain));
        }

        let Some(trusted) = context.policy_domain.as_ref() else {
            return Err(BindingError::MissingAuthenticatedDimension(
                ClaimField::PolicyDomain,
            ));
        };

        return if claim == trusted {
            Ok(())
        } else {
            Err(BindingError::Mismatch(ClaimField::PolicyDomain))
        };
    }

    let Some(raw_claim) = claims.raw_scalar(field) else {
        return match presence {
            Presence::Optional => Ok(()),
            Presence::Required => Err(BindingError::MissingClaim(field)),
        };
    };

    // A present claim that is blank or contains wildcards (`*`, `?`) MUST fail
    // closed even under `Presence::Optional` (`verify_payload_binding`).
    let Some(claim) = normalize(raw_claim) else {
        return Err(BindingError::MissingClaim(field));
    };

    match (Some(claim), context.scalar(field)) {
        (None, _) if presence == Presence::Optional => Ok(()),
        (None, _) => Err(BindingError::MissingClaim(field)),
        (Some(_), None) => Err(BindingError::MissingAuthenticatedDimension(field)),
        (Some(claim), Some(trusted)) if claim != trusted => Err(BindingError::Mismatch(field)),
        (Some(_), Some(_)) => Ok(()),
    }
}

/// The single dimension walker shared by both call shapes.
fn compare_dimensions(
    context: &AuthenticatedContext,
    claims: &PayloadClaims,
    presence: Presence,
) -> Result<(), BindingError> {
    for field in ClaimField::ALL {
        bind_field(context, claims, field, presence)?;
    }
    Ok(())
}

/// Compare payload claims against an authenticated context.
///
/// Only dimensions the payload asserts are compared; a claim that names a
/// dimension the context does not carry is rejected. Unknown claim fields are
/// rejected too. A match proves agreement only and yields `()`.
pub fn verify_payload_binding(
    ctx: &AuthenticatedContext,
    claims: &PayloadClaims,
) -> Result<(), PayloadBindingMismatch> {
    if !ctx.is_authenticated() {
        return Err(PayloadBindingMismatch::unauthenticated());
    }

    if !claims.unknown_fields.is_empty() {
        return Err(PayloadBindingMismatch {
            field: "unknown_fields",
            reason_code: "UNKNOWN_CLAIM",
        });
    }

    compare_dimensions(ctx, claims, Presence::Optional).map_err(|error| {
        PayloadBindingMismatch::identity(error.field_opt().map_or("claim", ClaimField::as_str))
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BindingError {
    ClaimsAreNotCredentials,
    Unauthenticated,
    UnknownClaimRejected,
    MissingClaim(ClaimField),
    MissingAuthenticatedDimension(ClaimField),
    Mismatch(ClaimField),
    Indeterminate,
}

impl BindingError {
    fn field_opt(&self) -> Option<ClaimField> {
        match self {
            Self::MissingClaim(field)
            | Self::MissingAuthenticatedDimension(field)
            | Self::Mismatch(field) => Some(*field),
            Self::ClaimsAreNotCredentials
            | Self::Unauthenticated
            | Self::UnknownClaimRejected
            | Self::Indeterminate => None,
        }
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for BindingError {}

/// Security audit record for a rejected binding: decision, field name and
/// correlation id only, never a claim or authenticated value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityAuditEvent {
    pub decision: &'static str,
    pub field: Option<ClaimField>,
    pub correlation_id: String,
}

/// A rejection, always paired with its security audit event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimMismatch {
    pub error: BindingError,
    pub audit: SecurityAuditEvent,
}

impl ClaimMismatch {
    fn new(error: BindingError, correlation_id: &str) -> Self {
        Self {
            audit: SecurityAuditEvent {
                decision: "REJECTED",
                field: error.field_opt(),
                correlation_id: correlation_id.to_owned(),
            },
            error,
        }
    }
}

impl fmt::Display for ClaimMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.error)
    }
}

impl std::error::Error for ClaimMismatch {}

/// A transport that has already verified its signature and session: the only
/// seam producing an [`AuthenticatedContext`]. A blank or wildcard dimension is
/// refused rather than counted as compared.
#[derive(Clone, Debug)]
pub struct VerifiedTransport {
    context: AuthenticatedContext,
}

impl VerifiedTransport {
    /// Call only after signature and session verification; the payload is not
    /// consulted here.
    ///
    /// O-5: `policy_domain` and `issuer` are authenticated declaration
    /// dimensions. A missing one of either, or a policy domain that contradicts
    /// the authenticated tenant or issuer, is refused 鈥?never defaulted.
    pub fn attest(context: AuthenticatedContext) -> Result<Self, BindingError> {
        if !context.is_authenticated() {
            return Err(BindingError::Unauthenticated);
        }

        for field in ClaimField::ALL {
            let attested = if field == ClaimField::PolicyDomain {
                context.policy_domain_is_comparable()
            } else {
                context.scalar(field).is_some()
            };

            if !attested {
                return Err(BindingError::MissingAuthenticatedDimension(field));
            }
        }

        let Some(domain) = context.policy_domain.as_ref() else {
            return Err(BindingError::MissingAuthenticatedDimension(
                ClaimField::PolicyDomain,
            ));
        };

        if domain.tenant != context.tenant_id {
            return Err(BindingError::Mismatch(ClaimField::Tenant));
        }

        if domain.issuer.as_str() != context.issuer_id.as_str() {
            return Err(BindingError::Mismatch(ClaimField::Issuer));
        }

        let AuthenticatedContext {
            actor_ref,
            producer_id,
            adapter_id,
            tenant_id,
            project_id,
            environment,
            issuer_id,
            policy_domain,
            ..
        } = context;
        let context = AuthenticatedContext::authenticated(AuthenticatedContextData {
            actor_ref,
            producer_id,
            adapter_id,
            tenant_id,
            project_id,
            environment,
            issuer_id,
            policy_domain,
        });

        Ok(Self { context })
    }

    /// Return the immutable context attested by this transport.
    #[must_use]
    pub fn context(&self) -> &AuthenticatedContext {
        &self.context
    }

    /// Compare payload claims against this authenticated context.
    ///
    /// Every dimension is mandatory here: an absent, blank or wildcard claim, an
    /// unknown claim field and a blank correlation id all fail closed. A match
    /// proves agreement only and yields `()`.
    pub fn bind(&self, claims: &PayloadClaims, correlation_id: &str) -> Result<(), ClaimMismatch> {
        if !claims.unknown_fields.is_empty() {
            return Err(ClaimMismatch::new(
                BindingError::UnknownClaimRejected,
                correlation_id,
            ));
        }

        if normalize(correlation_id).is_none() {
            return Err(ClaimMismatch::new(
                BindingError::Indeterminate,
                correlation_id,
            ));
        }

        compare_dimensions(&self.context, claims, Presence::Required)
            .map_err(|error| ClaimMismatch::new(error, correlation_id))
    }

    /// O-5: prove that this authenticated transport belongs to the epoch
    /// partition `domain` before any epoch or sequence is trusted.
    ///
    /// The three identity dimensions of [`PolicyDomain`] are compared against
    /// the authenticated ones: `tenant`, `grant_domain` as the policy-domain
    /// dimension and `issuer`. A disagreement, or a domain that cannot yield a
    /// comparable value, is rejected; a match only proves agreement and mints
    /// no context.
    pub fn bind_policy_domain(
        &self,
        domain: &PolicyDomain,
        correlation_id: &str,
    ) -> Result<(), ClaimMismatch> {
        if normalize(correlation_id).is_none() {
            return Err(ClaimMismatch::new(
                BindingError::Indeterminate,
                correlation_id,
            ));
        }

        let Some(authenticated) = self.context.policy_domain.as_ref() else {
            return Err(ClaimMismatch::new(
                BindingError::MissingAuthenticatedDimension(ClaimField::PolicyDomain),
                correlation_id,
            ));
        };

        let expected = [
            (
                ClaimField::Tenant,
                authenticated.tenant.as_str(),
                domain.tenant.as_str(),
            ),
            (
                ClaimField::PolicyDomain,
                authenticated.grant_domain.as_str(),
                domain.grant_domain.as_str(),
            ),
            (
                ClaimField::Issuer,
                authenticated.issuer.as_str(),
                domain.issuer.as_str(),
            ),
        ];

        for (field, authenticated_value, expected_value) in expected {
            if normalize(expected_value).is_none() {
                return Err(ClaimMismatch::new(
                    BindingError::Indeterminate,
                    correlation_id,
                ));
            }

            if authenticated_value != expected_value {
                return Err(ClaimMismatch::new(
                    BindingError::Mismatch(field),
                    correlation_id,
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use memory_domain::IssuerId;

    const CORRELATION: &str = "corr-binding-002";
    const TENANT: &str = "tenant-verified";
    const GRANT_DOMAIN: &str = "domain-verified";
    const ISSUER: &str = "issuer-verified";

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn actor(value: &str) -> ActorRef {
        ActorRef {
            actor_id: id(value),
        }
    }

    fn domain(tenant: &str, grant_domain: &str, issuer_id: &str) -> PolicyDomain {
        PolicyDomain::new(
            id(tenant),
            id(grant_domain),
            IssuerId::new(issuer_id).unwrap(),
        )
    }

    fn context(authenticated: bool) -> AuthenticatedContext {
        let data = AuthenticatedContextData {
            actor_ref: actor("actor-verified"),
            producer_id: Some(id("producer-verified")),
            adapter_id: Some(id("adapter-verified")),
            tenant_id: id(TENANT),
            project_id: Some(id("project-verified")),
            environment: id("prod"),
            issuer_id: id(ISSUER),
            policy_domain: Some(domain(TENANT, GRANT_DOMAIN, ISSUER)),
        };
        if authenticated {
            AuthenticatedContext::authenticated(data)
        } else {
            AuthenticatedContext::unauthenticated(data)
        }
    }

    fn matching_claims() -> PayloadClaims {
        PayloadClaims {
            actor_ref: Some(actor("actor-verified")),
            producer_id: Some(id("producer-verified")),
            adapter_id: Some(id("adapter-verified")),
            tenant_id: Some(id(TENANT)),
            project_id: Some(id("project-verified")),
            environment: Some(id("prod")),
            issuer_id: Some(id(ISSUER)),
            policy_domain: Some(domain(TENANT, GRANT_DOMAIN, ISSUER)),
            unknown_fields: Vec::new(),
        }
    }

    fn transport() -> VerifiedTransport {
        VerifiedTransport::attest(context(true)).expect("verified transport")
    }

    fn reject(claims: &PayloadClaims) -> ClaimMismatch {
        transport().bind(claims, CORRELATION).unwrap_err()
    }

    #[test]
    fn all_matching_claims_pass_for_authenticated_context() {
        assert_eq!(
            verify_payload_binding(&context(true), &matching_claims()),
            Ok(())
        );

        // O-5: the policy-domain dimension is compared by the direct entry too.
        let mut claims = matching_claims();
        claims.policy_domain = Some(domain(TENANT, GRANT_DOMAIN, "issuer-other"));
        assert_eq!(
            verify_payload_binding(&context(true), &claims),
            Err(PayloadBindingMismatch::identity("policy_domain"))
        );
    }

    #[test]
    fn unauthenticated_context_is_rejected_even_when_claims_match() {
        assert_eq!(
            verify_payload_binding(&context(false), &matching_claims()),
            Err(PayloadBindingMismatch {
                field: "authenticated",
                reason_code: "UNAUTHENTICATED",
            })
        );
    }

    #[test]
    fn actor_ref_mismatch_is_audited() {
        let mut claims = matching_claims();
        claims.actor_ref = Some(actor("attacker"));
        assert_eq!(
            verify_payload_binding(&context(true), &claims),
            Err(PayloadBindingMismatch::identity("actor_ref"))
        );
    }

    #[test]
    fn producer_adapter_and_issuer_mismatches_are_audited() {
        let cases = [("producer_id", 0), ("adapter_id", 1), ("issuer_id", 2)];
        for (field, case) in cases {
            let mut claims = matching_claims();
            match case {
                0 => claims.producer_id = Some(id("attacker")),
                1 => claims.adapter_id = Some(id("attacker")),
                _ => claims.issuer_id = Some(id("attacker")),
            }
            assert_eq!(
                verify_payload_binding(&context(true), &claims),
                Err(PayloadBindingMismatch::identity(field))
            );
        }
    }

    #[test]
    fn tenant_project_and_environment_mismatches_are_audited() {
        let cases = [("tenant_id", 0), ("project_id", 1), ("environment", 2)];
        for (field, case) in cases {
            let mut claims = matching_claims();
            match case {
                0 => claims.tenant_id = Some(id("attacker")),
                1 => claims.project_id = Some(id("attacker")),
                _ => claims.environment = Some(id("attacker")),
            }
            assert_eq!(
                verify_payload_binding(&context(true), &claims),
                Err(PayloadBindingMismatch::identity(field))
            );
        }
    }

    #[test]
    fn claims_cannot_assert_dimensions_absent_from_context() {
        let mut ctx = context(true);
        ctx.producer_id = None;
        ctx.adapter_id = None;
        ctx.project_id = None;
        ctx.policy_domain = None;

        for (field, claim) in [
            (
                "producer_id",
                PayloadClaims {
                    producer_id: Some(id("producer-verified")),
                    ..PayloadClaims::default()
                },
            ),
            (
                "adapter_id",
                PayloadClaims {
                    adapter_id: Some(id("adapter-verified")),
                    ..PayloadClaims::default()
                },
            ),
            (
                "project_id",
                PayloadClaims {
                    project_id: Some(id("project-verified")),
                    ..PayloadClaims::default()
                },
            ),
            (
                "policy_domain",
                PayloadClaims {
                    policy_domain: Some(domain(TENANT, GRANT_DOMAIN, ISSUER)),
                    ..PayloadClaims::default()
                },
            ),
        ] {
            assert_eq!(
                verify_payload_binding(&ctx, &claim),
                Err(PayloadBindingMismatch::identity(field))
            );
        }
    }

    // 1. Every dimension is compared; one forged value rejects and is audited.
    #[test]
    fn binding_every_dimension_is_compared_and_audited() {
        for field in ClaimField::ALL {
            let forged = "forged-claim-value";
            let mut claims = matching_claims();
            match field {
                ClaimField::ActorRef => claims.actor_ref = Some(actor(forged)),
                ClaimField::ProducerId => claims.producer_id = Some(id(forged)),
                ClaimField::AdapterId => claims.adapter_id = Some(id(forged)),
                ClaimField::Tenant => claims.tenant_id = Some(id(forged)),
                ClaimField::Project => claims.project_id = Some(id(forged)),
                ClaimField::Environment => claims.environment = Some(id(forged)),
                ClaimField::PolicyDomain => {
                    claims.policy_domain = Some(domain(TENANT, forged, ISSUER))
                }
                ClaimField::Issuer => claims.issuer_id = Some(id(forged)),
            }
            let rejection = reject(&claims);
            assert_eq!(rejection.error, BindingError::Mismatch(field));
            assert_eq!(rejection.audit.decision, "REJECTED");
            assert_eq!(rejection.audit.field, Some(field));
            assert_eq!(rejection.audit.correlation_id, CORRELATION);
            assert!(!format!("{:?}", rejection.audit).contains(forged));
        }
    }

    // 2. Matching claims are accepted; agreement is not authentication.
    #[test]
    fn binding_matching_claims_are_accepted_but_not_credentials() {
        let claims = matching_claims();
        assert_eq!(transport().bind(&claims, CORRELATION), Ok(()));
        assert_eq!(
            claims.authenticate(),
            Err(BindingError::ClaimsAreNotCredentials)
        );
        // The context stays reachable solely through the verified transport.
        assert_eq!(
            transport().context().actor_ref().actor_id.as_str(),
            "actor-verified"
        );
    }

    // 3. An absent, blank or wildcard claim fails closed.
    #[test]
    fn binding_missing_or_wildcard_claim_fails_closed() {
        let mut absent = matching_claims();
        absent.environment = None;

        let mut wildcard = matching_claims();
        wildcard.environment = Some(id("*"));

        for claims in [absent, wildcard] {
            let rejection = reject(&claims);
            assert_eq!(
                rejection.error,
                BindingError::MissingClaim(ClaimField::Environment)
            );
            assert_eq!(rejection.audit.field, Some(ClaimField::Environment));
        }
    }

    // 4. An unverifiable authenticated dimension fails closed at attestation:
    //    "not compared" is never "compared".
    #[test]
    fn binding_missing_authenticated_dimension_fails_closed() {
        let mut ctx = context(true);
        ctx.issuer_id = id("*");
        let rejected = VerifiedTransport::attest(ctx);
        let expected = BindingError::MissingAuthenticatedDimension(ClaimField::Issuer);
        assert_eq!(rejected.map(|_| ()), Err(expected));
    }

    // 5. A caller-constructed ActorRef naming the actor earns nothing alone.
    #[test]
    fn binding_caller_constructed_actor_ref_is_not_identity() {
        let mut claims = matching_claims();
        claims.actor_ref = Some(actor("actor-verified"));
        claims.project_id = Some(id("project-other"));
        let rejection = reject(&claims);
        assert_eq!(rejection.error, BindingError::Mismatch(ClaimField::Project));
    }

    // 6. Unknown or future claim fields are rejected, never ignored; a blank
    //    correlation id is not a valid audit anchor either.
    #[test]
    fn binding_unknown_claim_field_and_blank_correlation_are_rejected() {
        let mut claims = matching_claims();
        claims.unknown_fields = vec!["impersonated_principal".to_owned()];
        let rejection = reject(&claims);
        assert_eq!(rejection.error, BindingError::UnknownClaimRejected);
        assert_eq!(rejection.audit.field, None);
        assert!(!format!("{:?}", rejection.audit).contains("impersonated_principal"));
        let blank = transport().bind(&matching_claims(), " ").unwrap_err();
        assert_eq!(blank.error, BindingError::Indeterminate);
    }

    // 7. O-5: the new policy-domain claim is mandatory; absent or wildcard
    //    fails closed instead of defaulting.
    #[test]
    fn attestation_missing_policy_domain_claim_is_rejected() {
        let mut absent = matching_claims();
        absent.policy_domain = None;
        let rejection = reject(&absent);
        assert_eq!(
            rejection.error,
            BindingError::MissingClaim(ClaimField::PolicyDomain)
        );
        assert_eq!(rejection.audit.field, Some(ClaimField::PolicyDomain));

        let mut wildcard = matching_claims();
        wildcard.policy_domain = Some(domain(TENANT, "*", ISSUER));
        assert_eq!(
            reject(&wildcard).error,
            BindingError::MissingClaim(ClaimField::PolicyDomain)
        );
    }

    // 8. O-5: the issuer claim is mandatory and never inherited.
    #[test]
    fn attestation_missing_issuer_claim_is_rejected() {
        for value in [None, Some(id("*"))] {
            let mut claims = matching_claims();
            claims.issuer_id = value;
            let rejection = reject(&claims);
            assert_eq!(
                rejection.error,
                BindingError::MissingClaim(ClaimField::Issuer)
            );
            assert_eq!(rejection.audit.field, Some(ClaimField::Issuer));
        }
    }

    // 9. O-5: a payload claiming another policy domain is rejected.
    #[test]
    fn attestation_cross_policy_domain_is_rejected() {
        let mut claims = matching_claims();
        claims.policy_domain = Some(domain(TENANT, "domain-other", ISSUER));
        let rejection = reject(&claims);
        assert_eq!(
            rejection.error,
            BindingError::Mismatch(ClaimField::PolicyDomain)
        );
        assert_eq!(rejection.audit.decision, "REJECTED");
        assert!(!format!("{:?}", rejection.audit).contains("domain-other"));
    }

    // 10. O-5: a payload claiming another issuer is rejected.
    #[test]
    fn attestation_cross_issuer_is_rejected() {
        let mut claims = matching_claims();
        claims.issuer_id = Some(id("issuer-other"));
        let rejection = reject(&claims);
        assert_eq!(rejection.error, BindingError::Mismatch(ClaimField::Issuer));
        assert_eq!(rejection.audit.field, Some(ClaimField::Issuer));
    }

    // 11. O-5: the two new authenticated dimensions fail closed at attestation.
    #[test]
    fn attestation_blank_policy_domain_or_issuer_fails_closed_at_attest() {
        let mut missing_policy_domain = context(true);
        missing_policy_domain.policy_domain = None;
        assert_eq!(
            VerifiedTransport::attest(missing_policy_domain).map(|_| ()),
            Err(BindingError::MissingAuthenticatedDimension(
                ClaimField::PolicyDomain
            ))
        );

        let mut wildcard_policy_domain = context(true);
        wildcard_policy_domain.policy_domain = Some(domain(TENANT, "*", ISSUER));
        assert_eq!(
            VerifiedTransport::attest(wildcard_policy_domain).map(|_| ()),
            Err(BindingError::MissingAuthenticatedDimension(
                ClaimField::PolicyDomain
            ))
        );

        let mut self_contradicting_issuer = context(true);
        self_contradicting_issuer.policy_domain =
            Some(domain(TENANT, GRANT_DOMAIN, "issuer-other"));
        assert_eq!(
            VerifiedTransport::attest(self_contradicting_issuer).map(|_| ()),
            Err(BindingError::Mismatch(ClaimField::Issuer))
        );
    }

    // 12. O-5: a transport whose authenticated issuer disagrees with the policy
    //     domain cannot vouch for that domain's epoch or sequence.
    #[test]
    fn attestation_issuer_disagreeing_with_policy_domain_is_rejected() {
        let transport = transport();
        assert_eq!(
            transport.bind_policy_domain(&domain(TENANT, GRANT_DOMAIN, ISSUER), CORRELATION),
            Ok(())
        );

        let foreign = domain(TENANT, GRANT_DOMAIN, "issuer-other");
        let rejection = transport
            .bind_policy_domain(&foreign, CORRELATION)
            .unwrap_err();
        assert_eq!(rejection.error, BindingError::Mismatch(ClaimField::Issuer));
        assert_eq!(rejection.audit.field, Some(ClaimField::Issuer));
        assert!(!format!("{:?}", rejection.audit).contains("issuer-other"));
    }

    // 13. O-5: the policy-domain dimension is what maps to the policy domain's
    //     grant domain, so a cross-domain lookup is rejected.
    #[test]
    fn attestation_policy_domain_disagreeing_with_policy_domain_is_rejected() {
        let transport = transport();

        let cross_domain = domain(TENANT, "domain-other", ISSUER);
        let rejection = transport
            .bind_policy_domain(&cross_domain, CORRELATION)
            .unwrap_err();
        assert_eq!(
            rejection.error,
            BindingError::Mismatch(ClaimField::PolicyDomain)
        );

        let cross_tenant = domain("tenant-other", GRANT_DOMAIN, ISSUER);
        let rejection = transport
            .bind_policy_domain(&cross_tenant, CORRELATION)
            .unwrap_err();
        assert_eq!(rejection.error, BindingError::Mismatch(ClaimField::Tenant));

        let blank_anchor = transport.bind_policy_domain(&cross_tenant, " ");
        assert_eq!(blank_anchor.unwrap_err().error, BindingError::Indeterminate);
    }

    // 14. A match is not verification: the comparison channel carries `()`,
    //     never an AuthenticatedContext, and claims have no authentication path.
    #[test]
    fn attestation_agreement_carries_no_authenticated_context() {
        fn carries_no_context(_: ()) {}

        let matched: Result<(), ClaimMismatch> = transport().bind(&matching_claims(), CORRELATION);
        matched.map(carries_no_context).expect("matched");

        let claims = matching_claims();
        assert_eq!(
            claims.authenticate(),
            Err(BindingError::ClaimsAreNotCredentials)
        );
        let context = transport();
        let domain = context.context().policy_domain().unwrap();
        assert_eq!(domain.grant_domain.as_str(), GRANT_DOMAIN);
        assert_eq!(domain.issuer.as_str(), ISSUER);
        assert_eq!(context.context().issuer_id().as_str(), ISSUER);
    }

    // 15. The dimension table and the storage width cannot drift apart.
    #[test]
    fn attestation_dimension_table_matches_storage_width() {
        assert_eq!(ClaimField::ALL.len(), DIMENSIONS);

        let unique: std::collections::BTreeSet<ClaimField> = ClaimField::ALL.into_iter().collect();
        assert_eq!(unique.len(), DIMENSIONS);
    }

    // 16. O-5: a policy domain that differs only in its issuer dimension is
    //     rejected, so the third dimension is not decorative.
    #[test]
    fn attestation_policy_domain_issuer_dimension_difference_is_rejected() {
        let mut claims = matching_claims();
        claims.policy_domain = Some(domain(TENANT, GRANT_DOMAIN, "issuer-other"));
        let rejection = reject(&claims);
        assert_eq!(
            rejection.error,
            BindingError::Mismatch(ClaimField::PolicyDomain)
        );
        assert_eq!(rejection.audit.field, Some(ClaimField::PolicyDomain));
        assert!(!format!("{:?}", rejection.audit).contains("issuer-other"));
    }

    #[test]
    fn verify_payload_binding_rejects_full_and_partial_wildcards_under_optional_presence() {
        for bad in ["*", "tenant-*", "*verified", "foo?bar"] {
            let mut claims = matching_claims();
            claims.tenant_id = Some(id(bad));
            assert_eq!(
                verify_payload_binding(&context(true), &claims),
                Err(PayloadBindingMismatch::identity("tenant_id")),
                "wildcard value {bad:?} must fail closed"
            );
        }
        for bad in ["  *  ", "bad\ncmd"] {
            assert!(
                OpaqueId::new(bad).is_err(),
                "whitespace/control value {bad:?} must fail closed at OpaqueId::new"
            );
        }
    }
}
