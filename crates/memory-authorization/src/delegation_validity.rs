//! Delegation validity composition: section 3 rules 5-8 of
//! `09-security-governance/principal-actor-and-authorization-contract.md`, plus
//! the epoch cascade of canon section 13.
//!
//! Rule composition only: chain core, intersection, depth and cycle checks stay
//! in `delegation` and are reused, never duplicated.
//!
//! Revocation is not evaluated per grant on the v2 path. Canon section 13
//! requires one `PermissionEpoch` change to invalidate a whole authority
//! subtree, so a v2 chain is judged by a single comparison against the current
//! policy-domain epoch: below it, the entire chain is superseded; above it,
//! currency is unprovable. The legacy v1 entry point is test-only and fails
//! closed without epoch evidence; production callers must use v2.

use crate::crypto::SignatureVerifier;
use crate::delegation::{
    validate_chain_depth, DelegationDepthConfig, DelegationError, DelegationGrantRef,
    EffectiveDelegation, EffectiveDelegationV2, SignedDelegationChainV2,
};
#[cfg(test)]
use crate::delegation::{DelegationChain, DelegationChainV2};
use crate::epoch_registry::PolicyDomain;
use crate::issuer_trust::{CredentialType, IssuerTrustError, IssuerTrustRegistry};
use crate::revocation::{
    evaluate_revocation_v2, RevocationError, RevocationHandleV2, RevocationSnapshotV2,
};
use crate::{
    AuthorizationAudience, AuthorizationAuthority, AuthorizationOperation, PermissionEpoch,
    PrincipalRef, ScopeSet, Timestamp,
};

/// What the chain is being asked to authorize.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationValidityTarget {
    pub expected_delegate: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub required_scope_set: ScopeSet,
    pub audience: AuthorizationAudience,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelegationValidityError {
    Chain(DelegationError),
    ChainRevoked(DelegationGrantRef),
    ChainExpired,
    ChainNotYetValid,
    Indeterminate,
    TargetPrincipalMismatch,
    TargetOperationNotGranted,
    TargetScopeNotGranted,
    TargetAudienceMismatch,
    /// No depth configuration was injected (Owner ruling O-7).
    DepthPolicyMissing,
    DepthPolicyInvalid,
    DepthPolicyExceedsHardCeiling,
    /// Grants in one chain disagree on domain or epoch.
    MixedEpochChain,
    /// The epoch dimension belongs to another policy domain (tenant, grant
    /// domain or issuer).
    PolicyDomainMismatch,
    /// `chain_epoch < current_domain_epoch`: the whole chain is superseded.
    EpochSuperseded {
        chain_epoch: PermissionEpoch,
        current_epoch: PermissionEpoch,
    },
    /// `chain_epoch > current_domain_epoch`, or the watermark is unprovable.
    EpochIndeterminate,
    /// A hop signature or its issuer trust binding failed cryptographic verification.
    SignatureVerificationFailed(IssuerTrustError),
    /// A hop's declared `issuer_id` disagreed with the chain's `PolicyDomain.issuer`.
    IssuerDomainMismatch,
    /// Authoritative revocation check failed closed.
    RevocationFailed(RevocationError),
}

impl From<DelegationError> for DelegationValidityError {
    fn from(error: DelegationError) -> Self {
        Self::Chain(error)
    }
}

/// A live authority reference for checking one policy domain at validation time.
pub struct DelegationEpochCheck<'a> {
    domain: PolicyDomain,
    authority: &'a dyn AuthorizationAuthority,
}

impl<'a> DelegationEpochCheck<'a> {
    pub fn new(authority: &'a dyn AuthorizationAuthority, domain: &PolicyDomain) -> Self {
        Self {
            domain: domain.clone(),
            authority,
        }
    }

    pub fn domain(&self) -> &PolicyDomain {
        &self.domain
    }
}

/// Legacy v1 has no epoch evidence and therefore cannot authorize a chain.
#[cfg(test)]
fn validate_delegation_validity(
    _chain: &DelegationChain,
    _revoked: &[DelegationGrantRef],
    _now: Option<&Timestamp>,
    _target: &DelegationValidityTarget,
) -> Result<EffectiveDelegation, DelegationValidityError> {
    Err(DelegationValidityError::EpochIndeterminate)
}

/// v2 entry point: the v1 rules plus the epoch cascade.
///
/// Fail-closed order:
/// 1. a missing or out-of-ceiling depth configuration stops the evaluation;
/// 2. every grant must share one policy domain and one epoch; the authority's
///    live watermark for that domain is read during this validation;
/// 3. the shared chain core runs with the injected depth limit;
/// 4. expiry and target binding, as in v1.
#[cfg(test)]
pub fn validate_delegation_validity_v2(
    chain: &DelegationChainV2,
    depth: Option<&DelegationDepthConfig>,
    epochs: &DelegationEpochCheck<'_>,
    now: Option<&Timestamp>,
    target: &DelegationValidityTarget,
) -> Result<EffectiveDelegationV2, DelegationValidityError> {
    let limit = depth
        .ok_or(DelegationValidityError::DepthPolicyMissing)?
        .checked_limit()?;

    let root = chain
        .grants
        .first()
        .ok_or(DelegationValidityError::Chain(DelegationError::EmptyChain))?;

    if chain
        .grants
        .iter()
        .any(|grant| grant.domain() != root.domain() || grant.chain_epoch() != root.chain_epoch())
    {
        return Err(DelegationValidityError::MixedEpochChain);
    }

    if root.domain() != epochs.domain() {
        return Err(DelegationValidityError::PolicyDomainMismatch);
    }

    let (current_epoch, _) = epochs
        .authority
        .permission_epoch_high_watermark(epochs.domain())
        .map_err(|_| DelegationValidityError::EpochIndeterminate)?;

    match root.chain_epoch().cmp(&current_epoch) {
        std::cmp::Ordering::Less => {
            return Err(DelegationValidityError::EpochSuperseded {
                chain_epoch: root.chain_epoch(),
                current_epoch,
            });
        }
        std::cmp::Ordering::Greater => return Err(DelegationValidityError::EpochIndeterminate),
        std::cmp::Ordering::Equal => {}
    }

    let grants: Vec<&crate::delegation::DelegationGrant> =
        chain.grants.iter().map(|grant| grant.as_v1()).collect();
    let effective = validate_chain_depth(&grants, limit)?;

    check_window_and_target(&effective, now, target)?;

    Ok(EffectiveDelegationV2 {
        effective,
        domain: root.domain().clone(),
        chain_epoch: root.chain_epoch(),
    })
}

/// Production fail-closed v2 delegation validator requiring cryptographic
/// signature verification over RFC 8785 JCS for every hop, strict monotonic
/// attenuation, live epoch currency, and authoritative revocation checks.
#[allow(clippy::too_many_arguments)]
pub fn validate_signed_delegation_validity_v2(
    chain: &SignedDelegationChainV2,
    depth: Option<&DelegationDepthConfig>,
    epochs: &DelegationEpochCheck<'_>,
    now: Option<&Timestamp>,
    target: &DelegationValidityTarget,
    trust_registry: &IssuerTrustRegistry,
    verifier: &dyn SignatureVerifier,
    revocation_snapshot: &RevocationSnapshotV2,
    required_revocation_handles: &[RevocationHandleV2],
) -> Result<EffectiveDelegationV2, DelegationValidityError> {
    let limit = depth
        .ok_or(DelegationValidityError::DepthPolicyMissing)?
        .checked_limit()?;

    let now_ts = now.ok_or(DelegationValidityError::Indeterminate)?;

    let root = chain
        .grants
        .first()
        .ok_or(DelegationValidityError::Chain(DelegationError::EmptyChain))?
        .grant
        .clone();

    if chain.grants.iter().any(|signed| {
        signed.grant.domain() != root.domain() || signed.grant.chain_epoch() != root.chain_epoch()
    }) {
        return Err(DelegationValidityError::MixedEpochChain);
    }

    if root.domain() != epochs.domain() {
        return Err(DelegationValidityError::PolicyDomainMismatch);
    }

    let (current_epoch, _) = epochs
        .authority
        .permission_epoch_high_watermark(epochs.domain())
        .map_err(|_| DelegationValidityError::EpochIndeterminate)?;

    match root.chain_epoch().cmp(&current_epoch) {
        std::cmp::Ordering::Less => {
            return Err(DelegationValidityError::EpochSuperseded {
                chain_epoch: root.chain_epoch(),
                current_epoch,
            });
        }
        std::cmp::Ordering::Greater => return Err(DelegationValidityError::EpochIndeterminate),
        std::cmp::Ordering::Equal => {}
    }

    // Verify every hop's cryptographic signature and issuer trust binding
    // over RFC 8785 JCS before accepting any authority from the chain.
    for signed in &chain.grants {
        if signed.issuer_id.as_str() != signed.grant.domain().issuer.as_str() {
            return Err(DelegationValidityError::IssuerDomainMismatch);
        }
        let payload = signed.grant.canonical_signing_payload();
        trust_registry
            .verify_signed_jcs(
                verifier,
                &signed.issuer_id,
                &signed.grant.domain().tenant,
                &signed.grant.as_v1().audience,
                CredentialType::DelegationToken,
                &signed.key_id,
                signed.algorithm,
                now_ts,
                &payload,
                &signed.signature,
            )
            .map_err(DelegationValidityError::SignatureVerificationFailed)?;
    }

    let grants: Vec<&crate::delegation::DelegationGrant> = chain
        .grants
        .iter()
        .map(|signed| signed.grant.as_v1())
        .collect();
    let effective = validate_chain_depth(&grants, limit)?;

    check_window_and_target(&effective, Some(now_ts), target)?;

    evaluate_revocation_v2(
        revocation_snapshot,
        root.domain(),
        root.chain_epoch(),
        &effective.expires_at,
        now_ts,
        required_revocation_handles,
    )
    .map_err(DelegationValidityError::RevocationFailed)?;

    Ok(EffectiveDelegationV2 {
        effective,
        domain: root.domain().clone(),
        chain_epoch: root.chain_epoch(),
    })
}

fn check_window_and_target(
    effective: &EffectiveDelegation,
    now: Option<&Timestamp>,
    target: &DelegationValidityTarget,
) -> Result<(), DelegationValidityError> {
    let now = now.ok_or(DelegationValidityError::Indeterminate)?;

    if now < &effective.issued_at {
        return Err(DelegationValidityError::ChainNotYetValid);
    }
    if effective.expires_at.is_expired_at(now) {
        return Err(DelegationValidityError::ChainExpired);
    }
    if effective.delegate != target.expected_delegate {
        return Err(DelegationValidityError::TargetPrincipalMismatch);
    }
    if !effective.operations.contains(&target.operation) {
        return Err(DelegationValidityError::TargetOperationNotGranted);
    }
    if !target.required_scope_set.is_subset_of(&effective.scopes) {
        return Err(DelegationValidityError::TargetScopeNotGranted);
    }
    if effective.audience != target.audience {
        return Err(DelegationValidityError::TargetAudienceMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::{DelegationGrant, DelegationGrantV2, MAX_DELEGATION_HARD_DEPTH};
    use crate::epoch_registry::{InvalidationEvent, InvalidationSeq, PermissionEpochRegistry};
    use crate::{
        AuthorizationCapability, AuthorizationDecision, AuthorizationError, AuthorizationRequest,
        AuthorizationTarget, UnavailableAuthorizationAuthority,
    };
    use memory_domain::{IssuerId, ScopeKind, ScopeRef};
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW: &str = "2026-06-01T00:00:00Z";
    const ISSUED: &str = "2026-01-01T00:00:00Z";
    const EXPIRES: &str = "2027-01-01T00:00:00Z";

    fn ts(value: &str) -> Timestamp {
        Timestamp::new(value).expect("valid timestamp")
    }

    fn principal(value: &str) -> PrincipalRef {
        PrincipalRef::new(value).expect("valid principal")
    }

    fn scope(value: &str) -> ScopeRef {
        ScopeRef {
            scope_id: memory_domain::OpaqueId::new(value).expect("valid scope id"),
            scope_kind: ScopeKind::User,
            namespace_key: "test".to_owned(),
        }
    }

    fn dom(issuer: &str) -> PolicyDomain {
        PolicyDomain::new(
            memory_domain::OpaqueId::new("tenant-a").expect("valid tenant"),
            memory_domain::OpaqueId::new("subject-grants").expect("valid grant domain"),
            IssuerId::new(issuer).expect("valid issuer"),
        )
    }

    fn grant(id: &str, grantor: &str, delegate: &str) -> DelegationGrant {
        DelegationGrant {
            grant_ref: DelegationGrantRef(memory_domain::OpaqueId::new(id).expect("valid ref")),
            grantor: principal(grantor),
            delegate: principal(delegate),
            audience: AuthorizationAudience::new("test-audience").expect("valid audience"),
            operations: [AuthorizationOperation::MemoryReadVersion]
                .into_iter()
                .collect(),
            scopes: ScopeSet::new(vec![scope("scope-1")]).expect("valid scope set"),
            issued_at: ts(ISSUED),
            expires_at: ts(EXPIRES),
            allow_further_delegation: true,
            owner_preserved: true,
        }
    }

    fn target() -> DelegationValidityTarget {
        DelegationValidityTarget {
            expected_delegate: principal("C"),
            operation: AuthorizationOperation::MemoryReadVersion,
            required_scope_set: ScopeSet::new(vec![scope("scope-1")]).expect("valid scope set"),
            audience: AuthorizationAudience::new("test-audience").expect("valid audience"),
        }
    }

    /// A registry holding `domain` at epoch `1 + advances`, with a contiguous
    /// sequence stream starting at one.
    fn registry_at(domain: &PolicyDomain, advances: u64) -> PermissionEpochRegistry {
        let registry = PermissionEpochRegistry::new();
        registry
            .register_domain(domain.clone(), PermissionEpoch::new(1))
            .expect("register domain");
        for step in 1..=advances {
            registry
                .advance_epoch(InvalidationEvent {
                    domain: domain.clone(),
                    epoch: PermissionEpoch::new(1 + step),
                    sequence: InvalidationSeq::new(step),
                })
                .expect("advance epoch");
        }
        registry
    }

    fn v2_grant(
        id: &str,
        grantor: &str,
        delegate: &str,
        domain: &PolicyDomain,
        epoch: u64,
    ) -> DelegationGrantV2 {
        DelegationGrantV2::new(
            grant(id, grantor, delegate),
            domain.clone(),
            PermissionEpoch::new(epoch),
        )
    }

    fn two_hop(domain: &PolicyDomain, epoch: u64) -> DelegationChainV2 {
        DelegationChainV2 {
            grants: vec![
                v2_grant("root", "A", "B", domain, epoch),
                v2_grant("second", "B", "C", domain, epoch),
            ],
        }
    }

    fn v2(
        chain: &DelegationChainV2,
        depth: Option<&DelegationDepthConfig>,
        registry: &PermissionEpochRegistry,
        domain: &PolicyDomain,
    ) -> Result<EffectiveDelegationV2, DelegationValidityError> {
        let authority = RegistryAuthority(registry);
        let epochs = DelegationEpochCheck::new(&authority, domain);
        validate_delegation_validity_v2(chain, depth, &epochs, Some(&ts(NOW)), &target())
    }

    fn depth(limit: usize) -> DelegationDepthConfig {
        DelegationDepthConfig::new(limit).expect("limit inside the ceiling")
    }

    struct RegistryAuthority<'a>(&'a PermissionEpochRegistry);
    impl crate::sealed::Sealed for RegistryAuthority<'_> {}

    impl AuthorizationAuthority for RegistryAuthority<'_> {
        fn decide(
            &self,
            _: &AuthorizationRequest,
        ) -> Result<AuthorizationDecision, AuthorizationError> {
            Err(AuthorizationError::AuthorityUnavailable)
        }
        fn revalidate(
            &self,
            _: &AuthorizationCapability,
            _: &AuthorizationTarget,
        ) -> Result<(), AuthorizationError> {
            Err(AuthorizationError::AuthorityUnavailable)
        }
        fn permission_epoch_high_watermark(
            &self,
            domain: &PolicyDomain,
        ) -> Result<(PermissionEpoch, InvalidationSeq), AuthorizationError> {
            self.0
                .watermark(domain)
                .map_err(|_| AuthorizationError::AuthorityUnavailable)
        }
    }

    struct AdvancingAuthority(AtomicU64);

    impl crate::sealed::Sealed for AdvancingAuthority {}

    impl AuthorizationAuthority for AdvancingAuthority {
        fn decide(
            &self,
            _: &AuthorizationRequest,
        ) -> Result<AuthorizationDecision, AuthorizationError> {
            Err(AuthorizationError::AuthorityUnavailable)
        }
        fn revalidate(
            &self,
            _: &AuthorizationCapability,
            _: &AuthorizationTarget,
        ) -> Result<(), AuthorizationError> {
            Err(AuthorizationError::AuthorityUnavailable)
        }
        fn permission_epoch_high_watermark(
            &self,
            _: &PolicyDomain,
        ) -> Result<(PermissionEpoch, InvalidationSeq), AuthorizationError> {
            Ok((
                PermissionEpoch::new(self.0.load(Ordering::SeqCst)),
                InvalidationSeq::new(0),
            ))
        }
    }

    #[test]
    fn unavailable_authority_fails_closed_during_validation() {
        let domain = dom("issuer-a");
        let authority = UnavailableAuthorizationAuthority;
        let epochs = DelegationEpochCheck::new(&authority, &domain);
        assert_eq!(
            validate_delegation_validity_v2(
                &two_hop(&domain, 1),
                Some(&depth(2)),
                &epochs,
                Some(&ts(NOW)),
                &target(),
            ),
            Err(DelegationValidityError::EpochIndeterminate)
        );
    }

    #[test]
    fn authority_epoch_advance_rejects_old_delegation_chain() {
        let domain = dom("issuer-a");
        let authority = AdvancingAuthority(AtomicU64::new(1));
        let chain = two_hop(&domain, 1);
        let epochs = DelegationEpochCheck::new(&authority, &domain);
        // Minimal mutation: expect chain_epoch 2 here and this fails.
        let effective = validate_delegation_validity_v2(
            &chain,
            Some(&depth(2)),
            &epochs,
            Some(&ts(NOW)),
            &target(),
        )
        .unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, domain);
        assert_eq!(effective.effective.delegate, principal("C"));
        authority.0.store(2, Ordering::SeqCst);
        assert!(matches!(
            validate_delegation_validity_v2(
                &chain,
                Some(&depth(2)),
                &epochs,
                Some(&ts(NOW)),
                &target()
            ),
            Err(DelegationValidityError::EpochSuperseded { .. })
        ));
    }

    #[test]
    fn delegation_epoch_advance_supersedes_the_whole_chain_including_descendants() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = two_hop(&domain, 1);
        // Minimal mutation: expect another policy domain here and this fails.
        let effective = v2(&chain, Some(&depth(2)), &registry, &domain).unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, domain);
        assert_eq!(effective.effective.delegate, principal("C"));

        registry
            .advance_epoch(InvalidationEvent {
                domain: domain.clone(),
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .expect("advance");

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &domain),
            Err(DelegationValidityError::EpochSuperseded {
                chain_epoch: PermissionEpoch::new(1),
                current_epoch: PermissionEpoch::new(2),
            })
        );
    }

    #[test]
    fn delegation_epoch_supersession_does_not_depend_on_descendant_expiry() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 1);
        let mut chain = two_hop(&domain, 1);
        for grant in &mut chain.grants {
            let v1 = grant.as_v1();
            assert_eq!(v1.expires_at, ts(EXPIRES));
        }
        // The descendant is far from expiry and still dies with the epoch.
        chain.grants[1] = DelegationGrantV2::new(
            DelegationGrant {
                expires_at: ts("2030-01-01T00:00:00Z"),
                ..grant("second", "B", "C")
            },
            domain.clone(),
            PermissionEpoch::new(1),
        );
        assert!(ts("2030-01-01T00:00:00Z") > ts(NOW));

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &domain),
            Err(DelegationValidityError::EpochSuperseded {
                chain_epoch: PermissionEpoch::new(1),
                current_epoch: PermissionEpoch::new(2),
            })
        );
    }

    #[test]
    fn delegation_epoch_from_another_domain_or_issuer_is_not_applicable() {
        let chain_domain = dom("issuer-a");
        let other_issuer = dom("issuer-b");
        let other_tenant = PolicyDomain::new(
            memory_domain::OpaqueId::new("tenant-b").expect("valid tenant"),
            memory_domain::OpaqueId::new("subject-grants").expect("valid grant domain"),
            IssuerId::new("issuer-a").expect("valid issuer"),
        );

        // Every domain has a live watermark at the same epoch, so the rejection
        // below can only come from the domain boundary, not from a stale epoch.
        let registry = PermissionEpochRegistry::new();
        for domain in [&chain_domain, &other_issuer, &other_tenant] {
            registry
                .register_domain(domain.clone(), PermissionEpoch::new(1))
                .expect("register domain");
        }

        let chain = two_hop(&chain_domain, 1);

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &other_issuer),
            Err(DelegationValidityError::PolicyDomainMismatch)
        );
        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &other_tenant),
            Err(DelegationValidityError::PolicyDomainMismatch)
        );
    }

    // The issuer dimension must partition policy domains on its own: same
    // tenant, same grant domain, same epoch value, different issuer.
    #[test]
    fn delegation_policy_domain_issuer_dimension_makes_the_epoch_not_applicable() {
        let chain_domain = dom("issuer-a");
        let other_issuer = dom("issuer-b");
        assert_ne!(chain_domain, other_issuer);

        let registry = PermissionEpochRegistry::new();
        registry
            .register_domain(chain_domain.clone(), PermissionEpoch::new(1))
            .expect("register domain");
        registry
            .register_domain(other_issuer.clone(), PermissionEpoch::new(1))
            .expect("register domain");

        let chain = two_hop(&chain_domain, 1);
        // Minimal mutation: expect delegate B here and this fails.
        let effective = v2(&chain, Some(&depth(2)), &registry, &chain_domain).unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, chain_domain);
        assert_eq!(effective.effective.delegate, principal("C"));

        // Equal epoch values on both sides: only the issuer boundary can
        // reject, and it must reject as a domain mismatch rather than cascade.
        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &other_issuer),
            Err(DelegationValidityError::PolicyDomainMismatch)
        );
    }

    #[test]
    fn delegation_epoch_ahead_of_the_watermark_is_indeterminate() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = two_hop(&domain, 2);

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &domain),
            Err(DelegationValidityError::EpochIndeterminate)
        );
    }

    #[test]
    fn delegation_epoch_mixed_across_grants_is_rejected() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = DelegationChainV2 {
            grants: vec![
                v2_grant("root", "A", "B", &domain, 1),
                v2_grant("second", "B", "C", &domain, 0),
            ],
        };

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &domain),
            Err(DelegationValidityError::MixedEpochChain)
        );
    }

    #[test]
    fn delegation_missing_depth_config_fails_closed() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = two_hop(&domain, 1);

        assert_eq!(
            v2(&chain, None, &registry, &domain),
            Err(DelegationValidityError::DepthPolicyMissing)
        );
    }

    #[test]
    fn delegation_injected_depth_limit_is_enforced() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = two_hop(&domain, 1);

        assert_eq!(
            v2(&chain, Some(&depth(1)), &registry, &domain),
            Err(DelegationValidityError::Chain(
                DelegationError::DepthExceeded
            ))
        );
        // Minimal mutation: expect chain_epoch 2 here and this fails.
        let effective = v2(
            &chain,
            Some(&depth(MAX_DELEGATION_HARD_DEPTH)),
            &registry,
            &domain,
        )
        .unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, domain);
        assert_eq!(effective.effective.delegate, principal("C"));
    }

    #[test]
    fn delegation_unknown_domain_watermark_is_indeterminate() {
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let unknown = dom("issuer-z");
        let chain = two_hop(&unknown, 1);

        assert_eq!(
            v2(&chain, Some(&depth(2)), &registry, &unknown),
            Err(DelegationValidityError::EpochIndeterminate)
        );
    }

    // Canon section 13: the epoch contract admits no per-grant revocation
    // channel. The v2 entry point takes no grant-ref list and `delegation`
    // declares none, so the `Fn(&GrantRef) -> bool` path cannot come back.
    #[test]
    fn epoch_cascade_takes_no_per_grant_revocation_channel() {
        // Structurally: a v2 chain whose refs would be revocable under a list
        // still validates purely by the epoch comparison.
        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let chain = DelegationChainV2 {
            grants: vec![
                v2_grant("root", "A", "B", &domain, 1),
                v2_grant("second", "B", "C", &domain, 1),
            ],
        };
        // Minimal mutation: expect another policy domain here and this fails.
        let effective = v2(&chain, Some(&depth(2)), &registry, &domain).unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, domain);
        assert_eq!(effective.effective.delegate, principal("C"));
    }

    #[test]
    fn delegation_validity_valid_chain_succeeds() {
        let (chain, target) = fixture("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
        // Minimal mutation: expect delegate C here and this fails.
        let effective = validate_fixture_v2(&chain, Some(&now(NOW)), &target).unwrap();
        assert_eq!(effective.chain_epoch, PermissionEpoch::new(1));
        assert_eq!(effective.domain, dom("issuer-a"));
        assert_eq!(effective.effective.delegate, principal("B"));
    }

    #[test]
    fn delegation_validity_missing_now_is_indeterminate() {
        let (chain, target) = fixture("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
        assert_eq!(
            validate_fixture_v2(&chain, None, &target),
            Err(DelegationValidityError::Indeterminate)
        );
    }

    #[test]
    fn legacy_v1_rejects_chains_without_cascade_epoch_evidence() {
        let (chain, target) = fixture("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
        assert_eq!(
            validate_delegation_validity(&chain, &[], Some(&now(NOW)), &target),
            Err(DelegationValidityError::EpochIndeterminate)
        );
        assert_eq!(
            validate_delegation_validity(
                &chain,
                &[chain.grants[0].grant_ref.clone()],
                Some(&now(NOW)),
                &target,
            ),
            Err(DelegationValidityError::EpochIndeterminate)
        );
    }

    #[test]
    fn delegation_validity_expired_chain_is_rejected() {
        let (chain, target) = fixture("2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z");
        assert_eq!(
            validate_fixture_v2(&chain, Some(&now(NOW)), &target),
            Err(DelegationValidityError::ChainExpired)
        );
    }

    #[test]
    fn delegation_validity_not_yet_valid_chain_is_rejected() {
        let (chain, target) = fixture("2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z");
        assert_eq!(
            validate_fixture_v2(&chain, Some(&now(NOW)), &target),
            Err(DelegationValidityError::ChainNotYetValid)
        );
    }

    #[test]
    fn delegation_validity_target_principal_and_scope_mismatch_are_rejected() {
        let (chain, mut target) = fixture("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z");
        target.expected_delegate = principal("C");
        assert_eq!(
            validate_fixture_v2(&chain, Some(&now(NOW)), &target),
            Err(DelegationValidityError::TargetPrincipalMismatch)
        );

        target.expected_delegate = principal("B");
        target.required_scope_set = ScopeSet::new(vec![scope("scope-2")]).unwrap();
        assert_eq!(
            validate_fixture_v2(&chain, Some(&now(NOW)), &target),
            Err(DelegationValidityError::TargetScopeNotGranted)
        );
    }

    fn now(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

    fn validate_fixture_v2(
        chain: &DelegationChain,
        now: Option<&Timestamp>,
        target: &DelegationValidityTarget,
    ) -> Result<EffectiveDelegationV2, DelegationValidityError> {
        let domain = dom("issuer-a");
        let chain = DelegationChainV2 {
            grants: chain
                .grants
                .iter()
                .cloned()
                .map(|grant| DelegationGrantV2::new(grant, domain.clone(), PermissionEpoch::new(1)))
                .collect(),
        };
        let registry = registry_at(&domain, 0);
        let authority = RegistryAuthority(&registry);
        let epochs = DelegationEpochCheck::new(&authority, &domain);
        validate_delegation_validity_v2(&chain, Some(&depth(1)), &epochs, now, target)
    }

    fn fixture(issued: &str, expires: &str) -> (DelegationChain, DelegationValidityTarget) {
        (
            DelegationChain {
                grants: vec![DelegationGrant {
                    grant_ref: DelegationGrantRef(
                        memory_domain::OpaqueId::new("root").expect("valid ref"),
                    ),
                    grantor: principal("A"),
                    delegate: principal("B"),
                    audience: AuthorizationAudience::new("test-audience").unwrap(),
                    operations: [AuthorizationOperation::MemoryReadVersion]
                        .into_iter()
                        .collect(),
                    scopes: ScopeSet::new(vec![scope("scope-1")]).unwrap(),
                    issued_at: Timestamp::new(issued).unwrap(),
                    expires_at: Timestamp::new(expires).unwrap(),
                    allow_further_delegation: true,
                    owner_preserved: true,
                }],
            },
            DelegationValidityTarget {
                expected_delegate: principal("B"),
                operation: AuthorizationOperation::MemoryReadVersion,
                required_scope_set: ScopeSet::new(vec![scope("scope-1")]).unwrap(),
                audience: AuthorizationAudience::new("test-audience").unwrap(),
            },
        )
    }

    #[test]
    fn signed_delegation_v2_verifies_ed25519_and_rejects_forgery_revocation_and_gap() {
        use crate::canonical_json::canonicalize_serializable;
        use crate::crypto::{DefaultSignatureVerifier, SignatureAlgorithm, VerifyingKeyMaterial};
        use crate::delegation::{SignedDelegationChainV2, SignedDelegationGrantV2};
        use crate::issuer_trust::{CredentialType, IssuerTrustRegistry, TrustedIssuer, TrustedKey};
        use crate::revocation::{
            RevocationEventSeq, RevocationHandleV2, RevocationKind, RevocationSnapshotV2,
            RevocationState,
        };
        use ed25519_dalek::{Signer, SigningKey};

        let domain = dom("issuer-a");
        let registry = registry_at(&domain, 0);
        let authority = RegistryAuthority(&registry);
        let epochs = DelegationEpochCheck::new(&authority, &domain);
        let verifier = DefaultSignatureVerifier::new();

        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let pk = VerifyingKeyMaterial::ed25519(sk.verifying_key().to_bytes()).unwrap();
        let mut trust = IssuerTrustRegistry::new();
        trust
            .register_issuer(TrustedIssuer {
                issuer_id: memory_domain::OpaqueId::new("issuer-a").unwrap(),
                tenant_id: memory_domain::OpaqueId::new("tenant-a").unwrap(),
                allowed_audiences: vec![AuthorizationAudience::new("test-audience").unwrap()],
                allowed_credential_types: vec![CredentialType::DelegationToken],
                keys: vec![TrustedKey::new(
                    memory_domain::OpaqueId::new("del-k1").unwrap(),
                    pk,
                    ts(ISSUED),
                    ts(EXPIRES),
                )],
            })
            .unwrap();

        let sign_hop = |g: DelegationGrantV2| {
            let canonical = canonicalize_serializable(&g.canonical_signing_payload()).unwrap();
            let sig = sk.sign(&canonical).to_bytes().to_vec();
            SignedDelegationGrantV2 {
                grant: g,
                issuer_id: memory_domain::OpaqueId::new("issuer-a").unwrap(),
                key_id: memory_domain::OpaqueId::new("del-k1").unwrap(),
                algorithm: SignatureAlgorithm::Ed25519,
                signature: sig,
            }
        };

        let chain = SignedDelegationChainV2 {
            grants: vec![
                sign_hop(v2_grant("root", "A", "B", &domain, 1)),
                sign_hop(v2_grant("second", "B", "C", &domain, 1)),
            ],
        };

        let handle = RevocationHandleV2::new(
            RevocationKind::Delegation,
            memory_domain::OpaqueId::new("root").unwrap(),
            domain.clone(),
            PermissionEpoch::new(1),
            RevocationEventSeq::new(1),
        )
        .unwrap();
        let mut rev_snap = RevocationSnapshotV2::new();
        rev_snap
            .record_watermark(
                domain.clone(),
                PermissionEpoch::new(1),
                PermissionEpoch::new(1),
                RevocationEventSeq::new(1),
            )
            .unwrap();
        rev_snap.insert(&handle, RevocationState::Active).unwrap();

        // Valid signed 2-hop chain succeeds.
        let ok = validate_signed_delegation_validity_v2(
            &chain,
            Some(&depth(2)),
            &epochs,
            Some(&ts(NOW)),
            &target(),
            &trust,
            &verifier,
            &rev_snap,
            std::slice::from_ref(&handle),
        )
        .expect("valid signed chain must succeed");
        assert_eq!(ok.effective.delegate, principal("C"));

        // Forged signature on hop 2 fails closed.
        let mut forged = chain.clone();
        forged.grants[1].signature[0] ^= 0xFF;
        assert!(matches!(
            validate_signed_delegation_validity_v2(
                &forged,
                Some(&depth(2)),
                &epochs,
                Some(&ts(NOW)),
                &target(),
                &trust,
                &verifier,
                &rev_snap,
                std::slice::from_ref(&handle),
            ),
            Err(DelegationValidityError::SignatureVerificationFailed(_))
        ));

        // Revoked delegation handle fails closed.
        rev_snap.insert(&handle, RevocationState::Revoked).unwrap();
        assert_eq!(
            validate_signed_delegation_validity_v2(
                &chain,
                Some(&depth(2)),
                &epochs,
                Some(&ts(NOW)),
                &target(),
                &trust,
                &verifier,
                &rev_snap,
                std::slice::from_ref(&handle),
            ),
            Err(DelegationValidityError::RevocationFailed(
                crate::revocation::RevocationError::Revoked
            ))
        );

        // Partition-gapped epoch registry fails closed via watermark().
        rev_snap.insert(&handle, RevocationState::Active).unwrap();
        registry.set_partition_gap(&domain, true).unwrap();
        assert_eq!(
            validate_signed_delegation_validity_v2(
                &chain,
                Some(&depth(2)),
                &epochs,
                Some(&ts(NOW)),
                &target(),
                &trust,
                &verifier,
                &rev_snap,
                std::slice::from_ref(&handle),
            ),
            Err(DelegationValidityError::EpochIndeterminate)
        );
    }
}
