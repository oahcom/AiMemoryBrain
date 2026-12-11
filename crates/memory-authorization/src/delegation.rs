//! Executable contract for the delegation chain: structure, monotonic narrowing
//! and the depth ceiling.
//!
//! Owner ruling O-6 keeps the v1 types and their constructors byte-for-byte and
//! adds the v2 contract alongside them: [`DelegationGrantV2`] is a v1 grant bound
//! to one policy domain and the epoch it is valid under. Owner ruling O-7 makes
//! the depth limit authority-injected: [`DelegationDepthConfig`] can only be
//! built at or below [`MAX_DELEGATION_HARD_DEPTH`], and the v2 entry point treats
//! a missing configuration as fail-closed.

use std::collections::HashSet;

use memory_domain::OpaqueId;
use serde_json::{json, Value};

use crate::crypto::SignatureAlgorithm;
use crate::delegation_validity::DelegationValidityError;
use crate::epoch_registry::PolicyDomain;
use crate::{
    AuthorizationAudience, AuthorizationOperation, PermissionEpoch, PrincipalRef, ScopeSet,
    Timestamp,
};

/// Default and system-hard ceiling on the number of links in one chain.
pub const MAX_DELEGATION_DEPTH: usize = 4;

/// Hard ceiling no injected configuration may exceed.
pub const MAX_DELEGATION_HARD_DEPTH: usize = MAX_DELEGATION_DEPTH;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DelegationGrantRef(pub OpaqueId);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationGrant {
    pub grant_ref: DelegationGrantRef,
    pub grantor: PrincipalRef,
    pub delegate: PrincipalRef,
    pub audience: AuthorizationAudience,
    pub operations: HashSet<AuthorizationOperation>,
    pub scopes: ScopeSet,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub allow_further_delegation: bool,
    pub owner_preserved: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationChain {
    pub grants: Vec<DelegationGrant>,
}

/// v2 grant: a v1 grant plus the epoch dimension that says under which domain
/// epoch it is valid.
///
/// The two dimensions are private and set together, so a v2 grant can never be
/// built without them; that is what makes the epoch comparison in
/// [`crate::delegation_validity::validate_delegation_validity_v2`] total.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationGrantV2 {
    grant: DelegationGrant,
    domain: PolicyDomain,
    chain_epoch: PermissionEpoch,
}

impl DelegationGrantV2 {
    pub fn new(grant: DelegationGrant, domain: PolicyDomain, chain_epoch: PermissionEpoch) -> Self {
        Self {
            grant,
            domain,
            chain_epoch,
        }
    }

    pub fn as_v1(&self) -> &DelegationGrant {
        &self.grant
    }

    pub fn domain(&self) -> &PolicyDomain {
        &self.domain
    }

    pub const fn chain_epoch(&self) -> PermissionEpoch {
        self.chain_epoch
    }

    /// Deterministic RFC 8785 JCS signing payload binding all v1 grant fields,
    /// the three-dimensional [`PolicyDomain`], and `chain_epoch`.
    pub fn canonical_signing_payload(&self) -> Value {
        let mut operations: Vec<String> = self
            .grant
            .operations
            .iter()
            .map(|op| format!("{op:?}"))
            .collect();
        operations.sort();

        let mut scopes: Vec<String> = self
            .grant
            .scopes
            .scopes()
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
            "grant_ref": self.grant.grant_ref.0.as_str(),
            "grantor": self.grant.grantor.as_str(),
            "delegate": self.grant.delegate.as_str(),
            "audience": self.grant.audience.as_str(),
            "operations": operations,
            "scopes": scopes,
            "issued_at": self.grant.issued_at.as_str(),
            "expires_at": self.grant.expires_at.as_str(),
            "allow_further_delegation": self.grant.allow_further_delegation,
            "owner_preserved": self.grant.owner_preserved,
            "domain": {
                "tenant": self.domain.tenant.as_str(),
                "grant_domain": self.domain.grant_domain.as_str(),
                "issuer": self.domain.issuer.as_str(),
            },
            "chain_epoch": self.chain_epoch.value(),
        })
    }
}

/// Cryptographically signed v2 delegation grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDelegationGrantV2 {
    pub grant: DelegationGrantV2,
    pub issuer_id: OpaqueId,
    pub key_id: OpaqueId,
    pub algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDelegationChainV2 {
    pub grants: Vec<SignedDelegationGrantV2>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationChainV2 {
    pub grants: Vec<DelegationGrantV2>,
}

/// A v1 chain carries no epoch dimension, so there is no faithful v2 form of it.
///
/// This conversion always fails on purpose: inventing a domain or an epoch here
/// would silently upgrade a chain into a contract it was never issued under.
impl TryFrom<&DelegationChain> for DelegationChainV2 {
    type Error = DelegationError;

    fn try_from(_chain: &DelegationChain) -> Result<Self, Self::Error> {
        Err(DelegationError::MissingEpochDimension)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectiveDelegation {
    pub grantor: PrincipalRef,
    pub delegate: PrincipalRef,
    pub audience: AuthorizationAudience,
    pub operations: HashSet<AuthorizationOperation>,
    pub scopes: ScopeSet,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// The effective authority of a v2 chain, bound to the epoch it was proven under.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectiveDelegationV2 {
    pub effective: EffectiveDelegation,
    pub domain: PolicyDomain,
    pub chain_epoch: PermissionEpoch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelegationError {
    EmptyChain,
    DepthExceeded,
    BrokenChain,
    CycleDetected,
    FurtherDelegationDenied,
    AudienceMismatch,
    OwnershipTransferDenied,
    InvalidTimeWindow,
    EmptyEffectiveAuthority,
    /// A v1 chain was offered where the v2 epoch contract is required.
    MissingEpochDimension,
    /// A child hop claimed an operation not held by its parent hop.
    OperationEscalation,
    /// A child hop claimed a scope not held by its parent hop.
    ScopeEscalation,
    /// A child hop widened the validity window (`issued_at` earlier or `expires_at` later).
    TtlEscalation,
}

/// Authority-injected delegation depth limit.
///
/// There is deliberately no `with_max_depth`-style builder on the chain: the
/// limit arrives as configuration, is rejected when zero or when it exceeds
/// [`MAX_DELEGATION_HARD_DEPTH`], and the v2 entry point fails closed when it is
/// absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegationDepthConfig(usize);

impl DelegationDepthConfig {
    pub fn new(limit: usize) -> Result<Self, DelegationValidityError> {
        if limit == 0 {
            return Err(DelegationValidityError::DepthPolicyInvalid);
        }

        if limit > MAX_DELEGATION_HARD_DEPTH {
            return Err(DelegationValidityError::DepthPolicyExceedsHardCeiling);
        }

        Ok(Self(limit))
    }

    pub const fn limit(self) -> usize {
        self.0
    }

    /// Re-checks the stored limit, so a future constructor that skips
    /// [`Self::new`] cannot widen the ceiling.
    pub fn checked_limit(self) -> Result<usize, DelegationValidityError> {
        Self::new(self.0).map(Self::limit)
    }
}

pub fn validate_delegation_chain(
    chain: &DelegationChain,
) -> Result<EffectiveDelegation, DelegationError> {
    let grants: Vec<&DelegationGrant> = chain.grants.iter().collect();

    validate_chain_depth(&grants, MAX_DELEGATION_DEPTH)
}

/// Single chain algorithm shared by v1 and v2; only the depth ceiling differs.
pub(crate) fn validate_chain_depth(
    grants: &[&DelegationGrant],
    max_depth: usize,
) -> Result<EffectiveDelegation, DelegationError> {
    if grants.is_empty() {
        return Err(DelegationError::EmptyChain);
    }
    if grants.len() > max_depth {
        return Err(DelegationError::DepthExceeded);
    }

    let root = grants[0];
    let mut operations = root.operations.clone();
    let mut scopes = root.scopes.scopes().to_vec();
    let mut seen = HashSet::new();

    if root.grantor == root.delegate {
        return Err(DelegationError::CycleDetected);
    }
    if !root.owner_preserved {
        return Err(DelegationError::OwnershipTransferDenied);
    }
    if root.issued_at >= root.expires_at {
        return Err(DelegationError::InvalidTimeWindow);
    }

    seen.insert(root.grantor.clone());
    seen.insert(root.delegate.clone());

    let mut previous = root;

    for grant in &grants[1..] {
        if !previous.allow_further_delegation {
            return Err(DelegationError::FurtherDelegationDenied);
        }
        if grant.grantor != previous.delegate {
            return Err(DelegationError::BrokenChain);
        }
        if grant.grantor == grant.delegate || seen.contains(&grant.delegate) {
            return Err(DelegationError::CycleDetected);
        }
        if grant.audience != root.audience {
            return Err(DelegationError::AudienceMismatch);
        }
        if !grant.owner_preserved {
            return Err(DelegationError::OwnershipTransferDenied);
        }
        if grant.issued_at >= grant.expires_at {
            return Err(DelegationError::InvalidTimeWindow);
        }
        // Strict monotonic attenuation: child hops must never widen operations,
        // scopes, or TTL beyond their parent hop.
        if !grant.operations.is_subset(&previous.operations) {
            return Err(DelegationError::OperationEscalation);
        }
        if !grant.scopes.is_subset_of(&previous.scopes) {
            return Err(DelegationError::ScopeEscalation);
        }
        if grant.issued_at < previous.issued_at || grant.expires_at > previous.expires_at {
            return Err(DelegationError::TtlEscalation);
        }

        operations.retain(|operation| grant.operations.contains(operation));
        scopes.retain(|scope| grant.scopes.scopes().contains(scope));

        seen.insert(grant.delegate.clone());
        previous = grant;
    }

    if operations.is_empty() || scopes.is_empty() {
        return Err(DelegationError::EmptyEffectiveAuthority);
    }

    let issued_at = grants
        .iter()
        .map(|grant| &grant.issued_at)
        .max()
        .expect("non-empty chain")
        .clone();
    let expires_at = grants
        .iter()
        .map(|grant| &grant.expires_at)
        .min()
        .expect("non-empty chain")
        .clone();

    if issued_at >= expires_at {
        return Err(DelegationError::InvalidTimeWindow);
    }

    Ok(EffectiveDelegation {
        grantor: root.grantor.clone(),
        delegate: previous.delegate.clone(),
        audience: root.audience.clone(),
        operations,
        scopes: ScopeSet::new(scopes).map_err(|_| DelegationError::EmptyEffectiveAuthority)?,
        issued_at,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{ScopeKind, ScopeRef};

    fn principal(value: &str) -> PrincipalRef {
        PrincipalRef::new(value).unwrap()
    }

    fn grant_ref(value: &str) -> DelegationGrantRef {
        DelegationGrantRef(OpaqueId::new(value).unwrap())
    }

    fn scope(value: &str) -> ScopeRef {
        ScopeRef {
            scope_id: OpaqueId::new(value).unwrap(),
            scope_kind: ScopeKind::User,
            namespace_key: "test".to_owned(),
        }
    }

    fn grant(id: &str, grantor: &str, delegate: &str, further: bool) -> DelegationGrant {
        DelegationGrant {
            grant_ref: grant_ref(id),
            grantor: principal(grantor),
            delegate: principal(delegate),
            audience: AuthorizationAudience::new("test-audience").unwrap(),
            operations: [AuthorizationOperation::MemoryReadVersion]
                .into_iter()
                .collect(),
            scopes: ScopeSet::new(vec![scope("scope-1")]).unwrap(),
            issued_at: Timestamp::new("2026-01-01T00:00:00Z").unwrap(),
            expires_at: Timestamp::new("2027-01-01T00:00:00Z").unwrap(),
            allow_further_delegation: further,
            owner_preserved: true,
        }
    }

    fn chain(links: Vec<DelegationGrant>) -> DelegationChain {
        let mut grants = vec![grant("root", "A", "B", true)];
        grants.extend(links);
        DelegationChain { grants }
    }

    #[test]
    fn valid_two_hop_chain_succeeds() {
        assert!(validate_delegation_chain(&chain(vec![grant("second", "B", "C", true)])).is_ok());
    }

    #[test]
    fn empty_chain_is_rejected() {
        assert_eq!(
            validate_delegation_chain(&DelegationChain { grants: vec![] }),
            Err(DelegationError::EmptyChain)
        );
    }

    #[test]
    fn depth_exceeded_is_rejected() {
        let links = vec![
            grant("g1", "B", "C", true),
            grant("g2", "C", "D", true),
            grant("g3", "D", "E", true),
            grant("g4", "E", "F", true),
        ];
        assert_eq!(
            validate_delegation_chain(&chain(links)),
            Err(DelegationError::DepthExceeded)
        );
    }

    #[test]
    fn cycle_is_rejected() {
        assert_eq!(
            validate_delegation_chain(&chain(vec![grant("g1", "B", "A", true)])),
            Err(DelegationError::CycleDetected)
        );
    }

    #[test]
    fn further_delegation_denied_is_rejected() {
        let mut value = chain(vec![grant("g1", "B", "C", true)]);
        value.grants[0].allow_further_delegation = false;
        assert_eq!(
            validate_delegation_chain(&value),
            Err(DelegationError::FurtherDelegationDenied)
        );
    }

    #[test]
    fn ownership_transfer_is_rejected() {
        let mut value = chain(vec![grant("g1", "B", "C", true)]);
        value.grants[1].owner_preserved = false;
        assert_eq!(
            validate_delegation_chain(&value),
            Err(DelegationError::OwnershipTransferDenied)
        );
    }

    #[test]
    fn delegation_depth_config_rejects_zero_and_values_above_the_hard_ceiling() {
        assert_eq!(
            DelegationDepthConfig::new(0),
            Err(DelegationValidityError::DepthPolicyInvalid)
        );
        assert_eq!(
            DelegationDepthConfig::new(MAX_DELEGATION_HARD_DEPTH + 1),
            Err(DelegationValidityError::DepthPolicyExceedsHardCeiling)
        );
        let limit = DelegationDepthConfig::new(2).expect("limit inside the ceiling");
        assert_eq!(limit.limit(), 2);
        assert_eq!(limit.checked_limit(), Ok(2));
    }

    #[test]
    fn delegation_v1_chain_cannot_be_converted_to_the_v2_epoch_contract() {
        let v1 = chain(vec![grant("g1", "B", "C", true)]);
        assert_eq!(
            DelegationChainV2::try_from(&v1),
            Err(DelegationError::MissingEpochDimension)
        );
    }
}
