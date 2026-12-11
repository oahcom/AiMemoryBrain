//! Owner ruling O-4: the crate root re-exports a reviewed whitelist.
//!
//! The baseline rebuild removed this file, so the 搂14 decision-cache port
//! restores the two boundary proofs it carried: an unexpired TTL is not proof
//! of authorization, and the 搂14 key is reachable from the crate root and is
//! partitioned by the whole `PolicyDomain`.

use memory_domain::{IssuerId, OpaqueId};

use memory_authorization::decision_cache::{
    CacheEntry, CacheLookup, CacheState, DecisionBindings, DecisionCache, PolicyDecisionCacheKey,
    ValidityBounds,
};
use memory_authorization::{
    evaluate_revocation, AuthorizationEffect, PermissionEpoch, PolicyDomain, RevocationError,
    RevocationHandle, RevocationKind, RevocationSnapshot, RevocationState, Timestamp,
};

fn ts(value: &str) -> Timestamp {
    Timestamp::new(value).expect("valid timestamp")
}

fn domain(tenant: &str) -> PolicyDomain {
    PolicyDomain::new(
        OpaqueId::new(tenant).expect("valid tenant"),
        OpaqueId::new("grant-domain-1").expect("valid grant domain"),
        IssuerId::new("issuer-1").expect("valid issuer"),
    )
}

#[test]
fn exported_revocation_and_epoch_override_a_live_ttl() {
    // canon 搂14: an unexpired TTL is not proof of authorization. The public
    // boundary must refuse the decision while its expiry is still in the
    // future as soon as an applicable revocation or an epoch advance exists.
    let handle = RevocationHandle::new(
        RevocationKind::Delegation,
        OpaqueId::new("delegation-1").expect("valid id"),
    );
    let now = ts("2026-12-01T00:00:00Z");
    let live_ttl = ts("2026-12-01T01:00:00Z");

    let mut revoked = RevocationSnapshot::new(PermissionEpoch::new(2), PermissionEpoch::new(2));
    revoked.insert(handle.clone(), RevocationState::Revoked);

    assert_eq!(
        evaluate_revocation(
            &revoked,
            PermissionEpoch::new(2),
            &live_ttl,
            &now,
            std::slice::from_ref(&handle),
        ),
        Err(RevocationError::Revoked)
    );

    let mut advanced = RevocationSnapshot::new(PermissionEpoch::new(3), PermissionEpoch::new(3));
    advanced.insert(handle.clone(), RevocationState::Active);

    assert_eq!(
        evaluate_revocation(
            &advanced,
            PermissionEpoch::new(2),
            &live_ttl,
            &now,
            std::slice::from_ref(&handle),
        ),
        Err(RevocationError::EpochStale)
    );

    // A gap in the stream is uncertainty, not "no revocation".
    advanced.set_epoch_gap(true);

    assert_eq!(
        evaluate_revocation(
            &advanced,
            PermissionEpoch::new(3),
            &live_ttl,
            &now,
            std::slice::from_ref(&handle),
        ),
        Err(RevocationError::EpochGap)
    );
}

#[test]
fn exported_decision_cache_key_is_partitioned_by_the_whole_policy_domain() {
    let tenant_a = domain("tenant-a");
    let tenant_b = domain("tenant-b");

    let bindings = |policy_domain: &PolicyDomain| DecisionBindings {
        principal: "user:acme".into(),
        actor: "actor:acme".into(),
        action: "memory.read".into(),
        resource: "memory-1".into(),
        resource_class: "memory".into(),
        ownership_scope: "project:acme".into(),
        applicability_scopes: vec!["project:acme".into()],
        audience: "audience-1".into(),
        purpose: "purpose-1".into(),
        environment: "env-1".into(),
        policy_version: "policy-1".into(),
        permission_epoch: 3,
        forget_fence_version: "fence-1".into(),
        delegation_chain_ref: "delegation-1".into(),
        policy_domain: policy_domain.clone(),
    };

    let bounds = ValidityBounds {
        decision: Some("2026-12-02T00:00:00Z".into()),
        credential: Some("2026-12-03T00:00:00Z".into()),
        delegation: Some("2026-12-04T00:00:00Z".into()),
        session: Some("2026-12-05T00:00:00Z".into()),
        policy: Some("2026-12-06T00:00:00Z".into()),
        scope_binding: Some("2026-12-07T00:00:00Z".into()),
    };

    fn state(policy_domain: &PolicyDomain) -> CacheState<'_> {
        CacheState {
            now: "2026-12-01T00:00:00Z",
            policy_domain,
            permission_epoch: 3,
            epoch_current: true,
            epoch_continuous: true,
            revocation_clear: true,
            scope_binding_valid: true,
            policy_version: "policy-1",
            forget_fence_version: "fence-1",
        }
    }

    let cache = DecisionCache::new(2).expect("capacity");
    let key_a = PolicyDecisionCacheKey::v2(&bindings(&tenant_a)).expect("key a");
    let key_b = PolicyDecisionCacheKey::v2(&bindings(&tenant_b)).expect("key b");
    assert_ne!(key_a, key_b);

    cache
        .insert_v2(
            key_a.clone(),
            CacheEntry::new(AuthorizationEffect::Allow, "decision-1").expect("entry"),
            &bounds,
            &state(&tenant_a),
        )
        .expect("insert");

    // Same epoch, same twelve dimensions, different tenant: no hit.
    assert_eq!(
        cache.lookup_v2(&key_b, &state(&tenant_b)),
        CacheLookup::Miss
    );
    assert_eq!(
        cache.lookup_v2(&key_a, &state(&tenant_b)),
        CacheLookup::Miss
    );
    assert!(matches!(
        cache.lookup_v2(&key_a, &state(&tenant_a)),
        CacheLookup::Hit(_)
    ));
}
