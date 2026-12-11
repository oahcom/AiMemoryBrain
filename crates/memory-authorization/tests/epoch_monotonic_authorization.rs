//! OWNER_RULING_20261201 ruling 3: authorization judged against the currently
//! valid epoch — regression refused, current epoch idempotent, future refused.

use memory_authorization::{
    EpochError, InvalidationEvent, InvalidationSeq, PermissionEpoch, PermissionEpochRegistry,
    PolicyDomain,
};
use memory_domain::{IssuerId, OpaqueId, I_DEV_BASELINE_ISSUER};

fn domain(value: &str) -> PolicyDomain {
    PolicyDomain::new(
        OpaqueId::new(value).unwrap(),
        OpaqueId::new("grant-domain-test").unwrap(),
        IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
    )
}

fn registry_with_domain(value: &str, epoch: u64) -> (PermissionEpochRegistry, PolicyDomain) {
    let registry = PermissionEpochRegistry::new();
    let domain = domain(value);

    registry
        .register_domain(domain.clone(), PermissionEpoch::new(epoch))
        .unwrap();

    (registry, domain)
}

#[test]
fn regressing_decision_epoch_is_refused() {
    let (registry, domain) = registry_with_domain("policy-a", 2);

    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(1)),
        Err(EpochError::Regression)
    );
}

#[test]
fn same_epoch_is_idempotent() {
    let (registry, domain) = registry_with_domain("policy-a", 2);

    for _ in 0..2 {
        assert_eq!(
            registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(2)),
            Ok(PermissionEpoch::new(2))
        );
    }

    assert_eq!(registry.current_epoch(&domain).unwrap().value(), 2);
    assert_eq!(registry.high_water_mark(), 0);
}

#[test]
fn forward_epoch_passes() {
    let (registry, domain) = registry_with_domain("policy-a", 1);

    for sequence in 1..=2 {
        registry
            .advance_epoch(InvalidationEvent {
                domain: domain.clone(),
                epoch: PermissionEpoch::new(sequence + 1),
                sequence: InvalidationSeq::new(sequence),
            })
            .unwrap();
    }

    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(3)),
        Ok(PermissionEpoch::new(3))
    );
}

#[test]
fn unknown_domain_is_refused() {
    let registry = PermissionEpochRegistry::new();

    assert_eq!(
        registry.authorize_at_current_epoch(&domain("policy-missing"), PermissionEpoch::new(1)),
        Err(EpochError::UnknownDomain)
    );
}

#[test]
fn future_epoch_is_refused() {
    let (registry, domain) = registry_with_domain("policy-a", 3);

    assert_eq!(
        registry.authorize_at_current_epoch(&domain, PermissionEpoch::new(4)),
        Err(EpochError::EpochAhead)
    );
}
