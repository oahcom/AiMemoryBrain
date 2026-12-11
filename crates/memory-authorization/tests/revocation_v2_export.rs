//! Integration check: the v2 revocation surface is reachable from the crate
//! root and usable from outside the crate.
//!
//! The baseline rebuild removed the old `export_surface` integration test along
//! with the pre-rebuild epoch types; this file keeps the v2 half of that guard
//! against the rebuilt `PolicyDomain` surface.

use memory_domain::{IssuerId, OpaqueId};

use memory_authorization::{
    evaluate_revocation_v2, PermissionEpoch, PolicyDomain, RevocationBinding, RevocationError,
    RevocationEventSeq, RevocationHandleV2, RevocationKind, RevocationSnapshotV2, RevocationState,
    RevocationVerdict, Timestamp,
};

fn ts(value: &str) -> Timestamp {
    Timestamp::new(value).expect("valid timestamp")
}

fn domain(tenant: &str, grant_domain: &str, issuer: &str) -> PolicyDomain {
    PolicyDomain::new(
        OpaqueId::new(tenant).expect("valid tenant"),
        OpaqueId::new(grant_domain).expect("valid grant domain"),
        IssuerId::new(issuer).expect("valid issuer"),
    )
}

#[test]
fn exported_revocation_v2_surface_is_usable() {
    let policy_domain = domain("tenant-a", "subject-grants", "issuer-a");

    let handle = RevocationHandleV2::new(
        RevocationKind::Credential,
        OpaqueId::new("credential-1").expect("valid id"),
        policy_domain.clone(),
        PermissionEpoch::new(2),
        RevocationEventSeq::new(1),
    )
    .expect("bound handle");

    let mut snapshot = RevocationSnapshotV2::new();

    snapshot
        .record_watermark(
            policy_domain.clone(),
            PermissionEpoch::new(2),
            PermissionEpoch::new(1),
            RevocationEventSeq::new(1),
        )
        .expect("watermark");
    snapshot
        .insert(&handle, RevocationState::Active)
        .expect("insert");

    let now = ts("2026-12-01T00:00:00Z");
    let expires_at = ts("2026-12-01T01:00:00Z");

    assert_eq!(
        evaluate_revocation_v2(
            &snapshot,
            &policy_domain,
            PermissionEpoch::new(2),
            &expires_at,
            &now,
            std::slice::from_ref(&handle),
        ),
        Ok(RevocationVerdict::Active)
    );

    // The issuer dimension travels inside the policy domain: binding a complete
    // record keeps tenant, grant domain and issuer together.
    let rebound = RevocationBinding {
        kind: Some(RevocationKind::Credential),
        id: Some(OpaqueId::new("credential-1").expect("valid id")),
        policy_domain: Some(policy_domain.clone()),
        permission_epoch: Some(PermissionEpoch::new(2)),
        event_seq: Some(RevocationEventSeq::new(1)),
    }
    .bind()
    .expect("complete binding");

    assert_eq!(rebound, handle);

    // Dropping the domain drops the issuer with it, so the record is unbound.
    assert_eq!(
        RevocationBinding {
            kind: Some(RevocationKind::Credential),
            id: Some(OpaqueId::new("credential-1").expect("valid id")),
            policy_domain: None,
            permission_epoch: Some(PermissionEpoch::new(2)),
            event_seq: Some(RevocationEventSeq::new(1)),
        }
        .bind(),
        Err(RevocationError::MissingIdentity)
    );

    // A domain whose issuer dimension differs is another identity entirely.
    let foreign = domain("tenant-a", "subject-grants", "issuer-b");
    let foreign_handle = RevocationHandleV2::new(
        RevocationKind::Credential,
        OpaqueId::new("credential-1").expect("valid id"),
        foreign,
        PermissionEpoch::new(2),
        RevocationEventSeq::new(1),
    )
    .expect("bound handle");

    assert_ne!(foreign_handle, handle);
    assert_eq!(
        evaluate_revocation_v2(
            &snapshot,
            &policy_domain,
            PermissionEpoch::new(2),
            &expires_at,
            &now,
            &[foreign_handle],
        ),
        Err(RevocationError::DomainMismatch)
    );
}
