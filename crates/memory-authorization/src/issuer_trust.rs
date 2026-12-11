use memory_domain::OpaqueId;

use crate::{AuthorizationAudience, Timestamp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialType {
    SessionToken,
    WorkloadIdentity,
    DelegationToken,
    ApiKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: OpaqueId,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuer {
    pub issuer_id: OpaqueId,
    pub tenant_id: OpaqueId,
    pub allowed_audiences: Vec<AuthorizationAudience>,
    pub allowed_credential_types: Vec<CredentialType>,
    pub keys: Vec<TrustedKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuerTrustError {
    UnknownIssuer,
    TenantMismatch,
    AudienceNotAllowed,
    CredentialTypeNotAllowed,
    UnknownKey,
    KeyNotYetValid,
    KeyExpired,
    InvalidKeyWindow,
    IssuerAlreadyRegistered,
}

#[derive(Clone, Debug, Default)]
pub struct IssuerTrustRegistry {
    issuers: Vec<TrustedIssuer>,
}

impl IssuerTrustRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_issuer(&mut self, issuer: TrustedIssuer) -> Result<(), IssuerTrustError> {
        if issuer
            .keys
            .iter()
            .any(|key| key.not_before >= key.not_after)
        {
            return Err(IssuerTrustError::InvalidKeyWindow);
        }
        if self
            .issuers
            .iter()
            .any(|registered| registered.issuer_id == issuer.issuer_id)
        {
            return Err(IssuerTrustError::IssuerAlreadyRegistered);
        }
        self.issuers.push(issuer);
        Ok(())
    }

    pub fn verify_trust(
        &self,
        issuer_id: &OpaqueId,
        tenant_id: &OpaqueId,
        audience: &AuthorizationAudience,
        credential_type: CredentialType,
        key_id: &OpaqueId,
        now: &Timestamp,
    ) -> Result<(), IssuerTrustError> {
        let issuer = self
            .issuers
            .iter()
            .find(|issuer| &issuer.issuer_id == issuer_id)
            .ok_or(IssuerTrustError::UnknownIssuer)?;

        if &issuer.tenant_id != tenant_id {
            return Err(IssuerTrustError::TenantMismatch);
        }
        if !issuer.allowed_audiences.contains(audience) {
            return Err(IssuerTrustError::AudienceNotAllowed);
        }
        if !issuer.allowed_credential_types.contains(&credential_type) {
            return Err(IssuerTrustError::CredentialTypeNotAllowed);
        }

        let key = issuer
            .keys
            .iter()
            .find(|key| &key.key_id == key_id)
            .ok_or(IssuerTrustError::UnknownKey)?;

        if now < &key.not_before {
            return Err(IssuerTrustError::KeyNotYetValid);
        }
        if now >= &key.not_after {
            return Err(IssuerTrustError::KeyExpired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn timestamp(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

    fn audience(value: &str) -> AuthorizationAudience {
        AuthorizationAudience::new(value).unwrap()
    }

    fn key(key_id: &str, start: &str, end: &str) -> TrustedKey {
        TrustedKey {
            key_id: id(key_id),
            not_before: timestamp(start),
            not_after: timestamp(end),
        }
    }

    fn issuer(issuer_id: &str, tenant_id: &str, keys: Vec<TrustedKey>) -> TrustedIssuer {
        TrustedIssuer {
            issuer_id: id(issuer_id),
            tenant_id: id(tenant_id),
            allowed_audiences: vec![audience("memory-api")],
            allowed_credential_types: vec![CredentialType::SessionToken],
            keys,
        }
    }

    fn registry_with(issuer: TrustedIssuer) -> IssuerTrustRegistry {
        let mut registry = IssuerTrustRegistry::new();
        registry.register_issuer(issuer).unwrap();
        registry
    }

    #[test]
    fn valid_trust_is_accepted() {
        let registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![key("key-1", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")],
        ));
        assert_eq!(
            registry.verify_trust(
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("key-1"),
                &timestamp("2026-06-01T00:00:00Z"),
            ),
            Ok(())
        );
    }

    #[test]
    fn tenant_audience_and_credential_mismatches_are_rejected() {
        let registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![key("key-1", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")],
        ));
        let now = timestamp("2026-06-01T00:00:00Z");
        assert_eq!(
            registry.verify_trust(
                &id("issuer-a"),
                &id("tenant-b"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("key-1"),
                &now
            ),
            Err(IssuerTrustError::TenantMismatch)
        );
        assert_eq!(
            registry.verify_trust(
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("other"),
                CredentialType::SessionToken,
                &id("key-1"),
                &now
            ),
            Err(IssuerTrustError::AudienceNotAllowed)
        );
        assert_eq!(
            registry.verify_trust(
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::ApiKey,
                &id("key-1"),
                &now
            ),
            Err(IssuerTrustError::CredentialTypeNotAllowed)
        );
    }

    #[test]
    fn trust_is_not_transitive() {
        let mut registry = IssuerTrustRegistry::new();
        registry
            .register_issuer(issuer(
                "issuer-a",
                "tenant-a",
                vec![key("key-a", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")],
            ))
            .unwrap();
        registry
            .register_issuer(issuer(
                "issuer-b",
                "tenant-a",
                vec![key("key-b", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")],
            ))
            .unwrap();

        assert_eq!(
            registry.verify_trust(
                &id("issuer-c"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("key-c"),
                &timestamp("2026-06-01T00:00:00Z")
            ),
            Err(IssuerTrustError::UnknownIssuer)
        );
    }

    #[test]
    fn overlapping_rotation_keys_are_both_accepted() {
        let registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![
                key("old", "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z"),
                key("new", "2026-06-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ],
        ));
        let now = timestamp("2026-06-15T00:00:00Z");
        for key_id in ["old", "new"] {
            assert_eq!(
                registry.verify_trust(
                    &id("issuer-a"),
                    &id("tenant-a"),
                    &audience("memory-api"),
                    CredentialType::SessionToken,
                    &id(key_id),
                    &now
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn expired_old_key_is_rejected_after_rotation_overlap() {
        let registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![
                key("old", "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z"),
                key("new", "2026-06-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ],
        ));
        assert_eq!(
            registry.verify_trust(
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("old"),
                &timestamp("2026-07-01T00:00:00Z")
            ),
            Err(IssuerTrustError::KeyExpired)
        );
    }

    #[test]
    fn unknown_key_and_unknown_issuer_fail_closed() {
        let registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![key("key-1", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")],
        ));
        let args = (&id("issuer-a"), &id("tenant-a"), &audience("memory-api"));
        assert_eq!(
            registry.verify_trust(
                args.0,
                args.1,
                args.2,
                CredentialType::SessionToken,
                &id("missing"),
                &timestamp("2026-06-01T00:00:00Z")
            ),
            Err(IssuerTrustError::UnknownKey)
        );
        assert_eq!(
            registry.verify_trust(
                &id("missing"),
                args.1,
                args.2,
                CredentialType::SessionToken,
                &id("key-1"),
                &timestamp("2026-06-01T00:00:00Z")
            ),
            Err(IssuerTrustError::UnknownIssuer)
        );
    }
}
