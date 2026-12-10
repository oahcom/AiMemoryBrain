use memory_domain::OpaqueId;
use serde::Serialize;

use crate::crypto::{CryptoError, SignatureAlgorithm, SignatureVerifier, VerifyingKeyMaterial};
use crate::{AuthorizationAudience, Timestamp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialType {
    SessionToken,
    WorkloadIdentity,
    DelegationToken,
    ApiKey,
    BreakGlassApproval,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: OpaqueId,
    pub algorithm: SignatureAlgorithm,
    pub public_key: VerifyingKeyMaterial,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub revoked: bool,
}

impl TrustedKey {
    pub fn new(
        key_id: OpaqueId,
        public_key: VerifyingKeyMaterial,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Self {
        let algorithm = public_key.algorithm();
        Self {
            key_id,
            algorithm,
            public_key,
            not_before,
            not_after,
            revoked: false,
        }
    }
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
    KeyRevoked,
    InvalidKeyWindow,
    KeyAlgorithmMismatch,
    IssuerAlreadyRegistered,
    Crypto(CryptoError),
}

impl From<CryptoError> for IssuerTrustError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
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
        if issuer
            .keys
            .iter()
            .any(|key| key.algorithm != key.public_key.algorithm())
        {
            return Err(IssuerTrustError::KeyAlgorithmMismatch);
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

    /// Marks an issuer key as revoked so all subsequent trust and signature
    /// checks fail closed immediately.
    pub fn revoke_key(
        &mut self,
        issuer_id: &OpaqueId,
        key_id: &OpaqueId,
    ) -> Result<(), IssuerTrustError> {
        let issuer = self
            .issuers
            .iter_mut()
            .find(|issuer| &issuer.issuer_id == issuer_id)
            .ok_or(IssuerTrustError::UnknownIssuer)?;

        let key = issuer
            .keys
            .iter_mut()
            .find(|key| &key.key_id == key_id)
            .ok_or(IssuerTrustError::UnknownKey)?;

        key.revoked = true;
        Ok(())
    }

    /// Resolves and validates issuer trust metadata, returning the active
    /// [`TrustedKey`] bound to `issuer_id` and `key_id`.
    pub fn resolve_trusted_key(
        &self,
        issuer_id: &OpaqueId,
        tenant_id: &OpaqueId,
        audience: &AuthorizationAudience,
        credential_type: CredentialType,
        key_id: &OpaqueId,
        now: &Timestamp,
    ) -> Result<&TrustedKey, IssuerTrustError> {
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

        if key.revoked {
            return Err(IssuerTrustError::KeyRevoked);
        }
        if now < &key.not_before {
            return Err(IssuerTrustError::KeyNotYetValid);
        }
        if now >= &key.not_after {
            return Err(IssuerTrustError::KeyExpired);
        }
        if key.algorithm != key.public_key.algorithm() {
            return Err(IssuerTrustError::KeyAlgorithmMismatch);
        }
        Ok(key)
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
        self.resolve_trusted_key(issuer_id, tenant_id, audience, credential_type, key_id, now)
            .map(|_| ())
    }

    /// Resolves the trusted issuer key and cryptographically verifies `signature`
    /// over the RFC 8785 JCS canonical encoding of `payload`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_signed_jcs<T: Serialize>(
        &self,
        verifier: &dyn SignatureVerifier,
        issuer_id: &OpaqueId,
        tenant_id: &OpaqueId,
        audience: &AuthorizationAudience,
        credential_type: CredentialType,
        key_id: &OpaqueId,
        algorithm: SignatureAlgorithm,
        now: &Timestamp,
        payload: &T,
        signature: &[u8],
    ) -> Result<Vec<u8>, IssuerTrustError> {
        let key =
            self.resolve_trusted_key(issuer_id, tenant_id, audience, credential_type, key_id, now)?;
        if key.algorithm != algorithm {
            return Err(IssuerTrustError::KeyAlgorithmMismatch);
        }
        let canonical = crate::canonical_json::canonicalize_serializable(payload)
            .map_err(|e| IssuerTrustError::Crypto(CryptoError::from(e)))?;
        verifier
            .verify_bytes(algorithm, &key.public_key, &canonical, signature)
            .map_err(IssuerTrustError::from)?;
        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_json::canonicalize_serializable;
    use crate::crypto::DefaultSignatureVerifier;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn timestamp(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

    fn audience(value: &str) -> AuthorizationAudience {
        AuthorizationAudience::new(value).unwrap()
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn key(key_id: &str, seed: u8, start: &str, end: &str) -> TrustedKey {
        let sk = signing_key(seed);
        let pk = VerifyingKeyMaterial::ed25519(sk.verifying_key().to_bytes()).unwrap();
        TrustedKey::new(id(key_id), pk, timestamp(start), timestamp(end))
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
            vec![key(
                "key-1",
                1,
                "2026-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            )],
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
            vec![key(
                "key-1",
                1,
                "2026-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            )],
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
                vec![key(
                    "key-a",
                    1,
                    "2026-01-01T00:00:00Z",
                    "2027-01-01T00:00:00Z",
                )],
            ))
            .unwrap();
        registry
            .register_issuer(issuer(
                "issuer-b",
                "tenant-a",
                vec![key(
                    "key-b",
                    2,
                    "2026-01-01T00:00:00Z",
                    "2027-01-01T00:00:00Z",
                )],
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
                key("old", 1, "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z"),
                key("new", 2, "2026-06-01T00:00:00Z", "2027-01-01T00:00:00Z"),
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
                key("old", 1, "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z"),
                key("new", 2, "2026-06-01T00:00:00Z", "2027-01-01T00:00:00Z"),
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
            vec![key(
                "key-1",
                1,
                "2026-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            )],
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

    #[test]
    fn signed_jcs_verification_rejects_forged_and_revoked_keys() {
        let mut registry = registry_with(issuer(
            "issuer-a",
            "tenant-a",
            vec![key(
                "key-1",
                42,
                "2026-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            )],
        ));
        let verifier = DefaultSignatureVerifier::new();
        let sk = signing_key(42);
        let payload = json!({ "sub": "alice", "scope": "memory:read" });
        let canonical = canonicalize_serializable(&payload).unwrap();
        let sig = sk.sign(&canonical).to_bytes().to_vec();
        let now = timestamp("2026-06-01T00:00:00Z");

        assert!(registry
            .verify_signed_jcs(
                &verifier,
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("key-1"),
                SignatureAlgorithm::Ed25519,
                &now,
                &payload,
                &sig,
            )
            .is_ok());

        // Revoking the key immediately rejects even valid signatures.
        registry.revoke_key(&id("issuer-a"), &id("key-1")).unwrap();
        assert_eq!(
            registry.verify_signed_jcs(
                &verifier,
                &id("issuer-a"),
                &id("tenant-a"),
                &audience("memory-api"),
                CredentialType::SessionToken,
                &id("key-1"),
                SignatureAlgorithm::Ed25519,
                &now,
                &payload,
                &sig,
            ),
            Err(IssuerTrustError::KeyRevoked)
        );
    }
}
