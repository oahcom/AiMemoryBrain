//! Fail-closed cryptographic signature verification over RFC 8785 JCS payloads.
//!
//! Supports `SignatureAlgorithm::{Ed25519, EcdsaP256Fixed}`:
//! - Ed25519 uses strict verification (`verify_strict`) to reject malleable and
//!   small-subgroup signatures.
//! - ECDSA P-256 uses fixed 64-byte `(r || s)` encoding and rejects high-S
//!   malleable signatures (`normalize_s().is_some()`).

use std::fmt;

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use memory_domain::OpaqueId;
use p256::ecdsa::{
    signature::Verifier as P256Verifier, Signature as P256Signature,
    VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::canonical_json::{canonicalize_serializable, CanonicalJsonError};

/// Cryptographic signature algorithms supported by the authorization boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032), strict verification, 64-byte signature, 32-byte key.
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 and fixed 64-byte low-S `(r || s)` signature.
    EcdsaP256Fixed,
}

impl SignatureAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::EcdsaP256Fixed => "ECDSA_P256_FIXED",
        }
    }
}

/// Fail-closed cryptographic verification errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    InvalidPublicKey,
    InvalidSignatureEncoding,
    AlgorithmMismatch,
    MalleableSignature,
    VerificationFailed,
    CanonicalizationFailed(CanonicalJsonError),
}

impl From<CanonicalJsonError> for CryptoError {
    fn from(error: CanonicalJsonError) -> Self {
        Self::CanonicalizationFailed(error)
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CryptoError {}

/// Validated public key material bound to a specific [`SignatureAlgorithm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifyingKeyMaterial {
    Ed25519([u8; 32]),
    EcdsaP256(Vec<u8>),
}

impl VerifyingKeyMaterial {
    /// Validates and constructs an Ed25519 public key.
    pub fn ed25519(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let key =
            Ed25519VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self::Ed25519(bytes))
    }

    /// Validates and constructs a NIST P-256 SEC1-encoded public key
    /// (compressed 33-byte or uncompressed 65-byte).
    pub fn ecdsa_p256(sec1_bytes: Vec<u8>) -> Result<Self, CryptoError> {
        P256VerifyingKey::from_sec1_bytes(&sec1_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self::EcdsaP256(sec1_bytes))
    }

    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::EcdsaP256(_) => SignatureAlgorithm::EcdsaP256Fixed,
        }
    }
}

/// Single fail-closed signature verification port for authorization artifacts.
pub trait SignatureVerifier: Send + Sync {
    /// Verifies `signature` over raw `message` bytes under `algorithm` and `public_key`.
    fn verify_bytes(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &VerifyingKeyMaterial,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    /// Canonicalizes `payload` with RFC 8785 JCS and verifies `signature` over the
    /// resulting canonical UTF-8 bytes. Returns the canonical bytes on success.
    fn verify_jcs<T: Serialize>(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &VerifyingKeyMaterial,
        payload: &T,
        signature: &[u8],
    ) -> Result<Vec<u8>, CryptoError>
    where
        Self: Sized,
    {
        let canonical = canonicalize_serializable(payload)?;
        self.verify_bytes(algorithm, public_key, &canonical, signature)?;
        Ok(canonical)
    }
}

/// Production cryptographic verifier implementing strict Ed25519 and low-S
/// fixed-size ECDSA P-256 verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSignatureVerifier;

impl DefaultSignatureVerifier {
    pub const fn new() -> Self {
        Self
    }
}

impl SignatureVerifier for DefaultSignatureVerifier {
    fn verify_bytes(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &VerifyingKeyMaterial,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if signature.is_empty() {
            return Err(CryptoError::InvalidSignatureEncoding);
        }

        match (algorithm, public_key) {
            (SignatureAlgorithm::Ed25519, VerifyingKeyMaterial::Ed25519(key_bytes)) => {
                if signature.len() != 64 {
                    return Err(CryptoError::InvalidSignatureEncoding);
                }
                let verifying_key = Ed25519VerifyingKey::from_bytes(key_bytes)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                if verifying_key.is_weak() {
                    return Err(CryptoError::InvalidPublicKey);
                }
                let sig = Ed25519Signature::from_slice(signature)
                    .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
                verifying_key
                    .verify_strict(message, &sig)
                    .map_err(|_| CryptoError::VerificationFailed)
            }
            (SignatureAlgorithm::EcdsaP256Fixed, VerifyingKeyMaterial::EcdsaP256(sec1_bytes)) => {
                if signature.len() != 64 {
                    return Err(CryptoError::InvalidSignatureEncoding);
                }
                let verifying_key = P256VerifyingKey::from_sec1_bytes(sec1_bytes)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                let sig = P256Signature::from_slice(signature)
                    .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
                // Reject high-S malleable ECDSA signatures fail-closed.
                if sig.normalize_s().is_some() {
                    return Err(CryptoError::MalleableSignature);
                }
                verifying_key
                    .verify(message, &sig)
                    .map_err(|_| CryptoError::VerificationFailed)
            }
            _ => Err(CryptoError::AlgorithmMismatch),
        }
    }
}

/// Cryptographically signed envelope over an RFC 8785 JCS canonicalizable payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedEnvelope<T> {
    pub issuer_id: OpaqueId,
    pub key_id: OpaqueId,
    pub algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
    pub payload: T,
}

impl<T: Serialize> SignedEnvelope<T> {
    /// Verifies the envelope signature over the RFC 8785 JCS canonical form of
    /// `self.payload`, returning the canonical bytes on success.
    pub fn verify_with(
        &self,
        verifier: &dyn SignatureVerifier,
        public_key: &VerifyingKeyMaterial,
    ) -> Result<Vec<u8>, CryptoError> {
        let canonical = canonicalize_serializable(&self.payload)?;
        verifier.verify_bytes(self.algorithm, public_key, &canonical, &self.signature)?;
        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use serde_json::json;

    #[test]
    fn ed25519_verifies_valid_jcs_and_rejects_tampering_or_wrong_key() {
        let signing_key = Ed25519SigningKey::from_bytes(&[7u8; 32]);
        let wrong_key = Ed25519SigningKey::from_bytes(&[9u8; 32]);
        let pub_key =
            VerifyingKeyMaterial::ed25519(signing_key.verifying_key().to_bytes()).unwrap();
        let wrong_pub =
            VerifyingKeyMaterial::ed25519(wrong_key.verifying_key().to_bytes()).unwrap();

        let payload = json!({ "b": 2, "a": "hello" });
        let canonical = canonicalize_serializable(&payload).unwrap();
        let sig = signing_key.sign(&canonical).to_bytes().to_vec();

        let verifier = DefaultSignatureVerifier::new();
        assert!(verifier
            .verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &payload, &sig)
            .is_ok());

        // Equivalent JSON with reordered keys must verify identically.
        let reordered = json!({ "a": "hello", "b": 2 });
        assert!(verifier
            .verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &reordered, &sig)
            .is_ok());

        // Tampered payload fails closed.
        let tampered = json!({ "a": "hello!", "b": 2 });
        assert_eq!(
            verifier.verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &tampered, &sig),
            Err(CryptoError::VerificationFailed)
        );

        // Wrong key fails closed.
        assert_eq!(
            verifier.verify_jcs(SignatureAlgorithm::Ed25519, &wrong_pub, &payload, &sig),
            Err(CryptoError::VerificationFailed)
        );

        // Empty or truncated signature fails closed.
        assert_eq!(
            verifier.verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &payload, &[]),
            Err(CryptoError::InvalidSignatureEncoding)
        );
        assert_eq!(
            verifier.verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &payload, &sig[..63]),
            Err(CryptoError::InvalidSignatureEncoding)
        );
    }

    #[test]
    fn ecdsa_p256_verifies_valid_low_s_and_rejects_algorithm_confusion() {
        let signing_key = P256SigningKey::from_bytes(&[11u8; 32].into()).unwrap();
        let pub_key = VerifyingKeyMaterial::ecdsa_p256(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        )
        .unwrap();

        let payload = json!({ "action": "memory.read", "epoch": 42 });
        let canonical = canonicalize_serializable(&payload).unwrap();
        let raw_sig: P256Signature = signing_key.sign(&canonical);
        let low_s = raw_sig.normalize_s().unwrap_or(raw_sig);
        let sig_bytes = low_s.to_bytes().to_vec();

        let verifier = DefaultSignatureVerifier::new();
        assert!(verifier
            .verify_jcs(
                SignatureAlgorithm::EcdsaP256Fixed,
                &pub_key,
                &payload,
                &sig_bytes
            )
            .is_ok());

        // Algorithm confusion: passing Ed25519 with a P-256 key must fail closed.
        assert_eq!(
            verifier.verify_jcs(SignatureAlgorithm::Ed25519, &pub_key, &payload, &sig_bytes),
            Err(CryptoError::AlgorithmMismatch)
        );

        // Tampered signature byte fails closed.
        let mut bad_sig = sig_bytes.clone();
        bad_sig[0] ^= 0x01;
        assert_eq!(
            verifier.verify_jcs(
                SignatureAlgorithm::EcdsaP256Fixed,
                &pub_key,
                &payload,
                &bad_sig
            ),
            Err(CryptoError::VerificationFailed)
        );
    }
}
