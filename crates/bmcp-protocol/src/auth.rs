//! Cryptographic envelope verification and tri-state replay disclosure gate.
//!
//! Closes SEC11-05 / H-ADE-003 fail-closed verification boundaries:
//! - Recomputes JCS payload digests rather than trusting declared hex strings.
//! - Rejects empty/placeholder signatures and delegates Ed25519 verification
//!   plus independent `issuer_authority_id` and `issuer_key_id` revocation
//!   checks to [`EnvelopeSignatureVerifier`].
//! - Enforces tri-state [`ReplayDisclosureGate`] (I-permission + D-forget-fence):
//!   any non-`Valid` state hides `original_result_ref`.

use crate::evidence::AppliedDeliveryEvidence;
use crate::jcs;
use crate::storage_receipt::PreparedParticipantReceipt;
use std::fmt;

/// Tri-state authorization / fence decision used by [`ReplayDisclosureGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateDecision {
    Valid,
    Invalid,
    Unknown,
}

/// Revocation status for an issuer authority or signing key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationStatus {
    Active,
    Revoked,
    Unknown,
}

/// Canonical signing metadata passed to [`EnvelopeSignatureVerifier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureVerificationInput<'a> {
    pub issuer_authority_id: &'a str,
    pub issuer_key_id: &'a str,
    pub declared_payload_digest: &'a str,
    pub recomputed_payload_digest: &'a str,
    pub canonical_payload_bytes: &'a [u8],
    pub signature: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthVerificationError {
    EmptySignature,
    PlaceholderSignature,
    MalformedSignatureEncoding,
    PayloadDigestMismatch {
        declared: String,
        recomputed: String,
    },
    IssuerAuthorityRevoked(String),
    IssuerAuthorityUnknown(String),
    IssuerKeyRevoked(String),
    IssuerKeyUnknown(String),
    InvalidSignature,
    CanonicalizationFailed(String),
}

impl fmt::Display for AuthVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySignature => write!(f, "signature must not be empty"),
            Self::PlaceholderSignature => write!(f, "placeholder signature is rejected"),
            Self::MalformedSignatureEncoding => {
                write!(f, "signature is not valid base64url Ed25519 encoding")
            }
            Self::PayloadDigestMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "payload_digest mismatch: declared={declared}, recomputed={recomputed}"
            ),
            Self::IssuerAuthorityRevoked(id) => write!(f, "issuer authority revoked: {id}"),
            Self::IssuerAuthorityUnknown(id) => write!(f, "issuer authority unknown: {id}"),
            Self::IssuerKeyRevoked(id) => write!(f, "issuer key revoked: {id}"),
            Self::IssuerKeyUnknown(id) => write!(f, "issuer key unknown: {id}"),
            Self::InvalidSignature => write!(f, "cryptographic signature verification failed"),
            Self::CanonicalizationFailed(msg) => write!(f, "canonicalization failed: {msg}"),
        }
    }
}

impl std::error::Error for AuthVerificationError {}

/// Verifier contract for BMCP protocol envelopes (Ed25519 + RFC 8785 JCS + revocation).
pub trait EnvelopeSignatureVerifier {
    /// Independently check revocation status of `issuer_authority_id`.
    fn check_authority_revocation(&self, issuer_authority_id: &str) -> RevocationStatus;

    /// Independently check revocation status of `issuer_key_id`.
    fn check_key_revocation(&self, issuer_key_id: &str) -> RevocationStatus;

    /// Verify cryptographic signature over `canonical_payload_bytes` for `issuer_key_id`.
    fn verify_signature_bytes(
        &self,
        issuer_authority_id: &str,
        issuer_key_id: &str,
        canonical_payload_bytes: &[u8],
        signature: &str,
    ) -> Result<(), AuthVerificationError>;

    /// Full fail-closed envelope verification pipeline:
    /// 1. Reject empty/placeholder/malformed signatures.
    /// 2. Verify recomputed JCS digest equals declared `payload_digest`.
    /// 3. Independently verify `issuer_authority_id` is `Active`.
    /// 4. Independently verify `issuer_key_id` is `Active`.
    /// 5. Verify cryptographic signature bytes.
    fn verify_envelope(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<(), AuthVerificationError> {
        validate_signature_shape(input.signature)?;

        if input.declared_payload_digest != input.recomputed_payload_digest {
            return Err(AuthVerificationError::PayloadDigestMismatch {
                declared: input.declared_payload_digest.to_owned(),
                recomputed: input.recomputed_payload_digest.to_owned(),
            });
        }

        match self.check_authority_revocation(input.issuer_authority_id) {
            RevocationStatus::Active => {}
            RevocationStatus::Revoked => {
                return Err(AuthVerificationError::IssuerAuthorityRevoked(
                    input.issuer_authority_id.to_owned(),
                ));
            }
            RevocationStatus::Unknown => {
                return Err(AuthVerificationError::IssuerAuthorityUnknown(
                    input.issuer_authority_id.to_owned(),
                ));
            }
        }

        match self.check_key_revocation(input.issuer_key_id) {
            RevocationStatus::Active => {}
            RevocationStatus::Revoked => {
                return Err(AuthVerificationError::IssuerKeyRevoked(
                    input.issuer_key_id.to_owned(),
                ));
            }
            RevocationStatus::Unknown => {
                return Err(AuthVerificationError::IssuerKeyUnknown(
                    input.issuer_key_id.to_owned(),
                ));
            }
        }

        self.verify_signature_bytes(
            input.issuer_authority_id,
            input.issuer_key_id,
            input.canonical_payload_bytes,
            input.signature,
        )
    }
}

/// Reject empty, placeholder, or syntactically invalid Ed25519 base64url signatures.
///
/// An Ed25519 64-byte signature encodes to 86 base64url characters (without padding)
/// or 88 characters (with `==`). We require strict URL-safe Base64 alphabet and
/// minimum length >= 86 so short placeholders like `"sig"` or `"placeholder"` are
/// rejected before reaching the cryptographic backend.
pub fn validate_signature_shape(signature: &str) -> Result<(), AuthVerificationError> {
    if signature.is_empty() {
        return Err(AuthVerificationError::EmptySignature);
    }

    let lower = signature.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "sig" | "signature" | "placeholder" | "dummy" | "test" | "none" | "null"
    ) {
        return Err(AuthVerificationError::PlaceholderSignature);
    }

    if signature.len() < 86 || signature.len() > 16_384 {
        return Err(AuthVerificationError::MalformedSignatureEncoding);
    }

    let valid_chars = signature
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='));
    if !valid_chars {
        return Err(AuthVerificationError::MalformedSignatureEncoding);
    }

    Ok(())
}

/// Verify an [`AppliedDeliveryEvidence`] envelope fail-closed with JCS digest
/// recomputation, authority/key revocation checks, and signature verification.
pub fn verify_applied_delivery_evidence(
    evidence: &AppliedDeliveryEvidence,
    verifier: &dyn EnvelopeSignatureVerifier,
) -> Result<(), AuthVerificationError> {
    let mut value = serde_json::to_value(evidence)
        .map_err(|e| AuthVerificationError::CanonicalizationFailed(e.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("payload_digest");
        obj.remove("signature");
        obj.remove("integrity_proof_ref");
    }
    let canonical = jcs::to_canonical_vec(&value)
        .map_err(|e| AuthVerificationError::CanonicalizationFailed(e.to_string()))?;
    let recomputed = jcs::sha256_hex(&canonical);

    let input = SignatureVerificationInput {
        issuer_authority_id: evidence.sender_authority_ref(),
        issuer_key_id: evidence.key_id_ref(),
        declared_payload_digest: evidence.payload_digest(),
        recomputed_payload_digest: &recomputed,
        canonical_payload_bytes: &canonical,
        signature: evidence.signature(),
    };
    verifier.verify_envelope(&input)
}

/// Recompute the RFC 8785 JCS SHA-256 digest of a `Storage.PreparedParticipantReceipt`
/// payload and verify it matches `signature_envelope.payload_digest` and signature.
pub fn verify_storage_receipt(
    receipt: &PreparedParticipantReceipt,
    verifier: &dyn EnvelopeSignatureVerifier,
) -> Result<(), AuthVerificationError> {
    let payload_value = receipt.payload_json_value();
    let canonical = jcs::to_canonical_vec(&payload_value)
        .map_err(|e| AuthVerificationError::CanonicalizationFailed(e.to_string()))?;
    let recomputed = jcs::sha256_hex(&canonical);

    let input = SignatureVerificationInput {
        issuer_authority_id: receipt.owner_authority_ref(),
        issuer_key_id: receipt.key_id(),
        declared_payload_digest: receipt.declared_payload_digest(),
        recomputed_payload_digest: &recomputed,
        canonical_payload_bytes: &canonical,
        signature: receipt.signature(),
    };
    verifier.verify_envelope(&input)
}

/// H-ADE-003 dual-authority replay disclosure gate.
///
/// Both Owner I (authorization/permission) and Owner D (forget-fence currentness)
/// must independently return [`GateDecision::Valid`]; any `Invalid` or `Unknown`
/// hides `original_result_ref`.
pub trait ReplayDisclosureGate {
    fn check_i_permission(&self, principal_ref: &str, resource_ref: &str) -> GateDecision;
    fn check_d_forget_fence(&self, namespace_ref: &str, fence_generation: u64) -> GateDecision;

    /// Fail-closed disclosure filter: returns `Some(original_result_ref)` ONLY
    /// when both I-permission and D-forget-fence evaluate to `GateDecision::Valid`.
    fn disclose_original_result_ref<'a>(
        &self,
        principal_ref: &str,
        resource_ref: &str,
        namespace_ref: &str,
        fence_generation: u64,
        original_result_ref: &'a str,
    ) -> Option<&'a str> {
        let i_decision = self.check_i_permission(principal_ref, resource_ref);
        let d_decision = self.check_d_forget_fence(namespace_ref, fence_generation);
        if i_decision == GateDecision::Valid && d_decision == GateDecision::Valid {
            Some(original_result_ref)
        } else {
            None
        }
    }
}
