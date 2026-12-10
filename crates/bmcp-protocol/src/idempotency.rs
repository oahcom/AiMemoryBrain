//! BMCP H-layer 6-tuple idempotency identity and signed receipt contract.
//!
//! Converged with `bmcp.h-idempotency-receipt-1.0.0.schema.json` and HIR-01:
//! - Canonical 6-tuple `(tenant_id, owner_id, namespace, operation_type,
//!   idempotency_key, schema_major)` with big-endian length-prefixed framing
//!   before SHA-256 hashing (eliminates delimiter collision pairs such as
//!   `("a/b", "c")` vs `("a", "b/c")`).
//! - `idempotency_key` must be an RFC 9562 UUIDv4/v7 or URL-safe Base64
//!   string of length `22..=128` ASCII (`>= 128` bits of entropy).
//! - Same identity with mismatched `request_digest_sha256` fails closed with
//!   [`IdempotencyError::PayloadConflict`] (`IDEMPOTENCY_PAYLOAD_CONFLICT`).
//! - Expired tombstones fail closed with [`IdempotencyError::TombstoneExpired`].

use crate::auth::{
    validate_signature_shape, AuthVerificationError, EnvelopeSignatureVerifier,
    SignatureVerificationInput,
};
use crate::jcs;
use crate::strict_json::{self, StrictJsonError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;

pub const IDEMPOTENCY_PAYLOAD_CONFLICT_CODE: &str = "IDEMPOTENCY_PAYLOAD_CONFLICT";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdempotencyError {
    InvalidJson(StrictJsonError),
    MissingField(&'static str),
    UnknownField(String),
    InvalidField(&'static str),
    InvalidIdempotencyKey,
    PayloadConflict {
        expected_digest: String,
        actual_digest: String,
    },
    TombstoneExpired {
        expires_at_utc: String,
        now_utc: String,
    },
    SignatureVerificationFailed(AuthVerificationError),
}

impl fmt::Display for IdempotencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(e) => write!(f, "invalid JSON: {e:?}"),
            Self::MissingField(field) => write!(f, "missing required field: {field}"),
            Self::UnknownField(field) => write!(f, "unknown field: {field}"),
            Self::InvalidField(field) => write!(f, "invalid field: {field}"),
            Self::InvalidIdempotencyKey => {
                write!(
                    f,
                    "idempotency_key must be RFC 9562 UUIDv4/v7 or URL-safe Base64 (22..=128 ASCII)"
                )
            }
            Self::PayloadConflict {
                expected_digest,
                actual_digest,
            } => write!(
                f,
                "{IDEMPOTENCY_PAYLOAD_CONFLICT_CODE}: expected={expected_digest}, actual={actual_digest}"
            ),
            Self::TombstoneExpired {
                expires_at_utc,
                now_utc,
            } => write!(
                f,
                "idempotency tombstone expired: expires_at={expires_at_utc}, now={now_utc}"
            ),
            Self::SignatureVerificationFailed(e) => write!(f, "signature error: {e}"),
        }
    }
}

impl std::error::Error for IdempotencyError {}

/// Sealed 6-tuple H-layer idempotency identity (HIR-01).
///
/// Cannot be constructed with fewer than all 6 required components.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct HIdempotencyIdentity {
    tenant_id: String,
    owner_id: String,
    namespace: String,
    operation_type: String,
    idempotency_key: String,
    schema_major: u32,
    canonical_digest_hex: String,
}

impl HIdempotencyIdentity {
    /// Construct a validated 6-tuple idempotency identity with length-prefixed
    /// SHA-256 framing.
    pub fn new(
        tenant_id: impl Into<String>,
        owner_id: impl Into<String>,
        namespace: impl Into<String>,
        operation_type: impl Into<String>,
        idempotency_key: impl Into<String>,
        schema_major: u32,
    ) -> Result<Self, IdempotencyError> {
        let tenant_id = tenant_id.into();
        let owner_id = owner_id.into();
        let namespace = namespace.into();
        let operation_type = operation_type.into();
        let idempotency_key = idempotency_key.into();

        if tenant_id.trim().is_empty() || tenant_id.len() > 256 {
            return Err(IdempotencyError::InvalidField("tenant_id"));
        }
        if owner_id.trim().is_empty() || owner_id.len() > 128 {
            return Err(IdempotencyError::InvalidField("owner_id"));
        }
        if namespace.trim().is_empty() || namespace.len() > 256 {
            return Err(IdempotencyError::InvalidField("namespace"));
        }
        if operation_type.trim().is_empty() || operation_type.len() > 128 {
            return Err(IdempotencyError::InvalidField("operation_type"));
        }
        if !is_valid_idempotency_key(&idempotency_key) {
            return Err(IdempotencyError::InvalidIdempotencyKey);
        }
        if schema_major == 0 {
            return Err(IdempotencyError::InvalidField("schema_major"));
        }

        let canonical_digest_hex = compute_length_prefixed_digest(
            &tenant_id,
            &owner_id,
            &namespace,
            &operation_type,
            &idempotency_key,
            schema_major,
        );

        Ok(Self {
            tenant_id,
            owner_id,
            namespace,
            operation_type,
            idempotency_key,
            schema_major,
            canonical_digest_hex,
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    pub fn operation_type(&self) -> &str {
        &self.operation_type
    }
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }
    pub fn schema_major(&self) -> u32 {
        self.schema_major
    }
    pub fn digest_hex(&self) -> &str {
        &self.canonical_digest_hex
    }
}

fn compute_length_prefixed_digest(
    tenant_id: &str,
    owner_id: &str,
    namespace: &str,
    operation_type: &str,
    idempotency_key: &str,
    schema_major: u32,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"BMCP-HIR-01-V1\0");
    for part in [
        tenant_id,
        owner_id,
        namespace,
        operation_type,
        idempotency_key,
    ] {
        let bytes = part.as_bytes();
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
    }
    hasher.update(schema_major.to_be_bytes());

    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Validate RFC 9562 UUIDv4/v7 (lowercase canonical) or >=128-bit URL-safe Base64 (22..=128 ASCII).
pub fn is_valid_idempotency_key(value: &str) -> bool {
    if is_rfc9562_uuid_v4_or_v7(value) {
        return true;
    }
    let len = value.len();
    if !(22..=128).contains(&len) {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_rfc9562_uuid_v4_or_v7(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    // Version nibble (index 14) must be '4' or '7'; variant nibble (index 19) must be 8, 9, a, or b.
    matches!(b[14], b'4' | b'7') && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Sealed BMCP H-layer idempotency receipt (`bmcp.h-idempotency-receipt-1.0.0.schema.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HIdempotencyReceipt {
    schema_id: String,
    schema_version: String,
    message_type: String,
    receipt_id: String,
    identity: HIdempotencyIdentity,
    request_digest_sha256: String,
    tombstone_expires_at_utc: String,
    issuer_authority_id: String,
    issuer_key_id: String,
    signature_b64u: String,
}

impl HIdempotencyReceipt {
    /// Strictly parse untrusted wire bytes into a sealed [`HIdempotencyReceipt`].
    pub fn parse_strict(raw: &[u8]) -> Result<Self, IdempotencyError> {
        let value = strict_json::parse_strict(raw).map_err(IdempotencyError::InvalidJson)?;
        Self::from_strict_value(&value)
    }

    pub(crate) fn from_strict_value(value: &Value) -> Result<Self, IdempotencyError> {
        const ALLOWED: &[&str] = &[
            "schema_id",
            "schema_version",
            "message_type",
            "receipt_id",
            "tenant_id",
            "owner_id",
            "namespace",
            "operation_type",
            "idempotency_key",
            "schema_major",
            "request_digest_sha256",
            "tombstone_expires_at_utc",
            "issuer_authority_id",
            "issuer_key_id",
            "signature_b64u",
        ];

        let obj = value
            .as_object()
            .ok_or(IdempotencyError::InvalidField("root"))?;
        for key in obj.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(IdempotencyError::UnknownField(key.clone()));
            }
        }

        let req_str = |field: &'static str| -> Result<&str, IdempotencyError> {
            obj.get(field)
                .ok_or(IdempotencyError::MissingField(field))?
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(IdempotencyError::InvalidField(field))
        };

        let schema_id = req_str("schema_id")?;
        if schema_id != "bmcp.h-idempotency-receipt" {
            return Err(IdempotencyError::InvalidField("schema_id"));
        }
        let schema_version = req_str("schema_version")?;
        if schema_version != "1.0.0" {
            return Err(IdempotencyError::InvalidField("schema_version"));
        }
        let message_type = req_str("message_type")?;
        if message_type != "H_IDEMPOTENCY_RECEIPT" {
            return Err(IdempotencyError::InvalidField("message_type"));
        }

        let receipt_id = req_str("receipt_id")?;
        if receipt_id.len() > 256 {
            return Err(IdempotencyError::InvalidField("receipt_id"));
        }

        let tenant_id = req_str("tenant_id")?;
        let owner_id = req_str("owner_id")?;
        let namespace = req_str("namespace")?;
        let operation_type = req_str("operation_type")?;
        let idempotency_key = req_str("idempotency_key")?;

        let schema_major_val = obj
            .get("schema_major")
            .ok_or(IdempotencyError::MissingField("schema_major"))?;
        let schema_major_u64 = schema_major_val
            .as_u64()
            .ok_or(IdempotencyError::InvalidField("schema_major"))?;
        let schema_major = u32::try_from(schema_major_u64)
            .map_err(|_| IdempotencyError::InvalidField("schema_major"))?;

        let identity = HIdempotencyIdentity::new(
            tenant_id,
            owner_id,
            namespace,
            operation_type,
            idempotency_key,
            schema_major,
        )?;

        let request_digest_sha256 = req_str("request_digest_sha256")?;
        if !is_hex64_lower(request_digest_sha256) {
            return Err(IdempotencyError::InvalidField("request_digest_sha256"));
        }

        let tombstone_expires_at_utc = req_str("tombstone_expires_at_utc")?;
        if !crate::validate::is_rfc3339_utc_timestamp(tombstone_expires_at_utc) {
            return Err(IdempotencyError::InvalidField("tombstone_expires_at_utc"));
        }

        let issuer_authority_id = req_str("issuer_authority_id")?;
        let issuer_key_id = req_str("issuer_key_id")?;
        let signature_b64u = req_str("signature_b64u")?;
        validate_signature_shape(signature_b64u)
            .map_err(IdempotencyError::SignatureVerificationFailed)?;

        Ok(Self {
            schema_id: schema_id.to_owned(),
            schema_version: schema_version.to_owned(),
            message_type: message_type.to_owned(),
            receipt_id: receipt_id.to_owned(),
            identity,
            request_digest_sha256: request_digest_sha256.to_owned(),
            tombstone_expires_at_utc: tombstone_expires_at_utc.to_owned(),
            issuer_authority_id: issuer_authority_id.to_owned(),
            issuer_key_id: issuer_key_id.to_owned(),
            signature_b64u: signature_b64u.to_owned(),
        })
    }

    pub fn schema_id(&self) -> &str {
        &self.schema_id
    }
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }
    pub fn message_type(&self) -> &str {
        &self.message_type
    }
    pub fn receipt_id(&self) -> &str {
        &self.receipt_id
    }
    pub fn identity(&self) -> &HIdempotencyIdentity {
        &self.identity
    }
    pub fn request_digest_sha256(&self) -> &str {
        &self.request_digest_sha256
    }
    pub fn tombstone_expires_at_utc(&self) -> &str {
        &self.tombstone_expires_at_utc
    }
    pub fn issuer_authority_id(&self) -> &str {
        &self.issuer_authority_id
    }
    pub fn issuer_key_id(&self) -> &str {
        &self.issuer_key_id
    }
    pub fn signature_b64u(&self) -> &str {
        &self.signature_b64u
    }

    /// Canonical JCS signing payload (all fields except `signature_b64u`).
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, IdempotencyError> {
        let unsigned = json!({
            "schema_id": self.schema_id,
            "schema_version": self.schema_version,
            "message_type": self.message_type,
            "receipt_id": self.receipt_id,
            "tenant_id": self.identity.tenant_id(),
            "owner_id": self.identity.owner_id(),
            "namespace": self.identity.namespace(),
            "operation_type": self.identity.operation_type(),
            "idempotency_key": self.identity.idempotency_key(),
            "schema_major": self.identity.schema_major(),
            "request_digest_sha256": self.request_digest_sha256,
            "tombstone_expires_at_utc": self.tombstone_expires_at_utc,
            "issuer_authority_id": self.issuer_authority_id,
            "issuer_key_id": self.issuer_key_id,
        });
        jcs::to_canonical_vec(&unsigned).map_err(|e| {
            IdempotencyError::SignatureVerificationFailed(
                AuthVerificationError::CanonicalizationFailed(e.to_string()),
            )
        })
    }

    /// Verify Ed25519 signature + authority/key revocation status.
    pub fn verify_signature(
        &self,
        verifier: &dyn EnvelopeSignatureVerifier,
    ) -> Result<(), IdempotencyError> {
        let canonical = self.canonical_signing_bytes()?;
        let digest = jcs::sha256_hex(&canonical);
        let input = SignatureVerificationInput {
            issuer_authority_id: &self.issuer_authority_id,
            issuer_key_id: &self.issuer_key_id,
            declared_payload_digest: &digest,
            recomputed_payload_digest: &digest,
            canonical_payload_bytes: &canonical,
            signature: &self.signature_b64u,
        };
        verifier
            .verify_envelope(&input)
            .map_err(IdempotencyError::SignatureVerificationFailed)
    }

    /// Enforce replay safety: reject payload digest conflict and expired tombstones fail-closed.
    pub fn check_replay_admission(
        &self,
        incoming_request_digest_sha256: &str,
        now_utc: &str,
    ) -> Result<(), IdempotencyError> {
        if !crate::validate::is_rfc3339_utc_timestamp(now_utc) {
            return Err(IdempotencyError::InvalidField("now_utc"));
        }
        if incoming_request_digest_sha256 != self.request_digest_sha256 {
            return Err(IdempotencyError::PayloadConflict {
                expected_digest: self.request_digest_sha256.clone(),
                actual_digest: incoming_request_digest_sha256.to_owned(),
            });
        }
        if crate::validate::compare_rfc3339_utc(now_utc, &self.tombstone_expires_at_utc)
            .is_none_or(|ord| ord != std::cmp::Ordering::Less)
        {
            return Err(IdempotencyError::TombstoneExpired {
                expires_at_utc: self.tombstone_expires_at_utc.clone(),
                now_utc: now_utc.to_owned(),
            });
        }
        Ok(())
    }
}
