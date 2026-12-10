//! Sealed, fail-closed parser and validator for `OWNER_ADMISSION_ENTRY` 1.0.5.
//!
//! Closes SEC11-05 defects:
//! - Raw `&[u8]` entrypoint (`parse_and_validate`) runs `strict_json::parse_strict`
//!   first so duplicate JSON keys cannot be smuggled past validation.
//! - Returns a sealed [`OwnerAdmissionEntry`] (private fields, no `Deserialize`).
//! - Enforces numeric upper bounds (`sequence <= i64::MAX`, `key_version <= i64::MAX`)
//!   and string length bounds (`purpose <= 128`, `not_registered_reason <= 512`).
//! - Recomputes `entry_digest` and `envelope.payload_digest` via RFC 8785 JCS SHA-256
//!   and provides `verify_signature` via [`EnvelopeSignatureVerifier`].

use crate::auth::{AuthVerificationError, EnvelopeSignatureVerifier, SignatureVerificationInput};
use crate::jcs;
use crate::strict_json::{self, StrictJsonError};
use serde_json::Value;
use std::fmt;

pub const MAX_COUNTER_VALUE: u64 = i64::MAX as u64;
pub const MAX_PURPOSE_LEN: usize = 128;
pub const MAX_NOT_REGISTERED_REASON_LEN: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerAdmissionEntryError {
    InvalidJson(StrictJsonError),
    RootNotObject,
    MissingField(&'static str),
    UnknownField(String),
    InvalidField(&'static str),
    CounterExceedsI64Max(&'static str),
    FieldTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    RegistrationFieldsConflict,
    EntryDigestMismatch {
        declared: String,
        recomputed: String,
    },
    PayloadDigestMismatch {
        declared: String,
        recomputed: String,
    },
    SignatureVerificationFailed(AuthVerificationError),
}

impl fmt::Display for OwnerAdmissionEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(e) => write!(f, "invalid JSON: {e:?}"),
            Self::RootNotObject => write!(f, "root value must be an object"),
            Self::MissingField(field) => write!(f, "missing required field: {field}"),
            Self::UnknownField(field) => write!(f, "unknown field: {field}"),
            Self::InvalidField(field) => write!(f, "invalid field: {field}"),
            Self::CounterExceedsI64Max(field) => {
                write!(f, "counter {field} exceeds i64::MAX")
            }
            Self::FieldTooLong { field, len, max } => {
                write!(f, "field {field} length {len} exceeds max {max}")
            }
            Self::RegistrationFieldsConflict => {
                write!(f, "conflicting coc_registration_state participant fields")
            }
            Self::EntryDigestMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "entry_digest mismatch: declared={declared}, recomputed={recomputed}"
            ),
            Self::PayloadDigestMismatch {
                declared,
                recomputed,
            } => write!(
                f,
                "envelope.payload_digest mismatch: declared={declared}, recomputed={recomputed}"
            ),
            Self::SignatureVerificationFailed(e) => write!(f, "signature error: {e}"),
        }
    }
}

impl std::error::Error for OwnerAdmissionEntryError {}

/// Sealed `OWNER_ADMISSION_ENTRY` envelope metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerAdmissionEnvelope {
    issuer_ref: String,
    subject_ref: String,
    owner_authority_ref: String,
    audience_ref: String,
    purpose: String,
    key_ref: String,
    key_version: u64,
    algorithm_profile_ref: String,
    canonicalization_profile_ref: String,
    digest_profile_ref: String,
    payload_digest: String,
    signature_ref: String,
}

impl OwnerAdmissionEnvelope {
    pub fn issuer_ref(&self) -> &str {
        &self.issuer_ref
    }
    pub fn subject_ref(&self) -> &str {
        &self.subject_ref
    }
    pub fn owner_authority_ref(&self) -> &str {
        &self.owner_authority_ref
    }
    pub fn audience_ref(&self) -> &str {
        &self.audience_ref
    }
    pub fn purpose(&self) -> &str {
        &self.purpose
    }
    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }
    pub fn key_version(&self) -> u64 {
        self.key_version
    }
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }
    pub fn signature_ref(&self) -> &str {
        &self.signature_ref
    }
}

/// Sealed `OWNER_ADMISSION_ENTRY` 1.0.5 message.
///
/// Cannot be deserialized directly or constructed via struct literal outside this module.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerAdmissionEntry {
    schema_id: String,
    schema_version: String,
    message_type: String,
    message_id: String,
    owner_kind: String,
    admission_ref: String,
    sequence: u64,
    entry_digest: String,
    coc_registration_state: String,
    participant_intent_ref: Option<String>,
    participant_position: Option<String>,
    participant_entry_digest: Option<String>,
    not_registered_reason: Option<String>,
    effect_boundary: String,
    terminal_state: String,
    envelope: OwnerAdmissionEnvelope,
    canonical_payload_bytes: Vec<u8>,
}

impl OwnerAdmissionEntry {
    pub fn message_id(&self) -> &str {
        &self.message_id
    }
    pub fn owner_kind(&self) -> &str {
        &self.owner_kind
    }
    pub fn admission_ref(&self) -> &str {
        &self.admission_ref
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn entry_digest(&self) -> &str {
        &self.entry_digest
    }
    pub fn coc_registration_state(&self) -> &str {
        &self.coc_registration_state
    }
    pub fn effect_boundary(&self) -> &str {
        &self.effect_boundary
    }
    pub fn terminal_state(&self) -> &str {
        &self.terminal_state
    }
    pub fn envelope(&self) -> &OwnerAdmissionEnvelope {
        &self.envelope
    }

    /// Cryptographically verify the entry signature and authority/key revocation status.
    pub fn verify_signature(
        &self,
        verifier: &dyn EnvelopeSignatureVerifier,
    ) -> Result<(), OwnerAdmissionEntryError> {
        let recomputed = jcs::sha256_hex(&self.canonical_payload_bytes);
        let input = SignatureVerificationInput {
            issuer_authority_id: &self.envelope.owner_authority_ref,
            issuer_key_id: &self.envelope.key_ref,
            declared_payload_digest: &self.envelope.payload_digest,
            recomputed_payload_digest: &recomputed,
            canonical_payload_bytes: &self.canonical_payload_bytes,
            signature: &self.envelope.signature_ref,
        };
        verifier
            .verify_envelope(&input)
            .map_err(OwnerAdmissionEntryError::SignatureVerificationFailed)
    }
}

fn required<'a>(
    object: &'a serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<&'a Value, OwnerAdmissionEntryError> {
    object
        .get(field)
        .ok_or(OwnerAdmissionEntryError::MissingField(field))
}

fn string<'a>(value: &'a Value, field: &'static str) -> Result<&'a str, OwnerAdmissionEntryError> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(OwnerAdmissionEntryError::InvalidField(field))
}

fn reference<'a>(
    value: &'a Value,
    field: &'static str,
) -> Result<&'a str, OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s.len() > 512
        || !s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    Ok(s)
}

fn counter(value: &Value, field: &'static str) -> Result<u64, OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s != "0" && (s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit())) {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    let parsed: u64 = s
        .parse()
        .map_err(|_| OwnerAdmissionEntryError::CounterExceedsI64Max(field))?;
    if parsed > MAX_COUNTER_VALUE {
        return Err(OwnerAdmissionEntryError::CounterExceedsI64Max(field));
    }
    Ok(parsed)
}

fn digest<'a>(value: &'a Value, field: &'static str) -> Result<&'a str, OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    Ok(s)
}

fn one_of<'a>(
    value: &'a Value,
    field: &'static str,
    choices: &[&str],
) -> Result<&'a str, OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if choices.contains(&s) {
        Ok(s)
    } else {
        Err(OwnerAdmissionEntryError::InvalidField(field))
    }
}

/// Compute canonical RFC 8785 JCS SHA-256 `entry_digest` over root fields
/// excluding `entry_digest` and `envelope`.
pub fn compute_entry_digest(
    root: &serde_json::Map<String, Value>,
) -> Result<String, OwnerAdmissionEntryError> {
    let mut body = serde_json::Map::new();
    for (k, v) in root {
        if k != "entry_digest" && k != "envelope" {
            body.insert(k.clone(), v.clone());
        }
    }
    jcs::canonical_sha256_hex(&Value::Object(body))
        .map_err(|_| OwnerAdmissionEntryError::InvalidField("entry_digest"))
}

/// Compute canonical RFC 8785 JCS bytes and SHA-256 `envelope.payload_digest`
/// over root fields excluding `envelope`.
pub fn compute_payload_canonical(
    root: &serde_json::Map<String, Value>,
) -> Result<(Vec<u8>, String), OwnerAdmissionEntryError> {
    let mut body = serde_json::Map::new();
    for (k, v) in root {
        if k != "envelope" {
            body.insert(k.clone(), v.clone());
        }
    }
    let bytes = jcs::to_canonical_vec(&Value::Object(body))
        .map_err(|_| OwnerAdmissionEntryError::InvalidField("payload_digest"))?;
    let hex = jcs::sha256_hex(&bytes);
    Ok((bytes, hex))
}

/// Primary raw-bytes fail-closed entrypoint for `OWNER_ADMISSION_ENTRY` 1.0.5.
///
/// Runs `strict_json::parse_strict` (duplicate-key & DoS protection), validates
/// all schema & length/numeric bounds, and recomputes `entry_digest` and
/// `envelope.payload_digest` via RFC 8785 JCS.
pub fn parse_and_validate(raw: &[u8]) -> Result<OwnerAdmissionEntry, OwnerAdmissionEntryError> {
    let value = strict_json::parse_strict(raw).map_err(OwnerAdmissionEntryError::InvalidJson)?;
    parse_and_validate_from_value(&value)
}

/// Validate a `strict_json`-parsed `Value` and construct a sealed [`OwnerAdmissionEntry`].
pub(crate) fn parse_and_validate_from_value(
    value: &Value,
) -> Result<OwnerAdmissionEntry, OwnerAdmissionEntryError> {
    let (entry, root) = validate_structure_and_extract(value)?;

    let recomputed_entry = compute_entry_digest(root)?;
    if recomputed_entry != entry.entry_digest {
        return Err(OwnerAdmissionEntryError::EntryDigestMismatch {
            declared: entry.entry_digest,
            recomputed: recomputed_entry,
        });
    }

    let (canonical_payload_bytes, recomputed_payload) = compute_payload_canonical(root)?;
    if recomputed_payload != entry.envelope.payload_digest {
        return Err(OwnerAdmissionEntryError::PayloadDigestMismatch {
            declared: entry.envelope.payload_digest,
            recomputed: recomputed_payload,
        });
    }

    Ok(OwnerAdmissionEntry {
        canonical_payload_bytes,
        ..entry
    })
}

/// Structural-only validation helper (retains compatibility with unit tests while
/// enforcing bounds on `sequence`, `key_version`, `purpose`, and `not_registered_reason`).
/// Callers processing untrusted wire bytes MUST use [`parse_and_validate`].
pub fn validate_owner_admission_entry(value: &Value) -> Result<(), OwnerAdmissionEntryError> {
    validate_structure_and_extract(value).map(|_| ())
}

fn validate_structure_and_extract(
    value: &Value,
) -> Result<(OwnerAdmissionEntry, &serde_json::Map<String, Value>), OwnerAdmissionEntryError> {
    const ROOT: &[&str] = &[
        "schema_id",
        "schema_version",
        "message_type",
        "message_id",
        "owner_kind",
        "admission_ref",
        "sequence",
        "entry_digest",
        "coc_registration_state",
        "participant_intent_ref",
        "participant_position",
        "participant_entry_digest",
        "not_registered_reason",
        "effect_boundary",
        "terminal_state",
        "envelope",
    ];
    const REQUIRED: &[&str] = &[
        "schema_id",
        "schema_version",
        "message_type",
        "message_id",
        "owner_kind",
        "admission_ref",
        "sequence",
        "entry_digest",
        "coc_registration_state",
        "effect_boundary",
        "terminal_state",
        "envelope",
    ];
    let root = value
        .as_object()
        .ok_or(OwnerAdmissionEntryError::RootNotObject)?;
    for key in root.keys() {
        if !ROOT.contains(&key.as_str()) {
            return Err(OwnerAdmissionEntryError::UnknownField(key.clone()));
        }
    }
    for field in REQUIRED {
        required(root, field)?;
    }
    for (field, expected) in [
        ("schema_id", "bmcp.recovery-cutoff"),
        ("schema_version", "1.0.5"),
        ("message_type", "OWNER_ADMISSION_ENTRY"),
    ] {
        if string(required(root, field)?, field)? != expected {
            return Err(OwnerAdmissionEntryError::InvalidField(field));
        }
    }
    let message_id = reference(required(root, "message_id")?, "message_id")?.to_owned();
    let admission_ref = reference(required(root, "admission_ref")?, "admission_ref")?.to_owned();
    let owner_kind = one_of(
        required(root, "owner_kind")?,
        "owner_kind",
        &["I", "D", "C"],
    )?
    .to_owned();
    let sequence = counter(required(root, "sequence")?, "sequence")?;
    let entry_digest = digest(required(root, "entry_digest")?, "entry_digest")?.to_owned();
    let coc_registration_state = one_of(
        required(root, "coc_registration_state")?,
        "coc_registration_state",
        &["REGISTERED", "NOT_REGISTERED"],
    )?
    .to_owned();
    let effect_boundary = one_of(
        required(root, "effect_boundary")?,
        "effect_boundary",
        &[
            "LOCAL_ACCEPTANCE",
            "RECEIPT_ISSUE",
            "RECEIPT_CONSUME",
            "WORK_ADMISSION",
            "RESERVATION",
            "PROVIDER_ATTEMPT",
            "PUBLICATION",
            "RESTORE_REPLAY",
            "OTHER",
        ],
    )?
    .to_owned();
    let terminal_state = one_of(
        required(root, "terminal_state")?,
        "terminal_state",
        &[
            "PENDING",
            "TERMINAL_SUCCESS",
            "TERMINAL_ABORT",
            "NO_EFFECT_PROVEN",
            "UNKNOWN",
            "IN_DOUBT",
        ],
    )?
    .to_owned();

    let participant_intent_ref = match root.get("participant_intent_ref") {
        Some(v) => Some(reference(v, "participant_intent_ref")?.to_owned()),
        None => None,
    };
    let participant_position = match root.get("participant_position") {
        Some(v) => Some(reference(v, "participant_position")?.to_owned()),
        None => None,
    };
    let participant_entry_digest = match root.get("participant_entry_digest") {
        Some(v) => Some(digest(v, "participant_entry_digest")?.to_owned()),
        None => None,
    };
    let not_registered_reason = match root.get("not_registered_reason") {
        Some(v) => {
            let s = string(v, "not_registered_reason")?;
            if s.len() > MAX_NOT_REGISTERED_REASON_LEN {
                return Err(OwnerAdmissionEntryError::FieldTooLong {
                    field: "not_registered_reason",
                    len: s.len(),
                    max: MAX_NOT_REGISTERED_REASON_LEN,
                });
            }
            Some(s.to_owned())
        }
        None => None,
    };

    let registered = coc_registration_state == "REGISTERED";
    let participant = [
        "participant_intent_ref",
        "participant_position",
        "participant_entry_digest",
    ];
    if registered {
        if participant.iter().any(|field| !root.contains_key(*field))
            || root.contains_key("not_registered_reason")
        {
            return Err(OwnerAdmissionEntryError::RegistrationFieldsConflict);
        }
    } else if !root.contains_key("not_registered_reason")
        || participant.iter().any(|field| root.contains_key(*field))
    {
        return Err(OwnerAdmissionEntryError::RegistrationFieldsConflict);
    }

    let envelope = root["envelope"]
        .as_object()
        .ok_or(OwnerAdmissionEntryError::InvalidField("envelope"))?;
    const ENVELOPE: &[&str] = &[
        "issuer_ref",
        "subject_ref",
        "owner_authority_ref",
        "audience_ref",
        "purpose",
        "key_ref",
        "key_version",
        "algorithm_profile_ref",
        "canonicalization_profile_ref",
        "digest_profile_ref",
        "payload_digest",
        "signature_ref",
    ];
    for key in envelope.keys() {
        if !ENVELOPE.contains(&key.as_str()) {
            return Err(OwnerAdmissionEntryError::UnknownField(key.clone()));
        }
    }
    for field in ENVELOPE {
        required(envelope, field)?;
    }
    let issuer_ref = reference(required(envelope, "issuer_ref")?, "issuer_ref")?.to_owned();
    let subject_ref = reference(required(envelope, "subject_ref")?, "subject_ref")?.to_owned();
    let owner_authority_ref = reference(
        required(envelope, "owner_authority_ref")?,
        "owner_authority_ref",
    )?
    .to_owned();
    let audience_ref = reference(required(envelope, "audience_ref")?, "audience_ref")?.to_owned();
    let key_ref = reference(required(envelope, "key_ref")?, "key_ref")?.to_owned();
    let algorithm_profile_ref = reference(
        required(envelope, "algorithm_profile_ref")?,
        "algorithm_profile_ref",
    )?
    .to_owned();
    let canonicalization_profile_ref = reference(
        required(envelope, "canonicalization_profile_ref")?,
        "canonicalization_profile_ref",
    )?
    .to_owned();
    let digest_profile_ref = reference(
        required(envelope, "digest_profile_ref")?,
        "digest_profile_ref",
    )?
    .to_owned();
    let signature_ref =
        reference(required(envelope, "signature_ref")?, "signature_ref")?.to_owned();

    let purpose = string(required(envelope, "purpose")?, "purpose")?;
    if purpose.len() > MAX_PURPOSE_LEN {
        return Err(OwnerAdmissionEntryError::FieldTooLong {
            field: "purpose",
            len: purpose.len(),
            max: MAX_PURPOSE_LEN,
        });
    }
    let key_version = counter(required(envelope, "key_version")?, "key_version")?;
    let payload_digest =
        digest(required(envelope, "payload_digest")?, "payload_digest")?.to_owned();

    let entry = OwnerAdmissionEntry {
        schema_id: "bmcp.recovery-cutoff".to_owned(),
        schema_version: "1.0.5".to_owned(),
        message_type: "OWNER_ADMISSION_ENTRY".to_owned(),
        message_id,
        owner_kind,
        admission_ref,
        sequence,
        entry_digest,
        coc_registration_state,
        participant_intent_ref,
        participant_position,
        participant_entry_digest,
        not_registered_reason,
        effect_boundary,
        terminal_state,
        envelope: OwnerAdmissionEnvelope {
            issuer_ref,
            subject_ref,
            owner_authority_ref,
            audience_ref,
            purpose: purpose.to_owned(),
            key_ref,
            key_version,
            algorithm_profile_ref,
            canonicalization_profile_ref,
            digest_profile_ref,
            payload_digest,
            signature_ref,
        },
        canonical_payload_bytes: Vec::new(),
    };

    Ok((entry, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid() -> Value {
        let mut value = json!({
            "schema_id":"bmcp.recovery-cutoff", "schema_version":"1.0.5",
            "message_type":"OWNER_ADMISSION_ENTRY", "message_id":"message-1",
            "owner_kind":"D", "admission_ref":"admission-1", "sequence":"0",
            "entry_digest":"a".repeat(64), "coc_registration_state":"NOT_REGISTERED",
            "not_registered_reason":"not enrolled", "effect_boundary":"WORK_ADMISSION",
            "terminal_state":"PENDING",
            "envelope":{
                "issuer_ref":"issuer", "subject_ref":"subject", "owner_authority_ref":"owner",
                "audience_ref":"audience", "purpose":"admission", "key_ref":"key",
                "key_version":"1", "algorithm_profile_ref":"alg", "canonicalization_profile_ref":"canon",
                "digest_profile_ref":"digest", "payload_digest":"b".repeat(64), "signature_ref":"sig"
            }
        });
        let entry_digest = compute_entry_digest(value.as_object().unwrap()).unwrap();
        value["entry_digest"] = json!(entry_digest);
        let (_, payload_digest) = compute_payload_canonical(value.as_object().unwrap()).unwrap();
        value["envelope"]["payload_digest"] = json!(payload_digest);
        value
    }

    #[test]
    fn accepts_valid_not_registered_entry() {
        let raw = serde_json::to_vec(&valid()).unwrap();
        assert!(parse_and_validate(&raw).is_ok());
    }

    #[test]
    fn accepts_registered_entry_with_participant_binding() {
        let mut value = valid();
        value["coc_registration_state"] = json!("REGISTERED");
        value
            .as_object_mut()
            .unwrap()
            .remove("not_registered_reason");
        value["participant_intent_ref"] = json!("intent");
        value["participant_position"] = json!("position");
        value["participant_entry_digest"] = json!("c".repeat(64));
        let entry_digest = compute_entry_digest(value.as_object().unwrap()).unwrap();
        value["entry_digest"] = json!(entry_digest);
        let (_, payload_digest) = compute_payload_canonical(value.as_object().unwrap()).unwrap();
        value["envelope"]["payload_digest"] = json!(payload_digest);
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(parse_and_validate(&raw).is_ok());
    }

    #[test]
    fn rejects_unknown_root_field() {
        let mut value = valid();
        value["unexpected"] = json!(true);
        assert!(matches!(
            validate_owner_admission_entry(&value),
            Err(OwnerAdmissionEntryError::UnknownField(_))
        ));
    }

    #[test]
    fn rejects_missing_required_field() {
        let mut value = valid();
        value.as_object_mut().unwrap().remove("admission_ref");
        assert_eq!(
            validate_owner_admission_entry(&value),
            Err(OwnerAdmissionEntryError::MissingField("admission_ref"))
        );
    }

    #[test]
    fn rejects_noncanonical_sequence() {
        let mut value = valid();
        value["sequence"] = json!("01");
        assert_eq!(
            validate_owner_admission_entry(&value),
            Err(OwnerAdmissionEntryError::InvalidField("sequence"))
        );
    }

    #[test]
    fn rejects_conflicting_registration_fields() {
        let mut value = valid();
        value["coc_registration_state"] = json!("REGISTERED");
        value["participant_intent_ref"] = json!("intent");
        value["participant_position"] = json!("position");
        value["participant_entry_digest"] = json!("c".repeat(64));
        assert_eq!(
            validate_owner_admission_entry(&value),
            Err(OwnerAdmissionEntryError::RegistrationFieldsConflict)
        );
    }

    #[test]
    fn rejects_invalid_nested_payload_digest() {
        let mut value = valid();
        value["envelope"]["payload_digest"] = json!("not-a-digest");
        assert_eq!(
            validate_owner_admission_entry(&value),
            Err(OwnerAdmissionEntryError::InvalidField("payload_digest"))
        );
    }
}
