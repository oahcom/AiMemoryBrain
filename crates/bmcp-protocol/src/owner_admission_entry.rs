//! Lines: 237 — schema-bound structural validation for OWNER_ADMISSION_ENTRY 1.0.5.
use serde_json::Value;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerAdmissionEntryError {
    RootNotObject,
    MissingField(&'static str),
    UnknownField(String),
    InvalidField(&'static str),
    RegistrationFieldsConflict,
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

fn reference(value: &Value, field: &'static str) -> Result<(), OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s.len() > 512
        || !s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    Ok(())
}

fn counter(value: &Value, field: &'static str) -> Result<(), OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s != "0" && (s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit())) {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    Ok(())
}

fn digest(value: &Value, field: &'static str) -> Result<(), OwnerAdmissionEntryError> {
    let s = string(value, field)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(OwnerAdmissionEntryError::InvalidField(field));
    }
    Ok(())
}

fn one_of(
    value: &Value,
    field: &'static str,
    choices: &[&str],
) -> Result<(), OwnerAdmissionEntryError> {
    if choices.contains(&string(value, field)?) {
        Ok(())
    } else {
        Err(OwnerAdmissionEntryError::InvalidField(field))
    }
}

/// Validate the structural constraints in `$defs.admissionEntry`.
/// This does not verify signatures, authority, ledger inclusion, or cross-message joins.
pub fn validate_owner_admission_entry(value: &Value) -> Result<(), OwnerAdmissionEntryError> {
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
    for field in ["message_id", "admission_ref"] {
        reference(required(root, field)?, field)?;
    }
    one_of(
        required(root, "owner_kind")?,
        "owner_kind",
        &["I", "D", "C"],
    )?;
    counter(required(root, "sequence")?, "sequence")?;
    digest(required(root, "entry_digest")?, "entry_digest")?;
    one_of(
        required(root, "coc_registration_state")?,
        "coc_registration_state",
        &["REGISTERED", "NOT_REGISTERED"],
    )?;
    one_of(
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
    )?;
    one_of(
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
    )?;
    for field in ["participant_intent_ref", "participant_position"] {
        if let Some(value) = root.get(field) {
            reference(value, field)?;
        }
    }
    if let Some(value) = root.get("participant_entry_digest") {
        digest(value, "participant_entry_digest")?;
    }
    if let Some(value) = root.get("not_registered_reason") {
        string(value, "not_registered_reason")?;
    }

    let registered = root["coc_registration_state"] == "REGISTERED";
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
    for field in [
        "issuer_ref",
        "subject_ref",
        "owner_authority_ref",
        "audience_ref",
        "key_ref",
        "algorithm_profile_ref",
        "canonicalization_profile_ref",
        "digest_profile_ref",
        "signature_ref",
    ] {
        reference(required(envelope, field)?, field)?;
    }
    string(required(envelope, "purpose")?, "purpose")?;
    counter(required(envelope, "key_version")?, "key_version")?;
    digest(required(envelope, "payload_digest")?, "payload_digest")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid() -> Value {
        json!({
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
        })
    }

    #[test]
    fn accepts_valid_not_registered_entry() {
        assert!(validate_owner_admission_entry(&valid()).is_ok());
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
        assert!(validate_owner_admission_entry(&value).is_ok());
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
