// The fixture is a single 49-key `json!` literal, which exceeds the default
// `recursion_limit` of 128 macro expansions.
#![recursion_limit = "512"]

use serde_json::{json, Value};

const SCHEMA: &str = include_str!(
    "../../../08-bmcp-protocol/schemas/bmcp.applied-delivery-evidence-1.0.0.schema.json"
);

fn schema() -> Value {
    serde_json::from_str(SCHEMA).expect("embedded schema must be valid JSON")
}

fn matches_pattern(value: &str, pattern: &str) -> bool {
    match pattern {
        "^(0|[1-9][0-9]*)$" => {
            !value.is_empty()
                && (value == "0"
                    || (value.starts_with(|c: char| c.is_ascii_digit() && c != '0')
                        && value.bytes().all(|b| b.is_ascii_digit())))
        }
        "^[0-9a-f]{64}$" => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        _ => panic!("unsupported schema pattern: {pattern}"),
    }
}

fn is_date_time(value: &str) -> bool {
    // The fixture and schema use RFC 3339 date-time values.
    let bytes = value.as_bytes();

    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }

    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);

    if !digits(0..4)
        || !digits(5..7)
        || !digits(8..10)
        || !digits(11..13)
        || !digits(14..16)
        || !digits(17..19)
    {
        return false;
    }

    let suffix = &value[19..];
    suffix.starts_with('Z')
        || suffix.starts_with('+')
        || suffix.starts_with('-')
        || suffix.starts_with('.')
}

fn validate_property(value: &Value, rule: &Value, field: &str) -> Result<(), String> {
    if let Some(expected) = rule.get("const") {
        if value != expected {
            return Err(format!("{field}: expected const {expected}"));
        }
    }

    if let Some(allowed) = rule.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return Err(format!("{field}: value {value} is outside enum"));
        }
    }

    if rule.get("type").and_then(Value::as_str) == Some("string") {
        let string = value
            .as_str()
            .ok_or_else(|| format!("{field}: expected string"))?;

        if let Some(minimum) = rule.get("minLength").and_then(Value::as_u64) {
            if string.chars().count() < minimum as usize {
                return Err(format!("{field}: minLength {minimum}"));
            }
        }

        if let Some(pattern) = rule.get("pattern").and_then(Value::as_str) {
            if !matches_pattern(string, pattern) {
                return Err(format!("{field}: pattern mismatch ({pattern})"));
            }
        }

        if rule.get("format").and_then(Value::as_str) == Some("date-time") && !is_date_time(string)
        {
            return Err(format!("{field}: invalid date-time"));
        }
    }

    Ok(())
}

fn condition_matches(instance: &Value, condition: &Value) -> bool {
    let Some(properties) = condition.get("properties").and_then(Value::as_object) else {
        return false;
    };

    properties.iter().all(|(field, rule)| {
        let Some(actual) = instance.get(field) else {
            return false;
        };

        rule.get("const").is_none_or(|expected| actual == expected)
    })
}

fn validate(instance: &Value) -> Result<(), String> {
    let schema = schema();

    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .ok_or_else(|| "schema missing required".to_string())?;

    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| "schema missing properties".to_string())?;

    let object = instance
        .as_object()
        .ok_or_else(|| "instance must be an object".to_string())?;

    // additionalProperties: false (schema line 7).
    if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
        for field in object.keys() {
            if !properties.contains_key(field) {
                return Err(format!("additionalProperties: undeclared field `{field}`"));
            }
        }
    }

    // required (schema lines 253-300).
    for field in required {
        let field = field
            .as_str()
            .ok_or_else(|| "invalid required entry".to_string())?;

        if !object.contains_key(field) {
            return Err(format!("required: missing field `{field}`"));
        }
    }

    // properties: const, enum, pattern, minLength and format.
    for (field, value) in object {
        if let Some(rule) = properties.get(field) {
            validate_property(value, rule, field)?;
        }
    }

    // allOf: conditional constraints.
    if let Some(rules) = schema.get("allOf").and_then(Value::as_array) {
        for rule in rules {
            let Some(condition) = rule.get("if") else {
                continue;
            };

            if !condition_matches(instance, condition) {
                continue;
            }

            if let Some(then) = rule.get("then") {
                if let Some(then_properties) = then.get("properties").and_then(Value::as_object) {
                    for (field, property_rule) in then_properties {
                        if let Some(value) = instance.get(field) {
                            validate_property(value, property_rule, field)?;
                        }
                    }
                }

                if let Some(then_required) = then.get("required").and_then(Value::as_array) {
                    for field in then_required {
                        let field = field
                            .as_str()
                            .ok_or_else(|| "invalid conditional required entry".to_string())?;

                        if !object.contains_key(field) {
                            return Err(format!(
                                "allOf: conditional requirement missing `{field}`"
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn fixture() -> Value {
    json!({
        "schema_artifact_revision": "1.0.0",
        "message_type": "APPLIED_DELIVERY_EVIDENCE_RECORDED",
        "issuer_ref": "issuer:test",
        "sender_authority_ref": "authority:test",
        "sender_subject_ref": "subject:test",
        "audience": "test-audience",
        "message_id": "message-001",
        "message_nonce": "nonce-001",
        "signing_sequence_namespace_ref": "namespace:test",
        "signing_record_sequence": "1",
        "submission_monotonic_sequence": "1",
        "signature_profile_id": "profile:test",
        "key_id_ref": "key:test",
        "key_version": "1",
        "adapter_instance_ref": "adapter-instance:test",
        "runtime_session_ref": "runtime-session:test",
        "delivery_id": "delivery-001",
        "delivery_attempt_id": "attempt-001",
        "inference_request_id": "request-001",
        "final_request_boundary_id": "boundary-001",
        "adapter_capability_epoch": "1",
        "evidence_kind": "FINAL_REQUEST_SUBMITTED",
        "evidence_tier": "TIER_1",
        "adapter_ref": "adapter:test",
        "runtime_instance_ref": "runtime:test",
        "context_id": "context-001",
        "context_version": "1",
        "materialized_context_version": "1",
        "final_request_boundary_type": "FINAL_REQUEST",
        "managed_region_id": "region-001",
        "managed_region_revision": "1",
        "managed_region_inventory_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "managed_region_coverage": "COMPLETE",
        "managed_region_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "digest_profile": "SHA-256",
        "evidence_issuer_ref": "evidence-issuer:test",
        "evidence_schema_version": "1.0.0",
        "submission_observed_at": "2026-12-01T00:00:00Z",
        "correlation_ref": "correlation:test",
        "causation_ref": "causation:test",
        "audit_ref": "audit:test",
        "c_submit_outcome_ref": "submit-outcome:test",
        "c_outcome_record_ref": "outcome-record:test",
        "c_outcome_record_sequence": "1",
        "c_outcome_payload_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "payload_digest": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "signature": "signature:test",
        "integrity_proof_ref": "integrity-proof:test"
    })
}

#[test]
fn schema_has_expected_identity_and_required_surface() {
    let schema = schema();

    assert_eq!(
        schema["$id"],
        "https://schemas.aimba.dev/bmcp.applied-delivery-evidence-1.0.0.schema.json"
    );
    assert_eq!(schema["additionalProperties"], false);

    let required = schema["required"].as_array().expect("required array");

    assert_eq!(required.len(), 47);

    assert_eq!(
        schema["properties"]["schema_artifact_revision"]["const"],
        "1.0.0"
    );

    assert!(
        schema["properties"].get("schema_version").is_none(),
        "this schema must not declare schema_version"
    );
}

#[test]
fn valid_fixture_is_accepted() {
    let value = fixture();
    assert!(validate(&value).is_ok(), "{:?}", validate(&value));
}

#[test]
fn every_required_field_is_individually_enforced() {
    let schema = schema();
    let required = schema["required"].as_array().expect("required array");

    assert_eq!(required.len(), 47);

    for field in required {
        let field = field.as_str().expect("required field name");
        let mut value = fixture();

        value.as_object_mut().expect("fixture object").remove(field);

        let result = validate(&value);

        assert!(
            result.is_err(),
            "deleting required field `{field}` must fail"
        );

        let reason = result.unwrap_err();

        assert!(
            reason.contains(field),
            "deleting `{field}` must expose its name in the failure reason; got: {reason}"
        );
    }
}

#[test]
fn undeclared_properties_are_rejected() {
    let mut value = fixture();

    value
        .as_object_mut()
        .unwrap()
        .insert("undeclared_test_field".to_string(), json!("unexpected"));

    let result = validate(&value);

    assert!(
        result.is_err(),
        "additionalProperties:false must reject undeclared_test_field"
    );
    assert!(result.unwrap_err().contains("undeclared_test_field"));
}

#[test]
fn enums_accept_all_declared_values_and_reject_invalid_values() {
    let schema = schema();
    let cases = [
        (
            "evidence_kind",
            &[
                "FINAL_REQUEST_SUBMITTED",
                "APPLIED_CONTEXT_OBSERVED",
                "EXECUTION_STARTED",
                "RECONCILIATION_OBSERVED",
            ][..],
        ),
        ("evidence_tier", &["TIER_1", "TIER_2", "TIER_3"][..]),
        (
            "managed_region_coverage",
            &["COMPLETE", "PARTIAL", "BYPASSED", "UNKNOWN"][..],
        ),
    ];

    for (field, expected_values) in cases {
        let declared = schema["properties"][field]["enum"]
            .as_array()
            .expect("enum array");

        assert_eq!(
            declared.len(),
            expected_values.len(),
            "{field}: schema enum cardinality"
        );

        for expected in expected_values {
            assert!(
                declared.contains(&json!(expected)),
                "{field}: schema must declare {expected}"
            );

            let mut value = fixture();
            value[field] = json!(expected);

            if field == "evidence_kind" && *expected != "FINAL_REQUEST_SUBMITTED" {
                value
                    .as_object_mut()
                    .unwrap()
                    .remove("submission_monotonic_sequence");
            }

            // allOf rule 1 pins managed_region_coverage to COMPLETE when the tier
            // is TIER_1, so the other coverage values are only reachable from a
            // non-TIER_1 tier.
            if field == "managed_region_coverage" && *expected != "COMPLETE" {
                value["evidence_tier"] = json!("TIER_2");
            }
            assert!(
                validate(&value).is_ok(),
                "{field} must accept {expected}: {:?}",
                validate(&value)
            );
        }

        let mut invalid = fixture();
        invalid[field] = json!("INVALID_ENUM_VALUE");

        assert!(
            validate(&invalid).is_err(),
            "{field} must reject INVALID_ENUM_VALUE"
        );
    }
}

#[test]
fn constants_accept_declared_values_and_reject_alternatives() {
    let schema = schema();

    for (field, invalid) in [
        ("schema_artifact_revision", "9.9.9"),
        ("message_type", "INVALID_MESSAGE_TYPE"),
    ] {
        let expected = schema["properties"][field]["const"]
            .as_str()
            .expect("const string");

        let mut valid = fixture();
        valid[field] = json!(expected);

        assert!(
            validate(&valid).is_ok(),
            "{field} must accept its schema const"
        );

        let mut invalid_value = fixture();
        invalid_value[field] = json!(invalid);

        assert!(
            validate(&invalid_value).is_err(),
            "{field} must reject {invalid}"
        );
    }
}

#[test]
fn schema_artifact_revision_and_schema_version_are_independent_axes() {
    for revision in ["1.2.17", "1.3.0"] {
        let mut value = fixture();
        value["schema_artifact_revision"] = json!(revision);

        assert!(
            validate(&value).is_err(),
            "this schema must reject schema_artifact_revision={revision}"
        );
    }

    let mut value = fixture();
    value["schema_version"] = json!("1.3.0");

    let result = validate(&value);

    assert!(
        result.is_err(),
        "schema_version must be rejected as an additional property"
    );
    assert!(result.unwrap_err().contains("schema_version"));
}

#[test]
fn tier_one_requires_complete_managed_region_coverage() {
    let mut valid = fixture();
    valid["evidence_tier"] = json!("TIER_1");
    valid["managed_region_coverage"] = json!("COMPLETE");

    assert!(
        validate(&valid).is_ok(),
        "TIER_1 with COMPLETE coverage must pass"
    );

    for coverage in ["PARTIAL", "BYPASSED", "UNKNOWN"] {
        let mut invalid = fixture();
        invalid["evidence_tier"] = json!("TIER_1");
        invalid["managed_region_coverage"] = json!(coverage);

        assert!(
            validate(&invalid).is_err(),
            "TIER_1 with {coverage} coverage must fail"
        );
    }

    let mut other_tier = fixture();
    other_tier["evidence_tier"] = json!("TIER_2");
    other_tier["managed_region_coverage"] = json!("PARTIAL");

    assert!(
        validate(&other_tier).is_ok(),
        "TIER_2 with PARTIAL coverage must pass"
    );
}

#[test]
fn final_request_submitted_requires_monotonic_sequence() {
    let mut valid = fixture();
    valid["evidence_kind"] = json!("FINAL_REQUEST_SUBMITTED");
    valid["submission_monotonic_sequence"] = json!("1");

    assert!(
        validate(&valid).is_ok(),
        "FINAL_REQUEST_SUBMITTED with submission_monotonic_sequence must pass"
    );

    let mut invalid = fixture();
    invalid["evidence_kind"] = json!("FINAL_REQUEST_SUBMITTED");
    invalid
        .as_object_mut()
        .unwrap()
        .remove("submission_monotonic_sequence");

    let result = validate(&invalid);

    assert!(
        result.is_err(),
        "FINAL_REQUEST_SUBMITTED without submission_monotonic_sequence must fail"
    );
    assert!(result
        .unwrap_err()
        .contains("submission_monotonic_sequence"));

    let mut other_kind = fixture();
    other_kind["evidence_kind"] = json!("EXECUTION_STARTED");
    other_kind
        .as_object_mut()
        .unwrap()
        .remove("submission_monotonic_sequence");

    assert!(
        validate(&other_kind).is_ok(),
        "other evidence kinds do not trigger this conditional requirement"
    );
}
