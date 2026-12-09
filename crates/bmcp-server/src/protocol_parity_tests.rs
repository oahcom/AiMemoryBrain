//! Cross-language parity: the Phase 2 protocol handlers must agree with the
//! Python reference validator on the same fixture bytes.
//!
//! These tests run inside the library's cfg(test) compilation unit so they can
//! exercise the test-only Phase 2 dispatch entry point. Production dispatch
//! continues to reject Phase 2 tools.

use std::path::Path;
use std::process::Command;

use crate::tool_catalog::dispatch_phase2_for_test;
use serde_json::Value;

const VALIDATE_TOOL: &str = "validate_applied_delivery_evidence";
const DIGEST_TOOL: &str = "digest_applied_delivery_evidence";

/// The digest of `valid.json`, pinned so a silent change to either
/// canonicalization shows up as a fixture mismatch rather than a green run.
const VALID_DIGEST: &str = "ba322195c7852a553fec298ab249b0ede8afd129eb21ff8fb6fa1c591287aa39";

const PYTHON_SCRIPT: &str = r#"
import json, sys
root, fixture = sys.argv[1], sys.argv[2]
sys.path.insert(0, root + "/08-bmcp-protocol/validators")
import applied_delivery_evidence_validator as v

raw = open(fixture, "rb").read()
record = {
    "issuer_authority_ref": "authority",
    "sequence_namespace_ref": "namespace",
    "record_ref": "record",
    "record_sequence": "2",
    "payload_digest": "c" * 64,
    "FinalRequestBoundaryRef": "boundary",
}
checks = v.AppliedDeliveryChecks(
    verify_profile_registration=lambda envelope: True,
    verify_key_status=lambda envelope: True,
    verify_signature=lambda envelope, p0: True,
    verify_protected_identity_binding=lambda envelope: True,
    verify_c_final_boundary=lambda envelope: True,
    verify_g_delivery_binding=lambda envelope: True,
    verify_capability_epoch=lambda envelope: True,
    commit_observation=lambda envelope, digest: v.DurableObservationDecision("NEW"),
    verify_current_i_replay_authorization=lambda envelope, ref: True,
    verify_current_d_forget_fence=lambda envelope, ref: True,
    resolve_c_submit_outcome=lambda ref: record,
    verify_c_submit_outcome_record=lambda resolved: True,
)
result = v.validate_applied_delivery_evidence(raw, v.SCHEMA, checks)
status = result["status"]
print(json.dumps({
    "valid": status.startswith("VALID"),
    "status": status,
    "digest": result.get("h_p0_digest"),
}, separators=(",", ":")))
"#;

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../..")
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

fn parse_json(body: &str) -> Value {
    serde_json::from_str(body)
        .unwrap_or_else(|error| panic!("response is not valid JSON ({error}): {body}"))
}

fn tool_payload(result_text: &str) -> Value {
    parse_json(result_text)
}

fn rust_validate_verdict(name: &str) -> (bool, Option<String>) {
    let result = dispatch_phase2_for_test(VALIDATE_TOOL, &read_fixture(name))
        .unwrap_or_else(|error| panic!("Phase 2 validate dispatch failed: {error}"));

    assert!(
        !result.is_error,
        "validate semantic outcomes must not be tool execution errors: {}",
        result.text
    );

    let payload = tool_payload(&result.text);
    let valid = payload["valid"]
        .as_bool()
        .expect("validate payload must contain a boolean `valid` field");
    let digest = payload["digest"].as_str().map(str::to_owned);

    if !valid {
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            "invalid validate result must describe the validation failure: {payload}"
        );
    }

    (valid, digest)
}

struct PythonVerdict {
    valid: bool,
    status: String,
    digest: Option<String>,
}

fn python_verdict(name: &str) -> Option<PythonVerdict> {
    let probe = Command::new("python3").arg("--version").output();
    if probe.is_err() {
        eprintln!("skipping Python comparison: python3 unavailable");
        return None;
    }

    let available = Command::new("python3")
        .args(["-c", "import jsonschema"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);

    if !available {
        eprintln!("skipping Python comparison: jsonschema unavailable");
        return None;
    }

    let path = fixture_path(name);
    assert!(
        Path::new(&path).exists(),
        "fixture is missing from the checkout: {path}"
    );

    let output = Command::new("python3")
        .arg("-c")
        .arg(PYTHON_SCRIPT)
        .arg(repo_root())
        .arg(&path)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn python3: {error}"));

    assert!(
        output.status.success(),
        "python reference validator failed on {name}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let result = parse_json(stdout.trim());
    eprintln!("python reference validator said: {result}");

    Some(PythonVerdict {
        valid: result["valid"]
            .as_bool()
            .expect("python validator output must contain boolean `valid`"),
        status: result["status"].as_str().unwrap_or_default().to_owned(),
        digest: result["digest"].as_str().map(str::to_owned),
    })
}

#[test]
fn valid_fixture_agrees_with_python_and_pins_digest() {
    let (valid, digest) = rust_validate_verdict("valid.json");
    assert!(valid, "the server must accept valid.json");
    assert_eq!(
        digest.as_deref(),
        Some(VALID_DIGEST),
        "server digest drifted from the pinned p0 digest"
    );

    let digest_result = dispatch_phase2_for_test(DIGEST_TOOL, &read_fixture("valid.json"))
        .unwrap_or_else(|error| panic!("Phase 2 digest dispatch failed: {error}"));

    assert!(
        !digest_result.is_error,
        "digest tool reported an execution error: {}",
        digest_result.text
    );

    let digest_payload = tool_payload(&digest_result.text);
    assert_eq!(
        digest_payload["digest"].as_str(),
        Some(VALID_DIGEST),
        "digest tool and validate tool disagree: {}",
        digest_result.text
    );

    let Some(python) = python_verdict("valid.json") else {
        return;
    };

    assert!(
        python.valid,
        "python reference validator rejected valid.json: {}",
        python.status
    );
    assert_eq!(
        python.digest.as_deref(),
        Some(VALID_DIGEST),
        "python and Rust disagree on the p0 digest (Python status {})",
        python.status
    );
}

#[test]
fn missing_field_fixture_is_rejected_by_both_sides() {
    let (valid, _) = rust_validate_verdict("invalid_missing_field.json");
    assert!(!valid, "the server must reject invalid_missing_field.json");

    let Some(python) = python_verdict("invalid_missing_field.json") else {
        return;
    };

    assert!(
        !python.valid,
        "python reference validator accepted a record missing `audience`: {}",
        python.status
    );
}

#[test]
fn duplicate_key_fixture_is_rejected_by_both_sides() {
    let (valid, _) = rust_validate_verdict("invalid_duplicate_key.json");
    assert!(!valid, "the server must reject invalid_duplicate_key.json");

    let Some(python) = python_verdict("invalid_duplicate_key.json") else {
        return;
    };

    assert!(
        !python.valid,
        "python reference validator accepted a duplicate `issuer_ref`: {}",
        python.status
    );
}

#[test]
fn invalid_fixtures_never_expose_a_digest() {
    for name in ["invalid_missing_field.json", "invalid_duplicate_key.json"] {
        let result = dispatch_phase2_for_test(VALIDATE_TOOL, &read_fixture(name))
            .unwrap_or_else(|error| panic!("Phase 2 validate dispatch failed: {error}"));

        assert!(
            !result.is_error,
            "semantic invalidity must not be reported as a tool execution error"
        );

        let payload = tool_payload(&result.text);
        assert_eq!(payload["valid"], false);
        assert!(
            payload.get("digest").is_none(),
            "a rejected record must not report a digest ({name}): {payload}"
        );
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            "a rejected record must include its validation error ({name}): {payload}"
        );
    }
}

#[test]
fn production_tools_call_still_rejects_phase2_tool() {
    let request = br#"{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"validate_applied_delivery_evidence","arguments":{"evidence":{}}}}"#;

    let body = match crate::handle_request_body(request) {
        crate::RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded, got {other:?}"),
    };

    let response = parse_json(&body);
    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result must contain text content");

    let payload = parse_json(text);
    assert_eq!(payload["error"], "UnavailableInPhase");
}

#[test]
fn unified_envelope_phase2_handler_accepts_valid_message() {
    let envelope: serde_json::Value = serde_json::from_str(include_str!(
        "../../../08-bmcp-protocol/tests/conformance/unified_1_2_17/fixtures/valid/coc_recovery_cutoff_batch.json"
    ))
    .expect("canonical valid fixture must parse");

    assert_eq!(envelope["message_type"], "COC_RECOVERY_CUTOFF_BATCH");

    let payload = serde_json::to_vec(&envelope).expect("envelope must serialize");

    let result =
        crate::tool_catalog::dispatch_phase2_for_test("validate_unified_1_2_17_envelope", &payload)
            .expect("valid envelope must be accepted by the Phase 2 handler");

    assert!(
        !result.is_error,
        "valid envelope must not produce a tool error: {}",
        result.text
    );

    let value: serde_json::Value =
        serde_json::from_str(&result.text).expect("handler result must be JSON");

    assert_eq!(value["valid"], true);
    assert_eq!(value["message_type"], "COC_RECOVERY_CUTOFF_BATCH");

    let total = value["conditionals_total"]
        .as_u64()
        .expect("conditionals_total must be an unsigned integer");
    let evaluated = value["conditionals_evaluated"]
        .as_u64()
        .expect("conditionals_evaluated must be an unsigned integer");

    assert_eq!(total, evaluated);
}

#[test]
fn unified_envelope_phase2_handler_rejects_unknown_message_type() {
    let payload = br#"{"message_type":"NOT_A_MESSAGE_TYPE"}"#;

    let result =
        crate::tool_catalog::dispatch_phase2_for_test("validate_unified_1_2_17_envelope", payload)
            .expect("validation failure is represented as a tool result");

    assert!(
        result.is_error,
        "unknown message type must be a tool error: {}",
        result.text
    );

    let value: serde_json::Value =
        serde_json::from_str(&result.text).expect("handler result must be JSON");

    assert_eq!(value["valid"], false);
    assert!(
        value["error"]
            .as_str()
            .is_some_and(|error| error.contains("unknown message_type")),
        "expected unknown message_type error: {value}"
    );
}

#[test]
fn unified_envelope_phase2_handler_rejects_missing_branch_required_field() {
    use bmcp_protocol::unified_1_2_17::specs::BRANCHES;

    let spec = BRANCHES
        .iter()
        .find(|spec| spec.message_type == "COC_RECOVERY_CUTOFF_BATCH")
        .expect("COC_RECOVERY_CUTOFF_BATCH branch must exist");

    let missing_field = spec
        .branch_required
        .first()
        .expect("branch must have a required field");

    // Use the canonical fixture so this test removes exactly one field from
    // a known-valid envelope rather than synthesizing a possibly invalid
    // baseline envelope.
    let mut envelope: serde_json::Value = serde_json::from_str(include_str!(
        "../../../08-bmcp-protocol/tests/conformance/unified_1_2_17/fixtures/valid/coc_recovery_cutoff_batch.json"
    ))
    .expect("canonical valid fixture must parse");

    envelope
        .as_object_mut()
        .expect("canonical envelope must be an object")
        .remove(*missing_field);

    let payload = serde_json::to_vec(&envelope).expect("envelope must serialize");

    let result =
        crate::tool_catalog::dispatch_phase2_for_test("validate_unified_1_2_17_envelope", &payload)
            .expect("validation failure is represented as a tool result");

    assert!(
        result.is_error,
        "missing required field must be a tool error: {}",
        result.text
    );

    let value: serde_json::Value =
        serde_json::from_str(&result.text).expect("handler result must be JSON");

    assert_eq!(value["valid"], false);
    assert!(
        value["error"]
            .as_str()
            .is_some_and(|error| error.contains(missing_field)),
        "expected missing-field error containing {missing_field}: {value}"
    );
}
