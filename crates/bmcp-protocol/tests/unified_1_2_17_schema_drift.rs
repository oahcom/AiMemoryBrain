use bmcp_protocol::unified_1_2_17::specs;
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const SOURCE_SCHEMA: &str =
    include_str!("../../../08-bmcp-protocol/schemas/bmcp.coc-jf10-unified-1.2.17.schema.json");
const RECOVERY_JOIN_SCHEMA: &str =
    include_str!("../../../08-bmcp-protocol/schemas/bmcp.recovery-join-1.0.2.schema.json");
const H_IDEMPOTENCY_RECEIPT_SCHEMA: &str =
    include_str!("../../../08-bmcp-protocol/schemas/bmcp.h-idempotency-receipt-1.0.0.schema.json");

#[test]
fn embedded_schema_matches_source_schema_and_sha256() {
    let embedded: Value =
        serde_json::from_str(specs::SCHEMA_JSON).expect("embedded schema must be valid JSON");
    let source: Value =
        serde_json::from_str(SOURCE_SCHEMA).expect("source schema must be valid JSON");

    assert_eq!(
        embedded, source,
        "generated SCHEMA_JSON is stale; rerun tools/gen_branch_specs.py"
    );

    let actual_sha = bmcp_protocol::jcs::sha256_hex(SOURCE_SCHEMA.as_bytes());
    assert_eq!(
        specs::SOURCE_SCHEMA_SHA256,
        actual_sha,
        "generated SOURCE_SCHEMA_SHA256 is stale; rerun tools/gen_branch_specs.py"
    );
}

#[test]
fn message_type_constant_matches_generated_branch_table() {
    let generated: Vec<&str> = specs::BRANCHES
        .iter()
        .map(|branch| branch.message_type)
        .collect();

    assert_eq!(
        generated.as_slice(),
        bmcp_protocol::UNIFIED_1_2_17_MESSAGE_TYPES,
        "UNIFIED_1_2_17_MESSAGE_TYPES must match the generated branch table"
    );
}

#[test]
fn recovery_join_1_0_2_fence_binding_schema_has_required_fields_and_stale_status() {
    let schema: Value = serde_json::from_str(RECOVERY_JOIN_SCHEMA)
        .expect("recovery-join 1.0.2 schema must be valid JSON");

    let proof = &schema["$defs"]["forgetFenceCurrentnessProof"];
    assert_eq!(
        proof["additionalProperties"],
        Value::Bool(false),
        "forgetFenceCurrentnessProof must be closed-world (additionalProperties: false)"
    );

    let required: Vec<&str> = proof["required"]
        .as_array()
        .expect("required must be array")
        .iter()
        .filter_map(Value::as_str)
        .collect();

    for field in [
        "fence_state_version",
        "issuer_authority_id",
        "issuer_key_id",
        "currentness_status",
        "forget_fence_generation",
        "forget_fence_generation_high_water",
    ] {
        assert!(
            required.contains(&field),
            "recovery-join 1.0.2 forgetFenceCurrentnessProof missing required field: {field}"
        );
    }

    let statuses: Vec<&str> = proof["properties"]["currentness_status"]["enum"]
        .as_array()
        .expect("currentness_status.enum must be array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        statuses.contains(&"STALE"),
        "STALE status must be preserved distinct from INVALID"
    );

    assert_eq!(
        schema["$defs"]["forgetFenceGeneration"]["pattern"].as_str(),
        Some("^(0|[1-9][0-9]*)$"),
        "forgetFenceGeneration must forbid leading zeros"
    );
}

#[test]
fn h_idempotency_receipt_schema_is_closed_and_matches_6_tuple_contract() {
    let schema: Value = serde_json::from_str(H_IDEMPOTENCY_RECEIPT_SCHEMA)
        .expect("h-idempotency-receipt schema must be valid JSON");

    assert_eq!(
        schema["additionalProperties"],
        Value::Bool(false),
        "h-idempotency-receipt schema must enforce additionalProperties: false"
    );

    let required: Vec<&str> = schema["required"]
        .as_array()
        .expect("required must be array")
        .iter()
        .filter_map(Value::as_str)
        .collect();

    for field in [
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
    ] {
        assert!(
            required.contains(&field),
            "h-idempotency-receipt schema missing required field: {field}"
        );
    }
}

#[test]
fn gen_branch_specs_check_mode_passes_with_zero_drift() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("tools/gen_branch_specs.py");
    let output = Command::new("python3")
        .arg("-X")
        .arg("utf8")
        .arg(&script)
        .arg("--check")
        .output()
        .expect("python3 must be available to run gen_branch_specs.py --check");

    assert!(
        output.status.success(),
        "gen_branch_specs.py --check failed (drift detected):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
