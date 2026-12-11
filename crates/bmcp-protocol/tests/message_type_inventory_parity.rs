use bmcp_protocol::unified_1_2_17::specs::BRANCHES;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const UNCOVERED_BY_UNIFIED: &[&str] = &[
    "APPLIED_DELIVERY_EVIDENCE_RECORDED",
    "COC_PARTICIPANT_MANIFEST",
    "H_IDEMPOTENCY_RECEIPT",
    "I_JF10_TERMINAL_DECISION_OBSERVED",
    "OWNER_ADMISSION_ENTRY",
    "OWNER_ADMISSION_SNAPSHOT_ATTESTATION",
    "OWNER_GATE_RELEASE_ATTESTATION",
    "RECOVERY_CUTOFF_BATCH",
    "RECOVERY_JOIN_PROOF",
    "STORAGE_JF10_PARTICIPANT_RESOLVED",
    "Storage.PreparedParticipantReceipt",
    "Storage.StorageResolutionProof",
];

fn collect_string_values(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(object) => {
            if let Some(value) = object.get("const").and_then(Value::as_str) {
                out.insert(value.to_owned());
            }

            if let Some(values) = object.get("enum").and_then(Value::as_array) {
                for value in values {
                    if let Some(value) = value.as_str() {
                        out.insert(value.to_owned());
                    }
                }
            }

            for value in object.values() {
                collect_string_values(value, out);
            }
        }
        Value::Array(array) => {
            for value in array {
                collect_string_values(value, out);
            }
        }
        _ => {}
    }
}

fn collect_message_types(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Object(object) => {
            for (key, value) in object {
                if key == "message_type" {
                    collect_string_values(value, out);
                } else {
                    collect_message_types(value, out);
                }
            }
        }
        Value::Array(array) => {
            for value in array {
                collect_message_types(value, out);
            }
        }
        _ => {}
    }
}

fn collect_schema_files(directory: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("failed to read schema directory {directory:?}: {error}"));

    for entry in entries {
        let entry = entry.unwrap_or_else(|error| {
            panic!("failed to read schema directory entry in {directory:?}: {error}")
        });

        let path = entry.path();

        if path.is_dir() {
            collect_schema_files(&path, files);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            files.push(path);
        }
    }
}

#[test]
fn schema_message_type_inventory_matches_unified_1_2_17_coverage() {
    let schema_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../08-bmcp-protocol/schemas");

    let mut schema_files = Vec::new();
    collect_schema_files(&schema_directory, &mut schema_files);
    schema_files.sort();

    let mut types = BTreeSet::new();

    for path in &schema_files {
        let contents = fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("failed to read schema {path:?}: {error}"));

        let schema: Value = serde_json::from_str(&contents)
            .unwrap_or_else(|error| panic!("failed to parse schema {path:?}: {error}"));

        collect_message_types(&schema, &mut types);
    }

    assert_eq!(
        types.len(),
        23,
        "expected exactly 23 schema message types, found {}: {types:?}",
        types.len()
    );

    assert_eq!(
        BRANCHES.len(),
        11,
        "unified 1.2.17 must contain exactly 11 branches"
    );

    let unified_types: BTreeSet<String> = BRANCHES
        .iter()
        .map(|branch| branch.message_type.to_owned())
        .collect();

    let missing_from_schema: BTreeSet<String> = unified_types.difference(&types).cloned().collect();

    assert!(
        missing_from_schema.is_empty(),
        "unified 1.2.17 BRANCHES contain message types absent from the schema inventory: {missing_from_schema:?}"
    );

    let actual_uncovered: BTreeSet<String> = types.difference(&unified_types).cloned().collect();

    let expected_sorted: BTreeSet<String> = UNCOVERED_BY_UNIFIED
        .iter()
        .map(|message_type| (*message_type).to_owned())
        .collect();

    let schema_new_but_not_registered: BTreeSet<String> = actual_uncovered
        .difference(&expected_sorted)
        .cloned()
        .collect();

    let stale_whitelist: BTreeSet<String> = expected_sorted
        .difference(&actual_uncovered)
        .cloned()
        .collect();

    assert_eq!(
        actual_uncovered, expected_sorted,
        "schema message types not covered by unified 1.2.17 BRANCHES: {actual_uncovered:?}\n\
         schema 新增但 crates 未登记: {schema_new_but_not_registered:?}\n\
         白名单过期: {stale_whitelist:?}"
    );
}
