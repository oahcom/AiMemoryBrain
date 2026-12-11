use bmcp_protocol::unified_1_2_17::{validate_unified_1_2_17_envelope_report, Unified1217Error};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

fn fixture_root() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../08-bmcp-protocol/tests/conformance/unified_1_2_17/fixtures"
    ))
}

fn read_json(path: &Path) -> Value {
    let contents = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));

    serde_json::from_str(&contents)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

fn read_fixture(directory: &str, name: &str) -> Value {
    read_json(&fixture_root().join(directory).join(name))
}

fn assert_schema_violation(fixture: &str, expected_path: &str, expected_keyword: &'static str) {
    let value = read_fixture("invalid", fixture);

    let error = match validate_unified_1_2_17_envelope_report(&value) {
        Err(error) => error,
        Ok(report) => panic!(
            "fixture {fixture} was unexpectedly accepted as {}",
            report.spec.message_type
        ),
    };

    match &error {
        Unified1217Error::SchemaViolation { path, keyword } => {
            assert_eq!(
                path, expected_path,
                "unexpected validation path; actual error: {error}"
            );
            assert_eq!(
                keyword, &expected_keyword,
                "unexpected validation keyword; actual error: {error}"
            );
        }
        other => {
            panic!("fixture {fixture} produced an unexpected error: {other}; display: {error}")
        }
    }
}

#[test]
fn missing_owner_snapshot_c_is_rejected() {
    assert_schema_violation(
        "neg_batch_missing_owner_snapshot_c.json",
        "owner_snapshots.C",
        "required",
    );
}

#[test]
fn owner_snapshot_closed_world_extra_property_is_rejected() {
    assert_schema_violation(
        "neg_snapshot_closed_world_extra_property.json",
        "owner_snapshots.I.owner_snapshot_ref",
        "additionalProperties",
    );
}

#[test]
fn negative_owner_snapshot_request_count_is_rejected() {
    assert_schema_violation(
        "neg_snapshot_negative_request_count.json",
        "owner_snapshots.D.request_count",
        "minimum",
    );
}

#[test]
fn fixtures_report() {
    let root = fixture_root();
    let expected = read_json(&root.join("expected.json"));

    let valid_expected = expected["valid"]
        .as_object()
        .expect("expected.json valid must be an object");

    let invalid_expected = expected["invalid"]
        .as_object()
        .expect("expected.json invalid must be an object");

    let mut valid_ok = 0usize;
    let mut valid_bad = Vec::new();

    let valid_dir = root.join("valid");
    let mut valid_files: Vec<_> = fs::read_dir(&valid_dir)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", valid_dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("failed to read valid fixture entry: {error}"))
                .path()
        })
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();

    valid_files.sort();

    for path in valid_files {
        let name = path
            .file_name()
            .expect("valid fixture must have a filename")
            .to_string_lossy()
            .into_owned();

        let value = read_json(&path);

        let expected_type = valid_expected
            .get(&name)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("valid fixture {name} is missing from expected.json"));

        match validate_unified_1_2_17_envelope_report(&value) {
            Ok(report) if report.spec.message_type == expected_type => {
                valid_ok += 1;
            }
            Ok(report) => {
                valid_bad.push(format!(
                    "{name}: expected message_type {expected_type}, got {}",
                    report.spec.message_type
                ));
            }
            Err(error) => {
                valid_bad.push(format!("{name}: {error}"));
            }
        }
    }

    let invalid_dir = root.join("invalid");
    let mut invalid_files: Vec<_> = fs::read_dir(&invalid_dir)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", invalid_dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("failed to read invalid fixture entry: {error}"))
                .path()
        })
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();

    invalid_files.sort();

    let mut rejected = 0usize;
    let mut accepted = BTreeSet::new();
    let mut mismatches = 0usize;

    for path in invalid_files {
        let name = path
            .file_name()
            .expect("invalid fixture must have a filename")
            .to_string_lossy()
            .into_owned();

        let value = read_json(&path);

        let contract = invalid_expected
            .get(&name)
            .unwrap_or_else(|| panic!("invalid fixture {name} is missing from expected.json"));

        match validate_unified_1_2_17_envelope_report(&value) {
            Ok(_) => {
                accepted.insert(name);
            }
            Err(error) => {
                rejected += 1;

                if let Some(message_contains) =
                    contract.get("message_contains").and_then(Value::as_str)
                {
                    let message_contains = message_contains.trim_matches('\'');

                    let keyword = contract
                        .get("keyword")
                        .and_then(Value::as_str)
                        .unwrap_or("");

                    let pointer_last = contract
                        .get("pointer")
                        .and_then(Value::as_array)
                        .and_then(|pointer| pointer.last())
                        .and_then(Value::as_str)
                        .unwrap_or("");

                    let display = error.to_string();

                    let contains_expected = display.contains(message_contains);
                    let contains_keyword = !keyword.is_empty() && display.contains(keyword);
                    let contains_pointer_field =
                        !pointer_last.is_empty() && display.contains(pointer_last);

                    if !contains_expected && !contains_keyword && !contains_pointer_field {
                        mismatches += 1;
                    }
                }
            }
        }
    }

    println!("VALID ok={valid_ok} bad={valid_bad:?}");
    println!("INVALID rejected={rejected} accepted={accepted:?}");
    println!("CONTAINS mismatches={mismatches}");

    assert_eq!(
        valid_ok, 11,
        "all 11 valid fixtures must be accepted; bad={valid_bad:?}"
    );

    assert!(
        valid_bad.is_empty(),
        "valid fixtures must not be rejected: {valid_bad:?}"
    );

    assert_eq!(rejected, 19, "all 19 invalid fixtures must be rejected");

    // The G4 legacy inventory alias is also closed on current main;
    // no exemption is necessary.
    assert!(
        accepted.is_empty(),
        "all invalid fixtures must be rejected; accepted={accepted:?}"
    );

    assert_eq!(
        mismatches, 0,
        "rejected fixtures must match their expected keyword or pointer field"
    );
}
