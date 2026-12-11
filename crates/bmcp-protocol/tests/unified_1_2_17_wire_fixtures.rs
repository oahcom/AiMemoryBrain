use std::fs;
use std::path::{Path, PathBuf};

use bmcp_protocol::unified_1_2_17::Unified1217Error;
use bmcp_protocol::{parse_dispatch, DispatchError, DispatchMessage, DispatchValidationState};

#[derive(Debug)]
enum ExpectedRejection {
    MissingMessageType,
    SchemaViolation {
        path: &'static str,
        keyword: &'static str,
    },
    MissingRequiredField {
        message_type: &'static str,
        field: &'static str,
    },
    ConstMismatch {
        field: &'static str,
        expected: &'static str,
        actual: &'static str,
    },
    EnumMismatch {
        field: &'static str,
        allowed: &'static [&'static str],
        actual: &'static str,
    },
}

const INVALID_FIXTURES: &[(&str, ExpectedRejection)] = &[
    (
        "invalid/neg_batch_missing_owner_snapshot_c.json",
        ExpectedRejection::SchemaViolation {
            path: "owner_snapshots.C",
            keyword: "required",
        },
    ),
    (
        "invalid/neg_created_at_not_a_string.json",
        ExpectedRejection::SchemaViolation {
            path: "created_at",
            keyword: "type",
        },
    ),
    (
        "invalid/neg_i_snapshot_legacy_inventory_alias.json",
        ExpectedRejection::SchemaViolation {
            path: "owner_snapshots.I.owner_specific_high_waters",
            keyword: "oneOf",
        },
    ),
    (
        "invalid/neg_missing_message_type.json",
        ExpectedRejection::MissingMessageType,
    ),
    (
        "invalid/neg_owner_authority_not_in_enum.json",
        ExpectedRejection::SchemaViolation {
            path: "owner_authority",
            keyword: "enum",
        },
    ),
    (
        "invalid/neg_payload_digest_uppercase_hex.json",
        ExpectedRejection::SchemaViolation {
            path: "payload_digest",
            keyword: "pattern",
        },
    ),
    (
        "invalid/neg_provider_handoff_accepted_without_receipt.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "C_PROVIDER_OUTCOME_RECORDED",
            field: "provider_receipt_ref",
        },
    ),
    (
        "invalid/neg_provider_handoff_without_origin_receipt.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "C_PROVIDER_OUTCOME_RECORDED",
            field: "origin_received_at",
        },
    ),
    (
        "invalid/neg_provider_null_coc_intent_without_absence_reason.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "C_PROVIDER_OUTCOME_RECORDED",
            field: "coc_absence_reason",
        },
    ),
    (
        "invalid/neg_reconciliation_members_not_array.json",
        ExpectedRejection::SchemaViolation {
            path: "manifest_members",
            keyword: "type",
        },
    ),
    (
        "invalid/neg_release_missing_high_waters_digest.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "OWNER_LOCAL_GATE_RELEASE",
            field: "owner_specific_high_waters_digest",
        },
    ),
    (
        "invalid/neg_release_missing_owner_snapshot_ref.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "OWNER_LOCAL_GATE_RELEASE",
            field: "owner_snapshot_ref",
        },
    ),
    (
        "invalid/neg_schema_id_not_bmcp_unified.json",
        ExpectedRejection::ConstMismatch {
            field: "schema_id",
            expected: "bmcp.coc-jf10-unified",
            actual: "\"bmcp.coc-jf10-unified/1.2.17\"",
        },
    ),
    (
        "invalid/neg_snapshot_closed_world_extra_property.json",
        ExpectedRejection::SchemaViolation {
            path: "owner_snapshots.I.owner_snapshot_ref",
            keyword: "additionalProperties",
        },
    ),
    (
        "invalid/neg_snapshot_negative_request_count.json",
        ExpectedRejection::SchemaViolation {
            path: "owner_snapshots.D.request_count",
            keyword: "minimum",
        },
    ),
    (
        "invalid/neg_storage_resolution_outcome_not_in_enum.json",
        ExpectedRejection::EnumMismatch {
            field: "storage_resolution_outcome",
            allowed: &["COMMITTED", "ROLLED_BACK", "UNKNOWN"],
            actual: "ABORTED",
        },
    ),
    (
        "invalid/neg_terminal_commit_without_receipt_consumption.json",
        ExpectedRejection::MissingRequiredField {
            message_type: "JF10_I_TERMINAL_DECISION_OBSERVED",
            field: "receipt_consumption_proof_ref",
        },
    ),
    (
        "invalid/neg_terminal_outcome_not_in_enum.json",
        ExpectedRejection::EnumMismatch {
            field: "i_terminal_outcome",
            allowed: &[
                "COMMIT_WON",
                "REVOCATION_WON",
                "INDETERMINATE_ABORTED",
                "UNKNOWN",
                "IN_DOUBT",
            ],
            actual: "COMMITTED",
        },
    ),
    (
        "invalid/neg_wire_schema_version_drift.json",
        ExpectedRejection::ConstMismatch {
            field: "schema_version",
            expected: "1.3.0",
            actual: "\"1.3.1\"",
        },
    ),
];

const VALID_FIXTURES: &[(&str, &str)] = &[
    (
        "valid/c_provider_outcome_recorded.json",
        "C_PROVIDER_OUTCOME_RECORDED",
    ),
    (
        "valid/coc_recovery_cutoff_batch.json",
        "COC_RECOVERY_CUTOFF_BATCH",
    ),
    (
        "valid/jf10_bridge_reconciliation_recorded.json",
        "JF10_BRIDGE_RECONCILIATION_RECORDED",
    ),
    (
        "valid/jf10_i_terminal_decision_observed.json",
        "JF10_I_TERMINAL_DECISION_OBSERVED",
    ),
    (
        "valid/jf10_prepare_intent_registered.json",
        "JF10_PREPARE_INTENT_REGISTERED",
    ),
    (
        "valid/jf10_prepared_participant_registered.json",
        "JF10_PREPARED_PARTICIPANT_REGISTERED",
    ),
    (
        "valid/jf10_storage_participant_resolved.json",
        "JF10_STORAGE_PARTICIPANT_RESOLVED",
    ),
    (
        "valid/owner_local_gate_release_i.json",
        "OWNER_LOCAL_GATE_RELEASE",
    ),
    (
        "valid/owner_local_pending_gate.json",
        "OWNER_LOCAL_PENDING_GATE",
    ),
    (
        "valid/participant_set_reconciliation.json",
        "PARTICIPANT_SET_RECONCILIATION",
    ),
    (
        "valid/recovery_epoch_completed.json",
        "RECOVERY_EPOCH_COMPLETED",
    ),
];

fn fixture_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../08-bmcp-protocol/tests/conformance/unified_1_2_17/fixtures")
        .join(relative_path)
}

fn read_fixture(relative_path: &str) -> Vec<u8> {
    let path = fixture_path(relative_path);
    fs::read(&path)
        .unwrap_or_else(|error| panic!("failed to read fixture {}: {error}", path.display()))
}

fn assert_rejection(filename: &str, expected: &ExpectedRejection, error: DispatchError) {
    match (expected, error) {
        (ExpectedRejection::MissingMessageType, DispatchError::MissingMessageType) => {}
        (
            ExpectedRejection::SchemaViolation {
                path: expected_path,
                keyword: expected_keyword,
            },
            DispatchError::InvalidUnified1217(Unified1217Error::SchemaViolation { path, keyword }),
        ) => {
            assert_eq!(path, *expected_path, "{filename}: rejection path differs");
            assert_eq!(
                keyword, *expected_keyword,
                "{filename}: rejection keyword differs"
            );
        }
        (
            ExpectedRejection::MissingRequiredField {
                message_type: expected_message_type,
                field: expected_field,
            },
            DispatchError::InvalidUnified1217(Unified1217Error::MissingRequiredField {
                message_type,
                field,
            }),
        ) => {
            assert_eq!(
                message_type, *expected_message_type,
                "{filename}: missing-field message_type differs"
            );
            assert_eq!(
                field, *expected_field,
                "{filename}: missing required field differs"
            );
        }
        (
            ExpectedRejection::ConstMismatch {
                field: expected_field,
                expected: expected_value,
                actual: expected_actual,
            },
            DispatchError::InvalidUnified1217(Unified1217Error::ConstMismatch {
                field,
                expected,
                actual,
            }),
        ) => {
            assert_eq!(field, *expected_field, "{filename}: const field differs");
            assert_eq!(
                expected, *expected_value,
                "{filename}: expected const value differs"
            );
            assert_eq!(
                actual, *expected_actual,
                "{filename}: actual const value differs"
            );
        }
        (
            ExpectedRejection::EnumMismatch {
                field: expected_field,
                allowed: expected_allowed,
                actual: expected_actual,
            },
            DispatchError::InvalidUnified1217(Unified1217Error::EnumMismatch {
                field,
                allowed,
                actual,
            }),
        ) => {
            assert_eq!(field, *expected_field, "{filename}: enum field differs");
            assert_eq!(
                allowed, *expected_allowed,
                "{filename}: allowed enum values differ"
            );
            assert_eq!(
                actual, *expected_actual,
                "{filename}: actual enum value differs"
            );
        }
        (expected, actual) => {
            panic!("{filename}: expected rejection {expected:?}, got {actual:?}");
        }
    }
}

#[test]
fn invalid_wire_fixtures_are_rejected_at_the_expected_point() {
    for (filename, expected) in INVALID_FIXTURES {
        let raw = read_fixture(filename);
        let error = match parse_dispatch(&raw) {
            Ok(message) => {
                panic!("{filename}: expected rejection, got accepted message {message:?}")
            }
            Err(error) => error,
        };

        assert_rejection(filename, expected, error);
    }
}

#[test]
fn valid_wire_fixtures_are_semantically_validated() {
    for (filename, expected_message_type) in VALID_FIXTURES {
        let raw = read_fixture(filename);
        let message = parse_dispatch(&raw)
            .unwrap_or_else(|error| panic!("{filename}: expected acceptance, got {error:?}"));

        assert!(
            matches!(&message, DispatchMessage::Unified1217Validated(_)),
            "{filename}: expected Unified1217Validated, got {message:?}"
        );

        assert_eq!(
            message.validation_state(),
            DispatchValidationState::SchemaValidatedUnverified,
            "{filename}: validation state differs"
        );

        assert_eq!(
            message.message_type(),
            *expected_message_type,
            "{filename}: message discriminator differs"
        );
    }
}
