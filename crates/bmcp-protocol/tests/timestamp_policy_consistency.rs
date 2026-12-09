#![recursion_limit = "512"]
//! 时间戳口径一致性：同一组输入在宽松入口（应用投递证据）与严格入口
//! （工程记忆）下的接受/拒绝结论必须被显式固定。
//!
//! 宽松入口走既有公开 API `bmcp_protocol::parse_and_validate`（内部复用
//! `validate::datetime`），严格入口走 `engineering_memory::parse_engineering_memory`。
//! 两者都不是为测试新增的公开面。

use bmcp_protocol::digest::p0_digest_of_value;
use bmcp_protocol::engineering_memory::{parse_engineering_memory, EngineeringMemoryError};
use bmcp_protocol::parse_and_validate;
use serde_json::{json, Value};

/// 与 `tests/p0_conformance.rs` 同字段集合的最小应用投递证据信封。
///
/// `payload_digest` 必须与 P0 摘要一致，否则入口在时间戳之前就报
/// `PayloadDigestMismatch`；摘要用既有公开 API 计算。
fn envelope(submission_observed_at: &str) -> Value {
    let mut value = json!({
        "schema_artifact_revision": "1.0.0",
        "message_type": "APPLIED_DELIVERY_EVIDENCE_RECORDED",
        "issuer_ref": "issuer",
        "sender_authority_ref": "authority",
        "sender_subject_ref": "subject",
        "audience": "audience",
        "message_id": "message",
        "message_nonce": "nonce",
        "signing_sequence_namespace_ref": "namespace",
        "signing_record_sequence": "1",
        "signature_profile_id": "profile",
        "key_id_ref": "key",
        "key_version": "1",
        "adapter_instance_ref": "adapter-instance",
        "runtime_session_ref": "runtime-session",
        "delivery_id": "delivery",
        "delivery_attempt_id": "attempt",
        "inference_request_id": "inference",
        "final_request_boundary_id": "boundary",
        "adapter_capability_epoch": "1",
        "evidence_kind": "APPLIED_CONTEXT_OBSERVED",
        "evidence_tier": "TIER_2",
        "adapter_ref": "adapter",
        "runtime_instance_ref": "runtime",
        "context_id": "context",
        "context_version": "v1",
        "materialized_context_version": "v1",
        "final_request_boundary_type": "final",
        "managed_region_id": "region",
        "managed_region_revision": "1",
        "managed_region_inventory_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "managed_region_coverage": "PARTIAL",
        "managed_region_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "digest_profile": "p0",
        "evidence_issuer_ref": "evidence-issuer",
        "evidence_schema_version": "1.0.0",
        "submission_observed_at": submission_observed_at,
        "correlation_ref": "correlation",
        "causation_ref": "causation",
        "audit_ref": "audit",
        "c_submit_outcome_ref": "submit",
        "c_outcome_record_ref": "record",
        "c_outcome_record_sequence": "2",
        "c_outcome_payload_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "payload_digest": "0000000000000000000000000000000000000000000000000000000000000000",
        "signature": "signature",
        "integrity_proof_ref": "proof"
    });

    value["payload_digest"] = json!(p0_digest_of_value(&value).expect("p0 digest"));
    value
}

/// 工程记忆 JSON，`last_accessed` 固定为合法 UTC，只有 `created_at` 变化。
fn memory_json(created_at: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "session_id": "session-1",
        "content": "timestamp policy consistency",
        "embedding": null,
        "metadata": {},
        "created_at": created_at,
        "access_count": 0,
        "last_accessed": "2024-01-01T00:00:00Z"
    }))
    .expect("encode engineering memory")
}

fn lenient_accepts(timestamp: &str) -> bool {
    let raw = serde_json::to_vec(&envelope(timestamp)).expect("encode envelope");
    parse_and_validate(&raw).is_ok()
}

fn strict_verdict(timestamp: &str) -> Result<(), EngineeringMemoryError> {
    parse_engineering_memory(&memory_json(timestamp)).map(|_| ())
}

fn assert_case<T: std::fmt::Debug + PartialEq>(actual: T, expected: T, label: &str) {
    assert_eq!(actual, expected, "{label}");
}

const UTC_Z: &str = "2024-01-01T00:00:00Z";
const OFFSET: &str = "2024-01-01T00:00:00+08:00";
const LOWERCASE: &str = "2024-01-01t00:00:00z";
const INVALID: &str = "not-a-date";

const STRICT_REJECTS_CREATED_AT: Result<(), EngineeringMemoryError> =
    Err(EngineeringMemoryError::InvalidField("created_at"));

#[test]
fn uppercase_z_is_accepted_by_both_entrypoints() {
    assert_case(
        lenient_accepts(UTC_Z),
        true,
        "[wide/z] uppercase T/Z must be accepted",
    );
    assert_case(
        strict_verdict(UTC_Z),
        Ok(()),
        "[strict/z] uppercase T/Z must be accepted",
    );
}

#[test]
fn offset_diverges_between_entrypoints() {
    // 本 PR 的核心：同一字符串，宽松入口接受、严格入口拒绝，差异被测试钉死。
    assert_case(
        lenient_accepts(OFFSET),
        true,
        "[wide/offset] +08:00 must be accepted",
    );
    assert_case(
        strict_verdict(OFFSET),
        STRICT_REJECTS_CREATED_AT,
        "[strict/offset] +08:00 must be rejected with InvalidField(created_at)",
    );
}

#[test]
fn lowercase_diverges_between_entrypoints() {
    assert_case(
        lenient_accepts(LOWERCASE),
        true,
        "[wide/lowercase] lowercase t/z must be accepted",
    );
    assert_case(
        strict_verdict(LOWERCASE),
        STRICT_REJECTS_CREATED_AT,
        "[strict/lowercase] lowercase t/z must be rejected with InvalidField(created_at)",
    );
}

#[test]
fn non_timestamp_is_rejected_by_both_entrypoints() {
    assert_case(
        lenient_accepts(INVALID),
        false,
        "[wide/invalid] non-timestamp must be rejected",
    );
    assert_case(
        strict_verdict(INVALID),
        STRICT_REJECTS_CREATED_AT,
        "[strict/invalid] non-timestamp must be rejected with InvalidField(created_at)",
    );
}
