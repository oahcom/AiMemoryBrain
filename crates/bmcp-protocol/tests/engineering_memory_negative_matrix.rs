//! EngineeringMemory strict parsing and validation negative-case matrix.
//!
//! The cases in this file document both rejected inputs and intentionally
//! accepted inputs that expose potential validation gaps.
//!
//! // TODO(decision): `metadata` is a bare `serde_json::Value` with no
//! // shape or size constraints.
//! // TODO(decision): `DuplicateKey` payloads contain
//! // `"<key> at line L column C"` rather than a stable bare key name.
//! // TODO(decision): ``InvalidJson`` is a fallback variant; this file uses
//! // both the variant and a message fragment to distinguish missing fields,
//! // type errors, syntax errors, and trailing garbage. New cases must assert
//! // a message fragment as well.
//!
//! 已关闭的校验缺口不再以 accepted 用例 pin；相关输入现在由严格校验规则拒绝。
//!
//! 本文件的这些 case 是**现状证据**，断言的是当前实现的行为；实现变更时这些断言会失败，届时按新决策更新。

use bmcp_protocol::engineering_memory::{EngineeringMemory, EngineeringMemoryError};

const BASE: &str = r#"{
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "session_id": "session-001",
    "work_item_id": "work-001",
    "content": "engineering memory content",
    "embedding": null,
    "metadata": {},
    "created_at": "2026-12-01T00:00:00Z",
    "access_count": 0,
    "last_accessed": "2026-12-01T00:00:00Z"
}"#;

fn expect_err(case: &str, raw: &str) -> EngineeringMemoryError {
    match EngineeringMemory::parse_strict(raw.as_bytes()) {
        Ok(_) => panic!("case={case} expected error but parse succeeded; raw={raw}"),
        Err(error) => error,
    }
}

fn expect_invalid_json(case: &str, raw: &str, needle: &str) -> String {
    match expect_err(case, raw) {
        EngineeringMemoryError::InvalidJson(message) => {
            assert!(
                message.contains(needle),
                "case={case} expected InvalidJson containing {needle:?}, got {message:?}"
            );
            message
        }
        other => panic!("case={case} expected InvalidJson, got {other:?}"),
    }
}

fn expect_missing_field(case: &str, field: &str) {
    let raw = remove_field(field);
    expect_invalid_json(case, &raw, &format!("missing field `{field}`"));
}

fn expect_ok(case: &str, raw: &str) -> EngineeringMemory {
    match EngineeringMemory::parse_strict(raw.as_bytes()) {
        Ok(memory) => memory,
        Err(error) => panic!("case={case} expected success but got error: {error:?}; raw={raw}"),
    }
}

fn with_field(field: &str, json_literal: &str) -> String {
    let prefix = format!("\"{field}\":");
    let (before, after_prefix) = BASE
        .split_once(&prefix)
        .unwrap_or_else(|| panic!("test setup: missing field {field}"));

    let comma = after_prefix.find(',');
    let newline = after_prefix.find('\n');
    let end = match (comma, newline) {
        (Some(comma), Some(newline)) => comma.min(newline),
        (Some(comma), None) => comma,
        (None, Some(newline)) => newline,
        (None, None) => panic!("test setup: missing value terminator for {field}"),
    };

    format!("{before}{prefix}{json_literal}{}", &after_prefix[end..])
}

fn remove_field(field: &str) -> String {
    let prefix = format!("\"{field}\":");
    let start = BASE
        .find(&prefix)
        .unwrap_or_else(|| panic!("test setup: missing field {field}"));

    let value_start = start + prefix.len();
    let remainder = &BASE[value_start..];

    let comma = remainder.find(',');
    let newline = remainder.find('\n');
    let (end, is_last_field) = match (comma, newline) {
        (Some(comma), Some(newline)) if comma < newline => (value_start + comma + 1, false),
        (Some(_), Some(newline)) => (value_start + newline, true),
        (Some(comma), None) => (value_start + comma + 1, false),
        (None, Some(newline)) => (value_start + newline, true),
        (None, None) => panic!("test setup: missing value terminator for {field}"),
    };

    if is_last_field {
        let preceding_comma = BASE[..start]
            .rfind(',')
            .unwrap_or_else(|| panic!("test setup: no preceding comma for {field}"));
        format!("{}{}", &BASE[..preceding_comma], &BASE[end..])
    } else {
        format!("{}{}", &BASE[..start], &BASE[end..])
    }
}

fn replace_id(id: &str) -> String {
    with_field("id", &serde_json::to_string(id).expect("valid JSON string"))
}

// -----------------------------------------------------------------------------
// id
// -----------------------------------------------------------------------------

#[test]
fn id_too_short() {
    let err = expect_err("id_too_short", &replace_id("not-a-uuid"));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_too_short"
    );
}

#[test]
fn id_35_characters() {
    let id = "550e8400-e29b-41d4-a716-44665544000";
    assert_eq!(id.len(), 35, "case=id_35_characters");

    let err = expect_err("id_35_characters", &replace_id(id));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_35_characters"
    );
}

#[test]
fn id_37_characters() {
    let id = "550e8400-e29b-41d4-a716-4466554400000";
    assert_eq!(id.len(), 37, "case=id_37_characters");

    let err = expect_err("id_37_characters", &replace_id(id));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_37_characters"
    );
}

#[test]
fn id_with_braces() {
    let err = expect_err(
        "id_with_braces",
        &replace_id("{550e8400-e29b-41d4-a716-446655440000}"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_with_braces"
    );
}

#[test]
fn id_without_hyphens() {
    let err = expect_err(
        "id_without_hyphens",
        &replace_id("550e8400e29b41d4a716446655440000"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_without_hyphens"
    );
}

#[test]
fn id_wrong_hyphen_positions() {
    let err = expect_err(
        "id_wrong_hyphen_positions",
        &replace_id("550e8400e-29b-41d4-a716-446655440000"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_wrong_hyphen_positions"
    );
}

#[test]
fn id_non_hex_character() {
    let err = expect_err(
        "id_non_hex_character",
        &replace_id("550e8400-e29b-41d4-a716-44665544000g"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_non_hex_character"
    );
}

#[test]
fn id_uppercase_rejected() {
    // 缺口已关闭，由规范小写 UUID 规则强制。
    let err = expect_err(
        "id_uppercase_rejected",
        &replace_id("550E8400-E29B-41D4-A716-446655440000"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_uppercase_rejected"
    );
}

#[test]
fn id_nil_uuid_rejected() {
    // 缺口已关闭，由非 nil UUID 规则强制。
    let err = expect_err(
        "id_nil_uuid_rejected",
        &replace_id("00000000-0000-0000-0000-000000000000"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("id"),
        "case=id_nil_uuid_rejected"
    );
}

// -----------------------------------------------------------------------------
// session_id
// -----------------------------------------------------------------------------

#[test]
fn session_id_empty() {
    let err = expect_err("session_id_empty", &with_field("session_id", r#""""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("session_id"),
        "case=session_id_empty"
    );
}

#[test]
fn session_id_spaces() {
    let err = expect_err("session_id_spaces", &with_field("session_id", r#""   ""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("session_id"),
        "case=session_id_spaces"
    );
}

#[test]
fn session_id_whitespace_characters() {
    let err = expect_err(
        "session_id_whitespace_characters",
        &with_field("session_id", r#""\t \n""#),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("session_id"),
        "case=session_id_whitespace_characters"
    );
}

// -----------------------------------------------------------------------------
// work_item_id
// -----------------------------------------------------------------------------

#[test]
fn work_item_id_empty() {
    let err = expect_err("work_item_id_empty", &with_field("work_item_id", r#""""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("work_item_id"),
        "case=work_item_id_empty"
    );
}

#[test]
fn work_item_id_spaces() {
    let err = expect_err(
        "work_item_id_spaces",
        &with_field("work_item_id", r#""   ""#),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("work_item_id"),
        "case=work_item_id_spaces"
    );
}

#[test]
fn work_item_id_missing_accepted() {
    let raw = remove_field("work_item_id");
    let memory = expect_ok("work_item_id_missing_accepted", &raw);
    assert_eq!(
        memory.work_item_id, None,
        "case=work_item_id_missing_accepted"
    );
}

// -----------------------------------------------------------------------------
// content
// -----------------------------------------------------------------------------

#[test]
fn content_empty() {
    let err = expect_err("content_empty", &with_field("content", r#""""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("content"),
        "case=content_empty"
    );
}

#[test]
fn content_spaces() {
    let err = expect_err("content_spaces", &with_field("content", r#""   ""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("content"),
        "case=content_spaces"
    );
}

// -----------------------------------------------------------------------------
// created_at
// -----------------------------------------------------------------------------

#[test]
fn created_at_empty() {
    let err = expect_err("created_at_empty", &with_field("created_at", r#""""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("created_at"),
        "case=created_at_empty"
    );
}

#[test]
fn created_at_spaces() {
    let err = expect_err("created_at_spaces", &with_field("created_at", r#""   ""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("created_at"),
        "case=created_at_spaces"
    );
}

#[test]
fn created_at_invalid_date_rejected() {
    // 缺口已关闭，由严格 RFC3339 UTC 判定强制。
    let err = expect_err(
        "created_at_invalid_date_rejected",
        &with_field("created_at", r#""not-a-date""#),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("created_at"),
        "case=created_at_invalid_date_rejected"
    );
}

// -----------------------------------------------------------------------------
// last_accessed
// -----------------------------------------------------------------------------

#[test]
fn last_accessed_empty() {
    let err = expect_err("last_accessed_empty", &with_field("last_accessed", r#""""#));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("last_accessed"),
        "case=last_accessed_empty"
    );
}

#[test]
fn last_accessed_spaces() {
    let err = expect_err(
        "last_accessed_spaces",
        &with_field("last_accessed", r#""   ""#),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("last_accessed"),
        "case=last_accessed_spaces"
    );
}

#[test]
fn last_accessed_invalid_date_rejected() {
    // 缺口已关闭，由严格 RFC3339 UTC 判定强制。
    let err = expect_err(
        "last_accessed_invalid_date_rejected",
        &with_field("last_accessed", r#""not-a-date""#),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidField("last_accessed"),
        "case=last_accessed_invalid_date_rejected"
    );
}

// -----------------------------------------------------------------------------
// access_count
// -----------------------------------------------------------------------------

#[test]
fn access_count_negative_one() {
    let err = expect_err(
        "access_count_negative_one",
        &with_field("access_count", "-1"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidAccessCount,
        "case=access_count_negative_one"
    );
}

#[test]
fn access_count_i32_min() {
    let err = expect_err(
        "access_count_i32_min",
        &with_field("access_count", "-2147483648"),
    );
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidAccessCount,
        "case=access_count_i32_min"
    );
}

// -----------------------------------------------------------------------------
// embedding
// -----------------------------------------------------------------------------

#[test]
fn embedding_empty_array() {
    let err = expect_err("embedding_empty_array", &with_field("embedding", "[]"));
    assert_eq!(
        err,
        EngineeringMemoryError::InvalidEmbedding,
        "case=embedding_empty_array"
    );
}

#[test]
fn embedding_null_accepted() {
    let memory = expect_ok("embedding_null_accepted", BASE);
    assert_eq!(memory.embedding, None, "case=embedding_null_accepted");
}

#[test]
fn embedding_nan_in_raw_json() {
    let raw = with_field("embedding", "[NaN]");
    expect_invalid_json("embedding_nan_in_raw_json", &raw, "expected value");
}

#[test]
fn embedding_nan_in_struct() {
    let mut memory: EngineeringMemory =
        serde_json::from_str(BASE).expect("test setup: BASE must deserialize");
    memory.embedding = Some(vec![1.0, f32::NAN]);

    let result = memory.validate();
    assert_eq!(
        result,
        Err(EngineeringMemoryError::InvalidEmbedding),
        "case=embedding_nan_in_struct"
    );
}

#[test]
fn embedding_positive_infinity_in_struct() {
    let mut memory: EngineeringMemory =
        serde_json::from_str(BASE).expect("test setup: BASE must deserialize");
    memory.embedding = Some(vec![1.0, f32::INFINITY]);

    let result = memory.validate();
    assert_eq!(
        result,
        Err(EngineeringMemoryError::InvalidEmbedding),
        "case=embedding_positive_infinity_in_struct"
    );
}

#[test]
fn embedding_negative_infinity_in_struct() {
    let mut memory: EngineeringMemory =
        serde_json::from_str(BASE).expect("test setup: BASE must deserialize");
    memory.embedding = Some(vec![1.0, f32::NEG_INFINITY]);

    let result = memory.validate();
    assert_eq!(
        result,
        Err(EngineeringMemoryError::InvalidEmbedding),
        "case=embedding_negative_infinity_in_struct"
    );
}

// -----------------------------------------------------------------------------
// Unknown fields
// -----------------------------------------------------------------------------

#[test]
fn unknown_root_field() {
    let raw = format!("{},\"unexpected\":1}}", BASE.trim().trim_end_matches('}'));
    let err = expect_err("unknown_root_field", &raw);

    match err {
        EngineeringMemoryError::UnknownField(message) => {
            assert!(
                message.contains("unexpected"),
                "case=unknown_root_field expected unknown field name in message, got {message:?}"
            );
        }
        other => panic!("case=unknown_root_field expected UnknownField, got {other:?}"),
    }
}

#[test]
fn nested_unknown_metadata_key_accepted() {
    // metadata 是 serde_json::Value，内部未知键不受 EngineeringMemory 的 deny_unknown_fields 约束。
    let raw = with_field("metadata", r#"{"source":"test","nested":{"unexpected":1}}"#);
    let memory = expect_ok("nested_unknown_metadata_key_accepted", &raw);
    assert_eq!(
        memory.metadata["nested"]["unexpected"],
        serde_json::json!(1),
        "case=nested_unknown_metadata_key_accepted"
    );
}

// -----------------------------------------------------------------------------
// Duplicate keys
// -----------------------------------------------------------------------------

#[test]
fn duplicate_root_access_count() {
    let raw = BASE.replace(
        r#""access_count": 0"#,
        r#""access_count": 0, "access_count": 1"#,
    );
    let err = expect_err("duplicate_root_access_count", &raw);
    assert!(
        matches!(err, EngineeringMemoryError::DuplicateKey(ref key) if key.starts_with("access_count")),
        "case=duplicate_root_access_count got {err:?}"
    );
}

#[test]
fn duplicate_metadata_source() {
    let raw = with_field("metadata", r#"{"source":"first","source":"second"}"#);
    let err = expect_err("duplicate_metadata_source", &raw);
    assert!(
        matches!(err, EngineeringMemoryError::DuplicateKey(ref key) if key.starts_with("source")),
        "case=duplicate_metadata_source got {err:?}"
    );
}

// -----------------------------------------------------------------------------
// Missing required fields
// -----------------------------------------------------------------------------

#[test]
fn missing_id() {
    expect_missing_field("missing_id", "id");
}

#[test]
fn missing_session_id() {
    expect_missing_field("missing_session_id", "session_id");
}

#[test]
fn missing_content() {
    expect_missing_field("missing_content", "content");
}

#[test]
fn missing_metadata() {
    expect_missing_field("missing_metadata", "metadata");
}

#[test]
fn missing_created_at() {
    expect_missing_field("missing_created_at", "created_at");
}

#[test]
fn missing_access_count() {
    expect_missing_field("missing_access_count", "access_count");
}

#[test]
fn missing_last_accessed() {
    let raw = remove_field("last_accessed");
    assert!(
        raw.trim_end().ends_with('}'),
        "case=missing_last_accessed helper must preserve closing brace"
    );
    expect_invalid_json(
        "missing_last_accessed",
        &raw,
        "missing field `last_accessed`",
    );
}

// -----------------------------------------------------------------------------
// Missing optional fields
// -----------------------------------------------------------------------------

#[test]
fn missing_embedding_accepted() {
    let raw = remove_field("embedding");
    let memory = expect_ok("missing_embedding_accepted", &raw);
    assert_eq!(memory.embedding, None, "case=missing_embedding_accepted");
}

// -----------------------------------------------------------------------------
// Incorrect field types
// -----------------------------------------------------------------------------

#[test]
fn access_count_wrong_type() {
    let raw = with_field("access_count", r#""zero""#);
    expect_invalid_json("access_count_wrong_type", &raw, "expected i32");
}

#[test]
fn embedding_wrong_type() {
    let raw = with_field("embedding", r#""not-an-array""#);
    expect_invalid_json("embedding_wrong_type", &raw, "expected a sequence");
}

#[test]
fn metadata_number_accepted() {
    // metadata 是 Value，无形状约束。
    let memory = expect_ok("metadata_number_accepted", &with_field("metadata", "5"));
    assert_eq!(
        memory.metadata,
        serde_json::json!(5),
        "case=metadata_number_accepted"
    );
}

#[test]
fn session_id_wrong_type() {
    let raw = with_field("session_id", "5");
    expect_invalid_json("session_id_wrong_type", &raw, "expected a string");
}

// -----------------------------------------------------------------------------
// Trailing garbage
// -----------------------------------------------------------------------------

#[test]
fn trailing_json_object() {
    let raw = format!("{BASE}{{}}");
    expect_invalid_json("trailing_json_object", &raw, "trailing characters");
}

#[test]
fn trailing_character() {
    let raw = format!("{BASE}x");
    expect_invalid_json("trailing_character", &raw, "trailing characters");
}

// -----------------------------------------------------------------------------
// Empty and non-object inputs
// -----------------------------------------------------------------------------

#[test]
fn empty_input() {
    expect_invalid_json("empty_input", "", "EOF while parsing a value");
}

#[test]
fn array_input() {
    expect_invalid_json("array_input", "[]", "expected struct EngineeringMemory");
}

#[test]
fn null_input() {
    expect_invalid_json(
        "null_input",
        "null",
        "invalid type: null, expected struct EngineeringMemory",
    );
}
