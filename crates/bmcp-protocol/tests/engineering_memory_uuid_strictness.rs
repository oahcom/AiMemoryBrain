// TODO(decision): metadata 形状未约束

use bmcp_protocol::engineering_memory::{parse_engineering_memory, EngineeringMemoryError};

const VALID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn parse_entry(
    id: &str,
    metadata: &str,
) -> Result<bmcp_protocol::engineering_memory::EngineeringMemory, EngineeringMemoryError> {
    let raw = format!(
        r#"{{
            "id": "{id}",
            "session_id": "session-001",
            "work_item_id": null,
            "content": "...",
            "embedding": null,
            "metadata": {metadata},
            "created_at": "2026-12-01T00:00:00Z",
            "access_count": 0,
            "last_accessed": "2026-12-01T00:00:00Z"
        }}"#
    );

    parse_engineering_memory(raw.as_bytes())
}

#[test]
fn rejects_nil_uuid() {
    let err = parse_entry("00000000-0000-0000-0000-000000000000", "{}").unwrap_err();

    assert_eq!(err, EngineeringMemoryError::InvalidField("id"));
}

#[test]
fn rejects_uppercase_uuid() {
    let err = parse_entry("550E8400-E29B-41D4-A716-446655440000", "{}").unwrap_err();

    assert_eq!(err, EngineeringMemoryError::InvalidField("id"));
}

#[test]
fn accepts_valid_lowercase_v4_uuid() {
    assert!(parse_entry(VALID, "{}").is_ok());
}

#[test]
fn rejects_uuid_with_35_characters() {
    let id = VALID.replace("550e8400", "550e840");

    assert_eq!(id.len(), 35);
    assert!(parse_entry(&id, "{}").is_err());
}

#[test]
fn rejects_uuid_with_37_characters() {
    let id = VALID.replace("550e8400", "550e84000");

    assert_eq!(id.len(), 37);
    assert!(parse_entry(&id, "{}").is_err());
}

#[test]
fn rejects_uuid_with_missing_hyphen() {
    // 用十六进制字符替换一个连字符，保持总长度为 36。
    let id = VALID.replacen('-', "0", 1);

    assert_eq!(id.len(), 36);
    assert!(parse_entry(&id, "{}").is_err());
}

#[test]
fn rejects_uuid_with_misplaced_hyphen() {
    let id = VALID.replacen("550e8400-", "550e840-0", 1);

    assert_eq!(id.len(), 36);
    assert!(parse_entry(&id, "{}").is_err());
}

#[test]
fn accepts_array_metadata_as_current_behavior() {
    assert!(parse_entry(VALID, "[]").is_ok());
}

#[test]
fn accepts_string_metadata_as_current_behavior() {
    assert!(parse_entry(VALID, r#""s""#).is_ok());
}

#[test]
fn accepts_number_metadata_as_current_behavior() {
    assert!(parse_entry(VALID, "1").is_ok());
}
