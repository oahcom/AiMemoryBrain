use bmcp_protocol::engineering_memory::{
    engineering_memory_digest, parse_engineering_memory, EngineeringMemory,
};

const VALID: &str = r#"{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "session_id": "session-001",
  "work_item_id": "AID-2026-517",
  "content": "Implement MA-driven AIMB memory protocol",
  "embedding": [0.1, 0.2, 0.3],
  "metadata": {
    "source": "ai-memory-adapter",
    "kind": "engineering"
  },
  "created_at": "2026-12-01T00:00:00Z",
  "access_count": 0,
  "last_accessed": "2026-12-01T00:00:00Z"
}"#;

#[test]
fn parses_and_serializes_valid_memory() {
    let memory = parse_engineering_memory(VALID.as_bytes()).unwrap();

    assert_eq!(memory.session_id(), "session-001");
    assert_eq!(memory.work_item_id(), Some("AID-2026-517"));

    let encoded = serde_json::to_vec(&memory).unwrap();
    let decoded = parse_engineering_memory(&encoded).unwrap();

    assert_eq!(memory, decoded);
}

#[test]
fn accepts_legacy_entry_without_work_item_id() {
    let raw = r#"{
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "session_id": "legacy-session",
      "content": "legacy memory",
      "embedding": null,
      "metadata": {},
      "created_at": "2026-12-01T00:00:00Z",
      "access_count": 0,
      "last_accessed": "2026-12-01T00:00:00Z"
    }"#;

    let memory = parse_engineering_memory(raw.as_bytes()).unwrap();
    assert_eq!(memory.work_item_id(), None);
}

#[test]
fn rejects_unknown_root_field() {
    let raw = VALID.replace(
        "\"access_count\": 0",
        "\"access_count\": 0, \"unexpected\": true",
    );

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_missing_required_field() {
    let raw = VALID.replace("\"session_id\": \"session-001\",", "");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_wrong_field_type() {
    let raw = VALID.replace("\"access_count\": 0", "\"access_count\": \"zero\"");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_duplicate_root_keys() {
    let raw = VALID.replace(
        "\"access_count\": 0",
        "\"access_count\": 0, \"access_count\": 1",
    );

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_duplicate_nested_metadata_keys() {
    let raw = VALID.replace(
        "\"source\": \"ai-memory-adapter\",",
        "\"source\": \"first\", \"source\": \"second\",",
    );

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_invalid_uuid() {
    let raw = VALID.replace("550e8400-e29b-41d4-a716-446655440000", "not-a-valid-uuid");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_empty_content() {
    let raw = VALID.replace("\"Implement MA-driven AIMB memory protocol\"", "\"   \"");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_negative_access_count() {
    let raw = VALID.replace("\"access_count\": 0", "\"access_count\": -1");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn rejects_empty_embedding() {
    let raw = VALID.replace("\"embedding\": [0.1, 0.2, 0.3]", "\"embedding\": []");

    assert!(parse_engineering_memory(raw.as_bytes()).is_err());
}

#[test]
fn produces_stable_digest() {
    let first = parse_engineering_memory(VALID.as_bytes()).unwrap();
    let second = parse_engineering_memory(VALID.as_bytes()).unwrap();

    let first_digest = engineering_memory_digest(&first).unwrap();
    let second_digest = engineering_memory_digest(&second).unwrap();

    assert_eq!(first_digest, second_digest);
    assert_eq!(first_digest.len(), 64);
    assert!(first_digest.chars().all(|value| value.is_ascii_hexdigit()));
}

#[test]
fn content_change_changes_digest() {
    let first = parse_engineering_memory(VALID.as_bytes()).unwrap();

    let changed = VALID.replace(
        "Implement MA-driven AIMB memory protocol",
        "Changed engineering memory",
    );

    let second = parse_engineering_memory(changed.as_bytes()).unwrap();

    assert_ne!(
        engineering_memory_digest(&first).unwrap(),
        engineering_memory_digest(&second).unwrap()
    );
}

#[test]
fn metadata_change_changes_digest() {
    let first = parse_engineering_memory(VALID.as_bytes()).unwrap();

    let changed = VALID.replace("\"engineering\"", "\"decision\"");

    let second = parse_engineering_memory(changed.as_bytes()).unwrap();

    assert_ne!(
        engineering_memory_digest(&first).unwrap(),
        engineering_memory_digest(&second).unwrap()
    );
}

#[test]
fn digest_is_independent_of_metadata_input_key_order() {
    let first = parse_engineering_memory(VALID.as_bytes()).unwrap();

    let changed = VALID.replace(
        r#""source": "ai-memory-adapter",
    "kind": "engineering""#,
        r#""kind": "engineering",
    "source": "ai-memory-adapter""#,
    );

    let second = parse_engineering_memory(changed.as_bytes()).unwrap();

    assert_eq!(
        engineering_memory_digest(&first).unwrap(),
        engineering_memory_digest(&second).unwrap()
    );
}

#[test]
fn sealed_memory_validates_on_parse_and_rejects_negative_access_count() {
    let memory: EngineeringMemory = parse_engineering_memory(VALID.as_bytes()).unwrap();
    assert!(memory.validate().is_ok());
    let bad = VALID.replace("\"access_count\": 0", "\"access_count\": -1");
    assert!(parse_engineering_memory(bad.as_bytes()).is_err());
}
