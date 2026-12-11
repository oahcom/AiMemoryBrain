use bmcp_protocol::engineering_memory::{EngineeringMemory, EngineeringMemoryError};

fn memory_with_timestamps(created_at: &str, last_accessed: &str) -> EngineeringMemory {
    EngineeringMemory {
        id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
        session_id: "test-session".to_string(),
        work_item_id: None,
        content: "RFC3339 validation test".to_string(),
        embedding: None,
        metadata: serde_json::Value::Null,
        created_at: created_at.to_string(),
        access_count: 0,
        last_accessed: last_accessed.to_string(),
    }
}

fn assert_timestamp_case(case: &str, value: &str, expected_ok: bool) {
    let memory = memory_with_timestamps(value, value);
    let result = memory.validate();

    assert_eq!(
        result.is_ok(),
        expected_ok,
        "case={case} input={value:?} result={result:?}"
    );
}

#[test]
fn accepts_valid_rfc3339_utc_timestamps() {
    assert_timestamp_case("valid_midnight", "2026-12-01T00:00:00Z", true);

    assert_timestamp_case("valid_end_of_day", "2026-12-01T23:59:59Z", true);

    assert_timestamp_case("valid_milliseconds", "2026-12-01T12:34:56.789Z", true);

    assert_timestamp_case("valid_nanoseconds", "2026-12-01T12:34:56.123456789Z", true);

    assert_timestamp_case("valid_leap_second", "2026-12-01T23:59:60Z", true);

    assert_timestamp_case("valid_leap_year", "2024-02-29T00:00:00Z", true);
}

#[test]
fn rejects_invalid_rfc3339_utc_timestamps() {
    assert_timestamp_case("invalid_text", "not-a-date", false);

    assert_timestamp_case("missing_time", "2026-12-01", false);

    assert_timestamp_case("missing_timezone", "2026-12-01T12:34:56", false);

    assert_timestamp_case(
        "offset_timezone_not_allowed",
        "2026-12-01T12:34:56+08:00",
        false,
    );

    assert_timestamp_case("month_out_of_range", "2026-13-01T00:00:00Z", false);

    assert_timestamp_case("day_out_of_range", "2026-12-32T00:00:00Z", false);

    assert_timestamp_case("hour_out_of_range", "2026-12-01T24:00:00Z", false);

    assert_timestamp_case("minute_out_of_range", "2026-12-01T12:60:00Z", false);

    assert_timestamp_case("second_out_of_range", "2026-12-01T12:34:61Z", false);

    assert_timestamp_case("month_not_two_digits", "2026-1-01T00:00:00Z", false);

    assert_timestamp_case("lowercase_t_z", "2026-12-01t12:34:56z", false);

    assert_timestamp_case("empty_fraction", "2026-12-01T12:34:56.Z", false);

    assert_timestamp_case(
        "fraction_too_long",
        "2026-12-01T12:34:56.1234567890Z",
        false,
    );

    assert_timestamp_case("invalid_non_leap_year", "2023-02-29T00:00:00Z", false);

    assert_timestamp_case("invalid_february_day", "2023-02-30T00:00:00Z", false);

    assert_timestamp_case("trailing_characters", "2026-12-01T12:34:56Zextra", false);
}

#[test]
fn rejects_invalid_created_at_with_exact_field_name() {
    let memory = memory_with_timestamps("not-a-date", "2026-12-01T00:00:00Z");

    let result = memory.validate();

    assert_eq!(
        result,
        Err(EngineeringMemoryError::InvalidField("created_at")),
        "case=invalid_created_at input={:?} result={result:?}",
        memory.created_at,
    );
}

#[test]
fn rejects_invalid_last_accessed_with_exact_field_name() {
    let memory = memory_with_timestamps("2026-12-01T00:00:00Z", "not-a-date");

    let result = memory.validate();

    assert_eq!(
        result,
        Err(EngineeringMemoryError::InvalidField("last_accessed")),
        "case=invalid_last_accessed input={:?} result={result:?}",
        memory.last_accessed,
    );
}
