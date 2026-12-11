use bmcp_protocol::strict_json::{parse_strict, StrictJsonError};

fn assert_invalid(input: &str) {
    assert_eq!(
        parse_strict(input.as_bytes()),
        Err(StrictJsonError::InvalidNumber),
        "expected InvalidNumber for input: {input}"
    );
}

fn assert_roundtrip(input: &str) {
    let value = parse_strict(input.as_bytes())
        .unwrap_or_else(|error| panic!("expected Ok for input {input}: {error:?}"));

    let output = serde_json::to_string(&value)
        .unwrap_or_else(|error| panic!("serialization failed for input {input}: {error}"));

    assert_eq!(
        output.as_bytes(),
        input.as_bytes(),
        "round-trip mismatch for input: {input}"
    );
}

#[test]
fn rejects_integers_outside_supported_ranges() {
    assert_invalid(r#"{"n":1234567890123456789012345678901234567890}"#);

    assert_invalid(r#"{"n":-1234567890123456789012345678901234567890}"#);

    assert_invalid(r#"{"n":18446744073709551616}"#);

    assert_invalid(r#"{"n":-9223372036854775809}"#);
}

#[test]
fn accepts_signed_and_unsigned_integer_boundaries() {
    assert_roundtrip(r#"{"n":9223372036854775807}"#);

    assert_roundtrip(r#"{"n":-9223372036854775808}"#);

    assert_roundtrip(r#"{"n":18446744073709551615}"#);

    assert_roundtrip(r#"{"n":9223372036854775808}"#);
}

#[test]
fn preserves_existing_fraction_and_exponent_behavior() {
    assert_roundtrip(r#"{"n":0.1}"#);

    assert_roundtrip(r#"{"n":1.0}"#);

    let value = parse_strict(br#"{"n":1e10}"#).expect("1e10 must remain valid");

    assert_eq!(
        serde_json::to_string(&value).unwrap(),
        r#"{"n":10000000000.0}"#
    );

    let value = parse_strict(br#"{"n":1E5}"#).expect("1E5 must remain valid");

    assert_eq!(serde_json::to_string(&value).unwrap(), r#"{"n":100000.0}"#);

    assert_roundtrip(r#"{"n":-0.0}"#);
}

#[test]
fn preserves_negative_zero_integer_behavior() {
    let value = parse_strict(br#"{"n":-0}"#).expect("-0 must remain valid");

    assert_eq!(serde_json::to_string(&value).unwrap(), r#"{"n":-0.0}"#);

    let number = value
        .get("n")
        .and_then(serde_json::Value::as_f64)
        .expect("-0 must remain represented as a floating-point number");

    assert_eq!(
        number.to_bits(),
        (-0.0_f64).to_bits(),
        "-0 must preserve its negative sign bit"
    );
}

#[test]
fn rejects_oversized_integers_in_array_context() {
    assert_invalid(r#"[1234567890123456789012345678901234567890]"#);
}

#[test]
fn rejects_oversized_integers_in_nested_objects() {
    assert_invalid(r#"{"outer":{"inner":{"n":1234567890123456789012345678901234567890}}}"#);
}

#[test]
fn rejects_overflowing_exponents() {
    assert_invalid(r#"{"n":1e400}"#);
}
