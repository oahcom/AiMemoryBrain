//! Strict JSON negative-case matrix for `bmcp_protocol::strict_json`.
//!
//! ## Categories where the current implementation is wider than the strict-JSON expectation
//!
//! - root_non_object: Arrays, strings, and numbers are valid JSON root values and
//!   are explicitly accepted by Parser::value(). An object-only application profile
//!   would be narrower than this parser's actual contract.

use bmcp_protocol::strict_json::{parse_strict, StrictJsonError};

struct Case {
    label: &'static str,
    input: Vec<u8>,
    expected: Option<StrictJsonError>,
}

fn expected_name(error: &StrictJsonError) -> &'static str {
    match error {
        StrictJsonError::DuplicateKey { .. } => "DuplicateKey",
        StrictJsonError::TrailingCharacters => "TrailingCharacters",
        StrictJsonError::UnexpectedEof => "UnexpectedEof",
        StrictJsonError::InvalidEscape => "InvalidEscape",
        StrictJsonError::InvalidNumber => "InvalidNumber",
        StrictJsonError::InvalidLiteral => "InvalidLiteral",
        StrictJsonError::DepthExceeded => "DepthExceeded",
        StrictJsonError::InvalidUtf8 => "InvalidUtf8",
        StrictJsonError::PayloadTooLarge => "PayloadTooLarge",
        StrictJsonError::KeyLimitExceeded => "KeyLimitExceeded",
        StrictJsonError::ArrayLimitExceeded => "ArrayLimitExceeded",
        StrictJsonError::StringTooLong => "StringTooLong",
    }
}

#[test]
fn strict_json_negative_matrix() {
    let mut deeply_nested = vec![b'['; 1000];
    deeply_nested.push(b'0');
    deeply_nested.extend_from_slice(&[b']'; 1000]);

    let cases = vec![
        Case {
            label: "duplicate_keys",
            input: br#"{"a":1,"a":2}"#.to_vec(),
            // Duplicate object members violate the strict uniqueness requirement.
            // Parser::object(): `if !keys.insert(key.clone())` returns DuplicateKey.
            expected: Some(StrictJsonError::DuplicateKey {
                path: "$".to_owned(),
                key: "a".to_owned(),
            }),
        },
        Case {
            label: "nan",
            input: b"NaN".to_vec(),
            // NaN is not a JSON value.
            // Parser::value(): the unmatched-value branch returns InvalidLiteral.
            expected: Some(StrictJsonError::InvalidLiteral),
        },
        Case {
            label: "positive_infinity",
            input: b"Infinity".to_vec(),
            // Infinity is not a JSON value.
            // Parser::value(): the unmatched-value branch returns InvalidLiteral.
            expected: Some(StrictJsonError::InvalidLiteral),
        },
        Case {
            label: "negative_infinity",
            input: b"-Infinity".to_vec(),
            // Infinity is not a valid numeric token, even with a leading minus.
            // Parser::number(): the integer-part match returns InvalidNumber.
            expected: Some(StrictJsonError::InvalidNumber),
        },
        Case {
            label: "trailing_object_comma",
            input: br#"{"a":1,}"#.to_vec(),
            // An object cannot contain a trailing comma before its closing brace.
            // Parser::object(): the next string() call rejects `}` as InvalidEscape.
            expected: Some(StrictJsonError::InvalidEscape),
        },
        Case {
            label: "single_quoted_key",
            input: br"{'a':1}".to_vec(),
            // JSON object keys must use double quotes.
            // Parser::string(): the initial quote check returns InvalidEscape.
            expected: Some(StrictJsonError::InvalidEscape),
        },
        Case {
            label: "undefined_value",
            input: br#"{"a": undefined}"#.to_vec(),
            // `undefined` is not one of the JSON literals.
            // Parser::value(): the unmatched-value branch returns InvalidLiteral.
            expected: Some(StrictJsonError::InvalidLiteral),
        },
        Case {
            label: "overflowing_exponent",
            input: b"1e400".to_vec(),
            // serde_json::Number rejects an exponent that overflows f64.
            // Parser::number(): `parse::<Number>()` maps failure to InvalidNumber.
            expected: Some(StrictJsonError::InvalidNumber),
        },
        Case {
            label: "leading_plus",
            input: b"+1".to_vec(),
            // JSON numbers cannot start with a plus sign.
            // Parser::value(): `+` reaches the unmatched-value branch, InvalidLiteral.
            expected: Some(StrictJsonError::InvalidLiteral),
        },
        Case {
            label: "leading_decimal_point",
            input: b".5".to_vec(),
            // JSON numbers require an integer part before the decimal point.
            // Parser::value(): `.` reaches the unmatched-value branch, InvalidLiteral.
            expected: Some(StrictJsonError::InvalidLiteral),
        },
        Case {
            label: "leading_zero",
            input: b"01".to_vec(),
            // JSON integers cannot have additional digits after an integer zero.
            // Parser::number(): the zero branch detects the following digit and
            // immediately returns InvalidNumber.
            expected: Some(StrictJsonError::InvalidNumber),
        },
        Case {
            label: "unescaped_control_character",
            input: b"{\"a\":\"\x01\"}".to_vec(),
            // Unescaped control characters U+0000 through U+001F are forbidden
            // inside JSON strings.
            // Parser::string(): the 0x00..=0x1f branch returns InvalidEscape.
            expected: Some(StrictJsonError::InvalidEscape),
        },
        Case {
            label: "invalid_utf8",
            input: b"{\"a\":\"\xFF\"}".to_vec(),
            // Rust byte strings permit arbitrary byte values, including 0xFF.
            // parse_strict(): the initial from_utf8 check runs before parsing
            // and returns InvalidUtf8 for this invalid UTF-8 sequence.
            expected: Some(StrictJsonError::InvalidUtf8),
        },
        Case {
            label: "excessive_nesting",
            input: deeply_nested,
            // Each nested array increments depth before parsing its child.
            // Parser::value(): `if depth > 128` returns DepthExceeded.
            expected: Some(StrictJsonError::DepthExceeded),
        },
        Case {
            label: "long_integer",
            input: b"1234567890123456789012345678901234567890".to_vec(),
            // 缺口已关闭，由整数精度 fail-closed 规则强制。
            // 40 位整数超出 i64/u64 范围，Parser::number() 返回 InvalidNumber。
            expected: Some(StrictJsonError::InvalidNumber),
        },
        Case {
            label: "root_array",
            input: b"[1,2,3]".to_vec(),
            // An object-only application profile might reject an array root.
            // WIDER THAN EXPECTED: Parser::value() explicitly dispatches `[` to array().
            expected: None,
        },
        Case {
            label: "root_string",
            input: br#""value""#.to_vec(),
            // An object-only application profile might reject a string root.
            // WIDER THAN EXPECTED: Parser::value() explicitly dispatches `"` to string().
            expected: None,
        },
        Case {
            label: "root_number",
            input: b"42".to_vec(),
            // An object-only application profile might reject a numeric root.
            // WIDER THAN EXPECTED: Parser::value() explicitly dispatches numeric
            // prefixes to number().
            expected: None,
        },
    ];

    let mut failures = Vec::new();

    for case in cases {
        let result = parse_strict(&case.input);

        match &case.expected {
            Some(expected) => {
                if !matches!(&result, Err(actual) if actual == expected) {
                    failures.push(format!(
                        "case={} expected={} got={:?}",
                        case.label,
                        expected_name(expected),
                        result
                    ));
                }
            }
            None => {
                if let Err(actual) = result {
                    failures.push(format!(
                        "case={} expected=Ok got=Err({actual:?})",
                        case.label
                    ));
                }
            }
        }
    }

    assert!(
        failures.is_empty(),
        "strict JSON negative matrix failures:\n{}",
        failures.join("\n")
    );
}
