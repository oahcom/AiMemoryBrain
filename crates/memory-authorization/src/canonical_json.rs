//! RFC 8785 JSON Canonicalization Scheme (JCS) and SHA-256 digest helpers.
//!
//! Produces deterministic UTF-8 bytes for cryptographic signing and tamper-evident
//! audit chaining:
//! - Object keys are sorted strictly by UTF-16 code units (RFC 8785 §3.2.3).
//! - No insignificant whitespace is emitted.
//! - Strings use minimal escaping (RFC 8785 §3.2.2.2).
//! - Non-finite floating-point values fail closed.

use std::fmt;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CanonicalJsonError {
    NonFiniteNumber,
    SerializationFailed(String),
}

impl fmt::Display for CanonicalJsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteNumber => {
                formatter.write_str("non-finite JSON number cannot be canonicalized")
            }
            Self::SerializationFailed(message) => {
                write!(formatter, "failed to serialize value to JSON: {message}")
            }
        }
    }
}

impl std::error::Error for CanonicalJsonError {}

/// Canonicalizes a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_jcs(value: &Value) -> Result<Vec<u8>, CanonicalJsonError> {
    let mut output = String::new();
    write_canonical_value(value, &mut output)?;
    Ok(output.into_bytes())
}

/// Serializes any `Serialize` value to `serde_json::Value` and canonicalizes it
/// according to RFC 8785 (JCS).
pub fn canonicalize_serializable<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalJsonError> {
    let json = serde_json::to_value(value)
        .map_err(|error| CanonicalJsonError::SerializationFailed(error.to_string()))?;
    canonicalize_jcs(&json)
}

/// Computes the SHA-256 digest of arbitrary bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Formats a 32-byte digest as lowercase ASCII hex.
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Computes the SHA-256 digest of the RFC 8785 JCS canonical form of `value`.
pub fn canonical_digest_sha256(value: &Value) -> Result<[u8; 32], CanonicalJsonError> {
    let canonical = canonicalize_jcs(value)?;
    Ok(sha256_bytes(&canonical))
}

fn write_canonical_value(value: &Value, output: &mut String) -> Result<(), CanonicalJsonError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => write_canonical_number(number, output)?,
        Value::String(string) => write_canonical_string(string, output),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_value(item, output)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(key, val)| (key.as_str(), val)).collect();
            // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(left, _), (right, _)| cmp_utf16(left, right));

            output.push('{');
            for (index, (key, val)) in entries.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_string(key, output);
                output.push(':');
                write_canonical_value(val, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

fn cmp_utf16(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn write_canonical_number(
    number: &serde_json::Number,
    output: &mut String,
) -> Result<(), CanonicalJsonError> {
    if let Some(value) = number.as_i64() {
        output.push_str(&value.to_string());
        return Ok(());
    }
    if let Some(value) = number.as_u64() {
        output.push_str(&value.to_string());
        return Ok(());
    }
    let Some(float) = number.as_f64() else {
        return Err(CanonicalJsonError::NonFiniteNumber);
    };
    if !float.is_finite() {
        return Err(CanonicalJsonError::NonFiniteNumber);
    }
    if float == 0.0 {
        // RFC 8785 §3.2.2.3: -0.0 serializes as "0".
        output.push('0');
        return Ok(());
    }
    // Format exact integer-valued IEEE-754 floats without trailing ".0" when
    // within the non-exponential ES6 range (|x| < 1e21 and |x| >= 1e-6).
    let abs = float.abs();
    if float.fract() == 0.0 && (1.0..1e21).contains(&abs) {
        output.push_str(&format!("{float:.0}"));
        return Ok(());
    }
    let rendered = serde_json::to_string(&float)
        .map_err(|error| CanonicalJsonError::SerializationFailed(error.to_string()))?;
    output.push_str(&rendered);
    Ok(())
}

/// RFC 8785 §3.2.2.2 minimal string escaping.
fn write_canonical_string(input: &str, output: &mut String) {
    output.push('"');
    for ch in input.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000C}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(output, "\\u{:04x}", c as u32);
            }
            c => output.push(c),
        }
    }
    output.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_sorts_keys_by_utf16_code_units_per_rfc8785_appendix_b() {
        // RFC 8785 §3.2.3 sorting test vector:
        // U+000D, U+0031, U+0080, U+00F6, U+20AC, U+1F600 (surrogate D83D DE00), U+FB33
        // Note: in UTF-8, U+FB33 (0xEF 0xAC 0xB3) < U+1F600 (0xF0 0x9F 0x98 0x80),
        // but in UTF-16, U+1F600 (0xD83D 0xDE00) < U+FB33 (0xFB33).
        let value = json!({
            "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
            "\u{1f600}": "Emoji: Grinning Face",
            "\u{20ac}": "Euro Sign",
            "\r": "Carriage Return",
            "1": "One",
            "\u{0080}": "Control",
            "\u{00f6}": "Latin Small Letter O With Diaeresis"
        });

        let canonical = String::from_utf8(canonicalize_jcs(&value).unwrap()).unwrap();
        let expected = concat!(
            "{",
            "\"\\r\":\"Carriage Return\",",
            "\"1\":\"One\",",
            "\"\u{0080}\":\"Control\",",
            "\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
            "\"\u{20ac}\":\"Euro Sign\",",
            "\"\u{1f600}\":\"Emoji: Grinning Face\",",
            "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"",
            "}"
        );
        assert_eq!(canonical, expected);
    }

    #[test]
    fn jcs_is_key_order_independent_and_strips_whitespace() {
        let first = json!({ "b": [2, 1], "a": { "z": true, "m": null } });
        let second = json!({ "a": { "m": null, "z": true }, "b": [2, 1] });

        let c1 = canonicalize_jcs(&first).unwrap();
        let c2 = canonicalize_jcs(&second).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(
            String::from_utf8(c1).unwrap(),
            r#"{"a":{"m":null,"z":true},"b":[2,1]}"#
        );
    }

    #[test]
    fn jcs_escapes_control_characters_minimally() {
        let value = json!({ "s": "\u{0000}\u{0008}\u{000c}\n\r\t\"\\/" });
        let canonical = String::from_utf8(canonicalize_jcs(&value).unwrap()).unwrap();
        // Forward slash '/' is NOT escaped in RFC 8785.
        assert_eq!(canonical, r#"{"s":"\u0000\b\f\n\r\t\"\\/"}"#);
    }

    #[test]
    fn jcs_normalizes_negative_zero_to_zero() {
        let value = serde_json::Value::Number(serde_json::Number::from_f64(-0.0).unwrap());
        let canonical = String::from_utf8(canonicalize_jcs(&value).unwrap()).unwrap();
        assert_eq!(canonical, "0");
    }
}
