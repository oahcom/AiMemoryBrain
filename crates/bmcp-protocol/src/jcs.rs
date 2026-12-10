//! RFC 8785 JSON Canonicalization Scheme (JCS) implementation.
//!
//! Provides deterministic UTF-8 canonical JSON serialization and SHA-256
//! digesting with:
//! - UTF-16 code-unit lexicographic sorting of object property keys
//!   (handling non-BMP surrogate pairs per RFC 8785 §3.2.3).
//! - ECMAScript / RFC 8785 §3.2.2.3 number formatting (`-0.0` -> `"0"`,
//!   rejecting NaN/Infinity).
//! - RFC 8785 §3.2.2.2 minimal string escaping.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JcsError {
    NonFiniteNumber,
    SerializationFailed(String),
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteNumber => write!(f, "JCS does not permit NaN or infinite numbers"),
            Self::SerializationFailed(msg) => write!(f, "JCS serialization failed: {msg}"),
        }
    }
}

impl std::error::Error for JcsError {}

/// Compare two strings by their UTF-16 code-unit sequences (RFC 8785 §3.2.3).
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut iter_a = a.encode_utf16();
    let mut iter_b = b.encode_utf16();
    loop {
        match (iter_a.next(), iter_b.next()) {
            (Some(ua), Some(ub)) => match ua.cmp(&ub) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            },
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

/// Canonicalize a `serde_json::Value` into RFC 8785 JCS UTF-8 bytes.
pub fn to_canonical_vec(value: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out.into_bytes())
}

/// Canonicalize a `serde_json::Value` into an RFC 8785 JCS string.
pub fn to_canonical_string(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Compute lowercase 64-hex SHA-256 over the RFC 8785 JCS representation.
pub fn canonical_sha256_hex(value: &Value) -> Result<String, JcsError> {
    let bytes = to_canonical_vec(value)?;
    Ok(sha256_hex(&bytes))
}

/// Compute lowercase 64-hex SHA-256 over arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn write_value(value: &Value, out: &mut String) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format JSON numbers per RFC 8785 §3.2.2.3 (ECMAScript `Number::toString`).
fn write_number(n: &serde_json::Number, out: &mut String) -> Result<(), JcsError> {
    if let Some(i) = n.as_i64() {
        // Exact integer within IEEE-754 double precision range or i64.
        // Note: JSON numbers whose magnitude <= 2^53 - 1 are exact in f64;
        // larger integers that were parsed as i64/u64 preserve exact digits
        // if within [-2^53+1, 2^53-1], otherwise format via f64 per ES6.
        const MAX_SAFE: i64 = 9_007_199_254_740_991;
        if (-MAX_SAFE..=MAX_SAFE).contains(&i) {
            use fmt::Write;
            let _ = write!(out, "{i}");
            return Ok(());
        }
    } else if let Some(u) = n.as_u64() {
        const MAX_SAFE_U: u64 = 9_007_199_254_740_991;
        if u <= MAX_SAFE_U {
            use fmt::Write;
            let _ = write!(out, "{u}");
            return Ok(());
        }
    }

    let f = n.as_f64().ok_or(JcsError::NonFiniteNumber)?;
    write_es6_f64(f, out)
}

/// Format an `f64` using ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
pub fn write_es6_f64(f: f64, out: &mut String) -> Result<(), JcsError> {
    if !f.is_finite() {
        return Err(JcsError::NonFiniteNumber);
    }
    if f == 0.0 {
        // Both +0.0 and -0.0 serialize as "0".
        out.push('0');
        return Ok(());
    }

    let negative = f.is_sign_negative();
    let abs = f.abs();
    if negative {
        out.push('-');
    }

    // Rust's `format!("{abs:e}")` produces the shortest round-trippable
    // decimal significand (Dragonbox/Grisu3 in std) in the form `d.dddde±exp`.
    let sci = format!("{abs:e}");
    let (mantissa, exp_str) = sci
        .split_once('e')
        .ok_or_else(|| JcsError::SerializationFailed(sci.clone()))?;
    let exp: i32 = exp_str
        .parse()
        .map_err(|e| JcsError::SerializationFailed(format!("{e}")))?;

    // Extract raw digits without decimal point (no trailing zeros).
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let k = digits.len() as i32; // number of significant digits
    let n = exp + 1; // position of decimal point relative to first digit

    if k <= n && n <= 21 {
        // Integer with trailing zeros: e.g., 1e20 -> 100000000000000000000
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        // Fixed decimal with digits before and after '.': e.g., 12.34
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        // Small fixed decimal: 0.000...digits
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        // Exponential notation: d(.ddd)?e(+|-)exp
        let mut chars = digits.chars();
        if let Some(first) = chars.next() {
            out.push(first);
        }
        let rest: String = chars.collect();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(&rest);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
            use fmt::Write;
            let _ = write!(out, "{exp}");
        } else {
            use fmt::Write;
            let _ = write!(out, "{exp}");
        }
    }

    Ok(())
}
