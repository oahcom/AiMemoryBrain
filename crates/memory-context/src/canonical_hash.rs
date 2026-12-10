//! Dual-domain SHA-256 hashing and RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! Two explicitly separated hashing domains are provided so runtime snapshot /
//! change-set digests and cross-language cognitive evaluation digests never
//! collide even when given identical serialized structures:
//! - Internal V1 runtime domains:
//!   - [`SNAPSHOT_V1_DOMAIN`] (`aimba-context-snapshot/v1`)
//!   - [`CHANGESET_V1_DOMAIN`] (`aimba-context-changeset/v1`)
//! - Cross-language evaluation domain (`RFC8785-JCS-1.0`):
//!   - [`EVAL_SNAPSHOT_JCS_DOMAIN`] (`aimba-eval-snapshot/jcs-v1`)

use crate::{ContextEntryVersion, ContextError};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Domain separation tag for internal V1 context snapshot hashes.
pub const SNAPSHOT_V1_DOMAIN: &str = "aimba-context-snapshot/v1";

/// Domain separation tag for internal V1 context change-set payload hashes.
pub const CHANGESET_V1_DOMAIN: &str = "aimba-context-changeset/v1";

/// Domain separation tag for cross-language RFC 8785 JCS evaluation snapshot hashes.
pub const EVAL_SNAPSHOT_JCS_DOMAIN: &str = "aimba-eval-snapshot/jcs-v1";

/// Computes a lowercase 64-character hex SHA-256 digest of `input`.
pub(crate) fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Computes a domain-separated `sha256:<hex>` digest: `SHA-256(domain || 0x00 || payload)`.
fn domain_sha256(domain: &str, payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Serializes any `Serialize` value into canonical RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ContextError> {
    let json_value = serde_json::to_value(value)
        .map_err(|error| ContextError::Serialization(error.to_string()))?;
    canonicalize_json_value(&json_value)
}

/// Canonicalizes a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_json_value(value: &Value) -> Result<Vec<u8>, ContextError> {
    let mut out = Vec::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

/// Computes the internal V1 domain-separated SHA-256 + RFC 8785 JCS snapshot digest.
pub fn snapshot_hash_v1(entries: &[ContextEntryVersion]) -> Result<String, ContextError> {
    let mut canonical = entries.to_vec();
    canonical.sort_by(|left, right| left.entry_id.cmp(&right.entry_id));
    let bytes = to_jcs_bytes(&canonical)?;
    Ok(domain_sha256(SNAPSHOT_V1_DOMAIN, &bytes))
}

/// Computes the internal V1 domain-separated SHA-256 + RFC 8785 JCS change-set payload digest.
pub fn change_set_payload_hash_v1<T: Serialize>(payload: &T) -> Result<String, ContextError> {
    let bytes = to_jcs_bytes(payload)?;
    Ok(domain_sha256(CHANGESET_V1_DOMAIN, &bytes))
}

/// Computes the cross-language evaluation domain-separated SHA-256 + RFC 8785 JCS digest
/// (`aimba-eval-snapshot/jcs-v1`).
pub fn eval_snapshot_hash_jcs_v1<T: Serialize>(value: &T) -> Result<String, ContextError> {
    let bytes = to_jcs_bytes(value)?;
    Ok(domain_sha256(EVAL_SNAPSHOT_JCS_DOMAIN, &bytes))
}

fn write_jcs_value(value: &Value, out: &mut Vec<u8>) -> Result<(), ContextError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_jcs_number(num, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| {
                left.encode_utf16().cmp(right.encode_utf16())
            });
            out.push(b'{');
            for (index, (key, val)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                write_jcs_value(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let mut buf = String::with_capacity(6);
                let _ = write!(&mut buf, "\\u{:04x}", c as u32);
                out.extend_from_slice(buf.as_bytes());
            }
            c => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_jcs_number(num: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), ContextError> {
    if let Some(i) = num.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    let f = num.as_f64().ok_or_else(|| {
        ContextError::Serialization("RFC 8785 JCS cannot represent out-of-range number".into())
    })?;
    write_jcs_f64(f, out)
}

/// Formats an IEEE 754 `f64` according to RFC 8785 §3.2.2.3 (ECMA-262 `Number::toString`).
fn write_jcs_f64(f: f64, out: &mut Vec<u8>) -> Result<(), ContextError> {
    if !f.is_finite() {
        return Err(ContextError::Serialization(
            "RFC 8785 JCS forbids NaN and Infinity".into(),
        ));
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    if f.is_sign_negative() {
        out.push(b'-');
    }
    let abs = f.abs();
    // Rust's Display for f64 uses shortest round-trip decimal digits (Dragonbox/Ryū).
    // Extract mantissa digits and base-10 exponent from scientific formatting.
    let sci = format!("{abs:e}");
    let (mantissa_str, exp_str) = sci
        .split_once('e')
        .ok_or_else(|| ContextError::Serialization("unexpected float format".into()))?;
    let exp: i32 = exp_str
        .parse()
        .map_err(|_| ContextError::Serialization("unexpected float exponent".into()))?;

    let mut digits = String::with_capacity(mantissa_str.len());
    for ch in mantissa_str.chars() {
        if ch != '.' {
            digits.push(ch);
        }
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }

    // ECMA-262 Number::toString rules:
    // n = exp + 1 (position of decimal point relative to start of digits), k = digits.len() as i32
    let n = exp + 1;
    let k = digits.len() as i32;

    if k <= n && n <= 21 {
        out.extend_from_slice(digits.as_bytes());
        for _ in 0..(n - k) {
            out.push(b'0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.extend_from_slice(&digits.as_bytes()[..split]);
        out.push(b'.');
        out.extend_from_slice(&digits.as_bytes()[split..]);
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-n) {
            out.push(b'0');
        }
        out.extend_from_slice(digits.as_bytes());
    } else {
        out.push(digits.as_bytes()[0]);
        if digits.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&digits.as_bytes()[1..]);
        }
        out.push(b'e');
        let e = n - 1;
        if e >= 0 {
            out.push(b'+');
            out.extend_from_slice(e.to_string().as_bytes());
        } else {
            out.extend_from_slice(e.to_string().as_bytes());
        }
    }
    Ok(())
}
