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
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};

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
///
/// Uses a strict fail-closed `serde::Serializer` so non-finite floats (`NaN`,
/// `+Infinity`, `-Infinity`) are rejected with `ContextError::Serialization`
/// instead of being silently coerced to `null` by `serde_json::to_value`.
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ContextError> {
    let jcs_value = value
        .serialize(JcsSerializer)
        .map_err(|error| ContextError::Serialization(error.0))?;
    let mut out = Vec::new();
    write_jcs_ir(&jcs_value, &mut out)?;
    Ok(out)
}

/// Canonicalizes a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_json_value(value: &Value) -> Result<Vec<u8>, ContextError> {
    let mut out = Vec::new();
    write_serde_json_value(value, &mut out)?;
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

// ---------------------------------------------------------------------------
// Fail-closed JCS Intermediate Representation & serde::Serializer
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum JcsValue {
    Null,
    Bool(bool),
    Int(i128),
    UInt(u128),
    Float(f64),
    String(String),
    Array(Vec<JcsValue>),
    Object(Vec<(String, JcsValue)>),
}

#[derive(Debug)]
struct JcsSerError(String);

impl fmt::Display for JcsSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JcsSerError {}

impl ser::Error for JcsSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct JcsSerializer;

impl ser::Serializer for JcsSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;
    type SerializeSeq = JcsSeqSerializer;
    type SerializeTuple = JcsSeqSerializer;
    type SerializeTupleStruct = JcsSeqSerializer;
    type SerializeTupleVariant = JcsTupleVariantSerializer;
    type SerializeMap = JcsMapSerializer;
    type SerializeStruct = JcsStructSerializer;
    type SerializeStructVariant = JcsStructVariantSerializer;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i128::from(v)))
    }

    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i128::from(v)))
    }

    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i128::from(v)))
    }

    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i128::from(v)))
    }

    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(v))
    }

    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::UInt(u128::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::UInt(u128::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::UInt(u128::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::UInt(u128::from(v)))
    }

    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::UInt(v))
    }

    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        if !v.is_finite() {
            return Err(JcsSerError("RFC 8785 JCS forbids NaN and Infinity".into()));
        }
        Ok(JcsValue::Float(f64::from(v)))
    }

    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        if !v.is_finite() {
            return Err(JcsSerError("RFC 8785 JCS forbids NaN and Infinity".into()));
        }
        Ok(JcsValue::Float(v))
    }

    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(
            v.iter().map(|b| JcsValue::UInt(u128::from(*b))).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        let inner = value.serialize(self)?;
        Ok(JcsValue::Object(vec![(variant.to_owned(), inner)]))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(JcsSeqSerializer {
            items: Vec::with_capacity(len.unwrap_or(0)),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(JcsSeqSerializer {
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(JcsSeqSerializer {
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(JcsTupleVariantSerializer {
            variant: variant.to_owned(),
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(JcsMapSerializer {
            entries: Vec::with_capacity(len.unwrap_or(0)),
            pending_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(JcsStructSerializer {
            entries: Vec::with_capacity(len),
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(JcsStructVariantSerializer {
            variant: variant.to_owned(),
            entries: Vec::with_capacity(len),
        })
    }
}

struct JcsSeqSerializer {
    items: Vec<JcsValue>,
}

impl SerializeSeq for JcsSeqSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.items.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.items))
    }
}

impl SerializeTuple for JcsSeqSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.items.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.items))
    }
}

impl SerializeTupleStruct for JcsSeqSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.items.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.items))
    }
}

struct JcsTupleVariantSerializer {
    variant: String,
    items: Vec<JcsValue>,
}

impl SerializeTupleVariant for JcsTupleVariantSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.items.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(vec![(
            self.variant,
            JcsValue::Array(self.items),
        )]))
    }
}

struct JcsMapSerializer {
    entries: Vec<(String, JcsValue)>,
    pending_key: Option<String>,
}

impl SerializeMap for JcsMapSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        let key_str = key.serialize(JcsKeySerializer)?;
        self.pending_key = Some(key_str);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let key = self
            .pending_key
            .take()
            .ok_or_else(|| JcsSerError("serialize_value called without serialize_key".into()))?;
        let val = value.serialize(JcsSerializer)?;
        upsert_object_entry(&mut self.entries, key, val);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(self.entries))
    }
}

struct JcsStructSerializer {
    entries: Vec<(String, JcsValue)>,
}

impl SerializeStruct for JcsStructSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let val = value.serialize(JcsSerializer)?;
        upsert_object_entry(&mut self.entries, key.to_owned(), val);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(self.entries))
    }
}

struct JcsStructVariantSerializer {
    variant: String,
    entries: Vec<(String, JcsValue)>,
}

impl SerializeStructVariant for JcsStructVariantSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let val = value.serialize(JcsSerializer)?;
        upsert_object_entry(&mut self.entries, key.to_owned(), val);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(vec![(
            self.variant,
            JcsValue::Object(self.entries),
        )]))
    }
}

fn upsert_object_entry(entries: &mut Vec<(String, JcsValue)>, key: String, value: JcsValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

struct JcsKeySerializer;

impl ser::Serializer for JcsKeySerializer {
    type Ok = String;
    type Error = JcsSerError;
    type SerializeSeq = ser::Impossible<String, JcsSerError>;
    type SerializeTuple = ser::Impossible<String, JcsSerError>;
    type SerializeTupleStruct = ser::Impossible<String, JcsSerError>;
    type SerializeTupleVariant = ser::Impossible<String, JcsSerError>;
    type SerializeMap = ser::Impossible<String, JcsSerError>;
    type SerializeStruct = ser::Impossible<String, JcsSerError>;
    type SerializeStructVariant = ser::Impossible<String, JcsSerError>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(if v { "true" } else { "false" }.to_owned())
    }

    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        Ok(v.to_owned())
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(variant.to_owned())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(JcsSerError("JSON object key must be a string".into()))
    }
}

// ---------------------------------------------------------------------------
// Canonical JCS Writers (RFC 8785 §3.2)
// ---------------------------------------------------------------------------

fn write_jcs_ir(value: &JcsValue, out: &mut Vec<u8>) -> Result<(), ContextError> {
    match value {
        JcsValue::Null => out.extend_from_slice(b"null"),
        JcsValue::Bool(true) => out.extend_from_slice(b"true"),
        JcsValue::Bool(false) => out.extend_from_slice(b"false"),
        JcsValue::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        JcsValue::UInt(u) => out.extend_from_slice(u.to_string().as_bytes()),
        JcsValue::Float(f) => write_jcs_f64(*f, out)?,
        JcsValue::String(s) => write_jcs_string(s, out),
        JcsValue::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_jcs_ir(item, out)?;
            }
            out.push(b']');
        }
        JcsValue::Object(entries) => {
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            let mut sorted: Vec<(&String, &JcsValue)> =
                entries.iter().map(|(k, v)| (k, v)).collect();
            sorted.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            out.push(b'{');
            for (index, (key, val)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                write_jcs_ir(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_serde_json_value(value: &Value, out: &mut Vec<u8>) -> Result<(), ContextError> {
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
                write_serde_json_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            out.push(b'{');
            for (index, (key, val)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                write_serde_json_value(val, out)?;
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
