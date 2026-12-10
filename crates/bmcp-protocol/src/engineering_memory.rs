//! MA Engineering Memory 的封闭纯数据契约（I-12 隔离加固）。
//!
//! 本模块不承担存储、网络或记忆检索。
//! - 刻意**不派生** `Deserialize` 且所有字段私有，只能经由 `parse_strict(&[u8])` 构造。
//! - JSON 输入经由 `crate::strict_json::parse_strict` 解析（拒绝重复键、超限字节/深度/键数/数组/字符串）。
//! - 拒绝 BiDi 覆盖/隔离控制符与 Unicode Tag 隐写符（`U+202A..=U+202E`, `U+2066..=U+2069`, `U+E0000..=U+E007F`）。
//! - `embedding.len() <= 8192` 且所有元素必须为有限浮点数。
//! - 强制 `last_accessed >= created_at`（严格 UTC RFC 3339 比较）。
//! - `digest()` 采用 RFC 8785 JCS + SHA-256。

use crate::jcs;
use crate::strict_json::{self, StrictJsonError};
use serde::Serialize;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::fmt;

pub const MAX_EMBEDDING_LEN: usize = 8_192;
pub const MAX_CONTENT_BYTES: usize = 256 * 1024;

/// I-12 taint labels marking untrusted memory payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum TaintTag {
    UntrustedWireInput,
    ExternalMemoryContent,
    ExternalMetadata,
}

/// Set of taint flags carried by untrusted `EngineeringMemory` content & metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaintSet {
    tags: Vec<TaintTag>,
    tenant_binding: Option<String>,
    subject_binding: Option<String>,
}

impl TaintSet {
    fn default_untrusted() -> Self {
        Self {
            tags: vec![
                TaintTag::UntrustedWireInput,
                TaintTag::ExternalMemoryContent,
                TaintTag::ExternalMetadata,
            ],
            tenant_binding: None,
            subject_binding: None,
        }
    }

    pub fn tags(&self) -> &[TaintTag] {
        &self.tags
    }

    pub fn is_tainted(&self) -> bool {
        !self.tags.is_empty()
    }

    pub fn tenant_binding(&self) -> Option<&str> {
        self.tenant_binding.as_deref()
    }

    pub fn subject_binding(&self) -> Option<&str> {
        self.subject_binding.as_deref()
    }
}

/// Sealed wrapper isolating untrusted `content` and `metadata` from privileged control paths (I-12).
#[derive(Clone, Debug, PartialEq)]
pub struct TaintedPayload {
    content: String,
    metadata: Value,
    taint: TaintSet,
}

impl TaintedPayload {
    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn metadata(&self) -> &Value {
        &self.metadata
    }

    pub fn taint(&self) -> &TaintSet {
        &self.taint
    }

    /// Bind tenant and subject provenance to this tainted payload.
    pub fn with_principal_binding(
        mut self,
        tenant_id: impl Into<String>,
        subject_ref: impl Into<String>,
    ) -> Self {
        self.taint.tenant_binding = Some(tenant_id.into());
        self.taint.subject_binding = Some(subject_ref.into());
        self
    }
}

/// Sealed MA Engineering Memory entry.
///
/// Deliberately omits `Deserialize` and keeps all fields private so untrusted
/// bytes cannot bypass `parse_strict` / `validate` / I-12 filtering.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EngineeringMemory {
    id: String,
    session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    work_item_id: Option<String>,
    content: String,
    embedding: Option<Vec<f32>>,
    metadata: Value,
    created_at: String,
    access_count: i32,
    last_accessed: String,
    #[serde(skip)]
    taint: TaintSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineeringMemoryError {
    InvalidJson(String),
    InvalidField(&'static str),
    InvalidEmbedding,
    EmbeddingTooLong {
        len: usize,
        max: usize,
    },
    InvalidAccessCount,
    DuplicateKey(String),
    UnknownField(String),
    ForbiddenUnicodeControl(&'static str),
    TimestampOrderViolation {
        created_at: String,
        last_accessed: String,
    },
    DepthExceeded,
    PayloadTooLarge,
}

impl fmt::Display for EngineeringMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(message) => write!(f, "invalid JSON: {message}"),
            Self::InvalidField(field) => write!(f, "invalid field: {field}"),
            Self::InvalidEmbedding => write!(f, "embedding must contain finite values"),
            Self::EmbeddingTooLong { len, max } => {
                write!(f, "embedding length {len} exceeds maximum {max}")
            }
            Self::InvalidAccessCount => write!(f, "access_count must not be negative"),
            Self::DuplicateKey(key) => write!(f, "duplicate JSON key: {key}"),
            Self::UnknownField(field) => write!(f, "unknown field: {field}"),
            Self::ForbiddenUnicodeControl(field) => {
                write!(f, "forbidden BiDi or Unicode-Tag character in {field}")
            }
            Self::TimestampOrderViolation {
                created_at,
                last_accessed,
            } => write!(
                f,
                "last_accessed ({last_accessed}) must be >= created_at ({created_at})"
            ),
            Self::DepthExceeded => write!(f, "JSON nesting depth exceeded limit"),
            Self::PayloadTooLarge => write!(f, "JSON payload exceeded size limit"),
        }
    }
}

impl std::error::Error for EngineeringMemoryError {}

fn map_strict_json_error(error: StrictJsonError) -> EngineeringMemoryError {
    match error {
        StrictJsonError::DuplicateKey { key, .. } => EngineeringMemoryError::DuplicateKey(key),
        StrictJsonError::DepthExceeded => EngineeringMemoryError::DepthExceeded,
        StrictJsonError::PayloadTooLarge => EngineeringMemoryError::PayloadTooLarge,
        StrictJsonError::InvalidLiteral => {
            EngineeringMemoryError::InvalidJson("expected value (InvalidLiteral)".to_owned())
        }
        StrictJsonError::UnexpectedEof => {
            EngineeringMemoryError::InvalidJson("EOF while parsing a value".to_owned())
        }
        StrictJsonError::TrailingCharacters => {
            EngineeringMemoryError::InvalidJson("trailing characters".to_owned())
        }
        other => EngineeringMemoryError::InvalidJson(format!("{other:?}")),
    }
}

fn contains_forbidden_bidi_or_tag(s: &str) -> bool {
    s.chars().any(|ch| {
        let code = ch as u32;
        (0x202A..=0x202E).contains(&code)
            || (0x2066..=0x2069).contains(&code)
            || (0xE0000..=0xE007F).contains(&code)
    })
}

fn check_metadata_unicode_safety(value: &Value) -> Result<(), EngineeringMemoryError> {
    match value {
        Value::String(s) => {
            if contains_forbidden_bidi_or_tag(s) {
                return Err(EngineeringMemoryError::ForbiddenUnicodeControl("metadata"));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_metadata_unicode_safety(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if contains_forbidden_bidi_or_tag(k) {
                    return Err(EngineeringMemoryError::ForbiddenUnicodeControl("metadata"));
                }
                check_metadata_unicode_safety(v)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

impl EngineeringMemory {
    /// 严格解析 MA MemoryEntry JSON。
    ///
    /// `work_item_id` 缺失时按 MA 兼容约定解释为 `None`。
    pub fn parse_strict(raw: &[u8]) -> Result<Self, EngineeringMemoryError> {
        let limits = strict_json::ParseLimits {
            max_array: MAX_EMBEDDING_LEN + 1,
            ..strict_json::ParseLimits::default()
        };
        let value =
            strict_json::parse_strict_with_limits(raw, limits).map_err(map_strict_json_error)?;
        let obj = match value.as_object() {
            Some(obj) => obj,
            None => {
                let kind = match &value {
                    Value::Null => "null",
                    Value::Bool(_) => "boolean",
                    Value::Number(_) => "number",
                    Value::String(_) => "string",
                    Value::Array(_) => "sequence",
                    Value::Object(_) => unreachable!(),
                };
                return Err(EngineeringMemoryError::InvalidJson(format!(
                    "invalid type: {kind}, expected struct EngineeringMemory"
                )));
            }
        };

        const ALLOWED: &[&str] = &[
            "id",
            "session_id",
            "work_item_id",
            "content",
            "embedding",
            "metadata",
            "created_at",
            "access_count",
            "last_accessed",
        ];

        for key in obj.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(EngineeringMemoryError::UnknownField(key.clone()));
            }
        }

        let req_str = |field: &'static str| -> Result<String, EngineeringMemoryError> {
            obj.get(field)
                .ok_or_else(|| {
                    EngineeringMemoryError::InvalidJson(format!("missing field `{field}`"))
                })?
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    EngineeringMemoryError::InvalidJson(format!(
                        "invalid type for `{field}`: expected a string"
                    ))
                })
        };

        let id = req_str("id")?;
        let session_id = req_str("session_id")?;
        let work_item_id = match obj.get("work_item_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(EngineeringMemoryError::InvalidJson(
                    "field `work_item_id` must be string or null".to_owned(),
                ));
            }
        };
        let content = req_str("content")?;

        let embedding = match obj.get("embedding") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                if items.len() > MAX_EMBEDDING_LEN {
                    return Err(EngineeringMemoryError::EmbeddingTooLong {
                        len: items.len(),
                        max: MAX_EMBEDDING_LEN,
                    });
                }
                let mut vec = Vec::with_capacity(items.len());
                for item in items {
                    let f = item.as_f64().ok_or_else(|| {
                        EngineeringMemoryError::InvalidJson(
                            "embedding element must be number".to_owned(),
                        )
                    })?;
                    let f32_val = f as f32;
                    if !f32_val.is_finite() {
                        return Err(EngineeringMemoryError::InvalidEmbedding);
                    }
                    vec.push(f32_val);
                }
                Some(vec)
            }
            Some(_) => {
                return Err(EngineeringMemoryError::InvalidJson(
                    "invalid type for `embedding`: expected a sequence".to_owned(),
                ));
            }
        };

        let metadata = obj
            .get("metadata")
            .ok_or_else(|| {
                EngineeringMemoryError::InvalidJson("missing field `metadata`".to_owned())
            })?
            .clone();

        let created_at = req_str("created_at")?;
        let access_count_val = obj.get("access_count").ok_or_else(|| {
            EngineeringMemoryError::InvalidJson("missing field `access_count`".to_owned())
        })?;
        let access_count_i64 = access_count_val.as_i64().ok_or_else(|| {
            EngineeringMemoryError::InvalidJson(
                "invalid type for `access_count`: expected i32".to_owned(),
            )
        })?;
        let access_count = i32::try_from(access_count_i64).map_err(|_| {
            EngineeringMemoryError::InvalidJson(
                "field `access_count`: expected i32 range".to_owned(),
            )
        })?;
        let last_accessed = req_str("last_accessed")?;

        let memory = Self {
            id,
            session_id,
            work_item_id,
            content,
            embedding,
            metadata,
            created_at,
            access_count,
            last_accessed,
            taint: TaintSet::default_untrusted(),
        };

        memory.validate()?;
        Ok(memory)
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn work_item_id(&self) -> Option<&str> {
        self.work_item_id.as_deref()
    }
    pub fn content(&self) -> &str {
        &self.content
    }
    pub fn embedding(&self) -> Option<&[f32]> {
        self.embedding.as_deref()
    }
    pub fn metadata(&self) -> &Value {
        &self.metadata
    }
    pub fn created_at(&self) -> &str {
        &self.created_at
    }
    pub fn access_count(&self) -> i32 {
        self.access_count
    }
    pub fn last_accessed(&self) -> &str {
        &self.last_accessed
    }
    pub fn taint(&self) -> &TaintSet {
        &self.taint
    }

    /// Extract a sealed I-12 [`TaintedPayload`] wrapper for downstream prompt/context isolation.
    pub fn tainted_payload(&self) -> TaintedPayload {
        TaintedPayload {
            content: self.content.clone(),
            metadata: self.metadata.clone(),
            taint: self.taint.clone(),
        }
    }

    /// 验证 MA MemoryEntry 的字段约束与 I-12 安全边界。
    pub fn validate(&self) -> Result<(), EngineeringMemoryError> {
        if !is_uuid(&self.id) {
            return Err(EngineeringMemoryError::InvalidField("id"));
        }

        if self.session_id.trim().is_empty() {
            return Err(EngineeringMemoryError::InvalidField("session_id"));
        }

        if self
            .work_item_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(EngineeringMemoryError::InvalidField("work_item_id"));
        }

        if self.content.trim().is_empty() || self.content.len() > MAX_CONTENT_BYTES {
            return Err(EngineeringMemoryError::InvalidField("content"));
        }

        if contains_forbidden_bidi_or_tag(&self.content) {
            return Err(EngineeringMemoryError::ForbiddenUnicodeControl("content"));
        }

        check_metadata_unicode_safety(&self.metadata)?;

        if self.created_at.trim().is_empty()
            || !crate::validate::is_rfc3339_utc_timestamp(&self.created_at)
        {
            return Err(EngineeringMemoryError::InvalidField("created_at"));
        }

        if self.last_accessed.trim().is_empty()
            || !crate::validate::is_rfc3339_utc_timestamp(&self.last_accessed)
        {
            return Err(EngineeringMemoryError::InvalidField("last_accessed"));
        }

        if crate::validate::compare_rfc3339_utc(&self.last_accessed, &self.created_at)
            .is_none_or(|ord| ord == Ordering::Less)
        {
            return Err(EngineeringMemoryError::TimestampOrderViolation {
                created_at: self.created_at.clone(),
                last_accessed: self.last_accessed.clone(),
            });
        }

        if self.access_count < 0 {
            return Err(EngineeringMemoryError::InvalidAccessCount);
        }

        if let Some(embedding) = &self.embedding {
            if embedding.len() > MAX_EMBEDDING_LEN {
                return Err(EngineeringMemoryError::EmbeddingTooLong {
                    len: embedding.len(),
                    max: MAX_EMBEDDING_LEN,
                });
            }
            if embedding.is_empty() || embedding.iter().any(|value| !value.is_finite()) {
                return Err(EngineeringMemoryError::InvalidEmbedding);
            }
        }

        Ok(())
    }

    /// 使用 RFC 8785 JCS 规范化序列化并计算 SHA-256。
    pub fn digest(&self) -> Result<String, EngineeringMemoryError> {
        self.validate()?;

        let embedding_val = match &self.embedding {
            None => Value::Null,
            Some(vec) => {
                let mut arr = Vec::with_capacity(vec.len());
                for &f in vec {
                    let num = serde_json::Number::from_f64(f64::from(f))
                        .ok_or(EngineeringMemoryError::InvalidEmbedding)?;
                    arr.push(Value::Number(num));
                }
                Value::Array(arr)
            }
        };

        let mut map = serde_json::Map::new();
        map.insert("id".to_owned(), json!(self.id));
        map.insert("session_id".to_owned(), json!(self.session_id));
        if let Some(work_item_id) = &self.work_item_id {
            map.insert("work_item_id".to_owned(), json!(work_item_id));
        }
        map.insert("content".to_owned(), json!(self.content));
        map.insert("embedding".to_owned(), embedding_val);
        map.insert("metadata".to_owned(), self.metadata.clone());
        map.insert("created_at".to_owned(), json!(self.created_at));
        map.insert("access_count".to_owned(), json!(self.access_count));
        map.insert("last_accessed".to_owned(), json!(self.last_accessed));

        jcs::canonical_sha256_hex(&Value::Object(map))
            .map_err(|e| EngineeringMemoryError::InvalidJson(e.to_string()))
    }
}

/// 解析入口，供 MA 调用方直接使用。
pub fn parse_engineering_memory(raw: &[u8]) -> Result<EngineeringMemory, EngineeringMemoryError> {
    EngineeringMemory::parse_strict(raw)
}

/// 摘要入口。
pub fn engineering_memory_digest(
    memory: &EngineeringMemory,
) -> Result<String, EngineeringMemoryError> {
    memory.digest()
}

/// 判断字符串是否为规范的小写、非 nil UUID。
fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();

    if bytes.len() != 36 {
        return false;
    }

    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !matches!(*byte, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }

    bytes
        .iter()
        .filter(|&&byte| byte != b'-')
        .any(|&byte| byte != b'0')
}
