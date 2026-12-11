//! MA Engineering Memory 的纯数据契约。
//!
//! 本模块不承担存储、网络、时间解析或记忆检索。
//! JSON 输入采用 fail-closed 策略：拒绝重复键、未知字段和非法值。
//! 摘要使用固定结构序列化及 SHA-256。
//!
//! 时间戳统一使用 bmcp-protocol 的严格 RFC3339 UTC 判定：
//! 大写 T/Z，可选 1–9 位小数秒，不接受时区偏移。

use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineeringMemory {
    pub id: String,
    pub session_id: String,
    #[serde(default)]
    pub work_item_id: Option<String>,
    pub content: String,
    pub embedding: Option<Vec<f32>>,
    pub metadata: Value,
    pub created_at: String,
    pub access_count: i32,
    pub last_accessed: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineeringMemoryError {
    InvalidJson(String),
    InvalidField(&'static str),
    InvalidEmbedding,
    InvalidAccessCount,
    DuplicateKey(String),
    UnknownField(String),
}

impl fmt::Display for EngineeringMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(message) => write!(f, "invalid JSON: {message}"),
            Self::InvalidField(field) => write!(f, "invalid field: {field}"),
            Self::InvalidEmbedding => write!(f, "embedding must contain finite values"),
            Self::InvalidAccessCount => write!(f, "access_count must not be negative"),
            Self::DuplicateKey(key) => write!(f, "duplicate JSON key: {key}"),
            Self::UnknownField(field) => write!(f, "unknown field: {field}"),
        }
    }
}

impl std::error::Error for EngineeringMemoryError {}

/// 中间 JSON 类型：递归检查所有层级的重复键。
#[derive(Debug)]
enum StrictValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<StrictValue>),
    Object(BTreeMap<String, StrictValue>),
}

impl StrictValue {
    fn into_json(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(value),
            Self::Number(value) => Value::Number(value),
            Self::String(value) => Value::String(value),
            Self::Array(values) => Value::Array(values.into_iter().map(Self::into_json).collect()),
            Self::Object(values) => Value::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (key, value.into_json()))
                    .collect(),
            ),
        }
    }
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};

        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::Null)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::Null)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Number::from_f64(value)
                    .map(StrictValue::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue::String(value))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(StrictValue::Array(values))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut values = BTreeMap::new();

                while let Some((key, value)) = map.next_entry::<String, StrictValue>()? {
                    if values.contains_key(&key) {
                        return Err(A::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    values.insert(key, value);
                }

                Ok(StrictValue::Object(values))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

impl EngineeringMemory {
    /// 严格解析 MA MemoryEntry JSON。
    ///
    /// work_item_id 缺失时按 MA 的兼容约定解释为 None。
    pub fn parse_strict(raw: &[u8]) -> Result<Self, EngineeringMemoryError> {
        let mut deserializer = serde_json::Deserializer::from_slice(raw);

        let strict = StrictValue::deserialize(&mut deserializer).map_err(|error| {
            let message = error.to_string();
            if let Some(key) = message.strip_prefix("duplicate JSON key: ") {
                EngineeringMemoryError::DuplicateKey(key.to_owned())
            } else {
                EngineeringMemoryError::InvalidJson(message)
            }
        })?;

        deserializer
            .end()
            .map_err(|error| EngineeringMemoryError::InvalidJson(error.to_string()))?;

        let value = strict.into_json();

        let memory: Self = serde_json::from_value(value).map_err(|error| {
            let message = error.to_string();

            if message.contains("unknown field") {
                EngineeringMemoryError::UnknownField(message)
            } else {
                EngineeringMemoryError::InvalidJson(message)
            }
        })?;

        memory.validate()?;
        Ok(memory)
    }

    /// 验证 MA MemoryEntry 的字段约束。
    ///
    /// created_at 和 last_accessed 使用 bmcp-protocol 统一的严格
    /// RFC3339 UTC 判定，不接受小写 T/Z 或时区偏移。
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

        if self.content.trim().is_empty() {
            return Err(EngineeringMemoryError::InvalidField("content"));
        }

        if self.created_at.trim().is_empty() {
            return Err(EngineeringMemoryError::InvalidField("created_at"));
        }

        if !crate::validate::is_rfc3339_utc_timestamp(&self.created_at) {
            return Err(EngineeringMemoryError::InvalidField("created_at"));
        }

        if self.last_accessed.trim().is_empty() {
            return Err(EngineeringMemoryError::InvalidField("last_accessed"));
        }

        if !crate::validate::is_rfc3339_utc_timestamp(&self.last_accessed) {
            return Err(EngineeringMemoryError::InvalidField("last_accessed"));
        }

        if self.access_count < 0 {
            return Err(EngineeringMemoryError::InvalidAccessCount);
        }

        if let Some(embedding) = &self.embedding {
            if embedding.is_empty() || embedding.iter().any(|value| !value.is_finite()) {
                return Err(EngineeringMemoryError::InvalidEmbedding);
            }
        }

        Ok(())
    }

    /// 对固定字段顺序的 JSON 表示计算 SHA-256。
    ///
    /// metadata 对象由 serde_json 的有序 Map 表示，
    /// 因此相同数据结构得到稳定序列化结果。
    pub fn digest(&self) -> Result<String, EngineeringMemoryError> {
        self.validate()?;

        let bytes = serde_json::to_vec(self)
            .map_err(|error| EngineeringMemoryError::InvalidJson(error.to_string()))?;

        let digest = Sha256::digest(bytes);

        let mut output = String::with_capacity(64);
        for byte in digest {
            use fmt::Write;
            write!(&mut output, "{byte:02x}")
                .map_err(|error| EngineeringMemoryError::InvalidJson(error.to_string()))?;
        }

        Ok(output)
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

    // 拒绝 nil UUID：去掉连字符后必须至少存在一个非零字符。
    bytes
        .iter()
        .filter(|&&byte| byte != b'-')
        .any(|&byte| byte != b'0')
}
