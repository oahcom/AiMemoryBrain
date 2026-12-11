//! Tool call, tool result, and their inseparable pairing.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Maximum JSON nesting depth allowed for tool arguments and outputs.
pub const MAX_TOOL_JSON_DEPTH: usize = 32;

/// Maximum serialized UTF-8 byte length allowed for tool arguments and outputs (256 KiB).
pub const MAX_TOOL_JSON_BYTES: usize = 256 * 1024;

fn validate_json_bounds(value: &serde_json::Value) -> Result<(), ToolExchangeError> {
    // Explicit-stack iterative depth check (no recursion).
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(value, 1)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_TOOL_JSON_DEPTH {
            return Err(ToolExchangeError::JsonDepthExceeded {
                max_depth: MAX_TOOL_JSON_DEPTH,
            });
        }
        match current {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }

    let encoded_len = serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if encoded_len > MAX_TOOL_JSON_BYTES {
        return Err(ToolExchangeError::JsonPayloadTooLarge {
            actual_bytes: encoded_len,
            max_bytes: MAX_TOOL_JSON_BYTES,
        });
    }

    Ok(())
}

/// One tool invocation requested by the assistant.
///
/// Fields are private so a caller cannot rewrite `call_id` after construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCall {
    call_id: String,
    tool_name: String,
    arguments: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallRepr {
    call_id: String,
    tool_name: String,
    arguments: serde_json::Value,
}

impl<'de> Deserialize<'de> for ToolCall {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let repr = ToolCallRepr::deserialize(deserializer)?;

        ToolCall::new(repr.call_id, repr.tool_name, repr.arguments)
            .map_err(|error| serde::de::Error::custom(format!("{error}")))
    }
}

impl ToolCall {
    /// Builds a tool call. Empty/whitespace identifiers and unbounded JSON
    /// payloads are rejected.
    pub fn new(
        call_id: String,
        tool_name: String,
        arguments: serde_json::Value,
    ) -> Result<Self, ToolExchangeError> {
        if call_id.trim().is_empty() {
            return Err(ToolExchangeError::EmptyCallId);
        }

        if tool_name.trim().is_empty() {
            return Err(ToolExchangeError::EmptyToolName);
        }

        validate_json_bounds(&arguments)?;

        Ok(Self {
            call_id,
            tool_name,
            arguments,
        })
    }

    /// Returns the provider-issued call identifier.
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// Returns the requested tool name.
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the raw argument payload.
    pub fn arguments(&self) -> &serde_json::Value {
        &self.arguments
    }
}

/// One tool result returned for a [`ToolCall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolResult {
    call_id: String,
    output: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolResultRepr {
    call_id: String,
    output: serde_json::Value,
}

impl<'de> Deserialize<'de> for ToolResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let repr = ToolResultRepr::deserialize(deserializer)?;

        ToolResult::new(repr.call_id, repr.output)
            .map_err(|error| serde::de::Error::custom(format!("{error}")))
    }
}

impl ToolResult {
    /// Builds a tool result. Empty/whitespace identifiers and unbounded JSON
    /// payloads are rejected.
    pub fn new(call_id: String, output: serde_json::Value) -> Result<Self, ToolExchangeError> {
        if call_id.trim().is_empty() {
            return Err(ToolExchangeError::EmptyCallId);
        }

        validate_json_bounds(&output)?;

        Ok(Self { call_id, output })
    }

    /// Returns the call identifier this result answers.
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// Returns the raw result payload.
    pub fn output(&self) -> &serde_json::Value {
        &self.output
    }
}

/// Rejection reasons for tool exchange construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolExchangeError {
    /// The call identifier is empty.
    EmptyCallId,
    /// The tool name is empty.
    EmptyToolName,
    /// The result answers a different call identifier.
    CallIdMismatch {
        /// Identifier carried by the call.
        expected: String,
        /// Identifier carried by the result.
        actual: String,
    },
    /// A duplicate `call_id` was observed across exchanges.
    DuplicateCallId(String),
    /// A JSON payload exceeded [`MAX_TOOL_JSON_DEPTH`].
    JsonDepthExceeded { max_depth: usize },
    /// A JSON payload exceeded [`MAX_TOOL_JSON_BYTES`].
    JsonPayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
}

impl std::fmt::Display for ToolExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCallId => f.write_str("tool call_id must not be empty"),
            Self::EmptyToolName => f.write_str("tool_name must not be empty"),
            Self::CallIdMismatch { expected, actual } => {
                write!(
                    f,
                    "tool result call_id mismatch: expected '{expected}', got '{actual}'"
                )
            }
            Self::DuplicateCallId(id) => write!(f, "duplicate tool call_id '{id}'"),
            Self::JsonDepthExceeded { max_depth } => {
                write!(
                    f,
                    "tool JSON payload exceeds maximum nesting depth of {max_depth}"
                )
            }
            Self::JsonPayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "tool JSON payload of {actual_bytes} bytes exceeds maximum of {max_bytes} bytes"
            ),
        }
    }
}

impl std::error::Error for ToolExchangeError {}

/// A call and its result, validated as one indivisible unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolExchange {
    call: ToolCall,
    result: ToolResult,
}

impl ToolExchange {
    /// Pairs a call with its result.
    pub fn new(call: ToolCall, result: ToolResult) -> Result<Self, ToolExchangeError> {
        Self::validate_pairing(&call, &result)?;

        Ok(Self { call, result })
    }

    /// Checks that the result answers exactly this call.
    pub fn validate_pairing(call: &ToolCall, result: &ToolResult) -> Result<(), ToolExchangeError> {
        if call.call_id() != result.call_id() {
            return Err(ToolExchangeError::CallIdMismatch {
                expected: call.call_id().to_owned(),
                actual: result.call_id().to_owned(),
            });
        }

        Ok(())
    }

    /// Rejects duplicate `call_id` values across a slice of tool exchanges.
    pub fn validate_unique_call_ids(exchanges: &[ToolExchange]) -> Result<(), ToolExchangeError> {
        let mut seen = BTreeSet::new();
        for exchange in exchanges {
            let id = exchange.call().call_id();
            if !seen.insert(id) {
                return Err(ToolExchangeError::DuplicateCallId(id.to_owned()));
            }
        }
        Ok(())
    }

    /// Returns the call half of the pair.
    pub fn call(&self) -> &ToolCall {
        &self.call
    }

    /// Returns the result half of the pair.
    pub fn result(&self) -> &ToolResult {
        &self.result
    }
}

/// Unvalidated transport shape used only by the deserializer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolExchangeRepr {
    call: ToolCall,
    result: ToolResult,
}

impl TryFrom<ToolExchangeRepr> for ToolExchange {
    type Error = ToolExchangeError;

    fn try_from(value: ToolExchangeRepr) -> Result<Self, Self::Error> {
        ToolExchange::new(value.call, value.result)
    }
}

impl<'de> Deserialize<'de> for ToolExchange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let repr = ToolExchangeRepr::deserialize(deserializer)?;

        ToolExchange::try_from(repr).map_err(|error| serde::de::Error::custom(format!("{error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_excessive_json_nesting_depth() {
        let mut deep = serde_json::json!(1);
        for _ in 0..=MAX_TOOL_JSON_DEPTH {
            deep = serde_json::json!([deep]);
        }
        assert_eq!(
            ToolCall::new("c-1".into(), "search".into(), deep.clone()),
            Err(ToolExchangeError::JsonDepthExceeded {
                max_depth: MAX_TOOL_JSON_DEPTH
            })
        );
        assert_eq!(
            ToolResult::new("c-1".into(), deep),
            Err(ToolExchangeError::JsonDepthExceeded {
                max_depth: MAX_TOOL_JSON_DEPTH
            })
        );
    }

    #[test]
    fn rejects_duplicate_call_ids_and_unknown_fields() {
        let c1 = ToolCall::new("dup".into(), "t".into(), serde_json::json!({})).unwrap();
        let r1 = ToolResult::new("dup".into(), serde_json::json!({})).unwrap();
        let e1 = ToolExchange::new(c1.clone(), r1.clone()).unwrap();
        let e2 = ToolExchange::new(c1, r1).unwrap();
        assert_eq!(
            ToolExchange::validate_unique_call_ids(&[e1, e2]),
            Err(ToolExchangeError::DuplicateCallId("dup".into()))
        );

        let extra_json = r#"{"call_id":"c-1","tool_name":"t","arguments":{},"extra":1}"#;
        assert!(serde_json::from_str::<ToolCall>(extra_json).is_err());
    }
}
