//! Tool call, tool result, and their inseparable pairing.

use serde::{Deserialize, Serialize};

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
            .map_err(|error| serde::de::Error::custom(format!("{error:?}")))
    }
}

impl ToolCall {
    /// Builds a tool call. Empty or whitespace-only identifiers are rejected.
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
            .map_err(|error| serde::de::Error::custom(format!("{error:?}")))
    }
}

impl ToolResult {
    /// Builds a tool result. Empty or whitespace-only identifiers are rejected.
    pub fn new(call_id: String, output: serde_json::Value) -> Result<Self, ToolExchangeError> {
        if call_id.trim().is_empty() {
            return Err(ToolExchangeError::EmptyCallId);
        }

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
}

/// A call and its result, validated as one indivisible unit.
///
/// This is the only representation of tool traffic that an assistant message
/// may hold, so a turn can never carry half an exchange.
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

        ToolExchange::try_from(repr).map_err(|error| serde::de::Error::custom(format!("{error:?}")))
    }
}
