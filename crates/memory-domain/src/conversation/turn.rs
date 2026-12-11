//! One complete User/Assistant conversation turn.

use serde::{Deserialize, Serialize};

use super::tool_exchange::ToolExchange;

/// The user half of a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMessage {
    content: String,
}

impl UserMessage {
    /// Builds a user message from its content.
    pub fn new(content: String) -> Self {
        Self { content }
    }

    /// Returns the message content.
    pub fn content(&self) -> &str {
        &self.content
    }
}

/// One ordered piece of an assistant message.
///
/// Tool traffic is only reachable through [`ToolExchange`], so a segment can
/// never hold a lone call or a lone result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssistantSegment {
    /// Assistant prose.
    Text(String),
    /// A paired tool call and result.
    ToolExchange(ToolExchange),
}

/// The assistant half of a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantMessage {
    segments: Vec<AssistantSegment>,
}

impl AssistantMessage {
    /// Builds an assistant message from its ordered segments.
    pub fn new(segments: Vec<AssistantSegment>) -> Self {
        Self { segments }
    }

    /// Returns the ordered segments.
    pub fn segments(&self) -> &[AssistantSegment] {
        &self.segments
    }
}

/// One complete User/Assistant exchange.
///
/// The field pair is the ordering invariant: roles alternate by construction,
/// and a turn can hold neither two consecutive user messages nor an assistant
/// message without a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    user: UserMessage,
    assistant: AssistantMessage,
}

impl ConversationTurn {
    /// Builds a turn from its two halves.
    pub fn new(user: UserMessage, assistant: AssistantMessage) -> Self {
        Self { user, assistant }
    }

    /// Returns the user half.
    pub fn user(&self) -> &UserMessage {
        &self.user
    }

    /// Returns the assistant half.
    pub fn assistant(&self) -> &AssistantMessage {
        &self.assistant
    }
}
