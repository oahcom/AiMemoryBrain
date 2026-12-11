//! Closed conversation role set.

use serde::{Deserialize, Serialize};

/// Role of the speaker inside one conversation turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConversationRole {
    /// The human or host-side request.
    User,
    /// The model-side answer.
    Assistant,
}
