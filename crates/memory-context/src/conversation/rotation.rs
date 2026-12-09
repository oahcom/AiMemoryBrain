//! Pure High-Cache conversation tail rotation.
//!
//! High-Cache rotation retains only the newest configured number of
//! conversation turns. The stable prefix is dropped without modifying
//! or splitting any retained turn.
//!
//! A `ConversationTurn` is the indivisible rotation unit. Its user message,
//! assistant message, text segments, and complete tool exchanges always
//! remain together.

use memory_domain::conversation::ConversationTurn;

/// Explicit limits for High-Cache tail rotation.
///
/// The caller must provide the calibrated maximum number of turns.
/// No implicit default is provided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationLimits {
    /// Maximum number of newest conversation turns to retain.
    pub max_turns: usize,
}

/// Result of a High-Cache tail rotation.
///
/// Both collections preserve their original relative ordering.
///
/// - `kept` contains the newest turns within the configured limit.
/// - `dropped` contains the oldest turns exceeding that limit.
///
/// Each turn is transferred as a complete value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationOutcome {
    /// Newest turns retained in their original relative order.
    pub kept: Vec<ConversationTurn>,

    /// Oldest turns removed in their original relative order.
    pub dropped: Vec<ConversationTurn>,
}

/// Rotates a conversation into a retained newest tail and a dropped prefix.
///
/// The algorithm:
///
/// - Retains the newest `limits.max_turns` complete turns.
/// - Drops the oldest excess turns.
/// - Preserves the original relative ordering of both collections.
/// - Never splits a `ConversationTurn` or any assistant segment.
/// - Never separates a `ToolCall` from its associated `ToolResult`.
///
/// Boundary behavior:
///
/// - `max_turns == 0`: drops every turn.
/// - `max_turns == turns.len()`: retains every turn.
/// - `max_turns > turns.len()`: retains every turn.
///
/// This operation is deterministic and has no storage, clock, randomness,
/// or external dependencies.
///
/// # Arguments
///
/// * `turns` - Complete conversation turns in their original order.
/// * `limits` - Explicit High-Cache retention limits.
///
/// # Returns
///
/// A `RotationOutcome` containing the retained newest tail and dropped
/// oldest prefix.
pub fn rotate_high_cache_tail(
    turns: Vec<ConversationTurn>,
    limits: &RotationLimits,
) -> RotationOutcome {
    let drop_count = turns.len().saturating_sub(limits.max_turns);

    let mut dropped = Vec::with_capacity(drop_count);
    let mut kept = Vec::with_capacity(turns.len().saturating_sub(drop_count));

    for (index, turn) in turns.into_iter().enumerate() {
        if index < drop_count {
            dropped.push(turn);
        } else {
            kept.push(turn);
        }
    }

    RotationOutcome { kept, dropped }
}
