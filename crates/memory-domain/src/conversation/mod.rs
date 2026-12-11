//! Domain-owned conversation primitives.
//!
//! A conversation turn is one complete User/Assistant exchange, so role
//! alternation is structural. `ToolCall`/`ToolResult` exist separately, but only
//! a validated [`ToolExchange`] can enter an assistant message; pairing is
//! enforced at construction and again on deserialization.

mod role;
mod tool_exchange;
mod turn;

pub use role::*;
pub use tool_exchange::*;
pub use turn::*;
