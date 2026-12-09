//! Conversation-level context operations.
//!
//! This module provides pure operations over complete conversation turns.
//! High-Cache rotation preserves whole turns as indivisible units, including
//! all assistant segments and their associated tool exchanges.

pub mod rotation;

pub use rotation::{rotate_high_cache_tail, RotationLimits, RotationOutcome};
