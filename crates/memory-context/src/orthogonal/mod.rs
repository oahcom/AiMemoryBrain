//! Orthogonal context objects.
//!
//! Memory projection, thinking history, forget and authorization currentness,
//! and cache policy are four independent objects. They are not merged into
//! ContextTier and do not change existing context budget or selection semantics.

pub mod cache_policy;
pub mod forget_currentness;
pub mod memory_projection;
pub mod thinking_view;
