//! Read-only forget and authorization currentness views.
//!
//! The authoritative forget and authorization ledgers remain owned by their
//! respective upper layers. This module provides snapshots and read-only
//! visibility decisions only; it exposes no mutation operations.
//!
//! This module does not change existing context budget or selection semantics.

use serde::{Deserialize, Serialize};

/// Read-only forget state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ForgetState {
    /// No forget operation is currently outstanding.
    Clear,
    /// A forget request is outstanding.
    Requested {
        /// Identifier of the forget request.
        request_id: String,
    },
    /// Forget processing has completed through a high-water mark.
    Completed {
        /// Authoritative completed high-water mark.
        high_water: u64,
    },
}

/// Read-only authorization state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AuthorizationState {
    /// Access is currently granted at the specified epoch.
    Granted {
        /// Authoritative authorization epoch.
        epoch: u64,
    },
    /// Access has been revoked.
    Revoked,
    /// Authorization currentness is not known.
    Unknown,
}

/// Snapshot of forget and authorization currentness.
///
/// The snapshot is supplied by an upper-layer authoritative ledger.
/// It is not itself an authority and cannot modify either state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CurrentnessSnapshot {
    /// Read-only forget state.
    pub forget: ForgetState,
    /// Read-only authorization state.
    pub authorization: AuthorizationState,
}

impl CurrentnessSnapshot {
    /// Returns whether the context is visible under this snapshot.
    ///
    /// Visibility requires a clear forget state and granted authorization.
    pub fn is_visible(&self) -> bool {
        matches!(self.forget, ForgetState::Clear)
            && matches!(self.authorization, AuthorizationState::Granted { .. })
    }

    /// Returns whether authorization or forget state requires rechecking.
    ///
    /// Outstanding forget requests and unknown authorization states require
    /// an authoritative recheck.
    pub fn requires_recheck(&self) -> bool {
        matches!(self.forget, ForgetState::Requested { .. })
            || matches!(self.authorization, AuthorizationState::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted_snapshot() -> CurrentnessSnapshot {
        CurrentnessSnapshot {
            forget: ForgetState::Clear,
            authorization: AuthorizationState::Granted { epoch: 7 },
        }
    }

    #[test]
    fn clear_and_granted_is_visible() {
        assert!(granted_snapshot().is_visible());
    }

    #[test]
    fn requested_forget_is_not_visible() {
        let snapshot = CurrentnessSnapshot {
            forget: ForgetState::Requested {
                request_id: "forget-1".to_owned(),
            },
            authorization: AuthorizationState::Granted { epoch: 7 },
        };

        assert!(!snapshot.is_visible());
        assert!(snapshot.requires_recheck());
    }

    #[test]
    fn completed_forget_is_not_visible() {
        let snapshot = CurrentnessSnapshot {
            forget: ForgetState::Completed { high_water: 12 },
            authorization: AuthorizationState::Granted { epoch: 7 },
        };

        assert!(!snapshot.is_visible());
        assert!(!snapshot.requires_recheck());
    }

    #[test]
    fn revoked_authorization_is_not_visible() {
        let snapshot = CurrentnessSnapshot {
            forget: ForgetState::Clear,
            authorization: AuthorizationState::Revoked,
        };

        assert!(!snapshot.is_visible());
        assert!(!snapshot.requires_recheck());
    }

    #[test]
    fn unknown_authorization_requires_recheck() {
        let snapshot = CurrentnessSnapshot {
            forget: ForgetState::Clear,
            authorization: AuthorizationState::Unknown,
        };

        assert!(!snapshot.is_visible());
        assert!(snapshot.requires_recheck());
    }
}
