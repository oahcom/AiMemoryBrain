use memory_domain::OpaqueId;

use crate::{AuthorizationError, AuthorizationOperation, PermissionEpoch};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    Authorized,
    Unauthenticated,
    IdentityMismatch,
    IssuerUntrusted,
    DelegationInvalid,
    ScopeRequired,
    ScopeMismatch,
    PermissionDenied,
    PolicyUnavailable,
    PermissionEpochStale,
    DecisionRevoked,
    ForgetFenceActive,
    RetentionBlocked,
    AudienceMismatch,
    AuthorizationIndeterminate,
    EpochUncertain,
    RevocationGap,
    DelegationEpochSuperseded,
    SessionExpired,
    ScopeBindingInvalidated,
    BreakGlassExpired,
}

impl ReasonCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "AUTHORIZED",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::IdentityMismatch => "IDENTITY_MISMATCH",
            Self::IssuerUntrusted => "ISSUER_UNTRUSTED",
            Self::DelegationInvalid => "DELEGATION_INVALID",
            Self::ScopeRequired => "SCOPE_REQUIRED",
            Self::ScopeMismatch => "SCOPE_MISMATCH",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::PolicyUnavailable => "POLICY_UNAVAILABLE",
            Self::PermissionEpochStale => "PERMISSION_EPOCH_STALE",
            Self::DecisionRevoked => "DECISION_REVOKED",
            Self::ForgetFenceActive => "FORGET_FENCE_ACTIVE",
            Self::RetentionBlocked => "RETENTION_BLOCKED",
            Self::AudienceMismatch => "AUDIENCE_MISMATCH",
            Self::AuthorizationIndeterminate => "AUTHORIZATION_INDETERMINATE",
            Self::EpochUncertain => "EPOCH_UNCERTAIN",
            Self::RevocationGap => "REVOCATION_GAP",
            Self::DelegationEpochSuperseded => "DELEGATION_EPOCH_SUPERSEDED",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::ScopeBindingInvalidated => "SCOPE_BINDING_INVALIDATED",
            Self::BreakGlassExpired => "BREAK_GLASS_EXPIRED",
        }
    }

    /// Parses a stable wire name. Unknown values return `None`; they are never
    /// collapsed into a generic code.
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "UNAUTHENTICATED" => Some(Self::Unauthenticated),
            "IDENTITY_MISMATCH" => Some(Self::IdentityMismatch),
            "ISSUER_UNTRUSTED" => Some(Self::IssuerUntrusted),
            "DELEGATION_INVALID" => Some(Self::DelegationInvalid),
            "SCOPE_REQUIRED" => Some(Self::ScopeRequired),
            "SCOPE_MISMATCH" => Some(Self::ScopeMismatch),
            "PERMISSION_DENIED" => Some(Self::PermissionDenied),
            "POLICY_UNAVAILABLE" => Some(Self::PolicyUnavailable),
            "PERMISSION_EPOCH_STALE" => Some(Self::PermissionEpochStale),
            "FORGET_FENCE_ACTIVE" => Some(Self::ForgetFenceActive),
            "RETENTION_BLOCKED" => Some(Self::RetentionBlocked),
            "AUDIENCE_MISMATCH" => Some(Self::AudienceMismatch),
            "AUTHORIZATION_INDETERMINATE" => Some(Self::AuthorizationIndeterminate),
            "EPOCH_UNCERTAIN" => Some(Self::EpochUncertain),
            "REVOCATION_GAP" => Some(Self::RevocationGap),
            "DELEGATION_EPOCH_SUPERSEDED" => Some(Self::DelegationEpochSuperseded),
            "SESSION_EXPIRED" => Some(Self::SessionExpired),
            "SCOPE_BINDING_INVALIDATED" => Some(Self::ScopeBindingInvalidated),
            "BREAK_GLASS_EXPIRED" => Some(Self::BreakGlassExpired),
            _ => None,
        }
    }
}

impl From<&AuthorizationError> for ReasonCode {
    fn from(error: &AuthorizationError) -> Self {
        match error {
            AuthorizationError::MissingDecision => Self::Unauthenticated,
            AuthorizationError::Denied => Self::PermissionDenied,
            AuthorizationError::Indeterminate => Self::AuthorizationIndeterminate,
            AuthorizationError::ScopeNotGranted => Self::ScopeRequired,
            AuthorizationError::PrincipalMismatch => Self::IdentityMismatch,
            AuthorizationError::OperationMismatch => Self::PermissionDenied,
            AuthorizationError::ResourceMismatch => Self::PermissionDenied,
            AuthorizationError::AudienceMismatch => Self::AudienceMismatch,
            AuthorizationError::EpochStale => Self::PermissionEpochStale,
            AuthorizationError::DecisionExpired => Self::AuthorizationIndeterminate,
            AuthorizationError::DecisionRevoked => Self::DecisionRevoked,
            AuthorizationError::ReplayDetected => Self::DelegationInvalid,
            AuthorizationError::AuthorityUnavailable => Self::PolicyUnavailable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditRecordError {
    InvalidScopeFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationAuditRecord {
    pub decision_id: OpaqueId,
    pub policy_version: OpaqueId,
    pub permission_epoch: PermissionEpoch,
    pub actor_ref_id: OpaqueId,
    pub issuer_ref_id: OpaqueId,
    pub action: AuthorizationOperation,
    pub resource_class: &'static str,
    pub scope_fingerprint: String,
    pub allowed: bool,
    pub reason_code: ReasonCode,
}

impl AuthorizationAuditRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        decision_id: OpaqueId,
        policy_version: OpaqueId,
        permission_epoch: PermissionEpoch,
        actor_ref_id: OpaqueId,
        issuer_ref_id: OpaqueId,
        action: AuthorizationOperation,
        resource_class: &'static str,
        scope_fingerprint: String,
        allowed: bool,
        reason_code: ReasonCode,
    ) -> Result<Self, AuditRecordError> {
        if !valid_scope_fingerprint(&scope_fingerprint) {
            return Err(AuditRecordError::InvalidScopeFingerprint);
        }

        Ok(Self {
            decision_id,
            policy_version,
            permission_epoch,
            actor_ref_id,
            issuer_ref_id,
            action,
            resource_class,
            scope_fingerprint,
            allowed,
            reason_code,
        })
    }
}

fn valid_scope_fingerprint(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_fingerprint_accepts_ascii_hex() {
        assert!(valid_scope_fingerprint("a0B19f"));
    }

    #[test]
    fn audit_fingerprint_rejects_empty_value() {
        assert!(!valid_scope_fingerprint(""));
    }

    #[test]
    fn audit_fingerprint_rejects_non_hex() {
        assert!(!valid_scope_fingerprint("12xz"));
    }

    #[test]
    fn audit_reason_code_has_stable_wire_name() {
        assert_eq!(
            ReasonCode::PermissionEpochStale.as_str(),
            "PERMISSION_EPOCH_STALE"
        );
    }

    #[test]
    fn audit_error_mapping_is_stable() {
        assert_eq!(
            ReasonCode::from(&AuthorizationError::Denied),
            ReasonCode::PermissionDenied
        );
        assert_eq!(
            ReasonCode::from(&AuthorizationError::AudienceMismatch),
            ReasonCode::AudienceMismatch
        );
    }

    const ALL_WIRE_CODES: [&str; 19] = [
        "UNAUTHENTICATED",
        "IDENTITY_MISMATCH",
        "ISSUER_UNTRUSTED",
        "DELEGATION_INVALID",
        "SCOPE_REQUIRED",
        "SCOPE_MISMATCH",
        "PERMISSION_DENIED",
        "POLICY_UNAVAILABLE",
        "PERMISSION_EPOCH_STALE",
        "FORGET_FENCE_ACTIVE",
        "RETENTION_BLOCKED",
        "AUDIENCE_MISMATCH",
        "AUTHORIZATION_INDETERMINATE",
        "EPOCH_UNCERTAIN",
        "REVOCATION_GAP",
        "DELEGATION_EPOCH_SUPERSEDED",
        "SESSION_EXPIRED",
        "SCOPE_BINDING_INVALIDATED",
        "BREAK_GLASS_EXPIRED",
    ];

    #[test]
    fn audit_reason_code_from_wire_roundtrips_every_code() {
        for wire in ALL_WIRE_CODES {
            let code = ReasonCode::from_wire(wire).expect("declared wire code must parse");
            assert_eq!(code.as_str(), wire);
        }
        assert_eq!(
            ReasonCode::from_wire("EPOCH_UNCERTAIN"),
            Some(ReasonCode::EpochUncertain)
        );
    }

    #[test]
    fn audit_reason_code_from_wire_rejects_unknown_values() {
        assert_eq!(ReasonCode::from_wire("NOT_A_REASON"), None);
        assert_eq!(ReasonCode::from_wire(""), None);
        assert_eq!(ReasonCode::from_wire("permission_denied"), None);
    }

    #[test]
    fn audit_all_wire_names_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for wire in ALL_WIRE_CODES {
            assert!(seen.insert(wire), "duplicate wire code {wire}");
            assert_eq!(ReasonCode::from_wire(wire).unwrap().as_str(), wire);
        }
        assert_eq!(seen.len(), 19);
    }

    #[test]
    fn audit_new_reason_codes_have_stable_literals() {
        assert_eq!(ReasonCode::EpochUncertain.as_str(), "EPOCH_UNCERTAIN");
        assert_eq!(ReasonCode::RevocationGap.as_str(), "REVOCATION_GAP");
        assert_eq!(
            ReasonCode::DelegationEpochSuperseded.as_str(),
            "DELEGATION_EPOCH_SUPERSEDED"
        );
        assert_eq!(ReasonCode::SessionExpired.as_str(), "SESSION_EXPIRED");
        assert_eq!(
            ReasonCode::ScopeBindingInvalidated.as_str(),
            "SCOPE_BINDING_INVALIDATED"
        );
        assert_eq!(
            ReasonCode::BreakGlassExpired.as_str(),
            "BREAK_GLASS_EXPIRED"
        );
    }

    #[test]
    fn audit_revocation_never_maps_to_forget_fence_active() {
        let reason = ReasonCode::from(&AuthorizationError::DecisionRevoked);
        assert_ne!(reason, ReasonCode::ForgetFenceActive);
        assert_eq!(reason, ReasonCode::DecisionRevoked);
        assert_eq!(reason.as_str(), "DECISION_REVOKED");
    }
}
