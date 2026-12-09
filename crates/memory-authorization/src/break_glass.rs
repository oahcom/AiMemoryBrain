use memory_domain::OpaqueId;

use crate::{
    AuthorizationAudience, AuthorizationOperation, AuthorizationResourceRef, PrincipalRef, ScopeSet,
};

pub const MAX_BREAK_GLASS_LIFETIME_SECS: u64 = 900;
pub const MAX_ORDINARY_LEASE_SECS: u64 = 3600;
const _: () = assert!(MAX_BREAK_GLASS_LIFETIME_SECS < MAX_ORDINARY_LEASE_SECS);

pub const REQUIRED_APPROVER_COUNT: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BreakGlassGrantRef(pub OpaqueId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakGlassObligation {
    Audit,
    NotifySecurity,
    Review,
    RevokeAfterUse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassGrant {
    pub grant_ref: BreakGlassGrantRef,
    pub principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub audience: AuthorizationAudience,
    pub scope_set: ScopeSet,
    pub reason: String,
    pub approvers: Vec<PrincipalRef>,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub obligations: Vec<BreakGlassObligation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakGlassError {
    InvalidReason,
    InvalidLifetime,
    NotYetValid,
    Expired,
    InsufficientApprovers,
    DuplicateApprover,
    RequestingPrincipalApproved,
    PrincipalMismatch,
    OperationMismatch,
    ResourceMismatch,
    AudienceMismatch,
    ScopeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassAuditRecord {
    pub grant_ref: BreakGlassGrantRef,
    pub principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub audience: AuthorizationAudience,
    pub scope_set: ScopeSet,
    pub approver_count: usize,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub obligations: Vec<BreakGlassObligation>,
}

#[allow(clippy::too_many_arguments)]
pub fn validate_break_glass(
    grant: &BreakGlassGrant,
    principal: &PrincipalRef,
    operation: &AuthorizationOperation,
    resource: &AuthorizationResourceRef,
    audience: &AuthorizationAudience,
    scope_set: &ScopeSet,
    now_secs: u64,
) -> Result<BreakGlassAuditRecord, BreakGlassError> {
    if grant
        .reason
        .chars()
        .filter(|character| !character.is_whitespace())
        .count()
        < 16
    {
        return Err(BreakGlassError::InvalidReason);
    }

    let lifetime = grant
        .expires_at_secs
        .checked_sub(grant.issued_at_secs)
        .ok_or(BreakGlassError::InvalidLifetime)?;

    if lifetime == 0 || lifetime > MAX_BREAK_GLASS_LIFETIME_SECS {
        return Err(BreakGlassError::InvalidLifetime);
    }
    if now_secs < grant.issued_at_secs {
        return Err(BreakGlassError::NotYetValid);
    }
    if now_secs >= grant.expires_at_secs {
        return Err(BreakGlassError::Expired);
    }

    if grant.approvers.len() < REQUIRED_APPROVER_COUNT {
        return Err(BreakGlassError::InsufficientApprovers);
    }

    for (index, approver) in grant.approvers.iter().enumerate() {
        if approver == principal {
            return Err(BreakGlassError::RequestingPrincipalApproved);
        }
        if grant.approvers[..index].contains(approver) {
            return Err(BreakGlassError::DuplicateApprover);
        }
    }

    if &grant.principal != principal {
        return Err(BreakGlassError::PrincipalMismatch);
    }
    if &grant.operation != operation {
        return Err(BreakGlassError::OperationMismatch);
    }
    if &grant.resource != resource {
        return Err(BreakGlassError::ResourceMismatch);
    }
    if &grant.audience != audience {
        return Err(BreakGlassError::AudienceMismatch);
    }
    if &grant.scope_set != scope_set {
        return Err(BreakGlassError::ScopeMismatch);
    }

    Ok(BreakGlassAuditRecord {
        grant_ref: grant.grant_ref.clone(),
        principal: grant.principal.clone(),
        operation: grant.operation,
        resource: grant.resource.clone(),
        audience: grant.audience.clone(),
        scope_set: grant.scope_set.clone(),
        approver_count: grant.approvers.len(),
        issued_at_secs: grant.issued_at_secs,
        expires_at_secs: grant.expires_at_secs,
        obligations: grant.obligations.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{OpaqueId, ScopeKind, ScopeRef};

    fn principal(value: &str) -> PrincipalRef {
        PrincipalRef::new(value).unwrap()
    }

    fn resource() -> AuthorizationResourceRef {
        AuthorizationResourceRef::new("resource-1").unwrap()
    }

    fn audience() -> AuthorizationAudience {
        AuthorizationAudience::new("audience-1").unwrap()
    }

    fn scope_set(namespace: &str) -> ScopeSet {
        ScopeSet::new(vec![ScopeRef {
            scope_id: OpaqueId::new("u1").unwrap(),
            scope_kind: ScopeKind::User,
            namespace_key: namespace.into(),
        }])
        .unwrap()
    }

    fn grant() -> BreakGlassGrant {
        BreakGlassGrant {
            grant_ref: BreakGlassGrantRef(OpaqueId::new("grant-1").unwrap()),
            principal: principal("requester"),
            operation: AuthorizationOperation::MemoryReadVersion,
            resource: resource(),
            audience: audience(),
            scope_set: scope_set("ns-u1"),
            reason: "Emergency recovery access".into(),
            approvers: vec![principal("approver-1"), principal("approver-2")],
            issued_at_secs: 100,
            expires_at_secs: 200,
            obligations: vec![BreakGlassObligation::Audit],
        }
    }

    fn validate(
        grant: &BreakGlassGrant,
        principal: &PrincipalRef,
        scope: &ScopeSet,
        now: u64,
    ) -> Result<BreakGlassAuditRecord, BreakGlassError> {
        validate_break_glass(
            grant,
            principal,
            &AuthorizationOperation::MemoryReadVersion,
            &resource(),
            &audience(),
            scope,
            now,
        )
    }

    #[test]
    fn break_glass_valid_grant_succeeds() {
        let grant = grant();
        let result = validate(&grant, &principal("requester"), &scope_set("ns-u1"), 150);

        let audit = result.unwrap();
        assert_eq!(audit.approver_count, 2);
        assert_eq!(audit.issued_at_secs, 100);
        assert_eq!(audit.expires_at_secs, 200);
    }

    #[test]
    fn break_glass_rejects_short_reason() {
        let mut grant = grant();
        grant.reason = "too short".into();

        assert_eq!(
            validate(&grant, &principal("requester"), &scope_set("ns-u1"), 150),
            Err(BreakGlassError::InvalidReason)
        );
    }

    #[test]
    fn break_glass_rejects_lifetime_over_limit() {
        let mut grant = grant();
        grant.expires_at_secs = grant.issued_at_secs + MAX_BREAK_GLASS_LIFETIME_SECS + 1;

        assert_eq!(
            validate(&grant, &principal("requester"), &scope_set("ns-u1"), 150),
            Err(BreakGlassError::InvalidLifetime)
        );
    }

    #[test]
    fn break_glass_rejects_expired_and_not_yet_valid_grants() {
        let grant = grant();

        assert_eq!(
            validate(&grant, &principal("requester"), &scope_set("ns-u1"), 99),
            Err(BreakGlassError::NotYetValid)
        );
        assert_eq!(
            validate(&grant, &principal("requester"), &scope_set("ns-u1"), 200),
            Err(BreakGlassError::Expired)
        );
    }

    #[test]
    fn break_glass_rejects_insufficient_duplicate_and_self_approvers() {
        let mut insufficient = grant();
        insufficient.approvers.truncate(1);
        assert_eq!(
            validate(
                &insufficient,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
            ),
            Err(BreakGlassError::InsufficientApprovers)
        );

        let mut duplicate = grant();
        duplicate.approvers = vec![principal("approver-1"), principal("approver-1")];
        assert_eq!(
            validate(
                &duplicate,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
            ),
            Err(BreakGlassError::DuplicateApprover)
        );

        let mut self_approved = grant();
        self_approved.approvers = vec![principal("requester"), principal("approver-2")];
        assert_eq!(
            validate(
                &self_approved,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
            ),
            Err(BreakGlassError::RequestingPrincipalApproved)
        );
    }

    #[test]
    fn break_glass_rejects_principal_mismatch() {
        let grant = grant();

        assert_eq!(
            validate(
                &grant,
                &principal("different-requester"),
                &scope_set("ns-u1"),
                150,
            ),
            Err(BreakGlassError::PrincipalMismatch)
        );
    }

    #[test]
    fn break_glass_rejects_scope_mismatch() {
        let grant = grant();

        assert_eq!(
            validate(&grant, &principal("requester"), &scope_set("ns-other"), 150),
            Err(BreakGlassError::ScopeMismatch)
        );
    }
}
