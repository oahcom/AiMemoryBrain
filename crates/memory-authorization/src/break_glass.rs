use std::collections::HashSet;
use std::sync::Mutex;

use memory_domain::OpaqueId;
use serde_json::{json, Value};

use crate::audit::{AuditChainEntry, TamperEvidentAuditLog};
use crate::crypto::{SignatureAlgorithm, SignatureVerifier};
use crate::issuer_trust::{CredentialType, IssuerTrustError, IssuerTrustRegistry};
use crate::{
    AuthorizationAudience, AuthorizationOperation, AuthorizationResourceRef, PrincipalRef,
    ScopeSet, Timestamp,
};

pub const MAX_BREAK_GLASS_LIFETIME_SECS: u64 = 900;
pub const MAX_ORDINARY_LEASE_SECS: u64 = 3600;
const _: () = assert!(MAX_BREAK_GLASS_LIFETIME_SECS < MAX_ORDINARY_LEASE_SECS);

pub const REQUIRED_APPROVER_COUNT: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BreakGlassGrantRef(pub OpaqueId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BreakGlassObligation {
    Audit,
    NotifySecurity,
    Review,
    RevokeAfterUse,
}

impl BreakGlassObligation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "AUDIT",
            Self::NotifySecurity => "NOTIFY_SECURITY",
            Self::Review => "REVIEW",
            Self::RevokeAfterUse => "REVOKE_AFTER_USE",
        }
    }
}

/// Cryptographically signed approval from one independent break-glass approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassApproval {
    pub approver: PrincipalRef,
    pub issuer_id: OpaqueId,
    pub key_id: OpaqueId,
    pub algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassGrant {
    pub grant_ref: BreakGlassGrantRef,
    pub tenant_id: OpaqueId,
    pub principal: PrincipalRef,
    pub operation: AuthorizationOperation,
    pub resource: AuthorizationResourceRef,
    pub audience: AuthorizationAudience,
    pub scope_set: ScopeSet,
    pub reason: String,
    pub approvals: Vec<BreakGlassApproval>,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub obligations: Vec<BreakGlassObligation>,
}

impl BreakGlassGrant {
    /// Deterministic RFC 8785 JCS signing payload shared by all approvers.
    /// Deliberately excludes `approvals` so each approver signs the exact grant
    /// parameters independently.
    pub fn canonical_signing_payload(&self) -> Value {
        let mut scopes: Vec<String> = self
            .scope_set
            .scopes()
            .iter()
            .map(|scope| {
                format!(
                    "{:?}:{}:{}",
                    scope.scope_kind,
                    scope.scope_id.as_str(),
                    scope.namespace_key
                )
            })
            .collect();
        scopes.sort();
        scopes.dedup();

        let mut obligations: Vec<&'static str> = self
            .obligations
            .iter()
            .map(|obligation| obligation.as_str())
            .collect();
        obligations.sort_unstable();
        obligations.dedup();

        json!({
            "grant_ref": self.grant_ref.0.as_str(),
            "tenant_id": self.tenant_id.as_str(),
            "principal": self.principal.as_str(),
            "operation": format!("{:?}", self.operation),
            "resource": self.resource.as_str(),
            "audience": self.audience.as_str(),
            "scopes": scopes,
            "reason": self.reason,
            "issued_at_secs": self.issued_at_secs,
            "expires_at_secs": self.expires_at_secs,
            "obligations": obligations,
        })
    }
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
    MissingMandatoryObligation,
    ApprovalVerificationFailed(IssuerTrustError),
    AlreadyConsumed,
    GuardUnavailable,
    AuditChainFailure,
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
    pub audit_entry: AuditChainEntry,
}

/// Atomic single-use consumption guard for Break-Glass grants.
///
/// Fails closed if the internal lock is poisoned.
#[derive(Debug, Default)]
pub struct BreakGlassConsumptionGuard {
    consumed: Mutex<HashSet<BreakGlassGrantRef>>,
}

impl BreakGlassConsumptionGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn try_consume(&self, grant_ref: &BreakGlassGrantRef) -> Result<(), BreakGlassError> {
        let mut consumed = self
            .consumed
            .lock()
            .map_err(|_| BreakGlassError::GuardUnavailable)?;
        if !consumed.insert(grant_ref.clone()) {
            return Err(BreakGlassError::AlreadyConsumed);
        }
        Ok(())
    }

    fn rollback(&self, grant_ref: &BreakGlassGrantRef) {
        if let Ok(mut consumed) = self.consumed.lock() {
            consumed.remove(grant_ref);
        }
    }
}

/// Validates a Break-Glass grant with cryptographic dual-party approval,
/// enforces mandatory audit & revoke-after-use obligations, atomically consumes
/// the grant single-use, and appends a hash-chained audit record.
#[allow(clippy::too_many_arguments)]
pub fn validate_break_glass(
    grant: &BreakGlassGrant,
    principal: &PrincipalRef,
    operation: &AuthorizationOperation,
    resource: &AuthorizationResourceRef,
    audience: &AuthorizationAudience,
    scope_set: &ScopeSet,
    now_secs: u64,
    now_timestamp: &Timestamp,
    trust_registry: &IssuerTrustRegistry,
    verifier: &dyn SignatureVerifier,
    consumption_guard: &BreakGlassConsumptionGuard,
    audit_log: &TamperEvidentAuditLog,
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

    if !grant.obligations.contains(&BreakGlassObligation::Audit)
        || !grant
            .obligations
            .contains(&BreakGlassObligation::RevokeAfterUse)
    {
        return Err(BreakGlassError::MissingMandatoryObligation);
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

    if grant.approvals.len() < REQUIRED_APPROVER_COUNT {
        return Err(BreakGlassError::InsufficientApprovers);
    }

    let payload = grant.canonical_signing_payload();
    let mut seen_approvers = HashSet::with_capacity(grant.approvals.len());
    for approval in &grant.approvals {
        if &approval.approver == principal {
            return Err(BreakGlassError::RequestingPrincipalApproved);
        }
        if !seen_approvers.insert(approval.approver.clone()) {
            return Err(BreakGlassError::DuplicateApprover);
        }

        // Bind approver identity into the signed payload so one approver's
        // signature cannot be replayed under a different approver principal.
        let approver_payload = json!({
            "approver": approval.approver.as_str(),
            "grant": payload,
        });

        trust_registry
            .verify_signed_jcs(
                verifier,
                &approval.issuer_id,
                &grant.tenant_id,
                &grant.audience,
                CredentialType::BreakGlassApproval,
                &approval.key_id,
                approval.algorithm,
                now_timestamp,
                &approver_payload,
                &approval.signature,
            )
            .map_err(BreakGlassError::ApprovalVerificationFailed)?;
    }

    // Atomically consume the grant before emitting the audit receipt.
    consumption_guard.try_consume(&grant.grant_ref)?;

    let audit_event = json!({
        "grant_ref": grant.grant_ref.0.as_str(),
        "tenant_id": grant.tenant_id.as_str(),
        "principal": grant.principal.as_str(),
        "operation": format!("{:?}", grant.operation),
        "resource": grant.resource.as_str(),
        "audience": grant.audience.as_str(),
        "approver_count": grant.approvals.len(),
        "issued_at_secs": grant.issued_at_secs,
        "expires_at_secs": grant.expires_at_secs,
        "consumed_at_secs": now_secs,
    });

    let audit_entry = match audit_log.append_event("break_glass_consumed", &audit_event) {
        Ok(entry) => entry,
        Err(_) => {
            consumption_guard.rollback(&grant.grant_ref);
            return Err(BreakGlassError::AuditChainFailure);
        }
    };

    Ok(BreakGlassAuditRecord {
        grant_ref: grant.grant_ref.clone(),
        principal: grant.principal.clone(),
        operation: grant.operation,
        resource: grant.resource.clone(),
        audience: grant.audience.clone(),
        scope_set: grant.scope_set.clone(),
        approver_count: grant.approvals.len(),
        issued_at_secs: grant.issued_at_secs,
        expires_at_secs: grant.expires_at_secs,
        obligations: grant.obligations.clone(),
        audit_entry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_json::canonicalize_serializable;
    use crate::crypto::{DefaultSignatureVerifier, VerifyingKeyMaterial};
    use crate::issuer_trust::{TrustedIssuer, TrustedKey};
    use ed25519_dalek::{Signer, SigningKey};
    use memory_domain::{OpaqueId, ScopeKind, ScopeRef};

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn ts(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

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
            scope_id: id("u1"),
            scope_kind: ScopeKind::User,
            namespace_key: namespace.into(),
        }])
        .unwrap()
    }

    fn sign_approval(
        grant: &BreakGlassGrant,
        approver: &str,
        issuer_id: &str,
        key_id: &str,
        seed: u8,
    ) -> BreakGlassApproval {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let approver_payload = json!({
            "approver": approver,
            "grant": grant.canonical_signing_payload(),
        });
        let canonical = canonicalize_serializable(&approver_payload).unwrap();
        let signature = sk.sign(&canonical).to_bytes().to_vec();
        BreakGlassApproval {
            approver: principal(approver),
            issuer_id: id(issuer_id),
            key_id: id(key_id),
            algorithm: SignatureAlgorithm::Ed25519,
            signature,
        }
    }

    fn trust_registry() -> IssuerTrustRegistry {
        let mut registry = IssuerTrustRegistry::new();
        for (issuer, key_id, seed) in [
            ("approver-issuer-1", "bg-key-1", 11u8),
            ("approver-issuer-2", "bg-key-2", 22u8),
        ] {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            let pk = VerifyingKeyMaterial::ed25519(sk.verifying_key().to_bytes()).unwrap();
            registry
                .register_issuer(TrustedIssuer {
                    issuer_id: id(issuer),
                    tenant_id: id("tenant-1"),
                    allowed_audiences: vec![audience()],
                    allowed_credential_types: vec![CredentialType::BreakGlassApproval],
                    keys: vec![TrustedKey::new(
                        id(key_id),
                        pk,
                        ts("2026-01-01T00:00:00Z"),
                        ts("2027-01-01T00:00:00Z"),
                    )],
                })
                .unwrap();
        }
        registry
    }

    fn signed_grant() -> BreakGlassGrant {
        let mut grant = BreakGlassGrant {
            grant_ref: BreakGlassGrantRef(id("grant-1")),
            tenant_id: id("tenant-1"),
            principal: principal("requester"),
            operation: AuthorizationOperation::MemoryReadVersion,
            resource: resource(),
            audience: audience(),
            scope_set: scope_set("ns-u1"),
            reason: "Emergency recovery access".into(),
            approvals: Vec::new(),
            issued_at_secs: 100,
            expires_at_secs: 200,
            obligations: vec![
                BreakGlassObligation::Audit,
                BreakGlassObligation::RevokeAfterUse,
            ],
        };
        let a1 = sign_approval(&grant, "approver-1", "approver-issuer-1", "bg-key-1", 11);
        let a2 = sign_approval(&grant, "approver-2", "approver-issuer-2", "bg-key-2", 22);
        grant.approvals = vec![a1, a2];
        grant
    }

    fn validate(
        grant: &BreakGlassGrant,
        principal: &PrincipalRef,
        scope: &ScopeSet,
        now: u64,
        guard: &BreakGlassConsumptionGuard,
        audit: &TamperEvidentAuditLog,
    ) -> Result<BreakGlassAuditRecord, BreakGlassError> {
        let registry = trust_registry();
        let verifier = DefaultSignatureVerifier::new();
        validate_break_glass(
            grant,
            principal,
            &AuthorizationOperation::MemoryReadVersion,
            &resource(),
            &audience(),
            scope,
            now,
            &ts("2026-06-01T00:00:00Z"),
            &registry,
            &verifier,
            guard,
            audit,
        )
    }

    #[test]
    fn break_glass_valid_signed_grant_succeeds_once_and_rejects_replay() {
        let grant = signed_grant();
        let guard = BreakGlassConsumptionGuard::new();
        let audit = TamperEvidentAuditLog::new();

        let record = validate(
            &grant,
            &principal("requester"),
            &scope_set("ns-u1"),
            150,
            &guard,
            &audit,
        )
        .unwrap();

        assert_eq!(record.approver_count, 2);
        assert_eq!(record.audit_entry.seq, 1);
        assert_eq!(audit.verify_integrity(), Ok(()));

        // Second use of the same grant is rejected fail-closed as replay.
        assert_eq!(
            validate(
                &grant,
                &principal("requester"),
                &scope_set("ns-u1"),
                151,
                &guard,
                &audit,
            ),
            Err(BreakGlassError::AlreadyConsumed)
        );
    }

    #[test]
    fn break_glass_rejects_forged_approval_signature() {
        let mut grant = signed_grant();
        grant.approvals[0].signature[0] ^= 0xFF;
        let guard = BreakGlassConsumptionGuard::new();
        let audit = TamperEvidentAuditLog::new();

        assert!(matches!(
            validate(
                &grant,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit,
            ),
            Err(BreakGlassError::ApprovalVerificationFailed(_))
        ));
        assert!(audit.is_empty().unwrap());
    }

    #[test]
    fn break_glass_rejects_short_reason_and_missing_obligations() {
        let guard = BreakGlassConsumptionGuard::new();
        let audit = TamperEvidentAuditLog::new();

        let mut short = signed_grant();
        short.reason = "too short".into();
        assert_eq!(
            validate(
                &short,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::InvalidReason)
        );

        let mut missing_obligation = signed_grant();
        missing_obligation.obligations = vec![BreakGlassObligation::Audit];
        assert_eq!(
            validate(
                &missing_obligation,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::MissingMandatoryObligation)
        );
    }

    #[test]
    fn break_glass_rejects_lifetime_window_and_approver_violations() {
        let guard = BreakGlassConsumptionGuard::new();
        let audit = TamperEvidentAuditLog::new();

        let mut overlong = signed_grant();
        overlong.expires_at_secs = overlong.issued_at_secs + MAX_BREAK_GLASS_LIFETIME_SECS + 1;
        assert_eq!(
            validate(
                &overlong,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::InvalidLifetime)
        );

        let grant = signed_grant();
        assert_eq!(
            validate(
                &grant,
                &principal("requester"),
                &scope_set("ns-u1"),
                99,
                &guard,
                &audit
            ),
            Err(BreakGlassError::NotYetValid)
        );
        assert_eq!(
            validate(
                &grant,
                &principal("requester"),
                &scope_set("ns-u1"),
                200,
                &guard,
                &audit
            ),
            Err(BreakGlassError::Expired)
        );

        let mut insufficient = signed_grant();
        insufficient.approvals.truncate(1);
        assert_eq!(
            validate(
                &insufficient,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::InsufficientApprovers)
        );

        let mut duplicate = signed_grant();
        duplicate.approvals[1] = duplicate.approvals[0].clone();
        assert_eq!(
            validate(
                &duplicate,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::DuplicateApprover)
        );

        let mut self_approved = signed_grant();
        self_approved.approvals[0] = sign_approval(
            &self_approved,
            "requester",
            "approver-issuer-1",
            "bg-key-1",
            11,
        );
        assert_eq!(
            validate(
                &self_approved,
                &principal("requester"),
                &scope_set("ns-u1"),
                150,
                &guard,
                &audit
            ),
            Err(BreakGlassError::RequestingPrincipalApproved)
        );
    }
}
