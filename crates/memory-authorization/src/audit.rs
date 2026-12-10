use std::sync::Mutex;

use memory_domain::OpaqueId;
use serde_json::{json, Value};

use crate::canonical_json::{canonicalize_jcs, hex_encode_32, sha256_bytes};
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
            "AUTHORIZED" => Some(Self::Authorized),
            "UNAUTHENTICATED" => Some(Self::Unauthenticated),
            "IDENTITY_MISMATCH" => Some(Self::IdentityMismatch),
            "ISSUER_UNTRUSTED" => Some(Self::IssuerUntrusted),
            "DELEGATION_INVALID" => Some(Self::DelegationInvalid),
            "SCOPE_REQUIRED" => Some(Self::ScopeRequired),
            "SCOPE_MISMATCH" => Some(Self::ScopeMismatch),
            "PERMISSION_DENIED" => Some(Self::PermissionDenied),
            "POLICY_UNAVAILABLE" => Some(Self::PolicyUnavailable),
            "PERMISSION_EPOCH_STALE" => Some(Self::PermissionEpochStale),
            "DECISION_REVOKED" => Some(Self::DecisionRevoked),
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
    CanonicalizationFailed,
    LogUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChainError {
    LogUnavailable,
    SequenceMismatch { expected: u64, found: u64 },
    PrevHashMismatch { seq: u64 },
    EntryHashMismatch { seq: u64 },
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

    pub fn to_canonical_value(&self) -> Value {
        json!({
            "decision_id": self.decision_id.as_str(),
            "policy_version": self.policy_version.as_str(),
            "permission_epoch": self.permission_epoch.value(),
            "actor_ref_id": self.actor_ref_id.as_str(),
            "issuer_ref_id": self.issuer_ref_id.as_str(),
            "action": format!("{:?}", self.action),
            "resource_class": self.resource_class,
            "scope_fingerprint": self.scope_fingerprint,
            "allowed": self.allowed,
            "reason_code": self.reason_code.as_str(),
        })
    }
}

/// One hash-linked entry in the tamper-evident authorization audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainEntry {
    pub seq: u64,
    pub event_type: String,
    pub prev_hash: [u8; 32],
    pub payload_jcs: Vec<u8>,
    pub entry_hash: [u8; 32],
}

impl AuditChainEntry {
    pub fn entry_hash_hex(&self) -> String {
        hex_encode_32(&self.entry_hash)
    }

    pub fn prev_hash_hex(&self) -> String {
        hex_encode_32(&self.prev_hash)
    }

    fn compute_hash(
        seq: u64,
        event_type: &str,
        prev_hash: &[u8; 32],
        payload_jcs: &[u8],
    ) -> [u8; 32] {
        let mut material = Vec::with_capacity(32 + 8 + 4 + event_type.len() + payload_jcs.len());
        material.extend_from_slice(prev_hash);
        material.extend_from_slice(&seq.to_be_bytes());
        material.extend_from_slice(&(event_type.len() as u32).to_be_bytes());
        material.extend_from_slice(event_type.as_bytes());
        material.extend_from_slice(payload_jcs);
        sha256_bytes(&material)
    }
}

/// Append-only, hash-chained, tamper-evident audit log.
///
/// Each entry commits to `prev_hash`, its monotonic `seq`, `event_type`, and
/// the RFC 8785 JCS canonical encoding of its payload. Fails closed if the
/// internal lock is poisoned.
#[derive(Debug, Default)]
pub struct TamperEvidentAuditLog {
    entries: Mutex<Vec<AuditChainEntry>>,
}

impl TamperEvidentAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an [`AuthorizationAuditRecord`] to the hash chain.
    pub fn append_record(
        &self,
        record: &AuthorizationAuditRecord,
    ) -> Result<AuditChainEntry, AuditRecordError> {
        self.append_event("authorization_decision", &record.to_canonical_value())
    }

    /// Appends a typed JSON event to the hash chain using RFC 8785 JCS.
    pub fn append_event(
        &self,
        event_type: &str,
        payload: &Value,
    ) -> Result<AuditChainEntry, AuditRecordError> {
        let payload_jcs =
            canonicalize_jcs(payload).map_err(|_| AuditRecordError::CanonicalizationFailed)?;

        let mut entries = self
            .entries
            .lock()
            .map_err(|_| AuditRecordError::LogUnavailable)?;

        let (seq, prev_hash) = match entries.last() {
            Some(last) => (last.seq.saturating_add(1), last.entry_hash),
            None => (1, [0u8; 32]),
        };

        let entry_hash = AuditChainEntry::compute_hash(seq, event_type, &prev_hash, &payload_jcs);
        let entry = AuditChainEntry {
            seq,
            event_type: event_type.to_owned(),
            prev_hash,
            payload_jcs,
            entry_hash,
        };
        entries.push(entry.clone());
        Ok(entry)
    }

    /// Verifies the entire hash chain from genesis (`[0u8; 32]`) to head.
    pub fn verify_integrity(&self) -> Result<(), AuditChainError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AuditChainError::LogUnavailable)?;
        verify_entries(&entries)
    }

    pub fn head_hash(&self) -> Result<[u8; 32], AuditChainError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AuditChainError::LogUnavailable)?;
        Ok(entries.last().map_or([0u8; 32], |entry| entry.entry_hash))
    }

    pub fn len(&self) -> Result<usize, AuditChainError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AuditChainError::LogUnavailable)?;
        Ok(entries.len())
    }

    pub fn is_empty(&self) -> Result<bool, AuditChainError> {
        Ok(self.len()? == 0)
    }

    pub fn snapshot(&self) -> Result<Vec<AuditChainEntry>, AuditChainError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AuditChainError::LogUnavailable)?;
        Ok(entries.clone())
    }
}

/// Verifies an external snapshot of [`AuditChainEntry`] records from genesis.
pub fn verify_entries(entries: &[AuditChainEntry]) -> Result<(), AuditChainError> {
    let mut expected_prev = [0u8; 32];
    for (index, entry) in entries.iter().enumerate() {
        let expected_seq = (index as u64) + 1;
        if entry.seq != expected_seq {
            return Err(AuditChainError::SequenceMismatch {
                expected: expected_seq,
                found: entry.seq,
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(AuditChainError::PrevHashMismatch { seq: entry.seq });
        }
        let recomputed = AuditChainEntry::compute_hash(
            entry.seq,
            &entry.event_type,
            &entry.prev_hash,
            &entry.payload_jcs,
        );
        if entry.entry_hash != recomputed {
            return Err(AuditChainError::EntryHashMismatch { seq: entry.seq });
        }
        expected_prev = entry.entry_hash;
    }
    Ok(())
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

    const ALL_WIRE_CODES: [&str; 21] = [
        "AUTHORIZED",
        "UNAUTHENTICATED",
        "IDENTITY_MISMATCH",
        "ISSUER_UNTRUSTED",
        "DELEGATION_INVALID",
        "SCOPE_REQUIRED",
        "SCOPE_MISMATCH",
        "PERMISSION_DENIED",
        "POLICY_UNAVAILABLE",
        "PERMISSION_EPOCH_STALE",
        "DECISION_REVOKED",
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
        assert_eq!(seen.len(), 21);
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

    #[test]
    fn tamper_evident_audit_log_detects_payload_mutation_deletion_and_reordering() {
        let log = TamperEvidentAuditLog::new();
        let e1 = log
            .append_event("break_glass", &json!({ "grant": "g-1", "ok": true }))
            .unwrap();
        let e2 = log
            .append_event("break_glass", &json!({ "grant": "g-2", "ok": true }))
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, [0u8; 32]);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(log.verify_integrity(), Ok(()));

        // 1-bit payload tamper detected.
        let mut tampered = log.snapshot().unwrap();
        tampered[0].payload_jcs[0] ^= 0x01;
        assert_eq!(
            verify_entries(&tampered),
            Err(AuditChainError::EntryHashMismatch { seq: 1 })
        );

        // Deletion of first entry breaks sequence & prev_hash.
        let deleted = vec![e2.clone()];
        assert_eq!(
            verify_entries(&deleted),
            Err(AuditChainError::SequenceMismatch {
                expected: 1,
                found: 2
            })
        );

        // Reordering breaks chain.
        let reordered = vec![e2, e1];
        assert_eq!(
            verify_entries(&reordered),
            Err(AuditChainError::SequenceMismatch {
                expected: 1,
                found: 2
            })
        );
    }
}
