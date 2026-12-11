use std::collections::HashMap;

use memory_domain::OpaqueId;

use crate::{PermissionEpoch, PolicyDomain, Timestamp};

/// Current state of a revocable authorization subject.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RevocationState {
    Active,
    Revoked,
    Expired,
    Unknown,
}

/// Classification of the revocable authorization subject.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RevocationKind {
    Credential,
    Delegation,
    Principal,
    Producer,
    Adapter,
    Grant,
}

/// Unique revocation lookup key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RevocationHandle {
    pub kind: RevocationKind,
    pub id: OpaqueId,
}

impl RevocationHandle {
    pub fn new(kind: RevocationKind, id: OpaqueId) -> Self {
        Self { kind, id }
    }
}

/// Revocation information observed at a particular permission epoch.
#[derive(Clone, Debug)]
pub struct RevocationSnapshot {
    pub observed_epoch: PermissionEpoch,
    pub expected_min_epoch: PermissionEpoch,
    pub has_epoch_gap: bool,
    pub is_offline: bool,
    states: HashMap<RevocationHandle, RevocationState>,
}

impl RevocationSnapshot {
    pub fn new(observed_epoch: PermissionEpoch, expected_min_epoch: PermissionEpoch) -> Self {
        Self {
            observed_epoch,
            expected_min_epoch,
            has_epoch_gap: false,
            is_offline: false,
            states: HashMap::new(),
        }
    }

    pub fn set_epoch_gap(&mut self, has_gap: bool) {
        self.has_epoch_gap = has_gap;
    }

    pub fn set_offline(&mut self, offline: bool) {
        self.is_offline = offline;
    }

    pub fn insert(&mut self, handle: RevocationHandle, state: RevocationState) {
        self.states.insert(handle, state);
    }

    pub fn state(&self, handle: &RevocationHandle) -> Option<RevocationState> {
        self.states.get(handle).copied()
    }
}

/// Successful revocation evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationVerdict {
    Active,
}

/// Fail-closed revocation errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RevocationError {
    Revoked,
    Expired,
    UnknownState,
    EpochGap,
    EpochStale,
    SnapshotOffline,
    DecisionExpired,
    MissingHandle,
    InvalidEpochRange,
    /// A canon §11 identity dimension was absent, so the handle is unbound.
    MissingIdentity,
    /// The issuer, policy domain or partition of a handle does not match.
    DomainMismatch,
    /// An event sequence number lies beyond the contiguous applied watermark.
    SequenceGap,
    /// A watermark moved backwards, so continuity can no longer be proven.
    WatermarkRegression,
}

impl RevocationError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::Revoked => "AUTHORIZATION_REVOKED",
            Self::Expired => "AUTHORIZATION_EXPIRED",
            Self::UnknownState => "AUTHORIZATION_INDETERMINATE",
            Self::EpochGap => "AUTHORIZATION_EPOCH_GAP",
            Self::EpochStale => "AUTHORIZATION_EPOCH_STALE",
            Self::SnapshotOffline => "AUTHORIZATION_SNAPSHOT_OFFLINE",
            Self::DecisionExpired => "AUTHORIZATION_DECISION_EXPIRED",
            Self::MissingHandle => "AUTHORIZATION_REVOCATION_HANDLE_MISSING",
            Self::InvalidEpochRange => "AUTHORIZATION_INDETERMINATE",
            Self::MissingIdentity => "EPOCH_UNCERTAIN",
            Self::DomainMismatch => "EPOCH_UNCERTAIN",
            Self::SequenceGap => "REVOCATION_GAP",
            Self::WatermarkRegression => "REVOCATION_GAP",
        }
    }
}

/// Evaluates whether a previously issued authorization decision remains
/// valid against the current revocation snapshot.
///
/// A cached ALLOW is never sufficient evidence of validity. The caller
/// must supply a current, contiguous, online snapshot, the original
/// decision epoch, the decision expiry, and every required revocation
/// handle.
///
/// This function deliberately evaluates snapshot integrity and epoch
/// consistency before checking individual handle states.
pub fn evaluate_revocation(
    snapshot: &RevocationSnapshot,
    decision_epoch: PermissionEpoch,
    decision_expires_at: &Timestamp,
    now: &Timestamp,
    required_handles: &[RevocationHandle],
) -> Result<RevocationVerdict, RevocationError> {
    if snapshot.is_offline {
        return Err(RevocationError::SnapshotOffline);
    }

    if snapshot.has_epoch_gap {
        return Err(RevocationError::EpochGap);
    }

    if snapshot.expected_min_epoch > snapshot.observed_epoch {
        return Err(RevocationError::InvalidEpochRange);
    }

    if decision_epoch < snapshot.expected_min_epoch || decision_epoch < snapshot.observed_epoch {
        return Err(RevocationError::EpochStale);
    }

    if decision_epoch > snapshot.observed_epoch {
        return Err(RevocationError::EpochStale);
    }

    if decision_expires_at.is_expired_at(now) {
        return Err(RevocationError::DecisionExpired);
    }

    for handle in required_handles {
        match snapshot.state(handle) {
            Some(RevocationState::Active) => {}
            Some(RevocationState::Revoked) => {
                return Err(RevocationError::Revoked);
            }
            Some(RevocationState::Expired) => {
                return Err(RevocationError::Expired);
            }
            Some(RevocationState::Unknown) => {
                return Err(RevocationError::UnknownState);
            }
            None => {
                return Err(RevocationError::MissingHandle);
            }
        }
    }

    Ok(RevocationVerdict::Active)
}

// ---------------------------------------------------------------------------
// v2 revocation handle: canon `09-security-governance/scope-and-revocation-policy.md`
// section 11 four-dimensional identity.
//
// Owner ruling O-6 keeps v1 `RevocationHandle`/`RevocationSnapshot` untouched and
// adds v2 alongside. Nothing here falls back to the v1 pair implicitly: a v2
// check starts from an exact policy domain+issuer partition, and `as_v1_handle`
// is the only (explicit, lossy) bridge.
//
// The issuer dimension is not a separate field: `PolicyDomain` already carries
// tenant, grant domain and issuer, and all three participate in its equality and
// hash. A handle therefore cannot name an issuer outside its own domain, because
// there is only one issuer value to name.
// ---------------------------------------------------------------------------

/// Authoritative revocation event sequence number inside one issuer's ordered
/// domain stream. It is only comparable within that exact domain+issuer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RevocationEventSeq(u64);

impl RevocationEventSeq {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Revocation handle bound to the complete canon §11 identity: target type,
/// target identifier, policy domain (tenant, grant domain, issuer),
/// `PermissionEpoch` and authoritative event sequence number.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationHandleV2 {
    kind: RevocationKind,
    id: OpaqueId,
    policy_domain: PolicyDomain,
    permission_epoch: PermissionEpoch,
    event_seq: RevocationEventSeq,
}

impl RevocationHandleV2 {
    /// The issuer is the issuer of the enclosing policy domain partition. There
    /// is no second issuer argument to disagree with it, so an issuer outside
    /// the partition cannot even be expressed.
    pub fn new(
        kind: RevocationKind,
        id: OpaqueId,
        policy_domain: PolicyDomain,
        permission_epoch: PermissionEpoch,
        event_seq: RevocationEventSeq,
    ) -> Result<Self, RevocationError> {
        Ok(Self {
            kind,
            id,
            policy_domain,
            permission_epoch,
            event_seq,
        })
    }

    pub fn kind(&self) -> RevocationKind {
        self.kind
    }

    pub fn id(&self) -> &OpaqueId {
        &self.id
    }

    /// The issuer dimension, read straight off the policy domain.
    pub fn issuer(&self) -> &str {
        self.policy_domain.issuer.as_str()
    }

    pub fn policy_domain(&self) -> &PolicyDomain {
        &self.policy_domain
    }

    pub fn permission_epoch(&self) -> PermissionEpoch {
        self.permission_epoch
    }

    pub fn event_seq(&self) -> RevocationEventSeq {
        self.event_seq
    }

    /// Explicit, lossy projection for callers still on the v1 contract. It drops
    /// issuer, domain, epoch and sequence; v2 evaluation never uses it.
    pub fn as_v1_handle(&self) -> RevocationHandle {
        RevocationHandle::new(self.kind, self.id.clone())
    }

    fn subject(&self) -> RevocationSubject {
        RevocationSubject {
            policy_domain: self.policy_domain.clone(),
            kind: self.kind,
            id: self.id.clone(),
        }
    }
}

/// Untrusted projection of a revocation event, before its identity dimensions
/// are authenticated. `bind` rejects the record if any canon §11 dimension is
/// absent.
#[derive(Clone, Debug, Default)]
pub struct RevocationBinding {
    pub kind: Option<RevocationKind>,
    pub id: Option<OpaqueId>,
    /// Tenant, grant domain and issuer arrive as one authenticated triple; a
    /// binding that names only part of it is not a domain at all.
    pub policy_domain: Option<PolicyDomain>,
    pub permission_epoch: Option<PermissionEpoch>,
    pub event_seq: Option<RevocationEventSeq>,
}

impl RevocationBinding {
    pub fn bind(self) -> Result<RevocationHandleV2, RevocationError> {
        let Self {
            kind,
            id,
            policy_domain,
            permission_epoch,
            event_seq,
        } = self;

        let (Some(kind), Some(id), Some(policy_domain), Some(permission_epoch), Some(event_seq)) =
            (kind, id, policy_domain, permission_epoch, event_seq)
        else {
            return Err(RevocationError::MissingIdentity);
        };

        RevocationHandleV2::new(kind, id, policy_domain, permission_epoch, event_seq)
    }
}

/// Continuously applied watermark of one exact policy domain+issuer.
#[derive(Clone, Debug)]
struct DomainWatermark {
    observed_epoch: PermissionEpoch,
    expected_min_epoch: PermissionEpoch,
    applied_seq: RevocationEventSeq,
    epoch_gap: bool,
    sequence_gap: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RevocationSubject {
    policy_domain: PolicyDomain,
    kind: RevocationKind,
    id: OpaqueId,
}

/// Revocation snapshot keyed by policy domain+issuer, never by a single scalar
/// epoch: a numerically larger epoch in another partition proves nothing here.
#[derive(Clone, Debug, Default)]
pub struct RevocationSnapshotV2 {
    watermarks: HashMap<PolicyDomain, DomainWatermark>,
    states: HashMap<RevocationSubject, RevocationState>,
    is_offline: bool,
}

impl RevocationSnapshotV2 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_offline(&mut self, offline: bool) {
        self.is_offline = offline;
    }

    /// Records the watermark this consumer has continuously applied for one
    /// exact domain+issuer. A watermark that moves backwards cannot prove
    /// continuity, so it is rejected and leaves the prior mark in place.
    pub fn record_watermark(
        &mut self,
        policy_domain: PolicyDomain,
        observed_epoch: PermissionEpoch,
        expected_min_epoch: PermissionEpoch,
        applied_seq: RevocationEventSeq,
    ) -> Result<(), RevocationError> {
        if expected_min_epoch > observed_epoch {
            return Err(RevocationError::InvalidEpochRange);
        }

        if let Some(current) = self.watermarks.get(&policy_domain) {
            if observed_epoch < current.observed_epoch || applied_seq < current.applied_seq {
                return Err(RevocationError::WatermarkRegression);
            }
        }

        self.watermarks.insert(
            policy_domain,
            DomainWatermark {
                observed_epoch,
                expected_min_epoch,
                applied_seq,
                epoch_gap: false,
                sequence_gap: false,
            },
        );

        Ok(())
    }

    pub fn set_epoch_gap(
        &mut self,
        policy_domain: &PolicyDomain,
        gap: bool,
    ) -> Result<(), RevocationError> {
        self.watermark_mut(policy_domain)?.epoch_gap = gap;
        Ok(())
    }

    pub fn set_sequence_gap(
        &mut self,
        policy_domain: &PolicyDomain,
        gap: bool,
    ) -> Result<(), RevocationError> {
        self.watermark_mut(policy_domain)?.sequence_gap = gap;
        Ok(())
    }

    fn watermark_mut(
        &mut self,
        policy_domain: &PolicyDomain,
    ) -> Result<&mut DomainWatermark, RevocationError> {
        self.watermarks
            .get_mut(policy_domain)
            .ok_or(RevocationError::UnknownState)
    }

    /// Records a handle state. The handle must belong to a partition this
    /// snapshot tracks and lie within its contiguous applied sequence.
    pub fn insert(
        &mut self,
        handle: &RevocationHandleV2,
        state: RevocationState,
    ) -> Result<(), RevocationError> {
        let watermark = self
            .watermarks
            .get(handle.policy_domain())
            .ok_or(RevocationError::UnknownState)?;

        if handle.event_seq > watermark.applied_seq {
            return Err(RevocationError::SequenceGap);
        }

        self.states.insert(handle.subject(), state);

        Ok(())
    }

    pub fn state(&self, handle: &RevocationHandleV2) -> Option<RevocationState> {
        self.states.get(&handle.subject()).copied()
    }
}

/// Evaluates whether a decision bound to `decision_domain`/`decision_epoch`
/// remains valid under the v2 snapshot.
///
/// Fail-closed: an unknown partition, a gap, an offline snapshot, a handle from
/// another issuer or domain (however large its epoch), a handle whose sequence
/// is beyond the applied watermark, a missing state or `Unknown` all deny.
pub fn evaluate_revocation_v2(
    snapshot: &RevocationSnapshotV2,
    decision_domain: &PolicyDomain,
    decision_epoch: PermissionEpoch,
    decision_expires_at: &Timestamp,
    now: &Timestamp,
    required_handles: &[RevocationHandleV2],
) -> Result<RevocationVerdict, RevocationError> {
    if snapshot.is_offline {
        return Err(RevocationError::SnapshotOffline);
    }

    let Some(watermark) = snapshot.watermarks.get(decision_domain) else {
        return Err(RevocationError::UnknownState);
    };

    if watermark.epoch_gap {
        return Err(RevocationError::EpochGap);
    }

    if watermark.sequence_gap {
        return Err(RevocationError::SequenceGap);
    }

    if watermark.expected_min_epoch > watermark.observed_epoch {
        return Err(RevocationError::InvalidEpochRange);
    }

    if decision_epoch < watermark.expected_min_epoch || decision_epoch != watermark.observed_epoch {
        return Err(RevocationError::EpochStale);
    }

    if decision_expires_at.is_expired_at(now) {
        return Err(RevocationError::DecisionExpired);
    }

    for handle in required_handles {
        // A numerically larger epoch or sequence from another issuer or policy
        // domain must not satisfy this decision.
        if handle.policy_domain() != decision_domain {
            return Err(RevocationError::DomainMismatch);
        }

        if handle.permission_epoch() > decision_epoch {
            return Err(RevocationError::EpochStale);
        }

        if handle.event_seq() > watermark.applied_seq {
            return Err(RevocationError::SequenceGap);
        }

        match snapshot.state(handle) {
            Some(RevocationState::Active) => {}
            Some(RevocationState::Revoked) => return Err(RevocationError::Revoked),
            Some(RevocationState::Expired) => return Err(RevocationError::Expired),
            Some(RevocationState::Unknown) | None => return Err(RevocationError::UnknownState),
        }
    }

    Ok(RevocationVerdict::Active)
}

#[cfg(test)]
mod tests {
    use super::*;

    use memory_domain::IssuerId;

    fn handle(kind: RevocationKind, id: &str) -> RevocationHandle {
        RevocationHandle::new(kind, OpaqueId::new(id).unwrap())
    }

    fn epoch(value: u64) -> PermissionEpoch {
        PermissionEpoch::new(value)
    }

    fn timestamp(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

    fn valid_snapshot() -> RevocationSnapshot {
        RevocationSnapshot::new(epoch(10), epoch(10))
    }

    fn valid_times() -> (Timestamp, Timestamp) {
        (
            timestamp("2026-11-27T12:00:00Z"),
            timestamp("2026-11-27T12:00:01Z"),
        )
    }

    #[test]
    fn revocation_active_valid_decision_succeeds() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Ok(RevocationVerdict::Active)
        );
    }

    #[test]
    fn revocation_revoked_denies_even_when_ttl_is_valid() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Revoked);

        let (now, expires_at) = valid_times();

        assert!(now < expires_at);
        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::Revoked)
        );
    }

    #[test]
    fn revocation_expired_state_denies() {
        let subject = handle(RevocationKind::Grant, "grant-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Expired);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::Expired)
        );
    }

    #[test]
    fn revocation_unknown_state_fails_closed() {
        let subject = handle(RevocationKind::Principal, "principal-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Unknown);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::UnknownState)
        );
    }

    #[test]
    fn revocation_epoch_gap_fails_closed_with_valid_ttl() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);
        snapshot.set_epoch_gap(true);

        let (now, expires_at) = valid_times();

        assert!(now < expires_at);
        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::EpochGap)
        );
    }

    #[test]
    fn revocation_stale_decision_epoch_fails_with_valid_ttl() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);

        let (now, expires_at) = valid_times();

        assert!(now < expires_at);
        assert_eq!(
            evaluate_revocation(&snapshot, epoch(9), &expires_at, &now, &[subject]),
            Err(RevocationError::EpochStale)
        );
    }

    #[test]
    fn revocation_offline_snapshot_fails_closed() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);
        snapshot.set_offline(true);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::SnapshotOffline)
        );
    }

    #[test]
    fn revocation_decision_expiry_is_enforced() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);

        let now = timestamp("2026-11-27T12:00:01Z");
        let expires_at = timestamp("2026-11-27T12:00:01Z");

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::DecisionExpired)
        );
    }

    #[test]
    fn revocation_missing_handle_fails_closed() {
        let snapshot = valid_snapshot();
        let subject = handle(RevocationKind::Credential, "missing");

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[subject]),
            Err(RevocationError::MissingHandle)
        );
    }

    #[test]
    fn revocation_all_kinds_support_active_state() {
        let kinds = [
            RevocationKind::Credential,
            RevocationKind::Delegation,
            RevocationKind::Principal,
            RevocationKind::Producer,
            RevocationKind::Adapter,
            RevocationKind::Grant,
        ];

        let mut snapshot = valid_snapshot();

        let handles: Vec<RevocationHandle> = kinds
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                let subject = handle(*kind, &format!("subject-{index}"));
                snapshot.insert(subject.clone(), RevocationState::Active);
                subject
            })
            .collect();

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &handles),
            Ok(RevocationVerdict::Active)
        );
    }

    #[test]
    fn revocation_decision_epoch_ahead_of_snapshot_fails_closed() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = valid_snapshot();
        snapshot.insert(subject.clone(), RevocationState::Active);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(11), &expires_at, &now, &[subject]),
            Err(RevocationError::EpochStale)
        );
    }

    #[test]
    fn revocation_invalid_epoch_range_fails_closed() {
        let subject = handle(RevocationKind::Credential, "credential-1");
        let mut snapshot = RevocationSnapshot::new(epoch(9), epoch(10));
        snapshot.insert(subject.clone(), RevocationState::Active);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(9), &expires_at, &now, &[subject]),
            Err(RevocationError::InvalidEpochRange)
        );
    }

    #[test]
    fn revocation_multiple_handles_require_all_active() {
        let first = handle(RevocationKind::Credential, "credential-1");
        let second = handle(RevocationKind::Delegation, "delegation-1");

        let mut snapshot = valid_snapshot();
        snapshot.insert(first.clone(), RevocationState::Active);
        snapshot.insert(second.clone(), RevocationState::Revoked);

        let (now, expires_at) = valid_times();

        assert_eq!(
            evaluate_revocation(&snapshot, epoch(10), &expires_at, &now, &[first, second]),
            Err(RevocationError::Revoked)
        );
    }

    // -- v2: canon section 11 four-dimensional identity ---------------------

    const T0: &str = "2026-11-27T12:00:00Z";
    const T1: &str = "2026-11-27T12:00:01Z";

    fn domain(tenant: &str, grant: &str, issuer: &str) -> PolicyDomain {
        PolicyDomain::new(
            OpaqueId::new(tenant).unwrap(),
            OpaqueId::new(grant).unwrap(),
            IssuerId::new(issuer).unwrap(),
        )
    }

    fn subject_domain() -> PolicyDomain {
        domain("tenant-a", "subject-grants", "issuer-a")
    }

    fn v2_handle_at(
        policy_domain: &PolicyDomain,
        id: &str,
        at_epoch: u64,
        seq: u64,
    ) -> RevocationHandleV2 {
        RevocationHandleV2::new(
            RevocationKind::Credential,
            OpaqueId::new(id).unwrap(),
            policy_domain.clone(),
            epoch(at_epoch),
            RevocationEventSeq::new(seq),
        )
        .expect("bound handle")
    }

    fn v2_handle(id: &str, seq: u64) -> RevocationHandleV2 {
        v2_handle_at(&subject_domain(), id, 10, seq)
    }

    fn v2_snapshot() -> RevocationSnapshotV2 {
        let mut snapshot = RevocationSnapshotV2::new();
        snapshot
            .record_watermark(
                subject_domain(),
                epoch(10),
                epoch(10),
                RevocationEventSeq::new(3),
            )
            .expect("watermark");
        snapshot
    }

    fn times() -> (Timestamp, Timestamp) {
        (timestamp(T0), timestamp(T1))
    }

    fn evaluate_v2(
        snapshot: &RevocationSnapshotV2,
        decision_domain: &PolicyDomain,
        handles: &[RevocationHandleV2],
    ) -> Result<RevocationVerdict, RevocationError> {
        let (now, expires_at) = times();
        evaluate_revocation_v2(
            snapshot,
            decision_domain,
            epoch(10),
            &expires_at,
            &now,
            handles,
        )
    }

    #[test]
    fn revocation_v2_active_with_contiguous_watermark_succeeds() {
        let mut snapshot = v2_snapshot();
        let subject = v2_handle("credential-1", 3);

        snapshot
            .insert(&subject, RevocationState::Active)
            .expect("insert");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[subject]),
            Ok(RevocationVerdict::Active)
        );
    }

    #[test]
    fn revocation_v2_binding_rejects_each_missing_dimension() {
        let bound = v2_handle("credential-1", 1);

        let full = || RevocationBinding {
            kind: Some(bound.kind()),
            id: Some(bound.id().clone()),
            policy_domain: Some(bound.policy_domain().clone()),
            permission_epoch: Some(bound.permission_epoch()),
            event_seq: Some(bound.event_seq()),
        };

        let rebound = full().bind().expect("complete binding");
        assert_eq!(rebound, bound);
        // The domain triple survives binding whole: tenant, grant domain and
        // issuer are all still there, none of them dropped on the way in.
        assert_eq!(rebound.policy_domain().tenant, subject_domain().tenant);
        assert_eq!(
            rebound.policy_domain().grant_domain,
            subject_domain().grant_domain
        );
        assert_eq!(rebound.policy_domain().issuer, subject_domain().issuer);

        let holes: [fn(&mut RevocationBinding); 5] = [
            |binding| binding.kind = None,
            |binding| binding.id = None,
            |binding| binding.policy_domain = None,
            |binding| binding.permission_epoch = None,
            |binding| binding.event_seq = None,
        ];

        for drop_dimension in holes {
            let mut binding = full();
            drop_dimension(&mut binding);
            assert_eq!(binding.bind(), Err(RevocationError::MissingIdentity));
        }
    }

    #[test]
    fn revocation_v2_binding_keeps_the_issuer_dimension() {
        let foreign_domain = domain("tenant-a", "subject-grants", "issuer-b");

        let binding = |policy_domain: PolicyDomain| RevocationBinding {
            kind: Some(RevocationKind::Grant),
            id: Some(OpaqueId::new("grant-1").unwrap()),
            policy_domain: Some(policy_domain),
            permission_epoch: Some(epoch(10)),
            event_seq: Some(RevocationEventSeq::new(1)),
        };

        let local = binding(subject_domain()).bind().expect("local handle");
        let foreign = binding(foreign_domain.clone())
            .bind()
            .expect("foreign handle");

        // Same kind, id, epoch and sequence: only the issuer dimension of the
        // domain differs, and that alone is a different identity.
        assert_eq!(local.issuer(), "issuer-a");
        assert_eq!(foreign.issuer(), "issuer-b");
        assert_ne!(local, foreign);

        // A snapshot that tracks both partitions still refuses the issuer-b
        // handle for an issuer-a decision.
        let mut snapshot = v2_snapshot();
        snapshot
            .insert(&local, RevocationState::Active)
            .expect("insert local");
        snapshot
            .record_watermark(
                foreign_domain,
                epoch(10),
                epoch(10),
                RevocationEventSeq::new(1),
            )
            .expect("foreign watermark");
        snapshot
            .insert(&foreign, RevocationState::Active)
            .expect("insert foreign");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[foreign]),
            Err(RevocationError::DomainMismatch)
        );
    }

    #[test]
    fn revocation_v2_larger_epoch_from_another_issuer_never_satisfies() {
        let foreign = domain("tenant-a", "subject-grants", "issuer-b");
        let mut snapshot = v2_snapshot();

        // The foreign partition is fully contiguous and far ahead.
        snapshot
            .record_watermark(
                foreign.clone(),
                epoch(99),
                epoch(99),
                RevocationEventSeq::new(99),
            )
            .expect("foreign watermark");

        let foreign_handle = v2_handle_at(&foreign, "credential-1", 99, 99);
        snapshot
            .insert(&foreign_handle, RevocationState::Active)
            .expect("insert");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[foreign_handle]),
            Err(RevocationError::DomainMismatch)
        );
    }

    #[test]
    fn revocation_v2_larger_epoch_from_another_domain_never_satisfies() {
        let other_grant = domain("tenant-a", "resource-grants", "issuer-a");
        let mut snapshot = v2_snapshot();

        snapshot
            .record_watermark(
                other_grant.clone(),
                epoch(99),
                epoch(99),
                RevocationEventSeq::new(99),
            )
            .expect("other watermark");

        let other_handle = v2_handle_at(&other_grant, "credential-1", 99, 99);
        snapshot
            .insert(&other_handle, RevocationState::Active)
            .expect("insert");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[other_handle]),
            Err(RevocationError::DomainMismatch)
        );
    }

    #[test]
    fn revocation_v2_sequence_beyond_the_watermark_is_a_gap() {
        let mut snapshot = v2_snapshot();

        // Watermark applied seq is 3; an event at seq 5 was never applied.
        let ahead = v2_handle("credential-1", 5);
        assert_eq!(
            snapshot.insert(&ahead, RevocationState::Active),
            Err(RevocationError::SequenceGap)
        );

        let applied = v2_handle("credential-1", 2);
        snapshot
            .insert(&applied, RevocationState::Active)
            .expect("insert applied event");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[applied]),
            Ok(RevocationVerdict::Active)
        );

        snapshot
            .set_sequence_gap(&subject_domain(), true)
            .expect("mark gap");
        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[]),
            Err(RevocationError::SequenceGap)
        );
    }

    #[test]
    fn revocation_v2_watermark_regression_is_rejected() {
        let mut snapshot = v2_snapshot();

        assert_eq!(
            snapshot.record_watermark(
                subject_domain(),
                epoch(9),
                epoch(9),
                RevocationEventSeq::new(3),
            ),
            Err(RevocationError::WatermarkRegression)
        );

        assert_eq!(
            snapshot.record_watermark(
                subject_domain(),
                epoch(10),
                epoch(10),
                RevocationEventSeq::new(2),
            ),
            Err(RevocationError::WatermarkRegression)
        );

        assert_eq!(
            snapshot.record_watermark(
                subject_domain(),
                epoch(9),
                epoch(11),
                RevocationEventSeq::new(3),
            ),
            Err(RevocationError::InvalidEpochRange)
        );
    }

    #[test]
    fn revocation_v2_untracked_partition_is_indeterminate() {
        let snapshot = v2_snapshot();
        let untracked = domain("tenant-b", "subject-grants", "issuer-a");

        assert_eq!(
            evaluate_v2(&snapshot, &untracked, &[]),
            Err(RevocationError::UnknownState)
        );

        let orphan = v2_handle_at(&untracked, "credential-1", 10, 1);
        let mut snapshot = v2_snapshot();

        assert_eq!(
            snapshot.insert(&orphan, RevocationState::Active),
            Err(RevocationError::UnknownState)
        );
    }

    #[test]
    fn revocation_v2_unknown_state_never_allows() {
        let mut snapshot = v2_snapshot();
        let subject = v2_handle("credential-1", 1);
        snapshot
            .insert(&subject, RevocationState::Unknown)
            .expect("insert");

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[subject]),
            Err(RevocationError::UnknownState)
        );
    }

    #[test]
    fn revocation_v2_handle_epoch_ahead_of_watermark_is_stale() {
        let mut snapshot = v2_snapshot();
        let ahead = v2_handle("credential-1", 1);
        snapshot
            .insert(&ahead, RevocationState::Active)
            .expect("insert");

        let later = v2_handle_at(&subject_domain(), "credential-1", 11, 1);

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[later]),
            Err(RevocationError::EpochStale)
        );
    }

    #[test]
    fn revocation_v2_offline_snapshot_never_allows() {
        let mut snapshot = v2_snapshot();
        snapshot.set_offline(true);

        assert_eq!(
            evaluate_v2(&snapshot, &subject_domain(), &[]),
            Err(RevocationError::SnapshotOffline)
        );
    }

    #[test]
    fn revocation_v1_projection_is_not_a_silent_v2_downgrade() {
        let other = domain("tenant-a", "subject-grants", "issuer-b");
        let local = v2_handle("credential-1", 1);
        let foreign = v2_handle_at(&other, "credential-1", 1, 1);

        // The v1 projection is identical; the v2 identity is not.
        assert_eq!(local.as_v1_handle(), foreign.as_v1_handle());
        assert_ne!(local, foreign);

        // A v1-only snapshot carries no domain watermark, so v2 never falls
        // back to the v1 pair and never yields Active.
        let v1_snapshot = valid_snapshot();
        let (now, expires_at) = times();
        let v2_snapshot_without_watermark = RevocationSnapshotV2::new();

        assert_eq!(
            v1_snapshot.state(&local.as_v1_handle()),
            None,
            "v1 snapshot must not answer for a v2 handle"
        );
        assert_eq!(
            evaluate_revocation_v2(
                &v2_snapshot_without_watermark,
                &subject_domain(),
                epoch(10),
                &expires_at,
                &now,
                std::slice::from_ref(&local),
            ),
            Err(RevocationError::UnknownState)
        );
    }
}
