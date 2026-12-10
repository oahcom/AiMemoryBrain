use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use memory_domain::{IssuerId, OpaqueId};

use crate::epoch_registry::PolicyDomain;
use crate::{AuthorizationResourceRef, Timestamp};

/// Lifecycle state of a resource's Forget fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgetFenceState {
    Inactive,
    Active,
    Completed,
    Unknown,
}

impl ForgetFenceState {
    pub fn is_blocking(self) -> bool {
        !matches!(self, Self::Inactive)
    }
}

/// Operations subject to Forget fence admission.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FenceOperation {
    Read,
    Write,
    Export,
    Delivery,
    Delete,
    ManagementMetadata,
}

/// Errors returned by Forget fence evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForgetFenceError {
    ForgetFenceActive,
    RetentionBlocked,
    AuthorizationIndeterminate,
    FenceActivatedMidFlight,
    SourceUnavailable,
    InvalidTimeBounds,
    MissingTimestamp,
    ResourceMismatch,
    ManagementMetadataNotPermitted,
    LegacyReadRetirementBlocked,
}

impl ForgetFenceError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::ForgetFenceActive | Self::FenceActivatedMidFlight => "FORGET_FENCE_ACTIVE",

            Self::RetentionBlocked => "RETENTION_BLOCKED",

            Self::LegacyReadRetirementBlocked => "LEGACY_SNAPSHOTS_REMAIN",

            Self::AuthorizationIndeterminate
            | Self::SourceUnavailable
            | Self::InvalidTimeBounds
            | Self::MissingTimestamp
            | Self::ResourceMismatch
            | Self::ManagementMetadataNotPermitted => "AUTHORIZATION_INDETERMINATE",
        }
    }
}

/// Explicit time bounds used for fail-closed evaluation.
#[derive(Clone, Debug)]
pub struct FenceTimeBounds {
    pub not_before: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
}

impl FenceTimeBounds {
    pub fn validate(&self, now: Option<&Timestamp>) -> Result<(), ForgetFenceError> {
        let now = now.ok_or(ForgetFenceError::MissingTimestamp)?;

        let not_before = self
            .not_before
            .as_ref()
            .ok_or(ForgetFenceError::InvalidTimeBounds)?;

        let expires_at = self
            .expires_at
            .as_ref()
            .ok_or(ForgetFenceError::InvalidTimeBounds)?;

        if not_before > expires_at {
            return Err(ForgetFenceError::InvalidTimeBounds);
        }

        if now < not_before || now >= expires_at {
            return Err(ForgetFenceError::AuthorizationIndeterminate);
        }

        Ok(())
    }
}

impl ForgetFenceState {
    fn as_wire(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Unknown => "unknown",
        }
    }

    fn from_wire(value: &str) -> Result<Self, ForgetFenceError> {
        match value {
            "inactive" => Ok(Self::Inactive),
            "active" => Ok(Self::Active),
            "completed" => Ok(Self::Completed),
            "unknown" => Ok(Self::Unknown),
            _ => Err(ForgetFenceError::AuthorizationIndeterminate),
        }
    }
}

const SNAPSHOT_TAG_V2: &str = "ff-snapshot/v2";
const SNAPSHOT_TAG_V2_CONFLICT: &str = "ff-snapshot/v2-conflict";
const SNAPSHOT_TAG_V3: &str = "ff-snapshot/v3";

/// Pre-migration two-part snapshot: resource and state only.
///
/// The row carries no domain, so its owning scope is not knowable from the row
/// itself. It is readable for migration accounting, never for restoring an
/// attributed fence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetFenceSnapshot {
    pub resource: AuthorizationResourceRef,
    pub state: ForgetFenceState,
}

/// Policy-scope snapshot: the authoritative [`PolicyDomain`] plus the original
/// two-part content.
///
/// The issuing authority is already a dimension of `PolicyDomain`, so this row
/// carries no separate issuer column and there is no second column to keep
/// consistent with the domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgetFenceSnapshotV3 {
    pub domain: PolicyDomain,
    pub resource: AuthorizationResourceRef,
    pub state: ForgetFenceState,
}

/// Result of reading a snapshot, with attribution stated explicitly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotAttribution {
    /// Policy-scope snapshot: the domain (tenant, grant domain, issuer) is known.
    Determined(ForgetFenceSnapshotV3),
    /// Legacy two-part snapshot read back. Its domain cannot be determined,
    /// and callers must not guess one.
    Unknown(ForgetFenceSnapshot),
}

/// Total ordering key for policy-scope rows.
///
/// `PolicyDomain` carries a manual `Hash` and no ordering, so the ordered index
/// keeps the same dimensions flattened. Issuer is compared by its string form,
/// exactly like `PolicyDomain::hash` does.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SnapshotKey {
    tenant: OpaqueId,
    grant_domain: OpaqueId,
    issuer: String,
    resource: AuthorizationResourceRef,
}

impl SnapshotKey {
    fn new(domain: &PolicyDomain, resource: &AuthorizationResourceRef) -> Self {
        Self {
            tenant: domain.tenant.clone(),
            grant_domain: domain.grant_domain.clone(),
            issuer: domain.issuer.as_str().to_owned(),
            resource: resource.clone(),
        }
    }

    /// True when the row belongs to `domain`'s partition.
    fn belongs_to(&self, domain: &PolicyDomain) -> bool {
        self.tenant == domain.tenant
            && self.grant_domain == domain.grant_domain
            && self.issuer == domain.issuer.as_str()
    }
}

fn resource_ref(value: &str) -> Result<AuthorizationResourceRef, ForgetFenceError> {
    AuthorizationResourceRef::new(value).map_err(|_| ForgetFenceError::AuthorizationIndeterminate)
}

fn opaque(value: &str) -> Result<OpaqueId, ForgetFenceError> {
    OpaqueId::new(value).map_err(|_| ForgetFenceError::AuthorizationIndeterminate)
}

fn issuer_id(value: &str) -> Result<IssuerId, ForgetFenceError> {
    IssuerId::new(value).map_err(|_| ForgetFenceError::AuthorizationIndeterminate)
}

/// Snapshot store for the domain migration window.
///
/// Writes go to the policy-scope format and, for readers that have not migrated
/// yet, to the legacy two-part row. Reads prefer the policy-scope row and fall
/// back to the legacy row only with [`SnapshotAttribution::Unknown`].
#[derive(Clone, Debug, Default)]
pub struct ForgetFenceSnapshotStore {
    triple: BTreeMap<SnapshotKey, ForgetFenceState>,
    legacy: BTreeMap<AuthorizationResourceRef, ForgetFenceState>,
    legacy_conflicts: BTreeSet<AuthorizationResourceRef>,
}

impl ForgetFenceSnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Dual-writes one snapshot: policy-scope row plus legacy shadow row.
    ///
    /// A second write of the same resource with a different state makes the
    /// legacy row ambiguous, so it is never treated as an attributed shadow.
    pub fn write(&mut self, snapshot: ForgetFenceSnapshotV3) -> Result<(), ForgetFenceError> {
        self.triple.insert(
            SnapshotKey::new(&snapshot.domain, &snapshot.resource),
            snapshot.state,
        );

        match self.legacy.get(&snapshot.resource) {
            Some(existing) if *existing != snapshot.state => {
                self.legacy_conflicts.insert(snapshot.resource);
            }
            Some(_) => {}
            None => {
                self.legacy.insert(snapshot.resource, snapshot.state);
            }
        }

        Ok(())
    }

    /// Reads the policy-scope row first, then the legacy row.
    pub fn read(
        &self,
        domain: &PolicyDomain,
        resource: &AuthorizationResourceRef,
    ) -> Option<SnapshotAttribution> {
        if let Some(state) = self.triple.get(&SnapshotKey::new(domain, resource)) {
            return Some(SnapshotAttribution::Determined(ForgetFenceSnapshotV3 {
                domain: domain.clone(),
                resource: resource.clone(),
                state: *state,
            }));
        }

        self.legacy.get(resource).map(|state| {
            SnapshotAttribution::Unknown(ForgetFenceSnapshot {
                resource: resource.clone(),
                state: *state,
            })
        })
    }

    pub fn legacy_snapshot_count(&self) -> usize {
        self.legacy.len()
    }

    /// Legacy rows whose domain cannot be determined.
    ///
    /// A legacy row is attributable only when exactly one policy-scope row for
    /// the same resource carries the same state and the row never conflicted.
    /// Everything else is pre-migration stock.
    pub fn unattributed_legacy_count(&self) -> usize {
        self.legacy
            .iter()
            .filter(|(resource, state)| !self.is_shadowed(resource, **state))
            .count()
    }

    fn is_shadowed(&self, resource: &AuthorizationResourceRef, state: ForgetFenceState) -> bool {
        if self.legacy_conflicts.contains(resource) {
            return false;
        }

        let mut shadows = self
            .triple
            .iter()
            .filter(|(key, value)| &key.resource == resource && **value == state);

        shadows.next().is_some() && shadows.next().is_none()
    }

    /// Loads every attributed snapshot of one policy domain.
    ///
    /// A single unattributed legacy row makes the whole scope indeterminable,
    /// because that row could belong to any scope. A legacy row is never
    /// inferred into any `PolicyDomain`.
    pub fn load_scope(
        &self,
        domain: &PolicyDomain,
    ) -> Result<Vec<ForgetFenceSnapshotV3>, ForgetFenceError> {
        if self.unattributed_legacy_count() > 0 {
            return Err(ForgetFenceError::AuthorizationIndeterminate);
        }

        Ok(self
            .triple
            .iter()
            .filter(|(key, _)| key.belongs_to(domain))
            .map(|(key, state)| ForgetFenceSnapshotV3 {
                domain: domain.clone(),
                resource: key.resource.clone(),
                state: *state,
            })
            .collect())
    }

    pub fn encode(&self) -> String {
        let mut encoded = String::new();

        for (key, state) in &self.triple {
            encoded.push_str(&format!(
                "{SNAPSHOT_TAG_V3}\t{}\t{}\t{}\t{}\t{}\n",
                key.tenant.as_str(),
                key.grant_domain.as_str(),
                key.issuer,
                key.resource.as_str(),
                state.as_wire()
            ));
        }

        for (resource, state) in &self.legacy {
            encoded.push_str(&format!(
                "{SNAPSHOT_TAG_V2}\t{}\t{}\n",
                resource.as_str(),
                state.as_wire()
            ));
        }

        for resource in &self.legacy_conflicts {
            encoded.push_str(&format!(
                "{SNAPSHOT_TAG_V2_CONFLICT}\t{}\n",
                resource.as_str()
            ));
        }

        encoded
    }

    /// Decodes persisted rows. Legacy rows stay legacy: decoding never
    /// attributes them to a domain.
    pub fn decode(encoded: &str) -> Result<Self, ForgetFenceError> {
        let mut store = Self::default();

        for line in encoded.lines().filter(|line| !line.trim().is_empty()) {
            let fields: Vec<&str> = line.split('\t').collect();

            match *fields.as_slice() {
                [SNAPSHOT_TAG_V3, tenant, grant_domain, issuer, resource, state] => {
                    let snapshot = ForgetFenceSnapshotV3 {
                        domain: PolicyDomain::new(
                            opaque(tenant)?,
                            opaque(grant_domain)?,
                            issuer_id(issuer)?,
                        ),
                        resource: resource_ref(resource)?,
                        state: ForgetFenceState::from_wire(state)?,
                    };

                    store.triple.insert(
                        SnapshotKey::new(&snapshot.domain, &snapshot.resource),
                        snapshot.state,
                    );
                }
                [SNAPSHOT_TAG_V2, resource, state] => {
                    store
                        .legacy
                        .insert(resource_ref(resource)?, ForgetFenceState::from_wire(state)?);
                }
                [SNAPSHOT_TAG_V2_CONFLICT, resource] => {
                    store.legacy_conflicts.insert(resource_ref(resource)?);
                }
                _ => return Err(ForgetFenceError::AuthorizationIndeterminate),
            }
        }

        // Reconstruct dual-table conflict invariants from `(triple, legacy)` so
        // drift between the two tables can never silently vanish across decode.
        let mut states_by_resource: BTreeMap<AuthorizationResourceRef, BTreeSet<&'static str>> =
            BTreeMap::new();
        for (key, state) in &store.triple {
            states_by_resource
                .entry(key.resource.clone())
                .or_default()
                .insert(state.as_wire());
        }
        for (resource, legacy_state) in &store.legacy {
            if let Some(triple_states) = states_by_resource.get(resource) {
                if triple_states.len() > 1 || !triple_states.contains(legacy_state.as_wire()) {
                    store.legacy_conflicts.insert(resource.clone());
                }
            }
        }

        Ok(store)
    }

    /// Drops the legacy rows, e.g. after an offline migration backfill.
    pub fn clear_legacy_snapshots(&mut self) {
        self.legacy.clear();
        self.legacy_conflicts.clear();
    }

    /// Gate for deleting the legacy read path: no legacy stock left, the
    /// recovery compatibility suite passed, and the Owner approved separately.
    pub fn legacy_read_retirement_gate(
        &self,
        recovery_compatibility_passed: bool,
        owner_approved: bool,
    ) -> Result<(), ForgetFenceError> {
        if self.legacy_snapshot_count() == 0 && recovery_compatibility_passed && owner_approved {
            Ok(())
        } else {
            Err(ForgetFenceError::LegacyReadRetirementBlocked)
        }
    }
}

/// A previously admitted operation.
///
/// This receipt is informational only. It does not authorize a later
/// commit without checking the current fence state again.
#[derive(Clone, Debug)]
pub struct FenceAdmissionReceipt {
    resource: AuthorizationResourceRef,
    operation: FenceOperation,
}

impl FenceAdmissionReceipt {
    pub fn resource(&self) -> &AuthorizationResourceRef {
        &self.resource
    }

    pub fn operation(&self) -> FenceOperation {
        self.operation
    }
}

/// Resource-specific Forget fence state and retention policy.
#[derive(Clone, Debug, Default)]
pub struct ForgetFence {
    states: HashMap<AuthorizationResourceRef, ForgetFenceState>,
    parents: HashMap<AuthorizationResourceRef, AuthorizationResourceRef>,
    legal_holds: HashSet<AuthorizationResourceRef>,
    source_unavailable: bool,
    /// Set when a snapshot restore could not attribute legacy rows. Every
    /// protected operation fails closed until an attributed restore succeeds.
    snapshot_attribution_indeterminate: bool,
    /// Domain bound on the first successful `restore_scope`; prevents silent
    /// cross-domain merging inside one `ForgetFence` instance.
    bound_domain: Option<PolicyDomain>,
}

impl ForgetFence {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_state(&mut self, resource: AuthorizationResourceRef, state: ForgetFenceState) {
        self.states.insert(resource, state);
    }

    pub fn state(&self, resource: &AuthorizationResourceRef) -> ForgetFenceState {
        self.states
            .get(resource)
            .copied()
            .unwrap_or(ForgetFenceState::Inactive)
    }

    /// Establishes a one-way parent-to-child relationship.
    ///
    /// A blocking parent blocks its descendants. A child never changes
    /// or blocks the state of its parent.
    pub fn set_parent(
        &mut self,
        child: AuthorizationResourceRef,
        parent: AuthorizationResourceRef,
    ) {
        self.parents.insert(child, parent);
    }

    pub fn set_legal_hold(&mut self, resource: AuthorizationResourceRef, held: bool) {
        if held {
            self.legal_holds.insert(resource);
        } else {
            self.legal_holds.remove(&resource);
        }
    }

    pub fn has_legal_hold(&self, resource: &AuthorizationResourceRef) -> bool {
        self.legal_holds.contains(resource)
    }

    pub fn set_source_unavailable(&mut self, unavailable: bool) {
        self.source_unavailable = unavailable;
    }

    /// Restores one policy domain's snapshots.
    ///
    /// Any unattributed legacy row fails the restore and marks this fence
    /// indeterminate, so protected operations are refused rather than allowed
    /// against a partially known fence. A fence instance represents one
    /// restored scope; a later attributed restore clears the mark.
    pub fn restore_scope(
        &mut self,
        snapshots: &ForgetFenceSnapshotStore,
        domain: &PolicyDomain,
    ) -> Result<usize, ForgetFenceError> {
        if let Some(existing) = &self.bound_domain {
            if existing != domain {
                self.snapshot_attribution_indeterminate = true;
                return Err(ForgetFenceError::AuthorizationIndeterminate);
            }
        }
        match snapshots.load_scope(domain) {
            Ok(scope) => {
                for snapshot in &scope {
                    self.states
                        .insert(snapshot.resource.clone(), snapshot.state);
                }

                self.bound_domain = Some(domain.clone());
                self.snapshot_attribution_indeterminate = false;
                Ok(scope.len())
            }
            Err(error) => {
                self.snapshot_attribution_indeterminate = true;
                Err(error)
            }
        }
    }

    pub fn snapshot_attribution_indeterminate(&self) -> bool {
        self.snapshot_attribution_indeterminate
    }

    /// Returns the effective fence state, considering ancestor states.
    ///
    /// Unknown states, ancestry cycles and unattributed snapshots fail closed.
    pub fn effective_state(
        &self,
        resource: &AuthorizationResourceRef,
    ) -> Result<ForgetFenceState, ForgetFenceError> {
        if self.source_unavailable {
            return Err(ForgetFenceError::SourceUnavailable);
        }

        if self.snapshot_attribution_indeterminate {
            return Err(ForgetFenceError::AuthorizationIndeterminate);
        }

        let mut current = resource;
        let mut visited = HashSet::new();
        let mut effective = self.state(resource);

        loop {
            if !visited.insert(current.clone()) {
                return Err(ForgetFenceError::AuthorizationIndeterminate);
            }

            if effective.is_blocking() {
                return Ok(effective);
            }

            match self.parents.get(current) {
                Some(parent) => {
                    current = parent;

                    let parent_state = self.state(current);

                    if parent_state.is_blocking() {
                        return Ok(parent_state);
                    }

                    effective = parent_state;
                }
                None => return Ok(ForgetFenceState::Inactive),
            }
        }
    }

    /// Checks whether an operation can enter its protected execution.
    pub fn admit(
        &self,
        resource: &AuthorizationResourceRef,
        operation: FenceOperation,
        management_metadata_permitted: bool,
    ) -> Result<FenceAdmissionReceipt, ForgetFenceError> {
        if self.source_unavailable {
            return Err(ForgetFenceError::SourceUnavailable);
        }

        // Checked before the management-metadata exemption: an indeterminate
        // snapshot attribution must not be bypassed by any operation class.
        if self.snapshot_attribution_indeterminate {
            return Err(ForgetFenceError::AuthorizationIndeterminate);
        }

        if operation == FenceOperation::ManagementMetadata {
            if !management_metadata_permitted {
                return Err(ForgetFenceError::ManagementMetadataNotPermitted);
            }

            return Ok(FenceAdmissionReceipt {
                resource: resource.clone(),
                operation,
            });
        }

        if operation == FenceOperation::Delete && self.has_legal_hold(resource) {
            return Err(ForgetFenceError::RetentionBlocked);
        }

        if self.effective_state(resource)?.is_blocking() {
            return Err(ForgetFenceError::ForgetFenceActive);
        }

        Ok(FenceAdmissionReceipt {
            resource: resource.clone(),
            operation,
        })
    }

    /// Rechecks the current fence at the protected commit point.
    pub fn recheck_commit(&self, receipt: &FenceAdmissionReceipt) -> Result<(), ForgetFenceError> {
        if self.source_unavailable {
            return Err(ForgetFenceError::SourceUnavailable);
        }

        if self.snapshot_attribution_indeterminate {
            return Err(ForgetFenceError::AuthorizationIndeterminate);
        }

        if receipt.operation == FenceOperation::ManagementMetadata {
            return Ok(());
        }

        if receipt.operation == FenceOperation::Delete && self.has_legal_hold(&receipt.resource) {
            return Err(ForgetFenceError::RetentionBlocked);
        }

        if self.effective_state(&receipt.resource)?.is_blocking() {
            return Err(ForgetFenceError::FenceActivatedMidFlight);
        }

        Ok(())
    }

    /// Replay always performs fresh admission against current state.
    pub fn revalidate_replay(
        &self,
        resource: &AuthorizationResourceRef,
        operation: FenceOperation,
        management_metadata_permitted: bool,
    ) -> Result<FenceAdmissionReceipt, ForgetFenceError> {
        self.admit(resource, operation, management_metadata_permitted)
    }

    /// Validates time bounds before admitting an operation.
    pub fn admit_with_time(
        &self,
        resource: &AuthorizationResourceRef,
        operation: FenceOperation,
        management_metadata_permitted: bool,
        bounds: &FenceTimeBounds,
        now: Option<&Timestamp>,
    ) -> Result<FenceAdmissionReceipt, ForgetFenceError> {
        bounds.validate(now)?;

        self.admit(resource, operation, management_metadata_permitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(value: &str) -> AuthorizationResourceRef {
        AuthorizationResourceRef::new(value).unwrap()
    }

    fn active_receipt(
        fence: &ForgetFence,
        resource: &AuthorizationResourceRef,
        operation: FenceOperation,
    ) -> FenceAdmissionReceipt {
        fence.admit(resource, operation, false).unwrap()
    }

    #[test]
    fn inactive_fence_allows_protected_operations() {
        let fence = ForgetFence::new();
        let resource = resource("resource-1");

        for operation in [
            FenceOperation::Read,
            FenceOperation::Write,
            FenceOperation::Export,
            FenceOperation::Delivery,
            FenceOperation::Delete,
        ] {
            assert!(fence.admit(&resource, operation, false).is_ok());
        }
    }

    #[test]
    fn active_fence_blocks_all_protected_operations() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_state(resource.clone(), ForgetFenceState::Active);

        for operation in [
            FenceOperation::Read,
            FenceOperation::Write,
            FenceOperation::Export,
            FenceOperation::Delivery,
            FenceOperation::Delete,
        ] {
            assert_eq!(
                fence.admit(&resource, operation, false).unwrap_err(),
                ForgetFenceError::ForgetFenceActive
            );
        }
    }

    #[test]
    fn completed_fence_fails_closed() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_state(resource.clone(), ForgetFenceState::Completed);

        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );
    }

    #[test]
    fn unknown_fence_fails_closed() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_state(resource.clone(), ForgetFenceState::Unknown);

        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );
    }

    #[test]
    fn management_metadata_requires_explicit_permission() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_state(resource.clone(), ForgetFenceState::Active);

        assert_eq!(
            fence
                .admit(&resource, FenceOperation::ManagementMetadata, false)
                .unwrap_err(),
            ForgetFenceError::ManagementMetadataNotPermitted
        );

        assert!(fence
            .admit(&resource, FenceOperation::ManagementMetadata, true)
            .is_ok());
    }

    #[test]
    fn legal_hold_blocks_delete_but_not_read() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_legal_hold(resource.clone(), true);

        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Delete, false)
                .unwrap_err(),
            ForgetFenceError::RetentionBlocked
        );

        assert!(fence.admit(&resource, FenceOperation::Read, false).is_ok());
    }

    #[test]
    fn commit_recheck_detects_midflight_fence_activation() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        let receipt = active_receipt(&fence, &resource, FenceOperation::Write);

        fence.set_state(resource, ForgetFenceState::Active);

        assert_eq!(
            fence.recheck_commit(&receipt).unwrap_err(),
            ForgetFenceError::FenceActivatedMidFlight
        );
    }

    #[test]
    fn replay_revalidates_current_fence() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        let receipt = active_receipt(&fence, &resource, FenceOperation::Read);

        fence.set_state(resource.clone(), ForgetFenceState::Active);

        assert_eq!(
            fence
                .revalidate_replay(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );

        assert_eq!(
            fence.recheck_commit(&receipt).unwrap_err(),
            ForgetFenceError::FenceActivatedMidFlight
        );
    }

    #[test]
    fn parent_fence_blocks_child() {
        let mut fence = ForgetFence::new();
        let parent = resource("parent");
        let child = resource("child");

        fence.set_parent(child.clone(), parent.clone());
        fence.set_state(parent, ForgetFenceState::Active);

        assert_eq!(
            fence
                .admit(&child, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );
    }

    #[test]
    fn child_fence_does_not_block_parent() {
        let mut fence = ForgetFence::new();
        let parent = resource("parent");
        let child = resource("child");

        fence.set_parent(child.clone(), parent.clone());
        fence.set_state(child, ForgetFenceState::Active);

        assert!(fence.admit(&parent, FenceOperation::Read, false).is_ok());
    }

    #[test]
    fn source_unavailable_fails_closed() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        fence.set_source_unavailable(true);

        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::SourceUnavailable
        );
    }

    #[test]
    fn source_unavailable_also_blocks_commit_recheck() {
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        let receipt = active_receipt(&fence, &resource, FenceOperation::Write);

        fence.set_source_unavailable(true);

        assert_eq!(
            fence.recheck_commit(&receipt).unwrap_err(),
            ForgetFenceError::SourceUnavailable
        );
    }

    #[test]
    fn missing_time_fails_closed() {
        let fence = ForgetFence::new();
        let resource = resource("resource-1");

        let bounds = FenceTimeBounds {
            not_before: Some(Timestamp::new("2026-11-27T00:00:00Z").unwrap()),
            expires_at: Some(Timestamp::new("2026-11-28T00:00:00Z").unwrap()),
        };

        assert_eq!(
            fence
                .admit_with_time(&resource, FenceOperation::Read, false, &bounds, None)
                .unwrap_err(),
            ForgetFenceError::MissingTimestamp
        );
    }

    #[test]
    fn invalid_time_bounds_fail_closed() {
        let fence = ForgetFence::new();
        let resource = resource("resource-1");

        let bounds = FenceTimeBounds {
            not_before: Some(Timestamp::new("2026-11-28T00:00:00Z").unwrap()),
            expires_at: Some(Timestamp::new("2026-11-27T00:00:00Z").unwrap()),
        };

        let now = Timestamp::new("2026-11-27T12:00:00Z").unwrap();

        assert_eq!(
            fence
                .admit_with_time(&resource, FenceOperation::Read, false, &bounds, Some(&now))
                .unwrap_err(),
            ForgetFenceError::InvalidTimeBounds
        );
    }

    #[test]
    fn expired_time_bounds_fail_closed() {
        let fence = ForgetFence::new();
        let resource = resource("resource-1");

        let bounds = FenceTimeBounds {
            not_before: Some(Timestamp::new("2026-11-27T00:00:00Z").unwrap()),
            expires_at: Some(Timestamp::new("2026-11-28T00:00:00Z").unwrap()),
        };

        let now = Timestamp::new("2026-11-28T00:00:00Z").unwrap();

        assert_eq!(
            fence
                .admit_with_time(&resource, FenceOperation::Read, false, &bounds, Some(&now))
                .unwrap_err(),
            ForgetFenceError::AuthorizationIndeterminate
        );
    }

    #[test]
    fn reason_codes_match_contract() {
        assert_eq!(
            ForgetFenceError::ForgetFenceActive.reason_code(),
            "FORGET_FENCE_ACTIVE"
        );

        assert_eq!(
            ForgetFenceError::RetentionBlocked.reason_code(),
            "RETENTION_BLOCKED"
        );

        assert_eq!(
            ForgetFenceError::AuthorizationIndeterminate.reason_code(),
            "AUTHORIZATION_INDETERMINATE"
        );

        assert_eq!(
            ForgetFenceError::FenceActivatedMidFlight.reason_code(),
            "FORGET_FENCE_ACTIVE"
        );
    }

    #[test]
    fn parent_cycles_fail_closed() {
        let mut fence = ForgetFence::new();
        let first = resource("first");
        let second = resource("second");

        fence.set_parent(first.clone(), second.clone());
        fence.set_parent(second, first.clone());

        assert_eq!(
            fence
                .admit(&first, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::AuthorizationIndeterminate
        );
    }

    fn domain(grant_domain: &str, issuer_id: &str) -> PolicyDomain {
        PolicyDomain::new(
            OpaqueId::new("tenant-a").unwrap(),
            OpaqueId::new(grant_domain).unwrap(),
            IssuerId::new(issuer_id).unwrap(),
        )
    }

    fn triple(
        grant_domain: &str,
        issuer_id: &str,
        resource_id: &str,
        state: ForgetFenceState,
    ) -> ForgetFenceSnapshotV3 {
        ForgetFenceSnapshotV3 {
            domain: domain(grant_domain, issuer_id),
            resource: resource(resource_id),
            state,
        }
    }

    fn legacy_only_store() -> ForgetFenceSnapshotStore {
        ForgetFenceSnapshotStore::decode("ff-snapshot/v2\tresource-1\tactive\n").unwrap()
    }

    #[test]
    fn triple_snapshot_roundtrip_keeps_scope_and_state() {
        let mut store = ForgetFenceSnapshotStore::new();
        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active,
            ))
            .unwrap();

        assert_eq!(
            store
                .read(&domain("policy-a", "issuer-1"), &resource("resource-1"))
                .unwrap(),
            SnapshotAttribution::Determined(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active
            ))
        );

        let decoded = ForgetFenceSnapshotStore::decode(&store.encode()).unwrap();
        let scope = decoded.load_scope(&domain("policy-a", "issuer-1")).unwrap();

        assert_eq!(
            scope,
            vec![triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active
            )]
        );
        assert_eq!(
            decoded.read(&domain("policy-a", "issuer-1"), &resource("resource-1")),
            store.read(&domain("policy-a", "issuer-1"), &resource("resource-1"))
        );
    }

    #[test]
    fn legacy_snapshot_is_readable_but_attribution_unknown() {
        let store = legacy_only_store();

        assert_eq!(store.legacy_snapshot_count(), 1);
        assert_eq!(
            store.read(&domain("policy-a", "issuer-1"), &resource("resource-1")),
            Some(SnapshotAttribution::Unknown(ForgetFenceSnapshot {
                resource: resource("resource-1"),
                state: ForgetFenceState::Active,
            }))
        );
        assert_eq!(
            store.load_scope(&domain("policy-a", "issuer-1")),
            Err(ForgetFenceError::AuthorizationIndeterminate)
        );
    }

    #[test]
    fn dual_write_keeps_legacy_row_consistent_with_triple() {
        let mut store = ForgetFenceSnapshotStore::new();
        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Completed,
            ))
            .unwrap();

        assert_eq!(store.legacy_snapshot_count(), 1);
        assert_eq!(store.unattributed_legacy_count(), 0);

        let decoded = ForgetFenceSnapshotStore::decode(&store.encode()).unwrap();
        assert_eq!(decoded.unattributed_legacy_count(), 0);
        assert_eq!(decoded.legacy_snapshot_count(), 1);

        let determined = decoded
            .read(&domain("policy-a", "issuer-1"), &resource("resource-1"))
            .unwrap();

        match determined {
            SnapshotAttribution::Determined(snapshot) => {
                assert_eq!(snapshot.state, ForgetFenceState::Completed);

                let legacy = decoded.read(&domain("policy-b", "issuer-2"), &resource("resource-1"));

                assert_eq!(
                    legacy,
                    Some(SnapshotAttribution::Unknown(ForgetFenceSnapshot {
                        resource: resource("resource-1"),
                        state: ForgetFenceState::Completed,
                    }))
                );
            }
            SnapshotAttribution::Unknown(_) => panic!("triple row must win over the legacy row"),
        }
    }

    #[test]
    fn inferring_a_domain_for_a_legacy_snapshot_is_an_error() {
        let store = legacy_only_store();

        for grant_domain in ["policy-a", "policy-b"] {
            for issuer_id in ["issuer-1", "issuer-2"] {
                let attribution =
                    store.read(&domain(grant_domain, issuer_id), &resource("resource-1"));

                assert!(matches!(attribution, Some(SnapshotAttribution::Unknown(_))));
                assert_eq!(
                    store.load_scope(&domain(grant_domain, issuer_id)),
                    Err(ForgetFenceError::AuthorizationIndeterminate)
                );
            }
        }

        assert_eq!(
            store.read(&domain("policy-a", "issuer-1"), &resource("resource-2")),
            None
        );
    }

    #[test]
    fn migration_window_mixed_stock_blocks_scope_load() {
        let mixed = [
            "ff-snapshot/v3\ttenant-a\tpolicy-a\tissuer-1\tresource-a\tactive",
            "ff-snapshot/v2\tresource-a\tactive",
            "ff-snapshot/v2\tresource-b\tactive",
        ]
        .join("\n");

        let mut store = ForgetFenceSnapshotStore::decode(&mixed).unwrap();

        assert_eq!(store.legacy_snapshot_count(), 2);
        assert_eq!(store.unattributed_legacy_count(), 1);
        assert_eq!(
            store.load_scope(&domain("policy-a", "issuer-1")),
            Err(ForgetFenceError::AuthorizationIndeterminate)
        );

        store.clear_legacy_snapshots();

        assert_eq!(store.legacy_snapshot_count(), 0);
        assert_eq!(
            store.load_scope(&domain("policy-a", "issuer-1")).unwrap(),
            vec![triple(
                "policy-a",
                "issuer-1",
                "resource-a",
                ForgetFenceState::Active
            )]
        );
    }

    #[test]
    fn legacy_read_retirement_needs_zero_stock_compat_and_owner_approval() {
        let mut store = ForgetFenceSnapshotStore::new();
        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active,
            ))
            .unwrap();

        assert_eq!(
            store.legacy_read_retirement_gate(true, true),
            Err(ForgetFenceError::LegacyReadRetirementBlocked)
        );

        store.clear_legacy_snapshots();

        assert_eq!(
            store.legacy_read_retirement_gate(false, true),
            Err(ForgetFenceError::LegacyReadRetirementBlocked)
        );
        assert_eq!(
            store.legacy_read_retirement_gate(true, false),
            Err(ForgetFenceError::LegacyReadRetirementBlocked)
        );
        assert_eq!(store.legacy_read_retirement_gate(true, true), Ok(()));
    }

    #[test]
    fn unattributed_restore_fails_closed_until_attribution_succeeds() {
        let mut store = legacy_only_store();
        let mut fence = ForgetFence::new();
        let resource = resource("resource-1");

        assert_eq!(
            fence.restore_scope(&store, &domain("policy-a", "issuer-1")),
            Err(ForgetFenceError::AuthorizationIndeterminate)
        );
        assert!(fence.snapshot_attribution_indeterminate());
        assert_eq!(fence.state(&resource), ForgetFenceState::Inactive);
        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::AuthorizationIndeterminate
        );

        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active,
            ))
            .unwrap();

        assert_eq!(
            fence.restore_scope(&store, &domain("policy-a", "issuer-1")),
            Ok(1)
        );
        assert!(!fence.snapshot_attribution_indeterminate());
        assert_eq!(
            fence
                .admit(&resource, FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );
    }

    #[test]
    fn conflicting_dual_writes_are_never_treated_as_attributed() {
        let mut store = ForgetFenceSnapshotStore::new();
        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active,
            ))
            .unwrap();
        store
            .write(triple(
                "policy-b",
                "issuer-2",
                "resource-1",
                ForgetFenceState::Completed,
            ))
            .unwrap();

        assert_eq!(store.legacy_snapshot_count(), 1);
        assert_eq!(store.unattributed_legacy_count(), 1);

        for (grant_domain, issuer_id) in [("policy-a", "issuer-1"), ("policy-b", "issuer-2")] {
            assert_eq!(
                store.load_scope(&domain(grant_domain, issuer_id)),
                Err(ForgetFenceError::AuthorizationIndeterminate)
            );
        }
    }

    #[test]
    fn policy_domain_issuer_dimension_partitions_fences() {
        let mut store = ForgetFenceSnapshotStore::new();
        store
            .write(triple(
                "policy-a",
                "issuer-1",
                "resource-1",
                ForgetFenceState::Active,
            ))
            .unwrap();
        store
            .write(triple(
                "policy-a",
                "issuer-2",
                "resource-2",
                ForgetFenceState::Completed,
            ))
            .unwrap();

        // Same tenant and grant domain, different issuer: issuer-1's fence is
        // never served to issuer-2. Only the unattributed legacy shadow of
        // resource-1 is visible there.
        assert!(matches!(
            store.read(&domain("policy-a", "issuer-2"), &resource("resource-1")),
            Some(SnapshotAttribution::Unknown(_))
        ));
        assert_eq!(
            store.load_scope(&domain("policy-a", "issuer-2")).unwrap(),
            vec![triple(
                "policy-a",
                "issuer-2",
                "resource-2",
                ForgetFenceState::Completed
            )]
        );

        let mut fence = ForgetFence::new();
        assert_eq!(
            fence.restore_scope(&store, &domain("policy-a", "issuer-2")),
            Ok(1)
        );
        assert_eq!(
            fence
                .admit(&resource("resource-2"), FenceOperation::Read, false)
                .unwrap_err(),
            ForgetFenceError::ForgetFenceActive
        );
        assert!(fence
            .admit(&resource("resource-1"), FenceOperation::Read, false)
            .is_ok());
    }
}
