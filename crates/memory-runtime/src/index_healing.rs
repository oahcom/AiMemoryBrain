use crate::{CanonicalCommitCursor, ForgetFenceCursor, PermissionEpoch, VerifiedIndexGeneration};
use std::collections::BTreeSet;

/// Index service state. Only `Healthy` is permitted to serve read requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexHealthState {
    Healthy,
    Quarantined,
    CatchingUp,
    ShadowRebuilding,
    Verifying,
}

/// Authoritative snapshot against which all index replicas are checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexAuthoritySnapshot {
    pub commit_cursor: CanonicalCommitCursor,
    pub forget_fence_cursor: ForgetFenceCursor,
    pub permission_epoch: PermissionEpoch,
    pub fenced_memory_ids: BTreeSet<String>,
}

/// Progress reported by one index partition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexReplicaProgress {
    pub partition_id: String,
    pub applied_through: CanonicalCommitCursor,
    pub applied_fence_cursor: ForgetFenceCursor,
    pub permission_epoch: PermissionEpoch,
    pub has_gap: bool,
}

/// Contents and watermarks of the rebuilt shadow index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowIndexSnapshot {
    pub replicas: Vec<IndexReplicaProgress>,
    pub memory_ids: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexHealingError {
    NoReplicas,
    InvalidPartitionId,
    DuplicatePartition,
    MissingRequiredPartition,
    UnexpectedPartition,
    IndexGap,
    CommitLag,
    FenceLag,
    PermissionEpochMismatch,
    NotQuarantined,
    NotCatchingUp,
    NotShadowRebuilding,
    NotVerifying,
    NotCaughtUp,
    MissingShadowIndex,
    FencedMemoryResurrection,
    GenerationOverflow,
    ReadServiceQuarantined,
}

/// Fail-closed index healing state machine.
///
/// A controller starts in `Healthy`. Any observed drift immediately moves it
/// to `Quarantined`; successful observations alone never clear quarantine.
/// Recovery requires catch-up, shadow rebuild, verification, and an atomic
/// generation-incrementing switch.
///
/// `expected_partitions` is the complete configured partition inventory.
/// Every replica observation must contain exactly this set of partition IDs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexHealingController {
    state: IndexHealthState,
    generation: VerifiedIndexGeneration,
    expected_partitions: BTreeSet<String>,
    authority: Option<IndexAuthoritySnapshot>,
    shadow: Option<ShadowIndexSnapshot>,
    caught_up: bool,
}

impl IndexHealingController {
    pub fn new(
        generation: VerifiedIndexGeneration,
        expected_partitions: BTreeSet<String>,
    ) -> Result<Self, IndexHealingError> {
        if expected_partitions.is_empty() {
            return Err(IndexHealingError::NoReplicas);
        }

        if expected_partitions
            .iter()
            .any(|partition_id| partition_id.trim().is_empty())
        {
            return Err(IndexHealingError::InvalidPartitionId);
        }

        Ok(Self {
            state: IndexHealthState::Healthy,
            generation,
            expected_partitions,
            authority: None,
            shadow: None,
            caught_up: false,
        })
    }

    pub fn state(&self) -> IndexHealthState {
        self.state
    }

    pub fn generation(&self) -> VerifiedIndexGeneration {
        self.generation
    }

    /// Read admission is denied in every state except `Healthy`.
    pub fn ensure_readable(&self) -> Result<(), IndexHealingError> {
        if self.state == IndexHealthState::Healthy {
            Ok(())
        } else {
            Err(IndexHealingError::ReadServiceQuarantined)
        }
    }

    /// Inspect live replicas against the authoritative commit/fence/epoch
    /// and the controller's complete expected partition inventory.
    ///
    /// Any drift quarantines immediately. A clean observation does not
    /// automatically restore service after quarantine.
    pub fn detect_drift(
        &mut self,
        authority: &IndexAuthoritySnapshot,
        replicas: &[IndexReplicaProgress],
    ) -> Result<(), IndexHealingError> {
        if let Err(error) = validate_replicas(&self.expected_partitions, authority, replicas) {
            self.quarantine_with_authority(authority);
            return Err(error);
        }

        if self.state != IndexHealthState::Healthy {
            return Err(IndexHealingError::NotQuarantined);
        }

        self.authority = Some(authority.clone());
        Ok(())
    }

    fn quarantine(&mut self) {
        self.state = IndexHealthState::Quarantined;
        self.caught_up = false;
        self.shadow = None;
    }

    fn quarantine_with_authority(&mut self, authority: &IndexAuthoritySnapshot) {
        self.authority = Some(authority.clone());
        self.quarantine();
    }

    /// Explicitly enter catch-up after quarantine.
    pub fn begin_catching_up(&mut self) -> Result<(), IndexHealingError> {
        if self.state != IndexHealthState::Quarantined {
            return Err(IndexHealingError::NotQuarantined);
        }
        if self.authority.is_none() {
            return Err(IndexHealingError::NotCaughtUp);
        }

        self.state = IndexHealthState::CatchingUp;
        self.caught_up = false;
        Ok(())
    }

    /// Mark catch-up complete only when every expected replica reaches the
    /// authority and the observed inventory exactly matches the expected set.
    pub fn mark_caught_up(
        &mut self,
        replicas: &[IndexReplicaProgress],
    ) -> Result<(), IndexHealingError> {
        if self.state != IndexHealthState::CatchingUp {
            return Err(IndexHealingError::NotCatchingUp);
        }

        let authority = self
            .authority
            .as_ref()
            .ok_or(IndexHealingError::NotCaughtUp)?;

        if let Err(error) = validate_replicas(&self.expected_partitions, authority, replicas) {
            self.quarantine();
            return Err(error);
        }

        self.caught_up = true;
        Ok(())
    }

    pub fn begin_shadow_rebuilding(&mut self) -> Result<(), IndexHealingError> {
        if self.state != IndexHealthState::CatchingUp {
            return Err(IndexHealingError::NotCatchingUp);
        }
        if !self.caught_up {
            return Err(IndexHealingError::NotCaughtUp);
        }

        self.shadow = None;
        self.state = IndexHealthState::ShadowRebuilding;
        Ok(())
    }

    /// Record a completed shadow build.
    ///
    /// A shadow containing any currently fenced memory ID is rejected
    /// immediately and the controller is quarantined. Its replica inventory
    /// must exactly match the controller's expected partition inventory.
    pub fn record_shadow_index(
        &mut self,
        snapshot: ShadowIndexSnapshot,
    ) -> Result<(), IndexHealingError> {
        if self.state != IndexHealthState::ShadowRebuilding {
            return Err(IndexHealingError::NotShadowRebuilding);
        }

        let authority = self
            .authority
            .as_ref()
            .ok_or(IndexHealingError::NotCaughtUp)?;

        if snapshot
            .memory_ids
            .iter()
            .any(|id| authority.fenced_memory_ids.contains(id))
        {
            self.quarantine();
            return Err(IndexHealingError::FencedMemoryResurrection);
        }

        if let Err(error) =
            validate_replicas(&self.expected_partitions, authority, &snapshot.replicas)
        {
            self.quarantine();
            return Err(error);
        }

        self.shadow = Some(snapshot);
        Ok(())
    }

    /// Enter verification only with a present, clean shadow index.
    pub fn begin_verifying(&mut self) -> Result<(), IndexHealingError> {
        if self.state != IndexHealthState::ShadowRebuilding {
            return Err(IndexHealingError::NotShadowRebuilding);
        }

        let authority = self
            .authority
            .as_ref()
            .ok_or(IndexHealingError::NotCaughtUp)?;
        let shadow = self
            .shadow
            .as_ref()
            .ok_or(IndexHealingError::MissingShadowIndex)?;

        if shadow
            .memory_ids
            .iter()
            .any(|id| authority.fenced_memory_ids.contains(id))
        {
            self.quarantine();
            return Err(IndexHealingError::FencedMemoryResurrection);
        }

        if let Err(error) =
            validate_replicas(&self.expected_partitions, authority, &shadow.replicas)
        {
            self.quarantine();
            return Err(error);
        }

        self.state = IndexHealthState::Verifying;
        Ok(())
    }

    /// Atomically switch to the verified shadow index.
    ///
    /// The latest authority and the complete expected partition inventory are
    /// rechecked immediately before the switch. Commit/fence lag, epoch
    /// mismatch, inventory drift, fenced IDs, or generation overflow all
    /// prevent the switch. The generation can only increase.
    pub fn atomic_switch(
        &mut self,
        latest_authority: &IndexAuthoritySnapshot,
    ) -> Result<VerifiedIndexGeneration, IndexHealingError> {
        if self.state != IndexHealthState::Verifying {
            return Err(IndexHealingError::NotVerifying);
        }

        let shadow = self
            .shadow
            .as_ref()
            .ok_or(IndexHealingError::MissingShadowIndex)?;

        if shadow
            .memory_ids
            .iter()
            .any(|id| latest_authority.fenced_memory_ids.contains(id))
        {
            self.quarantine();
            return Err(IndexHealingError::FencedMemoryResurrection);
        }

        if let Err(error) = validate_replicas(
            &self.expected_partitions,
            latest_authority,
            &shadow.replicas,
        ) {
            self.quarantine();
            return Err(error);
        }

        let next = self
            .generation
            .0
            .checked_add(1)
            .ok_or(IndexHealingError::GenerationOverflow)?;

        let next_generation = VerifiedIndexGeneration(next);
        self.authority = Some(latest_authority.clone());
        self.generation = next_generation;
        self.shadow = None;
        self.caught_up = false;
        self.state = IndexHealthState::Healthy;

        Ok(next_generation)
    }
}

fn validate_replicas(
    expected_partitions: &BTreeSet<String>,
    authority: &IndexAuthoritySnapshot,
    replicas: &[IndexReplicaProgress],
) -> Result<(), IndexHealingError> {
    if replicas.is_empty() {
        return Err(IndexHealingError::NoReplicas);
    }

    let mut seen = BTreeSet::new();

    for replica in replicas {
        if replica.partition_id.trim().is_empty() {
            return Err(IndexHealingError::InvalidPartitionId);
        }

        if !seen.insert(replica.partition_id.as_str()) {
            return Err(IndexHealingError::DuplicatePartition);
        }

        if !expected_partitions.contains(&replica.partition_id) {
            return Err(IndexHealingError::UnexpectedPartition);
        }

        if replica.has_gap {
            return Err(IndexHealingError::IndexGap);
        }

        if replica.applied_through.value() < authority.commit_cursor.value() {
            return Err(IndexHealingError::CommitLag);
        }

        if replica.applied_fence_cursor.value() < authority.forget_fence_cursor.value() {
            return Err(IndexHealingError::FenceLag);
        }

        if replica.permission_epoch != authority.permission_epoch {
            return Err(IndexHealingError::PermissionEpochMismatch);
        }
    }

    if expected_partitions
        .iter()
        .any(|partition_id| !seen.contains(partition_id.as_str()))
    {
        return Err(IndexHealingError::MissingRequiredPartition);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_partitions() -> BTreeSet<String> {
        BTreeSet::from(["fts5-primary".to_owned(), "vector-primary".to_owned()])
    }

    fn controller(generation: u64) -> IndexHealingController {
        IndexHealingController::new(VerifiedIndexGeneration(generation), expected_partitions())
            .unwrap()
    }

    fn authority() -> IndexAuthoritySnapshot {
        IndexAuthoritySnapshot {
            commit_cursor: CanonicalCommitCursor::new(100),
            forget_fence_cursor: ForgetFenceCursor::new(20),
            permission_epoch: PermissionEpoch::new(7),
            fenced_memory_ids: BTreeSet::from(["memory-deleted".to_owned()]),
        }
    }

    fn replica(
        id: &str,
        commit: u64,
        fence: u64,
        epoch: u64,
        has_gap: bool,
    ) -> IndexReplicaProgress {
        IndexReplicaProgress {
            partition_id: id.to_owned(),
            applied_through: CanonicalCommitCursor::new(commit),
            applied_fence_cursor: ForgetFenceCursor::new(fence),
            permission_epoch: PermissionEpoch::new(epoch),
            has_gap,
        }
    }

    fn healthy_replicas() -> Vec<IndexReplicaProgress> {
        vec![
            replica("fts5-primary", 100, 20, 7, false),
            replica("vector-primary", 100, 20, 7, false),
        ]
    }

    fn clean_shadow() -> ShadowIndexSnapshot {
        ShadowIndexSnapshot {
            replicas: healthy_replicas(),
            memory_ids: BTreeSet::from(["memory-live".to_owned()]),
        }
    }

    fn reach_shadow_rebuilding(controller: &mut IndexHealingController) {
        let authority = authority();
        controller
            .detect_drift(
                &authority,
                &[
                    replica("fts5-primary", 99, 20, 7, false),
                    replica("vector-primary", 100, 20, 7, false),
                ],
            )
            .unwrap_err();
        assert_eq!(controller.state(), IndexHealthState::Quarantined);

        controller.begin_catching_up().unwrap();
        controller.mark_caught_up(&healthy_replicas()).unwrap();
        controller.begin_shadow_rebuilding().unwrap();
    }

    #[test]
    fn e2e18_gap_detection_quarantines_immediately() {
        let mut controller = controller(3);
        let result = controller.detect_drift(
            &authority(),
            &[
                replica("fts5-primary", 100, 20, 7, true),
                replica("vector-primary", 100, 20, 7, false),
            ],
        );

        assert_eq!(result, Err(IndexHealingError::IndexGap));
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_commit_fence_and_epoch_drift_each_quarantine() {
        let cases = [
            (
                replica("fts5-primary", 99, 20, 7, false),
                IndexHealingError::CommitLag,
            ),
            (
                replica("fts5-primary", 100, 19, 7, false),
                IndexHealingError::FenceLag,
            ),
            (
                replica("fts5-primary", 100, 20, 8, false),
                IndexHealingError::PermissionEpochMismatch,
            ),
        ];

        for (bad_replica, expected) in cases {
            let mut controller = controller(1);
            let replicas = vec![bad_replica, replica("vector-primary", 100, 20, 7, false)];

            assert_eq!(
                controller.detect_drift(&authority(), &replicas),
                Err(expected)
            );
            assert_eq!(controller.state(), IndexHealthState::Quarantined);
        }
    }

    #[test]
    fn e2e18_quarantine_rejects_read_service() {
        let mut controller = controller(1);
        controller
            .detect_drift(
                &authority(),
                &[
                    replica("fts5-primary", 99, 20, 7, false),
                    replica("vector-primary", 100, 20, 7, false),
                ],
            )
            .unwrap_err();

        assert_eq!(
            controller.ensure_readable(),
            Err(IndexHealingError::ReadServiceQuarantined)
        );
    }

    #[test]
    fn e2e18_catch_up_requires_all_authoritative_watermarks() {
        let mut controller = controller(1);
        controller
            .detect_drift(
                &authority(),
                &[
                    replica("fts5-primary", 99, 20, 7, false),
                    replica("vector-primary", 100, 20, 7, false),
                ],
            )
            .unwrap_err();
        controller.begin_catching_up().unwrap();

        assert_eq!(
            controller.mark_caught_up(&[
                replica("fts5-primary", 100, 19, 7, false),
                replica("vector-primary", 100, 20, 7, false),
            ]),
            Err(IndexHealingError::FenceLag)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_shadow_rebuilding_requires_completed_catch_up() {
        let mut controller = controller(1);
        controller
            .detect_drift(
                &authority(),
                &[
                    replica("fts5-primary", 99, 20, 7, false),
                    replica("vector-primary", 100, 20, 7, false),
                ],
            )
            .unwrap_err();
        controller.begin_catching_up().unwrap();

        assert_eq!(
            controller.begin_shadow_rebuilding(),
            Err(IndexHealingError::NotCaughtUp)
        );

        controller.mark_caught_up(&healthy_replicas()).unwrap();
        controller.begin_shadow_rebuilding().unwrap();
        assert_eq!(controller.state(), IndexHealthState::ShadowRebuilding);
    }

    #[test]
    fn e2e18_shadow_index_cannot_reintroduce_fenced_memory() {
        let mut controller = controller(1);
        reach_shadow_rebuilding(&mut controller);

        let mut resurrecting = clean_shadow();
        resurrecting.memory_ids.insert("memory-deleted".to_owned());

        assert_eq!(
            controller.record_shadow_index(resurrecting),
            Err(IndexHealingError::FencedMemoryResurrection)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_verification_rechecks_fences_and_watermarks() {
        let mut controller = controller(1);
        reach_shadow_rebuilding(&mut controller);
        controller.record_shadow_index(clean_shadow()).unwrap();
        controller.begin_verifying().unwrap();

        let mut latest = authority();
        latest.fenced_memory_ids.insert("memory-live".to_owned());

        assert_eq!(
            controller.atomic_switch(&latest),
            Err(IndexHealingError::FencedMemoryResurrection)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_verified_shadow_switches_atomically_and_generation_only_increases() {
        let mut controller = controller(4);
        reach_shadow_rebuilding(&mut controller);
        controller.record_shadow_index(clean_shadow()).unwrap();
        controller.begin_verifying().unwrap();

        let first = controller.atomic_switch(&authority()).unwrap();
        assert_eq!(first, VerifiedIndexGeneration(5));
        assert_eq!(controller.generation(), VerifiedIndexGeneration(5));
        assert_eq!(controller.state(), IndexHealthState::Healthy);
        assert_eq!(controller.ensure_readable(), Ok(()));

        controller
            .detect_drift(
                &authority(),
                &[
                    replica("fts5-primary", 99, 20, 7, false),
                    replica("vector-primary", 100, 20, 7, false),
                ],
            )
            .unwrap_err();
        controller.begin_catching_up().unwrap();
        controller.mark_caught_up(&healthy_replicas()).unwrap();
        controller.begin_shadow_rebuilding().unwrap();
        controller.record_shadow_index(clean_shadow()).unwrap();
        controller.begin_verifying().unwrap();

        let second = controller.atomic_switch(&authority()).unwrap();
        assert_eq!(second, VerifiedIndexGeneration(6));
        assert!(second > first);
    }

    #[test]
    fn e2e18_missing_required_partition_quarantines_at_detect_drift() {
        let mut controller = controller(1);
        let incomplete_inventory = vec![replica("fts5-primary", 100, 20, 7, false)];

        assert_eq!(
            controller.detect_drift(&authority(), &incomplete_inventory),
            Err(IndexHealingError::MissingRequiredPartition)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_missing_required_partition_rejects_atomic_switch() {
        let mut controller = controller(1);
        reach_shadow_rebuilding(&mut controller);
        controller.record_shadow_index(clean_shadow()).unwrap();
        controller.begin_verifying().unwrap();

        // Simulate an incomplete shadow inventory discovered at the final
        // switch boundary, after the earlier shadow validation.
        controller.shadow = Some(ShadowIndexSnapshot {
            replicas: vec![replica("fts5-primary", 100, 20, 7, false)],
            memory_ids: BTreeSet::from(["memory-live".to_owned()]),
        });

        assert_eq!(
            controller.atomic_switch(&authority()),
            Err(IndexHealingError::MissingRequiredPartition)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
        assert_eq!(controller.generation(), VerifiedIndexGeneration(1));
    }

    #[test]
    fn e2e18_unexpected_partition_is_rejected_and_quarantines() {
        let mut controller = controller(1);
        let replicas = vec![
            replica("fts5-primary", 100, 20, 7, false),
            replica("vector-primary", 100, 20, 7, false),
            replica("unexpected-primary", 100, 20, 7, false),
        ];

        assert_eq!(
            controller.detect_drift(&authority(), &replicas),
            Err(IndexHealingError::UnexpectedPartition)
        );
        assert_eq!(controller.state(), IndexHealthState::Quarantined);
    }

    #[test]
    fn e2e18_empty_expected_partition_inventory_is_rejected() {
        assert_eq!(
            IndexHealingController::new(VerifiedIndexGeneration(1), BTreeSet::new()),
            Err(IndexHealingError::NoReplicas)
        );
    }

    #[test]
    fn e2e18_blank_expected_partition_id_is_rejected() {
        let expected = BTreeSet::from(["fts5-primary".to_owned(), " ".to_owned()]);

        assert_eq!(
            IndexHealingController::new(VerifiedIndexGeneration(1), expected),
            Err(IndexHealingError::InvalidPartitionId)
        );
    }
}
