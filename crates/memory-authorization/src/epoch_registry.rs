use std::collections::HashMap;
use std::sync::Mutex;

use memory_domain::{IssuerId, OpaqueId};

use crate::{PermissionEpoch, Timestamp};

/// Authoritative partition key for permission epochs and invalidation
/// sequences: one tenant, one grant domain, one issuing authority.
///
/// All three dimensions participate in equality and hashing, so a domain that
/// differs in any one of them never shares a partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDomain {
    pub tenant: OpaqueId,
    pub grant_domain: OpaqueId,
    pub issuer: IssuerId,
}

impl PolicyDomain {
    pub fn new(tenant: OpaqueId, grant_domain: OpaqueId, issuer: IssuerId) -> Self {
        Self {
            tenant,
            grant_domain,
            issuer,
        }
    }
}

impl std::hash::Hash for PolicyDomain {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.tenant.hash(state);
        self.grant_domain.hash(state);
        self.issuer.as_str().hash(state);
    }
}

/// Monotonic per-domain invalidation sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InvalidationSeq(u64);

impl InvalidationSeq {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidationEvent {
    pub domain: PolicyDomain,
    pub epoch: PermissionEpoch,
    pub sequence: InvalidationSeq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochError {
    Regression,
    SequenceGap,
    PartitionGap,
    UnknownDomain,
    ClockRegression,
    LinearizationStale,
    /// The authorization decision names an epoch the registry has not reached.
    EpochAhead,
    /// Internal registry lock was poisoned; fail closed.
    RegistryPoisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrencyAssessment {
    Current,
    Stale { current_epoch: PermissionEpoch },
    Indeterminate(EpochError),
}

#[derive(Debug, Clone)]
struct DomainState {
    epoch: PermissionEpoch,
    sequence: InvalidationSeq,
    last_timestamp: Option<Timestamp>,
    partition_gapped: bool,
}

#[derive(Debug, Default)]
struct RegistryState {
    domains: HashMap<PolicyDomain, DomainState>,
}

/// Process-local model of per-domain epoch progression.
///
/// This registry is useful for sequencing, monotonicity, and concurrency
/// checks within one process. It is not durable authorization authority:
/// resource boundaries must compare evidence against their persisted
/// PermissionEpoch source before accepting an operation.
#[derive(Debug, Default)]
pub struct PermissionEpochRegistry {
    state: Mutex<RegistryState>,
}

impl PermissionEpochRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_domain(
        &self,
        domain: PolicyDomain,
        initial_epoch: PermissionEpoch,
    ) -> Result<(), EpochError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;

        if state.domains.contains_key(&domain) {
            return Err(EpochError::Regression);
        }

        state.domains.insert(
            domain,
            DomainState {
                epoch: initial_epoch,
                sequence: InvalidationSeq::new(0),
                last_timestamp: None,
                partition_gapped: false,
            },
        );
        Ok(())
    }

    pub fn set_partition_gap(&self, domain: &PolicyDomain, gapped: bool) -> Result<(), EpochError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;

        let entry = state
            .domains
            .get_mut(domain)
            .ok_or(EpochError::UnknownDomain)?;

        entry.partition_gapped = gapped;
        Ok(())
    }

    pub fn advance_epoch(&self, event: InvalidationEvent) -> Result<(), EpochError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;
        let (current_epoch, current_sequence, is_gapped) = {
            let current = state
                .domains
                .get(&event.domain)
                .ok_or(EpochError::UnknownDomain)?;
            (current.epoch, current.sequence, current.partition_gapped)
        };

        if is_gapped {
            return Err(EpochError::PartitionGap);
        }
        if event.epoch.value() <= current_epoch.value() {
            return Err(EpochError::Regression);
        }
        if event.sequence <= current_sequence {
            return Err(EpochError::Regression);
        }
        let high = state
            .domains
            .values()
            .map(|entry| entry.sequence.get())
            .max()
            .unwrap_or(0);
        if high > 0 && event.sequence.get() > high.saturating_add(1) {
            if let Some(entry) = state.domains.get_mut(&event.domain) {
                entry.partition_gapped = true;
            }
            return Err(EpochError::PartitionGap);
        }
        if event.sequence.get() != current_sequence.get().saturating_add(1) {
            if let Some(entry) = state.domains.get_mut(&event.domain) {
                entry.partition_gapped = true;
            }
            return Err(EpochError::SequenceGap);
        }

        let current = state
            .domains
            .get_mut(&event.domain)
            .ok_or(EpochError::UnknownDomain)?;
        current.epoch = event.epoch;
        current.sequence = event.sequence;
        Ok(())
    }

    pub fn current_epoch(&self, domain: &PolicyDomain) -> Result<PermissionEpoch, EpochError> {
        let state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;
        let entry = state.domains.get(domain).ok_or(EpochError::UnknownDomain)?;

        if entry.partition_gapped {
            return Err(EpochError::PartitionGap);
        }

        Ok(entry.epoch)
    }

    /// Returns the authoritative `(epoch, sequence)` pair for one partition.
    ///
    /// An unregistered domain is never answered with zeroes or another
    /// domain's watermark.
    pub fn watermark(
        &self,
        domain: &PolicyDomain,
    ) -> Result<(PermissionEpoch, InvalidationSeq), EpochError> {
        let state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;
        let entry = state.domains.get(domain).ok_or(EpochError::UnknownDomain)?;
        if entry.partition_gapped {
            return Err(EpochError::PartitionGap);
        }
        Ok((entry.epoch, entry.sequence))
    }

    /// Judges a decision against the domain's currently valid epoch.
    ///
    /// A regressing decision is refused, the current epoch is idempotent (the
    /// read never advances state), and an epoch the registry has not reached is
    /// refused rather than assumed valid.
    pub fn authorize_at_current_epoch(
        &self,
        domain: &PolicyDomain,
        decision_epoch: PermissionEpoch,
    ) -> Result<PermissionEpoch, EpochError> {
        let state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;

        let entry = state.domains.get(domain).ok_or(EpochError::UnknownDomain)?;
        if entry.partition_gapped {
            return Err(EpochError::PartitionGap);
        }

        let current = entry.epoch;

        if decision_epoch < current {
            return Err(EpochError::Regression);
        }

        if decision_epoch > current {
            return Err(EpochError::EpochAhead);
        }

        Ok(current)
    }

    /// Largest sequence observed across all partitions. This is a global
    /// statistic; use [`Self::watermark`] for per-domain checks.
    pub fn high_water_mark(&self) -> u64 {
        let Ok(state) = self.state.lock() else {
            return 0;
        };
        state
            .domains
            .values()
            .map(|entry| entry.sequence.get())
            .max()
            .unwrap_or(0)
    }

    pub fn assess_currency(
        &self,
        domain: &PolicyDomain,
        observed_epoch: PermissionEpoch,
    ) -> CurrencyAssessment {
        match self.current_epoch(domain) {
            Ok(current) if current == observed_epoch => CurrencyAssessment::Current,
            Ok(current) => CurrencyAssessment::Stale {
                current_epoch: current,
            },
            Err(error) => CurrencyAssessment::Indeterminate(error),
        }
    }

    /// Rechecks linearization for one partition. Clock regression state is
    /// tracked per domain, so a regression in one partition cannot poison
    /// another.
    pub fn recheck_linearization(
        &self,
        domain: &PolicyDomain,
        observed_epoch: PermissionEpoch,
        timestamp: Timestamp,
    ) -> Result<(), EpochError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| EpochError::RegistryPoisoned)?;
        let current = state
            .domains
            .get_mut(domain)
            .ok_or(EpochError::UnknownDomain)?;

        if current.partition_gapped {
            return Err(EpochError::PartitionGap);
        }

        if current
            .last_timestamp
            .as_ref()
            .is_some_and(|previous| timestamp < *previous)
        {
            return Err(EpochError::ClockRegression);
        }

        if current.epoch != observed_epoch {
            return Err(EpochError::LinearizationStale);
        }

        current.last_timestamp = Some(timestamp);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::I_DEV_BASELINE_ISSUER;

    const TEST_TENANT: &str = "tenant-test";
    const TEST_GRANT_DOMAIN: &str = "grant-domain-test";
    const TEST_ISSUER: &str = I_DEV_BASELINE_ISSUER;

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    fn issuer(value: &str) -> IssuerId {
        IssuerId::new(value).unwrap()
    }

    fn domain(tenant: &str, grant_domain: &str, issuer_id: &str) -> PolicyDomain {
        PolicyDomain::new(opaque(tenant), opaque(grant_domain), issuer(issuer_id))
    }

    fn test_domain() -> PolicyDomain {
        domain(TEST_TENANT, TEST_GRANT_DOMAIN, TEST_ISSUER)
    }

    fn registry_with_domain() -> (PermissionEpochRegistry, PolicyDomain) {
        let registry = PermissionEpochRegistry::new();
        let domain = test_domain();
        registry
            .register_domain(domain.clone(), PermissionEpoch::new(1))
            .unwrap();
        (registry, domain)
    }

    fn ts(value: &str) -> Timestamp {
        Timestamp::new(value).unwrap()
    }

    #[test]
    fn epoch_advance_is_monotonic_and_rejects_regression() {
        let (registry, domain) = registry_with_domain();
        registry
            .advance_epoch(InvalidationEvent {
                domain: domain.clone(),
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();
        assert_eq!(
            registry.advance_epoch(InvalidationEvent {
                domain,
                epoch: PermissionEpoch::new(1),
                sequence: InvalidationSeq::new(2),
            }),
            Err(EpochError::Regression)
        );
    }

    #[test]
    fn epoch_domains_are_isolated() {
        let (registry, first) = registry_with_domain();
        let second = domain(TEST_TENANT, "grant-domain-other", TEST_ISSUER);
        registry
            .register_domain(second.clone(), PermissionEpoch::new(7))
            .unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: first,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();
        assert_eq!(registry.current_epoch(&second).unwrap().value(), 7);
    }

    #[test]
    fn epoch_high_water_mark_tracks_largest_sequence() {
        let (registry, domain) = registry_with_domain();
        registry
            .advance_epoch(InvalidationEvent {
                domain,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();
        assert_eq!(registry.high_water_mark(), 1);
    }

    #[test]
    fn epoch_sequence_must_be_contiguous() {
        let (registry, domain) = registry_with_domain();
        assert_eq!(
            registry.advance_epoch(InvalidationEvent {
                domain,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(2),
            }),
            Err(EpochError::SequenceGap)
        );
    }

    #[test]
    fn epoch_partition_gap_is_detected_after_global_sequence_advances() {
        let (registry, first) = registry_with_domain();
        let second = domain(TEST_TENANT, "grant-domain-second", TEST_ISSUER);
        registry
            .register_domain(second.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: first,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();
        assert_eq!(
            registry.assess_currency(
                &domain("tenant-unknown", TEST_GRANT_DOMAIN, TEST_ISSUER),
                PermissionEpoch::new(1)
            ),
            CurrencyAssessment::Indeterminate(EpochError::UnknownDomain)
        );
        assert_eq!(
            registry.advance_epoch(InvalidationEvent {
                domain: second,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(3),
            }),
            Err(EpochError::PartitionGap)
        );
    }

    #[test]
    fn epoch_linearization_rechecks_current_epoch() {
        let (registry, domain) = registry_with_domain();
        assert_eq!(
            registry.recheck_linearization(
                &domain,
                PermissionEpoch::new(1),
                ts("2026-01-01T00:00:00Z")
            ),
            Ok(())
        );
        assert_eq!(
            registry.recheck_linearization(
                &domain,
                PermissionEpoch::new(2),
                ts("2026-01-01T00:00:01Z")
            ),
            Err(EpochError::LinearizationStale)
        );
    }

    #[test]
    fn epoch_clock_regression_is_rejected() {
        let (registry, domain) = registry_with_domain();
        registry
            .recheck_linearization(&domain, PermissionEpoch::new(1), ts("2026-01-01T00:00:02Z"))
            .unwrap();
        assert_eq!(
            registry.recheck_linearization(
                &domain,
                PermissionEpoch::new(1),
                ts("2026-01-01T00:00:01Z")
            ),
            Err(EpochError::ClockRegression)
        );
    }

    #[test]
    fn epoch_concurrent_domains_are_thread_safe() {
        use std::sync::Arc;
        use std::thread;

        let registry = Arc::new(PermissionEpochRegistry::new());
        let mut workers = Vec::new();

        for index in 0..4 {
            let domain = domain(TEST_TENANT, &format!("grant-domain-{index}"), TEST_ISSUER);
            registry
                .register_domain(domain.clone(), PermissionEpoch::new(1))
                .unwrap();
            let registry = Arc::clone(&registry);
            workers.push(thread::spawn(move || {
                registry
                    .advance_epoch(InvalidationEvent {
                        domain,
                        epoch: PermissionEpoch::new(2),
                        sequence: InvalidationSeq::new(1),
                    })
                    .unwrap();
            }));
        }

        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(registry.high_water_mark(), 1);
    }

    // ---------------------------------------------------------------------
    // Three-dimensional partition semantics
    // ---------------------------------------------------------------------

    #[test]
    fn epoch_tenant_dimension_partitions_domains() {
        let first = test_domain();
        let other_tenant = domain("tenant-other", TEST_GRANT_DOMAIN, TEST_ISSUER);
        assert_ne!(first, other_tenant);

        let registry = PermissionEpochRegistry::new();
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(other_tenant.clone(), PermissionEpoch::new(5))
            .unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: first,
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();

        assert_eq!(registry.current_epoch(&other_tenant).unwrap().value(), 5);
        assert_eq!(
            registry.watermark(&other_tenant).unwrap().1,
            InvalidationSeq::new(0)
        );
    }

    #[test]
    fn epoch_grant_domain_dimension_partitions_domains() {
        let first = test_domain();
        let other_grant = domain(TEST_TENANT, "grant-domain-other", TEST_ISSUER);
        assert_ne!(first, other_grant);

        let registry = PermissionEpochRegistry::new();
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(other_grant.clone(), PermissionEpoch::new(3))
            .unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: other_grant.clone(),
                epoch: PermissionEpoch::new(4),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();

        assert_eq!(
            registry.watermark(&first).unwrap(),
            (PermissionEpoch::new(1), InvalidationSeq::new(0))
        );
    }

    #[test]
    fn epoch_issuer_dimension_partitions_domains() {
        let first = test_domain();
        let other_issuer = domain(TEST_TENANT, TEST_GRANT_DOMAIN, "issuer-other");
        assert_ne!(first, other_issuer);

        // Same tenant and grant domain, different issuer: distinct partitions
        // under separate keys and, consequently, separate sequence streams.
        let registry = PermissionEpochRegistry::new();
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(other_issuer.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: first.clone(),
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();

        assert_eq!(
            registry.watermark(&other_issuer).unwrap(),
            (PermissionEpoch::new(1), InvalidationSeq::new(0))
        );
        assert_eq!(
            registry.watermark(&first).unwrap(),
            (PermissionEpoch::new(2), InvalidationSeq::new(1))
        );
    }

    #[test]
    fn epoch_watermark_rejects_unregistered_domain() {
        let (registry, _) = registry_with_domain();
        let missing = domain("tenant-missing", TEST_GRANT_DOMAIN, TEST_ISSUER);
        assert_eq!(registry.watermark(&missing), Err(EpochError::UnknownDomain));
    }

    #[test]
    fn epoch_sequences_are_monotonic_per_domain_and_gaps_fail_closed() {
        let registry = PermissionEpochRegistry::new();
        let first = test_domain();
        let second = domain(TEST_TENANT, "grant-domain-second", TEST_ISSUER);
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(second.clone(), PermissionEpoch::new(1))
            .unwrap();

        for (epoch, sequence) in [(2, 1), (3, 2)] {
            registry
                .advance_epoch(InvalidationEvent {
                    domain: first.clone(),
                    epoch: PermissionEpoch::new(epoch),
                    sequence: InvalidationSeq::new(sequence),
                })
                .unwrap();
        }

        // A cross-partition gap is refused; the other domain's stream remains
        // independently usable from sequence one.
        assert_eq!(
            registry.advance_epoch(InvalidationEvent {
                domain: first.clone(),
                epoch: PermissionEpoch::new(4),
                sequence: InvalidationSeq::new(4),
            }),
            Err(EpochError::PartitionGap)
        );
        // Partition A is now gapped and fails closed on watermark reads until recovered.
        assert_eq!(registry.watermark(&first), Err(EpochError::PartitionGap));
        registry.set_partition_gap(&first, false).unwrap();
        registry
            .advance_epoch(InvalidationEvent {
                domain: second.clone(),
                epoch: PermissionEpoch::new(2),
                sequence: InvalidationSeq::new(1),
            })
            .unwrap();

        assert_eq!(
            registry.watermark(&first).unwrap(),
            (PermissionEpoch::new(3), InvalidationSeq::new(2))
        );
        assert_eq!(
            registry.watermark(&second).unwrap(),
            (PermissionEpoch::new(2), InvalidationSeq::new(1))
        );
    }

    #[test]
    fn epoch_clock_regression_does_not_leak_across_domains() {
        let registry = PermissionEpochRegistry::new();
        let first = test_domain();
        let second = domain(TEST_TENANT, "grant-domain-second", TEST_ISSUER);
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(second.clone(), PermissionEpoch::new(1))
            .unwrap();

        registry
            .recheck_linearization(&first, PermissionEpoch::new(1), ts("2026-01-01T00:00:05Z"))
            .unwrap();
        assert_eq!(
            registry.recheck_linearization(
                &first,
                PermissionEpoch::new(1),
                ts("2026-01-01T00:00:04Z")
            ),
            Err(EpochError::ClockRegression)
        );

        // The second domain has its own clock: an earlier timestamp is not a
        // regression there.
        assert_eq!(
            registry.recheck_linearization(
                &second,
                PermissionEpoch::new(1),
                ts("2026-01-01T00:00:01Z")
            ),
            Ok(())
        );
        assert_eq!(
            registry.recheck_linearization(
                &second,
                PermissionEpoch::new(1),
                ts("2026-01-01T00:00:02Z")
            ),
            Ok(())
        );
    }

    #[test]
    fn epoch_clock_regression_is_isolated_to_its_own_history() {
        let registry = PermissionEpochRegistry::new();
        let first = test_domain();
        let second = domain(TEST_TENANT, "grant-domain-second", TEST_ISSUER);
        registry
            .register_domain(first.clone(), PermissionEpoch::new(1))
            .unwrap();
        registry
            .register_domain(second.clone(), PermissionEpoch::new(1))
            .unwrap();

        // First domain advances far ahead, second stays at an older instant.
        registry
            .recheck_linearization(&first, PermissionEpoch::new(1), ts("2026-06-01T00:00:00Z"))
            .unwrap();
        registry
            .recheck_linearization(&second, PermissionEpoch::new(1), ts("2026-01-01T00:00:00Z"))
            .unwrap();

        // The old global clock would reject the first domain here; the
        // per-domain clock must accept it, and vice versa.
        assert_eq!(
            registry.recheck_linearization(
                &second,
                PermissionEpoch::new(1),
                ts("2026-02-01T00:00:00Z")
            ),
            Ok(())
        );
        assert_eq!(
            registry.recheck_linearization(
                &first,
                PermissionEpoch::new(1),
                ts("2026-07-01T00:00:00Z")
            ),
            Ok(())
        );
        assert_eq!(
            registry.recheck_linearization(
                &second,
                PermissionEpoch::new(1),
                ts("2026-01-15T00:00:00Z")
            ),
            Err(EpochError::ClockRegression)
        );
    }

    #[test]
    fn epoch_invalidation_seq_roundtrips_and_orders() {
        assert_eq!(InvalidationSeq::new(42).get(), 42);

        let mut values = [
            InvalidationSeq::new(3),
            InvalidationSeq::new(1),
            InvalidationSeq::new(2),
        ];
        values.sort();
        assert_eq!(
            values,
            [
                InvalidationSeq::new(1),
                InvalidationSeq::new(2),
                InvalidationSeq::new(3)
            ]
        );
        assert!(InvalidationSeq::new(1) < InvalidationSeq::new(2));

        let copied = values[0];
        assert_eq!(copied, InvalidationSeq::new(1));
    }

    #[test]
    fn epoch_invalidation_event_carries_typed_sequence() {
        let event = InvalidationEvent {
            domain: test_domain(),
            epoch: PermissionEpoch::new(2),
            sequence: InvalidationSeq::new(1),
        };
        assert_eq!(event.sequence.get(), 1);
        assert_eq!(event.domain, test_domain());
    }

    #[test]
    fn epoch_partition_gap_fails_closed_with_partition_gap() {
        let registry = PermissionEpochRegistry::default();
        let domain = test_domain();
        let observed_epoch = PermissionEpoch::new(1);
        let timestamp = Timestamp::new("2026-01-01T00:00:00Z").unwrap();

        registry
            .register_domain(domain.clone(), observed_epoch)
            .unwrap();

        registry.set_partition_gap(&domain, true).unwrap();

        assert_eq!(
            registry.current_epoch(&domain),
            Err(EpochError::PartitionGap)
        );
        assert_eq!(
            registry.authorize_at_current_epoch(&domain, observed_epoch),
            Err(EpochError::PartitionGap)
        );
        assert_eq!(
            registry.recheck_linearization(&domain, observed_epoch, timestamp.clone()),
            Err(EpochError::PartitionGap)
        );

        registry.set_partition_gap(&domain, false).unwrap();

        assert_eq!(registry.current_epoch(&domain), Ok(observed_epoch));
        assert_eq!(
            registry.authorize_at_current_epoch(&domain, observed_epoch),
            Ok(observed_epoch)
        );
        assert_eq!(
            registry.recheck_linearization(&domain, observed_epoch, timestamp),
            Ok(())
        );
    }
}
