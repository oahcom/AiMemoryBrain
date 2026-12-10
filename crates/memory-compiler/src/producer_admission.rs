// BMCP 1.2.17 producer admission: pure, ordered nine-level decision.
// 生产者准入判定

/// Registration sequence upper bound supplied by the authoritative snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProducerRegistrationHighWater(
    /// Counter value from the authoritative registration snapshot.
    pub u64,
);

/// A producer registration captured for this admission decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProducerRegistration {
    /// Registered owner identifier.
    pub owner: String,
    /// Registered namespace identifier.
    pub namespace: String,
    /// Highest registered producer counter.
    pub high_water: ProducerRegistrationHighWater,
    /// Inclusive cutoff fence; counters at or below it are stale.
    pub cutoff: Option<u64>,
}

/// Result of checking the producer's signature against supplied materials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureStatus {
    /// Signature was verified.
    Accepted,
    /// Signature verification rejected the producer.
    Rejected,
    /// Required signature material was unavailable.
    Unavailable,
}

/// Result of resolving the §4.3 write ordering constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteOrderStatus {
    /// The required write order is established.
    Established,
    /// The proposed write order violates the required order.
    Invalid,
    /// Available evidence cannot establish the write order.
    Unavailable,
}

/// Complete, caller-supplied evidence for one producer admission decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProducerAdmissionInput {
    /// Matching registration, or `None` when no registration exists.
    pub registration: Option<ProducerRegistration>,
    /// Owner asserted by the producer.
    pub requested_owner: String,
    /// Namespace asserted by the producer.
    pub requested_namespace: String,
    /// Producer registration counter as received on the wire.
    pub counter: String,
    /// Idempotency key asserted by the producer.
    pub requested_unique_key: String,
    /// Unique key established by the current uniqueness snapshot.
    pub established_unique_key: Option<String>,
    /// Whether all required snapshot materials are present.
    pub snapshot_complete: bool,
    /// Signature verification result.
    pub signature: SignatureStatus,
    /// §4.3 write-order resolution.
    pub write_order: WriteOrderStatus,
}

/// Three-state producer admission outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmissionVerdict {
    /// All nine levels were established and accepted.
    Valid,
    /// At least one level definitively rejected the producer.
    Invalid {
        /// Stable rejection reason.
        reason: &'static str,
    },
    /// No level rejected the producer, but evidence was insufficient.
    Unknown {
        /// Stable reason the decision remains indeterminate.
        reason: &'static str,
    },
}

/// Closed-world set of producer classes admitted by the compiler boundary.
pub const ADMITTED_PRODUCER_CLASSES: &[&str] =
    &["compiler", "extractor", "consolidator", "ingestor"];

/// Closed-world adjudication for a producer class identifier.
///
/// Any empty or unrecognized producer class is definitively rejected rather
/// than defaulting to admitted.
pub fn validate_closed_world_producer_class(producer_class: &str) -> AdmissionVerdict {
    let trimmed = producer_class.trim();
    if trimmed.is_empty() {
        return AdmissionVerdict::Invalid {
            reason: "producer class is empty",
        };
    }
    if trimmed != producer_class || !ADMITTED_PRODUCER_CLASSES.contains(&trimmed) {
        return AdmissionVerdict::Invalid {
            reason: "producer class not in closed-world allowlist",
        };
    }
    AdmissionVerdict::Valid
}

/// Evaluates the nine normative admission levels in order.
///
/// Definite invalidity returns immediately and can never be overwritten.
/// Unknown evidence is accumulated while later levels are checked, allowing
/// a later definitive rejection to take precedence over uncertainty.
pub fn decide_producer_admission(input: &ProducerAdmissionInput) -> AdmissionVerdict {
    // 1. Producer registration existence.
    let registration = match input.registration.as_ref() {
        Some(registration) => registration,
        None => {
            return AdmissionVerdict::Invalid {
                reason: "producer registration absent",
            }
        }
    };
    // 2. Owner conflict.
    if registration.owner.trim().is_empty() || input.requested_owner.trim().is_empty() {
        return AdmissionVerdict::Invalid {
            reason: "owner is empty",
        };
    }
    if registration.owner != input.requested_owner {
        return AdmissionVerdict::Invalid {
            reason: "owner conflict",
        };
    }
    // 3. Namespace conflict.
    if registration.namespace.trim().is_empty() || input.requested_namespace.trim().is_empty() {
        return AdmissionVerdict::Invalid {
            reason: "namespace is empty",
        };
    }
    if registration.namespace != input.requested_namespace {
        return AdmissionVerdict::Invalid {
            reason: "namespace conflict",
        };
    }
    // 4. Counter must be canonical unsigned decimal BEFORE numeric range checks
    // so non-canonical representations (e.g. "0101" or "05") are never
    // misclassified as high-water or cutoff violations.
    if !is_canonical_decimal(&input.counter) {
        return AdmissionVerdict::Invalid {
            reason: "counter is not canonical unsigned decimal",
        };
    }
    // 5. Registration high-water and cutoff boundary (counter is guaranteed canonical u64).
    let counter = input
        .counter
        .parse::<u64>()
        .expect("canonical decimal counter must parse as u64");
    if counter > registration.high_water.0 {
        return AdmissionVerdict::Invalid {
            reason: "counter exceeds registration high-water",
        };
    }
    if registration.cutoff.is_some_and(|cutoff| counter <= cutoff) {
        return AdmissionVerdict::Invalid {
            reason: "counter is at or below cutoff",
        };
    }
    // 6. Uniqueness and idempotency identity.
    if input.requested_unique_key.trim().is_empty() {
        return AdmissionVerdict::Invalid {
            reason: "uniqueness key is empty",
        };
    }
    let mut unknown = match input.established_unique_key.as_deref() {
        Some(key) if key.trim().is_empty() => {
            return AdmissionVerdict::Invalid {
                reason: "uniqueness key is empty",
            };
        }
        Some(key) if input.requested_unique_key.as_str() != key => {
            return AdmissionVerdict::Invalid {
                reason: "uniqueness key mismatch",
            };
        }
        Some(_) => None,
        None => Some("uniqueness snapshot unavailable"),
    };
    // 7. Snapshot completeness. Preserve uncertainty while checking later levels.
    if !input.snapshot_complete {
        unknown.get_or_insert("snapshot material incomplete");
    }
    // 8. Signature verification.
    match input.signature {
        SignatureStatus::Accepted => {}
        SignatureStatus::Rejected => {
            return AdmissionVerdict::Invalid {
                reason: "signature rejected",
            };
        }
        SignatureStatus::Unavailable => {
            unknown.get_or_insert("signature material unavailable");
        }
    }
    // 9. Resolve the required §4.3 write ordering.
    match input.write_order {
        WriteOrderStatus::Established => {}
        WriteOrderStatus::Invalid => {
            return AdmissionVerdict::Invalid {
                reason: "write ordering violation",
            };
        }
        WriteOrderStatus::Unavailable => {
            unknown.get_or_insert("write ordering cannot be established");
        }
    }
    match unknown {
        Some(reason) => AdmissionVerdict::Unknown { reason },
        None => AdmissionVerdict::Valid,
    }
}
fn is_canonical_decimal(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
        && value.parse::<u64>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> ProducerAdmissionInput {
        ProducerAdmissionInput {
            registration: Some(ProducerRegistration {
                owner: "owner-a".into(),
                namespace: "ns-a".into(),
                high_water: ProducerRegistrationHighWater(100),
                cutoff: Some(10),
            }),
            requested_owner: "owner-a".into(),
            requested_namespace: "ns-a".into(),
            counter: "11".into(),
            requested_unique_key: "key-a".into(),
            established_unique_key: Some("key-a".into()),
            snapshot_complete: true,
            signature: SignatureStatus::Accepted,
            write_order: WriteOrderStatus::Established,
        }
    }
    #[test]
    fn owner_conflict_is_invalid() {
        let mut value = input();
        value.requested_owner = "owner-b".into();
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn missing_snapshot_material_is_unknown() {
        let mut value = input();
        value.snapshot_complete = false;
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Unknown { .. }
        ));
    }
    #[test]
    fn namespace_conflict_is_invalid() {
        let mut value = input();
        value.requested_namespace = "ns-b".into();
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn noncanonical_counter_is_invalid() {
        let mut value = input();
        value.counter = "011".into();
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn uniqueness_mismatch_is_invalid() {
        let mut value = input();
        value.established_unique_key = Some("key-b".into());
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn cutoff_boundary_is_invalid() {
        let mut value = input();
        value.counter = "10".into();
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn rejected_signature_is_invalid() {
        let mut value = input();
        value.signature = SignatureStatus::Rejected;
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn accepted_signature_does_not_erase_prior_invalidity() {
        let mut value = input();
        value.requested_owner = "wrong-owner".into();
        value.signature = SignatureStatus::Accepted;
        assert_eq!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid {
                reason: "owner conflict"
            }
        );
    }
    #[test]
    fn unavailable_signature_material_is_unknown() {
        let mut value = input();
        value.signature = SignatureStatus::Unavailable;
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Unknown { .. }
        ));
    }
    #[test]
    fn high_water_exceeded_is_invalid() {
        let mut value = input();
        value.counter = "101".into();
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn write_order_violation_is_invalid() {
        let mut value = input();
        value.write_order = WriteOrderStatus::Invalid;
        assert!(matches!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid { .. }
        ));
    }
    #[test]
    fn noncanonical_counter_above_high_water_reports_canonical_format_error() {
        let mut value = input();
        value.counter = "0101".into();
        assert_eq!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid {
                reason: "counter is not canonical unsigned decimal"
            }
        );
    }
    #[test]
    fn noncanonical_counter_below_cutoff_reports_canonical_format_error() {
        let mut value = input();
        value.counter = "05".into();
        assert_eq!(
            decide_producer_admission(&value),
            AdmissionVerdict::Invalid {
                reason: "counter is not canonical unsigned decimal"
            }
        );
    }
    #[test]
    fn empty_owner_namespace_or_unique_key_is_rejected() {
        let mut empty_owner = input();
        empty_owner.registration.as_mut().unwrap().owner = "".into();
        empty_owner.requested_owner = "".into();
        assert_eq!(
            decide_producer_admission(&empty_owner),
            AdmissionVerdict::Invalid {
                reason: "owner is empty"
            }
        );

        let mut empty_ns = input();
        empty_ns.registration.as_mut().unwrap().namespace = "   ".into();
        empty_ns.requested_namespace = "   ".into();
        assert_eq!(
            decide_producer_admission(&empty_ns),
            AdmissionVerdict::Invalid {
                reason: "namespace is empty"
            }
        );

        let mut empty_key = input();
        empty_key.requested_unique_key = "".into();
        empty_key.established_unique_key = Some("".into());
        assert_eq!(
            decide_producer_admission(&empty_key),
            AdmissionVerdict::Invalid {
                reason: "uniqueness key is empty"
            }
        );
    }
    #[test]
    fn closed_world_producer_class_rejects_unknown_or_empty() {
        assert_eq!(
            validate_closed_world_producer_class("compiler"),
            AdmissionVerdict::Valid
        );
        assert!(matches!(
            validate_closed_world_producer_class(""),
            AdmissionVerdict::Invalid { .. }
        ));
        assert!(matches!(
            validate_closed_world_producer_class("untrusted-plugin"),
            AdmissionVerdict::Invalid { .. }
        ));
    }
}
