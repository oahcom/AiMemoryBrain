//! Domain-owned strongly typed value objects.
//!
//! The four cursor/epoch domains are intentionally distinct.
//! Cross-domain comparison and conversion are forbidden.
//! These types intentionally implement neither Default nor From<u64>.
//!
//! # Compile-time domain separation
//!
//! Different domains cannot be compared.
//!
//! ```compile_fail
//! use memory_domain::{PermissionEpoch, ForgetFenceCursor};
//! let _ = PermissionEpoch::new(1) == ForgetFenceCursor::new(1);
//! ```
//!
//! ```compile_fail
//! use memory_domain::{PermissionEpoch, CanonicalCommitCursor};
//! let _ = PermissionEpoch::new(1) == CanonicalCommitCursor::new(1);
//! ```
//!
//! ```compile_fail
//! use memory_domain::{PermissionEpoch, LifecycleEventCursor};
//! let _ = PermissionEpoch::new(1) == LifecycleEventCursor::new(1);
//! ```
//!
//! ```compile_fail
//! use memory_domain::{ForgetFenceCursor, CanonicalCommitCursor};
//! let _ = ForgetFenceCursor::new(1) == CanonicalCommitCursor::new(1);
//! ```
//!
//! ```compile_fail
//! use memory_domain::{ForgetFenceCursor, LifecycleEventCursor};
//! let _ = ForgetFenceCursor::new(1) == LifecycleEventCursor::new(1);
//! ```
//!
//! ```compile_fail
//! use memory_domain::{CanonicalCommitCursor, LifecycleEventCursor};
//! let _ = CanonicalCommitCursor::new(1) == LifecycleEventCursor::new(1);
//! ```
//!
//! # No global ordering on `CanonicalCommitCursor`
//!
//! Cross-partition comparison of `CanonicalCommitCursor` is forbidden; callers
//! must compare cursors via [`CanonicalCommitCursor::compare_within_partition`].
//!
//! ```compile_fail
//! use memory_domain::CanonicalCommitCursor;
//! let a = CanonicalCommitCursor::new(1);
//! let b = CanonicalCommitCursor::new(2);
//! let _ = a < b;
//! ```
//!
//! # No implicit default values
//!
//! ```compile_fail
//! use memory_domain::PermissionEpoch;
//! let _ = PermissionEpoch::default();
//! ```
//!
//! ```compile_fail
//! use memory_domain::ForgetFenceCursor;
//! let _ = ForgetFenceCursor::default();
//! ```
//!
//! ```compile_fail
//! use memory_domain::CanonicalCommitCursor;
//! let _ = CanonicalCommitCursor::default();
//! ```
//!
//! ```compile_fail
//! use memory_domain::LifecycleEventCursor;
//! let _ = LifecycleEventCursor::default();
//! ```
//!
//! ```compile_fail
//! use memory_domain::{AggregateRevision, LifecycleEventCursor};
//!
//! let revision = AggregateRevision::new(1);
//! let event = LifecycleEventCursor::new(1);
//!
//! let _ = revision == event;
//! ```
//!
//! ```compile_fail
//! use memory_domain::{ForgetFenceCursor, ForgetFenceGeneration};
//!
//! let generation = ForgetFenceGeneration::new("1").unwrap();
//! let cursor = ForgetFenceCursor::new(1);
//!
//! let _ = generation == cursor;
//! ```

use std::cmp::Ordering;

use crate::{DomainError, OpaqueId};

/// Maximum decimal digit length accepted for [`ForgetFenceGeneration`] (u128-compatible).
pub const MAX_FORGET_FENCE_GENERATION_DIGITS: usize = 39;

/// Authorization epoch.
///
/// Permission epochs belong exclusively to the authorization domain.
/// They cannot be compared with any cursor from another domain.
///
/// No Default and no From<u64> are implemented.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct PermissionEpoch(u64);

impl PermissionEpoch {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Forget-fence position.
///
/// Forget-fence cursors belong exclusively to the forget-fence domain.
/// They cannot be compared with permission epochs or other cursor domains.
///
/// No Default and no From<u64> are implemented.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ForgetFenceCursor(u64);

impl ForgetFenceCursor {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Canonical commit position.
///
/// Canonical commit cursors belong exclusively to the canonical-commit
/// domain. Index generation is not a substitute for this type.
///
/// Global `PartialOrd`/`Ord` are intentionally omitted because cursors from
/// different partitions are incomparable. Use [`Self::compare_within_partition`]
/// when both cursors are known to belong to the same partition.
///
/// No Default and no From<u64> are implemented.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct CanonicalCommitCursor(u64);

impl CanonicalCommitCursor {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }

    /// Compares two cursors only when they belong to the same partition.
    pub fn compare_within_partition(
        self,
        other: Self,
        left_partition: &OpaqueId,
        right_partition: &OpaqueId,
    ) -> Result<Ordering, DomainError> {
        if left_partition != right_partition {
            return Err(DomainError::CrossScopeReference);
        }
        Ok(self.0.cmp(&other.0))
    }

    /// Compares two cursors that the caller has already verified share a single
    /// partition context (e.g. a single-partition watermark check).
    pub const fn cmp_same_partition(self, other: Self) -> Ordering {
        if self.0 < other.0 {
            Ordering::Less
        } else if self.0 > other.0 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

/// Lifecycle event position.
///
/// Lifecycle event cursors belong exclusively to the lifecycle-event
/// domain. They cannot be compared with permission epochs or other cursors.
///
/// No Default and no From<u64> are implemented.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct LifecycleEventCursor(u64);

impl LifecycleEventCursor {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Target kind for canonical fences.
///
/// This type has one canonical definition in memory-domain.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum CanonicalFenceTargetKind {
    Memory,
    Version,
}

impl CanonicalFenceTargetKind {
    /// Returns the stable persisted representation of this target kind.
    ///
    /// Public because SQLite crates consume the domain-owned type.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "Memory",
            Self::Version => "Version",
        }
    }
}

/// Monotonic revision of an aggregate.
///
/// This value is intentionally distinct from the other domain cursors.
/// Values from different nominal domains cannot be compared directly.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct AggregateRevision(u64);

impl AggregateRevision {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Canonical unsigned decimal generation issued for a ForgetFence.
///
/// The representation remains a private String bounded to
/// [`MAX_FORGET_FENCE_GENERATION_DIGITS`] ASCII decimal digits with no leading
/// zeroes (except `"0"`), ordered numerically.
#[derive(Clone, Debug, Hash, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ForgetFenceGeneration(String);

/// Error returned when a ForgetFence generation is not canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationFormatError;

impl ForgetFenceGeneration {
    pub fn new(value: impl Into<String>) -> Result<Self, GenerationFormatError> {
        let value = value.into();

        if value.is_empty()
            || value.len() > MAX_FORGET_FENCE_GENERATION_DIGITS
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(GenerationFormatError);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the next canonical decimal generation, or `None` if incrementing
    /// would exceed [`MAX_FORGET_FENCE_GENERATION_DIGITS`].
    pub fn checked_next(&self) -> Option<Self> {
        let mut digits = self.0.as_bytes().to_vec();
        let mut carry = true;

        for byte in digits.iter_mut().rev() {
            if !carry {
                break;
            }
            if *byte == b'9' {
                *byte = b'0';
            } else {
                *byte += 1;
                carry = false;
            }
        }

        if carry {
            if digits.len() >= MAX_FORGET_FENCE_GENERATION_DIGITS {
                return None;
            }
            digits.insert(0, b'1');
        }

        let next = String::from_utf8(digits).expect("ASCII decimal digits are valid UTF-8");
        Some(Self(next))
    }
}

impl TryFrom<String> for ForgetFenceGeneration {
    type Error = GenerationFormatError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ForgetFenceGeneration> for String {
    fn from(value: ForgetFenceGeneration) -> Self {
        value.0
    }
}

impl std::fmt::Display for ForgetFenceGeneration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Ord for ForgetFenceGeneration {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for ForgetFenceGeneration {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for GenerationFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("generation must be a canonical unsigned decimal string")
    }
}

impl std::error::Error for GenerationFormatError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_epoch_constructor_and_accessor_round_trip() {
        assert_eq!(PermissionEpoch::new(7).value(), 7);
        assert_eq!(
            PermissionEpoch::new(7).checked_next(),
            Some(PermissionEpoch::new(8))
        );
        assert_eq!(PermissionEpoch::new(u64::MAX).checked_next(), None);
    }

    #[test]
    fn forget_fence_cursor_constructor_and_accessor_round_trip() {
        assert_eq!(ForgetFenceCursor::new(7).value(), 7);
        assert_eq!(
            ForgetFenceCursor::new(7).checked_next(),
            Some(ForgetFenceCursor::new(8))
        );
        assert_eq!(ForgetFenceCursor::new(u64::MAX).checked_next(), None);
    }

    #[test]
    fn canonical_commit_cursor_constructor_and_partitioned_compare() {
        let a = CanonicalCommitCursor::new(7);
        let b = CanonicalCommitCursor::new(8);
        assert_eq!(a.value(), 7);
        assert_eq!(a.checked_next(), Some(b));
        assert_eq!(CanonicalCommitCursor::new(u64::MAX).checked_next(), None);

        let p1 = OpaqueId::new("partition-1").unwrap();
        let p2 = OpaqueId::new("partition-2").unwrap();
        assert_eq!(a.compare_within_partition(b, &p1, &p1), Ok(Ordering::Less));
        assert_eq!(
            a.compare_within_partition(b, &p1, &p2),
            Err(DomainError::CrossScopeReference)
        );
    }

    #[test]
    fn lifecycle_event_cursor_constructor_and_accessor_round_trip() {
        assert_eq!(LifecycleEventCursor::new(7).value(), 7);
        assert_eq!(
            LifecycleEventCursor::new(7).checked_next(),
            Some(LifecycleEventCursor::new(8))
        );
        assert_eq!(LifecycleEventCursor::new(u64::MAX).checked_next(), None);
    }

    #[test]
    fn same_domain_values_remain_orderable() {
        assert!(PermissionEpoch::new(1) < PermissionEpoch::new(2));
        assert!(ForgetFenceCursor::new(1) < ForgetFenceCursor::new(2));
        assert!(LifecycleEventCursor::new(1) < LifecycleEventCursor::new(2));
        assert!(AggregateRevision::new(1) < AggregateRevision::new(2));
    }

    #[test]
    fn canonical_fence_target_kind_has_stable_string_values() {
        assert_eq!(CanonicalFenceTargetKind::Memory.as_str(), "Memory");
        assert_eq!(CanonicalFenceTargetKind::Version.as_str(), "Version");
    }

    #[test]
    fn forget_fence_generation_numeric_ordering_carry_and_serde() {
        let g9 = ForgetFenceGeneration::new("9").unwrap();
        let g10 = ForgetFenceGeneration::new("10").unwrap();
        assert!(g9 < g10);
        assert_eq!(g9.checked_next(), Some(g10.clone()));
        assert_eq!(g10.as_str(), "10");
        assert_eq!(g10.to_string(), "10");

        let g99 = ForgetFenceGeneration::new("99").unwrap();
        assert_eq!(g99.checked_next().unwrap().as_str(), "100");

        let max_str = "9".repeat(MAX_FORGET_FENCE_GENERATION_DIGITS);
        let max_gen = ForgetFenceGeneration::new(max_str).unwrap();
        assert_eq!(max_gen.checked_next(), None);

        let too_long = "1".repeat(MAX_FORGET_FENCE_GENERATION_DIGITS + 1);
        assert!(ForgetFenceGeneration::new(too_long.clone()).is_err());
        assert!(serde_json::from_str::<ForgetFenceGeneration>(&format!("\"{too_long}\"")).is_err());
        assert!(serde_json::from_str::<ForgetFenceGeneration>("\"01\"").is_err());
        assert!(serde_json::from_str::<ForgetFenceGeneration>("\"\"").is_err());

        let wire = serde_json::to_string(&g10).unwrap();
        assert_eq!(wire, "\"10\"");
        assert_eq!(
            serde_json::from_str::<ForgetFenceGeneration>(&wire).unwrap(),
            g10
        );
    }

    #[test]
    fn forget_fence_generation_accepts_only_canonical_unsigned_decimal() {
        assert!(ForgetFenceGeneration::new("0").is_ok());
        assert!(ForgetFenceGeneration::new("1").is_ok());
        assert!(ForgetFenceGeneration::new("123456789").is_ok());

        assert!(ForgetFenceGeneration::new("").is_err());
        assert!(ForgetFenceGeneration::new("00").is_err());
        assert!(ForgetFenceGeneration::new("01").is_err());
        assert!(ForgetFenceGeneration::new("-1").is_err());
        assert!(ForgetFenceGeneration::new("+1").is_err());
        assert!(ForgetFenceGeneration::new("1.0").is_err());
        assert!(ForgetFenceGeneration::new("abc").is_err());
        assert!(ForgetFenceGeneration::new("１２３").is_err());
    }
}
