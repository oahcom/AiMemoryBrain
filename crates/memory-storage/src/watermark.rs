//! Single owner of the derived-index watermark contract (V3:36).

use memory_domain::{
    CanonicalCommitCursor, ForgetFenceCursor, LifecycleEventCursor, PermissionEpoch,
};

/// The kind of a derived-index partition.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IndexPartitionKind {
    Fts5,
    Vector,
}

/// Raw watermark reported by one derived-index partition.
///
/// This is the only `IndexWatermark` definition in the workspace; the runtime
/// and SQLite adapters depend on it instead of carrying their own copies.
///
/// Every field is *reported*, not verified. `index_generation` is an
/// index-local counter and is never a `CanonicalCommitCursor` or a
/// `LifecycleEventCursor`. Dimensions the producer did not report stay `None`;
/// callers must not substitute zero.
/// Trusted authority facts supplied by the index publisher when publishing
/// an FTS5 watermark.
///
/// This is an input contract only. It does not establish authority by itself:
/// callers must only construct it from the trusted dual-partition publisher.
///
/// `verified_generation` is deliberately separate from
/// `IndexWatermark::index_generation`. The latter remains an index-local
/// counter and must never be substituted for this value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexAuthoritySnapshot {
    pub applied_fence_cursor: ForgetFenceCursor,
    pub permission_epoch: PermissionEpoch,
    pub verified_generation: u64,
    pub has_gap: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexWatermark {
    pub partition_id: String,
    pub partition_kind: IndexPartitionKind,
    /// Highest canonical commit the partition claims to have applied.
    pub applied_through: CanonicalCommitCursor,
    /// Highest forget-fence cursor the partition claims to have applied.
    pub applied_fence_cursor: Option<ForgetFenceCursor>,
    /// Permission epoch the partition was built under.
    pub permission_epoch: Option<PermissionEpoch>,
    /// Highest lifecycle event cursor the partition claims to have applied.
    pub applied_lifecycle_cursor: Option<LifecycleEventCursor>,
    /// Index-local generation. Not interchangeable with any cursor.
    pub index_generation: u64,
    /// Partition format tag, when the adapter reports one.
    pub schema_version: Option<String>,
    /// True when the partition reports that it has not applied everything.
    pub has_gap: bool,
}

impl IndexWatermark {
    /// Watermark of a partition that reports no fence, epoch, lifecycle cursor
    /// or schema tag.
    ///
    /// The unreported dimensions are `None`: this constructor never invents a
    /// fence cursor, an epoch, or a generation.
    pub fn new(
        partition_id: impl Into<String>,
        partition_kind: IndexPartitionKind,
        applied_through: CanonicalCommitCursor,
        index_generation: u64,
        has_gap: bool,
    ) -> Self {
        Self {
            partition_id: partition_id.into(),
            partition_kind,
            applied_through,
            applied_fence_cursor: None,
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation,
            schema_version: None,
            has_gap,
        }
    }
}
