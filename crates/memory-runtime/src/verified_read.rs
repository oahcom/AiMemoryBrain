use crate::{
    CandidateRecord, CanonicalCommitCursor, ForgetFenceCursor, IndexPartitionKind, IndexWatermark,
    PermissionEpoch,
};
use std::collections::BTreeSet;

/// A generation of verified derived indexes.
///
/// This is deliberately distinct from canonical commit and forget-fence cursors.
///
/// ```compile_fail
/// use memory_runtime::{ForgetFenceCursor, VerifiedIndexGeneration};
/// let generation = VerifiedIndexGeneration(7);
/// let fence = ForgetFenceCursor::new(7);
/// assert_eq!(generation, fence);
/// ```
///
/// ```compile_fail
/// use memory_runtime::{CanonicalCommitCursor, VerifiedIndexGeneration};
/// let generation = VerifiedIndexGeneration(7);
/// let commit = CanonicalCommitCursor::new(7);
/// assert_eq!(generation, commit);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VerifiedIndexGeneration(pub u64);

/// A principal resolved by an authoritative identity resolver.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResolvedPrincipal {
    pub principal_id: String,
    pub tenant_id: String,
}

impl ResolvedPrincipal {
    pub fn new(
        principal_id: impl Into<String>,
        tenant_id: impl Into<String>,
    ) -> Result<Self, VerifiedReadError> {
        let principal_id = principal_id.into();
        let tenant_id = tenant_id.into();

        if principal_id.trim().is_empty() {
            return Err(VerifiedReadError::InvalidPrincipal);
        }
        if tenant_id.trim().is_empty() {
            return Err(VerifiedReadError::InvalidTenant);
        }

        Ok(Self {
            principal_id,
            tenant_id,
        })
    }
}

/// Authoritative restore-fence status for a verified read snapshot.
///
/// Any state other than `Clear` fails closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreFenceState {
    Clear,
    RestoreFenced,
    Unknown,
}

/// The knowledge state of an index partition's gap status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GapState {
    /// The producer reported that the partition has no gap, and its
    /// applied commit and fence cursors are balanced.
    KnownNoGap,
    /// The producer reported that the partition has a gap, and its
    /// applied commit and fence cursors are balanced.
    KnownGap,
    /// The producer's gap declaration cannot be trusted because its
    /// applied fence cursor is unknown.
    Unknown,
}

impl GapState {
    pub(crate) fn from_watermark(watermark: &IndexWatermark) -> Self {
        // Never compare `applied_through` (CanonicalCommitCursor) against
        // `applied_fence_cursor` (ForgetFenceCursor): they are independent
        // cursor namespaces.
        if watermark.applied_fence_cursor.is_none() {
            Self::Unknown
        } else if watermark.has_gap {
            Self::KnownGap
        } else {
            Self::KnownNoGap
        }
    }
}

/// Fail-closed errors from the audited persisted-watermark conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatermarkConvertError {
    UnknownAuthority,
    MissingPermissionEpoch,
    MissingFenceCursor,
    MissingCommitCursor,
    MissingIndexGeneration,
    IndexGenerationMismatch,
    InvalidPartitionId,
    UnregisteredPartition,
    PartitionKindMismatch,
    WatermarkAheadOfVerifiedCommit,
    WatermarkAheadOfVerifiedFence,
    DuplicatePartition,
}

/// A watermark carrying the verification state of one index partition.
///
/// Unknown dimensions are `None`; they are never replaced by a zero-valued
/// cursor or generation. All fields are private so downstream callers
/// cannot forge or mutate verified watermark state.
///
/// ```compile_fail
/// use memory_runtime::{
///     CanonicalCommitCursor, DerivedIndexWatermark, GapState,
///     IndexPartitionKind, VerifiedIndexGeneration,
/// };
///
/// let _watermark = DerivedIndexWatermark {
///     partition_id: "fts5-primary".to_owned(),
///     partition_kind: IndexPartitionKind::Fts5,
///     applied_through: CanonicalCommitCursor::new(10),
///     applied_fence_cursor: None,
///     permission_epoch: None,
///     verified_generation: Some(VerifiedIndexGeneration(1)),
///     gap_state: GapState::KnownNoGap,
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedIndexWatermark {
    /// The identity of this index partition.
    partition_id: String,
    /// The kind of this index partition.
    partition_kind: IndexPartitionKind,
    /// The highest applied canonical commit cursor.
    applied_through: CanonicalCommitCursor,
    /// Unknown when the source watermark did not report a fence cursor.
    applied_fence_cursor: Option<ForgetFenceCursor>,
    /// Unknown when the source watermark did not report an epoch.
    permission_epoch: Option<PermissionEpoch>,
    /// Unknown is `None`. It is never `VerifiedIndexGeneration(0)`.
    verified_generation: Option<VerifiedIndexGeneration>,
    /// The three-valued knowledge state of the partition gap.
    gap_state: GapState,
}

impl DerivedIndexWatermark {
    /// Returns the partition identity.
    pub fn partition_id(&self) -> &str {
        &self.partition_id
    }

    /// Returns the partition kind.
    pub fn partition_kind(&self) -> IndexPartitionKind {
        self.partition_kind
    }

    /// Returns the applied canonical commit cursor.
    pub fn applied_through(&self) -> CanonicalCommitCursor {
        self.applied_through
    }

    /// Returns the applied fence cursor, if known.
    pub fn applied_fence_cursor(&self) -> Option<ForgetFenceCursor> {
        self.applied_fence_cursor
    }

    /// Returns the permission epoch, if known.
    pub fn permission_epoch(&self) -> Option<PermissionEpoch> {
        self.permission_epoch
    }

    /// Returns the verified index generation, if known.
    pub fn verified_generation(&self) -> Option<VerifiedIndexGeneration> {
        self.verified_generation
    }

    /// Returns the gap knowledge state.
    pub fn gap_state(&self) -> GapState {
        self.gap_state
    }
}

/// The only production constructor for a derived watermark. The partition
/// kind and verification dimensions come from trusted registry and authority
/// inputs; persisted cursor positions are preserved without being promoted.
///
/// The persisted commit cursor may lag the verified commit cursor, but it may
/// never claim progress beyond that verified snapshot.
pub(crate) fn convert_index_watermark_single_audited(
    raw: IndexWatermark,
    authority: &VerifiedReadAuthority,
    registry: &dyn TrustedPartitionRegistry,
) -> Result<DerivedIndexWatermark, WatermarkConvertError> {
    if authority.knowledge != AuthorityKnowledge::Known {
        return Err(WatermarkConvertError::UnknownAuthority);
    }

    let permission_epoch = authority
        .permission_epoch
        .ok_or(WatermarkConvertError::MissingPermissionEpoch)?;
    let verified_fence = authority
        .fence_cursor
        .ok_or(WatermarkConvertError::MissingFenceCursor)?;
    let verified_commit = authority
        .commit_cursor
        .ok_or(WatermarkConvertError::MissingCommitCursor)?;
    let verified_generation = authority
        .index_generation
        .ok_or(WatermarkConvertError::MissingIndexGeneration)?;

    if verified_generation.0 == 0
        || raw.index_generation == 0
        || raw.index_generation != verified_generation.0
    {
        return Err(WatermarkConvertError::IndexGenerationMismatch);
    }

    if raw.partition_id.trim().is_empty() {
        return Err(WatermarkConvertError::InvalidPartitionId);
    }

    let partition_kind = registry
        .kind_for(&raw.partition_id)
        .ok_or(WatermarkConvertError::UnregisteredPartition)?;
    if partition_kind != raw.partition_kind {
        return Err(WatermarkConvertError::PartitionKindMismatch);
    }

    if raw.applied_through.value() > verified_commit.value() {
        return Err(WatermarkConvertError::WatermarkAheadOfVerifiedCommit);
    }
    if raw
        .applied_fence_cursor
        .is_some_and(|cursor| cursor.value() > verified_fence.value())
    {
        return Err(WatermarkConvertError::WatermarkAheadOfVerifiedFence);
    }

    let gap_state = GapState::from_watermark(&raw);
    let permission_epoch =
        (raw.permission_epoch == Some(permission_epoch)).then_some(permission_epoch);
    let verified_generation = (gap_state == GapState::KnownNoGap).then_some(verified_generation);

    Ok(DerivedIndexWatermark {
        partition_id: raw.partition_id,
        partition_kind,
        applied_through: raw.applied_through,
        applied_fence_cursor: raw.applied_fence_cursor,
        permission_epoch,
        verified_generation,
        gap_state,
    })
}

/// Converts a persisted batch atomically. Duplicate partition identities are
/// rejected so a caller cannot accidentally select one competing watermark.
pub fn convert_persisted_watermarks(
    persisted: &[IndexWatermark],
    authority: &VerifiedReadAuthority,
    registry: &dyn TrustedPartitionRegistry,
) -> Result<Vec<DerivedIndexWatermark>, WatermarkConvertError> {
    let mut partition_ids = BTreeSet::new();
    let mut converted = Vec::with_capacity(persisted.len());

    for watermark in persisted {
        if !partition_ids.insert(watermark.partition_id.as_str()) {
            return Err(WatermarkConvertError::DuplicatePartition);
        }
        converted.push(convert_index_watermark_single_audited(
            watermark.clone(),
            authority,
            registry,
        )?);
    }

    Ok(converted)
}

/// Complete isolation identity for a verified read working set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolationKey {
    pub principal: ResolvedPrincipal,
    pub scopes: BTreeSet<String>,
    pub permission_epoch: PermissionEpoch,
    pub fence_cursor: ForgetFenceCursor,
    pub commit_cursor: CanonicalCommitCursor,
    pub index_generation: VerifiedIndexGeneration,
    pub restore_fence_state: RestoreFenceState,
}

/// The seven dimensions requested by a verified read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReadRequest {
    pub principal: ResolvedPrincipal,
    pub scopes: BTreeSet<String>,
    pub permission_epoch: PermissionEpoch,
    pub fence_cursor: ForgetFenceCursor,
    pub commit_cursor: CanonicalCommitCursor,
    pub index_generation: VerifiedIndexGeneration,
    pub restore_fence_state: RestoreFenceState,
}

impl VerifiedReadRequest {
    pub fn new(
        principal: ResolvedPrincipal,
        scopes: BTreeSet<String>,
        permission_epoch: PermissionEpoch,
        fence_cursor: ForgetFenceCursor,
        commit_cursor: CanonicalCommitCursor,
        index_generation: VerifiedIndexGeneration,
    ) -> Self {
        Self {
            principal,
            scopes,
            permission_epoch,
            fence_cursor,
            commit_cursor,
            index_generation,
            restore_fence_state: RestoreFenceState::Clear,
        }
    }

    pub fn with_restore_fence_state(mut self, restore_fence_state: RestoreFenceState) -> Self {
        self.restore_fence_state = restore_fence_state;
        self
    }
}

/// Whether the authority provider returned a complete snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityKnowledge {
    Known,
    Unknown,
}

/// Failure returned by an authority provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityProviderError {
    Unknown,
    Unavailable,
    InvalidSnapshot,
}

/// A provider-issued snapshot with private fields.
///
/// Downstream code cannot forge an authoritative snapshot by constructing this
/// value. A snapshot must still pass `VerifiedReadAuthority::from_provider`.
///
/// ```compile_fail
/// use memory_runtime::{
///     AuthorityKnowledge, CanonicalCommitCursor, ForgetFenceCursor,
///     PermissionEpoch, ResolvedPrincipal, VerifiedAuthorityStamp,
///     VerifiedIndexGeneration,
/// };
/// use std::collections::BTreeSet;
///
/// let _stamp = VerifiedAuthorityStamp {
///     knowledge: AuthorityKnowledge::Known,
///     principal: Some(ResolvedPrincipal {
///         principal_id: "alice".into(),
///         tenant_id: "tenant-a".into(),
///     }),
///     scopes: Some(BTreeSet::from(["memory:read".to_owned()])),
///     permission_epoch: Some(PermissionEpoch::new(1)),
///     fence_cursor: Some(ForgetFenceCursor::new(1)),
///     commit_cursor: Some(CanonicalCommitCursor::new(1)),
///     index_generation: Some(VerifiedIndexGeneration(1)),
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthorityStamp {
    knowledge: AuthorityKnowledge,
    principal: Option<ResolvedPrincipal>,
    scopes: Option<BTreeSet<String>>,
    permission_epoch: Option<PermissionEpoch>,
    fence_cursor: Option<ForgetFenceCursor>,
    commit_cursor: Option<CanonicalCommitCursor>,
    index_generation: Option<VerifiedIndexGeneration>,
    restore_fence_state: Option<RestoreFenceState>,
}

mod private {
    pub trait Sealed {}
}

/// Trusted authority source.
///
/// This trait is sealed so downstream crates cannot implement an authority
/// issuer. Implementations must resolve values from authoritative identity,
/// authorization, forget-fence and commit systems.
///
/// ```compile_fail
/// use memory_runtime::{
///     AuthorityProvider, AuthorityProviderError, VerifiedAuthorityStamp,
///     VerifiedReadRequest,
/// };
///
/// struct ForgedProvider;
///
/// impl AuthorityProvider for ForgedProvider {
///     fn issue_snapshot(
///         &self,
///         _request: &VerifiedReadRequest,
///     ) -> Result<VerifiedAuthorityStamp, AuthorityProviderError> {
///         unreachable!()
///     }
/// }
/// ```
#[allow(private_bounds)]
pub trait AuthorityProvider: private::Sealed {
    fn issue_snapshot(
        &self,
        request: &VerifiedReadRequest,
    ) -> Result<VerifiedAuthorityStamp, AuthorityProviderError>;
}

/// An authority snapshot accepted by the verified-read gate.
///
/// All fields are private. The only constructor is `from_provider`.
///
/// ```compile_fail
/// use memory_runtime::{AuthorityKnowledge, VerifiedReadAuthority};
///
/// let _ = VerifiedReadAuthority {
///     knowledge: AuthorityKnowledge::Known,
///     principal: None,
///     scopes: None,
///     permission_epoch: None,
///     fence_cursor: None,
///     commit_cursor: None,
///     index_generation: None,
/// };
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedReadAuthority {
    knowledge: AuthorityKnowledge,
    principal: Option<ResolvedPrincipal>,
    scopes: Option<BTreeSet<String>>,
    permission_epoch: Option<PermissionEpoch>,
    fence_cursor: Option<ForgetFenceCursor>,
    commit_cursor: Option<CanonicalCommitCursor>,
    index_generation: Option<VerifiedIndexGeneration>,
    restore_fence_state: Option<RestoreFenceState>,
}

impl VerifiedReadAuthority {
    /// Constructs authority bound to three independently issued evidence values.
    ///
    /// This constructor intentionally leaves index generation unknown.
    /// Evidence verification is not derived-index verification.
    pub(super) fn from_bound_evidence(
        principal: ResolvedPrincipal,
        scopes: BTreeSet<String>,
        permission_epoch: PermissionEpoch,
        fence_cursor: ForgetFenceCursor,
        commit_cursor: CanonicalCommitCursor,
    ) -> Self {
        Self {
            knowledge: AuthorityKnowledge::Known,
            principal: Some(principal),
            scopes: Some(scopes),
            permission_epoch: Some(permission_epoch),
            fence_cursor: Some(fence_cursor),
            commit_cursor: Some(commit_cursor),
            index_generation: None,
            restore_fence_state: Some(RestoreFenceState::Clear),
        }
    }

    /// Obtains and validates a snapshot from a trusted provider.
    pub fn from_provider<P: AuthorityProvider + ?Sized>(
        provider: &P,
        request: &VerifiedReadRequest,
    ) -> Result<Self, VerifiedReadError> {
        let stamp = provider
            .issue_snapshot(request)
            .map_err(VerifiedReadError::AuthorityProvider)?;

        if stamp.knowledge == AuthorityKnowledge::Unknown {
            return Err(VerifiedReadError::UnknownAuthority);
        }

        let principal = stamp.principal.ok_or(VerifiedReadError::MissingPrincipal)?;
        let scopes = stamp.scopes.ok_or(VerifiedReadError::MissingScopes)?;
        let permission_epoch = stamp
            .permission_epoch
            .ok_or(VerifiedReadError::MissingPermissionEpoch)?;
        let fence_cursor = stamp
            .fence_cursor
            .ok_or(VerifiedReadError::MissingFenceCursor)?;
        let commit_cursor = stamp
            .commit_cursor
            .ok_or(VerifiedReadError::MissingCommitCursor)?;
        let index_generation = stamp
            .index_generation
            .ok_or(VerifiedReadError::MissingIndexGeneration)?;
        let restore_fence_state = stamp
            .restore_fence_state
            .ok_or(VerifiedReadError::MissingRestoreFenceState)?;

        match restore_fence_state {
            RestoreFenceState::Clear => {}
            RestoreFenceState::RestoreFenced => {
                return Err(VerifiedReadError::RestoreFenceActive);
            }
            RestoreFenceState::Unknown => {
                return Err(VerifiedReadError::RestoreFenceUnknown);
            }
        }

        validate_principal(&principal)?;
        validate_scopes(&scopes)?;

        Ok(Self {
            knowledge: AuthorityKnowledge::Known,
            principal: Some(principal),
            scopes: Some(scopes),
            permission_epoch: Some(permission_epoch),
            fence_cursor: Some(fence_cursor),
            commit_cursor: Some(commit_cursor),
            index_generation: Some(index_generation),
            restore_fence_state: Some(restore_fence_state),
        })
    }
}

/// Registry of trusted index partitions.
pub trait TrustedPartitionRegistry {
    fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind>;
}

/// Errors produced by verified-read admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedReadError {
    AuthorityProvider(AuthorityProviderError),
    UnknownAuthority,
    MissingPrincipal,
    MissingScopes,
    MissingPermissionEpoch,
    MissingFenceCursor,
    MissingCommitCursor,
    MissingIndexGeneration,
    MissingRestoreFenceState,
    RestoreFenceActive,
    RestoreFenceUnknown,
    RestoreFenceMismatch,
    InvalidPrincipal,
    InvalidTenant,
    InvalidScope,
    EmptyScopes,
    PrincipalMismatch,
    ScopeNotAuthorized,
    PermissionEpochMismatch,
    FenceCursorMismatch,
    CommitCursorMismatch,
    IndexGenerationMismatch,
    MissingFts5Partition,
    MissingVectorPartition,
    DuplicatePartition,
    InvalidPartitionId,
    SamePartitionId,
    MissingExpectedPartition,
    UnregisteredPartition,
    PartitionIdMismatch,
    PartitionKindMismatch,
    IndexGap,
    PartitionGapStateUnknown,
    PartitionPermissionEpochMismatch,
    PartitionFenceUnknown,
    PartitionFenceBehind,
    PartitionCommitBehind,
    PartitionGenerationMismatch,
    CrossPartitionInconsistency,
    CandidateBeyondCommitCursor,
    CandidateScopeNotAuthorized,
    CandidatePermissionEpochMismatch,
    CandidateBeyondFenceCursor,
    CandidateFenceBehind,
    CandidateMissingFenceCursor,
    CandidateMissingTenant,
    CandidateTenantMismatch,
}

/// A read context admitted by all six authority dimensions and both partitions.
///
/// Its fields are private so external callers cannot construct a context using
/// a struct literal and bypass verification.
///
/// ```compile_fail
/// use memory_runtime::VerifiedReadContext;
///
/// let _ = VerifiedReadContext {
///     isolation_key: todo!(),
///     fts5_watermark: todo!(),
///     vector_watermark: todo!(),
/// };
/// ```
///
/// Read-only access is available through the getters:
///
/// ```
/// use memory_runtime::VerifiedReadContext;
///
/// fn inspect(context: &VerifiedReadContext) {
///     let _key = context.isolation_key();
///     let _fts5 = context.fts5_watermark();
///     let _vector = context.vector_watermark();
/// }
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedReadContext {
    isolation_key: IsolationKey,
    fts5_watermark: DerivedIndexWatermark,
    vector_watermark: DerivedIndexWatermark,
}

impl VerifiedReadContext {
    pub fn isolation_key(&self) -> &IsolationKey {
        &self.isolation_key
    }

    pub fn fts5_watermark(&self) -> &DerivedIndexWatermark {
        &self.fts5_watermark
    }

    pub fn vector_watermark(&self) -> &DerivedIndexWatermark {
        &self.vector_watermark
    }

    /// Verifies authority, expected partition IDs, and trusted registry kinds.
    ///
    /// This is the only public context-verification entry point. Both partition
    /// IDs must be explicitly expected and independently registered.
    pub fn verify_with_partitions(
        request: &VerifiedReadRequest,
        authority: &VerifiedReadAuthority,
        watermarks: &[DerivedIndexWatermark],
        expected_partitions: (&str, &str),
        registry: &dyn TrustedPartitionRegistry,
    ) -> Result<Self, VerifiedReadError> {
        let (expected_fts5, expected_vector) = expected_partitions;

        if expected_fts5.trim().is_empty() || expected_vector.trim().is_empty() {
            return Err(VerifiedReadError::InvalidPartitionId);
        }
        if expected_fts5 == expected_vector {
            return Err(VerifiedReadError::SamePartitionId);
        }

        match registry.kind_for(expected_fts5) {
            None => return Err(VerifiedReadError::UnregisteredPartition),
            Some(IndexPartitionKind::Fts5) => {}
            Some(IndexPartitionKind::Vector) => {
                return Err(VerifiedReadError::PartitionKindMismatch);
            }
        }

        match registry.kind_for(expected_vector) {
            None => return Err(VerifiedReadError::UnregisteredPartition),
            Some(IndexPartitionKind::Vector) => {}
            Some(IndexPartitionKind::Fts5) => {
                return Err(VerifiedReadError::PartitionKindMismatch);
            }
        }

        Self::verify_inner(
            request,
            authority,
            watermarks,
            Some((expected_fts5, expected_vector)),
        )
    }

    fn verify_inner(
        request: &VerifiedReadRequest,
        authority: &VerifiedReadAuthority,
        watermarks: &[DerivedIndexWatermark],
        expected: Option<(&str, &str)>,
    ) -> Result<Self, VerifiedReadError> {
        if authority.knowledge == AuthorityKnowledge::Unknown {
            return Err(VerifiedReadError::UnknownAuthority);
        }

        let authoritative_principal = authority
            .principal
            .as_ref()
            .ok_or(VerifiedReadError::MissingPrincipal)?;
        let authoritative_scopes = authority
            .scopes
            .as_ref()
            .ok_or(VerifiedReadError::MissingScopes)?;
        let authoritative_epoch = authority
            .permission_epoch
            .ok_or(VerifiedReadError::MissingPermissionEpoch)?;
        let authoritative_fence = authority
            .fence_cursor
            .ok_or(VerifiedReadError::MissingFenceCursor)?;
        let authoritative_commit = authority
            .commit_cursor
            .ok_or(VerifiedReadError::MissingCommitCursor)?;
        let authoritative_generation = authority
            .index_generation
            .ok_or(VerifiedReadError::MissingIndexGeneration)?;
        let authoritative_restore_fence = authority
            .restore_fence_state
            .ok_or(VerifiedReadError::MissingRestoreFenceState)?;

        match authoritative_restore_fence {
            RestoreFenceState::Clear => {}
            RestoreFenceState::RestoreFenced => {
                return Err(VerifiedReadError::RestoreFenceActive);
            }
            RestoreFenceState::Unknown => {
                return Err(VerifiedReadError::RestoreFenceUnknown);
            }
        }
        match request.restore_fence_state {
            RestoreFenceState::Clear => {}
            RestoreFenceState::RestoreFenced => {
                return Err(VerifiedReadError::RestoreFenceActive);
            }
            RestoreFenceState::Unknown => {
                return Err(VerifiedReadError::RestoreFenceUnknown);
            }
        }
        if request.restore_fence_state != authoritative_restore_fence {
            return Err(VerifiedReadError::RestoreFenceMismatch);
        }

        validate_principal(&request.principal)?;
        validate_scopes(&request.scopes)?;
        validate_scopes(authoritative_scopes)?;

        if &request.principal != authoritative_principal {
            return Err(VerifiedReadError::PrincipalMismatch);
        }
        if !request.scopes.is_subset(authoritative_scopes) {
            return Err(VerifiedReadError::ScopeNotAuthorized);
        }
        if request.permission_epoch != authoritative_epoch {
            return Err(VerifiedReadError::PermissionEpochMismatch);
        }
        if request.fence_cursor != authoritative_fence {
            return Err(VerifiedReadError::FenceCursorMismatch);
        }
        if request.commit_cursor != authoritative_commit {
            return Err(VerifiedReadError::CommitCursorMismatch);
        }
        if request.index_generation != authoritative_generation {
            return Err(VerifiedReadError::IndexGenerationMismatch);
        }

        let mut fts5: Option<&DerivedIndexWatermark> = None;
        let mut vector: Option<&DerivedIndexWatermark> = None;
        let mut ids = BTreeSet::new();

        for watermark in watermarks {
            if watermark.partition_id.trim().is_empty() {
                return Err(VerifiedReadError::InvalidPartitionId);
            }
            if !ids.insert(watermark.partition_id.as_str()) {
                return Err(VerifiedReadError::DuplicatePartition);
            }

            match watermark.partition_kind {
                IndexPartitionKind::Fts5 => {
                    if fts5.replace(watermark).is_some() {
                        return Err(VerifiedReadError::DuplicatePartition);
                    }
                }
                IndexPartitionKind::Vector => {
                    if vector.replace(watermark).is_some() {
                        return Err(VerifiedReadError::DuplicatePartition);
                    }
                }
            }
        }

        let fts5 = fts5.ok_or(VerifiedReadError::MissingFts5Partition)?;
        let vector = vector.ok_or(VerifiedReadError::MissingVectorPartition)?;

        if fts5.partition_id == vector.partition_id {
            return Err(VerifiedReadError::SamePartitionId);
        }

        if let Some((expected_fts5, expected_vector)) = expected {
            if fts5.partition_id != expected_fts5 || vector.partition_id != expected_vector {
                return Err(VerifiedReadError::PartitionIdMismatch);
            }
        }

        Self::verify_partition(fts5, request)?;
        Self::verify_partition(vector, request)?;

        if fts5.permission_epoch != vector.permission_epoch
            || fts5.applied_fence_cursor != vector.applied_fence_cursor
            || fts5.applied_through != vector.applied_through
            || fts5.verified_generation != vector.verified_generation
        {
            return Err(VerifiedReadError::CrossPartitionInconsistency);
        }

        Ok(Self {
            isolation_key: IsolationKey {
                principal: request.principal.clone(),
                scopes: request.scopes.clone(),
                permission_epoch: request.permission_epoch,
                fence_cursor: request.fence_cursor,
                commit_cursor: request.commit_cursor,
                index_generation: request.index_generation,
                restore_fence_state: request.restore_fence_state,
            },
            fts5_watermark: fts5.clone(),
            vector_watermark: vector.clone(),
        })
    }

    fn verify_partition(
        watermark: &DerivedIndexWatermark,
        request: &VerifiedReadRequest,
    ) -> Result<(), VerifiedReadError> {
        match watermark.gap_state {
            GapState::KnownGap => {
                return Err(VerifiedReadError::IndexGap);
            }
            GapState::Unknown => {
                return Err(VerifiedReadError::PartitionGapStateUnknown);
            }
            GapState::KnownNoGap => {}
        }

        if watermark.permission_epoch != Some(request.permission_epoch) {
            return Err(VerifiedReadError::PartitionPermissionEpochMismatch);
        }
        let applied_fence = watermark
            .applied_fence_cursor
            .ok_or(VerifiedReadError::PartitionFenceUnknown)?;
        if applied_fence.value() < request.fence_cursor.value() {
            return Err(VerifiedReadError::PartitionFenceBehind);
        }
        if watermark.applied_through.value() < request.commit_cursor.value() {
            return Err(VerifiedReadError::PartitionCommitBehind);
        }
        if watermark.verified_generation != Some(request.index_generation) {
            return Err(VerifiedReadError::PartitionGenerationMismatch);
        }
        Ok(())
    }

    /// Admits only candidates inside this exact request snapshot.
    ///
    /// A candidate without a forget-fence cursor is rejected. Any invalid
    /// candidate rejects the entire batch after scanning all candidates so
    /// early-exit timing cannot leak candidate existence or failure position.
    pub fn admit_candidates(
        &self,
        candidates: &[CandidateRecord],
    ) -> Result<Vec<CandidateRecord>, VerifiedReadError> {
        let key = &self.isolation_key;
        let mut admitted = Vec::with_capacity(candidates.len());
        let mut first_error: Option<VerifiedReadError> = None;

        for candidate in candidates {
            let candidate_err = if candidate.tenant_id.trim().is_empty() {
                Some(VerifiedReadError::CandidateMissingTenant)
            } else if candidate.tenant_id != key.principal.tenant_id {
                Some(VerifiedReadError::CandidateTenantMismatch)
            } else if candidate.canonical_cursor.value() > key.commit_cursor.value() {
                Some(VerifiedReadError::CandidateBeyondCommitCursor)
            } else if !key.scopes.contains(&candidate.scope_id) {
                Some(VerifiedReadError::CandidateScopeNotAuthorized)
            } else if candidate.permission_epoch != key.permission_epoch {
                Some(VerifiedReadError::CandidatePermissionEpochMismatch)
            } else {
                match candidate.forget_fence_cursor {
                    None => Some(VerifiedReadError::CandidateMissingFenceCursor),
                    Some(candidate_fence) if candidate_fence.value() < key.fence_cursor.value() => {
                        Some(VerifiedReadError::CandidateFenceBehind)
                    }
                    Some(candidate_fence) if candidate_fence.value() > key.fence_cursor.value() => {
                        Some(VerifiedReadError::CandidateBeyondFenceCursor)
                    }
                    Some(_) => None,
                }
            };

            if let Some(err) = candidate_err {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            } else if first_error.is_none() {
                admitted.push(candidate.clone());
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(admitted)
    }
}

/// Executes an operation only after the complete verified-read gate succeeds.
pub fn verified_read_pipeline<T, F>(
    request: &VerifiedReadRequest,
    authority: &VerifiedReadAuthority,
    watermarks: &[DerivedIndexWatermark],
    expected_partitions: (&str, &str),
    registry: &dyn TrustedPartitionRegistry,
    operation: F,
) -> Result<T, VerifiedReadError>
where
    F: FnOnce(&VerifiedReadContext) -> Result<T, VerifiedReadError>,
{
    let context = VerifiedReadContext::verify_with_partitions(
        request,
        authority,
        watermarks,
        expected_partitions,
        registry,
    )?;
    operation(&context)
}

/// Verifies the read and admits candidate records against the request snapshot.
pub fn verified_read_candidates(
    request: &VerifiedReadRequest,
    authority: &VerifiedReadAuthority,
    watermarks: &[DerivedIndexWatermark],
    expected_partitions: (&str, &str),
    registry: &dyn TrustedPartitionRegistry,
    candidates: &[CandidateRecord],
) -> Result<Vec<CandidateRecord>, VerifiedReadError> {
    let context = VerifiedReadContext::verify_with_partitions(
        request,
        authority,
        watermarks,
        expected_partitions,
        registry,
    )?;
    context.admit_candidates(candidates)
}

fn validate_principal(principal: &ResolvedPrincipal) -> Result<(), VerifiedReadError> {
    if principal.principal_id.trim().is_empty() {
        return Err(VerifiedReadError::InvalidPrincipal);
    }
    if principal.tenant_id.trim().is_empty() {
        return Err(VerifiedReadError::InvalidTenant);
    }
    Ok(())
}

fn validate_scopes(scopes: &BTreeSet<String>) -> Result<(), VerifiedReadError> {
    if scopes.is_empty() {
        return Err(VerifiedReadError::EmptyScopes);
    }
    if scopes.iter().any(|scope| scope.trim().is_empty()) {
        return Err(VerifiedReadError::InvalidScope);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_authority_for(request: &VerifiedReadRequest) -> VerifiedReadAuthority {
    struct TestProvider(VerifiedAuthorityStamp);

    impl private::Sealed for TestProvider {}

    impl AuthorityProvider for TestProvider {
        fn issue_snapshot(
            &self,
            _request: &VerifiedReadRequest,
        ) -> Result<VerifiedAuthorityStamp, AuthorityProviderError> {
            Ok(self.0.clone())
        }
    }

    let provider = TestProvider(VerifiedAuthorityStamp {
        knowledge: AuthorityKnowledge::Known,
        principal: Some(request.principal.clone()),
        scopes: Some(request.scopes.clone()),
        permission_epoch: Some(request.permission_epoch),
        fence_cursor: Some(request.fence_cursor),
        commit_cursor: Some(request.commit_cursor),
        index_generation: Some(request.index_generation),
        restore_fence_state: Some(request.restore_fence_state),
    });

    VerifiedReadAuthority::from_provider(&provider, request)
        .expect("test provider issues a complete authority snapshot")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const FTS5_ID: &str = "fts5-primary";
    const VECTOR_ID: &str = "vector-primary";

    struct MockAuthorityProvider {
        result: Result<VerifiedAuthorityStamp, AuthorityProviderError>,
    }

    impl private::Sealed for MockAuthorityProvider {}

    impl AuthorityProvider for MockAuthorityProvider {
        fn issue_snapshot(
            &self,
            _request: &VerifiedReadRequest,
        ) -> Result<VerifiedAuthorityStamp, AuthorityProviderError> {
            self.result.clone()
        }
    }

    #[derive(Default)]
    struct MockPartitionRegistry {
        partitions: BTreeMap<String, IndexPartitionKind>,
    }

    impl MockPartitionRegistry {
        fn standard() -> Self {
            let mut registry = Self::default();
            registry
                .partitions
                .insert(FTS5_ID.to_owned(), IndexPartitionKind::Fts5);
            registry
                .partitions
                .insert(VECTOR_ID.to_owned(), IndexPartitionKind::Vector);
            registry
        }
    }

    impl TrustedPartitionRegistry for MockPartitionRegistry {
        fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind> {
            self.partitions.get(partition_id).copied()
        }
    }

    fn principal(principal_id: &str, tenant_id: &str) -> ResolvedPrincipal {
        ResolvedPrincipal::new(principal_id, tenant_id).expect("valid test principal")
    }

    fn scopes(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn request(
        principal: ResolvedPrincipal,
        permission_epoch: u64,
        fence_cursor: u64,
        commit_cursor: u64,
        generation: u64,
    ) -> VerifiedReadRequest {
        VerifiedReadRequest::new(
            principal,
            scopes(&["memory:read"]),
            PermissionEpoch::new(permission_epoch),
            ForgetFenceCursor::new(fence_cursor),
            CanonicalCommitCursor::new(commit_cursor),
            VerifiedIndexGeneration(generation),
        )
    }

    fn stamp_for(request: &VerifiedReadRequest) -> VerifiedAuthorityStamp {
        VerifiedAuthorityStamp {
            knowledge: AuthorityKnowledge::Known,
            principal: Some(request.principal.clone()),
            scopes: Some(request.scopes.clone()),
            permission_epoch: Some(request.permission_epoch),
            fence_cursor: Some(request.fence_cursor),
            commit_cursor: Some(request.commit_cursor),
            index_generation: Some(request.index_generation),
            restore_fence_state: Some(request.restore_fence_state),
        }
    }

    fn authority(request: &VerifiedReadRequest) -> VerifiedReadAuthority {
        let provider = MockAuthorityProvider {
            result: Ok(stamp_for(request)),
        };
        VerifiedReadAuthority::from_provider(&provider, request)
            .expect("valid internal test authority")
    }

    fn authority_from_stamp(
        request: &VerifiedReadRequest,
        stamp: VerifiedAuthorityStamp,
    ) -> Result<VerifiedReadAuthority, VerifiedReadError> {
        let provider = MockAuthorityProvider { result: Ok(stamp) };
        VerifiedReadAuthority::from_provider(&provider, request)
    }

    fn watermark(
        kind: IndexPartitionKind,
        permission_epoch: u64,
        fence_cursor: u64,
        commit_cursor: u64,
        generation: u64,
        has_gap: bool,
    ) -> DerivedIndexWatermark {
        let partition_id = match kind {
            IndexPartitionKind::Fts5 => FTS5_ID,
            IndexPartitionKind::Vector => VECTOR_ID,
        };
        let request = request(
            principal("alice", "tenant-a"),
            permission_epoch,
            fence_cursor,
            commit_cursor,
            generation,
        );
        let authority = authority(&request);

        convert_index_watermark_single_audited(
            IndexWatermark {
                partition_id: partition_id.to_owned(),
                partition_kind: kind,
                applied_through: CanonicalCommitCursor::new(commit_cursor),
                applied_fence_cursor: Some(ForgetFenceCursor::new(fence_cursor)),
                permission_epoch: Some(PermissionEpoch::new(permission_epoch)),
                applied_lifecycle_cursor: None,
                index_generation: generation,
                schema_version: None,
                has_gap,
            },
            &authority,
            &MockPartitionRegistry::standard(),
        )
        .expect("trusted fixture watermark converts")
    }

    fn watermarks(request: &VerifiedReadRequest) -> Vec<DerivedIndexWatermark> {
        vec![
            watermark(
                IndexPartitionKind::Fts5,
                request.permission_epoch.value(),
                request.fence_cursor.value(),
                request.commit_cursor.value(),
                request.index_generation.0,
                false,
            ),
            watermark(
                IndexPartitionKind::Vector,
                request.permission_epoch.value(),
                request.fence_cursor.value(),
                request.commit_cursor.value(),
                request.index_generation.0,
                false,
            ),
        ]
    }

    fn verify(
        request: &VerifiedReadRequest,
        authority: &VerifiedReadAuthority,
        watermarks: &[DerivedIndexWatermark],
    ) -> Result<VerifiedReadContext, VerifiedReadError> {
        VerifiedReadContext::verify_with_partitions(
            request,
            authority,
            watermarks,
            (FTS5_ID, VECTOR_ID),
            &MockPartitionRegistry::standard(),
        )
    }

    fn candidate(
        memory_id: &str,
        version_id: &str,
        scope_id: &str,
        canonical_cursor: u64,
        fence_cursor: Option<u64>,
        permission_epoch: u64,
    ) -> CandidateRecord {
        CandidateRecord {
            memory_id: memory_id.to_owned(),
            version_id: version_id.to_owned(),
            scope_id: scope_id.to_owned(),
            tenant_id: "tenant-a".to_owned(),
            canonical_cursor: CanonicalCommitCursor::new(canonical_cursor),
            forget_fence_cursor: fence_cursor.map(ForgetFenceCursor::new),
            permission_epoch: PermissionEpoch::new(permission_epoch),
        }
    }

    #[test]
    fn audited_conversion_preserves_lagging_persisted_cursors_and_authority_metadata() {
        let request = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let authority = authority(&request);
        let raw = IndexWatermark {
            partition_id: FTS5_ID.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(90),
            applied_fence_cursor: Some(ForgetFenceCursor::new(18)),
            permission_epoch: Some(PermissionEpoch::new(7)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        };

        let converted = convert_index_watermark_single_audited(
            raw,
            &authority,
            &MockPartitionRegistry::standard(),
        )
        .unwrap();

        assert_eq!(converted.applied_through(), CanonicalCommitCursor::new(90));
        assert_eq!(
            converted.applied_fence_cursor(),
            Some(ForgetFenceCursor::new(18))
        );
        assert_eq!(converted.permission_epoch(), Some(PermissionEpoch::new(7)));
        assert_eq!(
            converted.verified_generation(),
            Some(VerifiedIndexGeneration(3))
        );
        assert_eq!(converted.gap_state(), GapState::KnownNoGap);
    }

    #[test]
    fn audited_conversion_rejects_watermark_ahead_of_verified_commit() {
        let request = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let authority = authority(&request);
        let raw = IndexWatermark {
            partition_id: FTS5_ID.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(101),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        };

        assert_eq!(
            convert_index_watermark_single_audited(
                raw,
                &authority,
                &MockPartitionRegistry::standard(),
            ),
            Err(WatermarkConvertError::WatermarkAheadOfVerifiedCommit)
        );
    }

    #[test]
    fn audited_conversion_rejects_unregistered_and_mismatched_partitions() {
        let request = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let authority = authority(&request);
        let mut raw = IndexWatermark {
            partition_id: "unregistered".to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        };

        assert_eq!(
            convert_index_watermark_single_audited(
                raw.clone(),
                &authority,
                &MockPartitionRegistry::standard(),
            ),
            Err(WatermarkConvertError::UnregisteredPartition)
        );

        raw.partition_id = FTS5_ID.to_owned();
        raw.partition_kind = IndexPartitionKind::Vector;
        assert_eq!(
            convert_index_watermark_single_audited(
                raw,
                &authority,
                &MockPartitionRegistry::standard(),
            ),
            Err(WatermarkConvertError::PartitionKindMismatch)
        );
    }

    #[test]
    fn audited_conversion_does_not_promote_a_stale_permission_epoch() {
        let request = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let authority = authority(&request);
        let mut raw = IndexWatermark {
            partition_id: FTS5_ID.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: Some(PermissionEpoch::new(6)),
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        };

        let converted = convert_index_watermark_single_audited(
            raw.clone(),
            &authority,
            &MockPartitionRegistry::standard(),
        )
        .unwrap();
        assert_eq!(converted.permission_epoch(), None);

        raw.permission_epoch = None;
        let converted = convert_index_watermark_single_audited(
            raw,
            &authority,
            &MockPartitionRegistry::standard(),
        )
        .unwrap();
        assert_eq!(converted.permission_epoch(), None);
    }

    #[test]
    fn audited_conversion_requires_verified_index_generation() {
        let authority = VerifiedReadAuthority::from_bound_evidence(
            principal("alice", "tenant-a"),
            scopes(&["memory:read"]),
            PermissionEpoch::new(7),
            ForgetFenceCursor::new(20),
            CanonicalCommitCursor::new(100),
        );
        let raw = IndexWatermark {
            partition_id: FTS5_ID.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: Some(PermissionEpoch::new(7)),
            applied_lifecycle_cursor: None,
            index_generation: 9,
            schema_version: None,
            has_gap: false,
        };

        assert_eq!(
            convert_index_watermark_single_audited(
                raw,
                &authority,
                &MockPartitionRegistry::standard(),
            ),
            Err(WatermarkConvertError::MissingIndexGeneration)
        );
    }

    #[test]
    fn audited_batch_rejects_duplicate_partition_ids() {
        let request = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let authority = authority(&request);
        let raw = IndexWatermark {
            partition_id: FTS5_ID.to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(100),
            applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 3,
            schema_version: None,
            has_gap: false,
        };

        assert_eq!(
            convert_persisted_watermarks(
                &[raw.clone(), raw],
                &authority,
                &MockPartitionRegistry::standard(),
            ),
            Err(WatermarkConvertError::DuplicatePartition)
        );
    }

    #[test]
    fn e2e_04_isolation_key_separates_principals_tenants_and_scopes() {
        let alice_a = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let bob_a = request(principal("bob", "tenant-a"), 1, 10, 20, 3);
        let alice_b = request(principal("alice", "tenant-b"), 1, 10, 20, 3);

        let alice_a_context =
            verify(&alice_a, &authority(&alice_a), &watermarks(&alice_a)).unwrap();
        let bob_a_context = verify(&bob_a, &authority(&bob_a), &watermarks(&bob_a)).unwrap();
        let alice_b_context =
            verify(&alice_b, &authority(&alice_b), &watermarks(&alice_b)).unwrap();

        assert_ne!(
            alice_a_context.isolation_key(),
            bob_a_context.isolation_key()
        );
        assert_ne!(
            alice_a_context.isolation_key(),
            alice_b_context.isolation_key()
        );
        assert_ne!(
            bob_a_context.isolation_key(),
            alice_b_context.isolation_key()
        );

        let mut expanded_scope_request = alice_a.clone();
        expanded_scope_request.scopes = scopes(&["memory:read", "memory:private"]);
        let expanded_scope_context = verify(
            &expanded_scope_request,
            &authority(&expanded_scope_request),
            &watermarks(&expanded_scope_request),
        )
        .unwrap();

        assert_ne!(
            alice_a_context.isolation_key(),
            expanded_scope_context.isolation_key()
        );
    }

    #[test]
    fn vr01_provider_issued_authority_and_incomplete_snapshots_fail_closed() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let context = verify(&current, &admitted, &watermarks(&current)).unwrap();

        assert_eq!(context.isolation_key().principal, current.principal);
        assert_eq!(context.fts5_watermark(), &watermarks(&current)[0]);
        assert_eq!(context.vector_watermark(), &watermarks(&current)[1]);

        let mut unknown = stamp_for(&current);
        unknown.knowledge = AuthorityKnowledge::Unknown;
        assert_eq!(
            authority_from_stamp(&current, unknown),
            Err(VerifiedReadError::UnknownAuthority)
        );

        let mut missing_principal = stamp_for(&current);
        missing_principal.principal = None;
        assert_eq!(
            authority_from_stamp(&current, missing_principal),
            Err(VerifiedReadError::MissingPrincipal)
        );

        let mut missing_scopes = stamp_for(&current);
        missing_scopes.scopes = None;
        assert_eq!(
            authority_from_stamp(&current, missing_scopes),
            Err(VerifiedReadError::MissingScopes)
        );

        let mut missing_epoch = stamp_for(&current);
        missing_epoch.permission_epoch = None;
        assert_eq!(
            authority_from_stamp(&current, missing_epoch),
            Err(VerifiedReadError::MissingPermissionEpoch)
        );

        let mut missing_fence = stamp_for(&current);
        missing_fence.fence_cursor = None;
        assert_eq!(
            authority_from_stamp(&current, missing_fence),
            Err(VerifiedReadError::MissingFenceCursor)
        );

        let mut missing_commit = stamp_for(&current);
        missing_commit.commit_cursor = None;
        assert_eq!(
            authority_from_stamp(&current, missing_commit),
            Err(VerifiedReadError::MissingCommitCursor)
        );

        let mut missing_generation = stamp_for(&current);
        missing_generation.index_generation = None;
        assert_eq!(
            authority_from_stamp(&current, missing_generation),
            Err(VerifiedReadError::MissingIndexGeneration)
        );

        let unavailable = MockAuthorityProvider {
            result: Err(AuthorityProviderError::Unavailable),
        };
        assert_eq!(
            VerifiedReadAuthority::from_provider(&unavailable, &current),
            Err(VerifiedReadError::AuthorityProvider(
                AuthorityProviderError::Unavailable
            ))
        );
    }

    #[test]
    fn e2e_06_permission_epoch_changes_are_rejected() {
        let current = request(principal("alice", "tenant-a"), 4, 10, 20, 3);

        let mut changed_stamp = stamp_for(&current);
        changed_stamp.permission_epoch = Some(PermissionEpoch::new(5));
        let changed_authority = authority_from_stamp(&current, changed_stamp).unwrap();

        assert_eq!(
            verify(&current, &changed_authority, &watermarks(&current)),
            Err(VerifiedReadError::PermissionEpochMismatch)
        );

        let next_epoch = request(principal("alice", "tenant-a"), 5, 10, 20, 3);
        let mut stale_indexes = watermarks(&next_epoch);
        for watermark in &mut stale_indexes {
            watermark.permission_epoch = Some(PermissionEpoch::new(4));
        }

        assert_eq!(
            verify(&next_epoch, &authority(&next_epoch), &stale_indexes),
            Err(VerifiedReadError::PartitionPermissionEpochMismatch)
        );
    }

    #[test]
    fn e2e_07_forget_fence_cursor_intercepts_stale_indexes() {
        let current = request(principal("alice", "tenant-a"), 1, 12, 20, 3);
        let mut stale = watermarks(&current);
        for item in &mut stale {
            item.applied_fence_cursor = Some(ForgetFenceCursor::new(11));
        }
        assert_eq!(
            verify(&current, &authority(&current), &stale),
            Err(VerifiedReadError::PartitionFenceBehind)
        );

        let mut changed_stamp = stamp_for(&current);
        changed_stamp.fence_cursor = Some(ForgetFenceCursor::new(13));
        let changed_authority = authority_from_stamp(&current, changed_stamp).unwrap();
        assert_eq!(
            verify(&current, &changed_authority, &watermarks(&current)),
            Err(VerifiedReadError::FenceCursorMismatch)
        );
    }

    #[test]
    fn e2e_08_canonical_commit_cursor_lag_and_rollback_are_rejected() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 30, 3);
        let mut lagging = watermarks(&current);
        for item in &mut lagging {
            item.applied_through = CanonicalCommitCursor::new(29);
        }
        assert_eq!(
            verify(&current, &authority(&current), &lagging),
            Err(VerifiedReadError::PartitionCommitBehind)
        );

        let mut rolled_back = watermarks(&current);
        rolled_back[1].applied_through = CanonicalCommitCursor::new(20);
        assert_eq!(
            verify(&current, &authority(&current), &rolled_back),
            Err(VerifiedReadError::PartitionCommitBehind)
        );
    }

    #[test]
    fn unknown_gap_state_fails_closed_distinctly_from_index_gap() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);

        let known_gap = vec![
            watermark(IndexPartitionKind::Fts5, 1, 10, 20, 3, true),
            watermark(IndexPartitionKind::Vector, 1, 10, 20, 3, false),
        ];

        assert_eq!(
            verify(&current, &admitted, &known_gap),
            Err(VerifiedReadError::IndexGap)
        );

        let unknown_fts5 = convert_index_watermark_single_audited(
            IndexWatermark {
                partition_id: FTS5_ID.to_owned(),
                partition_kind: IndexPartitionKind::Fts5,
                applied_through: CanonicalCommitCursor::new(20),
                applied_fence_cursor: None,
                permission_epoch: Some(PermissionEpoch::new(1)),
                applied_lifecycle_cursor: None,
                index_generation: 3,
                schema_version: None,
                has_gap: false,
            },
            &admitted,
            &MockPartitionRegistry::standard(),
        )
        .expect("unknown fence watermark converts with Unknown gap state");
        let unknown_gap = vec![
            unknown_fts5,
            watermark(IndexPartitionKind::Vector, 1, 10, 20, 3, false),
        ];

        assert_eq!(
            verify(&current, &admitted, &unknown_gap),
            Err(VerifiedReadError::PartitionGapStateUnknown)
        );
    }

    #[test]
    fn e2e_09_six_dimension_gate_rejects_each_mismatch() {
        let base = request(principal("alice", "tenant-a"), 2, 10, 20, 4);
        let indexes = watermarks(&base);
        assert!(verify(&base, &authority(&base), &indexes).is_ok());

        let mut stamp = stamp_for(&base);
        stamp.principal = Some(principal("bob", "tenant-a"));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::PrincipalMismatch)
        );

        let mut stamp = stamp_for(&base);
        stamp.scopes = Some(scopes(&["memory:public"]));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::ScopeNotAuthorized)
        );

        let mut stamp = stamp_for(&base);
        stamp.permission_epoch = Some(PermissionEpoch::new(3));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::PermissionEpochMismatch)
        );

        let mut stamp = stamp_for(&base);
        stamp.fence_cursor = Some(ForgetFenceCursor::new(11));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::FenceCursorMismatch)
        );

        let mut stamp = stamp_for(&base);
        stamp.commit_cursor = Some(CanonicalCommitCursor::new(21));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::CommitCursorMismatch)
        );

        let mut stamp = stamp_for(&base);
        stamp.index_generation = Some(VerifiedIndexGeneration(5));
        assert_eq!(
            verify(
                &base,
                &authority_from_stamp(&base, stamp).unwrap(),
                &indexes
            ),
            Err(VerifiedReadError::IndexGenerationMismatch)
        );
    }

    #[test]
    fn e2e_17_partition_watermarks_must_be_complete_and_consistent() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let indexes = watermarks(&current);

        assert_eq!(
            verify(&current, &admitted, &indexes[..1]),
            Err(VerifiedReadError::MissingVectorPartition)
        );
        assert_eq!(
            verify(&current, &admitted, &indexes[1..]),
            Err(VerifiedReadError::MissingFts5Partition)
        );

        let mut gapped = indexes.clone();
        gapped[0] = watermark(IndexPartitionKind::Fts5, 1, 10, 20, 3, true);
        assert_eq!(
            verify(&current, &admitted, &gapped),
            Err(VerifiedReadError::IndexGap)
        );

        let mut inconsistent = indexes;
        inconsistent[1].applied_through = CanonicalCommitCursor::new(21);
        assert_eq!(
            verify(&current, &admitted, &inconsistent),
            Err(VerifiedReadError::CrossPartitionInconsistency)
        );
    }

    #[test]
    fn vr02_registry_and_partition_ids_are_enforced() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let indexes = watermarks(&current);
        let registry = MockPartitionRegistry::standard();

        assert_eq!(
            VerifiedReadContext::verify_with_partitions(
                &current,
                &admitted,
                &indexes,
                ("unregistered", VECTOR_ID),
                &registry,
            ),
            Err(VerifiedReadError::UnregisteredPartition)
        );
        assert_eq!(
            VerifiedReadContext::verify_with_partitions(
                &current,
                &admitted,
                &indexes,
                (VECTOR_ID, FTS5_ID),
                &registry,
            ),
            Err(VerifiedReadError::PartitionKindMismatch)
        );
        assert_eq!(
            VerifiedReadContext::verify_with_partitions(
                &current,
                &admitted,
                &indexes,
                (FTS5_ID, FTS5_ID),
                &registry,
            ),
            Err(VerifiedReadError::SamePartitionId)
        );
    }

    #[test]
    fn vr03_candidate_admission_is_bounded_and_rejects_missing_fence() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let mut indexes = watermarks(&current);
        for item in &mut indexes {
            item.applied_through = CanonicalCommitCursor::new(30);
        }
        let context = verify(&current, &admitted, &indexes).unwrap();

        let valid = candidate("m1", "v1", "memory:read", 20, Some(10), 1);
        assert_eq!(
            context.admit_candidates(std::slice::from_ref(&valid)),
            Ok(vec![valid])
        );

        let stale_fence = candidate("m7", "v7", "memory:read", 20, Some(9), 1);
        assert_eq!(
            context.admit_candidates(&[stale_fence]),
            Err(VerifiedReadError::CandidateFenceBehind)
        );

        let future = candidate("m2", "v2", "memory:read", 21, Some(10), 1);
        assert_eq!(
            context.admit_candidates(&[future]),
            Err(VerifiedReadError::CandidateBeyondCommitCursor)
        );

        let missing_fence = candidate("m3", "v3", "memory:read", 20, None, 1);
        assert_eq!(
            context.admit_candidates(&[missing_fence]),
            Err(VerifiedReadError::CandidateMissingFenceCursor)
        );

        let future_fence = candidate("m4", "v4", "memory:read", 20, Some(11), 1);
        assert_eq!(
            context.admit_candidates(&[future_fence]),
            Err(VerifiedReadError::CandidateBeyondFenceCursor)
        );

        let bad_scope = candidate("m5", "v5", "memory:private", 20, Some(10), 1);
        assert_eq!(
            context.admit_candidates(&[bad_scope]),
            Err(VerifiedReadError::CandidateScopeNotAuthorized)
        );

        let bad_epoch = candidate("m6", "v6", "memory:read", 20, Some(10), 2);
        assert_eq!(
            context.admit_candidates(&[bad_epoch]),
            Err(VerifiedReadError::CandidatePermissionEpochMismatch)
        );
    }

    #[test]
    fn verified_read_pipeline_and_candidates_enforce_registry_gate() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let indexes = watermarks(&current);
        let registry = MockPartitionRegistry::standard();
        let valid = candidate("m1", "v1", "memory:read", 19, Some(10), 1);

        let out = verified_read_candidates(
            &current,
            &admitted,
            &indexes,
            (FTS5_ID, VECTOR_ID),
            &registry,
            std::slice::from_ref(&valid),
        );
        assert_eq!(out, Ok(vec![valid]));

        let mut invoked = false;
        let failed = verified_read_pipeline(
            &current,
            &admitted,
            &indexes,
            ("unregistered", VECTOR_ID),
            &registry,
            |_| {
                invoked = true;
                Ok(())
            },
        );
        assert_eq!(failed, Err(VerifiedReadError::UnregisteredPartition));
        assert!(!invoked);

        let ok = verified_read_pipeline(
            &current,
            &admitted,
            &indexes,
            (FTS5_ID, VECTOR_ID),
            &registry,
            |ctx| {
                assert_eq!(ctx.isolation_key().principal, current.principal);
                Ok(42_u64)
            },
        );
        assert_eq!(ok, Ok(42));
    }

    #[test]
    fn rt16_same_tenant_candidate_is_admitted() {
        // Positive control: proves the tenant gate does not reject valid reads.
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let context = verify(&current, &authority(&current), &watermarks(&current)).unwrap();
        let candidate = candidate("m1", "v1", "memory:read", 20, Some(10), 1);

        assert_eq!(
            context.admit_candidates(std::slice::from_ref(&candidate)),
            Ok(vec![candidate])
        );
    }

    #[test]
    fn rt16_cross_tenant_search_read_denied() {
        // Authenticated principal alice@tenant-a must not retrieve a candidate
        // owned by tenant-b. Every non-tenant dimension matches, so only the
        // tenant binding can reject it.
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let indexes = watermarks(&current);
        let foreign = CandidateRecord {
            tenant_id: "tenant-b".to_owned(),
            ..candidate("m-foreign", "v-foreign", "memory:read", 20, Some(10), 1)
        };

        let context = verify(&current, &admitted, &indexes).unwrap();
        assert_eq!(
            context.admit_candidates(std::slice::from_ref(&foreign)),
            Err(VerifiedReadError::CandidateTenantMismatch),
            "RT16_CROSS_TENANT_SEARCH_READ_DENIED"
        );

        // The public search/read entry point must fail closed too, returning no
        // candidates at all rather than a partial or empty success.
        assert_eq!(
            verified_read_candidates(
                &current,
                &admitted,
                &indexes,
                (FTS5_ID, VECTOR_ID),
                &MockPartitionRegistry::standard(),
                std::slice::from_ref(&foreign),
            ),
            Err(VerifiedReadError::CandidateTenantMismatch),
            "RT16_CROSS_TENANT_SEARCH_READ_DENIED"
        );
    }

    #[test]
    fn rt16_candidate_missing_tenant_denied() {
        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let context = verify(&current, &authority(&current), &watermarks(&current)).unwrap();
        let no_tenant = CandidateRecord {
            tenant_id: String::new(),
            ..candidate("m1", "v1", "memory:read", 20, Some(10), 1)
        };

        assert_eq!(
            context.admit_candidates(std::slice::from_ref(&no_tenant)),
            Err(VerifiedReadError::CandidateMissingTenant),
            "RT16_CROSS_TENANT_SEARCH_READ_DENIED"
        );
    }

    #[test]
    fn rt16_cross_tenant_candidate_denial_has_no_side_effects() {
        use crate::{
            verified_suppression_pipeline, SuppressionAuthorityState, SuppressionCheckpoint,
            VerifiedSuppressionError,
        };

        let current = request(principal("alice", "tenant-a"), 1, 10, 20, 3);
        let admitted = authority(&current);
        let indexes = watermarks(&current);
        let foreign = CandidateRecord {
            tenant_id: "tenant-b".to_owned(),
            ..candidate("m-foreign", "v-foreign", "memory:read", 20, Some(10), 1)
        };
        let mut checkpoint = SuppressionCheckpoint::default();
        let original = checkpoint.clone();
        let final_authority = SuppressionAuthorityState::Current {
            active_fence_cursor: ForgetFenceCursor::new(10),
            fenced_memory_ids: Vec::new(),
            current_permission_epoch: PermissionEpoch::new(1),
        };

        let result = verified_suppression_pipeline(
            &current,
            &admitted,
            &indexes,
            (FTS5_ID, VECTOR_ID),
            &MockPartitionRegistry::standard(),
            std::slice::from_ref(&foreign),
            &mut checkpoint,
            &final_authority,
        );

        assert_eq!(
            result,
            Err(VerifiedSuppressionError::VerifiedRead(
                VerifiedReadError::CandidateTenantMismatch
            ))
        );
        // No write and no returned data: the checkpoint is untouched and the
        // pipeline produced no candidate vector.
        assert_eq!(checkpoint, original);
    }

    #[test]
    fn audited_conversion_rejects_mismatched_or_zero_index_generation() {
        let current = request(principal("alice", "tenant-a"), 7, 20, 100, 3);
        let admitted = authority(&current);
        for bad_gen in [0, 2, 4] {
            let raw = IndexWatermark {
                partition_id: FTS5_ID.to_owned(),
                partition_kind: IndexPartitionKind::Fts5,
                applied_through: CanonicalCommitCursor::new(100),
                applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
                permission_epoch: Some(PermissionEpoch::new(7)),
                applied_lifecycle_cursor: None,
                index_generation: bad_gen,
                schema_version: None,
                has_gap: false,
            };
            assert_eq!(
                convert_index_watermark_single_audited(
                    raw,
                    &admitted,
                    &MockPartitionRegistry::standard(),
                ),
                Err(WatermarkConvertError::IndexGenerationMismatch)
            );
        }
    }

    #[test]
    fn restore_fence_active_or_unknown_fails_closed() {
        let base = request(principal("alice", "tenant-a"), 1, 10, 20, 3);

        let mut fenced_stamp = stamp_for(&base);
        fenced_stamp.restore_fence_state = Some(RestoreFenceState::RestoreFenced);
        assert_eq!(
            authority_from_stamp(&base, fenced_stamp),
            Err(VerifiedReadError::RestoreFenceActive)
        );

        let mut unknown_stamp = stamp_for(&base);
        unknown_stamp.restore_fence_state = Some(RestoreFenceState::Unknown);
        assert_eq!(
            authority_from_stamp(&base, unknown_stamp),
            Err(VerifiedReadError::RestoreFenceUnknown)
        );

        let mut missing_stamp = stamp_for(&base);
        missing_stamp.restore_fence_state = None;
        assert_eq!(
            authority_from_stamp(&base, missing_stamp),
            Err(VerifiedReadError::MissingRestoreFenceState)
        );

        let fenced_req = base
            .clone()
            .with_restore_fence_state(RestoreFenceState::RestoreFenced);
        assert_eq!(
            verify(&fenced_req, &authority(&base), &watermarks(&base)),
            Err(VerifiedReadError::RestoreFenceActive)
        );
    }
}

#[path = "verified_read/authority_factory.rs"]
mod authority_factory;

pub use authority_factory::{
    AuthorityPortError, AuthorityPortResult, AuthorizationAuthority, AuthorizationSnapshot,
    CanonicalCommitAuthority, ForgetFenceAuthority, IdentityResolver, RestoreFenceAuthority,
    VerifiedIndexAuthority, VerifiedReadAuthorityFactory,
};
