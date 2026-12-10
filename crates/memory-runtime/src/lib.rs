//! Runtime retrieval contracts with distinct, non-interchangeable cursors.
//!
//! ```compile_fail
//! use memory_runtime::{ForgetFenceCursor, PermissionEpoch};
//! let fence = ForgetFenceCursor::new(7);
//! let epoch = PermissionEpoch::new(7);
//! assert_eq!(fence, epoch);
//! ```

pub mod evidence;
#[cfg(any(test, feature = "test-fixtures"))]
pub use evidence::{issue_commit_for_test, issue_fence_for_test, issue_fence_for_test_state};
pub use evidence::{
    CommitEvidence, CommitEvidenceError, ForgetFenceEvidence, ForgetFenceEvidenceError,
};

pub mod forget_fence_activation;
pub use forget_fence_activation::{
    decide_activation, ActivationCandidate, ActivationDecision, FenceAuthorityState,
    ForgetFenceBinding, SchemaArtifactFacts,
};
pub mod lock_arbiter;
pub mod worker_isolation;
pub use memory_domain::{AggregateRevision, ForgetFenceGeneration, GenerationFormatError};

use std::collections::BTreeSet;

pub use memory_domain::{
    CanonicalCommitCursor, ForgetFenceCursor, LifecycleEventCursor, PermissionEpoch,
};

/// `IndexWatermark` and `IndexPartitionKind` are owned by `memory-storage`
/// and exposed through the L3 `memory-store` facade (V3:36).
pub use memory_store::{IndexPartitionKind, IndexWatermark};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetrievalScopeFilter {
    pub trusted_scopes: Vec<String>,
    pub principal_id: String,
    pub required_cursor: CanonicalCommitCursor,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateRecord {
    pub memory_id: String,
    pub version_id: String,
    pub scope_id: String,
    /// Authoritative tenant owning this candidate. Not the caller's tenant.
    pub tenant_id: String,
    pub canonical_cursor: CanonicalCommitCursor,
    pub forget_fence_cursor: Option<ForgetFenceCursor>,
    pub permission_epoch: PermissionEpoch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SuppressionAuthorityState {
    Current {
        active_fence_cursor: ForgetFenceCursor,
        fenced_memory_ids: Vec<String>,
        current_permission_epoch: PermissionEpoch,
    },
    Unknown,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SuppressionCheckpoint {
    suppressed_memory_ids: BTreeSet<String>,
    observed_fence_cursor: Option<ForgetFenceCursor>,
}

impl SuppressionCheckpoint {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn suppressed_memory_ids(&self) -> &BTreeSet<String> {
        &self.suppressed_memory_ids
    }

    pub fn observed_fence_cursor(&self) -> Option<ForgetFenceCursor> {
        self.observed_fence_cursor
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateBatch {
    candidates: Vec<CandidateRecord>,
}

impl CandidateBatch {
    pub fn candidates(&self) -> &[CandidateRecord] {
        &self.candidates
    }

    pub fn into_candidates(self) -> Vec<CandidateRecord> {
        self.candidates
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedBatch {
    candidates: Vec<CandidateRecord>,
}

impl CheckedBatch {
    pub fn candidates(&self) -> &[CandidateRecord] {
        &self.candidates
    }

    pub fn into_candidates(self) -> Vec<CandidateRecord> {
        self.candidates
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeSuppressionError {
    EmptyPrincipal,
    EmptyTrustedScopes,
    IndexGap,
    IndexGapUnknown,
    IndexStale,
    AuthorityIndeterminate,
    CursorRegression,
}

pub fn candidate_generation(
    filter: &RetrievalScopeFilter,
    watermark: &IndexWatermark,
    raw_candidates: &[CandidateRecord],
) -> Result<CandidateBatch, RuntimeSuppressionError> {
    if filter.principal_id.trim().is_empty() {
        return Err(RuntimeSuppressionError::EmptyPrincipal);
    }
    if filter.trusted_scopes.is_empty() {
        return Err(RuntimeSuppressionError::EmptyTrustedScopes);
    }
    match GapState::from_watermark(watermark) {
        GapState::KnownNoGap => {}
        GapState::KnownGap => return Err(RuntimeSuppressionError::IndexGap),
        GapState::Unknown => return Err(RuntimeSuppressionError::IndexGapUnknown),
    }
    if watermark
        .applied_through
        .cmp_same_partition(filter.required_cursor)
        .is_lt()
    {
        return Err(RuntimeSuppressionError::IndexStale);
    }

    let scopes: BTreeSet<&str> = filter.trusted_scopes.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    let candidates = raw_candidates
        .iter()
        .filter(|candidate| scopes.contains(candidate.scope_id.as_str()))
        .filter(|candidate| {
            seen.insert((candidate.memory_id.as_str(), candidate.version_id.as_str()))
        })
        .cloned()
        .collect();

    Ok(CandidateBatch { candidates })
}

pub fn apply_suppression_checkpoint(
    batch: CandidateBatch,
    checkpoint: &mut SuppressionCheckpoint,
    authority: &SuppressionAuthorityState,
) -> Result<CheckedBatch, RuntimeSuppressionError> {
    let SuppressionAuthorityState::Current {
        active_fence_cursor,
        fenced_memory_ids,
        current_permission_epoch,
    } = authority
    else {
        return Err(RuntimeSuppressionError::AuthorityIndeterminate);
    };

    if checkpoint
        .observed_fence_cursor
        .is_some_and(|observed| *active_fence_cursor < observed)
    {
        return Err(RuntimeSuppressionError::CursorRegression);
    }

    checkpoint.observed_fence_cursor = Some(*active_fence_cursor);
    let fenced: BTreeSet<&str> = fenced_memory_ids.iter().map(String::as_str).collect();

    let candidates = batch
        .candidates
        .into_iter()
        .filter(|candidate| {
            let suppressed = fenced.contains(candidate.memory_id.as_str())
                || checkpoint
                    .suppressed_memory_ids
                    .contains(&candidate.memory_id)
                || candidate.permission_epoch != *current_permission_epoch;
            if suppressed {
                checkpoint
                    .suppressed_memory_ids
                    .insert(candidate.memory_id.clone());
            }
            !suppressed
        })
        .collect();

    Ok(CheckedBatch { candidates })
}

pub fn emit_results(
    checked: CheckedBatch,
    checkpoint: &SuppressionCheckpoint,
    final_authority: &SuppressionAuthorityState,
) -> Result<Vec<CandidateRecord>, RuntimeSuppressionError> {
    let SuppressionAuthorityState::Current {
        active_fence_cursor,
        fenced_memory_ids,
        current_permission_epoch,
    } = final_authority
    else {
        return Err(RuntimeSuppressionError::AuthorityIndeterminate);
    };

    if checkpoint
        .observed_fence_cursor
        .is_some_and(|observed| *active_fence_cursor < observed)
    {
        return Err(RuntimeSuppressionError::CursorRegression);
    }

    let fenced: BTreeSet<&str> = fenced_memory_ids.iter().map(String::as_str).collect();

    Ok(checked
        .candidates
        .into_iter()
        .filter(|candidate| {
            !checkpoint
                .suppressed_memory_ids
                .contains(&candidate.memory_id)
                && !fenced.contains(candidate.memory_id.as_str())
                && candidate.permission_epoch == *current_permission_epoch
        })
        .collect())
}

pub mod verified_read;
pub use verified_read::*;

pub mod evidence_verify;
pub use evidence_verify::*;

pub mod activation_policy;
pub mod index_healing;
pub use index_healing::*;

/// Errors returned by the verified suppression pipeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedSuppressionError {
    VerifiedRead(VerifiedReadError),
    Suppression(RuntimeSuppressionError),
}

/// The recommended end-to-end controlled suppression pipeline.
#[allow(clippy::too_many_arguments)]
pub fn verified_suppression_pipeline(
    request: &VerifiedReadRequest,
    authority: &VerifiedReadAuthority,
    watermarks: &[DerivedIndexWatermark],
    expected_partitions: (&str, &str),
    registry: &dyn TrustedPartitionRegistry,
    candidates: &[CandidateRecord],
    checkpoint: &mut SuppressionCheckpoint,
    final_authority: &SuppressionAuthorityState,
) -> Result<Vec<CandidateRecord>, VerifiedSuppressionError> {
    let context = VerifiedReadContext::verify_with_partitions(
        request,
        authority,
        watermarks,
        expected_partitions,
        registry,
    )
    .map_err(VerifiedSuppressionError::VerifiedRead)?;

    let admitted = context
        .admit_candidates(candidates)
        .map_err(VerifiedSuppressionError::VerifiedRead)?;

    let checked = apply_suppression_checkpoint(
        CandidateBatch {
            candidates: admitted,
        },
        checkpoint,
        final_authority,
    )
    .map_err(VerifiedSuppressionError::Suppression)?;

    emit_results(checked, checkpoint, final_authority)
        .map_err(VerifiedSuppressionError::Suppression)
}

#[cfg(test)]
mod verified_suppression_pipeline_tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const FTS5_ID: &str = "fts5-primary";
    const VECTOR_ID: &str = "vector-primary";

    struct TestPartitionRegistry {
        partitions: BTreeMap<String, IndexPartitionKind>,
    }

    impl TestPartitionRegistry {
        fn new() -> Self {
            Self {
                partitions: BTreeMap::from([
                    (FTS5_ID.to_owned(), IndexPartitionKind::Fts5),
                    (VECTOR_ID.to_owned(), IndexPartitionKind::Vector),
                ]),
            }
        }
    }

    impl TrustedPartitionRegistry for TestPartitionRegistry {
        fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind> {
            self.partitions.get(partition_id).copied()
        }
    }

    fn request() -> VerifiedReadRequest {
        VerifiedReadRequest::new(
            ResolvedPrincipal::new("alice", "tenant-a").unwrap(),
            BTreeSet::from(["memory:read".to_owned()]),
            PermissionEpoch::new(7),
            ForgetFenceCursor::new(20),
            CanonicalCommitCursor::new(100),
            VerifiedIndexGeneration(3),
        )
    }

    fn watermarks() -> Vec<DerivedIndexWatermark> {
        let request = request();
        let authority = crate::verified_read::test_authority_for(&request);
        let raw = [
            IndexWatermark {
                partition_id: FTS5_ID.to_owned(),
                partition_kind: IndexPartitionKind::Fts5,
                applied_through: CanonicalCommitCursor::new(100),
                applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
                permission_epoch: Some(PermissionEpoch::new(7)),
                applied_lifecycle_cursor: None,
                index_generation: 3,
                schema_version: None,
                has_gap: false,
            },
            IndexWatermark {
                partition_id: VECTOR_ID.to_owned(),
                partition_kind: IndexPartitionKind::Vector,
                applied_through: CanonicalCommitCursor::new(100),
                applied_fence_cursor: Some(ForgetFenceCursor::new(20)),
                permission_epoch: Some(PermissionEpoch::new(7)),
                applied_lifecycle_cursor: None,
                index_generation: 3,
                schema_version: None,
                has_gap: false,
            },
        ];

        convert_persisted_watermarks(&raw, &authority, &TestPartitionRegistry::new())
            .expect("trusted fixture watermarks convert")
    }

    fn candidate(memory_id: &str, cursor: u64) -> CandidateRecord {
        CandidateRecord {
            memory_id: memory_id.to_owned(),
            version_id: format!("{memory_id}-v1"),
            scope_id: "memory:read".to_owned(),
            tenant_id: "tenant-a".to_owned(),
            canonical_cursor: CanonicalCommitCursor::new(cursor),
            forget_fence_cursor: Some(ForgetFenceCursor::new(20)),
            permission_epoch: PermissionEpoch::new(7),
        }
    }

    fn final_authority() -> SuppressionAuthorityState {
        SuppressionAuthorityState::Current {
            active_fence_cursor: ForgetFenceCursor::new(20),
            fenced_memory_ids: vec!["memory-deleted".to_owned()],
            current_permission_epoch: PermissionEpoch::new(7),
        }
    }

    #[test]
    fn verified_pipeline_admits_then_suppresses_and_emits() {
        let request = request();
        let authority = crate::verified_read::test_authority_for(&request);
        let registry = TestPartitionRegistry::new();
        let candidates = vec![
            candidate("memory-live", 99),
            candidate("memory-deleted", 99),
        ];
        let mut checkpoint = SuppressionCheckpoint::default();

        let result = verified_suppression_pipeline(
            &request,
            &authority,
            &watermarks(),
            (FTS5_ID, VECTOR_ID),
            &registry,
            &candidates,
            &mut checkpoint,
            &final_authority(),
        )
        .unwrap();

        assert_eq!(result, vec![candidate("memory-live", 99)]);
        assert!(checkpoint
            .suppressed_memory_ids()
            .contains("memory-deleted"));
        assert_eq!(
            checkpoint.observed_fence_cursor(),
            Some(ForgetFenceCursor::new(20))
        );
    }

    #[test]
    fn verified_pipeline_rejects_unregistered_partition_before_checkpoint_mutation() {
        let request = request();
        let authority = crate::verified_read::test_authority_for(&request);
        let registry = TestPartitionRegistry::new();
        let mut checkpoint = SuppressionCheckpoint::default();
        let original = checkpoint.clone();

        let result = verified_suppression_pipeline(
            &request,
            &authority,
            &watermarks(),
            ("unregistered-fts", VECTOR_ID),
            &registry,
            &[candidate("memory-live", 99)],
            &mut checkpoint,
            &final_authority(),
        );

        assert_eq!(
            result,
            Err(VerifiedSuppressionError::VerifiedRead(
                VerifiedReadError::UnregisteredPartition
            ))
        );
        assert_eq!(checkpoint, original);
    }

    #[test]
    fn verified_pipeline_rejects_out_of_snapshot_candidate_before_checkpoint_mutation() {
        let request = request();
        let authority = crate::verified_read::test_authority_for(&request);
        let registry = TestPartitionRegistry::new();
        let mut checkpoint = SuppressionCheckpoint::default();
        let original = checkpoint.clone();

        let result = verified_suppression_pipeline(
            &request,
            &authority,
            &watermarks(),
            (FTS5_ID, VECTOR_ID),
            &registry,
            &[candidate("memory-future", 101)],
            &mut checkpoint,
            &final_authority(),
        );

        assert_eq!(
            result,
            Err(VerifiedSuppressionError::VerifiedRead(
                VerifiedReadError::CandidateBeyondCommitCursor
            ))
        );
        assert_eq!(checkpoint, original);
    }

    #[test]
    fn candidate_generation_rejects_known_gap() {
        let filter = RetrievalScopeFilter {
            trusted_scopes: vec!["memory:read".to_owned()],
            principal_id: "alice".to_owned(),
            required_cursor: CanonicalCommitCursor::new(10),
        };
        let watermark = IndexWatermark {
            partition_id: "legacy-index".to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(10),
            applied_fence_cursor: Some(ForgetFenceCursor::new(10)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 1,
            schema_version: None,
            has_gap: true,
        };

        assert_eq!(
            candidate_generation(&filter, &watermark, &[]),
            Err(RuntimeSuppressionError::IndexGap)
        );
    }

    #[test]
    fn candidate_generation_rejects_unknown_gap() {
        let filter = RetrievalScopeFilter {
            trusted_scopes: vec!["memory:read".to_owned()],
            principal_id: "alice".to_owned(),
            required_cursor: CanonicalCommitCursor::new(10),
        };
        let watermark = IndexWatermark::new(
            "legacy-index",
            IndexPartitionKind::Fts5,
            CanonicalCommitCursor::new(10),
            1,
            false,
        );

        assert_eq!(
            candidate_generation(&filter, &watermark, &[]),
            Err(RuntimeSuppressionError::IndexGapUnknown)
        );
    }

    #[test]
    fn candidate_generation_allows_independent_fence_and_commit_cursors() {
        let filter = RetrievalScopeFilter {
            trusted_scopes: vec!["memory:read".to_owned()],
            principal_id: "alice".to_owned(),
            required_cursor: CanonicalCommitCursor::new(10),
        };
        let watermark = IndexWatermark {
            partition_id: "legacy-index".to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(10),
            applied_fence_cursor: Some(ForgetFenceCursor::new(11)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 1,
            schema_version: None,
            has_gap: false,
        };

        assert!(candidate_generation(&filter, &watermark, &[]).is_ok());
    }

    #[test]
    fn legacy_suppression_primitives_remain_callable() {
        let filter = RetrievalScopeFilter {
            trusted_scopes: vec!["memory:read".to_owned()],
            principal_id: "alice".to_owned(),
            required_cursor: CanonicalCommitCursor::new(10),
        };
        let watermark = IndexWatermark {
            partition_id: "legacy-index".to_owned(),
            partition_kind: IndexPartitionKind::Fts5,
            applied_through: CanonicalCommitCursor::new(10),
            applied_fence_cursor: Some(ForgetFenceCursor::new(10)),
            permission_epoch: None,
            applied_lifecycle_cursor: None,
            index_generation: 0,
            schema_version: None,
            has_gap: false,
        };
        let raw = vec![candidate("memory-live", 10)];

        let batch = candidate_generation(&filter, &watermark, &raw).unwrap();
        let mut checkpoint = SuppressionCheckpoint::default();
        let checked =
            apply_suppression_checkpoint(batch, &mut checkpoint, &final_authority()).unwrap();
        let emitted = emit_results(checked, &checkpoint, &final_authority()).unwrap();

        assert_eq!(emitted, raw);
    }
}
