use memory_runtime::{
    apply_suppression_checkpoint, candidate_generation, CandidateRecord, CanonicalCommitCursor,
    ForgetFenceCursor, IndexPartitionKind, IndexWatermark, PermissionEpoch, ResolvedPrincipal,
    RetrievalScopeFilter, RuntimeSuppressionError, SuppressionAuthorityState,
    SuppressionCheckpoint,
};

fn candidate(scope_id: &str, cursor: u64) -> CandidateRecord {
    CandidateRecord {
        memory_id: "memory-1".to_owned(),
        version_id: "version-1".to_owned(),
        scope_id: scope_id.to_owned(),
        tenant_id: "tenant-a".to_owned(),
        canonical_cursor: CanonicalCommitCursor::new(cursor),
        forget_fence_cursor: Some(ForgetFenceCursor::new(7)),
        permission_epoch: PermissionEpoch::new(2),
    }
}

#[test]
fn public_principal_constructor_rejects_empty_identity_components() {
    assert_eq!(
        ResolvedPrincipal::new("", "tenant-a"),
        Err(memory_runtime::VerifiedReadError::InvalidPrincipal)
    );
    assert_eq!(
        ResolvedPrincipal::new("alice", " "),
        Err(memory_runtime::VerifiedReadError::InvalidTenant)
    );
    assert!(ResolvedPrincipal::new("alice", "tenant-a").is_ok());
}

#[test]
fn public_candidate_generation_filters_untrusted_scopes_and_requires_fresh_index() {
    let filter = RetrievalScopeFilter {
        trusted_scopes: vec!["memory:read".to_owned()],
        principal_id: "alice".to_owned(),
        required_cursor: CanonicalCommitCursor::new(10),
    };
    let mut watermark = IndexWatermark::new(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        0,
        false,
    );
    watermark.applied_fence_cursor = Some(ForgetFenceCursor::new(10));
    watermark.permission_epoch = Some(PermissionEpoch::new(2));
    let candidates = vec![
        candidate("memory:read", 10),
        candidate("memory:private", 10),
    ];

    let generated = candidate_generation(&filter, &watermark, &candidates)
        .expect("fresh index and valid filter");
    assert_eq!(generated.candidates().len(), 1);
    assert_eq!(generated.candidates()[0].scope_id, "memory:read");

    let stale = IndexWatermark {
        applied_through: CanonicalCommitCursor::new(9),
        // Keep the fence cursor aligned and the producer's no-gap claim
        // explicit: this fixture is stale, not gap-unknown.
        applied_fence_cursor: Some(ForgetFenceCursor::new(9)),
        has_gap: false,
        ..watermark
    };
    assert_eq!(
        candidate_generation(&filter, &stale, &candidates),
        Err(RuntimeSuppressionError::IndexStale)
    );
}

#[test]
fn public_candidate_generation_fails_closed_on_index_gap() {
    let filter = RetrievalScopeFilter {
        trusted_scopes: vec!["memory:read".to_owned()],
        principal_id: "alice".to_owned(),
        required_cursor: CanonicalCommitCursor::new(10),
    };
    let mut watermark = IndexWatermark::new(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        0,
        true,
    );
    watermark.applied_fence_cursor = Some(ForgetFenceCursor::new(10));
    watermark.permission_epoch = Some(PermissionEpoch::new(2));

    assert_eq!(
        candidate_generation(&filter, &watermark, &[candidate("memory:read", 10)]),
        Err(RuntimeSuppressionError::IndexGap)
    );
}

#[test]
fn public_candidate_generation_reports_unknown_gap_state_when_fence_is_missing() {
    let filter = RetrievalScopeFilter {
        trusted_scopes: vec!["memory:read".to_owned()],
        principal_id: "alice".to_owned(),
        required_cursor: CanonicalCommitCursor::new(10),
    };
    let unknown = IndexWatermark::new(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        0,
        false,
    );

    assert_eq!(
        candidate_generation(&filter, &unknown, &[candidate("memory:read", 10)]),
        Err(RuntimeSuppressionError::IndexGapUnknown)
    );
}

#[test]
fn public_suppression_api_fails_closed_when_authority_is_unknown() {
    let filter = RetrievalScopeFilter {
        trusted_scopes: vec!["memory:read".to_owned()],
        principal_id: "alice".to_owned(),
        required_cursor: CanonicalCommitCursor::new(10),
    };
    let mut watermark = IndexWatermark::new(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        1,
        false,
    );
    watermark.applied_fence_cursor = Some(ForgetFenceCursor::new(10));
    let mut checkpoint = SuppressionCheckpoint::default();
    let batch = candidate_generation(&filter, &watermark, &[candidate("memory:read", 10)]).unwrap();

    assert_eq!(
        apply_suppression_checkpoint(batch, &mut checkpoint, &SuppressionAuthorityState::Unknown,),
        Err(RuntimeSuppressionError::AuthorityIndeterminate)
    );
    assert_eq!(checkpoint, SuppressionCheckpoint::default());
}

#[test]
fn public_suppression_api_rejects_fence_cursor_regression() {
    let filter = RetrievalScopeFilter {
        trusted_scopes: vec!["memory:read".to_owned()],
        principal_id: "alice".to_owned(),
        required_cursor: CanonicalCommitCursor::new(10),
    };
    let mut watermark = IndexWatermark::new(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        1,
        false,
    );
    watermark.applied_fence_cursor = Some(ForgetFenceCursor::new(10));
    let mut checkpoint = SuppressionCheckpoint::default();
    let initial_authority = SuppressionAuthorityState::Current {
        active_fence_cursor: ForgetFenceCursor::new(8),
        fenced_memory_ids: Vec::new(),
        current_permission_epoch: PermissionEpoch::new(2),
    };
    let initial_batch =
        candidate_generation(&filter, &watermark, &[candidate("memory:read", 10)]).unwrap();
    apply_suppression_checkpoint(initial_batch, &mut checkpoint, &initial_authority).unwrap();

    let batch = candidate_generation(&filter, &watermark, &[candidate("memory:read", 10)]).unwrap();
    let authority = SuppressionAuthorityState::Current {
        active_fence_cursor: ForgetFenceCursor::new(7),
        fenced_memory_ids: Vec::new(),
        current_permission_epoch: PermissionEpoch::new(2),
    };

    assert_eq!(
        apply_suppression_checkpoint(batch, &mut checkpoint, &authority),
        Err(RuntimeSuppressionError::CursorRegression)
    );
    assert_eq!(
        checkpoint.observed_fence_cursor(),
        Some(ForgetFenceCursor::new(8))
    );
}
