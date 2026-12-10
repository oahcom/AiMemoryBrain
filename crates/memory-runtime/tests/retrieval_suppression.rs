use memory_runtime::*;

fn candidate(memory: &str, version: &str, scope: &str, epoch: u64) -> CandidateRecord {
    CandidateRecord {
        memory_id: memory.into(),
        version_id: version.into(),
        scope_id: scope.into(),
        tenant_id: "tenant-a".into(),
        canonical_cursor: CanonicalCommitCursor::new(10),
        forget_fence_cursor: None,
        permission_epoch: PermissionEpoch::new(epoch),
    }
}

fn filter() -> RetrievalScopeFilter {
    RetrievalScopeFilter {
        trusted_scopes: vec!["trusted".into()],
        principal_id: "principal-1".into(),
        required_cursor: CanonicalCommitCursor::new(5),
    }
}

fn watermark(gap: bool, cursor: u64) -> IndexWatermark {
    let mut watermark = IndexWatermark::new(
        "partition-1",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(cursor),
        0,
        gap,
    );
    watermark.applied_fence_cursor = Some(ForgetFenceCursor::new(cursor));
    watermark.permission_epoch = Some(PermissionEpoch::new(0));
    watermark
}

fn authority(fence: u64, fenced: &[&str], epoch: u64) -> SuppressionAuthorityState {
    SuppressionAuthorityState::Current {
        active_fence_cursor: ForgetFenceCursor::new(fence),
        fenced_memory_ids: fenced.iter().map(|s| (*s).into()).collect(),
        current_permission_epoch: PermissionEpoch::new(epoch),
    }
}

fn generated(records: &[CandidateRecord]) -> CandidateBatch {
    candidate_generation(&filter(), &watermark(false, 10), records).unwrap()
}

#[test]
fn happy_path_emits_authorized_unfenced_candidates() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let batch = generated(&[candidate("m1", "v1", "trusted", 2)]);
    let checked =
        apply_suppression_checkpoint(batch, &mut checkpoint, &authority(1, &[], 2)).unwrap();
    assert_eq!(
        emit_results(checked, &checkpoint, &authority(1, &[], 2))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn scope_predicate_drops_out_of_scope_candidates() {
    let batch = generated(&[
        candidate("m1", "v1", "trusted", 2),
        candidate("m2", "v1", "other", 2),
    ]);
    assert_eq!(batch.candidates().len(), 1);
    assert_eq!(batch.candidates()[0].memory_id, "m1");
}

#[test]
fn empty_principal_and_empty_scopes_fail_closed() {
    let mut f = filter();
    f.principal_id.clear();
    assert_eq!(
        candidate_generation(&f, &watermark(false, 10), &[]),
        Err(RuntimeSuppressionError::EmptyPrincipal)
    );
    f = filter();
    f.trusted_scopes.clear();
    assert_eq!(
        candidate_generation(&f, &watermark(false, 10), &[]),
        Err(RuntimeSuppressionError::EmptyTrustedScopes)
    );
}

#[test]
fn watermark_gap_fails_closed() {
    assert_eq!(
        candidate_generation(&filter(), &watermark(true, 10), &[]),
        Err(RuntimeSuppressionError::IndexGap)
    );
}

#[test]
fn watermark_with_unreported_fence_fails_closed_as_unknown_gap_state() {
    let unknown = IndexWatermark::new(
        "partition-1",
        IndexPartitionKind::Fts5,
        CanonicalCommitCursor::new(10),
        0,
        false,
    );
    assert_eq!(
        candidate_generation(&filter(), &unknown, &[]),
        Err(RuntimeSuppressionError::IndexGapUnknown)
    );
}

#[test]
fn watermark_lag_fails_closed() {
    assert_eq!(
        candidate_generation(&filter(), &watermark(false, 4), &[]),
        Err(RuntimeSuppressionError::IndexStale)
    );
}

#[test]
fn exact_pair_dedup_preserves_distinct_versions() {
    let batch = generated(&[
        candidate("m1", "v1", "trusted", 2),
        candidate("m1", "v1", "trusted", 2),
        candidate("m1", "v2", "trusted", 2),
    ]);
    assert_eq!(batch.candidates().len(), 2);
}

#[test]
fn unknown_checkpoint_authority_fails_closed() {
    let mut checkpoint = SuppressionCheckpoint::default();
    assert_eq!(
        apply_suppression_checkpoint(
            generated(&[candidate("m1", "v1", "trusted", 2)]),
            &mut checkpoint,
            &SuppressionAuthorityState::Unknown
        ),
        Err(RuntimeSuppressionError::AuthorityIndeterminate)
    );
}

#[test]
fn unknown_final_authority_fails_closed() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let checked =
        apply_suppression_checkpoint(generated(&[]), &mut checkpoint, &authority(1, &[], 2))
            .unwrap();
    assert_eq!(
        emit_results(checked, &checkpoint, &SuppressionAuthorityState::Unknown),
        Err(RuntimeSuppressionError::AuthorityIndeterminate)
    );
}

#[test]
fn fenced_memory_is_suppressed_and_recorded() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let checked = apply_suppression_checkpoint(
        generated(&[candidate("m1", "v1", "trusted", 2)]),
        &mut checkpoint,
        &authority(1, &["m1"], 2),
    )
    .unwrap();
    assert!(checked.candidates().is_empty());
    assert!(checkpoint.suppressed_memory_ids().contains("m1"));
}

#[test]
fn suppression_is_monotonic_when_fence_list_omits_memory() {
    let mut checkpoint = SuppressionCheckpoint::default();
    apply_suppression_checkpoint(
        generated(&[candidate("m1", "v1", "trusted", 2)]),
        &mut checkpoint,
        &authority(1, &["m1"], 2),
    )
    .unwrap();
    let checked = apply_suppression_checkpoint(
        generated(&[candidate("m1", "v2", "trusted", 2)]),
        &mut checkpoint,
        &authority(2, &[], 2),
    )
    .unwrap();
    assert!(checked.candidates().is_empty());
}

#[test]
fn suppression_is_idempotent() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let records = [candidate("m1", "v1", "trusted", 2)];
    let first = apply_suppression_checkpoint(
        generated(&records),
        &mut checkpoint,
        &authority(1, &["m1"], 2),
    )
    .unwrap();
    let saved = checkpoint.clone();
    let second = apply_suppression_checkpoint(
        generated(&records),
        &mut checkpoint,
        &authority(1, &["m1"], 2),
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(checkpoint, saved);
}

#[test]
fn stale_permission_epoch_is_suppressed() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let checked = apply_suppression_checkpoint(
        generated(&[candidate("m1", "v1", "trusted", 1)]),
        &mut checkpoint,
        &authority(1, &[], 2),
    )
    .unwrap();
    assert!(checked.candidates().is_empty());
    assert!(checkpoint.suppressed_memory_ids().contains("m1"));
}

#[test]
fn final_handoff_rechecks_advanced_fence_epoch_and_regression() {
    let mut checkpoint = SuppressionCheckpoint::default();
    let checked = apply_suppression_checkpoint(
        generated(&[
            candidate("m1", "v1", "trusted", 2),
            candidate("m2", "v1", "trusted", 2),
        ]),
        &mut checkpoint,
        &authority(1, &[], 2),
    )
    .unwrap();
    let output = emit_results(checked.clone(), &checkpoint, &authority(2, &["m1"], 3)).unwrap();
    assert!(output.is_empty());
    assert_eq!(
        emit_results(checked, &checkpoint, &authority(0, &[], 2)),
        Err(RuntimeSuppressionError::CursorRegression)
    );
}
