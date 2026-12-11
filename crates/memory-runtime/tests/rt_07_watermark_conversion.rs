//! RT-07: persisted watermarks are converted only through verified authority.

use memory_runtime::{
    convert_persisted_watermarks, AuthorityPortResult, AuthorizationAuthority,
    AuthorizationSnapshot, CanonicalCommitAuthority, CanonicalCommitCursor, ForgetFenceAuthority,
    ForgetFenceCursor, GapState, IdentityResolver, IndexPartitionKind, IndexWatermark,
    PermissionEpoch, ResolvedPrincipal, RestoreFenceAuthority, RestoreFenceState,
    TrustedPartitionRegistry, VerifiedIndexAuthority, VerifiedIndexGeneration,
    VerifiedReadAuthority, VerifiedReadAuthorityFactory, VerifiedReadContext, VerifiedReadError,
    VerifiedReadRequest, WatermarkConvertError,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const CONVERSION: &str = "pub(crate) fn convert_index_watermark_single_audited(";

struct AuthorityPorts;

impl IdentityResolver for AuthorityPorts {
    fn resolve(&self, presented: &ResolvedPrincipal) -> AuthorityPortResult<ResolvedPrincipal> {
        Ok(presented.clone())
    }
}

impl AuthorizationAuthority for AuthorityPorts {
    fn authorization_for(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<AuthorizationSnapshot> {
        Ok(AuthorizationSnapshot {
            scopes: BTreeSet::from(["memory:read".to_owned()]),
            permission_epoch: PermissionEpoch::new(7),
        })
    }
}

impl ForgetFenceAuthority for AuthorityPorts {
    fn current_fence(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<ForgetFenceCursor> {
        Ok(ForgetFenceCursor::new(40))
    }
}

impl CanonicalCommitAuthority for AuthorityPorts {
    fn current_commit(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<CanonicalCommitCursor> {
        Ok(CanonicalCommitCursor::new(120))
    }
}

impl VerifiedIndexAuthority for AuthorityPorts {
    fn verified_generation(
        &self,
        _principal: &ResolvedPrincipal,
        _permission_epoch: PermissionEpoch,
        _fence_cursor: ForgetFenceCursor,
        _commit_cursor: CanonicalCommitCursor,
    ) -> AuthorityPortResult<VerifiedIndexGeneration> {
        Ok(VerifiedIndexGeneration(9))
    }
}

impl RestoreFenceAuthority for AuthorityPorts {
    fn restore_fence_state(
        &self,
        _principal: &ResolvedPrincipal,
    ) -> AuthorityPortResult<RestoreFenceState> {
        Ok(RestoreFenceState::Clear)
    }
}

struct Registry;

impl TrustedPartitionRegistry for Registry {
    fn kind_for(&self, partition_id: &str) -> Option<IndexPartitionKind> {
        match partition_id {
            "fts5-primary" => Some(IndexPartitionKind::Fts5),
            "vector-primary" => Some(IndexPartitionKind::Vector),
            _ => None,
        }
    }
}

fn request() -> VerifiedReadRequest {
    VerifiedReadRequest::new(
        ResolvedPrincipal::new("alice", "tenant-a").expect("valid principal"),
        BTreeSet::from(["memory:read".to_owned()]),
        PermissionEpoch::new(7),
        ForgetFenceCursor::new(40),
        CanonicalCommitCursor::new(120),
        VerifiedIndexGeneration(9),
    )
}

fn authority() -> VerifiedReadAuthority {
    VerifiedReadAuthorityFactory::new(
        &AuthorityPorts,
        &AuthorityPorts,
        &AuthorityPorts,
        &AuthorityPorts,
        &AuthorityPorts,
        &AuthorityPorts,
    )
    .build(&request())
    .expect("all authority ports provide a complete snapshot")
}

fn raw(applied: u64, fence: Option<u64>, gap: bool, generation: u64) -> IndexWatermark {
    IndexWatermark {
        partition_id: "fts5-primary".to_owned(),
        partition_kind: IndexPartitionKind::Fts5,
        applied_through: CanonicalCommitCursor::new(applied),
        applied_fence_cursor: fence.map(ForgetFenceCursor::new),
        permission_epoch: Some(PermissionEpoch::new(7)),
        applied_lifecycle_cursor: None,
        index_generation: generation,
        schema_version: None,
        has_gap: gap,
    }
}

fn convert(
    source: &[IndexWatermark],
) -> Result<Vec<memory_runtime::DerivedIndexWatermark>, WatermarkConvertError> {
    convert_persisted_watermarks(source, &authority(), &Registry)
}

fn raw_partition(
    partition_id: &str,
    partition_kind: IndexPartitionKind,
    applied: u64,
    fence: Option<u64>,
    epoch: Option<u64>,
    gap: bool,
) -> IndexWatermark {
    IndexWatermark {
        partition_id: partition_id.to_owned(),
        partition_kind,
        applied_through: CanonicalCommitCursor::new(applied),
        applied_fence_cursor: fence.map(ForgetFenceCursor::new),
        permission_epoch: epoch.map(PermissionEpoch::new),
        applied_lifecycle_cursor: None,
        index_generation: 9,
        schema_version: None,
        has_gap: gap,
    }
}

fn convert_pair(
    fts: IndexWatermark,
    vector: IndexWatermark,
) -> Vec<memory_runtime::DerivedIndexWatermark> {
    convert_persisted_watermarks(&[fts, vector], &authority(), &Registry)
        .expect("both registered partitions must convert")
}

#[test]
fn conversion_is_deterministic_and_uses_authoritative_metadata() {
    let source = [raw(120, Some(40), false, 9)];
    let first = convert(&source).unwrap();
    let second = convert(&source).unwrap();

    assert_eq!(first, second);
    assert_eq!(first[0].partition_id(), "fts5-primary");
    assert_eq!(first[0].applied_through(), CanonicalCommitCursor::new(120));
    assert_eq!(
        first[0].applied_fence_cursor(),
        Some(ForgetFenceCursor::new(40))
    );
    assert_eq!(first[0].permission_epoch(), Some(PermissionEpoch::new(7)));
    assert_eq!(
        first[0].verified_generation(),
        Some(VerifiedIndexGeneration(9))
    );
    assert_eq!(first[0].gap_state(), memory_runtime::GapState::KnownNoGap);
}

#[test]
fn a_reported_gap_is_preserved_and_has_no_verified_generation() {
    let converted = convert(&[raw(120, Some(40), true, 9)]).unwrap();

    assert_eq!(converted[0].gap_state(), memory_runtime::GapState::KnownGap);
    assert_eq!(converted[0].verified_generation(), None);
}

#[test]
fn an_unreported_fence_leaves_gap_and_generation_unknown() {
    let converted = convert(&[raw(120, None, false, 9)]).unwrap();

    assert_eq!(converted[0].applied_fence_cursor(), None);
    assert_eq!(converted[0].gap_state(), memory_runtime::GapState::Unknown);
    assert_eq!(converted[0].verified_generation(), None);
}

#[test]
fn independent_commit_and_fence_cursors_preserve_persisted_commit_cursor() {
    let converted = convert(&[raw(10, Some(40), false, 9)]).unwrap();

    assert_eq!(
        converted[0].applied_through(),
        CanonicalCommitCursor::new(10)
    );
    assert_eq!(
        converted[0].gap_state(),
        memory_runtime::GapState::KnownNoGap
    );
    assert_eq!(
        converted[0].verified_generation(),
        Some(VerifiedIndexGeneration(9))
    );
}

#[test]
fn persisted_commit_ahead_of_verified_commit_is_rejected() {
    assert_eq!(
        convert(&[raw(121, Some(40), false, 9)]),
        Err(WatermarkConvertError::WatermarkAheadOfVerifiedCommit)
    );
}

#[test]
fn unregistered_partition_is_rejected() {
    let mut source = raw(120, Some(40), false, 9);
    source.partition_id = "unregistered".to_owned();

    assert_eq!(
        convert(&[source]),
        Err(WatermarkConvertError::UnregisteredPartition)
    );
}

#[test]
fn duplicate_partition_ids_are_rejected_as_a_batch() {
    let source = [raw(120, Some(40), false, 9), raw(120, Some(40), false, 9)];

    assert_eq!(
        convert(&source),
        Err(WatermarkConvertError::DuplicatePartition)
    );
}

#[test]
fn exactly_one_audited_conversion_exists_in_the_workspace() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut hits: Vec<PathBuf> = Vec::new();
    let mut stack = vec![crates];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read crate directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("read source file");
                hits.extend(
                    text.lines()
                        .filter(|line| line.trim_start().starts_with(CONVERSION))
                        .map(|_| path.clone()),
                );
            }
        }
    }

    hits.sort();
    hits.dedup();

    let expected =
        std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/verified_read.rs"))
            .expect("canonical conversion path");
    let observed: Vec<PathBuf> = hits
        .iter()
        .map(|path| std::fs::canonicalize(path).expect("canonical hit path"))
        .collect();

    assert_eq!(observed, vec![expected]);
}

#[test]
fn rt07_watermark_conversion_preserves_gaps() {
    let verified_authority = authority();
    let verified_request = request();

    // ---------------------------------------------------------------
    // 1. KnownGap is preserved, never converted into KnownNoGap.
    // ---------------------------------------------------------------
    let gap_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(7),
            true,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            true,
        ),
    );

    assert_eq!(gap_pair[0].gap_state(), GapState::KnownGap);
    assert_eq!(gap_pair[1].gap_state(), GapState::KnownGap);
    assert_eq!(gap_pair[0].verified_generation(), None);
    assert_eq!(gap_pair[1].verified_generation(), None);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &gap_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::IndexGap)
    );

    // ---------------------------------------------------------------
    // 2. Unknown fence state remains Unknown.
    // ---------------------------------------------------------------
    let unknown_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            None,
            Some(7),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            None,
            Some(7),
            false,
        ),
    );

    assert_eq!(unknown_pair[0].gap_state(), GapState::Unknown);
    assert_eq!(unknown_pair[1].gap_state(), GapState::Unknown);
    assert_eq!(unknown_pair[0].applied_fence_cursor(), None);
    assert_eq!(unknown_pair[1].applied_fence_cursor(), None);
    assert_eq!(unknown_pair[0].verified_generation(), None);
    assert_eq!(unknown_pair[1].verified_generation(), None);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &unknown_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::PartitionGapStateUnknown)
    );

    // ---------------------------------------------------------------
    // 3. Stale permission epoch is not promoted to epoch 7.
    // ---------------------------------------------------------------
    let stale_epoch_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(6),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(6),
            false,
        ),
    );

    assert_eq!(stale_epoch_pair[0].permission_epoch(), None);
    assert_eq!(stale_epoch_pair[1].permission_epoch(), None);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &stale_epoch_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::PartitionPermissionEpochMismatch)
    );

    // ---------------------------------------------------------------
    // 4. Stale commit cursor remains at 90, not promoted to 120.
    // ---------------------------------------------------------------
    let stale_commit_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            90,
            Some(40),
            Some(7),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            90,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert_eq!(
        stale_commit_pair[0].applied_through(),
        CanonicalCommitCursor::new(90)
    );
    assert_eq!(
        stale_commit_pair[1].applied_through(),
        CanonicalCommitCursor::new(90)
    );

    assert_eq!(stale_commit_pair[0].gap_state(), GapState::KnownNoGap);
    assert_eq!(stale_commit_pair[1].gap_state(), GapState::KnownNoGap);

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &stale_commit_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::PartitionCommitBehind)
    );

    // ---------------------------------------------------------------
    // 5. Positive control: a fully current, balanced pair succeeds.
    // ---------------------------------------------------------------
    let valid_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(7),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert!(VerifiedReadContext::verify_with_partitions(
        &verified_request,
        &verified_authority,
        &valid_pair,
        ("fts5-primary", "vector-primary"),
        &Registry,
    )
    .is_ok());

    // ---------------------------------------------------------------
    // 5a. A known gap in either partition rejects the complete pair.
    // ---------------------------------------------------------------
    let gap_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(7),
            true,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert_eq!(
        gap_pair[0].verified_generation(),
        None,
        "a known-gap partition must not carry a verified generation"
    );
    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &gap_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::IndexGap)
    );

    // ---------------------------------------------------------------
    // 5b. Unknown gap state in either partition rejects the pair.
    // ---------------------------------------------------------------
    let unknown_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            None,
            Some(7),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &unknown_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::PartitionGapStateUnknown)
    );

    // ---------------------------------------------------------------
    // 5c. A stale permission epoch in either partition rejects the pair.
    // ---------------------------------------------------------------
    let stale_epoch_pair = convert_pair(
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(6),
            false,
        ),
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &stale_epoch_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::PartitionPermissionEpochMismatch)
    );

    // ---------------------------------------------------------------
    // 5d. Reversing the valid partition order remains valid.
    // ---------------------------------------------------------------
    let reversed_valid_pair = convert_pair(
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            false,
        ),
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &reversed_valid_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        )
        .is_ok(),
        "valid partition pairs must not depend on input order"
    );

    // ---------------------------------------------------------------
    // 5e. Reversing the order does not hide a partition gap.
    // ---------------------------------------------------------------
    let reversed_gap_pair = convert_pair(
        raw_partition(
            "vector-primary",
            IndexPartitionKind::Vector,
            120,
            Some(40),
            Some(7),
            true,
        ),
        raw_partition(
            "fts5-primary",
            IndexPartitionKind::Fts5,
            120,
            Some(40),
            Some(7),
            false,
        ),
    );

    assert_eq!(
        VerifiedReadContext::verify_with_partitions(
            &verified_request,
            &verified_authority,
            &reversed_gap_pair,
            ("fts5-primary", "vector-primary"),
            &Registry,
        ),
        Err(VerifiedReadError::IndexGap)
    );

    // ---------------------------------------------------------------
    // 5f. Duplicate partition IDs are rejected during batch conversion.
    // ---------------------------------------------------------------
    let duplicate_partition = raw_partition(
        "fts5-primary",
        IndexPartitionKind::Fts5,
        120,
        Some(40),
        Some(7),
        false,
    );

    assert_eq!(
        convert_persisted_watermarks(
            &[duplicate_partition.clone(), duplicate_partition],
            &verified_authority,
            &Registry,
        ),
        Err(WatermarkConvertError::DuplicatePartition)
    );

    // ---------------------------------------------------------------
    // 6. The only production conversion remains auditable.
    // ---------------------------------------------------------------
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut hits: Vec<PathBuf> = Vec::new();
    let mut stack = vec![crates];

    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read crate directory") {
            let path = entry.expect("directory entry").path();

            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let source = std::fs::read_to_string(&path).expect("read Rust source");

                if source
                    .lines()
                    .any(|line| line.trim_start().starts_with(CONVERSION))
                {
                    hits.push(path);
                }
            }
        }
    }

    hits.sort();
    hits.dedup();

    let expected =
        std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/verified_read.rs"))
            .expect("canonical conversion path");

    let observed: Vec<PathBuf> = hits
        .iter()
        .map(|path| std::fs::canonicalize(path).expect("canonical hit"))
        .collect();

    assert_eq!(observed, vec![expected]);

    println!("RT07_WATERMARK_CONVERSION_PRESERVES_GAPS");
}
