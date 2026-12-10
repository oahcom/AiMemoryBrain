use memory_compiler::pipeline::{
    deduplicate, invalidate_superseded, run_minimal_pipeline, trim_to_budget, CompilableCandidate,
    PipelineError,
};
use memory_context::{ContextBudget, ContextCandidate, ContextTier};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};

#[derive(Clone, Copy)]
struct CandidateOptions {
    priority: i32,
    tier: ContextTier,
}

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("opaque ID must be valid")
}

fn candidate(
    entry_id: &str,
    identity: &str,
    revision: u64,
    hash: &str,
    content: &str,
    options: CandidateOptions,
    required: bool,
) -> CompilableCandidate {
    let scope = ScopeRef {
        scope_id: id("user-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "default".to_owned(),
    };

    let context_candidate = ContextCandidate {
        entry_id: id(entry_id),
        memory_id: id(&format!("memory-{entry_id}")),
        memory_version_id: id(&format!("version-{entry_id}")),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope],
        tier: options.tier,
        priority: options.priority,
        activation_reason: "test".to_owned(),
        rendered_content: content.to_owned(),
        source_refs: vec![],
        evidence_refs: vec![],
        epistemic_qualifiers: vec![],
        content_hash: hash.to_owned(),
        taint: memory_domain::TaintSet::clean(),
    };

    CompilableCandidate::new(context_candidate, identity, revision, required)
        .expect("test candidate must be valid")
}

fn options(priority: i32, tier: ContextTier) -> CandidateOptions {
    CandidateOptions { priority, tier }
}

fn budget(max_entries: usize, max_rendered_bytes: usize) -> ContextBudget {
    ContextBudget {
        max_entries,
        max_rendered_bytes,
    }
}

fn entry_ids(candidates: &[memory_context::ContextCandidate]) -> Vec<String> {
    candidates
        .iter()
        .map(|candidate| candidate.entry_id.as_str().to_owned())
        .collect()
}

fn mixed_candidates() -> Vec<CompilableCandidate> {
    vec![
        candidate(
            "e-01",
            "fact:a",
            1,
            "shared-hash",
            "aaaaaaaa",
            options(10, ContextTier::P0),
            false,
        ),
        candidate(
            "e-02",
            "fact:b",
            1,
            "shared-hash",
            "bbbbbbbb",
            options(20, ContextTier::P0),
            false,
        ),
        candidate(
            "e-03",
            "fact:revision",
            1,
            "revision-one",
            "cccccccc",
            options(30, ContextTier::P1),
            false,
        ),
        candidate(
            "e-04",
            "fact:revision",
            1,
            "revision-one",
            "dddddddd",
            options(25, ContextTier::P1),
            false,
        ),
        candidate(
            "e-05",
            "fact:revision",
            0,
            "revision-zero",
            "eeeeeeee",
            options(5, ContextTier::P2),
            false,
        ),
        candidate(
            "e-06",
            "fact:revision",
            2,
            "revision-two",
            "ffffffff",
            options(40, ContextTier::P0),
            false,
        ),
        candidate(
            "e-07",
            "fact:required",
            1,
            "required-hash",
            "required",
            options(100, ContextTier::P0),
            true,
        ),
        candidate(
            "e-08",
            "fact:other-1",
            1,
            "hash-eight",
            "11111111",
            options(80, ContextTier::P0),
            false,
        ),
        candidate(
            "e-09",
            "fact:other-2",
            1,
            "hash-nine",
            "22222222",
            options(70, ContextTier::P1),
            false,
        ),
        candidate(
            "e-10",
            "fact:other-3",
            1,
            "hash-ten",
            "33333333",
            options(60, ContextTier::P1),
            false,
        ),
        candidate(
            "e-11",
            "fact:other-4",
            1,
            "hash-eleven",
            "44444444",
            options(50, ContextTier::P2),
            false,
        ),
        candidate(
            "e-12",
            "fact:other-5",
            1,
            "hash-twelve",
            "55555555",
            options(40, ContextTier::P3),
            false,
        ),
    ]
}

#[test]
fn deduplicates_same_content_hash_and_keeps_smallest_entry_id() {
    let first = candidate(
        "e-2",
        "fact:a",
        1,
        "same-hash",
        "second",
        options(1, ContextTier::P0),
        false,
    );
    let second = candidate(
        "e-1",
        "fact:b",
        1,
        "same-hash",
        "first",
        options(1, ContextTier::P0),
        false,
    );

    let (retained, dropped) = deduplicate(vec![first, second]).expect("deduplication must succeed");

    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].candidate.entry_id, id("e-1"));
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0].candidate.entry_id, id("e-2"));
    assert_eq!(dropped[0].kept_entry_id, id("e-1"));
}

#[test]
fn deduplicates_same_identity_and_revision_with_different_content() {
    let first = candidate(
        "e-2",
        "fact:timezone",
        3,
        "hash-a",
        "UTC",
        options(1, ContextTier::P0),
        false,
    );
    let second = candidate(
        "e-1",
        "fact:timezone",
        3,
        "hash-b",
        "GMT",
        options(2, ContextTier::P0),
        false,
    );

    let err = deduplicate(vec![first, second])
        .expect_err("same (identity, revision) with conflicting content hashes must fail closed");

    assert_eq!(
        err,
        PipelineError::RevisionContentHashConflict {
            identity_key: "fact:timezone".to_owned(),
            revision: 3,
            first_entry_id: id("e-1"),
            conflicting_entry_id: id("e-2"),
        }
    );
}

#[test]
fn preserves_all_unique_candidates() {
    let candidates = vec![
        candidate(
            "e-1",
            "fact:a",
            1,
            "hash-a",
            "a",
            options(1, ContextTier::P0),
            false,
        ),
        candidate(
            "e-2",
            "fact:b",
            1,
            "hash-b",
            "b",
            options(2, ContextTier::P1),
            false,
        ),
        candidate(
            "e-3",
            "fact:c",
            1,
            "hash-c",
            "c",
            options(3, ContextTier::P2),
            false,
        ),
    ];

    let (retained, dropped) = deduplicate(candidates).expect("deduplication must succeed");

    assert_eq!(retained.len(), 3);
    assert!(dropped.is_empty());
}

#[test]
fn rejects_whitespace_content_hash_and_identity_key() {
    let valid = candidate(
        "e-1",
        "fact:a",
        1,
        "valid-hash",
        "content",
        options(1, ContextTier::P0),
        false,
    );

    let mut invalid_hash = valid.candidate.clone();
    invalid_hash.content_hash = " \t\n ".to_owned();

    assert_eq!(
        CompilableCandidate::new(invalid_hash, "fact:a", 1, false),
        Err(PipelineError::EmptyContentHash {
            entry_id: id("e-1"),
        })
    );

    assert_eq!(
        CompilableCandidate::new(valid.candidate.clone(), " \t\n ", 1, false,),
        Err(PipelineError::EmptyIdentityKey {
            entry_id: id("e-1"),
        })
    );
}

#[test]
fn invalidates_old_revision_and_points_to_new_revision() {
    let old = candidate(
        "e-1",
        "fact:timezone",
        1,
        "old-hash",
        "UTC",
        options(1, ContextTier::P1),
        false,
    );
    let new = candidate(
        "e-2",
        "fact:timezone",
        2,
        "new-hash",
        "Asia/Singapore",
        options(2, ContextTier::P1),
        false,
    );

    let (retained, invalidated) =
        invalidate_superseded(vec![old, new]).expect("invalidation must succeed");

    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].candidate.entry_id, id("e-2"));
    assert_eq!(invalidated.len(), 1);
    assert_eq!(invalidated[0].candidate.entry_id, id("e-1"));
    assert_eq!(invalidated[0].superseded_by, id("e-2"));
}

#[test]
fn invalidation_is_independent_of_input_order() {
    let a = candidate(
        "e-1",
        "fact:timezone",
        1,
        "hash-a",
        "UTC",
        options(1, ContextTier::P1),
        false,
    );
    let b = candidate(
        "e-2",
        "fact:timezone",
        2,
        "hash-b",
        "Singapore",
        options(2, ContextTier::P0),
        false,
    );

    let forward = invalidate_superseded(vec![a.clone(), b.clone()])
        .expect("forward invalidation must succeed");

    let reverse = invalidate_superseded(vec![b, a]).expect("reverse invalidation must succeed");

    assert_eq!(forward, reverse);
}

#[test]
fn different_identity_keys_do_not_invalidate_each_other() {
    let candidates = vec![
        candidate(
            "e-1",
            "fact:timezone",
            1,
            "hash-a",
            "UTC",
            options(1, ContextTier::P0),
            false,
        ),
        candidate(
            "e-2",
            "fact:language",
            1,
            "hash-b",
            "English",
            options(1, ContextTier::P0),
            false,
        ),
        candidate(
            "e-3",
            "fact:location",
            1,
            "hash-c",
            "Singapore",
            options(1, ContextTier::P0),
            false,
        ),
    ];

    let (retained, invalidated) =
        invalidate_superseded(candidates).expect("invalidation must succeed");

    assert_eq!(retained.len(), 3);
    assert!(invalidated.is_empty());
}

#[test]
fn equal_revision_uses_smallest_entry_id_as_winner() {
    let first = candidate(
        "e-2",
        "fact:timezone",
        5,
        "hash-a",
        "UTC",
        options(1, ContextTier::P0),
        false,
    );
    let second = candidate(
        "e-1",
        "fact:timezone",
        5,
        "hash-b",
        "Singapore",
        options(1, ContextTier::P0),
        false,
    );

    let (retained, invalidated) =
        invalidate_superseded(vec![first, second]).expect("invalidation must succeed");

    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].candidate.entry_id, id("e-1"));
    assert_eq!(invalidated.len(), 1);
    assert_eq!(invalidated[0].superseded_by, id("e-1"));
}

#[test]
fn sufficient_budget_preserves_candidates_in_required_order() {
    let candidates = vec![
        candidate(
            "e-1",
            "fact:a",
            1,
            "hash-a",
            "first",
            options(5, ContextTier::P1),
            false,
        ),
        candidate(
            "e-2",
            "fact:b",
            1,
            "hash-b",
            "second",
            options(9, ContextTier::P0),
            false,
        ),
    ];

    let outcome =
        trim_to_budget(&budget(8, 1024), candidates).expect("budget trimming must succeed");

    assert_eq!(entry_ids(&outcome.retained), vec!["e-2", "e-1"]);
    assert!(outcome.dropped.is_empty());
    assert!(!outcome.required_overflow);
}

#[test]
fn insufficient_byte_budget_drops_lower_priority_first() {
    let candidates = vec![
        candidate(
            "e-1",
            "fact:a",
            1,
            "hash-a",
            "12345678",
            options(1, ContextTier::P0),
            false,
        ),
        candidate(
            "e-2",
            "fact:b",
            1,
            "hash-b",
            "12345678",
            options(10, ContextTier::P1),
            false,
        ),
        candidate(
            "e-3",
            "fact:c",
            1,
            "hash-c",
            "12345678",
            options(5, ContextTier::P0),
            false,
        ),
    ];

    let outcome = trim_to_budget(&budget(8, 8), candidates).expect("budget trimming must succeed");

    assert_eq!(entry_ids(&outcome.retained), vec!["e-2"]);
    assert_eq!(outcome.dropped.len(), 2);
    assert_eq!(entry_ids(&outcome.dropped), vec!["e-1", "e-3"]);
}

#[test]
fn required_candidates_are_never_removed_by_budget() {
    let candidates = vec![
        candidate(
            "e-1",
            "fact:required",
            1,
            "hash-required",
            "required content exceeds budget",
            options(1, ContextTier::P0),
            true,
        ),
        candidate(
            "e-2",
            "fact:optional",
            1,
            "hash-optional",
            "optional",
            options(100, ContextTier::P0),
            false,
        ),
    ];

    let outcome = trim_to_budget(&budget(1, 4), candidates).expect("budget trimming must succeed");

    assert_eq!(entry_ids(&outcome.retained), vec!["e-1"]);
    assert_eq!(entry_ids(&outcome.dropped), vec!["e-2"]);
    assert!(outcome.required_overflow);
}

#[test]
fn max_entries_limit_uses_stable_entry_id_tiebreaker() {
    let candidates = vec![
        candidate(
            "e-3",
            "fact:c",
            1,
            "hash-c",
            "c",
            options(10, ContextTier::P1),
            false,
        ),
        candidate(
            "e-1",
            "fact:a",
            1,
            "hash-a",
            "a",
            options(10, ContextTier::P1),
            false,
        ),
        candidate(
            "e-2",
            "fact:b",
            1,
            "hash-b",
            "b",
            options(10, ContextTier::P1),
            false,
        ),
    ];

    let outcome =
        trim_to_budget(&budget(2, 1024), candidates).expect("budget trimming must succeed");

    assert_eq!(entry_ids(&outcome.retained), vec!["e-1", "e-2"]);
    assert_eq!(entry_ids(&outcome.dropped), vec!["e-3"]);
}

#[test]
fn zero_budget_fields_are_rejected() {
    let candidate = candidate(
        "e-1",
        "fact:a",
        1,
        "hash-a",
        "content",
        options(1, ContextTier::P0),
        false,
    );

    assert_eq!(
        trim_to_budget(&budget(0, 10), vec![candidate.clone()]),
        Err(PipelineError::InvalidBudget)
    );

    assert_eq!(
        trim_to_budget(&budget(1, 0), vec![candidate]),
        Err(PipelineError::InvalidBudget)
    );
}

#[test]
fn duplicate_entry_ids_are_rejected_by_complete_pipeline() {
    let first = candidate(
        "e-1",
        "fact:a",
        1,
        "hash-a",
        "first",
        options(1, ContextTier::P0),
        false,
    );
    let second = candidate(
        "e-1",
        "fact:b",
        1,
        "hash-b",
        "second",
        options(2, ContextTier::P1),
        false,
    );

    assert_eq!(
        run_minimal_pipeline(&budget(8, 1024), vec![first, second]),
        Err(PipelineError::DuplicateEntryId {
            entry_id: id("e-1"),
        })
    );
}

#[test]
fn mixed_pipeline_is_deterministic_across_one_hundred_runs() {
    let candidates = mixed_candidates();
    let context_budget = budget(3, 24);

    let baseline = run_minimal_pipeline(&context_budget, candidates.clone())
        .expect("baseline pipeline execution must succeed");

    assert!(!baseline.dropped_duplicates.is_empty());
    assert!(!baseline.invalidated.is_empty());
    assert!(!baseline.dropped_by_budget.is_empty());

    assert!(baseline
        .retained
        .iter()
        .any(|candidate| { candidate.entry_id == id("e-07") }));

    let baseline_json =
        serde_json::to_string(&baseline).expect("baseline serialization must succeed");

    for _ in 0..100 {
        let outcome = run_minimal_pipeline(&context_budget, candidates.clone())
            .expect("repeated pipeline execution must succeed");

        let serialized =
            serde_json::to_string(&outcome).expect("repeated serialization must succeed");

        assert_eq!(serialized.as_bytes(), baseline_json.as_bytes());
    }
}

#[test]
fn mixed_pipeline_is_identical_for_reversed_input() {
    let candidates = mixed_candidates();
    let context_budget = budget(3, 24);

    let forward = run_minimal_pipeline(&context_budget, candidates.clone())
        .expect("forward pipeline execution must succeed");

    let forward_json = serde_json::to_string(&forward).expect("forward serialization must succeed");

    let mut reversed_candidates = candidates;
    reversed_candidates.reverse();

    let reversed = run_minimal_pipeline(&context_budget, reversed_candidates)
        .expect("reverse pipeline execution must succeed");

    let reversed_json =
        serde_json::to_string(&reversed).expect("reverse serialization must succeed");

    assert_eq!(reversed_json.as_bytes(), forward_json.as_bytes());
}
