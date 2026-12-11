use memory_domain::{
    ActorRef, ClaimRevisionRef, ConflictSetId, FactRevisionRef, OpaqueId, ScopeKind, ScopeRef,
    TimeValue,
};
use memory_storage_sqlite::context_version_store::{
    ContextVersionStoreError, ImmutableContextVersion, PinnedTruthRef, SqliteContextVersionStore,
};
use rusqlite::{params, Connection};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:test".into(),
    }
}

fn pinned_truth() -> PinnedTruthRef {
    PinnedTruthRef {
        fact_revision_ref: Some(FactRevisionRef::new("fact-revision-1").unwrap()),
        claim_revision_ref: Some(ClaimRevisionRef::new("claim-revision-1").unwrap()),
        conflict_set_id: Some(ConflictSetId::new("conflict-set-1").unwrap()),
        conflict_set_version: Some(1),
        scope: scope(),
    }
}

fn version(
    context_id: &str,
    version_id: &str,
    sequence: u64,
    parent_version_id: Option<&str>,
) -> ImmutableContextVersion {
    ImmutableContextVersion {
        context_version_id: id(version_id),
        context_id: id(context_id),
        canonical_commit_id: id("commit-1"),
        sequence,
        parent_version_id: parent_version_id.map(id),
        canonical_commit_cursor: sequence * 10,
        forget_fence_cursor: sequence * 5,
        permission_epoch: 1,
        scope_refs: vec![scope()],
        actor_ref: ActorRef::new("actor-1").unwrap(),
        committed_at: TimeValue::Instant(format!("2026-01-0{}T00:00:00Z", sequence.min(9))),
        pinned_truths: vec![pinned_truth()],
    }
}

fn database_path(label: &str) -> PathBuf {
    let serial = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "context-version-{label}-{}-{serial}.sqlite",
        std::process::id()
    ))
}

#[test]
fn immutable_chain_persists_and_reloads_all_typed_truth_pins_after_reopen() {
    let path = database_path("reopen");

    let first = version("context-1", "context-version-1", 1, None);
    let second = version(
        "context-1",
        "context-version-2",
        2,
        Some("context-version-1"),
    );

    {
        let mut store = SqliteContextVersionStore::open(&path).unwrap();
        store.commit_version(&first).unwrap();
        store.commit_version(&second).unwrap();

        assert_eq!(
            store.load_version(&first.context_version_id).unwrap(),
            first
        );
        assert_eq!(
            store.load_latest_head(&first.context_id).unwrap(),
            Some(second.clone())
        );
    }

    {
        let store = SqliteContextVersionStore::open(&path).unwrap();
        assert_eq!(
            store.load_version(&first.context_version_id).unwrap(),
            first
        );
        assert_eq!(
            store.load_version(&second.context_version_id).unwrap(),
            second
        );
        assert_eq!(
            store.load_latest_head(&id("context-1")).unwrap(),
            Some(second)
        );
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn duplicate_context_version_id_is_rejected_as_immutable() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let first = version("context-duplicate", "same-version-id", 1, None);

    store.commit_version(&first).unwrap();

    assert_eq!(
        store.commit_version(&first),
        Err(ContextVersionStoreError::AlreadyExists)
    );
}

#[test]
fn invalid_parent_missing_parent_and_sequence_gap_are_rejected() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let first = version("context-chain", "chain-v1", 1, None);
    store.commit_version(&first).unwrap();

    let missing_parent = version(
        "context-chain",
        "chain-v2-missing-parent",
        2,
        Some("does-not-exist"),
    );
    assert_eq!(
        store.commit_version(&missing_parent),
        Err(ContextVersionStoreError::InvalidParentChain)
    );

    let wrong_parent = version("another-context", "wrong-context-v2", 2, Some("chain-v1"));
    assert_eq!(
        store.commit_version(&wrong_parent),
        Err(ContextVersionStoreError::InvalidParentChain)
    );

    let sequence_gap = version("context-chain", "chain-v3-gap", 3, Some("chain-v1"));
    assert_eq!(
        store.commit_version(&sequence_gap),
        Err(ContextVersionStoreError::SequenceConflict)
    );

    let unexpected_second_root = version("context-chain", "second-root", 1, None);
    assert_eq!(
        store.commit_version(&unexpected_second_root),
        Err(ContextVersionStoreError::SequenceConflict)
    );
}

#[test]
fn canonical_commit_and_forget_cursors_must_not_regress() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let first = version("context-cursors", "cursor-v1", 1, None);
    store.commit_version(&first).unwrap();

    let mut canonical_regression = version(
        "context-cursors",
        "cursor-v2-canonical-regression",
        2,
        Some("cursor-v1"),
    );
    canonical_regression.canonical_commit_cursor = first.canonical_commit_cursor.saturating_sub(1);
    assert_eq!(
        store.commit_version(&canonical_regression),
        Err(ContextVersionStoreError::SequenceConflict)
    );

    let mut forget_regression = version(
        "context-cursors",
        "cursor-v2-forget-regression",
        2,
        Some("cursor-v1"),
    );
    forget_regression.forget_fence_cursor = first.forget_fence_cursor.saturating_sub(1);
    assert_eq!(
        store.commit_version(&forget_regression),
        Err(ContextVersionStoreError::SequenceConflict)
    );
}

#[test]
fn empty_pinned_truth_is_rejected() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let mut empty = version("context-empty", "empty-v1", 1, None);
    empty.pinned_truths.clear();

    assert_eq!(
        store.commit_version(&empty),
        Err(ContextVersionStoreError::EmptyPinnedTruth)
    );

    let mut empty_reference = version("context-empty-ref", "empty-ref-v1", 1, None);
    empty_reference.pinned_truths = vec![PinnedTruthRef {
        fact_revision_ref: None,
        claim_revision_ref: None,
        conflict_set_id: None,
        conflict_set_version: None,
        scope: scope(),
    }];

    assert_eq!(
        store.commit_version(&empty_reference),
        Err(ContextVersionStoreError::EmptyPinnedTruth)
    );
}

#[test]
fn forget_fence_blocks_new_commits_and_existing_version_loads() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let first = version("context-forget", "forget-v1", 1, None);
    store.commit_version(&first).unwrap();

    store
        .record_forget_fence("FactRevision", "fact-revision-1", 20)
        .unwrap();

    assert_eq!(
        store.load_version(&first.context_version_id),
        Err(ContextVersionStoreError::ForgottenReference)
    );
    assert_eq!(
        store.load_latest_head(&first.context_id),
        Err(ContextVersionStoreError::ForgottenReference)
    );

    let successor = version("context-forget", "forget-v2", 2, Some("forget-v1"));
    assert_eq!(
        store.commit_version(&successor),
        Err(ContextVersionStoreError::ForgottenReference)
    );
}

#[test]
fn forget_fences_cover_claim_revision_and_conflict_set_pins() {
    for (kind, reference) in [
        ("ClaimRevision", "claim-revision-1"),
        ("ConflictSet", "conflict-set-1"),
    ] {
        let mut store = SqliteContextVersionStore::in_memory().unwrap();
        store.record_forget_fence(kind, reference, 7).unwrap();

        let candidate = version(
            &format!("context-fenced-{kind}"),
            &format!("version-fenced-{kind}"),
            1,
            None,
        );

        assert_eq!(
            store.commit_version(&candidate),
            Err(ContextVersionStoreError::ForgottenReference)
        );
    }
}

#[test]
fn corrupted_version_json_fails_closed_on_load_and_latest_head() {
    let path = database_path("corrupt");
    let first = version("context-corrupt", "corrupt-v1", 1, None);

    {
        let mut store = SqliteContextVersionStore::open(&path).unwrap();
        store.commit_version(&first).unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE context_versions SET version_json = ?1
                 WHERE context_version_id = ?2",
                params!["{ definitely-not-valid-json", "corrupt-v1"],
            )
            .unwrap();
    }

    {
        let store = SqliteContextVersionStore::open(&path).unwrap();

        assert!(matches!(
            store.load_version(&first.context_version_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
        assert!(matches!(
            store.load_latest_head(&first.context_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn invalid_forget_fence_kind_and_empty_reference_are_rejected() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();

    assert!(matches!(
        store.record_forget_fence("Memory", "memory-1", 1),
        Err(ContextVersionStoreError::Sqlite(_))
    ));
    assert_eq!(
        store.record_forget_fence("FactRevision", "  ", 1),
        Err(ContextVersionStoreError::Domain(
            memory_domain::DomainError::EmptyId
        ))
    );
}

#[test]
fn tampered_sequence_column_fails_closed_on_load_and_latest_head() {
    let path = database_path("tampered-sequence");
    let first = version("context-tampered-sequence", "tampered-sequence-v1", 1, None);

    {
        let mut store = SqliteContextVersionStore::open(&path).unwrap();
        store.commit_version(&first).unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE context_versions SET sequence = ?1
                 WHERE context_version_id = ?2",
                params![2_i64, "tampered-sequence-v1"],
            )
            .unwrap();
    }

    {
        let store = SqliteContextVersionStore::open(&path).unwrap();

        assert!(matches!(
            store.load_version(&first.context_version_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
        assert!(matches!(
            store.load_latest_head(&first.context_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn tampered_context_id_column_fails_closed_on_load_and_latest_head() {
    let path = database_path("tampered-context-id");
    let first = version("context-original", "tampered-context-id-v1", 1, None);
    let tampered_context_id = id("context-tampered");

    {
        let mut store = SqliteContextVersionStore::open(&path).unwrap();
        store.commit_version(&first).unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE context_versions SET context_id = ?1
                 WHERE context_version_id = ?2",
                params![tampered_context_id.as_str(), "tampered-context-id-v1"],
            )
            .unwrap();
    }

    {
        let store = SqliteContextVersionStore::open(&path).unwrap();

        assert!(matches!(
            store.load_version(&first.context_version_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
        assert!(matches!(
            store.load_latest_head(&tampered_context_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn tampered_parent_version_id_column_fails_closed_on_load_and_latest_head() {
    let path = database_path("tampered-parent");
    let first = version("context-tampered-parent", "tampered-parent-v1", 1, None);

    {
        let mut store = SqliteContextVersionStore::open(&path).unwrap();
        store.commit_version(&first).unwrap();
    }

    {
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE context_versions SET parent_version_id = ?1
                 WHERE context_version_id = ?2",
                params!["unexpected-parent", "tampered-parent-v1"],
            )
            .unwrap();
    }

    {
        let store = SqliteContextVersionStore::open(&path).unwrap();

        assert!(matches!(
            store.load_version(&first.context_version_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
        assert!(matches!(
            store.load_latest_head(&first.context_id),
            Err(ContextVersionStoreError::CorruptedVersion(_))
        ));
    }

    let _ = std::fs::remove_file(path);
}

#[test]
fn conflict_set_pin_requires_exact_version_and_forbids_orphan_version() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();

    let mut missing_version = version(
        "context-pin-missing-version",
        "pin-missing-version-v1",
        1,
        None,
    );
    missing_version.pinned_truths[0].conflict_set_version = None;
    assert!(matches!(
        store.commit_version(&missing_version),
        Err(ContextVersionStoreError::Domain(
            memory_domain::DomainError::InvalidVersionNumber
        ))
    ));

    let mut orphan_version = version(
        "context-pin-orphan-version",
        "pin-orphan-version-v1",
        1,
        None,
    );
    orphan_version.pinned_truths[0].conflict_set_id = None;
    orphan_version.pinned_truths[0].conflict_set_version = Some(1);
    assert!(matches!(
        store.commit_version(&orphan_version),
        Err(ContextVersionStoreError::Domain(
            memory_domain::DomainError::EmptyId
        ))
    ));

    let mut zero_version = version("context-pin-zero-version", "pin-zero-version-v1", 1, None);
    zero_version.pinned_truths[0].conflict_set_version = Some(0);
    assert!(matches!(
        store.commit_version(&zero_version),
        Err(ContextVersionStoreError::Domain(
            memory_domain::DomainError::InvalidVersionNumber
        ))
    ));
}

#[test]
fn permission_epoch_regression_across_parent_chain_is_rejected() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let first = version("context-permission-epoch", "permission-epoch-v1", 1, None);
    store.commit_version(&first).unwrap();

    let mut successor = version(
        "context-permission-epoch",
        "permission-epoch-v2",
        2,
        Some("permission-epoch-v1"),
    );
    successor.permission_epoch = first.permission_epoch.saturating_sub(1);

    assert_eq!(
        store.commit_version(&successor),
        Err(ContextVersionStoreError::SequenceConflict)
    );
}

#[test]
fn blank_canonical_commit_id_is_rejected() {
    let mut store = SqliteContextVersionStore::in_memory().unwrap();
    let mut candidate = version("context-blank-commit-id", "blank-commit-id-v1", 1, None);
    candidate.canonical_commit_id = id("   ");

    assert!(matches!(
        store.commit_version(&candidate),
        Err(ContextVersionStoreError::Domain(
            memory_domain::DomainError::EmptyId
        ))
    ));
}

#[test]
fn concurrent_forget_fence_and_read_snapshot_stay_consistent() {
    let path = database_path("concurrent-forget-snapshot");
    let first = version("context-concurrent-forget", "concurrent-forget-v1", 1, None);

    {
        let mut initial_store = SqliteContextVersionStore::open(&path).unwrap();
        initial_store.commit_version(&first).unwrap();
    }

    {
        let mut fence_store = SqliteContextVersionStore::open(&path).unwrap();
        fence_store
            .record_forget_fence("FactRevision", "fact-revision-1", 20)
            .unwrap();
    }

    {
        let read_store = SqliteContextVersionStore::open(&path).unwrap();

        assert_eq!(
            read_store.load_version(&first.context_version_id),
            Err(ContextVersionStoreError::ForgottenReference),
        );

        assert_eq!(
            read_store.load_latest_head(&first.context_id),
            Err(ContextVersionStoreError::ForgottenReference),
        );
    }

    let _ = std::fs::remove_file(path);
}
