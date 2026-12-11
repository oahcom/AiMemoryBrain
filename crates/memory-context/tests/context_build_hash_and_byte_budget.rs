use memory_context::{
    build_context, content_hash_for, validate_snapshot, ContextBudget, ContextCandidate,
    ContextError, ContextIdentity, ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};

fn id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifier must be valid")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("scope-user-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:1".into(),
    }
}

fn identity() -> ContextIdentity {
    ContextIdentity {
        context_id: id("ctx-1"),
        scope_refs: vec![scope()],
        agent_id: id("agent-1"),
        agent_instance_id: id("agent-instance-1"),
        session_id: id("session-1"),
        task_id: Some(id("task-1")),
        environment_id: None,
        purpose: "task-working-context".into(),
        schema_version: "1".into(),
    }
}

fn candidate(
    entry: &str,
    tier: ContextTier,
    sources: &[&str],
    content: &str,
    declared_hash: &str,
) -> ContextCandidate {
    ContextCandidate {
        entry_id: id(entry),
        memory_id: id(&format!("memory-{entry}")),
        memory_version_id: id(&format!("version-{entry}")),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope()],
        tier,
        priority: 10,
        activation_reason: "direct task relevance".into(),
        rendered_content: content.into(),
        source_refs: sources.iter().map(|source| id(source)).collect(),
        evidence_refs: vec![],
        epistemic_qualifiers: vec!["reported".into()],
        content_hash: declared_hash.into(),
        taint: memory_domain::TaintSet::clean(),
    }
}

fn budget(entries: usize, bytes: usize) -> ContextBudget {
    ContextBudget {
        max_entries: entries,
        max_rendered_bytes: bytes,
    }
}

#[test]
fn build_context_replaces_forged_hash_with_rendered_content_hash() {
    let content = "actual rendered content";
    let forged_hash = "sha256:forged";

    let snapshot = build_context(
        identity(),
        1,
        budget(4, 128),
        vec![candidate(
            "entry-a",
            ContextTier::P0,
            &["source-a"],
            content,
            forged_hash,
        )],
    )
    .expect("a valid candidate must build a snapshot");

    assert_eq!(snapshot.entries.len(), 1);

    let entry = &snapshot.entries[0];

    assert_eq!(entry.rendered_content, content);
    assert_eq!(entry.content_hash, content_hash_for(content));
    assert_ne!(entry.content_hash, forged_hash);

    assert!(
        validate_snapshot(&snapshot).is_ok(),
        "a correctly derived snapshot hash must validate"
    );
}

#[test]
fn validate_snapshot_rejects_a_forged_hash_after_materialization() {
    let mut snapshot = build_context(
        identity(),
        1,
        budget(4, 128),
        vec![candidate(
            "entry-a",
            ContextTier::P0,
            &["source-a"],
            "actual content",
            "sha256:placeholder",
        )],
    )
    .expect("snapshot construction must derive its content hash");

    snapshot.entries[0].content_hash = "sha256:forged".into();

    assert!(matches!(
        validate_snapshot(&snapshot),
        Err(ContextError::ContentHashMismatch { .. })
    ));
}

#[test]
fn byte_budget_overflow_selects_a_smaller_complete_candidate() {
    let large_content = "0123456789";
    let small_content = "abc";

    let snapshot = build_context(
        identity(),
        1,
        budget(4, 3),
        vec![
            candidate(
                "large",
                ContextTier::P0,
                &["large-source-1", "large-source-2"],
                large_content,
                "sha256:large-placeholder",
            ),
            candidate(
                "small",
                ContextTier::P0,
                &["small-source"],
                small_content,
                "sha256:small-placeholder",
            ),
        ],
    )
    .expect("an oversized candidate must not prevent a smaller candidate");

    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].entry_id, id("small"));
    assert_eq!(snapshot.rendered_bytes, small_content.len());
    assert_eq!(snapshot.entries[0].rendered_content, small_content);
    assert_eq!(
        snapshot.entries[0].content_hash,
        content_hash_for(small_content)
    );
}

#[test]
fn byte_budget_returns_error_when_no_complete_candidate_fits() {
    let result = build_context(
        identity(),
        1,
        budget(4, 3),
        vec![
            candidate(
                "large-a",
                ContextTier::P0,
                &["source-a"],
                "12345",
                "sha256:placeholder-a",
            ),
            candidate(
                "large-b",
                ContextTier::P1,
                &["source-b"],
                "1234567",
                "sha256:placeholder-b",
            ),
        ],
    );

    assert_eq!(
        result.expect_err("all complete candidates exceed the byte budget"),
        ContextError::ByteBudgetExceeded {
            actual: 5,
            limit: 3,
        }
    );
}

#[test]
fn build_context_snapshot_serialization_is_identical_after_input_permutation() {
    let first = vec![
        candidate(
            "c",
            ContextTier::P0,
            &["source-c1", "source-c2"],
            "content-c",
            "sha256:forged-c",
        ),
        candidate(
            "a",
            ContextTier::P0,
            &["source-a"],
            "content-a",
            "sha256:forged-a",
        ),
        candidate(
            "b",
            ContextTier::P1,
            &["source-b"],
            "content-b",
            "sha256:forged-b",
        ),
    ];

    let second = vec![
        candidate(
            "b",
            ContextTier::P1,
            &["source-b"],
            "content-b",
            "sha256:forged-b",
        ),
        candidate(
            "a",
            ContextTier::P0,
            &["source-a"],
            "content-a",
            "sha256:forged-a",
        ),
        candidate(
            "c",
            ContextTier::P0,
            &["source-c1", "source-c2"],
            "content-c",
            "sha256:forged-c",
        ),
    ];

    let first_snapshot = build_context(identity(), 1, budget(4, 128), first)
        .expect("first candidate ordering must build");

    let second_snapshot = build_context(identity(), 1, budget(4, 128), second)
        .expect("permuted candidate ordering must build");

    let first_json =
        serde_json::to_vec(&first_snapshot).expect("first snapshot serialization must succeed");

    let second_json =
        serde_json::to_vec(&second_snapshot).expect("second snapshot serialization must succeed");

    assert_eq!(
        first_json, second_json,
        "candidate input permutation must not change serialized snapshot bytes"
    );
}

#[test]
fn selected_rendered_content_is_never_truncated() {
    let oversized = "this complete candidate exceeds the byte budget";
    let fitting = "complete";

    let snapshot = build_context(
        identity(),
        1,
        budget(4, fitting.len()),
        vec![
            candidate(
                "oversized",
                ContextTier::P0,
                &["oversized-source-1", "oversized-source-2"],
                oversized,
                "sha256:placeholder-oversized",
            ),
            candidate(
                "fitting",
                ContextTier::P0,
                &["fitting-source"],
                fitting,
                "sha256:placeholder-fitting",
            ),
        ],
    )
    .expect("the fitting candidate must remain selectable");

    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].entry_id, id("fitting"));

    assert_eq!(
        snapshot.entries[0].rendered_content, fitting,
        "selected content must be byte-for-byte identical to its original input"
    );

    assert_ne!(
        snapshot.entries[0].rendered_content,
        &oversized[..fitting.len()],
        "the selector must not admit a truncated prefix of an oversized candidate"
    );

    assert_eq!(snapshot.entries[0].rendered_bytes, fitting.len());
    assert_eq!(snapshot.rendered_bytes, fitting.len());
}
