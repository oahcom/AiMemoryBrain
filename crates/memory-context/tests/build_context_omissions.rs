use memory_context::{
    build_context_with_selection, content_hash_for, ContextBudget, ContextCandidate,
    ContextIdentity, ContextTier, SelectionDropReason,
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

fn candidate(entry: &str, tier: ContextTier, content: &str) -> ContextCandidate {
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
        source_refs: vec![id(&format!("source-{entry}"))],
        evidence_refs: vec![],
        epistemic_qualifiers: vec!["reported".into()],
        content_hash: content_hash_for(content),
        taint: memory_domain::TaintSet::clean(),
    }
}

fn budget(max_entries: usize, max_rendered_bytes: usize) -> ContextBudget {
    ContextBudget {
        max_entries,
        max_rendered_bytes,
    }
}

#[test]
fn p0_entry_dropped_for_budget_is_reported_with_reason_and_gap() {
    let p0_content = "0123456789";
    let small_content = "abc";

    let outcome = build_context_with_selection(
        identity(),
        1,
        budget(4, 3),
        vec![
            candidate("p0-large", ContextTier::P0, p0_content),
            candidate("p1-small", ContextTier::P1, small_content),
        ],
    )
    .expect("the smaller complete candidate must remain selectable");

    assert_eq!(outcome.snapshot.entries.len(), 1);
    assert_eq!(outcome.snapshot.entries[0].entry_id, id("p1-small"));
    assert_eq!(outcome.snapshot.entries[0].rendered_content, small_content);

    assert_eq!(outcome.dropped.len(), 1);
    assert_eq!(outcome.dropped[0].candidate.entry_id, id("p0-large"));
    assert_eq!(
        outcome.dropped[0].reason,
        SelectionDropReason::BudgetInsufficient
    );

    assert_eq!(outcome.omissions.len(), 1);
    let omission = &outcome.omissions[0];
    assert_eq!(omission.entry_id, id("p0-large"));
    assert_eq!(omission.reason, SelectionDropReason::BudgetInsufficient);
    assert_eq!(omission.required_entries, 1);
    assert_eq!(omission.available_entries, 3);
    assert_eq!(omission.required_bytes, 10);
    assert_eq!(omission.available_bytes, 0);
    assert_eq!(omission.missing_entries, 0);
    assert_eq!(omission.missing_bytes, 10);

    assert_eq!(outcome.coverage.total_units, 2);
    assert_eq!(outcome.coverage.covered_units, 1);
    assert_eq!(outcome.coverage.uncovered_units, 1);

    assert_eq!(outcome.budget_usage.entries, 1);
    assert_eq!(outcome.budget_usage.rendered_bytes, 3);
}

#[test]
fn omissions_are_empty_when_the_budget_is_not_exceeded() {
    let outcome = build_context_with_selection(
        identity(),
        1,
        budget(4, 128),
        vec![candidate("p0", ContextTier::P0, "complete")],
    )
    .expect("a candidate within budget must build");

    assert_eq!(outcome.snapshot.entries.len(), 1);
    assert!(outcome.dropped.is_empty());
    assert!(outcome.omissions.is_empty());

    assert_eq!(outcome.coverage.total_units, 0);
    assert_eq!(outcome.coverage.covered_units, 0);
    assert_eq!(outcome.coverage.uncovered_units, 0);

    assert_eq!(outcome.budget_usage.entries, 0);
    assert_eq!(outcome.budget_usage.rendered_bytes, 0);
}
