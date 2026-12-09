use memory_context::{
    content_hash_for,
    orthogonal::cache_policy::{
        apply_cache_policy_selection, apply_cache_policy_turns, CachePolicy,
        ConversationLayoutAction, ReorderAllowance,
    },
    snapshot_hash, ContextBudget, ContextCandidate, ContextEntryVersion, ContextError,
    ContextIdentity, ContextTier, EntryState,
};
use memory_domain::{
    conversation::{
        AssistantMessage, AssistantSegment, ConversationTurn, ToolCall, ToolExchange, ToolResult,
        UserMessage,
    },
    MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef, TaintSet,
};
use serde_json::json;

const POLICIES: [CachePolicy; 3] = [
    CachePolicy::HighCache,
    CachePolicy::Balanced,
    CachePolicy::LowCache,
];

fn id(s: &str) -> OpaqueId {
    OpaqueId::new(s).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: id("user-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:1".into(),
    }
}

fn identity() -> ContextIdentity {
    ContextIdentity {
        context_id: id("ctx"),
        scope_refs: vec![scope()],
        agent_id: id("agent"),
        agent_instance_id: id("instance"),
        session_id: id("session"),
        task_id: None,
        environment_id: None,
        purpose: "test".into(),
        schema_version: "1".into(),
    }
}

fn budget(max_entries: usize, max_rendered_bytes: usize) -> ContextBudget {
    ContextBudget {
        max_entries,
        max_rendered_bytes,
    }
}

fn candidate(name: &str, lifecycle: MemoryLifecycle, scopes: Vec<ScopeRef>) -> ContextCandidate {
    ContextCandidate {
        entry_id: id(name),
        memory_id: id(&format!("m-{name}")),
        memory_version_id: id(&format!("v-{name}")),
        memory_lifecycle: lifecycle,
        scope_refs: scopes,
        tier: ContextTier::P0,
        priority: 1,
        activation_reason: "task relevance".into(),
        rendered_content: format!("content-{name}"),
        source_refs: vec![id(&format!("source-{name}"))],
        evidence_refs: vec![id(&format!("evidence-{name}"))],
        epistemic_qualifiers: vec!["reported".into()],
        content_hash: content_hash_for(&format!("content-{name}")),
        taint: TaintSet::clean(),
    }
}

fn candidates() -> Vec<ContextCandidate> {
    ["a", "b", "c"]
        .into_iter()
        .map(|name| candidate(name, MemoryLifecycle::Active, vec![scope()]))
        .collect()
}

fn selected(policy: CachePolicy, input: Vec<ContextCandidate>) -> Vec<String> {
    let outcome = apply_cache_policy_selection(policy, &identity(), &budget(2, 64), input)
        .expect("eligible candidates should be selected");

    assert_eq!(outcome.policy, policy);
    assert_eq!(outcome.layout, policy.layout());

    outcome
        .selection
        .selected
        .iter()
        .map(|entry| entry.entry_id.as_str().to_owned())
        .collect()
}

fn make_tool_exchange(call_id: &str) -> ToolExchange {
    let call = ToolCall::new(
        call_id.to_string(),
        "test_tool".to_string(),
        json!({"argument": call_id}),
    )
    .expect("valid test tool call");

    let result = ToolResult::new(call_id.to_string(), json!({"result": call_id}))
        .expect("valid test tool result");

    ToolExchange::new(call, result).expect("valid tool exchange")
}

fn conversation_turns() -> Vec<ConversationTurn> {
    vec![
        ConversationTurn::new(
            UserMessage::new("u1".to_string()),
            AssistantMessage::new(vec![AssistantSegment::Text("a1".to_string())]),
        ),
        ConversationTurn::new(
            UserMessage::new("u2".to_string()),
            AssistantMessage::new(vec![
                AssistantSegment::Text("a2-before-tool".to_string()),
                AssistantSegment::ToolExchange(make_tool_exchange("call-2")),
                AssistantSegment::Text("a2-after-tool".to_string()),
            ]),
        ),
        ConversationTurn::new(
            UserMessage::new("u3".to_string()),
            AssistantMessage::new(vec![AssistantSegment::Text("a3".to_string())]),
        ),
    ]
}

fn assert_tool_exchange_pairing(turn: &ConversationTurn) {
    assert_eq!(turn.user().content(), "u2");

    let segments = turn.assistant().segments();
    assert_eq!(segments.len(), 3);

    match &segments[1] {
        AssistantSegment::ToolExchange(exchange) => {
            assert_eq!(exchange.call().call_id(), "call-2");
            assert_eq!(exchange.result().call_id(), "call-2");
            assert_eq!(
                exchange.call().call_id(),
                exchange.result().call_id(),
                "ToolCall and ToolResult must remain paired"
            );
        }
        other => panic!("expected intact ToolExchange, got {other:?}"),
    }
}

#[test]
fn layouts_and_production_actions_differ_without_changing_selection_semantics() {
    let turns = conversation_turns();
    let limits = memory_context::conversation::RotationLimits { max_turns: 2 };

    let high_selection = apply_cache_policy_selection(
        CachePolicy::HighCache,
        &identity(),
        &budget(2, 64),
        candidates(),
    )
    .unwrap();
    let balanced_selection = apply_cache_policy_selection(
        CachePolicy::Balanced,
        &identity(),
        &budget(2, 64),
        candidates(),
    )
    .unwrap();
    let low_selection = apply_cache_policy_selection(
        CachePolicy::LowCache,
        &identity(),
        &budget(2, 64),
        candidates(),
    )
    .unwrap();

    assert_eq!(high_selection.layout, CachePolicy::HighCache.layout());
    assert_eq!(balanced_selection.layout, CachePolicy::Balanced.layout());
    assert_eq!(low_selection.layout, CachePolicy::LowCache.layout());

    assert_ne!(high_selection.layout, balanced_selection.layout);
    assert_ne!(balanced_selection.layout, low_selection.layout);
    assert_ne!(high_selection.layout, low_selection.layout);

    assert_eq!(
        (
            high_selection.layout.stable_prefix_required,
            high_selection.layout.tail_rotation_only,
            high_selection.layout.post_breakpoint_simplification,
            high_selection.layout.post_breakpoint_reordering,
        ),
        (true, true, false, ReorderAllowance::None)
    );
    assert_eq!(
        (
            balanced_selection.layout.stable_prefix_required,
            balanced_selection.layout.tail_rotation_only,
            balanced_selection.layout.post_breakpoint_simplification,
            balanced_selection.layout.post_breakpoint_reordering,
        ),
        (true, false, true, ReorderAllowance::Finite)
    );
    assert_eq!(
        (
            low_selection.layout.stable_prefix_required,
            low_selection.layout.tail_rotation_only,
            low_selection.layout.post_breakpoint_simplification,
            low_selection.layout.post_breakpoint_reordering,
        ),
        (false, false, true, ReorderAllowance::Unrestricted)
    );

    let high_turns = apply_cache_policy_turns(CachePolicy::HighCache, turns.clone(), &limits);
    let balanced_turns = apply_cache_policy_turns(CachePolicy::Balanced, turns.clone(), &limits);
    let low_turns = apply_cache_policy_turns(CachePolicy::LowCache, turns, &limits);

    assert_eq!(
        high_turns.action,
        ConversationLayoutAction::TailRotationOnly
    );
    assert_eq!(
        balanced_turns.action,
        ConversationLayoutAction::PrefixPreservingWindow
    );
    assert_eq!(
        low_turns.action,
        ConversationLayoutAction::FullContextWindow
    );

    assert_ne!(high_turns.action, balanced_turns.action);
    assert_ne!(balanced_turns.action, low_turns.action);
    assert_ne!(high_turns.action, low_turns.action);

    let expected_selection: Vec<String> = high_selection
        .selection
        .selected
        .iter()
        .map(|entry| entry.entry_id.as_str().to_owned())
        .collect();

    for outcome in [balanced_selection, low_selection] {
        let actual: Vec<String> = outcome
            .selection
            .selected
            .iter()
            .map(|entry| entry.entry_id.as_str().to_owned())
            .collect();

        assert_eq!(
            actual, expected_selection,
            "cache policy must not change budget selection semantics"
        );
    }
}

#[test]
fn lifecycle_forget_suppression_is_policy_independent() {
    for policy in POLICIES {
        for lifecycle in [
            MemoryLifecycle::Forgotten,
            MemoryLifecycle::Superseded,
            MemoryLifecycle::Archived,
            MemoryLifecycle::Candidate,
        ] {
            let result = apply_cache_policy_selection(
                policy,
                &identity(),
                &budget(3, 128),
                vec![candidate("blocked", lifecycle.clone(), vec![scope()])],
            );

            assert!(
                matches!(result, Err(ContextError::IneligibleLifecycle)),
                "{policy:?} must reject ineligible lifecycle {lifecycle:?}"
            );
        }
    }
}

#[test]
fn authorization_scope_is_enforced_under_every_policy() {
    let foreign = ScopeRef {
        scope_id: id("project-9"),
        scope_kind: ScopeKind::Project,
        namespace_key: "project:9".into(),
    };

    for policy in POLICIES {
        let result = apply_cache_policy_selection(
            policy,
            &identity(),
            &budget(1, 128),
            vec![candidate(
                "foreign",
                MemoryLifecycle::Active,
                vec![foreign.clone()],
            )],
        );

        assert!(
            matches!(result, Err(ContextError::ScopeMismatch)),
            "{policy:?} must enforce identity scope"
        );
    }
}

#[test]
fn provenance_and_digest_integrity_are_policy_independent() {
    let mut policy_digests = Vec::with_capacity(POLICIES.len());

    for policy in POLICIES {
        let selected_result = apply_cache_policy_selection(
            policy,
            &identity(),
            &budget(1, 128),
            vec![candidate(
                "provenance",
                MemoryLifecycle::Active,
                vec![scope()],
            )],
        )
        .unwrap();

        assert_eq!(selected_result.policy, policy);
        assert_eq!(selected_result.layout, policy.layout());
        assert_eq!(selected_result.selection.selected.len(), 1);

        let selected_entry = &selected_result.selection.selected[0];

        assert_eq!(selected_entry.source_refs, vec![id("source-provenance")]);
        assert_eq!(
            selected_entry.evidence_refs,
            vec![id("evidence-provenance")]
        );
        assert_eq!(
            selected_entry.epistemic_qualifiers,
            vec!["reported".to_owned()]
        );
        assert_eq!(
            selected_entry.content_hash,
            content_hash_for(&selected_entry.rendered_content)
        );

        let entry = ContextEntryVersion {
            entry_id: selected_entry.entry_id.clone(),
            memory_id: selected_entry.memory_id.clone(),
            memory_version_id: selected_entry.memory_version_id.clone(),
            revision: 1,
            state: EntryState::Active,
            tier: selected_entry.tier,
            priority: selected_entry.priority,
            activation_reason: selected_entry.activation_reason.clone(),
            rendered_content: selected_entry.rendered_content.clone(),
            source_refs: selected_entry.source_refs.clone(),
            evidence_refs: selected_entry.evidence_refs.clone(),
            epistemic_qualifiers: selected_entry.epistemic_qualifiers.clone(),
            content_hash: selected_entry.content_hash.clone(),
            rendered_bytes: selected_entry.rendered_content.len(),
            valid_time: None,
            temporal_ref: None,
        };
        entry.validate().unwrap();

        policy_digests.push(snapshot_hash(std::slice::from_ref(&entry)).unwrap());

        let mut modified = entry.clone();
        modified.rendered_content = "updated".into();
        modified.content_hash = content_hash_for("updated");
        modified.rendered_bytes = 7;
        modified.validate().unwrap();

        assert_ne!(
            snapshot_hash(std::slice::from_ref(&entry)).unwrap(),
            snapshot_hash(std::slice::from_ref(&modified)).unwrap(),
            "a valid rendered-content change must change the snapshot digest"
        );

        let mut corrupt = entry;
        corrupt.rendered_content.push('!');
        assert!(corrupt.validate().is_err());
    }

    assert!(
        policy_digests.windows(2).all(|pair| pair[0] == pair[1]),
        "all cache policies must produce the same selected-entry snapshot digest"
    );
}

#[test]
fn conversation_turn_order_and_tool_pairing_are_policy_independent() {
    let expected = conversation_turns();
    let limits = memory_context::conversation::RotationLimits { max_turns: 2 };

    for policy in POLICIES {
        let outcome = apply_cache_policy_turns(policy, expected.clone(), &limits);

        assert_eq!(outcome.policy, policy);
        assert_eq!(outcome.layout, policy.layout());

        let user_order: Vec<&str> = outcome
            .kept
            .iter()
            .map(|turn| turn.user().content())
            .collect();

        match policy {
            CachePolicy::HighCache => {
                assert_eq!(outcome.action, ConversationLayoutAction::TailRotationOnly);
                assert_eq!(outcome.dropped, vec![expected[0].clone()]);
                assert_eq!(outcome.kept, vec![expected[1].clone(), expected[2].clone()]);
                assert_eq!(user_order, vec!["u2", "u3"]);
                assert_tool_exchange_pairing(&outcome.kept[0]);
            }
            CachePolicy::Balanced => {
                assert_eq!(
                    outcome.action,
                    ConversationLayoutAction::PrefixPreservingWindow
                );
                assert!(outcome.dropped.is_empty());
                assert_eq!(outcome.kept, expected);
                assert_eq!(user_order, vec!["u1", "u2", "u3"]);
                assert_tool_exchange_pairing(&outcome.kept[1]);
            }
            CachePolicy::LowCache => {
                assert_eq!(outcome.action, ConversationLayoutAction::FullContextWindow);
                assert!(outcome.dropped.is_empty());
                assert_eq!(outcome.kept, expected);
                assert_eq!(user_order, vec!["u1", "u2", "u3"]);
                assert_tool_exchange_pairing(&outcome.kept[1]);
            }
        }

        assert!(
            user_order.windows(2).all(|pair| pair[0] < pair[1]),
            "{policy:?} must preserve relative turn order"
        );
    }
}

#[test]
fn ordering_truncation_and_suppression_are_deterministic() {
    let first = candidates();
    let mut reversed = first.clone();
    reversed.reverse();

    for policy in POLICIES {
        let a = selected(policy, first.clone());
        let b = selected(policy, reversed.clone());

        assert_eq!(a, b);
        assert_eq!(a.len(), 2);
        assert!(!a.contains(&"blocked".to_owned()));

        let blocked = candidate("blocked", MemoryLifecycle::Forgotten, vec![scope()]);
        let result = apply_cache_policy_selection(
            policy,
            &identity(),
            &budget(3, 128),
            vec![first[0].clone(), blocked],
        );

        assert!(
            matches!(result, Err(ContextError::IneligibleLifecycle)),
            "{policy:?} must suppress forgotten candidates"
        );
    }
}

#[test]
fn trust_and_taint_survive_selection_under_every_cache_policy() {
    let mut direct = candidate("direct-untrusted", MemoryLifecycle::Active, vec![scope()]);
    direct.taint = TaintSet::untrusted_source();

    let derived = direct
        .derive_rendered_content("derived rendered content".to_owned())
        .expect("derivation must preserve source taint");

    assert_eq!(direct.taint, TaintSet::untrusted_source());

    let expected_derived_taint = TaintSet {
        untrusted_source: true,
        derived_from_untrusted: true,
    };

    assert_eq!(derived.taint, expected_derived_taint);

    assert_eq!(
        direct.taint.require_untainted(),
        Err(memory_domain::TaintedInputError)
    );
    assert_eq!(
        derived.taint.require_untainted(),
        Err(memory_domain::TaintedInputError)
    );

    for policy in POLICIES {
        // Derivation retains source identity, so select each representation
        // independently rather than submitting duplicate identities.
        let direct_result = apply_cache_policy_selection(
            policy,
            &identity(),
            &budget(1, 128),
            vec![direct.clone()],
        )
        .unwrap();

        assert_eq!(
            direct_result.selection.selected.len(),
            1,
            "{policy:?} must retain the direct candidate"
        );

        let selected_direct = direct_result
            .selection
            .selected
            .iter()
            .find(|entry| entry.entry_id == direct.entry_id)
            .expect("direct untrusted entry must survive selection");

        let derived_result = apply_cache_policy_selection(
            policy,
            &identity(),
            &budget(1, 128),
            vec![derived.clone()],
        )
        .unwrap();

        assert_eq!(
            derived_result.selection.selected.len(),
            1,
            "{policy:?} must retain the derived candidate"
        );

        let selected_derived = derived_result
            .selection
            .selected
            .iter()
            .find(|entry| entry.entry_id == derived.entry_id)
            .expect("derived untrusted entry must survive selection");

        assert_eq!(
            selected_direct.taint,
            TaintSet::untrusted_source(),
            "{policy:?} must preserve direct-origin taint"
        );

        assert_eq!(
            selected_derived.taint, expected_derived_taint,
            "{policy:?} must preserve derived taint"
        );

        assert_eq!(
            selected_direct.taint.require_untainted(),
            Err(memory_domain::TaintedInputError)
        );

        assert_eq!(
            selected_derived.taint.require_untainted(),
            Err(memory_domain::TaintedInputError)
        );
    }

    println!("RT10_FIVE_SEMANTIC_INVARIANTS_EQUIVALENT");
}
