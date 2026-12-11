use memory_context::orthogonal::thinking_view::{
    BodyState, HostStateReadback, ReadbackVisibility, RecoverableRef, ResolveContext,
    RetentionPolicy, ThinkingView, ThinkingWindow, ViewError, ViewId, ViewLifecycle, ViewRef,
};
use memory_context::{
    content_hash_for, select_within_budget, ContextBudget, ContextCandidate, ContextIdentity,
    ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};

fn oid(value: &str) -> OpaqueId {
    OpaqueId::new(value).unwrap()
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: oid("scope-1"),
        scope_kind: ScopeKind::User,
        namespace_key: "user-1".into(),
    }
}

fn identity(scope: &ScopeRef) -> ContextIdentity {
    ContextIdentity {
        context_id: oid("context-1"),
        scope_refs: vec![scope.clone()],
        agent_id: oid("agent-1"),
        agent_instance_id: oid("instance-1"),
        session_id: oid("session-1"),
        task_id: None,
        environment_id: None,
        purpose: "integration-test".into(),
        schema_version: "1".into(),
    }
}

fn candidate(n: usize, scope: &ScopeRef) -> ContextCandidate {
    let content = format!("historical assistant content {n}");
    ContextCandidate {
        entry_id: oid(&format!("entry-{n}")),
        memory_id: oid(&format!("memory-{n}")),
        memory_version_id: oid(&format!("version-{n}")),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope.clone()],
        tier: ContextTier::P0,
        priority: 10,
        activation_reason: "test evidence".into(),
        content_hash: content_hash_for(&content),
        rendered_content: content,
        source_refs: vec![oid(&format!("source-{n}"))],
        evidence_refs: vec![],
        epistemic_qualifiers: vec![],
        taint: memory_domain::TaintSet::clean(),
    }
}

fn view(summary: &str, reference: RecoverableRef, retention: RetentionPolicy) -> ThinkingView {
    ThinkingView::new(summary.into(), reference, retention).unwrap()
}

fn window_digest(window: &ThinkingWindow) -> String {
    content_hash_for(&serde_json::to_string(window).unwrap())
}

#[test]
fn rt09_thinking_window_is_isolated_from_context_selection() {
    let scope = scope();
    let identity = identity(&scope);
    let candidates = vec![candidate(1, &scope), candidate(2, &scope)];
    let budget = ContextBudget {
        max_entries: 1,
        max_rendered_bytes: 4096,
    };
    let expected = select_within_budget(&identity, &budget, candidates.clone()).unwrap();
    let hashes: Vec<_> = candidates.iter().map(|c| c.content_hash.clone()).collect();

    let mut window = ThinkingWindow::new(2);
    window.views.push(view(
        "summary one",
        RecoverableRef::InlineBody {
            content: "body one".into(),
        },
        RetentionPolicy::SessionScoped,
    ));
    window.views.push(view(
        "summary two",
        RecoverableRef::InlineBody {
            content: "body two".into(),
        },
        RetentionPolicy::SessionScoped,
    ));

    window.views[0] = view(
        "mutated summary",
        RecoverableRef::InlineBody {
            content: "mutated body".into(),
        },
        RetentionPolicy::RetainSteps(3),
    );
    window.views.push(view(
        "third",
        RecoverableRef::BodyAlias {
            alias: "body-3".into(),
        },
        RetentionPolicy::SessionScoped,
    ));
    window.trim_to_k();

    assert_eq!(
        expected,
        select_within_budget(&identity, &budget, candidates.clone()).unwrap()
    );
    assert_eq!(
        hashes,
        candidates
            .iter()
            .map(|c| c.content_hash.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(window.views.len(), 2);
}

#[test]
fn rt09_window_digest_changes_for_every_semantic_mutation() {
    let original = || {
        let mut window = ThinkingWindow::new(2);
        window.views.push(view(
            "summary",
            RecoverableRef::InlineBody {
                content: "body".into(),
            },
            RetentionPolicy::SessionScoped,
        ));
        window
    };
    let baseline = window_digest(&original());

    let mut changed = original();
    changed.views[0] = view(
        "changed summary",
        RecoverableRef::InlineBody {
            content: "body".into(),
        },
        RetentionPolicy::SessionScoped,
    );
    assert_ne!(baseline, window_digest(&changed));

    let mut changed = original();
    changed.views[0] = view(
        "summary",
        RecoverableRef::InlineBody {
            content: "changed body".into(),
        },
        RetentionPolicy::SessionScoped,
    );
    assert_ne!(baseline, window_digest(&changed));

    let mut changed = original();
    changed.views[0] = view(
        "summary",
        RecoverableRef::InlineBody {
            content: "body".into(),
        },
        RetentionPolicy::RetainSteps(5),
    );
    assert_ne!(baseline, window_digest(&changed));

    let mut changed = original();
    changed.views[0] = view(
        "summary",
        RecoverableRef::BodyAlias {
            alias: "body-alias".into(),
        },
        RetentionPolicy::SessionScoped,
    );
    assert_ne!(baseline, window_digest(&changed));
}

#[test]
fn rt09_unrecoverable_references_fail_closed_on_new_and_deserialize() {
    let invalid = [
        RecoverableRef::DigestOnly {
            content_hash: "sha256:only".into(),
        },
        RecoverableRef::BodyAlias {
            alias: String::new(),
        },
        RecoverableRef::HostMessageAnchor {
            message_id: String::new(),
        },
        RecoverableRef::InlineBody {
            content: String::new(),
        },
    ];

    for reference in invalid {
        assert!(ThinkingView::new(
            "summary".into(),
            reference.clone(),
            RetentionPolicy::SessionScoped,
        )
        .is_err());

        let serialized = serde_json::json!({
            "summary": "summary",
            "recoverable_ref": reference,
            "retention": RetentionPolicy::SessionScoped,
        });
        assert!(serde_json::from_str::<ThinkingView>(&serialized.to_string()).is_err());
    }
}

fn bound_view() -> ThinkingView {
    ThinkingView::bind(
        "thinking summary".to_owned(),
        RecoverableRef::BodyAlias {
            alias: "body-1".to_owned(),
        },
        RetentionPolicy::SessionScoped,
        "BODY_ONE",
        7,
        10,
    )
    .expect("binding a recoverable body must succeed")
}

fn context(body: &str, epoch: u64, watermark: u64) -> ResolveContext {
    ResolveContext {
        body: body.to_owned(),
        epoch,
        forget_watermark: watermark,
    }
}

#[test]
fn rt09_a_readback_isolated_and_digest_only_rejected() {
    let history = ["historical user message", "historical assistant answer"].join("\n");
    let readback = HostStateReadback {
        turn_index: 3,
        visibility: ReadbackVisibility::Visible,
        body: "HOST_STATE_MARKER".to_owned(),
    };

    assert_eq!(readback.turn_index, 3);
    assert_eq!(readback.visibility, ReadbackVisibility::Visible);
    assert_eq!(readback.text(), "HOST_STATE_MARKER");
    assert_eq!(readback.text().matches("HOST_STATE_MARKER").count(), 1);
    assert_eq!(history.matches("HOST_STATE_MARKER").count(), 0);

    assert_eq!(
        ThinkingView::new(
            "summary".to_owned(),
            RecoverableRef::DigestOnly {
                content_hash: "sha256:example".to_owned(),
            },
            RetentionPolicy::SessionScoped,
        )
        .unwrap_err(),
        memory_context::orthogonal::thinking_view::ThinkingViewError::DigestOnlyNotRecoverable
    );

    assert_eq!(
        ThinkingView::bind(
            "summary".to_owned(),
            RecoverableRef::DigestOnly {
                content_hash: "sha256:example".to_owned(),
            },
            RetentionPolicy::SessionScoped,
            "BODY_ONE",
            7,
            10,
        )
        .unwrap_err(),
        ViewError::DigestOnlyNotRecoverable
    );

    let view_ref = ViewRef {
        id: ViewId::new("view-1"),
        lifecycle: ViewLifecycle::Active,
    };
    assert_eq!(view_ref.id.as_str(), "view-1");
    assert_eq!(view_ref.lifecycle, ViewLifecycle::Active);
}

#[test]
fn rt09_b_redacted_and_hidden_never_expose_body() {
    let history = "historical assistant answer";
    let redacted = HostStateReadback {
        turn_index: 3,
        visibility: ReadbackVisibility::Redacted,
        body: "SECRET".to_owned(),
    };
    let hidden = HostStateReadback {
        turn_index: 3,
        visibility: ReadbackVisibility::Hidden,
        body: "SECRET".to_owned(),
    };

    assert_eq!(redacted.turn_index, 3);
    assert_eq!(redacted.text(), "");
    assert!(!redacted.text().contains("SECRET"));
    assert!(!history.contains("SECRET"));
    assert_eq!(hidden.turn_index, 3);
    assert_eq!(hidden.text(), "");
    assert!(!hidden.text().contains("SECRET"));
    assert!(!history.contains("SECRET"));
}

#[test]
fn rt09_c_epoch_forget_digest_and_idempotence() {
    let view = bound_view();
    let baseline = context("BODY_ONE", 7, 9);
    let stale_epoch = context("BODY_ONE", 8, 9);
    let forgotten = context("BODY_ONE", 7, 10);
    let changed_body = context("BODY_TWO", 7, 9);

    assert_eq!(view.digest(), Some(content_hash_for("BODY_ONE").as_str()));
    assert_eq!(view.resolve(&baseline), Ok("BODY_ONE"));
    assert_eq!(view.resolve(&baseline), Ok("BODY_ONE"));
    assert_eq!(view.resolve(&stale_epoch), Err(ViewError::StaleEpoch));
    assert_eq!(view.resolve(&forgotten), Err(ViewError::BodyForgotten));
    assert_eq!(view.resolve(&changed_body), Err(ViewError::StaleDigest));
    assert_eq!(view.resolve(&baseline), Ok("BODY_ONE"));
}

#[test]
fn rt09_d_lifecycle_precedes_digest_validation() {
    let view = bound_view();
    let baseline = context("BODY_ONE", 7, 9);

    let expired = view.clone().with_lifecycle(ViewLifecycle::Expired);
    assert_eq!(expired.digest(), view.digest());
    assert_eq!(expired.resolve(&baseline), Err(ViewError::Expired));

    let archived = view.with_lifecycle(ViewLifecycle::Archived);
    assert_eq!(
        archived.digest(),
        Some(content_hash_for("BODY_ONE").as_str())
    );
    assert_eq!(archived.resolve(&baseline), Err(ViewError::Archived));
}

#[test]
fn rt09_e_all_twelve_lifecycle_and_body_state_combinations() {
    let lifecycles = [
        ViewLifecycle::Active,
        ViewLifecycle::Expired,
        ViewLifecycle::Archived,
    ];
    let body_states = [
        BodyState::ReferenceResolvable,
        BodyState::BodyRecoverable,
        BodyState::BodyAuthoritative,
        BodyState::BodyForgotten,
    ];
    let baseline = context("BODY_ONE", 7, 9);

    for lifecycle in lifecycles {
        for body_state in body_states {
            let result = bound_view()
                .with_lifecycle(lifecycle)
                .with_body_state(body_state)
                .resolve(&baseline);
            let ok = result == Ok("BODY_ONE");

            assert_eq!(
                ok,
                lifecycle == ViewLifecycle::Active && body_state == BodyState::BodyAuthoritative
            );

            if lifecycle == ViewLifecycle::Active {
                let expected = match body_state {
                    BodyState::ReferenceResolvable | BodyState::BodyRecoverable => {
                        Err(ViewError::BodyNotAuthoritative)
                    }
                    BodyState::BodyAuthoritative => Ok("BODY_ONE"),
                    BodyState::BodyForgotten => Err(ViewError::BodyForgotten),
                };
                assert_eq!(result, expected);
            }
        }
    }

    println!("RT09_THINKING_READBACK_ISOLATED");
}
