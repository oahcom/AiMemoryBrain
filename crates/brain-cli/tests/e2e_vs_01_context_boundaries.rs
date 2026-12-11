use memory_context::{
    build_context, content_hash_for, ContextBudget, ContextCandidate, ContextIdentity, ContextTier,
};
use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef};

fn opaque(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("valid opaque id")
}

fn scope() -> ScopeRef {
    ScopeRef {
        scope_id: opaque("scope-context-boundary"),
        scope_kind: ScopeKind::User,
        namespace_key: "user:context-boundary".to_owned(),
    }
}

fn identity() -> ContextIdentity {
    ContextIdentity {
        context_id: opaque("context-boundary"),
        scope_refs: vec![scope()],
        agent_id: opaque("agent-boundary"),
        agent_instance_id: opaque("instance-boundary"),
        session_id: opaque("session-boundary"),
        task_id: None,
        environment_id: None,
        purpose: "E2E-VS-01 context boundary".to_owned(),
        schema_version: "1".to_owned(),
    }
}

fn candidate(rendered: &str) -> ContextCandidate {
    let source = opaque("source-context-boundary");

    ContextCandidate {
        entry_id: opaque("entry-context-boundary"),
        memory_id: opaque("memory-context-boundary"),
        memory_version_id: opaque("version-context-boundary"),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope()],
        tier: ContextTier::P0,
        priority: 0,
        activation_reason: "boundary-test".to_owned(),
        content_hash: content_hash_for(rendered),
        rendered_content: rendered.to_owned(),
        source_refs: vec![source.clone()],
        evidence_refs: vec![source],
        epistemic_qualifiers: vec![],
        taint: memory_domain::TaintSet::clean(),
    }
}

#[test]
fn e2e_vs_01_context_rejects_zero_entry_budget() {
    let result = build_context(
        identity(),
        1,
        ContextBudget {
            max_entries: 0,
            max_rendered_bytes: 65_536,
        },
        vec![candidate("context boundary payload")],
    );

    assert!(
        result.is_err(),
        "Context layer: build_context must reject one candidate when max_entries is zero"
    );
}

#[test]
fn e2e_vs_01_context_content_hash_detects_single_byte_mutation() {
    let original = "governed memory context";
    let mutated = "governed memory Context";

    let original_hash = content_hash_for(original);
    let mutated_hash = content_hash_for(mutated);

    assert_ne!(
        original_hash, mutated_hash,
        "Context layer: content_hash_for must distinguish a one-byte content mutation"
    );

    let valid_candidate = candidate(original);

    assert_eq!(
        valid_candidate.content_hash, original_hash,
        "Context layer: candidate hash must describe its exact rendered_content"
    );

    assert_ne!(
        valid_candidate.content_hash,
        content_hash_for(mutated),
        "Context layer: mutated rendered content must not retain the original digest"
    );
}
