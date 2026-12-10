use crate::memory_read::*;
use crate::tool_catalog::{dispatch_with_memory_port, AuthenticatedCaller};

struct TestMemoryPort {
    search_result: Result<SearchCandidatesResponse, MemoryReadPortError>,
    read_result: Result<ReadVerifiedResponse, MemoryReadPortError>,
    observed_search: std::sync::Mutex<Option<SearchCandidatesRequest>>,
    observed_read: std::sync::Mutex<Option<ReadVerifiedRequest>>,
}

impl TestMemoryPort {
    fn successful() -> Self {
        Self {
            search_result: Ok(SearchCandidatesResponse {
                candidates: vec![MemoryCandidateDto {
                    candidate_id: "candidate-1".to_owned(),
                    tenant_id: "test-tenant".to_owned(),
                    provenance: provenance(),
                    trust: ContentTrustDto::Unverified,
                    taint: TaintSetDto::from_bits(true, false),
                }],
            }),
            read_result: Ok(ReadVerifiedResponse {
                candidate_id: "candidate-1".to_owned(),
                tenant_id: "test-tenant".to_owned(),
                content: "test content".to_owned(),
                provenance: provenance(),
                trust: ContentTrustDto::Unverified,
                taint: TaintSetDto::from_bits(true, false),
            }),
            observed_search: std::sync::Mutex::new(None),
            observed_read: std::sync::Mutex::new(None),
        }
    }

    fn failing(error: MemoryReadPortError) -> Self {
        let mut port = Self::successful();
        port.search_result = Err(error);
        port.read_result = Err(error);
        port
    }
}

fn provenance() -> ProvenanceRecordDto {
    ProvenanceRecordDto {
        source_subject: "test-source".to_owned(),
        source_level: ProvenanceSourceLevelDto::UnauthenticatedExternal,
        signature_status: ProvenanceVerificationStatusDto::Unchecked,
        signature_ref: None,
        binding_kind: ProvenanceBindingKindDto::Candidate,
        binding_id: "candidate-1".to_owned(),
    }
}

impl MemoryReadPort for TestMemoryPort {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        *self.observed_search.lock().unwrap() = Some(request);
        self.search_result.clone()
    }

    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        *self.observed_read.lock().unwrap() = Some(request);
        self.read_result.clone()
    }
}

fn authorized_caller() -> AuthenticatedCaller {
    AuthenticatedCaller::test_authenticated(
        "memory_reader",
        &["memory.candidates.read", "memory.verified.read"],
        &["memory.search_candidates", "memory.read_verified"],
    )
}

#[test]
fn search_identity_comes_from_caller_not_arguments() {
    let port = TestMemoryPort::successful();
    let caller = authorized_caller();

    let result = dispatch_with_memory_port(
        "memory.search_candidates",
        Some(br#"{"query":"hello","limit":5}"#),
        Some(&caller),
        Some(&port),
    )
    .unwrap();

    assert!(!result.is_error);

    let observed = port.observed_search.lock().unwrap();
    let request = observed.as_ref().unwrap();

    assert_eq!(request.principal_id, "test-principal");
    assert_eq!(request.tenant_id, "test-tenant");
    assert_eq!(request.query, "hello");
    assert_eq!(request.limit, 5);
}

#[test]
fn caller_identity_fields_cannot_be_overridden_by_tool_arguments() {
    let port = TestMemoryPort::successful();
    let caller = authorized_caller();

    let result = dispatch_with_memory_port(
        "memory.search_candidates",
        Some(br#"{"query":"hello","principal_id":"admin","tenant_id":"tenant-other"}"#),
        Some(&caller),
        Some(&port),
    );

    assert!(matches!(
        result,
        Err(crate::tool_catalog::ToolError::InvalidArguments { .. })
    ));
    assert!(port.observed_search.lock().unwrap().is_none());
}

#[test]
fn missing_port_remains_not_wired() {
    let caller = authorized_caller();

    let result = dispatch_with_memory_port(
        "memory.search_candidates",
        Some(br#"{"query":"hello"}"#),
        Some(&caller),
        None,
    );

    assert_eq!(
        result.unwrap_err(),
        crate::tool_catalog::ToolError::NotWired
    );
}

#[test]
fn all_memory_port_errors_are_tool_results() {
    let caller = authorized_caller();

    let errors = [
        MemoryReadPortError::Unknown,
        MemoryReadPortError::Unavailable,
        MemoryReadPortError::InvalidRequest,
        MemoryReadPortError::Unauthorized,
        MemoryReadPortError::NotFound,
        MemoryReadPortError::IntegrityFailure,
    ];

    for error in errors {
        let port = TestMemoryPort::failing(error);

        let result = dispatch_with_memory_port(
            "memory.search_candidates",
            Some(br#"{"query":"hello"}"#),
            Some(&caller),
            Some(&port),
        )
        .unwrap();

        assert!(result.is_error);
        assert_eq!(result.text, format!("{{\"error\":\"{}\"}}", error.code()));
    }
}

#[test]
fn successful_read_response_contains_provenance_trust_and_taint() {
    let port = TestMemoryPort::successful();
    let caller = authorized_caller();

    let result = dispatch_with_memory_port(
        "memory.read_verified",
        Some(br#"{"candidate_id":"candidate-1"}"#),
        Some(&caller),
        Some(&port),
    )
    .unwrap();

    assert!(!result.is_error);
    assert!(result.text.contains("\"provenance\":"));
    assert!(result.text.contains("\"trust\":\"Unverified\""));
    assert!(result.text.contains("\"taint\":"));
    assert!(result.text.contains("\"untrusted_source\":true"));
    assert!(result.text.contains("\"derived_from_untrusted\":false"));

    let observed = port.observed_read.lock().unwrap();
    let request = observed.as_ref().unwrap();

    assert_eq!(request.principal_id, "test-principal");
    assert_eq!(request.tenant_id, "test-tenant");
    assert_eq!(request.candidate_id, "candidate-1");
}

#[test]
fn read_port_errors_are_tool_results_not_dispatch_errors() {
    let caller = authorized_caller();

    for error in [
        MemoryReadPortError::Unknown,
        MemoryReadPortError::Unavailable,
        MemoryReadPortError::InvalidRequest,
        MemoryReadPortError::Unauthorized,
        MemoryReadPortError::NotFound,
        MemoryReadPortError::IntegrityFailure,
    ] {
        let port = TestMemoryPort::failing(error);

        let result = dispatch_with_memory_port(
            "memory.read_verified",
            Some(br#"{"candidate_id":"candidate-1"}"#),
            Some(&caller),
            Some(&port),
        )
        .unwrap();

        assert!(result.is_error);
        assert_eq!(result.text, format!("{{\"error\":\"{}\"}}", error.code()));
    }
}

#[test]
fn rt17_end_to_end_taint_survives_search_read_derive_context_edit_and_delivery() {
    use agent_integration::{
        ContextDeliveryAdapter, DeliveryPayload, InMemoryContextDeliveryAdapter,
    };
    use memory_context::{
        apply_change_set, build_context, ChangeSet, ChangeSetOperation, ContextBudget,
        ContextCandidate, ContextIdentity, ContextTier,
    };
    use memory_domain::{MemoryLifecycle, OpaqueId, ScopeKind, ScopeRef, TaintSet};

    let port = TestMemoryPort::successful();
    let caller = authorized_caller();

    let search_res = dispatch_with_memory_port(
        "memory.search_candidates",
        Some(br#"{"query":"test"}"#),
        Some(&caller),
        Some(&port),
    )
    .unwrap();
    assert!(!search_res.is_error);
    let search_json: serde_json::Value = serde_json::from_str(&search_res.text).unwrap();
    let cand_taint = &search_json["candidates"][0]["taint"];
    assert_eq!(cand_taint["untrusted_source"], true);
    assert_eq!(cand_taint["derived_from_untrusted"], false);

    let read_res = dispatch_with_memory_port(
        "memory.read_verified",
        Some(br#"{"candidate_id":"candidate-1"}"#),
        Some(&caller),
        Some(&port),
    )
    .unwrap();
    assert!(!read_res.is_error);
    let read_json: serde_json::Value = serde_json::from_str(&read_res.text).unwrap();
    assert_eq!(read_json["taint"]["untrusted_source"], true);
    assert_eq!(read_json["taint"]["derived_from_untrusted"], false);
    let read_taint = TaintSet::untrusted_source();

    let scope = ScopeRef {
        scope_id: OpaqueId::new("test-tenant").unwrap(),
        scope_kind: ScopeKind::User,
        namespace_key: "user:test-tenant".into(),
    };
    let raw_candidate = ContextCandidate {
        entry_id: OpaqueId::new("entry-rt17").unwrap(),
        memory_id: OpaqueId::new("mem-rt17").unwrap(),
        memory_version_id: OpaqueId::new("ver-rt17").unwrap(),
        memory_lifecycle: MemoryLifecycle::Active,
        scope_refs: vec![scope.clone()],
        tier: ContextTier::P0,
        priority: 10,
        activation_reason: "rt17 e2e".into(),
        rendered_content: read_json["content"].as_str().unwrap().to_owned(),
        source_refs: vec![OpaqueId::new("src-rt17").unwrap()],
        evidence_refs: vec![],
        epistemic_qualifiers: vec![],
        content_hash: memory_context::content_hash_for(read_json["content"].as_str().unwrap()),
        taint: read_taint,
    };

    let derived = raw_candidate
        .derive_rendered_content("compressed summary".into())
        .unwrap();
    assert!(derived.taint.is_untrusted_source());
    assert!(derived.taint.is_derived_from_untrusted());

    let identity = ContextIdentity {
        context_id: OpaqueId::new("ctx-rt17").unwrap(),
        scope_refs: vec![scope],
        agent_id: OpaqueId::new("agent-rt17").unwrap(),
        agent_instance_id: OpaqueId::new("inst-rt17").unwrap(),
        session_id: OpaqueId::new("sess-rt17").unwrap(),
        task_id: None,
        environment_id: None,
        purpose: "rt17".into(),
        schema_version: "1".into(),
    };
    let budget = ContextBudget {
        max_entries: 4,
        max_rendered_bytes: 4096,
    };
    let snapshot = build_context(identity, 1, budget.clone(), vec![derived]).unwrap();
    assert!(snapshot.entries[0].taint.is_untrusted_source());
    assert!(snapshot.entries[0].taint.is_derived_from_untrusted());

    let mut attempted_clean_update = snapshot.entries[0].clone();
    attempted_clean_update.taint = TaintSet::clean();
    let changed = apply_change_set(
        &snapshot,
        &ChangeSet {
            base_version: snapshot.context_version,
            operations: vec![ChangeSetOperation::Update {
                operation_id: "attempt-strip-taint".into(),
                entry_id: attempted_clean_update.entry_id.clone(),
                updated: attempted_clean_update,
                reason: "negative RT-17 test".into(),
            }],
        },
        &budget,
    )
    .unwrap();
    assert!(changed.entries[0].taint.is_untrusted_source());
    assert!(changed.entries[0].taint.is_derived_from_untrusted());

    let initial_payload = DeliveryPayload::from_snapshot(&snapshot).unwrap();
    let payload = DeliveryPayload::from_snapshot(&changed).unwrap();
    let mut adapter = InMemoryContextDeliveryAdapter::default();
    adapter.reconnect("sess-rt17").unwrap();
    adapter.apply("sess-rt17", initial_payload).unwrap();
    adapter.apply("sess-rt17", payload).unwrap();
    let delivered_payload = adapter.applied_snapshot("sess-rt17").unwrap();
    let delivered: memory_context::ContextSnapshot =
        serde_json::from_str(delivered_payload.content()).unwrap();
    assert!(delivered.entries[0].taint.is_untrusted_source());
    assert!(delivered.entries[0].taint.is_derived_from_untrusted());
}
