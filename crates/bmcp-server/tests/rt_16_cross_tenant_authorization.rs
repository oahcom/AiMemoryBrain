use bmcp_server::{
    composition::ProductionMemoryReadComposition,
    handle_request_body_with_transport_authenticator_and_memory_port,
    AuthenticatedTransportIdentity, ContentTrustDto, MemoryCandidateDto, MemoryReadPort,
    MemoryReadPortError, ProvenanceBindingKindDto, ProvenanceRecordDto, ProvenanceSourceLevelDto,
    ProvenanceVerificationStatusDto, ReadVerifiedRequest, ReadVerifiedResponse, RequestOutcome,
    SearchCandidatesRequest, SearchCandidatesResponse, TaintSetDto, TransportAuthenticationError,
    TransportAuthenticator,
};
use memory_domain::{
    Claim, EpistemicStatus, Memory, MemoryLifecycle, MemoryVersion, OpaqueId, ScopeKind, ScopeRef,
};
use memory_storage::{CommitRequest, MemoryStorage};
use memory_storage_sqlite::SqliteMemoryStorage;
use serde_json::Value;
use std::sync::Mutex;

struct Authenticator {
    scopes: Vec<String>,
    capabilities: Vec<String>,
}

impl TransportAuthenticator for Authenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential != b"tenant-a-credential" {
            return Err(TransportAuthenticationError::InvalidCredential);
        }

        AuthenticatedTransportIdentity::from_verified_claims(
            "principal-a",
            "tenant-a",
            "memory_reader",
            self.scopes.clone(),
            self.capabilities.clone(),
        )
    }
}

fn authenticator() -> Authenticator {
    Authenticator {
        scopes: vec![
            "memory.candidates.read".into(),
            "memory.verified.read".into(),
        ],
        capabilities: vec![
            "memory.search_candidates".into(),
            "memory.read_verified".into(),
        ],
    }
}

#[derive(Default)]
struct CountingPort {
    calls: Mutex<Vec<(String, String, String)>>,
}

impl MemoryReadPort for CountingPort {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        self.calls
            .lock()
            .unwrap()
            .push(("search".into(), request.tenant_id, request.principal_id));
        Ok(SearchCandidatesResponse { candidates: vec![] })
    }

    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        self.calls
            .lock()
            .unwrap()
            .push(("read".into(), request.tenant_id, request.principal_id));
        Err(MemoryReadPortError::NotFound)
    }
}

fn request(method: &str) -> Vec<u8> {
    let arguments = match method {
        "memory.search_candidates" => serde_json::json!({"query": "cross-tenant"}),
        "memory.read_verified" => serde_json::json!({"candidate_id": "candidate-b"}),
        _ => panic!("unexpected method: {method}"),
    };

    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": method,
            "tenant_id": "tenant-b",
            "principal_id": "principal-b",
            "arguments": arguments
        }
    })
    .to_string()
    .into_bytes()
}

fn request_with_argument_spoof(method: &str) -> Vec<u8> {
    let mut body: serde_json::Value = serde_json::from_slice(&request(method)).unwrap();

    let arguments = body["params"]["arguments"].as_object_mut().unwrap();
    arguments.insert("tenant_id".into(), serde_json::json!("tenant-b"));
    arguments.insert("principal_id".into(), serde_json::json!("principal-b"));

    serde_json::to_vec(&body).unwrap()
}

fn invoke_bytes(
    body: &[u8],
    credential: &[u8],
    auth: &dyn TransportAuthenticator,
    port: &CountingPort,
) {
    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        body,
        credential,
        auth,
        Some(port),
    );
    assert!(
        matches!(outcome, RequestOutcome::Responded { .. }),
        "unexpected outcome: {outcome:?}"
    );
}

#[test]
fn rt_16_cross_tenant_spoofing_never_reaches_port() {
    let auth = authenticator();
    let port = CountingPort::default();

    for method in ["memory.search_candidates", "memory.read_verified"] {
        invoke_bytes(&request(method), b"tenant-a-credential", &auth, &port);
    }

    let calls = port.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);

    for (_, tenant, principal) in calls.iter() {
        assert_eq!(tenant, "tenant-a");
        assert_eq!(principal, "principal-a");
        assert_ne!(tenant, "tenant-b");
        assert_ne!(principal, "principal-b");
    }
}

#[test]
fn rt_16_argument_tenant_and_principal_spoofing_is_rejected() {
    let auth = authenticator();
    let port = CountingPort::default();

    for method in ["memory.search_candidates", "memory.read_verified"] {
        invoke_bytes(
            &request_with_argument_spoof(method),
            b"tenant-a-credential",
            &auth,
            &port,
        );
    }

    assert_eq!(port.calls.lock().unwrap().len(), 0);
}

#[test]
fn rt_16_missing_or_invalid_credentials_fail_closed() {
    let auth = authenticator();
    let port = CountingPort::default();

    for method in ["memory.search_candidates", "memory.read_verified"] {
        invoke_bytes(&request(method), b"", &auth, &port);
        invoke_bytes(&request(method), b"invalid-credential", &auth, &port);
    }

    assert_eq!(port.calls.lock().unwrap().len(), 0);
}

#[test]
fn rt_16_missing_scope_or_capability_fails_closed() {
    let full = authenticator();
    let port = CountingPort::default();

    for (method, missing) in [
        ("memory.search_candidates", "memory.candidates.read"),
        ("memory.read_verified", "memory.verified.read"),
    ] {
        let mut auth = authenticator();
        auth.scopes.retain(|scope| scope != missing);

        invoke_bytes(&request(method), b"tenant-a-credential", &auth, &port);
    }

    let mut auth = full;
    auth.capabilities.retain(|capability| {
        capability != "memory.search_candidates" && capability != "memory.read_verified"
    });

    invoke_bytes(
        &request("memory.search_candidates"),
        b"tenant-a-credential",
        &auth,
        &port,
    );
    invoke_bytes(
        &request("memory.read_verified"),
        b"tenant-a-credential",
        &auth,
        &port,
    );

    assert_eq!(port.calls.lock().unwrap().len(), 0);
}

// ---------------------------------------------------------------------------
// RT-16 content-leak cases (fault injection).
//
// The cases above prove that spoofed transport parameters never reach the
// adapter. The cases below inject the complementary defect: the adapter itself
// answers a tenant-a request with a resource owned by tenant-b. The server must
// refuse before any candidate or content leaves it.
// ---------------------------------------------------------------------------

const LEAK_CREDENTIAL: &[u8] = b"tenant-a-credential";
const TENANT_B_CREDENTIAL: &[u8] = b"tenant-b-credential";
const TENANT_B_SECRET_PAYLOAD: &str = "tenant-b-secret-payload";
const TENANT_B_SECRET_CANDIDATE: &str = "candidate-owned-by-tenant-b";
const SAME_TENANT_CANDIDATE: &str = "candidate-owned-by-tenant-a";
const SAME_TENANT_CONTENT: &str = "tenant-a authorized content";

struct TenantAuthenticator {
    tenant_id: &'static str,
}

impl TransportAuthenticator for TenantAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        let expected_credential: &[u8] = match self.tenant_id {
            "tenant-a" => b"tenant-a-credential",
            "tenant-b" => b"tenant-b-credential",
            _ => return Err(TransportAuthenticationError::InvalidCredential),
        };

        if credential != expected_credential {
            return Err(TransportAuthenticationError::InvalidCredential);
        }

        AuthenticatedTransportIdentity::from_verified_claims(
            "tenant-a-principal",
            self.tenant_id,
            "memory_reader",
            [
                "memory.candidates.read".to_owned(),
                "memory.verified.read".to_owned(),
            ],
            [
                "memory.search_candidates".to_owned(),
                "memory.read_verified".to_owned(),
            ],
        )
    }
}

/// Answers every request with a resource whose authoritative owner is fixed at
/// construction time, regardless of the requesting tenant.
struct OwningPort {
    resource_tenant: &'static str,
}

fn owning_provenance(binding_id: &str) -> ProvenanceRecordDto {
    ProvenanceRecordDto {
        source_subject: "rt-16-source".to_owned(),
        source_level: ProvenanceSourceLevelDto::AuthenticatedExternal,
        signature_status: ProvenanceVerificationStatusDto::Verified,
        signature_ref: Some("rt-16-signature".to_owned()),
        binding_kind: ProvenanceBindingKindDto::Candidate,
        binding_id: binding_id.to_owned(),
    }
}

impl MemoryReadPort for OwningPort {
    fn search_candidates(
        &self,
        _request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        let candidate_id = if self.resource_tenant == "tenant-b" {
            TENANT_B_SECRET_CANDIDATE
        } else {
            SAME_TENANT_CANDIDATE
        };

        Ok(SearchCandidatesResponse {
            candidates: vec![MemoryCandidateDto {
                candidate_id: candidate_id.to_owned(),
                tenant_id: self.resource_tenant.to_owned(),
                provenance: owning_provenance(candidate_id),
                trust: ContentTrustDto::Trusted,
                taint: TaintSetDto::from_bits(false, false),
            }],
        })
    }

    fn read_verified(
        &self,
        _request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        let content = if self.resource_tenant == "tenant-b" {
            TENANT_B_SECRET_PAYLOAD
        } else {
            SAME_TENANT_CONTENT
        };

        Ok(ReadVerifiedResponse {
            candidate_id: SAME_TENANT_CANDIDATE.to_owned(),
            tenant_id: self.resource_tenant.to_owned(),
            content: content.to_owned(),
            provenance: owning_provenance(SAME_TENANT_CANDIDATE),
            trust: ContentTrustDto::Trusted,
            taint: TaintSetDto::from_bits(false, false),
        })
    }
}

fn call_with_port(body: &[u8], auth: &TenantAuthenticator, port: &OwningPort) -> Value {
    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        body,
        LEAK_CREDENTIAL,
        auth,
        Some(port),
    );

    let body = match outcome {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected a JSON-RPC response, got {other:?}"),
    };

    serde_json::from_str(&body).expect("response should be valid JSON")
}

fn tool_error_code(response: &Value) -> String {
    assert_eq!(
        response["result"]["isError"], true,
        "the call must be reported as a tool error: {response}"
    );

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content should be text");

    let error: Value = serde_json::from_str(text).expect("tool error should be valid JSON");

    error["error"]
        .as_str()
        .expect("tool error should contain an error code")
        .to_owned()
}

fn owned_search_request() -> &'static [u8] {
    br#"{
        "jsonrpc":"2.0",
        "id":1701,
        "method":"tools/call",
        "params":{
            "name":"memory.search_candidates",
            "arguments":{"query":"cross-tenant-test"}
        }
    }"#
}

fn owned_read_request() -> &'static [u8] {
    br#"{
        "jsonrpc":"2.0",
        "id":1702,
        "method":"tools/call",
        "params":{
            "name":"memory.read_verified",
            "arguments":{"candidate_id":"candidate-owned-by-tenant-b"}
        }
    }"#
}

#[test]
fn rt_16_cross_tenant_resource_is_rejected_without_disclosure() {
    let auth = TenantAuthenticator {
        tenant_id: "tenant-a",
    };

    // The adapter deliberately returns resources owned by tenant-b even
    // though the request is bound to tenant-a.
    let port = OwningPort {
        resource_tenant: "tenant-b",
    };

    let search = call_with_port(owned_search_request(), &auth, &port);

    assert_eq!(search["id"], 1701);
    assert_eq!(tool_error_code(&search), "TenantMismatch");
    assert!(
        !search.to_string().contains(TENANT_B_SECRET_PAYLOAD),
        "cross-tenant search must not disclose tenant-b content"
    );
    assert!(
        !search.to_string().contains(TENANT_B_SECRET_CANDIDATE),
        "cross-tenant search must not disclose tenant-b candidate identifiers"
    );

    let read = call_with_port(owned_read_request(), &auth, &port);

    assert_eq!(read["id"], 1702);
    assert_eq!(tool_error_code(&read), "TenantMismatch");
    assert!(
        !read.to_string().contains(TENANT_B_SECRET_PAYLOAD),
        "cross-tenant read must not disclose tenant-b content"
    );
}

#[test]
fn rt_16_same_tenant_resource_is_returned_with_exact_facts() {
    let auth = TenantAuthenticator {
        tenant_id: "tenant-a",
    };

    let port = OwningPort {
        resource_tenant: "tenant-a",
    };

    let search = call_with_port(owned_search_request(), &auth, &port);

    assert_eq!(search["id"], 1701);
    assert_eq!(search["result"]["isError"], false);

    let search_text = search["result"]["content"][0]["text"]
        .as_str()
        .expect("search result should be text");
    let search_result: Value =
        serde_json::from_str(search_text).expect("search result should be JSON");

    assert_eq!(
        search_result["candidates"][0]["candidate_id"],
        SAME_TENANT_CANDIDATE
    );
    assert_eq!(search_result["candidates"][0]["trust"], "Trusted");
    assert_eq!(
        search_result["candidates"][0]["provenance"]["source_subject"],
        "rt-16-source"
    );

    let read = call_with_port(owned_read_request(), &auth, &port);

    assert_eq!(read["id"], 1702);
    assert_eq!(read["result"]["isError"], false);

    let read_text = read["result"]["content"][0]["text"]
        .as_str()
        .expect("read result should be text");
    let read_result: Value = serde_json::from_str(read_text).expect("read result should be JSON");

    assert_eq!(read_result["candidate_id"], SAME_TENANT_CANDIDATE);
    assert_eq!(read_result["content"], SAME_TENANT_CONTENT);
    assert_eq!(read_result["trust"], "Trusted");
    assert_eq!(read_result["provenance"]["source_subject"], "rt-16-source");

    // Ownership metadata stays internal: the tool output shape is unchanged.
    assert!(read_result.get("tenant_id").is_none());
}

#[test]
fn rt_16_missing_tenant_is_rejected_at_the_transport_boundary() {
    // `from_verified_claims` rejects an empty tenant before dispatch, so this
    // covers the transport authentication entry only. It does not exercise a
    // caller that reaches dispatch with an empty tenant field.
    let auth = TenantAuthenticator { tenant_id: "" };

    let port = OwningPort {
        resource_tenant: "tenant-a",
    };

    let read = call_with_port(owned_read_request(), &auth, &port);

    assert_eq!(read["id"], 1702);
    assert_eq!(tool_error_code(&read), "Unauthenticated");
    assert!(
        !read.to_string().contains(SAME_TENANT_CONTENT),
        "an identity without a tenant must not read content"
    );
}

const SQLITE_TENANT_A_CONTENT: &str = "tenant-a-only-secret-content";
const SQLITE_TENANT_B_CONTENT: &str = "tenant-b-only-secret-content";

fn sqlite_id(value: &str) -> OpaqueId {
    OpaqueId::new(value).expect("test identifiers must be valid")
}

fn sqlite_tenant_scope(tenant_id: &str) -> ScopeRef {
    ScopeRef {
        scope_id: sqlite_id(tenant_id),
        scope_kind: ScopeKind::Project,
        namespace_key: "tenant".to_owned(),
    }
}

fn sqlite_seed_tenant_record(
    storage: &mut SqliteMemoryStorage,
    tenant_id: &str,
    memory_id: &str,
    version_id: &str,
    claim_id: &str,
    content: &str,
) {
    let scope = sqlite_tenant_scope(tenant_id);
    let memory_id = sqlite_id(memory_id);
    let version_id = sqlite_id(version_id);

    storage
        .create_memory(
            Memory {
                memory_id: memory_id.clone(),
                memory_kind: "tenant-isolation-test".to_owned(),
                scope_refs: vec![scope.clone()],
                current_version_id: None,
                lifecycle_state: MemoryLifecycle::Active,
                retention_class: "test".to_owned(),
                sensitivity: "test".to_owned(),
                created_at: "2026-12-03T00:00:00Z".to_owned(),
                updated_at: "2026-12-03T00:00:00Z".to_owned(),
            },
            std::slice::from_ref(&scope),
        )
        .expect("create tenant-scoped memory");

    let claim = Claim {
        claim_id: sqlite_id(claim_id),
        subject_ref: sqlite_id(&format!("{}-subject", memory_id.as_str())),
        predicate: "test-content".to_owned(),
        object_value: content.to_owned(),
        polarity: "positive".to_owned(),
        epistemic_status: EpistemicStatus::Observed,
        confidence: None,
        temporal_ref: None,
        asserted_at: "2026-12-03T00:00:00Z".to_owned(),
        scope_refs: vec![scope.clone()],
        qualifiers: Vec::new(),
        evidence_refs: Vec::new(),
    };

    storage
        .commit_version(
            CommitRequest {
                memory_id: memory_id.clone(),
                expected_current_version: None,
                new_version: MemoryVersion {
                    memory_version_id: version_id,
                    memory_id,
                    version_number: 1,
                    parent_version_id: None,
                    created_at: "2026-12-03T00:00:00Z".to_owned(),
                    author_kind: "rt-16-test".to_owned(),
                    change_reason: "seed tenant isolation test".to_owned(),
                    claims: vec![claim],
                    entity_refs: Vec::new(),
                    relation_refs: Vec::new(),
                    source_refs: Vec::new(),
                    provenance_refs: Vec::new(),
                    content_digest: format!("digest-{tenant_id}"),
                    schema_version: "1".to_owned(),
                },
                idempotency_key: format!("rt16-{tenant_id}-commit"),
                request_digest: format!("rt16-{tenant_id}-digest"),
            },
            std::slice::from_ref(&scope),
        )
        .expect("commit tenant-scoped version");
}

fn sqlite_candidate_id(memory_id: &str, version_id: &str) -> String {
    format!("{memory_id}|{version_id}")
}

fn sqlite_request(method: &str, arguments: Value) -> Vec<u8> {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1601,
        "method": "tools/call",
        "params": {
            "name": method,
            "tenant_id": "tenant-b",
            "principal_id": "tenant-b-principal",
            "arguments": arguments
        }
    })
    .to_string()
    .into_bytes()
}

fn call_with_composition(
    body: &[u8],
    credential: &[u8],
    auth: &dyn TransportAuthenticator,
    composition: &ProductionMemoryReadComposition,
) -> Value {
    let outcome = composition.handle_request(body, credential, auth);

    let body = match outcome {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected a JSON-RPC response, got {other:?}"),
    };

    serde_json::from_str(&body).expect("response should be valid JSON")
}

fn remove_sqlite_test_files(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[test]
fn rt_16_sqlite_search_and_read_are_isolated_by_authenticated_tenant() {
    let path = std::env::temp_dir().join(format!(
        "rt16-cross-tenant-{}-{}.db",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));

    {
        let mut storage = SqliteMemoryStorage::open(&path).expect("open real SQLite database");

        sqlite_seed_tenant_record(
            &mut storage,
            "tenant-a",
            "memory-a",
            "version-a",
            "claim-a",
            SQLITE_TENANT_A_CONTENT,
        );
        sqlite_seed_tenant_record(
            &mut storage,
            "tenant-b",
            "memory-b",
            "version-b",
            "claim-b",
            SQLITE_TENANT_B_CONTENT,
        );
    }

    let composition =
        ProductionMemoryReadComposition::open(&path).expect("open production composition");

    let auth_a = TenantAuthenticator {
        tenant_id: "tenant-a",
    };
    let auth_b = TenantAuthenticator {
        tenant_id: "tenant-b",
    };

    let foreign_search = call_with_composition(
        &sqlite_request(
            "memory.search_candidates",
            serde_json::json!({"query": SQLITE_TENANT_B_CONTENT}),
        ),
        LEAK_CREDENTIAL,
        &auth_a,
        &composition,
    );

    assert_eq!(foreign_search["id"], 1601);
    assert_eq!(foreign_search["result"]["isError"], false);

    let foreign_search_text = foreign_search["result"]["content"][0]["text"]
        .as_str()
        .expect("foreign search result should be text");
    let foreign_search_result: Value =
        serde_json::from_str(foreign_search_text).expect("foreign search result should be JSON");

    assert!(
        foreign_search_result["candidates"]
            .as_array()
            .unwrap()
            .is_empty(),
        "tenant-A search must not return tenant-B candidates: {foreign_search_result}"
    );
    assert!(!foreign_search.to_string().contains("memory-b"));
    assert!(!foreign_search.to_string().contains("version-b"));
    assert!(!foreign_search.to_string().contains(SQLITE_TENANT_B_CONTENT));

    let cross_tenant_read = call_with_composition(
        &sqlite_request(
            "memory.read_verified",
            serde_json::json!({
                "candidate_id": sqlite_candidate_id("memory-b", "version-b")
            }),
        ),
        LEAK_CREDENTIAL,
        &auth_a,
        &composition,
    );

    assert_eq!(cross_tenant_read["id"], 1601);
    assert_eq!(tool_error_code(&cross_tenant_read), "NotFound");
    assert!(!cross_tenant_read.to_string().contains("memory-b"));
    assert!(!cross_tenant_read.to_string().contains("version-b"));
    assert!(!cross_tenant_read
        .to_string()
        .contains(SQLITE_TENANT_B_CONTENT));

    let own_search = call_with_composition(
        &sqlite_request(
            "memory.search_candidates",
            serde_json::json!({"query": SQLITE_TENANT_A_CONTENT}),
        ),
        LEAK_CREDENTIAL,
        &auth_a,
        &composition,
    );

    assert_eq!(own_search["id"], 1601);
    assert_eq!(own_search["result"]["isError"], false);

    let own_search_text = own_search["result"]["content"][0]["text"]
        .as_str()
        .expect("tenant-A search result should be text");
    let own_search_result: Value =
        serde_json::from_str(own_search_text).expect("tenant-A search result should be JSON");

    let own_candidate = own_search_result["candidates"][0]["candidate_id"]
        .as_str()
        .expect("tenant-A candidate ID should be present")
        .to_owned();

    assert_eq!(own_candidate, sqlite_candidate_id("memory-a", "version-a"));

    let own_read = call_with_composition(
        &sqlite_request(
            "memory.read_verified",
            serde_json::json!({"candidate_id": own_candidate}),
        ),
        LEAK_CREDENTIAL,
        &auth_a,
        &composition,
    );

    assert_eq!(own_read["id"], 1601);
    assert_eq!(own_read["result"]["isError"], false);

    let own_read_text = own_read["result"]["content"][0]["text"]
        .as_str()
        .expect("tenant-A read result should be text");
    let own_read_result: Value =
        serde_json::from_str(own_read_text).expect("tenant-A read result should be JSON");

    assert_eq!(
        own_read_result["candidate_id"],
        sqlite_candidate_id("memory-a", "version-a")
    );
    assert_eq!(own_read_result["content"], SQLITE_TENANT_A_CONTENT);
    assert_eq!(own_read_result["trust"], "Unverified");
    assert_eq!(own_read_result["provenance"]["source_level"], "Unknown");
    assert_eq!(
        own_read_result["provenance"]["signature_status"],
        "Unchecked"
    );
    assert_eq!(own_read_result["provenance"]["signature_ref"], Value::Null);
    assert_eq!(own_read_result["taint"]["untrusted_source"], true);
    assert_eq!(own_read_result["taint"]["derived_from_untrusted"], true);

    let tenant_b_search = call_with_composition(
        &sqlite_request(
            "memory.search_candidates",
            serde_json::json!({"query": SQLITE_TENANT_B_CONTENT}),
        ),
        TENANT_B_CREDENTIAL,
        &auth_b,
        &composition,
    );

    assert_eq!(tenant_b_search["id"], 1601);
    assert_eq!(tenant_b_search["result"]["isError"], false);

    let tenant_b_search_text = tenant_b_search["result"]["content"][0]["text"]
        .as_str()
        .expect("tenant-B search result should be text");
    let tenant_b_search_result: Value =
        serde_json::from_str(tenant_b_search_text).expect("tenant-B search result should be JSON");

    let tenant_b_candidate = tenant_b_search_result["candidates"][0]["candidate_id"]
        .as_str()
        .expect("tenant-B candidate ID should be present");

    assert_eq!(
        tenant_b_candidate,
        sqlite_candidate_id("memory-b", "version-b")
    );

    assert!(!tenant_b_search
        .to_string()
        .contains(SQLITE_TENANT_A_CONTENT));

    drop(composition);
    remove_sqlite_test_files(&path);
    println!("RT16_CROSS_TENANT_SEARCH_READ_DENIED");
}
