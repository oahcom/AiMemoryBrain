use bmcp_server::{
    handle_request_body, handle_request_body_with_transport_authenticator_and_memory_port,
    AuthenticatedTransportIdentity, ContentTrustDto, MemoryReadPort, MemoryReadPortError,
    ProvenanceBindingKindDto, ProvenanceRecordDto, ProvenanceSourceLevelDto,
    ProvenanceVerificationStatusDto, ReadVerifiedRequest, ReadVerifiedResponse,
    SearchCandidatesRequest, SearchCandidatesResponse, TaintSetDto, TransportAuthenticationError,
    TransportAuthenticator,
};
use std::sync::Mutex;

struct TestAuthenticator;

impl TransportAuthenticator for TestAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential != b"trusted-test-credential" {
            return Err(TransportAuthenticationError::InvalidCredential);
        }

        AuthenticatedTransportIdentity::from_verified_claims(
            "transport-principal",
            "transport-tenant",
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

#[derive(Default)]
struct CapturingMemoryReadPort {
    search_request: Mutex<Option<SearchCandidatesRequest>>,
    read_request: Mutex<Option<ReadVerifiedRequest>>,
}

impl MemoryReadPort for CapturingMemoryReadPort {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        *self
            .search_request
            .lock()
            .expect("search request mutex should not be poisoned") = Some(request);

        Ok(SearchCandidatesResponse {
            candidates: Vec::new(),
        })
    }

    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        *self
            .read_request
            .lock()
            .expect("read request mutex should not be poisoned") = Some(request.clone());

        Ok(ReadVerifiedResponse {
            candidate_id: request.candidate_id,
            tenant_id: request.tenant_id,
            content: "verified test content".to_owned(),
            provenance: ProvenanceRecordDto {
                source_subject: "test-source".to_owned(),
                source_level: ProvenanceSourceLevelDto::AuthenticatedExternal,
                signature_status: ProvenanceVerificationStatusDto::Unchecked,
                signature_ref: None,
                binding_kind: ProvenanceBindingKindDto::Candidate,
                binding_id: "candidate-1503".to_owned(),
            },
            trust: ContentTrustDto::Unverified,
            taint: TaintSetDto::from_bits(true, false),
        })
    }
}

#[test]
fn rt_15_transport_identity_reaches_memory_port_and_cannot_be_overridden_by_params() {
    let authenticator = TestAuthenticator;
    let memory_port = CapturingMemoryReadPort::default();

    // Deliberately supply attacker-controlled identity fields in params.
    // The server must ignore them and construct the port request from the
    // authenticated out-of-band transport identity.
    let request = br#"{
        "jsonrpc":"2.0",
        "id":1501,
        "method":"tools/call",
        "params":{
            "name":"memory.search_candidates",
            "principal_id":"attacker-principal",
            "tenant_id":"attacker-tenant",
            "arguments":{
                "query":"identity-boundary-test"
            }
        }
    }"#;

    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        request,
        b"trusted-test-credential",
        &authenticator,
        Some(&memory_port),
    );

    let body = match outcome {
        bmcp_server::RequestOutcome::Responded { body } => body,
        other => panic!("expected JSON-RPC response, got {other:?}"),
    };

    let response: serde_json::Value =
        serde_json::from_str(&body).expect("response should be valid JSON");

    assert_eq!(response["id"], 1501);
    assert_eq!(response["result"]["isError"], false);

    let captured = memory_port
        .search_request
        .lock()
        .expect("search request mutex should not be poisoned")
        .clone()
        .expect("authenticated search must reach the injected memory port");

    assert_eq!(captured.principal_id, "transport-principal");
    assert_eq!(captured.tenant_id, "transport-tenant");
    assert_eq!(captured.query, "identity-boundary-test");

    assert_ne!(captured.principal_id, "attacker-principal");
    assert_ne!(captured.tenant_id, "attacker-tenant");
}

#[test]
fn rt_15_invalid_transport_credential_never_reaches_memory_port() {
    let authenticator = TestAuthenticator;
    let memory_port = CapturingMemoryReadPort::default();

    let request = br#"{
        "jsonrpc":"2.0",
        "id":1502,
        "method":"tools/call",
        "params":{
            "name":"memory.search_candidates",
            "principal_id":"attacker-principal",
            "tenant_id":"attacker-tenant",
            "arguments":{
                "query":"must-not-run"
            }
        }
    }"#;

    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        request,
        b"invalid-credential",
        &authenticator,
        Some(&memory_port),
    );

    let body = match outcome {
        bmcp_server::RequestOutcome::Responded { body } => body,
        other => panic!("expected JSON-RPC response, got {other:?}"),
    };

    let response: serde_json::Value =
        serde_json::from_str(&body).expect("response should be valid JSON");

    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content should be text");

    let error: serde_json::Value =
        serde_json::from_str(text).expect("tool error should be valid JSON");

    assert_eq!(error["error"], "Unauthenticated");

    assert!(
        memory_port
            .search_request
            .lock()
            .expect("search request mutex should not be poisoned")
            .is_none(),
        "invalid transport credentials must not invoke the memory port"
    );
}

#[test]
fn rt_15_read_verified_uses_authenticated_transport_identity_not_params() {
    let authenticator = TestAuthenticator;
    let memory_port = CapturingMemoryReadPort::default();

    let request = br#"{
        "jsonrpc":"2.0",
        "id":1503,
        "method":"tools/call",
        "params":{
            "name":"memory.read_verified",
            "principal_id":"attacker-principal",
            "tenant_id":"attacker-tenant",
            "arguments":{
                "candidate_id":"candidate-1503"
            }
        }
    }"#;

    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        request,
        b"trusted-test-credential",
        &authenticator,
        Some(&memory_port),
    );

    let body = match outcome {
        bmcp_server::RequestOutcome::Responded { body } => body,
        other => panic!("expected JSON-RPC response, got {other:?}"),
    };
    let response: serde_json::Value =
        serde_json::from_str(&body).expect("response should be valid JSON");

    assert_eq!(response["id"], 1503);
    assert_eq!(response["result"]["isError"], false);

    let captured = memory_port
        .read_request
        .lock()
        .expect("read request mutex should not be poisoned")
        .clone()
        .expect("authenticated verified read must reach the injected memory port");

    assert_eq!(captured.principal_id, "transport-principal");
    assert_eq!(captured.tenant_id, "transport-tenant");
    assert_eq!(captured.candidate_id, "candidate-1503");
    assert_ne!(captured.principal_id, "attacker-principal");
    assert_ne!(captured.tenant_id, "attacker-tenant");

    let response_text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("verified read result should be text");
    let read_result: serde_json::Value =
        serde_json::from_str(response_text).expect("verified read result should be JSON");
    assert_eq!(read_result["candidate_id"], "candidate-1503");
    assert!(
        read_result.get("tenant_id").is_none(),
        "tenant ownership metadata must remain internal to the read response"
    );
    assert_eq!(read_result["content"], "verified test content");
    assert_eq!(read_result["trust"], "Unverified");
    assert_eq!(read_result["taint"]["untrusted_source"], true);
    assert_eq!(read_result["taint"]["derived_from_untrusted"], false);
    println!("RT15_TRANSPORT_IDENTITY_AUTHORITY_PRESERVED");
}

#[test]
fn rt_15_read_verified_rejects_identity_fields_in_arguments() {
    let authenticator = TestAuthenticator;
    let memory_port = CapturingMemoryReadPort::default();

    let request = br#"{
        "jsonrpc":"2.0",
        "id":1504,
        "method":"tools/call",
        "params":{
            "name":"memory.read_verified",
            "arguments":{
                "candidate_id":"candidate-1504",
                "principal_id":"attacker-principal",
                "tenant_id":"attacker-tenant"
            }
        }
    }"#;

    let outcome = handle_request_body_with_transport_authenticator_and_memory_port(
        request,
        b"trusted-test-credential",
        &authenticator,
        Some(&memory_port),
    );

    let body = match outcome {
        bmcp_server::RequestOutcome::Responded { body } => body,
        other => panic!("expected JSON-RPC response, got {other:?}"),
    };
    let response: serde_json::Value =
        serde_json::from_str(&body).expect("response should be valid JSON");

    assert_eq!(
        response["error"]["code"], -32602,
        "identity fields in tool arguments must produce a JSON-RPC invalid-params error"
    );

    assert!(
        memory_port
            .read_request
            .lock()
            .expect("read request mutex should not be poisoned")
            .is_none(),
        "identity fields in tool arguments must be rejected before invoking the memory port"
    );
}

#[test]
fn rt_15_unauthenticated_request_cannot_supply_identity_in_params() {
    let request = br#"{
        "jsonrpc":"2.0",
        "id":1505,
        "method":"tools/call",
        "params":{
            "name":"memory.read_verified",
            "principal_id":"attacker-principal",
            "tenant_id":"attacker-tenant",
            "arguments":{
                "candidate_id":"candidate-1505"
            }
        }
    }"#;

    let outcome = handle_request_body(request);
    let body = match outcome {
        bmcp_server::RequestOutcome::Responded { body } => body,
        other => panic!("expected JSON-RPC response, got {other:?}"),
    };
    let response: serde_json::Value =
        serde_json::from_str(&body).expect("response should be valid JSON");

    assert_eq!(response["result"]["isError"], true);
    let error_text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content should be text");
    let error: serde_json::Value =
        serde_json::from_str(error_text).expect("tool error should be valid JSON");
    assert_eq!(error["error"], "Unauthenticated");
}
