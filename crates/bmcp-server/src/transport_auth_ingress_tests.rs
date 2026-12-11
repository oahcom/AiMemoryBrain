use crate::{
    handle_request_body, handle_request_body_with_transport_authenticator,
    AuthenticatedTransportIdentity, RequestOutcome, TransportAuthenticationError,
    TransportAuthenticator,
};
use serde_json::Value;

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

fn response(body: &str) -> Value {
    let RequestOutcome::Responded { body } = handle_request_body(body.as_bytes()) else {
        panic!("expected JSON-RPC response");
    };

    serde_json::from_str(&body).unwrap()
}

fn authenticated_response(body: &str, credential: &[u8]) -> Value {
    let RequestOutcome::Responded { body } = handle_request_body_with_transport_authenticator(
        body.as_bytes(),
        credential,
        &TestAuthenticator,
    ) else {
        panic!("expected JSON-RPC response");
    };

    serde_json::from_str(&body).unwrap()
}

#[test]
fn anonymous_compatibility_ingress_remains_unauthenticated() {
    let response = response(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"test"}}}"#,
    );

    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"].as_str().unwrap();

    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["error"], "Unauthenticated");
}

#[test]
fn invalid_transport_credential_fails_closed() {
    let response = authenticated_response(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"test"}}}"#,
        b"invalid",
    );

    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"].as_str().unwrap();

    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["error"], "Unauthenticated");
}

#[test]
fn verified_transport_identity_reaches_authorization_but_not_wired_handler() {
    let response = authenticated_response(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"test"}}}"#,
        b"trusted-test-credential",
    );

    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"].as_str().unwrap();

    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["error"], "NotWired");
}

struct RestrictedAuthenticator;

impl TransportAuthenticator for RestrictedAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential != b"restricted-test-credential" {
            return Err(TransportAuthenticationError::InvalidCredential);
        }

        AuthenticatedTransportIdentity::from_verified_claims(
            "restricted-transport-principal",
            "restricted-transport-tenant",
            "memory_reader",
            ["memory.candidates.read".to_owned()],
            ["memory.search_candidates".to_owned()],
        )
    }
}

fn tool_error_code(response: &Value) -> String {
    let text = response["result"]["content"][0]["text"].as_str().unwrap();

    let inner: Value = serde_json::from_str(text).unwrap();
    inner["error"].as_str().unwrap().to_owned()
}

#[test]
fn params_principal_id_cannot_upgrade_anonymous_identity() {
    let response = response(
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"memory.search_candidates","principal_id":"admin","arguments":{"query":"test"}}}"#,
    );

    assert_eq!(response["result"]["isError"], true);
    assert_eq!(tool_error_code(&response), "Unauthenticated");
}

#[test]
fn params_principal_id_cannot_replace_restricted_transport_identity() {
    let request = r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"memory.search_candidates","principal_id":"admin","arguments":{"query":"test"}}}"#;

    let RequestOutcome::Responded { body } = handle_request_body_with_transport_authenticator(
        request.as_bytes(),
        b"restricted-test-credential",
        &RestrictedAuthenticator,
    ) else {
        panic!("expected JSON-RPC response");
    };

    let response: Value = serde_json::from_str(&body).unwrap();

    assert_eq!(response["result"]["isError"], true);

    // The credential identity alone satisfies authorization, so the request
    // reaches the Phase 1 handler's wiring gate. `params.principal_id` is
    // never consulted, and it is not an error to send it either.
    assert_eq!(tool_error_code(&response), "NotWired");
}

#[test]
fn empty_and_invalid_credentials_fail_closed_despite_admin_parameter() {
    let request = r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"memory.search_candidates","principal_id":"admin","arguments":{"query":"test"}}}"#;

    for credential in [b"".as_slice(), b"invalid".as_slice()] {
        let RequestOutcome::Responded { body } = handle_request_body_with_transport_authenticator(
            request.as_bytes(),
            credential,
            &TestAuthenticator,
        ) else {
            panic!("expected JSON-RPC response");
        };

        let response: Value = serde_json::from_str(&body).unwrap();

        assert_eq!(response["result"]["isError"], true);
        assert_eq!(tool_error_code(&response), "Unauthenticated");
    }
}

fn assert_invalid_arguments_response(request: &str, credential: &[u8]) -> Value {
    let RequestOutcome::Responded { body } = handle_request_body_with_transport_authenticator(
        request.as_bytes(),
        credential,
        &TestAuthenticator,
    ) else {
        panic!("expected JSON-RPC response");
    };

    let response: Value = serde_json::from_str(&body).unwrap();

    assert_eq!(
        response["error"]["code"], -32602,
        "expected Invalid params: {response}"
    );

    response
}

#[test]
fn missing_required_arguments_are_json_rpc_invalid_params() {
    for (id, name, required_name) in [
        (41, "memory.search_candidates", "query"),
        (42, "memory.read_verified", "candidate_id"),
    ] {
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
        );

        let response = assert_invalid_arguments_response(&request, b"trusted-test-credential");

        assert_eq!(response["id"], id);
        assert!(response.get("result").is_none());

        let message = response["error"]["message"].as_str().unwrap();

        assert!(
            message.contains(required_name),
            "missing required field should be identified: {message}"
        );
    }
}

#[test]
fn extra_diagnostics_argument_is_json_rpc_invalid_params() {
    let response = assert_invalid_arguments_response(
        r#"{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{"name":"protocol.diagnostics","arguments":{"x":1}}}"#,
        b"trusted-test-credential",
    );

    assert!(response["error"]["message"].as_str().unwrap().contains('x'));
}

#[test]
fn extra_memory_argument_is_json_rpc_invalid_params() {
    let response = assert_invalid_arguments_response(
        r#"{"jsonrpc":"2.0","id":44,"method":"tools/call","params":{"name":"memory.search_candidates","arguments":{"query":"q","oops":1}}}"#,
        b"trusted-test-credential",
    );

    assert_eq!(response["error"]["code"], -32602);
}

#[test]
fn memory_argument_type_and_bounds_errors_are_json_rpc_invalid_params() {
    for (id, arguments) in [
        (45, r#"{"query":1}"#),
        (46, r#"{"query":"q","limit":"ten"}"#),
        (47, r#"{"query":"q","limit":0}"#),
        (48, r#"{"query":"q","limit":101}"#),
    ] {
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"memory.search_candidates","arguments":{arguments}}}}}"#
        );

        let response = assert_invalid_arguments_response(&request, b"trusted-test-credential");

        assert_eq!(response["id"], id);
    }
}

#[test]
fn diagnostics_without_arguments_or_with_empty_arguments_succeeds() {
    for (id, arguments) in [(49, String::new()), (50, r#","arguments":{}"#.to_owned())] {
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"protocol.diagnostics"{arguments}}}}}"#
        );

        let RequestOutcome::Responded { body } = handle_request_body(request.as_bytes()) else {
            panic!("expected JSON-RPC response");
        };

        let response: Value = serde_json::from_str(&body).unwrap();

        assert!(
            response.get("error").is_none(),
            "diagnostics should accept empty arguments: {response}"
        );
        assert_eq!(response["result"]["isError"], false);
    }
}
