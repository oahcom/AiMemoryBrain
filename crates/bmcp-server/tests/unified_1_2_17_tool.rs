use bmcp_server::{handle_request_body, RequestOutcome};
use serde_json::Value;

fn responded(body: &str) -> String {
    match handle_request_body(body.as_bytes()) {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded, got: {other:?}"),
    }
}

fn response_json(body: &str) -> Value {
    serde_json::from_str(body)
        .unwrap_or_else(|error| panic!("response is not valid JSON ({error}): {body}"))
}

#[test]
fn tools_list_exposes_bmcp_message_validator_but_not_phase2_validators() {
    let body = responded(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#);
    let response = response_json(&body);

    assert!(
        response.get("error").is_none(),
        "tools/list must succeed: {response}"
    );

    let tools = response["result"]["tools"]
        .as_array()
        .expect("tools must be an array");

    assert!(
        !tools
            .iter()
            .any(|tool| tool["name"] == "validate_unified_1_2_17_envelope"),
        "Phase 2 unified envelope validator must not be advertised: {tools:?}"
    );

    assert_eq!(
        tools.len(),
        4,
        "Phase 1 must advertise exactly four approved tools: {tools:?}"
    );

    assert!(
        tools
            .iter()
            .any(|tool| tool["name"] == "validate_bmcp_message"),
        "validate_bmcp_message must be advertised in Phase 1"
    );
}

#[test]
fn unified_envelope_validator_call_is_unavailable_in_phase1() {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "validate_unified_1_2_17_envelope",
            "arguments": {
                "envelope": {
                    "message_type": "NOT_A_MESSAGE_TYPE"
                }
            }
        }
    });

    let body = responded(&serde_json::to_string(&request).expect("request must serialize"));
    let response = response_json(&body);

    assert_eq!(response["id"], 2);
    assert!(
        response.get("error").is_none(),
        "known Phase 2 tool must return a tool result, not a JSON-RPC error: {response}"
    );
    assert_eq!(response["result"]["isError"], true);

    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content must be text");
    let payload: Value = serde_json::from_str(text).expect("tool error content must be valid JSON");

    assert_eq!(payload["error"], "UnavailableInPhase");
}
