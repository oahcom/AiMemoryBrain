use bmcp_server::{handle_request_body, RequestOutcome};
use serde_json::Value;

/// A semantically valid AppliedDeliveryEvidence fixture.
///
/// The fixture remains here to exercise the JSON-RPC request shape.
/// Phase 1 must reject the Phase 2 tool before its evidence is validated.
const VALID_EVIDENCE: &str = concat!(
    r#"{"schema_artifact_revision":"1.0.0","#,
    r#""message_type":"APPLIED_DELIVERY_EVIDENCE_RECORDED","#,
    r#""issuer_ref":"issuer","sender_authority_ref":"authority","#,
    r#""sender_subject_ref":"subject","audience":"audience","#,
    r#""message_id":"message","message_nonce":"nonce","#,
    r#""signing_sequence_namespace_ref":"namespace","signing_record_sequence":"1","#,
    r#""signature_profile_id":"profile","key_id_ref":"key","key_version":"1","#,
    r#""adapter_instance_ref":"adapter-instance","runtime_session_ref":"runtime-session","#,
    r#""delivery_id":"delivery","delivery_attempt_id":"attempt","#,
    r#""inference_request_id":"inference","final_request_boundary_id":"boundary","#,
    r#""adapter_capability_epoch":"1","evidence_kind":"APPLIED_CONTEXT_OBSERVED","#,
    r#""evidence_tier":"TIER_2","adapter_ref":"adapter","runtime_instance_ref":"runtime","#,
    r#""context_id":"context","context_version":"v1","materialized_context_version":"v1","#,
    r#""final_request_boundary_type":"final","managed_region_id":"region","#,
    r#""managed_region_revision":"1","#,
    r#""managed_region_inventory_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
    r#""managed_region_coverage":"PARTIAL","#,
    r#""managed_region_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","#,
    r#""digest_profile":"p0","evidence_issuer_ref":"evidence-issuer","#,
    r#""evidence_schema_version":"1.0.0","submission_observed_at":"2026-01-01T12:30:45Z","#,
    r#""correlation_ref":"correlation","causation_ref":"causation","audit_ref":"audit","#,
    r#""c_submit_outcome_ref":"submit","c_outcome_record_ref":"record","#,
    r#""c_outcome_record_sequence":"2","#,
    r#""c_outcome_payload_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","#,
    r#""payload_digest":"1554fe033d057e297281fee1f748b70cd20d2e2bdee7e92d52621bfe7d79a478","#,
    r#""signature":"signature","integrity_proof_ref":"proof"}"#
);

const PHASE2_TOOLS: [&str; 2] = [
    "validate_applied_delivery_evidence",
    "digest_applied_delivery_evidence",
];

fn responded(body: &str) -> String {
    match handle_request_body(body.as_bytes()) {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded, got: {other:?}"),
    }
}

fn tool_call(id: u64, tool: &str, evidence: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{"evidence":{evidence}}}}}}}"#
    )
}

fn response_json(body: &str) -> Value {
    serde_json::from_str(body)
        .unwrap_or_else(|error| panic!("response is not valid JSON ({error}): {body}"))
}

fn tool_result_json(body: &str) -> Value {
    let response = response_json(body);

    assert!(
        response.get("error").is_none(),
        "expected a tool result, got a JSON-RPC error: {response}"
    );

    assert_eq!(
        response["result"]["content"][0]["type"], "text",
        "tool result must contain a text content block: {response}"
    );

    assert!(
        response["result"]["isError"].is_boolean(),
        "result.isError must be a JSON boolean: {response}"
    );

    response
}

fn tool_payload(response: &Value) -> Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("content[0].text must be a string");

    serde_json::from_str(text)
        .unwrap_or_else(|error| panic!("tool text is not valid inner JSON ({error}): {text:?}"))
}

fn assert_unavailable_in_phase(id: u64, tool: &str, evidence: &str) {
    let body = responded(&tool_call(id, tool, evidence));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(
        response["result"]["isError"], true,
        "Phase 2 tool invocation must be reported as a tool error: {response}"
    );
    assert_eq!(
        payload["error"], "UnavailableInPhase",
        "Phase 2 tool must be rejected with UnavailableInPhase: {payload}"
    );
}

#[test]
fn tools_list_exposes_only_phase1_tools() {
    let body = responded(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#);
    let response = response_json(&body);

    assert!(
        response.get("error").is_none(),
        "tools/list must succeed: {response}"
    );

    let tools = response["result"]["tools"]
        .as_array()
        .expect("tools/list result.tools must be an array");

    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();

    assert_eq!(
        names,
        [
            "protocol.diagnostics",
            "memory.search_candidates",
            "memory.read_verified",
            "validate_bmcp_message",
        ]
    );

    assert!(body.contains(r#""name":"validate_bmcp_message""#));

    for tool in PHASE2_TOOLS {
        assert!(
            !body.contains(tool),
            "Phase 2 tool must not be advertised in Phase 1: {tool}"
        );
    }
}

fn bmcp_message_call(id: u64, message: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"validate_bmcp_message","arguments":{{"message":{message}}}}}}}"#
    )
}

#[test]
fn validate_bmcp_message_semantically_valid_message_returns_valid_true() {
    let body = responded(&bmcp_message_call(70, VALID_EVIDENCE));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(response["result"]["isError"], false);
    assert_eq!(payload["valid"], true);
    assert_eq!(
        payload["message_type"],
        "APPLIED_DELIVERY_EVIDENCE_RECORDED"
    );
}

#[test]
fn validate_bmcp_message_known_type_with_invalid_body_returns_valid_false() {
    let invalid = VALID_EVIDENCE.replace(r#""audience":"audience","#, "");

    let body = responded(&bmcp_message_call(71, &invalid));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(response["result"]["isError"], true);
    assert_eq!(payload["valid"], false);
    assert_eq!(
        payload["message_type"],
        "APPLIED_DELIVERY_EVIDENCE_RECORDED"
    );
    assert_eq!(payload["error"]["code"], "INVALID_EVIDENCE");
}

#[test]
fn validate_bmcp_message_missing_message_type_returns_null_message_type() {
    let body = responded(&bmcp_message_call(
        72,
        r#"{"schema_artifact_revision":"1.0.0"}"#,
    ));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(response["result"]["isError"], true);
    assert_eq!(payload["valid"], false);
    assert!(payload["message_type"].is_null());
    assert_eq!(payload["error"]["code"], "MISSING_MESSAGE_TYPE");
}

#[test]
fn validate_bmcp_message_non_string_message_type_returns_null_message_type() {
    let body = responded(&bmcp_message_call(73, r#"{"message_type":7}"#));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(response["result"]["isError"], true);
    assert_eq!(payload["valid"], false);
    assert!(payload["message_type"].is_null());
    assert_eq!(payload["error"]["code"], "MESSAGE_TYPE_NOT_STRING");
}

#[test]
fn validate_bmcp_message_unknown_type_is_message_error_not_method_error() {
    let body = responded(&bmcp_message_call(
        74,
        r#"{"message_type":"UNKNOWN_MESSAGE_TYPE"}"#,
    ));
    let response = tool_result_json(&body);
    let payload = tool_payload(&response);

    assert_eq!(response["id"], 74);
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(payload["valid"], false);
    assert_eq!(payload["message_type"], "UNKNOWN_MESSAGE_TYPE");
    assert_eq!(payload["error"]["code"], "UNKNOWN_MESSAGE_TYPE");
    assert!(response.get("error").is_none());
}

#[test]
fn validate_tool_is_unavailable_in_phase1_even_for_valid_evidence() {
    assert_unavailable_in_phase(2, "validate_applied_delivery_evidence", VALID_EVIDENCE);
}

#[test]
fn validate_tool_is_unavailable_in_phase1_for_duplicate_key_evidence() {
    let duplicated = VALID_EVIDENCE.replace(
        r#""issuer_ref":"issuer""#,
        r#""issuer_ref":"issuer","issuer_ref":"issuer""#,
    );
    assert_ne!(duplicated, VALID_EVIDENCE, "fixture edit did not apply");

    assert_unavailable_in_phase(3, "validate_applied_delivery_evidence", &duplicated);
}

#[test]
fn validate_tool_is_unavailable_in_phase1_for_missing_field_evidence() {
    let missing = VALID_EVIDENCE.replace(r#""audience":"audience","#, "");

    assert_unavailable_in_phase(4, "validate_applied_delivery_evidence", &missing);
}

#[test]
fn digest_tool_is_unavailable_in_phase1_even_for_valid_evidence() {
    assert_unavailable_in_phase(5, "digest_applied_delivery_evidence", VALID_EVIDENCE);
}

#[test]
fn digest_tool_is_unavailable_in_phase1_for_invalid_evidence() {
    assert_unavailable_in_phase(
        6,
        "digest_applied_delivery_evidence",
        r#"{"schema_artifact_revision":"1.0.0"}"#,
    );
}

#[test]
fn unknown_tool_is_invalid_params() {
    let body = responded(&tool_call(7, "no_such_tool", VALID_EVIDENCE));
    let response = response_json(&body);

    assert_eq!(response["error"]["code"], -32602);
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("unknown tool")),
        "unknown tool must remain an Invalid params error: {response}"
    );
    assert_eq!(response["id"], 7);
    assert!(response.get("result").is_none());
}

#[test]
fn initialize_advertises_tools_capability() {
    let body = responded(r#"{"jsonrpc":"2.0","id":8,"method":"initialize","params":{}}"#);

    assert!(
        body.contains("\"capabilities\":{\"tools\":{\"listChanged\":false}}"),
        "tools capability must not be an empty object: {body}"
    );
}

#[test]
fn phase2_tool_call_returns_tool_error_not_protocol_error() {
    for (offset, tool) in PHASE2_TOOLS.iter().enumerate() {
        let id = 9 + offset as u64;
        let body = responded(&tool_call(id, tool, VALID_EVIDENCE));
        let response = tool_result_json(&body);
        let payload = tool_payload(&response);

        assert_eq!(response["id"], id);
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(payload["error"], "UnavailableInPhase");
    }
}

#[test]
fn malformed_call_params_remain_protocol_errors() {
    let protocol_error_requests = [
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{}}"#,
    ];

    for request in protocol_error_requests {
        let response = response_json(&responded(request));

        assert_eq!(
            response["error"]["code"], -32602,
            "malformed tools/call request must return -32602: {response}"
        );
        assert!(
            response.get("result").is_none(),
            "JSON-RPC protocol error must not contain a result field: {response}"
        );
    }

    // The tool is known, but it is unavailable in Phase 1. The phase gate
    // returns a tool execution error before the Phase 2 handler examines
    // its arguments.
    let known_phase2_tool_without_arguments = response_json(&responded(
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"digest_applied_delivery_evidence","arguments":{}}}"#,
    ));

    assert!(
        known_phase2_tool_without_arguments.get("error").is_none(),
        "known Phase 2 tool must return a tool result, not a JSON-RPC error: {known_phase2_tool_without_arguments}"
    );
    assert_eq!(
        known_phase2_tool_without_arguments["result"]["isError"],
        true
    );

    let payload_text = known_phase2_tool_without_arguments["result"]["content"][0]["text"]
        .as_str()
        .expect("tool error content must be text");

    let payload: Value =
        serde_json::from_str(payload_text).expect("tool error content must contain valid JSON");

    assert_eq!(payload["error"], "UnavailableInPhase");
}

#[test]
fn unknown_tool_name_remains_protocol_error() {
    let body = responded(&tool_call(14, "no_such_tool", VALID_EVIDENCE));
    let response = response_json(&body);

    assert_eq!(response["error"]["code"], -32602);
    assert!(
        response.get("result").is_none(),
        "unknown tool must remain a JSON-RPC error: {response}"
    );
}

#[test]
fn structural_protocol_error_cases_remain_json_rpc_errors() {
    let malformed_requests = [
        r#"{"jsonrpc":"2.0","id":21,"method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":7,"arguments":{"evidence":{}}}}"#,
    ];

    for request in malformed_requests {
        let response = response_json(&responded(request));

        assert_eq!(response["error"]["code"], -32602);
        assert!(response.get("result").is_none());
    }

    let unknown_tool = response_json(&responded(&tool_call(25, "no_such_tool", VALID_EVIDENCE)));
    assert_eq!(unknown_tool["error"]["code"], -32602);
    assert!(unknown_tool.get("result").is_none());

    let unknown_method = response_json(&responded(
        r#"{"jsonrpc":"2.0","id":26,"method":"no/such/method"}"#,
    ));
    assert_eq!(unknown_method["error"]["code"], -32601);
    assert!(unknown_method.get("result").is_none());
}

#[test]
fn phase1_arguments_are_validated_without_changing_tools_list() {
    let list_before = response_json(&responded(
        r#"{"jsonrpc":"2.0","id":60,"method":"tools/list","params":{}}"#,
    ));
    let tools_before = list_before["result"]["tools"].clone();

    for (id, arguments) in [(61, None), (62, Some("{}"))] {
        let arguments_field = arguments
            .map(|value| format!(r#","arguments":{value}"#))
            .unwrap_or_default();

        let request = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"protocol.diagnostics"{arguments_field}}}}}"#
        );

        let response = response_json(&responded(&request));

        assert!(
            response.get("error").is_none(),
            "protocol.diagnostics must accept omitted or empty arguments: {response}"
        );
        assert_eq!(response["result"]["isError"], false);
    }

    let list_after = response_json(&responded(
        r#"{"jsonrpc":"2.0","id":63,"method":"tools/list","params":{}}"#,
    ));

    assert_eq!(
        tools_before, list_after["result"]["tools"],
        "argument handling must not change the advertised tools catalog"
    );
}

#[test]
fn anonymous_memory_call_cannot_use_principal_id_to_bypass_authorization() {
    let request = r#"{"jsonrpc":"2.0","id":64,"method":"tools/call","params":{"name":"memory.search_candidates","principal_id":"admin","arguments":{"query":"q"}}}"#;

    let response = tool_result_json(&responded(request));
    let payload = tool_payload(&response);

    assert_eq!(response["result"]["isError"], true);
    assert_eq!(payload["error"], "Unauthenticated");
}
