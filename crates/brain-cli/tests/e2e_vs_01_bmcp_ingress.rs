use bmcp_server::RequestOutcome;
use serde_json::Value;
use std::collections::BTreeSet;

fn responded(body: &str) -> String {
    match bmcp_server::handle_request_body(body.as_bytes()) {
        RequestOutcome::Responded { body } => body,
        other => panic!("expected Responded, got: {other:?}; request: {body}"),
    }
}

fn response_json(body: &str) -> Value {
    serde_json::from_str(body)
        .unwrap_or_else(|error| panic!("response is not valid JSON ({error}): {body}"))
}

fn tool_call(id: u64, tool: &str) -> String {
    let tool_name = serde_json::to_string(tool)
        .unwrap_or_else(|error| panic!("failed to serialize tool name ({error}): {tool}"));

    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":{tool_name},"arguments":{{}}}}}}"#
    )
}

fn tool_text_json(response: &Value) -> Value {
    let text = response
        .get("result")
        .and_then(|result| result.get("content"))
        .and_then(Value::as_array)
        .and_then(|content| content.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("response does not contain result.content[0].text: {response}"));

    serde_json::from_str(text).unwrap_or_else(|error| {
        panic!("inner tool text is not valid JSON ({error}): {text}; response: {response}")
    })
}

fn assert_json_rpc_response(response: &Value, id: u64, body: &str) {
    assert_eq!(
        response.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "response must use JSON-RPC 2.0; response: {body}"
    );

    assert_eq!(
        response.get("id"),
        Some(&serde_json::json!(id)),
        "response must echo request id {id}; response: {body}"
    );
}

/// Verifies initialization metadata and the exact production Phase 1 tool surface.
#[test]
fn initialize_then_tools_list_exposes_exactly_the_phase1_surface() {
    let initialize_request = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let initialize_body = responded(initialize_request);
    let initialize = response_json(&initialize_body);

    assert_json_rpc_response(&initialize, 1, &initialize_body);

    let protocol_version = initialize
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str);

    assert!(
        protocol_version.is_some_and(|version| !version.is_empty()),
        "initialize must return a non-empty protocolVersion; response: {initialize_body}"
    );

    assert_eq!(
        initialize
            .pointer("/result/serverInfo/name")
            .and_then(Value::as_str),
        Some("bmcp-server"),
        "initialize must identify bmcp-server; response: {initialize_body}"
    );

    assert!(
        initialize.pointer("/result/capabilities/tools").is_some(),
        "initialize must expose tools capabilities; response: {initialize_body}"
    );

    let list_request = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    let list_body = responded(list_request);
    let list = response_json(&list_body);

    assert_json_rpc_response(&list, 2, &list_body);

    let tools = list
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .unwrap_or_else(|| {
            panic!("tools/list result.tools must be an array; response: {list_body}")
        });

    assert!(
        tools.iter().all(|tool| {
            tool.get("name").and_then(Value::as_str).is_some()
                && tool.get("inputSchema").is_some_and(Value::is_object)
        }),
        "every listed tool must have a string name and object inputSchema; response: {list_body}"
    );

    let actual_names: BTreeSet<&str> = tools
        .iter()
        .map(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .expect("tool name was checked above")
        })
        .collect();

    let expected_names: BTreeSet<&str> = [
        "protocol.diagnostics",
        "memory.search_candidates",
        "memory.read_verified",
        "validate_bmcp_message",
    ]
    .into_iter()
    .collect();

    assert_eq!(
        actual_names, expected_names,
        "tools/list must expose exactly the Phase 1 tool names; response: {list_body}"
    );

    assert_eq!(
        tools.len(),
        4,
        "tools/list must contain exactly four Phase 1 tools; response: {list_body}"
    );
}

/// Executes protocol.diagnostics through the real JSON-RPC ingress.
/// The tool must return a successful result whose text is valid JSON.
#[test]
fn protocol_diagnostics_executes_through_real_ingress() {
    let request = tool_call(3, "protocol.diagnostics");
    let body = responded(&request);
    let response = response_json(&body);

    assert_json_rpc_response(&response, 3, &body);

    assert!(
        response.get("error").is_none(),
        "protocol.diagnostics must not return a JSON-RPC error; response: {body}"
    );

    assert_eq!(
        response.pointer("/result/isError").and_then(Value::as_bool),
        Some(false),
        "protocol.diagnostics must return a successful tool result; response: {body}"
    );

    let diagnostics = tool_text_json(&response);

    assert!(
        diagnostics.is_object() || diagnostics.is_array(),
        "protocol.diagnostics must return JSON diagnostics; inner result: {diagnostics}; response: {body}"
    );
}

/// Both memory tools are present in the Phase 1 catalog but cannot execute
/// successfully without a production-authenticated caller.
#[test]
fn memory_tools_fail_closed_without_an_authenticated_caller() {
    for (id, tool_name) in [(4, "memory.search_candidates"), (5, "memory.read_verified")] {
        let request = tool_call(id, tool_name);
        let body = responded(&request);
        let response = response_json(&body);

        assert_json_rpc_response(&response, id, &body);

        assert!(
            response.get("error").is_none(),
            "{tool_name} must return a tool result, not a JSON-RPC error; response: {body}"
        );

        assert_eq!(
            response.pointer("/result/isError").and_then(Value::as_bool),
            Some(true),
            "{tool_name} must fail closed with isError=true; response: {body}"
        );

        let inner = tool_text_json(&response);

        assert_eq!(
            inner.get("error").and_then(Value::as_str),
            Some("Unauthenticated"),
            "{tool_name} must stop at the production authentication gate; inner result: {inner}; response: {body}"
        );
    }
}

/// Phase 2 legacy tools must be unavailable through the production Phase 1
/// entry point. Unknown tool names remain JSON-RPC invalid-params errors.
#[test]
fn legacy_tools_are_unavailable_in_phase1_and_unknown_tools_are_invalid_params() {
    for (id, tool_name) in [
        (6, "validate_applied_delivery_evidence"),
        (7, "digest_applied_delivery_evidence"),
        (8, "validate_unified_1_2_17_envelope"),
    ] {
        let request = tool_call(id, tool_name);
        let body = responded(&request);
        let response = response_json(&body);

        assert_json_rpc_response(&response, id, &body);

        assert!(
            response.get("error").is_none(),
            "{tool_name} is a known Phase 2 tool and must return a tool result; response: {body}"
        );

        assert_eq!(
            response.pointer("/result/isError").and_then(Value::as_bool),
            Some(true),
            "{tool_name} must be rejected by the Phase 1 phase gate; response: {body}"
        );

        let inner = tool_text_json(&response);

        assert_eq!(
            inner.get("error").and_then(Value::as_str),
            Some("UnavailableInPhase"),
            "{tool_name} must return UnavailableInPhase; inner result: {inner}; response: {body}"
        );
    }

    let unknown_request = tool_call(9, "not.a.registered.tool");
    let unknown_body = responded(&unknown_request);
    let unknown = response_json(&unknown_body);

    assert_json_rpc_response(&unknown, 9, &unknown_body);

    assert_eq!(
        unknown.pointer("/error/code").and_then(Value::as_i64),
        Some(-32602),
        "unknown tools must return JSON-RPC invalid params (-32602); response: {unknown_body}"
    );

    assert!(
        unknown
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|message| message.contains("unknown tool")),
        "unknown-tool error message must identify the unknown tool; response: {unknown_body}"
    );

    assert!(
        unknown.get("result").is_none(),
        "unknown tools must not return a tool result; response: {unknown_body}"
    );
}

/// Runs representative Phase 1 and rejected Phase 2 requests through the real
/// ingress. Every request must avoid panics and produce one line of JSON.
#[test]
fn full_flow_emits_single_line_json_without_panicking() {
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#.to_owned(),
        tool_call(3, "protocol.diagnostics"),
        tool_call(4, "memory.search_candidates"),
        tool_call(5, "memory.read_verified"),
        tool_call(6, "validate_applied_delivery_evidence"),
        tool_call(7, "digest_applied_delivery_evidence"),
        tool_call(8, "validate_unified_1_2_17_envelope"),
        tool_call(9, "not.a.registered.tool"),
    ];

    for request in &requests {
        let outcome =
            std::panic::catch_unwind(|| bmcp_server::handle_request_body(request.as_bytes()));

        assert!(
            outcome.is_ok(),
            "BMCP ingress must never panic during the full flow; request: {request}"
        );

        let body =
            match outcome.unwrap_or_else(|_| panic!("BMCP ingress panicked; request: {request}")) {
                RequestOutcome::Responded { body } => body,
                other => {
                    panic!("BMCP ingress must return Responded; got: {other:?}; request: {request}")
                }
            };

        let parsed = serde_json::from_str::<Value>(&body).unwrap_or_else(|error| {
            panic!("response must be valid JSON ({error}); request: {request}; response: {body}")
        });

        assert!(
            body.starts_with('{') && body.ends_with('}'),
            "response must start with '{{' and end with '}}'; request: {request}; response: {body}"
        );

        assert!(
            !body.contains('\n') && !body.contains('\r'),
            "response must not contain newline or carriage return; request: {request}; response: {body}"
        );

        assert!(
            parsed.is_object(),
            "response must be a JSON object; request: {request}; response: {body}"
        );
    }
}
