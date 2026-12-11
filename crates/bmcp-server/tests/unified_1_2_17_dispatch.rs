use bmcp_protocol::{
    parse_dispatch, DispatchValidationState, BMCP_SCHEMA_ARTIFACT_REVISION,
    BMCP_WIRE_SCHEMA_VERSION,
};
use bmcp_server::{handle_request_body, RequestOutcome};
use serde_json::{json, Value};

fn response(body: &[u8]) -> Value {
    match handle_request_body(body) {
        RequestOutcome::Responded { body } => {
            serde_json::from_str(&body).expect("server response must be JSON")
        }
        other => panic!("expected Responded, got {other:?}"),
    }
}

fn unified_envelope() -> Value {
    json!({
        "schema_id": "bmcp.coc-jf10-unified",
        "schema_artifact_revision": "1.2.17",
        "schema_version": "1.3.0",
        "message_type": "JF10_BRIDGE_RECONCILIATION_RECORDED",
        "message_id": "message-1",
        "message_nonce": "nonce-1",
        "audience": "audience",
        "sender_authority_ref": "authority",
        "sender_subject_ref": "subject",
        "issuer_ref": "issuer",
        "subject_ref": "subject",
        "owner_authority": "COC",
        "owner_record_ref": "owner-record",
        "causal_order_profile_ref": "CausalOrderProfile/1.0",
        "causal_order_coordinator_ref": "coordinator",
        "causal_order_domain_ref": "domain",
        "canonicalization_profile_id": "canonicalization",
        "digest_algorithm": "SHA-256",
        "payload_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "integrity_proof_ref": "integrity",
        "channel_binding_proof_ref": "channel-binding",
        "key_id_ref": "key",
        "key_version": "1",
        "signature": "signature",
        "created_at": "2026-12-01T00:00:00Z",
        "reconciliation_state": "PENDING",
        "i_terminal_decision_ref": "terminal-decision",
        "storage_resolution_proof_ref": "storage-proof",
        "d_barrier_evidence_ref": "barrier-evidence",
        "c_provider_outcome_ref": "provider-outcome",
        "reconciliation_root": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "coc_commit_proof_ref": "commit-proof",
        "coc_record_ref": "coc-record",
        "coc_record_position": "position",
        "coc_entry_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    })
}

#[test]
fn protocol_constants_identify_artifact_and_wire_versions_separately() {
    assert_eq!(BMCP_SCHEMA_ARTIFACT_REVISION, "1.2.17");
    assert_eq!(BMCP_WIRE_SCHEMA_VERSION, "1.3.0");
    assert_ne!(BMCP_SCHEMA_ARTIFACT_REVISION, BMCP_WIRE_SCHEMA_VERSION);
}

#[test]
fn initialize_returns_fixed_mcp_version_and_ignores_bmcp_version_params() {
    let expected = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "bmcp-server", "version": "0.1.0"}
        }
    });

    for requested in ["1.2.16", "1.2.17", "1.3.0"] {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "initialize",
            "params": {"protocolVersion": requested}
        });
        assert_eq!(response(&serde_json::to_vec(&request).unwrap()), expected);
    }
}

#[test]
fn unified_envelope_dispatches_in_protocol_but_tool_call_is_unavailable_in_phase1() {
    let envelope = unified_envelope();
    let raw = serde_json::to_vec(&envelope).unwrap();

    // Protocol parsing remains available independently of the server's
    // Phase 1 tools/call allowlist.
    let dispatched = parse_dispatch(&raw).expect("unified 1.2.17 envelope must dispatch");
    assert_eq!(
        dispatched.message_type(),
        "JF10_BRIDGE_RECONCILIATION_RECORDED"
    );
    assert_eq!(
        dispatched.validation_state(),
        DispatchValidationState::SchemaValidatedUnverified
    );

    // The Phase 2 validator must not be callable through the production
    // Phase 1 JSON-RPC dispatch path.
    let request = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "validate_applied_delivery_evidence",
            "arguments": {"evidence": envelope}
        }
    });

    let result = response(&serde_json::to_vec(&request).unwrap());

    assert_eq!(result["id"], 9);
    assert!(result.get("error").is_none());
    assert_eq!(result["result"]["isError"], true);

    let text = result["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result must contain text");
    let tool_error: Value = serde_json::from_str(text).expect("tool text must contain JSON");

    assert_eq!(tool_error["error"], "UnavailableInPhase");
}

#[test]
fn tools_list_exposes_only_the_phase1_tools() {
    let result = response(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    let tools = result["result"]["tools"]
        .as_array()
        .expect("tools/list result must contain a tools array");

    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name must be a string"))
        .collect();

    assert_eq!(
        names,
        [
            "protocol.diagnostics",
            "memory.search_candidates",
            "memory.read_verified",
            "validate_bmcp_message"
        ]
    );

    assert!(
        names.contains(&"validate_bmcp_message"),
        "the ADR-frozen BMCP message validator must be advertised"
    );

    for phase2_name in [
        "validate_applied_delivery_evidence",
        "digest_applied_delivery_evidence",
        "validate_unified_1_2_17_envelope",
    ] {
        assert!(
            !names.contains(&phase2_name),
            "Phase 2 tool must not be advertised in Phase 1: {phase2_name}"
        );
    }
}

#[test]
fn malformed_json_is_rejected_at_request_boundary() {
    assert_eq!(
        handle_request_body(b"["),
        RequestOutcome::Rejected {
            reason: "JSON-RPC request must be a JSON object".to_owned()
        }
    );
}

#[test]
fn unknown_method_and_unknown_tool_keep_their_existing_json_rpc_error_codes() {
    let unknown_method = response(br#"{"jsonrpc":"2.0","id":3,"method":"bmcp/unsupported"}"#);
    assert_eq!(unknown_method["error"]["code"], -32601);
    assert_eq!(unknown_method["error"]["message"], "Method not found");

    let unknown_tool = response(
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unsupported","arguments":{"evidence":{}}}}"#,
    );
    assert_eq!(unknown_tool["error"]["code"], -32602);
    assert_eq!(
        unknown_tool["error"]["message"],
        "unknown tool: unsupported"
    );
    assert!(unknown_tool.get("result").is_none());
}
