//! RT-18: BMCP `Schema <-> Dispatch <-> Authz`, `OutputSchema <-> Return`,
//! and unknown-tool rejection stay in parity with the published catalog.
//!
//! The catalog pin below is deliberately external to `tool_catalog.rs`: it is
//! the contract the transport boundary publishes to clients. If a tool is
//! added, renamed, re-scoped, or made dispatchable without appearing in
//! `tools/list`, this harness fails instead of drifting silently.

use bmcp_server::{
    handle_request_body, handle_request_body_with_transport_authenticator_and_memory_port,
    AuthenticatedTransportIdentity, ContentTrustDto, MemoryCandidateDto, MemoryReadPort,
    MemoryReadPortError, ProvenanceBindingKindDto, ProvenanceRecordDto, ProvenanceSourceLevelDto,
    ProvenanceVerificationStatusDto, ReadVerifiedRequest, ReadVerifiedResponse, RunningServer,
    SearchCandidatesRequest, SearchCandidatesResponse, ServerConfig, TaintSetDto,
    TransportAuthenticationError, TransportAuthenticator,
};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;

/// The published Phase 1 contract: name -> authority and one schema-valid
/// argument object. `None` authority means the tool requires no transport
/// identity; the argument object is what the published `inputSchema` accepts.
struct ToolPin {
    name: &'static str,
    authority: Option<(&'static str, &'static str, &'static str)>,
    valid_arguments: &'static str,
    output_schema: &'static str,
    error_output_schema: Option<&'static str>,
}

const PINNED_CATALOG: &[ToolPin] = &[
    ToolPin {
        name: "protocol.diagnostics",
        authority: None,
        valid_arguments: "{}",
        output_schema: r#"{"type":"object","required":["protocol_version","phase","tools","build"],"additionalProperties":false,"properties":{"protocol_version":{"type":"string","enum":["2024-11-05"]},"phase":{"type":"string","enum":["Phase 1"]},"tools":{"type":"array","items":{"type":"string","enum":["protocol.diagnostics","memory.search_candidates","memory.read_verified","validate_bmcp_message"]}},"build":{"type":"object","required":["package","version"],"additionalProperties":false,"properties":{"package":{"type":"string","enum":["bmcp-server"]},"version":{"type":"string","enum":["0.1.0"]}}}}}"#,
        error_output_schema: None,
    },
    ToolPin {
        name: "memory.search_candidates",
        authority: Some((
            "memory_reader",
            "memory.candidates.read",
            "memory.search_candidates",
        )),
        valid_arguments: r#"{"query":"parity"}"#,
        output_schema: r#"{"type":"object","required":["candidates"],"additionalProperties":false,"properties":{"candidates":{"type":"array","items":{"type":"object","required":["candidate_id","provenance","trust","taint"],"additionalProperties":false,"properties":{"candidate_id":{"type":"string","minLength":1},"provenance":{"type":"object","required":["source_subject","source_level","signature_status","signature_ref","binding_kind","binding_id"],"additionalProperties":false,"properties":{"source_subject":{"type":"string","minLength":1},"source_level":{"type":"string","enum":["Local","AuthenticatedExternal","UnauthenticatedExternal","Unknown"]},"signature_status":{"type":"string","enum":["Verified","Unchecked","Invalid"]},"signature_ref":{"type":["string","null"]},"binding_kind":{"type":"string","enum":["Message","Candidate"]},"binding_id":{"type":"string","minLength":1}}},"trust":{"type":"string","enum":["Trusted","Unverified","Rejected"]},"taint":{"type":"object","required":["untrusted_source","derived_from_untrusted"],"additionalProperties":false,"properties":{"untrusted_source":{"type":"boolean"},"derived_from_untrusted":{"type":"boolean"}}}}}}}}"#,
        error_output_schema: Some(
            r#"{"type":"object","required":["error"],"additionalProperties":false,"properties":{"error":{"type":"string","minLength":1}}}"#,
        ),
    },
    ToolPin {
        name: "memory.read_verified",
        authority: Some((
            "memory_reader",
            "memory.verified.read",
            "memory.read_verified",
        )),
        valid_arguments: r#"{"candidate_id":"c-1"}"#,
        output_schema: r#"{"type":"object","required":["candidate_id","content","provenance","trust","taint"],"additionalProperties":false,"properties":{"candidate_id":{"type":"string","minLength":1},"content":{"type":"string"},"provenance":{"type":"object","required":["source_subject","source_level","signature_status","signature_ref","binding_kind","binding_id"],"additionalProperties":false,"properties":{"source_subject":{"type":"string","minLength":1},"source_level":{"type":"string","enum":["Local","AuthenticatedExternal","UnauthenticatedExternal","Unknown"]},"signature_status":{"type":"string","enum":["Verified","Unchecked","Invalid"]},"signature_ref":{"type":["string","null"]},"binding_kind":{"type":"string","enum":["Message","Candidate"]},"binding_id":{"type":"string","minLength":1}}},"trust":{"type":"string","enum":["Trusted","Unverified","Rejected"]},"taint":{"type":"object","required":["untrusted_source","derived_from_untrusted"],"additionalProperties":false,"properties":{"untrusted_source":{"type":"boolean"},"derived_from_untrusted":{"type":"boolean"}}}}}"#,
        error_output_schema: Some(
            r#"{"type":"object","required":["error"],"additionalProperties":false,"properties":{"error":{"type":"string","minLength":1}}}"#,
        ),
    },
    ToolPin {
        name: "validate_bmcp_message",
        authority: None,
        valid_arguments: r#"{"message":{}}"#,
        output_schema: r#"{"type":"object","required":["valid","message_type"],"additionalProperties":false,"properties":{"valid":{"type":"boolean","enum":[true]},"message_type":{"type":"string","minLength":1}}}"#,
        error_output_schema: Some(
            r#"{"type":"object","required":["valid","message_type","error"],"additionalProperties":false,"properties":{"valid":{"type":"boolean","enum":[false]},"message_type":{"type":["string","null"]},"error":{"type":"object","required":["code","detail"],"additionalProperties":false,"properties":{"code":{"type":"string","minLength":1},"detail":{"type":"string","minLength":1}}}}}"#,
        ),
    },
];

const PHASE2_ONLY: &[&str] = &[
    "validate_applied_delivery_evidence",
    "digest_applied_delivery_evidence",
    "validate_unified_1_2_17_envelope",
];

struct TestAuthenticator {
    principal_class: &'static str,
    scopes: Vec<String>,
    capabilities: Vec<String>,
}

impl TestAuthenticator {
    fn full() -> Self {
        Self {
            principal_class: "memory_reader",
            scopes: vec![
                "memory.candidates.read".to_owned(),
                "memory.verified.read".to_owned(),
            ],
            capabilities: vec![
                "memory.search_candidates".to_owned(),
                "memory.read_verified".to_owned(),
            ],
        }
    }
    fn without_scope() -> Self {
        Self {
            principal_class: "memory_reader",
            scopes: Vec::new(),
            capabilities: vec!["memory.search_candidates".to_owned()],
        }
    }
    fn without_capability() -> Self {
        Self {
            principal_class: "memory_reader",
            scopes: vec!["memory.candidates.read".to_owned()],
            capabilities: Vec::new(),
        }
    }
    fn wrong_class() -> Self {
        Self {
            principal_class: "auditor",
            scopes: vec!["memory.candidates.read".to_owned()],
            capabilities: vec!["memory.search_candidates".to_owned()],
        }
    }
}

impl TransportAuthenticator for TestAuthenticator {
    fn authenticate(
        &self,
        credential: &[u8],
    ) -> Result<AuthenticatedTransportIdentity, TransportAuthenticationError> {
        if credential != b"rt-18-credential" {
            return Err(TransportAuthenticationError::InvalidCredential);
        }
        AuthenticatedTransportIdentity::from_verified_claims(
            "rt18-principal",
            "rt18-tenant",
            self.principal_class,
            self.scopes.clone(),
            self.capabilities.clone(),
        )
    }
}

#[derive(Default)]
struct CountingMemoryPort;

fn rt18_provenance(candidate_id: &str) -> ProvenanceRecordDto {
    ProvenanceRecordDto {
        source_subject: "rt18-source".to_owned(),
        source_level: ProvenanceSourceLevelDto::Local,
        signature_status: ProvenanceVerificationStatusDto::Verified,
        signature_ref: None,
        binding_kind: ProvenanceBindingKindDto::Candidate,
        binding_id: candidate_id.to_owned(),
    }
}

impl MemoryReadPort for CountingMemoryPort {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError> {
        if request.query == "fail-search" {
            return Err(MemoryReadPortError::Unavailable);
        }
        Ok(SearchCandidatesResponse {
            candidates: vec![MemoryCandidateDto {
                candidate_id: "c-1".to_owned(),
                tenant_id: request.tenant_id,
                provenance: rt18_provenance("c-1"),
                trust: ContentTrustDto::Trusted,
                taint: TaintSetDto::from_bits(false, false),
            }],
        })
    }
    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError> {
        if request.candidate_id != "c-1" {
            return Err(MemoryReadPortError::NotFound);
        }
        Ok(ReadVerifiedResponse {
            candidate_id: request.candidate_id.clone(),
            tenant_id: request.tenant_id,
            content: "verified RT-18 content".to_owned(),
            provenance: rt18_provenance(&request.candidate_id),
            trust: ContentTrustDto::Trusted,
            taint: TaintSetDto::from_bits(false, false),
        })
    }
}

fn responded(outcome: bmcp_server::RequestOutcome) -> Value {
    match outcome {
        bmcp_server::RequestOutcome::Responded { body } => {
            serde_json::from_str(&body).expect("server response must be valid JSON")
        }
        other => panic!("expected a response, got {other:?}"),
    }
}

fn call_unauthenticated(id: u64, name: &str, arguments: &str) -> Value {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": serde_json::from_str::<Value>(arguments)
                .expect("arguments must be valid JSON"),
        },
    })
    .to_string();
    responded(handle_request_body(body.as_bytes()))
}

fn call_authenticated(
    id: u64,
    authenticator: &TestAuthenticator,
    name: &str,
    arguments: &str,
) -> Value {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": serde_json::from_str::<Value>(arguments)
                .expect("arguments must be valid JSON"),
        },
    })
    .to_string();
    let port = CountingMemoryPort;
    responded(
        handle_request_body_with_transport_authenticator_and_memory_port(
            body.as_bytes(),
            b"rt-18-credential",
            authenticator,
            Some(&port),
        ),
    )
}

fn listed_tools() -> Vec<Value> {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let response = responded(handle_request_body(body));
    response["result"]["tools"]
        .as_array()
        .expect("tools/list must return an array")
        .clone()
}

fn tool_error_code(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool errors are delivered as text content")
        .to_owned()
}

fn rt18_json_type_matches(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}

/// Deliberately small, fail-closed subset of JSON Schema used by the pinned
/// output contracts. Unsupported/malformed schema declarations are errors.
fn rt18_validate_schema(value: &Value, schema: &Value, path: &str) -> Result<(), String> {
    let object = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema must be an object"))?;
    for keyword in object.keys() {
        if !matches!(
            keyword.as_str(),
            "type"
                | "required"
                | "properties"
                | "additionalProperties"
                | "items"
                | "enum"
                | "minLength"
        ) {
            return Err(format!("{path}: unsupported schema keyword {keyword}"));
        }
    }
    if let Some(additional) = object.get("additionalProperties") {
        if !additional.is_boolean() {
            return Err(format!("{path}: additionalProperties must be a boolean"));
        }
    }
    if let Some(kind) = object.get("type") {
        let matches = if let Some(kind) = kind.as_str() {
            rt18_json_type_matches(value, kind)
        } else if let Some(kinds) = kind.as_array() {
            if kinds.is_empty()
                || kinds.iter().any(|item| {
                    !item.as_str().is_some_and(|name| {
                        matches!(
                            name,
                            "object"
                                | "array"
                                | "string"
                                | "boolean"
                                | "integer"
                                | "number"
                                | "null"
                        )
                    })
                })
            {
                return Err(format!("{path}: type array contains an unsupported type"));
            }
            kinds.iter().any(|item| {
                item.as_str()
                    .is_some_and(|name| rt18_json_type_matches(value, name))
            })
        } else {
            return Err(format!("{path}: unsupported type declaration"));
        };
        if !matches {
            return Err(format!("{path}: value does not match type {kind}"));
        }
    }
    if let Some(values) = object.get("enum") {
        let values = values
            .as_array()
            .ok_or_else(|| format!("{path}: enum must be an array"))?;
        if !values.contains(value) {
            return Err(format!("{path}: value is outside enum"));
        }
    }
    if let Some(minimum) = object.get("minLength") {
        let minimum = minimum
            .as_u64()
            .ok_or_else(|| format!("{path}: minLength must be a nonnegative integer"))?;
        let text = value
            .as_str()
            .ok_or_else(|| format!("{path}: minLength requires a string"))?;
        if text.chars().count() < minimum as usize {
            return Err(format!("{path}: string is shorter than minLength"));
        }
    }
    if let Some(required) = object.get("required") {
        let required = required
            .as_array()
            .ok_or_else(|| format!("{path}: required must be an array"))?;
        let actual = value
            .as_object()
            .ok_or_else(|| format!("{path}: required requires an object"))?;
        for key in required {
            let key = key
                .as_str()
                .ok_or_else(|| format!("{path}: required entries must be strings"))?;
            if !actual.contains_key(key) {
                return Err(format!("{path}.{key}: required property is missing"));
            }
        }
    }
    if let Some(properties) = object.get("properties") {
        let properties = properties
            .as_object()
            .ok_or_else(|| format!("{path}: properties must be an object"))?;
        let actual = value
            .as_object()
            .ok_or_else(|| format!("{path}: properties requires an object"))?;
        for (key, child) in actual {
            if let Some(child_schema) = properties.get(key) {
                rt18_validate_schema(child, child_schema, &format!("{path}.{key}"))?;
            } else if object.get("additionalProperties") == Some(&Value::Bool(false)) {
                return Err(format!("{path}.{key}: additional property is forbidden"));
            }
        }
    }
    if let Some(items) = object.get("items") {
        let values = value
            .as_array()
            .ok_or_else(|| format!("{path}: items requires an array"))?;
        for (index, item) in values.iter().enumerate() {
            rt18_validate_schema(item, items, &format!("{path}[{index}]"))?;
        }
    }
    Ok(())
}

#[test]
fn rt18_payload_rejects_extra_result_envelope_field() {
    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "result": {
            "content": [{"type": "text", "text": "{}"}],
            "isError": false,
            "extra": true
        }
    });
    assert!(std::panic::catch_unwind(|| rt18_payload(&response, false)).is_err());
}

fn rt18_payload(response: &Value, expected_error: bool) -> Value {
    assert_eq!(response["jsonrpc"], "2.0");
    assert!(
        response.get("error").is_none(),
        "tool result must use result envelope: {response}"
    );
    let result = &response["result"];
    let result_object = result.as_object().expect("result must be an object");
    assert_eq!(
        result_object.len(),
        2,
        "result must contain exactly content and isError: {response}"
    );
    assert!(
        result_object.contains_key("content") && result_object.contains_key("isError"),
        "result must contain exactly content and isError: {response}"
    );
    assert_eq!(
        result["isError"], expected_error,
        "unexpected isError: {response}"
    );
    let content = result["content"]
        .as_array()
        .expect("content must be an array");
    assert_eq!(
        content.len(),
        1,
        "exactly one text content item is expected"
    );
    assert_eq!(content[0]["type"], "text");
    serde_json::from_str(
        content[0]["text"]
            .as_str()
            .expect("text content must be a string"),
    )
    .expect("handler payload must be valid JSON")
}

fn rt18_assert_pinned_payload(name: &str, response: &Value, expected_error: bool) -> Value {
    let pin = PINNED_CATALOG
        .iter()
        .find(|pin| pin.name == name)
        .expect("tool must be pinned");
    let payload = rt18_payload(response, expected_error);
    let schema = if expected_error {
        pin.error_output_schema
            .expect("error schema must be pinned for this failure")
    } else {
        pin.output_schema
    };
    let schema: Value =
        serde_json::from_str(schema).expect("pinned output schema must be valid JSON");
    rt18_validate_schema(&payload, &schema, name).unwrap_or_else(|error| {
        panic!("{name} output schema mismatch: {error}; payload={payload}")
    });
    payload
}

#[test]
fn rt18_output_schema_validator_rejects_contract_drift() {
    let pin = PINNED_CATALOG
        .iter()
        .find(|pin| pin.name == "memory.read_verified")
        .unwrap();
    let schema: Value = serde_json::from_str(pin.output_schema).unwrap();
    let valid = serde_json::json!({
        "candidate_id":"c-1", "content":"verified RT-18 content",
        "provenance":{"source_subject":"rt18-source","source_level":"Local",
            "signature_status":"Verified","signature_ref":null,
            "binding_kind":"Candidate","binding_id":"c-1"},
        "trust":"Trusted",
        "taint":{"untrusted_source":false,"derived_from_untrusted":false}
    });
    rt18_validate_schema(&valid, &schema, "valid").expect("baseline payload must validate");
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("candidate_id");
    assert!(rt18_validate_schema(&missing, &schema, "missing").is_err());
    let mut wrong_type = valid.clone();
    wrong_type["content"] = Value::Bool(true);
    assert!(rt18_validate_schema(&wrong_type, &schema, "wrong_type").is_err());
    let mut extra = valid.clone();
    extra["unexpected"] = Value::String("drift".to_owned());
    assert!(rt18_validate_schema(&extra, &schema, "extra").is_err());
    let mut enum_drift = valid.clone();
    enum_drift["provenance"]["source_level"] = Value::String("RemoteUnknown".to_owned());
    assert!(rt18_validate_schema(&enum_drift, &schema, "enum_drift").is_err());
    let mut nested_drift = valid;
    nested_drift["taint"]["unexpected_nested"] = Value::Bool(false);
    assert!(rt18_validate_schema(&nested_drift, &schema, "nested_drift").is_err());
}

#[test]
fn rt18_real_handlers_match_pinned_success_and_error_payloads() {
    let diagnostics = call_unauthenticated(1840, "protocol.diagnostics", "{}");
    let payload = rt18_assert_pinned_payload("protocol.diagnostics", &diagnostics, false);
    assert_eq!(
        payload["tools"],
        serde_json::json!([
            "protocol.diagnostics",
            "memory.search_candidates",
            "memory.read_verified",
            "validate_bmcp_message"
        ])
    );
    let search = call_authenticated(
        1841,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        r#"{"query":"shape"}"#,
    );
    let payload = rt18_assert_pinned_payload("memory.search_candidates", &search, false);
    assert_eq!(payload["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(payload["candidates"][0]["candidate_id"], "c-1");
    let search_error = call_authenticated(
        1842,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        r#"{"query":"fail-search"}"#,
    );
    rt18_assert_pinned_payload("memory.search_candidates", &search_error, true);
    let read = call_authenticated(
        1843,
        &TestAuthenticator::full(),
        "memory.read_verified",
        r#"{"candidate_id":"c-1"}"#,
    );
    let payload = rt18_assert_pinned_payload("memory.read_verified", &read, false);
    assert_eq!(payload["content"], "verified RT-18 content");
    let read_error = call_authenticated(
        1844,
        &TestAuthenticator::full(),
        "memory.read_verified",
        r#"{"candidate_id":"c-missing"}"#,
    );
    rt18_assert_pinned_payload("memory.read_verified", &read_error, true);
    let fixture = include_str!("fixtures/valid.json");
    let fixture: Value = serde_json::from_str(fixture).expect("valid.json fixture must parse");
    let arguments = serde_json::json!({"message":fixture}).to_string();
    let valid_message = call_unauthenticated(1845, "validate_bmcp_message", &arguments);
    rt18_assert_pinned_payload("validate_bmcp_message", &valid_message, false);
    let invalid_message = call_unauthenticated(1846, "validate_bmcp_message", r#"{"message":{}}"#);
    rt18_assert_pinned_payload("validate_bmcp_message", &invalid_message, true);
}

#[test]
fn rt_18_published_catalog_matches_the_pinned_contract() {
    let tools = listed_tools();
    let mut listed: Vec<String> = tools
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .expect("every catalog entry has a name")
                .to_owned()
        })
        .collect();
    listed.sort();
    let mut pinned: Vec<String> = PINNED_CATALOG
        .iter()
        .map(|pin| pin.name.to_owned())
        .collect();
    pinned.sort();
    assert_eq!(
        listed, pinned,
        "tools/list drifted from the pinned contract"
    );
    for tool in &tools {
        let schema = &tool["inputSchema"];
        assert_eq!(
            schema["type"], "object",
            "{} must publish an object input schema",
            tool["name"]
        );
        assert!(
            tool.get("handler").is_none(),
            "{} leaked dispatch metadata into the published catalog",
            tool["name"]
        );
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "{} must publish a description",
            tool["name"]
        );
    }
    for phase2 in PHASE2_ONLY {
        assert!(
            !listed.iter().any(|name| name == phase2),
            "{phase2} is Phase 2 and must not be advertised"
        );
    }
}

fn rt18_probe_with_unexpected_member(arguments: &str) -> String {
    let mut probe: Value =
        serde_json::from_str(arguments).expect("pinned arguments must be valid JSON");
    probe
        .as_object_mut()
        .expect("pinned arguments must be a JSON object")
        .insert(
            "__rt18_unexpected".to_owned(),
            Value::String("probe".to_owned()),
        );
    probe.to_string()
}

#[test]
fn rt_18_schema_dispatch_parity_rejects_arguments_the_schema_forbids() {
    for pin in PINNED_CATALOG {
        let probe = rt18_probe_with_unexpected_member(pin.valid_arguments);
        let response = call_authenticated(1801, &TestAuthenticator::full(), pin.name, &probe);
        assert_eq!(response["error"]["code"], -32602, "{}", pin.name);
        let message = response["error"]["message"]
            .as_str()
            .expect("error message is a string");
        assert!(
            message.contains("unexpected argument: __rt18_unexpected"),
            "{} accepted an argument its schema forbids: {message}",
            pin.name
        );
    }
    let nested_probe = rt18_probe_with_unexpected_member(r#"{"message":{}}"#);
    let response = call_authenticated(
        1804,
        &TestAuthenticator::full(),
        "validate_bmcp_message",
        &nested_probe,
    );
    assert_eq!(response["error"]["code"], -32602);
    let message = response["error"]["message"]
        .as_str()
        .expect("error message is a string");
    assert!(
        message.contains("unexpected argument: __rt18_unexpected"),
        "validate_bmcp_message accepted an unexpected argument with an empty nested object: {message}"
    );
    let response = call_authenticated(
        1802,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        "{}",
    );
    assert_eq!(response["error"]["code"], -32602);
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("missing required argument: query")),
        "schema-declared required member was not enforced"
    );
    let response = call_authenticated(
        1803,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        r#"{"query":"parity"}"#,
    );
    assert_eq!(
        response["result"]["isError"], false,
        "schema-valid arguments must dispatch: {response}"
    );
}

#[test]
fn rt_18_authz_parity_gates_every_identity_tool_fail_closed() {
    for pin in PINNED_CATALOG {
        let Some((class, scope, capability)) = pin.authority else {
            continue;
        };
        let response = call_unauthenticated(1810, pin.name, r#"{}"#);
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"Unauthenticated"}"#,
            "{} must fail closed without a transport identity",
            pin.name
        );

        let response =
            call_authenticated(1811, &TestAuthenticator::without_scope(), pin.name, r#"{}"#);
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"Unauthorized"}"#,
            "{} accepted a caller without scope {scope}",
            pin.name
        );

        let response = call_authenticated(
            1812,
            &TestAuthenticator::without_capability(),
            pin.name,
            r#"{}"#,
        );
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"Unauthorized"}"#,
            "{} accepted a caller without capability {capability}",
            pin.name
        );

        let response =
            call_authenticated(1813, &TestAuthenticator::wrong_class(), pin.name, r#"{}"#);
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"Unauthorized"}"#,
            "{} accepted a caller whose class is not {class}",
            pin.name
        );
    }

    let response = call_unauthenticated(1814, "protocol.diagnostics", "{}");
    assert_eq!(
        response["result"]["isError"], false,
        "protocol.diagnostics must not require identity: {response}"
    );
}

#[test]
fn rt_18_unknown_and_phase2_tools_are_rejected_not_silently_dispatched() {
    let response = call_unauthenticated(1820, "memory.does_not_exist", "{}");
    assert_eq!(response["error"]["code"], -32602);
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|m| m == "unknown tool: memory.does_not_exist"),
        "unknown tools must be named in the rejection"
    );

    for phase2 in PHASE2_ONLY {
        let response = call_unauthenticated(1821, phase2, "{}");
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"UnavailableInPhase"}"#,
            "{phase2} is not in tools/list and must not be dispatchable"
        );
    }
}

#[test]
fn rt_18_return_shape_matches_the_published_output_envelope() {
    let diagnostics = call_unauthenticated(1830, "protocol.diagnostics", "{}");
    rt18_assert_pinned_payload("protocol.diagnostics", &diagnostics, false);

    let search = call_authenticated(
        1831,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        r#"{"query":"shape"}"#,
    );
    rt18_assert_pinned_payload("memory.search_candidates", &search, false);

    let read = call_authenticated(
        1832,
        &TestAuthenticator::full(),
        "memory.read_verified",
        r#"{"candidate_id":"c-1"}"#,
    );
    rt18_assert_pinned_payload("memory.read_verified", &read, false);

    let fixture = include_str!("fixtures/valid.json");
    let fixture: Value = serde_json::from_str(fixture).expect("valid fixture JSON");
    let arguments = serde_json::json!({"message":fixture}).to_string();
    let validation = call_unauthenticated(1833, "validate_bmcp_message", &arguments);
    rt18_assert_pinned_payload("validate_bmcp_message", &validation, false);
}

fn rt18_tcp_request(address: std::net::SocketAddr, request: &str) -> Value {
    let mut stream = TcpStream::connect(address).expect("connect to running BMCP server");
    stream
        .write_all(request.as_bytes())
        .expect("write JSON-RPC request");
    stream.write_all(b"\n").expect("terminate JSON-RPC line");
    stream.flush().expect("flush JSON-RPC request");

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read JSON-RPC response until server closes connection");
    serde_json::from_str(&response).expect("TCP response must be valid JSON")
}

#[test]
fn rt_18_eight_parity_dimensions_pass() {
    let tools = listed_tools();
    let mut listed_names: Vec<String> = tools
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .expect("catalog tool name must be a string")
                .to_owned()
        })
        .collect();
    listed_names.sort();
    let mut pinned_names: Vec<String> = PINNED_CATALOG
        .iter()
        .map(|pin| pin.name.to_owned())
        .collect();
    pinned_names.sort();
    assert_eq!(listed_names, pinned_names);
    for phase2 in PHASE2_ONLY {
        assert!(!listed_names.iter().any(|name| name == phase2));
    }

    for tool in &tools {
        assert!(
            tool["description"]
                .as_str()
                .is_some_and(|description| !description.is_empty()),
            "{} must have a non-empty description",
            tool["name"]
        );
        assert!(
            tool.get("handler").is_none(),
            "{} must not expose a handler",
            tool["name"]
        );
    }

    for tool in &tools {
        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], "object", "{}", tool["name"]);
        assert_eq!(
            schema["additionalProperties"], false,
            "{} must reject undeclared arguments",
            tool["name"]
        );
        if let Some(required) = schema.get("required") {
            assert!(
                required.is_array(),
                "{} must publish required as an array when present",
                tool["name"]
            );
        } else {
            assert_eq!(
                schema["properties"].as_object().map(serde_json::Map::len),
                Some(0),
                "{} may omit required only when it has no input properties",
                tool["name"]
            );
        }
    }

    for pin in PINNED_CATALOG {
        let unexpected = rt18_probe_with_unexpected_member(pin.valid_arguments);
        let response = call_authenticated(1881, &TestAuthenticator::full(), pin.name, &unexpected);
        assert_eq!(response["error"]["code"], -32602, "{}", pin.name);
    }
    let missing_required = call_authenticated(
        1882,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        "{}",
    );
    assert_eq!(missing_required["error"]["code"], -32602);
    assert!(missing_required["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("missing required argument: query")));
    let valid_dispatch = call_authenticated(
        1883,
        &TestAuthenticator::full(),
        "memory.search_candidates",
        r#"{"query":"parity"}"#,
    );
    assert!(
        valid_dispatch["error"].is_null(),
        "valid schema arguments must reach dispatch: {valid_dispatch}"
    );
    assert_eq!(valid_dispatch["result"]["isError"], false);

    for pin in PINNED_CATALOG {
        let Some((class, scope, capability)) = pin.authority else {
            continue;
        };
        let unauthenticated = call_unauthenticated(1884, pin.name, pin.valid_arguments);
        assert_eq!(
            tool_error_code(&unauthenticated),
            r#"{"error":"Unauthenticated"}"#,
            "{} must require authenticated transport identity",
            pin.name
        );

        let without_scope = call_authenticated(
            1885,
            &TestAuthenticator::without_scope(),
            pin.name,
            pin.valid_arguments,
        );
        assert_eq!(
            tool_error_code(&without_scope),
            r#"{"error":"Unauthorized"}"#,
            "{} must require scope {scope}",
            pin.name
        );

        let without_capability = call_authenticated(
            1886,
            &TestAuthenticator::without_capability(),
            pin.name,
            pin.valid_arguments,
        );
        assert_eq!(
            tool_error_code(&without_capability),
            r#"{"error":"Unauthorized"}"#,
            "{} must require capability {capability}",
            pin.name
        );

        let wrong_class = call_authenticated(
            1887,
            &TestAuthenticator::wrong_class(),
            pin.name,
            pin.valid_arguments,
        );
        assert_eq!(
            tool_error_code(&wrong_class),
            r#"{"error":"Unauthorized"}"#,
            "{} must require principal class {class}",
            pin.name
        );
    }
    let identity_free = call_unauthenticated(1888, "protocol.diagnostics", "{}");
    assert_eq!(identity_free["result"]["isError"], false);

    let unknown = call_unauthenticated(1889, "memory.unknown_rt18_tool", "{}");
    assert_eq!(unknown["error"]["code"], -32602);
    assert_eq!(
        unknown["error"]["message"],
        "unknown tool: memory.unknown_rt18_tool"
    );
    for phase2 in PHASE2_ONLY {
        let response = call_unauthenticated(1890, phase2, "{}");
        assert_eq!(
            tool_error_code(&response),
            r#"{"error":"UnavailableInPhase"}"#,
            "{phase2} must remain unavailable in Phase 1"
        );
    }

    rt18_real_handlers_match_pinned_success_and_error_payloads();

    let server = RunningServer::start_with_tools_list_hash_enforcement(
        ServerConfig::new("127.0.0.1:0"),
        true,
    )
    .expect("start server with tools-list hash enforcement");
    let address = server.local_addr();

    let tcp_list = rt18_tcp_request(
        address,
        r#"{"jsonrpc":"2.0","id":1894,"method":"tools/list"}"#,
    );
    assert_eq!(tcp_list["id"], 1894);
    let tcp_tools = tcp_list["result"]["tools"]
        .as_array()
        .expect("TCP tools/list must return tools");
    let mut tcp_names: Vec<String> = tcp_tools
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .expect("TCP catalog tool name must be a string")
                .to_owned()
        })
        .collect();
    tcp_names.sort();
    assert_eq!(tcp_names, listed_names);

    let tcp_diagnostics = rt18_tcp_request(
        address,
        r#"{"jsonrpc":"2.0","id":1895,"method":"tools/call","params":{"name":"protocol.diagnostics","arguments":{}}}"#,
    );
    assert_eq!(tcp_diagnostics["id"], 1895);
    assert_eq!(tcp_diagnostics["result"]["isError"], false);
    let diagnostics_text = tcp_diagnostics["result"]["content"][0]["text"]
        .as_str()
        .expect("diagnostics result must be text");
    let diagnostics: Value =
        serde_json::from_str(diagnostics_text).expect("diagnostics payload must be JSON");
    let mut diagnostics_names: Vec<String> = diagnostics["tools"]
        .as_array()
        .expect("diagnostics must publish a tools array")
        .iter()
        .map(|name| {
            name.as_str()
                .expect("diagnostics tool name must be a string")
                .to_owned()
        })
        .collect();
    diagnostics_names.sort();
    assert_eq!(diagnostics_names, listed_names);

    server.shutdown().expect("shutdown TCP parity server");
    println!("RT18_EIGHT_PARITY_DIMENSIONS_PASS");
}
