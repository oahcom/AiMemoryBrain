use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::transport_auth::AuthenticatedTransportIdentity;

pub(crate) const PROTOCOL_VERSION: &str = "2024-11-05";
pub(crate) const PHASE: &str = "Phase 1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ToolPhase {
    Phase1,
    Phase2,
}

/// Workload scheduling priority class for runtime admission control (P0–P3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum WorkloadClass {
    P0SafetyCritical,
    P1Interactive,
    P2Batch,
    P3Maintenance,
}

/// Configuration for P0–P3 + CoDel admission control and per-principal quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionConfig {
    pub max_concurrency: usize,
    pub max_per_principal: usize,
    pub codel_target_sojourn_ms: u64,
    pub codel_interval_ms: u64,
    pub overload_retry_after_ms: u64,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 16,
            max_per_principal: 4,
            codel_target_sojourn_ms: 20,
            codel_interval_ms: 100,
            overload_retry_after_ms: 50,
        }
    }
}

struct AdmissionState {
    in_flight_total: usize,
    in_flight_non_p0: usize,
    per_principal: HashMap<(String, String), usize>,
    first_above_target_at: Option<Instant>,
    dropping: bool,
}

/// Runtime admission controller enforcing P0–P3 slot reservation, per-principal
/// noisy-neighbor quotas, and CoDel sojourn-based overload shedding.
pub struct RuntimeAdmissionController {
    config: AdmissionConfig,
    p0_reserved_slots: usize,
    state: Mutex<AdmissionState>,
}

pub struct AdmissionPermit<'a> {
    controller: &'a RuntimeAdmissionController,
    workload: WorkloadClass,
    principal_key: Option<(String, String)>,
}

impl Drop for AdmissionPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.controller.state.lock() {
            state.in_flight_total = state.in_flight_total.saturating_sub(1);
            if self.workload != WorkloadClass::P0SafetyCritical {
                state.in_flight_non_p0 = state.in_flight_non_p0.saturating_sub(1);
            }
            if let Some(key) = self.principal_key.take() {
                if let Some(count) = state.per_principal.get_mut(&key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        state.per_principal.remove(&key);
                    }
                }
            }
        }
    }
}

impl RuntimeAdmissionController {
    pub fn new(config: AdmissionConfig) -> Self {
        let max_concurrency = config.max_concurrency.max(2);
        // Reserve at least 40% of global slots (minimum 1) for P0SafetyCritical.
        let p0_reserved_slots = (max_concurrency.saturating_mul(2).div_ceil(5)).max(1);
        Self {
            config: AdmissionConfig {
                max_concurrency,
                max_per_principal: config.max_per_principal.max(1),
                ..config
            },
            p0_reserved_slots,
            state: Mutex::new(AdmissionState {
                in_flight_total: 0,
                in_flight_non_p0: 0,
                per_principal: HashMap::new(),
                first_above_target_at: None,
                dropping: false,
            }),
        }
    }

    /// Records an observed queue/sojourn duration for CoDel overload detection.
    pub fn record_sojourn(&self, sojourn: Duration, now: Instant) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let target = Duration::from_millis(self.config.codel_target_sojourn_ms);
        let interval = Duration::from_millis(self.config.codel_interval_ms);
        if sojourn < target {
            state.first_above_target_at = None;
            state.dropping = false;
        } else {
            match state.first_above_target_at {
                None => state.first_above_target_at = Some(now),
                Some(since) if now.saturating_duration_since(since) >= interval => {
                    state.dropping = true;
                }
                Some(_) => {}
            }
        }
    }

    pub fn is_codel_dropping(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.dropping)
            .unwrap_or(true)
    }

    pub(crate) fn try_admit(
        &self,
        workload: WorkloadClass,
        principal_key: Option<(String, String)>,
    ) -> Result<AdmissionPermit<'_>, ToolError> {
        let mut state = self.state.lock().map_err(|_| ToolError::Overloaded {
            retry_after_ms: self.config.overload_retry_after_ms,
        })?;

        if state.dropping && workload != WorkloadClass::P0SafetyCritical {
            return Err(ToolError::Overloaded {
                retry_after_ms: self.config.overload_retry_after_ms,
            });
        }

        if state.in_flight_total >= self.config.max_concurrency {
            return Err(ToolError::Overloaded {
                retry_after_ms: self.config.overload_retry_after_ms,
            });
        }

        let non_p0_cap = self
            .config
            .max_concurrency
            .saturating_sub(self.p0_reserved_slots);
        if workload != WorkloadClass::P0SafetyCritical && state.in_flight_non_p0 >= non_p0_cap {
            return Err(ToolError::Overloaded {
                retry_after_ms: self.config.overload_retry_after_ms,
            });
        }

        if let Some(ref key) = principal_key {
            let current = state.per_principal.get(key).copied().unwrap_or(0);
            if current >= self.config.max_per_principal {
                return Err(ToolError::QuotaExceeded);
            }
            state.per_principal.insert(key.clone(), current + 1);
        }

        state.in_flight_total += 1;
        if workload != WorkloadClass::P0SafetyCritical {
            state.in_flight_non_p0 += 1;
        }

        Ok(AdmissionPermit {
            controller: self,
            workload,
            principal_key,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ToolHandler {
    ProtocolDiagnostics,
    MemorySearchCandidates,
    MemoryReadVerified,
    ValidateBmcpMessage,
    ValidateAppliedDeliveryEvidence,
    DigestAppliedDeliveryEvidence,
    ValidateUnifiedEnvelope,
    #[cfg(test)]
    EchoArguments,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ToolDescriptor {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: &'static str,
    pub phase: ToolPhase,
    pub workload_class: WorkloadClass,
    pub required_principal_class: Option<&'static str>,
    pub required_scope: Option<&'static str>,
    pub required_capability: Option<&'static str>,
    handler: ToolHandler,
}

const DIAGNOSTICS: ToolDescriptor = ToolDescriptor {
    name: "protocol.diagnostics",
    description: "Return static BMCP protocol, phase, tool catalog, and build diagnostics.",
    input_schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    phase: ToolPhase::Phase1,
    workload_class: WorkloadClass::P2Batch,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::ProtocolDiagnostics,
};

const SEARCH_CANDIDATES: ToolDescriptor = ToolDescriptor {
    name: "memory.search_candidates",
    description: "Search memory candidates. Requires an authenticated memory reader.",
    input_schema: r#"{"type":"object","properties":{"query":{"type":"string","minLength":1},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["query"],"additionalProperties":false}"#,
    phase: ToolPhase::Phase1,
    workload_class: WorkloadClass::P1Interactive,
    required_principal_class: Some("memory_reader"),
    required_scope: Some("memory.candidates.read"),
    required_capability: Some("memory.search_candidates"),
    handler: ToolHandler::MemorySearchCandidates,
};

const READ_VERIFIED: ToolDescriptor = ToolDescriptor {
    name: "memory.read_verified",
    description:
        "Read memory through the verified-read pipeline. Requires an authenticated memory reader.",
    input_schema: r#"{"type":"object","properties":{"candidate_id":{"type":"string","minLength":1}},"required":["candidate_id"],"additionalProperties":false}"#,
    phase: ToolPhase::Phase1,
    workload_class: WorkloadClass::P0SafetyCritical,
    required_principal_class: Some("memory_reader"),
    required_scope: Some("memory.verified.read"),
    required_capability: Some("memory.read_verified"),
    handler: ToolHandler::MemoryReadVerified,
};

const VALIDATE_BMCP_MESSAGE: ToolDescriptor = ToolDescriptor {
    name: "validate_bmcp_message",
    description: "Validate a BMCP message by its message_type discriminator.",
    input_schema: r#"{"type":"object","properties":{"message":{"type":"object"}},"required":["message"],"additionalProperties":false}"#,
    phase: ToolPhase::Phase1,
    workload_class: WorkloadClass::P2Batch,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::ValidateBmcpMessage,
};

const VALIDATE_EVIDENCE: ToolDescriptor = ToolDescriptor {
    name: "validate_applied_delivery_evidence",
    description:
        "Parse and validate an AppliedDeliveryEvidence record; returns validity and its p0 digest.",
    input_schema: r#"{"type":"object","properties":{"evidence":{"type":"object"}},"required":["evidence"]}"#,
    phase: ToolPhase::Phase2,
    workload_class: WorkloadClass::P3Maintenance,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::ValidateAppliedDeliveryEvidence,
};

const DIGEST_EVIDENCE: ToolDescriptor = ToolDescriptor {
    name: "digest_applied_delivery_evidence",
    description: "Compute the p0 digest of a valid AppliedDeliveryEvidence record.",
    input_schema: r#"{"type":"object","properties":{"evidence":{"type":"object"}},"required":["evidence"]}"#,
    phase: ToolPhase::Phase2,
    workload_class: WorkloadClass::P3Maintenance,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::DigestAppliedDeliveryEvidence,
};

const VALIDATE_ENVELOPE: ToolDescriptor = ToolDescriptor {
    name: "validate_unified_1_2_17_envelope",
    description: "Validate a unified 1.2.17 protocol envelope.",
    input_schema: r#"{"type":"object","properties":{"envelope":{"type":"object"}},"required":["envelope"]}"#,
    phase: ToolPhase::Phase2,
    workload_class: WorkloadClass::P3Maintenance,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::ValidateUnifiedEnvelope,
};

const CATALOG: &[ToolDescriptor] = &[
    DIAGNOSTICS,
    SEARCH_CANDIDATES,
    READ_VERIFIED,
    VALIDATE_BMCP_MESSAGE,
    VALIDATE_EVIDENCE,
    DIGEST_EVIDENCE,
    VALIDATE_ENVELOPE,
];

pub(crate) fn lookup(name: &str) -> Option<&'static ToolDescriptor> {
    CATALOG.iter().find(|descriptor| descriptor.name == name)
}

pub(crate) fn phase1_descriptors() -> impl Iterator<Item = &'static ToolDescriptor> {
    CATALOG
        .iter()
        .filter(|descriptor| descriptor.phase == ToolPhase::Phase1)
}

fn json_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());

    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(output, "\\u{:04x}", c as u32);
            }
            c => output.push(c),
        }
    }

    output
}

/// Generates the only Phase 1 tools/list representation.
/// Handler metadata is deliberately excluded to preserve the approved JSON bytes.
pub(crate) fn phase1_tools_json() -> String {
    let mut output = String::from("[");

    for (index, descriptor) in phase1_descriptors().enumerate() {
        if index != 0 {
            output.push(',');
        }

        output.push_str(&format!(
            "{{\"name\":\"{}\",\"description\":\"{}\",\"inputSchema\":{}}}",
            json_escape(descriptor.name),
            json_escape(descriptor.description),
            descriptor.input_schema
        ));
    }

    output.push(']');
    output
}

/// Anti-enumeration `tools/list` projection: exposes only Phase 1 tools that
/// `caller` is authorized to invoke. Unauthenticated callers never see
/// identity-gated memory tools.
pub(crate) fn phase1_tools_json_for_caller(caller: Option<&AuthenticatedCaller>) -> String {
    let mut output = String::from("[");
    let mut emitted = 0usize;

    for descriptor in phase1_descriptors() {
        if authorize(descriptor, caller).is_err() {
            continue;
        }
        if emitted != 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"name\":\"{}\",\"description\":\"{}\",\"inputSchema\":{}}}",
            json_escape(descriptor.name),
            json_escape(descriptor.description),
            descriptor.input_schema
        ));
        emitted += 1;
    }

    output.push(']');
    output
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ToolError {
    UnknownTool,
    UnavailableInPhase,
    Unauthenticated,
    Unauthorized,
    TenantMismatch,
    Overloaded {
        retry_after_ms: u64,
    },
    QuotaExceeded,
    #[allow(dead_code)]
    DeadlineExceeded,
    #[allow(dead_code)]
    ResponseTooLarge,
    NotWired,
    InvalidArguments {
        detail: String,
    },
}

impl ToolError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::UnknownTool => "UnknownTool",
            Self::UnavailableInPhase => "UnavailableInPhase",
            Self::Unauthenticated => "Unauthenticated",
            Self::Unauthorized => "Unauthorized",
            Self::TenantMismatch => "TenantMismatch",
            Self::Overloaded { .. } => "Overloaded",
            Self::QuotaExceeded => "QuotaExceeded",
            Self::DeadlineExceeded => "DeadlineExceeded",
            Self::ResponseTooLarge => "ResponseTooLarge",
            Self::NotWired => "NotWired",
            Self::InvalidArguments { .. } => "InvalidArguments",
        }
    }

    pub(crate) fn to_tool_error_json(&self) -> String {
        match self {
            Self::Overloaded { retry_after_ms } => {
                format!("{{\"error\":\"Overloaded\",\"retry_after_ms\":{retry_after_ms}}}")
            }
            _ => format!("{{\"error\":\"{}\"}}", self.code()),
        }
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments { detail } => write!(f, "{}: {detail}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for ToolError {}

/// There is deliberately no public constructor and no public fields.
/// Production construction happens only at the transport boundary.
pub(crate) struct AuthenticatedCaller {
    principal_id: String,
    tenant_id: String,
    principal_class: String,
    scopes: Vec<String>,
    capabilities: Vec<String>,
    #[allow(dead_code)]
    scope_bindings: BTreeMap<String, String>,
}

impl AuthenticatedCaller {
    /// The only production construction path.
    ///
    /// The input can only come from the transport authentication boundary,
    /// which is why JSON-RPC parameters can never become a caller identity.
    pub(crate) fn from_transport(identity: AuthenticatedTransportIdentity) -> Self {
        let (principal_id, tenant_id, principal_class, scopes, capabilities, scope_bindings) =
            identity.into_parts();
        Self {
            principal_id,
            tenant_id,
            principal_class,
            scopes: scopes.into_iter().collect(),
            capabilities: capabilities.into_iter().collect(),
            scope_bindings,
        }
    }

    /// Returns the principal identity established by transport authentication.
    ///
    /// This value must not be replaced by a principal identifier supplied in
    /// JSON-RPC tool arguments.
    pub(crate) fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Returns the tenant identity established by transport authentication.
    ///
    /// This value must not be replaced by a tenant identifier supplied in
    /// JSON-RPC tool arguments.
    pub(crate) fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
}

#[cfg(test)]
impl AuthenticatedCaller {
    pub(crate) fn test_authenticated(
        principal_class: &str,
        scopes: &[&str],
        capabilities: &[&str],
    ) -> Self {
        Self {
            principal_id: "test-principal".to_owned(),
            tenant_id: "test-tenant".to_owned(),
            principal_class: principal_class.to_owned(),
            scopes: scopes.iter().map(|value| (*value).to_owned()).collect(),
            capabilities: capabilities
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
            scope_bindings: BTreeMap::new(),
        }
    }
}

fn authorize(
    descriptor: &ToolDescriptor,
    caller: Option<&AuthenticatedCaller>,
) -> Result<(), ToolError> {
    let requires_identity = descriptor.required_principal_class.is_some()
        || descriptor.required_scope.is_some()
        || descriptor.required_capability.is_some();

    if !requires_identity {
        return Ok(());
    }

    let caller = caller.ok_or(ToolError::Unauthenticated)?;

    // An absent or blank tenant binding must never authorize a read.
    if caller.tenant_id().trim().is_empty() {
        return Err(ToolError::TenantMismatch);
    }

    if let Some(required) = descriptor.required_principal_class {
        if caller.principal_class != required {
            return Err(ToolError::Unauthorized);
        }
    }

    if let Some(required) = descriptor.required_scope {
        if !caller.scopes.iter().any(|scope| scope == required) {
            return Err(ToolError::Unauthorized);
        }
    }

    if let Some(required) = descriptor.required_capability {
        if !caller
            .capabilities
            .iter()
            .any(|capability| capability == required)
        {
            return Err(ToolError::Unauthorized);
        }
    }

    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ToolTextResult {
    pub text: String,
    pub is_error: bool,
}

#[cfg(test)]
pub(crate) fn dispatch(
    name: &str,
    arguments: Option<&[u8]>,
    caller: Option<&AuthenticatedCaller>,
) -> Result<ToolTextResult, ToolError> {
    dispatch_with_memory_port(name, arguments, caller, None)
}

/// Production dispatch with a request-scoped memory-read port.
///
/// The dispatch order is intentionally fixed:
/// lookup -> phase gate -> authorization -> argument validation -> handler.
/// The memory port is injected by the trusted caller and is never obtained
/// from tool arguments.
#[cfg(test)]
pub(crate) fn dispatch_with_memory_port(
    name: &str,
    arguments: Option<&[u8]>,
    caller: Option<&AuthenticatedCaller>,
    memory_port: Option<&dyn crate::memory_read::MemoryReadPort>,
) -> Result<ToolTextResult, ToolError> {
    dispatch_with_options(name, arguments, caller, memory_port, None, false)
}

/// Zero-trust dispatch supporting P0–P3/CoDel admission control and
/// anti-enumeration error collapsing.
pub(crate) fn dispatch_with_options(
    name: &str,
    arguments: Option<&[u8]>,
    caller: Option<&AuthenticatedCaller>,
    memory_port: Option<&dyn crate::memory_read::MemoryReadPort>,
    admission: Option<&RuntimeAdmissionController>,
    anti_enumeration: bool,
) -> Result<ToolTextResult, ToolError> {
    let descriptor = lookup(name).ok_or(ToolError::UnknownTool)?;

    // Production dispatch never invokes Phase 2 handlers.
    if descriptor.phase != ToolPhase::Phase1 {
        return Err(if anti_enumeration {
            ToolError::UnknownTool
        } else {
            ToolError::UnavailableInPhase
        });
    }

    if let Err(err) = authorize(descriptor, caller) {
        if anti_enumeration {
            return Err(ToolError::UnknownTool);
        }
        return Err(err);
    }

    let _permit = if let Some(controller) = admission {
        let principal_key = caller.map(|c| (c.tenant_id().to_owned(), c.principal_id().to_owned()));
        Some(controller.try_admit(descriptor.workload_class, principal_key)?)
    } else {
        None
    };

    let dispatch_started = Instant::now();
    let arguments = arguments.unwrap_or(b"{}");

    let result = validate_arguments(descriptor, arguments).and_then(|()| {
        dispatch_descriptor_with_memory_port(
            descriptor,
            caller,
            Some(arguments),
            memory_port,
            anti_enumeration,
        )
    });

    if let Some(controller) = admission {
        let finished = Instant::now();
        controller.record_sojourn(
            finished.saturating_duration_since(dispatch_started),
            finished,
        );
    }

    result
}

/// Validates one `tools/call` arguments object against the descriptor's
/// published `input_schema`, which stays the single source of truth.
///
/// Every violation is fail-closed: missing required members, members the
/// schema forbids via `additionalProperties: false`, and type or
/// `minLength`/`minimum`/`maximum` mismatches are rejected with a detail
/// naming the offending member.
fn validate_arguments(descriptor: &ToolDescriptor, arguments: &[u8]) -> Result<(), ToolError> {
    let invalid = |detail: String| ToolError::InvalidArguments { detail };

    let arguments_value = bmcp_protocol::strict_json::parse_strict(arguments)
        .map_err(|error| invalid(format!("arguments are not valid strict JSON: {error:?}")))?;

    if !arguments_value.is_object() {
        return Err(invalid("arguments must be a JSON object".to_owned()));
    }

    let schema = bmcp_protocol::strict_json::parse_strict(descriptor.input_schema.as_bytes())
        .map_err(|error| invalid(format!("descriptor input_schema is invalid: {error:?}")))?;

    if !schema.is_object() {
        return Err(invalid(
            "descriptor input_schema must be a JSON object".to_owned(),
        ));
    }

    let arguments_object = arguments_value
        .as_object()
        .ok_or_else(|| invalid("arguments must be a JSON object".to_owned()))?;

    let properties = schema
        .get("properties")
        .and_then(|properties| properties.as_object());

    if let Some(required) = schema.get("required").and_then(|value| value.as_array()) {
        for required in required {
            let required = required
                .as_str()
                .ok_or_else(|| invalid("descriptor required entry is not a string".to_owned()))?;

            match arguments_value.get(required) {
                Some(value) if !value.is_null() => {}
                _ => return Err(invalid(format!("missing required argument: {required}"))),
            }
        }
    }

    let additional_properties_allowed = schema
        .get("additionalProperties")
        .and_then(|value| value.as_bool())
        != Some(false);

    for (name, value) in arguments_object {
        let Some(property_schema) = properties.and_then(|properties| properties.get(name)) else {
            if !additional_properties_allowed {
                return Err(invalid(format!("unexpected argument: {name}")));
            }
            continue;
        };

        let Some(expected_type) = property_schema.get("type").and_then(|value| value.as_str())
        else {
            return Err(invalid(format!(
                "descriptor property {name} has no supported type declaration"
            )));
        };

        let type_matches = match expected_type {
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            "null" => value.is_null(),
            _ => {
                return Err(invalid(format!(
                    "unsupported schema type {expected_type} for argument {name}"
                )));
            }
        };

        if !type_matches {
            return Err(invalid(format!(
                "argument {name} must have type {expected_type}"
            )));
        }

        if let Some(min_length) = property_schema
            .get("minLength")
            .and_then(|value| value.as_u64())
        {
            if let Some(string) = value.as_str() {
                if string.chars().count() < min_length as usize {
                    return Err(invalid(format!(
                        "argument {name} must have minimum length {min_length}"
                    )));
                }
            }
        }

        if let Some(minimum) = property_schema
            .get("minimum")
            .and_then(|value| value.as_i64())
        {
            let below_minimum = value.as_i64().is_some_and(|number| number < minimum)
                || value.as_u64().is_some_and(|number| number < minimum as u64);

            if below_minimum {
                return Err(invalid(format!(
                    "argument {name} must be at least {minimum}"
                )));
            }
        }

        if let Some(maximum) = property_schema
            .get("maximum")
            .and_then(|value| value.as_i64())
        {
            let above_maximum = value.as_i64().is_some_and(|number| number > maximum)
                || value.as_u64().is_some_and(|number| number > maximum as u64);

            if above_maximum {
                return Err(invalid(format!(
                    "argument {name} must be at most {maximum}"
                )));
            }
        }
    }

    Ok(())
}

/// Dispatches a descriptor using the raw bytes for the current invocation.
///
/// For Phase 1 production calls, `payload` contains the original arguments
/// bytes after successful schema validation. For the test-only Phase 2 path,
/// `payload` retains its original meaning: raw evidence or envelope bytes.
#[cfg(test)]
fn dispatch_descriptor(
    descriptor: &ToolDescriptor,
    caller: Option<&AuthenticatedCaller>,
    payload: Option<&[u8]>,
) -> Result<ToolTextResult, ToolError> {
    dispatch_descriptor_with_memory_port(descriptor, caller, payload, None, false)
}

fn dispatch_descriptor_with_memory_port(
    descriptor: &ToolDescriptor,
    caller: Option<&AuthenticatedCaller>,
    payload: Option<&[u8]>,
    memory_port: Option<&dyn crate::memory_read::MemoryReadPort>,
    anti_enumeration: bool,
) -> Result<ToolTextResult, ToolError> {
    match descriptor.handler {
        ToolHandler::ProtocolDiagnostics => {
            let names = phase1_descriptors()
                .filter(|descriptor| !anti_enumeration || authorize(descriptor, caller).is_ok())
                .map(|descriptor| format!("\"{}\"", json_escape(descriptor.name)))
                .collect::<Vec<_>>()
                .join(",");

            let payload = format!(
                concat!(
                    "{{\"protocol_version\":\"{}\",",
                    "\"phase\":\"{}\",",
                    "\"tools\":[{}],",
                    "\"build\":{{\"package\":\"bmcp-server\",\"version\":\"{}\"}}}}"
                ),
                PROTOCOL_VERSION,
                PHASE,
                names,
                env!("CARGO_PKG_VERSION")
            );

            Ok(ToolTextResult {
                text: payload,
                is_error: false,
            })
        }
        ToolHandler::MemorySearchCandidates => {
            // The caller has already passed authorization and the original
            // arguments have already passed strict schema validation.
            let caller = caller.ok_or(ToolError::Unauthenticated)?;
            let payload = payload.ok_or(ToolError::NotWired)?;
            let port = memory_port.ok_or(ToolError::NotWired)?;

            let arguments = bmcp_protocol::strict_json::parse_strict(payload).map_err(|error| {
                ToolError::InvalidArguments {
                    detail: format!("arguments are not valid strict JSON: {error:?}"),
                }
            })?;

            let query = arguments
                .get("query")
                .and_then(|value| value.as_str())
                .ok_or_else(|| ToolError::InvalidArguments {
                    detail: "missing required argument: query".to_owned(),
                })?;

            let limit = arguments
                .get("limit")
                .and_then(|value| value.as_u64())
                .unwrap_or(20);

            let limit = u32::try_from(limit).map_err(|_| ToolError::InvalidArguments {
                detail: "argument limit is outside the supported range".to_owned(),
            })?;

            let tenant_id = caller.tenant_id().to_owned();

            let request = crate::memory_read::SearchCandidatesRequest {
                principal_id: caller.principal_id().to_owned(),
                tenant_id: tenant_id.clone(),
                query: query.to_owned(),
                limit,
            };

            match port.search_candidates(request) {
                Ok(response) => {
                    // Validate every returned resource before exposing any
                    // candidate. One mismatch rejects the entire result.
                    if response
                        .candidates
                        .iter()
                        .any(|candidate| candidate.tenant_id != tenant_id)
                    {
                        return Err(ToolError::TenantMismatch);
                    }

                    Ok(ToolTextResult {
                        text: response.to_json(),
                        is_error: false,
                    })
                }
                Err(error) => Ok(ToolTextResult {
                    text: error.tool_error_text(),
                    is_error: true,
                }),
            }
        }
        ToolHandler::MemoryReadVerified => {
            let caller = caller.ok_or(ToolError::Unauthenticated)?;
            let payload = payload.ok_or(ToolError::NotWired)?;
            let port = memory_port.ok_or(ToolError::NotWired)?;

            let arguments = bmcp_protocol::strict_json::parse_strict(payload).map_err(|error| {
                ToolError::InvalidArguments {
                    detail: format!("arguments are not valid strict JSON: {error:?}"),
                }
            })?;

            let candidate_id = arguments
                .get("candidate_id")
                .and_then(|value| value.as_str())
                .ok_or_else(|| ToolError::InvalidArguments {
                    detail: "missing required argument: candidate_id".to_owned(),
                })?;

            let tenant_id = caller.tenant_id().to_owned();

            let request = crate::memory_read::ReadVerifiedRequest {
                principal_id: caller.principal_id().to_owned(),
                tenant_id: tenant_id.clone(),
                candidate_id: candidate_id.to_owned(),
            };

            match port.read_verified(request) {
                Ok(response) => {
                    // Never expose content before verifying resource ownership.
                    if response.tenant_id != tenant_id {
                        return Err(ToolError::TenantMismatch);
                    }

                    Ok(ToolTextResult {
                        text: response.to_json(),
                        is_error: false,
                    })
                }
                Err(error) => Ok(ToolTextResult {
                    text: error.tool_error_text(),
                    is_error: true,
                }),
            }
        }
        ToolHandler::ValidateBmcpMessage => {
            let arguments = payload.ok_or(ToolError::NotWired)?;
            let message = raw_object_member(arguments, "message").ok_or_else(|| {
                ToolError::InvalidArguments {
                    detail: "arguments.message must be a JSON object".to_owned(),
                }
            })?;

            validate_bmcp_message_result(message)
        }
        ToolHandler::ValidateAppliedDeliveryEvidence => {
            let evidence = payload.ok_or(ToolError::NotWired)?;

            match bmcp_protocol::parse_and_validate(evidence) {
                Ok(parsed) => match bmcp_protocol::digest::p0_digest(&parsed) {
                    Ok(digest) => Ok(ToolTextResult {
                        text: format!("{{\"valid\":true,\"digest\":\"{}\"}}", json_escape(&digest)),
                        is_error: false,
                    }),
                    Err(error) => Ok(invalid_evidence_result(&error, false)),
                },
                Err(error) => Ok(invalid_evidence_result(&error, false)),
            }
        }
        ToolHandler::DigestAppliedDeliveryEvidence => {
            let evidence = payload.ok_or(ToolError::NotWired)?;

            match bmcp_protocol::parse_and_validate(evidence) {
                Ok(parsed) => match bmcp_protocol::digest::p0_digest(&parsed) {
                    Ok(digest) => Ok(ToolTextResult {
                        text: format!("{{\"digest\":\"{}\"}}", json_escape(&digest)),
                        is_error: false,
                    }),
                    Err(error) => Ok(invalid_evidence_result(&error, true)),
                },
                Err(error) => Ok(invalid_evidence_result(&error, true)),
            }
        }
        ToolHandler::ValidateUnifiedEnvelope => {
            let envelope = payload.ok_or(ToolError::NotWired)?;

            let value = match bmcp_protocol::strict_json::parse_strict(envelope) {
                Ok(value) => value,
                Err(error) => {
                    return Ok(ToolTextResult {
                        text: format!(
                            "{{\"valid\":false,\"error\":\"{}\"}}",
                            json_escape(&format!("{error:?}"))
                        ),
                        is_error: true,
                    });
                }
            };

            match bmcp_protocol::unified_1_2_17::validate_unified_1_2_17_envelope_report(&value) {
                Ok(report) => Ok(ToolTextResult {
                    text: format!(
                        "{{\"valid\":true,\"message_type\":\"{}\",\"conditionals_total\":{},\"conditionals_evaluated\":{}}}",
                        json_escape(report.spec.message_type),
                        report.conditionals_total,
                        report.conditionals_evaluated
                    ),
                    is_error: false,
                }),
                Err(error) => Ok(ToolTextResult {
                    text: format!(
                        "{{\"valid\":false,\"error\":\"{}\"}}",
                        json_escape(&error.to_string())
                    ),
                    is_error: true,
                }),
            }
        }
        #[cfg(test)]
        ToolHandler::EchoArguments => {
            let arguments = payload.ok_or_else(|| ToolError::InvalidArguments {
                detail: "missing arguments payload".to_owned(),
            })?;

            let arguments =
                std::str::from_utf8(arguments).map_err(|error| ToolError::InvalidArguments {
                    detail: format!("arguments are not UTF-8: {error}"),
                })?;

            Ok(ToolTextResult {
                text: format!("{{\"echo\":{arguments}}}"),
                is_error: false,
            })
        }
    }
}

fn validate_bmcp_message_result(message: &[u8]) -> Result<ToolTextResult, ToolError> {
    use bmcp_protocol::{DispatchError, DispatchValidationState};

    match bmcp_protocol::parse_dispatch(message) {
        Ok(dispatched) => {
            let message_type = dispatched.message_type();

            match dispatched.validation_state() {
                DispatchValidationState::SemanticallyValidated
                | DispatchValidationState::SchemaValidatedUnverified => Ok(ToolTextResult {
                    text: format!(
                        "{{\"valid\":true,\"message_type\":\"{}\"}}",
                        json_escape(message_type)
                    ),
                    is_error: false,
                }),

                DispatchValidationState::StructurallyParsed
                | DispatchValidationState::RootDiscriminatorOnly => Ok(bmcp_message_error_result(
                    Some(message_type),
                    "MESSAGE_NOT_VALIDATED",
                    &format!(
                        "message_type {message_type} was parsed but not semantically validated"
                    ),
                )),
            }
        }

        Err(error) => {
            let message_type = extract_message_type(message);

            let (code, detail, extracted_type) = match error {
                DispatchError::InvalidJson(error) => (
                    "INVALID_JSON",
                    format!("invalid JSON: {error:?}"),
                    message_type.as_deref(),
                ),

                DispatchError::RootNotObject => (
                    "ROOT_NOT_OBJECT",
                    "root value must be an object".to_owned(),
                    message_type.as_deref(),
                ),

                DispatchError::MissingMessageType => (
                    "MISSING_MESSAGE_TYPE",
                    "The message_type field is missing.".to_owned(),
                    None,
                ),

                DispatchError::MessageTypeNotString => (
                    "MESSAGE_TYPE_NOT_STRING",
                    "The message_type field must be a string.".to_owned(),
                    None,
                ),

                DispatchError::UnknownMessageType(unknown) => (
                    "UNKNOWN_MESSAGE_TYPE",
                    format!("unknown message_type: {unknown}"),
                    message_type.as_deref(),
                ),

                DispatchError::RetiredLegacyAlias(alias) => (
                    "RETIRED_LEGACY_ALIAS",
                    format!("retired legacy message_type alias: {alias}"),
                    message_type.as_deref(),
                ),

                DispatchError::InvalidEvidence(error) => (
                    "INVALID_EVIDENCE",
                    format!("invalid evidence: {error:?}"),
                    message_type.as_deref(),
                ),

                DispatchError::InvalidStorageReceipt(error) => (
                    "INVALID_STORAGE_RECEIPT",
                    format!("invalid storage receipt: {error:?}"),
                    message_type.as_deref(),
                ),

                DispatchError::InvalidOwnerAdmissionEntry(error) => (
                    "INVALID_OWNER_ADMISSION_ENTRY",
                    format!("invalid owner admission entry: {error}"),
                    message_type.as_deref(),
                ),

                DispatchError::InvalidUnified1217(error) => (
                    "INVALID_UNIFIED_1_2_17",
                    format!("invalid unified 1.2.17 message: {error}"),
                    message_type.as_deref(),
                ),
            };

            Ok(bmcp_message_error_result(extracted_type, code, &detail))
        }
    }
}

fn extract_message_type(message: &[u8]) -> Option<String> {
    let value = bmcp_protocol::strict_json::parse_strict(message).ok()?;

    value
        .get("message_type")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
}

fn bmcp_message_error_result(
    message_type: Option<&str>,
    code: &str,
    detail: &str,
) -> ToolTextResult {
    let message_type_json = match message_type {
        Some(value) => format!("\"{}\"", json_escape(value)),
        None => "null".to_owned(),
    };

    ToolTextResult {
        text: format!(
            concat!(
                "{{\"valid\":false,",
                "\"message_type\":{},",
                "\"error\":{{\"code\":\"{}\",\"detail\":\"{}\"}}}}"
            ),
            message_type_json,
            json_escape(code),
            json_escape(detail)
        ),
        is_error: true,
    }
}

/// Returns the raw byte slice of a direct JSON object member.
///
/// The input has already passed strict JSON validation. The returned slice
/// preserves the original bytes, including duplicate keys inside the value.
fn raw_object_member<'a>(object: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let mut position = 0;
    skip_json_whitespace(object, &mut position);

    if *object.get(position)? != b'{' {
        return None;
    }

    position += 1;

    loop {
        skip_json_whitespace(object, &mut position);

        if *object.get(position)? == b'}' {
            return None;
        }

        let key_start = position;
        skip_json_string(object, &mut position)?;
        let key_end = position;

        let parsed_key =
            bmcp_protocol::strict_json::parse_strict(&object[key_start..key_end]).ok()?;

        if parsed_key.as_str() == Some(key) {
            skip_json_whitespace(object, &mut position);

            if *object.get(position)? != b':' {
                return None;
            }

            position += 1;
            skip_json_whitespace(object, &mut position);

            let value_start = position;
            skip_json_value(object, &mut position)?;

            let value_end = position;
            let value = &object[value_start..value_end];

            let parsed_value = bmcp_protocol::strict_json::parse_strict(value).ok()?;

            return parsed_value.is_object().then_some(value);
        }

        skip_json_whitespace(object, &mut position);

        if *object.get(position)? != b':' {
            return None;
        }

        position += 1;
        skip_json_whitespace(object, &mut position);
        skip_json_value(object, &mut position)?;

        skip_json_whitespace(object, &mut position);

        match object.get(position)? {
            b',' => position += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn skip_json_whitespace(input: &[u8], position: &mut usize) {
    while input
        .get(*position)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        *position += 1;
    }
}

fn skip_json_string(input: &[u8], position: &mut usize) -> Option<()> {
    if *input.get(*position)? != b'"' {
        return None;
    }

    *position += 1;

    while let Some(byte) = input.get(*position) {
        match byte {
            b'"' => {
                *position += 1;
                return Some(());
            }
            b'\\' => {
                *position += 1;
                match input.get(*position)? {
                    b'u' => {
                        *position += 1;
                        for _ in 0..4 {
                            input.get(*position)?;
                            *position += 1;
                        }
                    }
                    _ => *position += 1,
                }
            }
            _ => *position += 1,
        }
    }

    None
}

fn skip_json_value(input: &[u8], position: &mut usize) -> Option<()> {
    skip_json_whitespace(input, position);

    match *input.get(*position)? {
        b'"' => skip_json_string(input, position),

        b'{' | b'[' => {
            let opening = *input.get(*position)?;
            let closing = if opening == b'{' { b'}' } else { b']' };

            *position += 1;
            skip_json_whitespace(input, position);

            if *input.get(*position)? == closing {
                *position += 1;
                return Some(());
            }

            loop {
                if opening == b'{' {
                    skip_json_string(input, position)?;
                    skip_json_whitespace(input, position);

                    if *input.get(*position)? != b':' {
                        return None;
                    }

                    *position += 1;
                }

                skip_json_value(input, position)?;
                skip_json_whitespace(input, position);

                match input.get(*position)? {
                    b',' => {
                        *position += 1;
                        skip_json_whitespace(input, position);
                    }
                    byte if *byte == closing => {
                        *position += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }

        _ => {
            let start = *position;

            while input.get(*position).is_some_and(|byte| {
                !byte.is_ascii_whitespace() && !matches!(*byte, b',' | b']' | b'}')
            }) {
                *position += 1;
            }

            (*position > start).then_some(())
        }
    }
}

fn invalid_evidence_result(error: &impl fmt::Debug, is_error: bool) -> ToolTextResult {
    ToolTextResult {
        text: format!(
            "{{\"valid\":false,\"error\":\"{}\"}}",
            json_escape(&format!("{error:?}"))
        ),
        is_error,
    }
}

/// Test-only Phase 2 dispatch. It bypasses only the phase gate; it uses the
/// exact descriptor and handler used by production dispatch. Here `payload`
/// retains its Phase 2 meaning: the raw evidence or envelope bytes. In
/// production Phase 1 dispatch, the same parameter carries the raw,
/// schema-validated arguments bytes for the current tool invocation.
#[cfg(test)]
pub(crate) fn dispatch_phase2_for_test(
    name: &str,
    payload: &[u8],
) -> Result<ToolTextResult, ToolError> {
    let descriptor = lookup(name).ok_or(ToolError::UnknownTool)?;

    if descriptor.phase != ToolPhase::Phase2 {
        return Err(ToolError::UnavailableInPhase);
    }

    dispatch_descriptor_with_memory_port(descriptor, None, Some(payload), None, false)
}

/// Test-only descriptor for observing that validated argument bytes reach the
/// handler unchanged. It is deliberately absent from `CATALOG`, so the
/// published `tools/list` bytes and their approved digest are unaffected.
#[cfg(test)]
const ECHO_ARGUMENTS: ToolDescriptor = ToolDescriptor {
    name: "test.echo_arguments",
    description: "Test-only handler that echoes its validated raw arguments.",
    input_schema: r#"{"type":"object","properties":{"x":{"type":"integer"}},"required":["x"],"additionalProperties":false}"#,
    phase: ToolPhase::Phase1,
    workload_class: WorkloadClass::P2Batch,
    required_principal_class: None,
    required_scope: None,
    required_capability: None,
    handler: ToolHandler::EchoArguments,
};

#[cfg(test)]
pub(crate) fn dispatch_echo_for_test(arguments: &[u8]) -> Result<ToolTextResult, ToolError> {
    validate_arguments(&ECHO_ARGUMENTS, arguments)?;
    dispatch_descriptor(&ECHO_ARGUMENTS, None, Some(arguments))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase1_catalog_contains_the_four_frozen_tools() {
        let names = phase1_descriptors()
            .map(|descriptor| descriptor.name)
            .collect::<Vec<_>>();

        assert_eq!(
            names,
            vec![
                "protocol.diagnostics",
                "memory.search_candidates",
                "memory.read_verified",
                "validate_bmcp_message"
            ]
        );

        let json = phase1_tools_json();
        assert!(json.contains("validate_bmcp_message"));
        assert!(!json.contains("validate_applied_delivery_evidence"));
        assert!(!json.contains("digest_applied_delivery_evidence"));
        assert!(!json.contains("validate_unified_1_2_17_envelope"));
    }

    #[test]
    fn diagnostics_has_no_authorization_requirements() {
        let descriptor = lookup("protocol.diagnostics").unwrap();

        assert_eq!(descriptor.required_principal_class, None);
        assert_eq!(descriptor.required_scope, None);
        assert_eq!(descriptor.required_capability, None);

        let result = dispatch("protocol.diagnostics", None, None).unwrap();
        assert!(!result.is_error);
        assert!(result.text.contains("\"protocol_version\":\"2024-11-05\""));
        assert!(result.text.contains("\"phase\":\"Phase 1\""));
        assert!(result.text.contains("\"package\":\"bmcp-server\""));
        assert!(result.text.contains("\"version\":"));
    }

    #[test]
    fn memory_tools_declare_all_three_authorization_requirements() {
        for name in ["memory.search_candidates", "memory.read_verified"] {
            let descriptor = lookup(name).unwrap();

            assert!(descriptor.required_principal_class.is_some());
            assert!(descriptor.required_scope.is_some());
            assert!(descriptor.required_capability.is_some());
        }
    }

    #[test]
    fn blank_tenant_binding_is_rejected_before_dispatch() {
        // `from_verified_claims` rejects a blank tenant, so this caller can
        // only be built inside the crate. It proves the dispatch-side guard
        // still fails closed if such a value ever reaches it.
        let caller = AuthenticatedCaller {
            principal_id: "test-principal".to_owned(),
            tenant_id: "   ".to_owned(),
            principal_class: "memory_reader".to_owned(),
            scopes: vec![
                "memory.candidates.read".to_owned(),
                "memory.verified.read".to_owned(),
            ],
            capabilities: vec![
                "memory.search_candidates".to_owned(),
                "memory.read_verified".to_owned(),
            ],
            scope_bindings: BTreeMap::new(),
        };

        for name in ["memory.search_candidates", "memory.read_verified"] {
            assert_eq!(
                dispatch(name, None, Some(&caller)),
                Err(ToolError::TenantMismatch),
                "{name}"
            );
        }
    }

    #[test]
    fn memory_tools_fail_unauthenticated_before_not_wired() {
        for name in ["memory.search_candidates", "memory.read_verified"] {
            assert_eq!(
                dispatch(name, None, None),
                Err(ToolError::Unauthenticated),
                "{name}"
            );
        }
    }

    #[test]
    fn memory_tools_reach_not_wired_only_with_test_authenticated_caller() {
        let caller = AuthenticatedCaller::test_authenticated(
            "memory_reader",
            &["memory.candidates.read", "memory.verified.read"],
            &["memory.search_candidates", "memory.read_verified"],
        );

        for (name, arguments) in [
            ("memory.search_candidates", br#"{"query":"q"}"#.as_slice()),
            (
                "memory.read_verified",
                br#"{"candidate_id":"c"}"#.as_slice(),
            ),
        ] {
            assert_eq!(
                dispatch(name, Some(arguments), Some(&caller)),
                Err(ToolError::NotWired),
                "{name}"
            );
        }
    }

    #[test]
    fn wrong_test_caller_is_unauthorized() {
        let caller = AuthenticatedCaller::test_authenticated(
            "other",
            &["memory.candidates.read", "memory.verified.read"],
            &["memory.search_candidates", "memory.read_verified"],
        );

        assert_eq!(
            dispatch("memory.search_candidates", None, Some(&caller)),
            Err(ToolError::Unauthorized)
        );
    }

    #[test]
    fn phase2_tools_are_not_callable_in_phase1() {
        for name in [
            "validate_applied_delivery_evidence",
            "digest_applied_delivery_evidence",
            "validate_unified_1_2_17_envelope",
        ] {
            assert_eq!(
                dispatch(name, Some(b"{}".as_slice()), None),
                Err(ToolError::UnavailableInPhase),
                "{name}"
            );
        }
    }

    #[test]
    fn unknown_tool_is_rejected() {
        assert_eq!(
            dispatch("not-a-tool", None, None),
            Err(ToolError::UnknownTool)
        );
    }

    #[test]
    fn phase2_test_dispatch_uses_catalog_handler() {
        let result = dispatch_phase2_for_test(
            "validate_applied_delivery_evidence",
            br#"{"not":"an evidence record"}"#,
        )
        .unwrap();

        assert!(!result.is_error);
        assert!(result.text.contains("\"valid\":false"));
    }

    fn memory_reader_caller() -> AuthenticatedCaller {
        AuthenticatedCaller::test_authenticated(
            "memory_reader",
            &["memory.candidates.read", "memory.verified.read"],
            &["memory.search_candidates", "memory.read_verified"],
        )
    }

    fn required_fields(descriptor: &ToolDescriptor) -> Vec<String> {
        let schema =
            bmcp_protocol::strict_json::parse_strict(descriptor.input_schema.as_bytes()).unwrap();

        schema
            .get("required")
            .and_then(|required| required.as_array())
            .map(|required| {
                required
                    .iter()
                    .map(|field| field.as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn validated_argument_bytes_reach_the_handler_unchanged() {
        let result = dispatch_echo_for_test(br#"{"x":1}"#).unwrap();

        assert_eq!(result.text, r#"{"echo":{"x":1}}"#);
        assert!(!result.is_error);
    }

    #[test]
    fn required_arguments_are_enforced_from_descriptor_schema() {
        let caller = memory_reader_caller();

        for (name, expected) in [
            ("memory.search_candidates", "query"),
            ("memory.read_verified", "candidate_id"),
        ] {
            let error = dispatch(name, Some(b"{}".as_slice()), Some(&caller)).unwrap_err();

            let ToolError::InvalidArguments { detail } = error else {
                panic!("expected InvalidArguments for {name}, got {error:?}");
            };

            assert!(
                detail.contains(expected),
                "expected missing field {expected} in {detail}"
            );
        }
    }

    #[test]
    fn extra_arguments_are_rejected() {
        let diagnostics = validate_arguments(&DIAGNOSTICS, br#"{"x":1}"#).unwrap_err();
        assert!(matches!(
            diagnostics,
            ToolError::InvalidArguments { ref detail } if detail.contains('x')
        ));

        let search = dispatch(
            "memory.search_candidates",
            Some(br#"{"query":"q","oops":1}"#),
            Some(&memory_reader_caller()),
        )
        .unwrap_err();

        assert!(matches!(
            search,
            ToolError::InvalidArguments { ref detail } if detail.contains("oops")
        ));
    }

    #[test]
    fn argument_types_and_numeric_constraints_are_enforced() {
        let caller = memory_reader_caller();

        for arguments in [
            br#"{"query":1}"#.as_slice(),
            br#"{"query":"q","limit":"ten"}"#.as_slice(),
            br#"{"query":"q","limit":0}"#.as_slice(),
            br#"{"query":"q","limit":101}"#.as_slice(),
        ] {
            assert!(
                matches!(
                    dispatch("memory.search_candidates", Some(arguments), Some(&caller)),
                    Err(ToolError::InvalidArguments { .. })
                ),
                "arguments should have been rejected: {}",
                String::from_utf8_lossy(arguments)
            );
        }
    }

    #[test]
    fn malformed_and_non_object_arguments_fail_closed() {
        for arguments in [
            br#"{"query":"q","query":"other"}"#.as_slice(),
            br#"{"query":"q"} trailing"#.as_slice(),
            br#"[]"#.as_slice(),
            br#"null"#.as_slice(),
            br#"1"#.as_slice(),
        ] {
            assert!(
                matches!(
                    validate_arguments(&SEARCH_CANDIDATES, arguments),
                    Err(ToolError::InvalidArguments { .. })
                ),
                "arguments should have been rejected: {}",
                String::from_utf8_lossy(arguments)
            );
        }
    }

    #[test]
    fn schema_required_fields_and_dispatch_validation_stay_consistent() {
        let caller = memory_reader_caller();

        for descriptor in phase1_descriptors() {
            let required = required_fields(descriptor);

            for missing in &required {
                let arguments = required
                    .iter()
                    .filter(|field| *field != missing)
                    .map(|field| format!("\"{field}\":\"test\""))
                    .collect::<Vec<_>>()
                    .join(",");

                let arguments = format!("{{{arguments}}}");

                let result = dispatch(descriptor.name, Some(arguments.as_bytes()), Some(&caller));

                assert!(
                    matches!(result, Err(ToolError::InvalidArguments { .. })),
                    "{} must reject arguments missing {missing}: {result:?}",
                    descriptor.name
                );
            }

            let complete = match descriptor.name {
                "memory.search_candidates" => br#"{"query":"q"}"#.as_slice(),
                "memory.read_verified" => br#"{"candidate_id":"candidate"}"#.as_slice(),
                "protocol.diagnostics" => br#"{}"#.as_slice(),
                "validate_bmcp_message" => br#"{"message":{}}"#.as_slice(),
                other => panic!("unexpected Phase 1 descriptor: {other}"),
            };

            let result = dispatch(descriptor.name, Some(complete), Some(&caller));

            assert!(
                !matches!(result, Err(ToolError::InvalidArguments { .. })),
                "{} rejected its complete required arguments: {result:?}",
                descriptor.name
            );
        }
    }

    #[test]
    fn search_candidates_valid_arguments_reach_the_handler() {
        let caller = memory_reader_caller();

        for arguments in [
            br#"{"query":"q"}"#.as_slice(),
            br#"{"query":"q","limit":100}"#.as_slice(),
        ] {
            assert_eq!(
                dispatch("memory.search_candidates", Some(arguments), Some(&caller)),
                Err(ToolError::NotWired)
            );
        }
    }

    #[test]
    fn diagnostics_accepts_omitted_and_empty_arguments() {
        assert!(
            !dispatch("protocol.diagnostics", None, None)
                .unwrap()
                .is_error
        );

        assert!(
            !dispatch("protocol.diagnostics", Some(b"{}".as_slice()), None)
                .unwrap()
                .is_error
        );
    }

    #[test]
    fn test_echo_descriptor_is_not_advertised() {
        assert!(lookup(ECHO_ARGUMENTS.name).is_none());
        assert!(!phase1_tools_json().contains(ECHO_ARGUMENTS.name));
    }
}
