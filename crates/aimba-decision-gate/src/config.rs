use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576;
const MIN_MAX_RESPONSE_BYTES: usize = 1024;
const MAX_MAX_RESPONSE_BYTES: usize = 16_777_216;

pub const FORBIDDEN_CUSTOM_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "authorization",
    "proxy-authorization",
    "te",
    "upgrade",
    "trailer",
    "keep-alive",
    "expect",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecMode {
    Inline,
    CpuPool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpWireMode {
    SystemOne,
    ChatJson,
}

pub fn contains_ctl(s: &str) -> bool {
    s.chars().any(char::is_control)
}

pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub fn validate_custom_header(key: &str, value: &str) -> GateResult<()> {
    if !is_valid_header_name(key)
        || contains_ctl(value)
        || FORBIDDEN_CUSTOM_HEADERS
            .iter()
            .any(|h| key.eq_ignore_ascii_case(h))
    {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid or forbidden custom header",
        ));
    }
    Ok(())
}

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
}

fn is_allowed_private_or_loopback_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_link_local() && (ip.is_loopback() || ip.is_private())
}

pub fn is_allowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_private_or_loopback_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_private_or_loopback_v4(v4);
            }
            if v6.is_unspecified() {
                return false;
            }
            let first = v6.segments()[0];
            // Reject link-local fe80::/10.
            if (first & 0xffc0) == 0xfe80 {
                return false;
            }
            // Allow loopback ::1 and Unique Local Addresses fc00::/7.
            v6.is_loopback() || (first & 0xfe00) == 0xfc00
        }
    }
}

pub fn parse_and_validate_http_url(
    raw: &str,
    allow_external_egress: bool,
) -> GateResult<ParsedHttpUrl> {
    if raw.trim().is_empty() || contains_ctl(raw) || raw.chars().any(char::is_whitespace) {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url must be non-empty without whitespace or control characters",
        ));
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url must use http:// or https:// scheme",
        ));
    };
    let is_https = if scheme.eq_ignore_ascii_case("http") {
        false
    } else if scheme.eq_ignore_ascii_case("https") {
        true
    } else {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url must use http:// or https:// scheme",
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let raw_path = &rest[authority_end..];
    if authority.is_empty() || authority.contains('@') {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url authority is empty or contains forbidden '@'",
        ));
    }
    if raw_path.contains('?') || raw_path.contains('#') {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url must not contain query or fragment",
        ));
    }

    let default_port: u16 = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, suffix)) = after_open.split_once(']') else {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "http base_url contains unclosed IPv6 host bracket",
            ));
        };
        if ipv6_host.parse::<Ipv6Addr>().is_err() {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "http base_url contains invalid IPv6 host",
            ));
        }
        let port = if suffix.is_empty() {
            default_port
        } else {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return Err(GateError::new(
                    GateSubReason::InvalidInput,
                    "http base_url contains invalid characters after IPv6 host",
                ));
            };
            validate_port(port_str)?
        };
        (ipv6_host, port)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if h.is_empty() || port_str.contains(':') {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "http base_url contains malformed host:port authority",
            ));
        }
        (h, validate_port(port_str)?)
    } else {
        (authority, default_port)
    };

    if host.is_empty() {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url host is empty",
        ));
    }

    if !allow_external_egress {
        let allowed = if host.eq_ignore_ascii_case("localhost") {
            true
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            is_allowed_ip(ip)
        } else {
            false
        };
        if !allowed {
            return Err(GateError::new(
                GateSubReason::ExternalEgressDenied,
                format!("external egress denied for host: {host}"),
            ));
        }
    }

    if is_https {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "https:// is not supported by the Wave 1 std HTTP client",
        ));
    }

    let path = if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };

    Ok(ParsedHttpUrl {
        host: host.to_string(),
        port,
        path,
    })
}

pub fn validate_http_url_egress(raw: &str, allow_external_egress: bool) -> GateResult<()> {
    parse_and_validate_http_url(raw, allow_external_egress).map(|_| ())
}

fn validate_port(port_str: &str) -> GateResult<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url port is invalid",
        ));
    }
    let port = port_str.parse::<u16>().map_err(|_| {
        GateError::new(
            GateSubReason::InvalidInput,
            "http base_url port out of range",
        )
    })?;
    if port == 0 {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "http base_url port must be > 0",
        ));
    }
    Ok(port)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct SecretRef(String);

impl SecretRef {
    pub fn parse(raw: &str) -> GateResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || contains_ctl(raw) {
            return Err(GateError::new(
                GateSubReason::ErrDgConfigInvalidFailClosed,
                "invalid SecretRef",
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if ["sk-", "ghp_", "aiza", "bearer "]
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        {
            return Err(GateError::new(
                GateSubReason::ErrDgConfigInvalidFailClosed,
                "invalid SecretRef",
            ));
        }
        let Some((scheme, identifier)) = trimmed.split_once(':') else {
            return Err(GateError::new(
                GateSubReason::ErrDgConfigInvalidFailClosed,
                "invalid SecretRef",
            ));
        };
        let valid_scheme = !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        let valid_identifier = !identifier.is_empty()
            && !identifier
                .chars()
                .any(|c| c.is_whitespace() || c.is_control());
        if !valid_scheme || !valid_identifier {
            return Err(GateError::new(
                GateSubReason::ErrDgConfigInvalidFailClosed,
                "invalid SecretRef",
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_ref_name(&self) -> &str {
        &self.0
    }
}

impl Serialize for SecretRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalOnnxConfig {
    pub model_path: PathBuf,
    pub model_sha256: String,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct HttpConfig {
    pub base_url: String,
    pub model: String,
    pub wire_mode: HttpWireMode,
    pub api_key_secret_ref: Option<SecretRef>,
    pub custom_headers: BTreeMap<String, String>,
    pub allow_external_egress: bool,
    pub max_response_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8080".into(),
            model: "default".into(),
            wire_mode: HttpWireMode::SystemOne,
            api_key_secret_ref: None,
            custom_headers: BTreeMap::new(),
            allow_external_egress: false,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl Serialize for HttpConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let redacted: BTreeMap<&str, &str> = self
            .custom_headers
            .iter()
            .map(|(k, v)| {
                let val = if is_sensitive_header(k) {
                    "[REDACTED]"
                } else {
                    v.as_str()
                };
                (k.as_str(), val)
            })
            .collect();
        let mut state = serializer.serialize_struct("HttpConfig", 7)?;
        state.serialize_field("base_url", &self.base_url)?;
        state.serialize_field("model", &self.model)?;
        state.serialize_field("wire_mode", &self.wire_mode)?;
        state.serialize_field("api_key_secret_ref", &self.api_key_secret_ref)?;
        state.serialize_field("custom_headers", &redacted)?;
        state.serialize_field("allow_external_egress", &self.allow_external_egress)?;
        state.serialize_field("max_response_bytes", &self.max_response_bytes)?;
        state.end()
    }
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: BTreeMap<&str, &str> = self
            .custom_headers
            .iter()
            .map(|(k, v)| {
                let val = if is_sensitive_header(k) {
                    "[REDACTED]"
                } else {
                    v.as_str()
                };
                (k.as_str(), val)
            })
            .collect();
        f.debug_struct("HttpConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("wire_mode", &self.wire_mode)
            .field("api_key_secret_ref", &self.api_key_secret_ref)
            .field("custom_headers", &redacted)
            .field("allow_external_egress", &self.allow_external_egress)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateConfig {
    pub backend_kind: BackendKind,
    pub exec_mode: ExecMode,
    pub cpu_pool_workers: usize,
    pub cpu_pool_queue_cap: usize,
    pub security_pool_workers: usize,
    pub security_pool_queue_cap: usize,
    pub cancel_check_stride: usize,
    pub max_candidates: usize,
    pub default_budget_ms: u64,
    pub calib_z0: f64,
    pub calib_t_eff: f64,
    pub l2_conf_cap: f64,
    pub security_gate_reserved_mb: u64,
    pub local_onnx: Option<LocalOnnxConfig>,
    pub http: Option<HttpConfig>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            backend_kind: BackendKind::LocalOnnx,
            exec_mode: ExecMode::CpuPool,
            cpu_pool_workers: 2,
            cpu_pool_queue_cap: 64,
            security_pool_workers: 1,
            security_pool_queue_cap: 16,
            cancel_check_stride: 16,
            max_candidates: 128,
            default_budget_ms: 250,
            calib_z0: 0.0,
            calib_t_eff: 1.0,
            l2_conf_cap: 0.75,
            security_gate_reserved_mb: 32,
            local_onnx: None,
            http: None,
        }
    }
}

fn parse_pos_usize(raw: Option<String>, default: usize, key: &str) -> GateResult<usize> {
    match raw {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| GateError::config_invalid(format!("{key} must be > 0"))),
    }
}

fn parse_pos_u64(raw: Option<String>, default: u64, key: &str) -> GateResult<u64> {
    match raw {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| GateError::config_invalid(format!("{key} must be > 0"))),
    }
}

fn parse_f64_finite(raw: Option<String>, default: f64, key: &str) -> GateResult<f64> {
    match raw {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .ok_or_else(|| GateError::config_invalid(format!("{key} must be finite"))),
    }
}

fn parse_bool(raw: Option<String>, default: bool, key: &str) -> GateResult<bool> {
    match raw.as_deref().map(str::trim) {
        None => Ok(default),
        Some("true") | Some("1") => Ok(true),
        Some("false") | Some("0") => Ok(false),
        Some(_) => Err(GateError::config_invalid(format!("invalid {key}"))),
    }
}

fn parse_custom_headers(raw: Option<String>) -> GateResult<BTreeMap<String, String>> {
    let text = raw.unwrap_or_else(|| "{}".into());
    let val: Value = serde_json::from_str(&text)
        .map_err(|_| GateError::config_invalid("AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON invalid JSON"))?;
    let obj = val.as_object().ok_or_else(|| {
        GateError::config_invalid("AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON must be object")
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            GateError::config_invalid("AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON values must be strings")
        })?;
        validate_custom_header(k, s).map_err(|e| GateError::config_invalid(e.message))?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

impl GateConfig {
    pub fn validate(&self) -> GateResult<()> {
        if !(1..=64).contains(&self.cpu_pool_workers) {
            return Err(GateError::config_invalid(
                "cpu_pool_workers must be in 1..=64",
            ));
        }
        if !(1..=4096).contains(&self.cpu_pool_queue_cap) {
            return Err(GateError::config_invalid(
                "cpu_pool_queue_cap must be in 1..=4096",
            ));
        }
        if !(1..=64).contains(&self.security_pool_workers) {
            return Err(GateError::config_invalid(
                "security_pool_workers must be in 1..=64",
            ));
        }
        if !(1..=4096).contains(&self.security_pool_queue_cap) {
            return Err(GateError::config_invalid(
                "security_pool_queue_cap must be in 1..=4096",
            ));
        }
        if !(1..=1024).contains(&self.cancel_check_stride) {
            return Err(GateError::config_invalid(
                "cancel_check_stride must be in 1..=1024",
            ));
        }
        if !(1..=10_000).contains(&self.max_candidates) {
            return Err(GateError::config_invalid(
                "max_candidates must be in 1..=10000",
            ));
        }
        if !(1..=60_000).contains(&self.default_budget_ms) {
            return Err(GateError::config_invalid(
                "default_budget_ms must be in 1..=60000",
            ));
        }
        if !self.calib_z0.is_finite() {
            return Err(GateError::config_invalid("calib_z0 must be finite"));
        }
        if !self.calib_t_eff.is_finite() || self.calib_t_eff <= 0.0 {
            return Err(GateError::config_invalid(
                "calib_t_eff must be finite and > 0",
            ));
        }
        if !self.l2_conf_cap.is_finite() || self.l2_conf_cap <= 0.0 || self.l2_conf_cap > 1.0 {
            return Err(GateError::config_invalid(
                "l2_conf_cap must be finite and in (0.0, 1.0]",
            ));
        }
        if !(1..=1024).contains(&self.security_gate_reserved_mb) {
            return Err(GateError::config_invalid(
                "security_gate_reserved_mb must be in 1..=1024",
            ));
        }
        if let Some(onnx) = &self.local_onnx {
            if onnx.model_path.as_os_str().is_empty() {
                return Err(GateError::config_invalid(
                    "local_onnx.model_path must not be empty",
                ));
            }
            if !is_valid_sha256_hex(&onnx.model_sha256) {
                return Err(GateError::config_invalid(
                    "local_onnx.model_sha256 must be 64 hex characters",
                ));
            }
        }
        if let Some(http) = &self.http {
            if http.model.trim().is_empty() || contains_ctl(&http.model) {
                return Err(GateError::config_invalid(
                    "http.model must be non-empty without control characters",
                ));
            }
            if !(MIN_MAX_RESPONSE_BYTES..=MAX_MAX_RESPONSE_BYTES).contains(&http.max_response_bytes)
            {
                return Err(GateError::config_invalid(
                    "http.max_response_bytes must be in 1024..=16777216",
                ));
            }
            for (k, v) in &http.custom_headers {
                validate_custom_header(k, v).map_err(|e| GateError::config_invalid(e.message))?;
            }
            validate_http_url_egress(&http.base_url, http.allow_external_egress)?;
        }
        Ok(())
    }

    pub fn default_budget(&self) -> CallBudget {
        CallBudget::from_timeout_ms(self.default_budget_ms)
    }

    pub fn from_env() -> GateResult<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> GateResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let cache_mode = lookup("AIMBA_DECISION_CACHE_MODE").unwrap_or_else(|| "disabled".into());
        if cache_mode.trim() != "disabled" {
            return Err(GateError::new(
                GateSubReason::CacheModeLockViolated,
                "AIMBA_DECISION_CACHE_MODE must be disabled",
            ));
        }
        let backend_kind = match lookup("AIMBA_DG_BACKEND_KIND")
            .unwrap_or_else(|| "local_onnx".into())
            .trim()
        {
            "local_onnx" => BackendKind::LocalOnnx,
            "http_systemone" => BackendKind::HttpSystemOne,
            _ => return Err(GateError::config_invalid("invalid AIMBA_DG_BACKEND_KIND")),
        };
        let exec_mode = match lookup("AIMBA_DG_EXEC_MODE")
            .unwrap_or_else(|| "cpu_pool".into())
            .trim()
        {
            "inline" => ExecMode::Inline,
            "cpu_pool" => ExecMode::CpuPool,
            _ => return Err(GateError::config_invalid("invalid AIMBA_DG_EXEC_MODE")),
        };
        let calib_z0 = parse_f64_finite(lookup("AIMBA_DG_CALIB_Z0"), 0.0, "AIMBA_DG_CALIB_Z0")?;
        let calib_t_eff =
            parse_f64_finite(lookup("AIMBA_DG_CALIB_T_EFF"), 1.0, "AIMBA_DG_CALIB_T_EFF")?;
        let l2_conf_cap =
            parse_f64_finite(lookup("AIMBA_DG_L2_CONF_CAP"), 0.75, "AIMBA_DG_L2_CONF_CAP")?;
        let custom_headers = parse_custom_headers(lookup("AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON"))?;

        let local_onnx = if backend_kind == BackendKind::LocalOnnx {
            let model_path = lookup("AIMBA_DG_LOCAL_ONNX_MODEL_PATH");
            let model_sha256 = lookup("AIMBA_DG_LOCAL_ONNX_MODEL_SHA256");
            match (model_path, model_sha256) {
                (None, None) => None,
                (Some(path_raw), Some(sha_raw)) => {
                    let path = path_raw.trim();
                    let sha = sha_raw.trim();
                    if path.is_empty() || contains_ctl(&path_raw) {
                        return Err(GateError::config_invalid(
                            "AIMBA_DG_LOCAL_ONNX_MODEL_PATH must be non-empty without control characters",
                        ));
                    }
                    if !is_valid_sha256_hex(sha) {
                        return Err(GateError::config_invalid(
                            "AIMBA_DG_LOCAL_ONNX_MODEL_SHA256 must be 64 hex characters",
                        ));
                    }
                    Some(LocalOnnxConfig {
                        model_path: PathBuf::from(path),
                        model_sha256: sha.to_string(),
                    })
                }
                _ => {
                    return Err(GateError::config_invalid(
                        "AIMBA_DG_LOCAL_ONNX_MODEL_PATH and AIMBA_DG_LOCAL_ONNX_MODEL_SHA256 must both be set",
                    ));
                }
            }
        } else {
            None
        };

        let http = if backend_kind == BackendKind::HttpSystemOne {
            let base_url = lookup("AIMBA_DG_HTTP_BASE_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| GateError::config_invalid("AIMBA_DG_HTTP_BASE_URL is required"))?;
            let model = lookup("AIMBA_DG_HTTP_MODEL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !contains_ctl(s))
                .ok_or_else(|| {
                    GateError::config_invalid(
                        "AIMBA_DG_HTTP_MODEL is required and must not contain control characters",
                    )
                })?;
            let wire_mode = match lookup("AIMBA_DG_HTTP_WIRE_MODE")
                .unwrap_or_else(|| "systemone".into())
                .trim()
            {
                "systemone" => HttpWireMode::SystemOne,
                "chat_json" => HttpWireMode::ChatJson,
                _ => {
                    return Err(GateError::config_invalid("invalid AIMBA_DG_HTTP_WIRE_MODE"));
                }
            };
            let api_key_secret_ref = match lookup("AIMBA_DG_HTTP_API_KEY_SECRET_REF") {
                None => None,
                Some(raw) => Some(SecretRef::parse(&raw)?),
            };
            let allow_external_egress = parse_bool(
                lookup("AIMBA_DG_HTTP_ALLOW_EXTERNAL_EGRESS"),
                false,
                "AIMBA_DG_HTTP_ALLOW_EXTERNAL_EGRESS",
            )?;
            let max_response_bytes = parse_pos_usize(
                lookup("AIMBA_DG_HTTP_MAX_RESPONSE_BYTES"),
                DEFAULT_MAX_RESPONSE_BYTES,
                "AIMBA_DG_HTTP_MAX_RESPONSE_BYTES",
            )?;
            Some(HttpConfig {
                base_url,
                model,
                wire_mode,
                api_key_secret_ref,
                custom_headers,
                allow_external_egress,
                max_response_bytes,
            })
        } else {
            None
        };

        let cfg = Self {
            backend_kind,
            exec_mode,
            cpu_pool_workers: parse_pos_usize(
                lookup("AIMBA_DG_CPU_POOL_WORKERS"),
                2,
                "AIMBA_DG_CPU_POOL_WORKERS",
            )?,
            cpu_pool_queue_cap: parse_pos_usize(
                lookup("AIMBA_DG_CPU_POOL_QUEUE_CAP"),
                64,
                "AIMBA_DG_CPU_POOL_QUEUE_CAP",
            )?,
            security_pool_workers: parse_pos_usize(
                lookup("AIMBA_DG_SECURITY_POOL_WORKERS"),
                1,
                "AIMBA_DG_SECURITY_POOL_WORKERS",
            )?,
            security_pool_queue_cap: parse_pos_usize(
                lookup("AIMBA_DG_SECURITY_POOL_QUEUE_CAP"),
                16,
                "AIMBA_DG_SECURITY_POOL_QUEUE_CAP",
            )?,
            cancel_check_stride: parse_pos_usize(
                lookup("AIMBA_DG_CANCEL_CHECK_STRIDE"),
                16,
                "AIMBA_DG_CANCEL_CHECK_STRIDE",
            )?,
            max_candidates: parse_pos_usize(
                lookup("AIMBA_DG_MAX_CANDIDATES"),
                128,
                "AIMBA_DG_MAX_CANDIDATES",
            )?,
            default_budget_ms: parse_pos_u64(
                lookup("AIMBA_DG_DEFAULT_BUDGET_MS"),
                250,
                "AIMBA_DG_DEFAULT_BUDGET_MS",
            )?,
            calib_z0,
            calib_t_eff,
            l2_conf_cap,
            security_gate_reserved_mb: parse_pos_u64(
                lookup("AIMBA_DG_SECURITY_GATE_RESERVED_MB"),
                32,
                "AIMBA_DG_SECURITY_GATE_RESERVED_MB",
            )?,
            local_onnx,
            http,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}
