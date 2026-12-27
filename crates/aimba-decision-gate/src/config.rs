use crate::error::{GateError, GateResult};
use crate::types::BackendKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef(String);

impl SecretRef {
    pub fn parse(raw: &str) -> GateResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || contains_ctl(raw) || trimmed.starts_with("sk-") {
            return Err(GateError::config_invalid("invalid SecretRef"));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_ref_name(&self) -> &str {
        &self.0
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpConfig {
    pub base_url: String,
    pub model: String,
    pub wire_mode: HttpWireMode,
    pub api_key_secret_ref: Option<SecretRef>,
    pub custom_headers: BTreeMap<String, String>,
    pub allow_external_egress: bool,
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
        }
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
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateConfig {
    pub backend_kind: BackendKind,
    pub exec_mode: ExecMode,
    pub cpu_pool_workers: usize,
    pub cpu_pool_queue_cap: usize,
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

fn parse_u64(raw: Option<String>, default: u64, key: &str) -> GateResult<u64> {
    match raw {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map_err(|_| GateError::config_invalid(format!("invalid {key}"))),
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
        if k.is_empty() || contains_ctl(k) || contains_ctl(s) {
            return Err(GateError::config_invalid(
                "AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON contains invalid header key or control character",
            ));
        }
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

impl GateConfig {
    pub fn from_env() -> GateResult<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> GateResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let cache_mode = lookup("AIMBA_DECISION_CACHE_MODE").unwrap_or_else(|| "disabled".into());
        if cache_mode.trim() != "disabled" {
            return Err(GateError::config_invalid(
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
        if calib_t_eff <= 0.0 {
            return Err(GateError::config_invalid(
                "AIMBA_DG_CALIB_T_EFF must be > 0",
            ));
        }
        let l2_conf_cap =
            parse_f64_finite(lookup("AIMBA_DG_L2_CONF_CAP"), 0.75, "AIMBA_DG_L2_CONF_CAP")?;
        if l2_conf_cap <= 0.0 || l2_conf_cap > 1.0 {
            return Err(GateError::config_invalid(
                "AIMBA_DG_L2_CONF_CAP must be in (0.0, 1.0]",
            ));
        }
        let allow_external_egress = parse_bool(
            lookup("AIMBA_DG_HTTP_ALLOW_EXTERNAL_EGRESS"),
            false,
            "AIMBA_DG_HTTP_ALLOW_EXTERNAL_EGRESS",
        )?;
        let custom_headers = parse_custom_headers(lookup("AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON"))?;
        let http = if backend_kind == BackendKind::HttpSystemOne {
            Some(HttpConfig {
                allow_external_egress,
                custom_headers,
                ..HttpConfig::default()
            })
        } else {
            None
        };
        Ok(Self {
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
            security_gate_reserved_mb: parse_u64(
                lookup("AIMBA_DG_SECURITY_GATE_RESERVED_MB"),
                32,
                "AIMBA_DG_SECURITY_GATE_RESERVED_MB",
            )?,
            local_onnx: None,
            http,
        })
    }
}
