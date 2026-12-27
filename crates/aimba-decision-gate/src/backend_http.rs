use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

use crate::backend::DecisionBackend;
use crate::config::{HttpConfig, HttpWireMode};
use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget, CancelToken, CandidateInput};

pub struct HttpSystemOneBackend {
    config: HttpConfig,
    resolved_api_key: Option<String>,
}

impl fmt::Debug for HttpSystemOneBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSystemOneBackend")
            .field("config", &self.config)
            .field(
                "resolved_api_key",
                &self.resolved_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HttpSystemOneBackend {
    pub fn new(config: HttpConfig, resolved_api_key: Option<String>) -> GateResult<Self> {
        let _ = parse_base_url(&config.base_url, config.allow_external_egress)?;
        Ok(Self {
            config,
            resolved_api_key,
        })
    }
}

fn is_allowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 127 {
        return true;
    }
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn is_allowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::LOCALHOST {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_ipv4(v4);
            }
            false
        }
    }
}

fn validate_host_egress(host: &str, allow_external_egress: bool) -> GateResult<()> {
    if allow_external_egress {
        return Ok(());
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_allowed_ip(ip) {
            return Ok(());
        }
    }
    Err(GateError::new(
        GateSubReason::ExternalEgressDenied,
        "external egress denied",
    ))
}

fn parse_base_url(
    raw: &str,
    allow_external_egress: bool,
) -> GateResult<(String, String, u16, String)> {
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| GateError::new(GateSubReason::InvalidInput, "missing url scheme"))?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "http" && scheme_lc != "https" {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "unsupported scheme",
        ));
    }
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid authority",
        ));
    }
    let default_port = if scheme_lc == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip_str, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| GateError::new(GateSubReason::InvalidInput, "invalid ipv6 host"))?;
        let p = if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| GateError::new(GateSubReason::InvalidInput, "invalid port"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "invalid host tail",
            ));
        };
        (ip_str.to_string(), p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p = port_str
            .parse::<u16>()
            .map_err(|_| GateError::new(GateSubReason::InvalidInput, "invalid port"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(GateError::new(GateSubReason::InvalidInput, "empty host"));
    }
    validate_host_egress(&host, allow_external_egress)?;
    if scheme_lc != "http" {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "only http supported",
        ));
    }
    let prefix = path_part.trim_end_matches('/').to_string();
    Ok((scheme_lc, host, port, prefix))
}

fn resolve_and_validate(
    host: &str,
    port: u16,
    allow_external_egress: bool,
) -> GateResult<SocketAddr> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "dns resolve failed"))?
        .collect();
    if addrs.is_empty() {
        return Err(GateError::new(
            GateSubReason::BackendUnavailable,
            "no resolved addr",
        ));
    }
    if !allow_external_egress {
        for addr in &addrs {
            if !is_allowed_ip(addr.ip()) {
                return Err(GateError::new(
                    GateSubReason::ExternalEgressDenied,
                    "resolved address denied",
                ));
            }
        }
    }
    Ok(addrs[0])
}

fn extract_score(wire_mode: HttpWireMode, body: &str) -> GateResult<f64> {
    let val: Value = serde_json::from_str(body)
        .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "invalid json response"))?;
    let score = match wire_mode {
        HttpWireMode::SystemOne => val
            .get("score")
            .and_then(Value::as_f64)
            .ok_or_else(|| GateError::new(GateSubReason::BackendUnavailable, "missing score"))?,
        HttpWireMode::ChatJson => {
            let content = val
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    GateError::new(GateSubReason::BackendUnavailable, "missing content")
                })?;
            let inner: Value = serde_json::from_str(content).map_err(|_| {
                GateError::new(GateSubReason::BackendUnavailable, "invalid chat json")
            })?;
            inner
                .get("score")
                .and_then(Value::as_f64)
                .ok_or_else(|| GateError::new(GateSubReason::BackendUnavailable, "missing score"))?
        }
    };
    if !score.is_finite() {
        return Err(GateError::new(
            GateSubReason::NonFiniteScoreOutput,
            "non-finite http score",
        ));
    }
    Ok(score)
}

impl DecisionBackend for HttpSystemOneBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::HttpSystemOne
    }

    fn score_one(
        &self,
        query: &str,
        candidate: &CandidateInput,
        budget: &CallBudget,
        cancel: &CancelToken,
    ) -> GateResult<f64> {
        if cancel.is_cancelled() {
            return Err(GateError::new(GateSubReason::Cancelled, "cancelled"));
        }
        if budget.is_exhausted() {
            return Err(GateError::new(
                GateSubReason::BudgetExhausted,
                "budget exhausted",
            ));
        }
        let (_scheme, host, port, prefix) =
            parse_base_url(&self.config.base_url, self.config.allow_external_egress)?;
        let addr = resolve_and_validate(&host, port, self.config.allow_external_egress)?;
        let timeout = Duration::from_millis(budget.remaining_budget_ms().max(1));

        let (endpoint, payload) = match self.config.wire_mode {
            HttpWireMode::SystemOne => (
                format!("{prefix}/v1/systemone"),
                json!({
                    "model": self.config.model,
                    "query": query,
                    "text": candidate.text,
                }),
            ),
            HttpWireMode::ChatJson => (
                format!("{prefix}/v1/chat/completions"),
                json!({
                    "model": self.config.model,
                    "messages": [
                        {"role": "user", "content": format!("{query}\n---\n{}", candidate.text)}
                    ],
                }),
            ),
        };
        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|_| GateError::new(GateSubReason::InvalidInput, "serialize failed"))?;

        let mut req = format!(
            "POST {endpoint} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body_bytes.len()
        );
        if let Some(key) = &self.resolved_api_key {
            req.push_str(&format!("Authorization: Bearer {key}\r\n"));
        }
        for (k, v) in &self.config.custom_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        let mut wire_buf = Vec::with_capacity(req.len() + body_bytes.len());
        wire_buf.extend_from_slice(req.as_bytes());
        wire_buf.extend_from_slice(&body_bytes);

        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "connect failed"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(&wire_buf)
            .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "write failed"))?;
        let _ = stream.flush();

        let mut resp = String::new();
        stream
            .read_to_string(&mut resp)
            .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "read failed"))?;

        let (head, resp_body) = resp.split_once("\r\n\r\n").ok_or_else(|| {
            GateError::new(GateSubReason::BackendUnavailable, "bad http response")
        })?;
        let status_line = head.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| GateError::new(GateSubReason::BackendUnavailable, "bad status line"))?;

        if (300..=399).contains(&status) && !self.config.allow_external_egress {
            return Err(GateError::new(
                GateSubReason::ExternalEgressDenied,
                "redirect denied",
            ));
        }
        if !(200..=299).contains(&status) {
            return Err(GateError::new(
                GateSubReason::BackendUnavailable,
                format!("http status {status}"),
            ));
        }
        extract_score(self.config.wire_mode, resp_body)
    }
}
