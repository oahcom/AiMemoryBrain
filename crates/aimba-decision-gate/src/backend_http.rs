use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

use crate::backend::DecisionBackend;
use crate::config::{
    contains_ctl, is_valid_header_name, validate_http_url_egress, HttpConfig, HttpWireMode,
};
use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget, CancelToken, CandidateInput};

const FORBIDDEN_HEADERS: &[&str] = &["host", "content-length", "transfer-encoding", "connection"];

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
        validate_headers_and_key(&config, resolved_api_key.as_deref())?;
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
            v6.to_ipv4_mapped().is_some_and(is_allowed_ipv4)
        }
    }
}

fn validate_host_egress(host: &str, allow_external_egress: bool) -> GateResult<()> {
    if allow_external_egress || host.eq_ignore_ascii_case("localhost") {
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

fn parse_base_url(raw: &str, allow_external_egress: bool) -> GateResult<(String, u16, String)> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid base_url characters",
        ));
    }
    if raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid base_url syntax",
        ));
    }
    validate_http_url_egress(raw, allow_external_egress)?;
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| GateError::new(GateSubReason::InvalidInput, "missing url scheme"))?;
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "only http transport supported",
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
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip_str, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| GateError::new(GateSubReason::InvalidInput, "invalid ipv6 host"))?;
        let p = if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| GateError::new(GateSubReason::InvalidInput, "invalid port"))?
        } else if tail.is_empty() {
            80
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
        (authority.to_string(), 80)
    };
    if host.is_empty() || port == 0 {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid host or port",
        ));
    }
    validate_host_egress(&host, allow_external_egress)?;
    Ok((host, port, path_part.trim_end_matches('/').to_string()))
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
    let first = addrs
        .first()
        .copied()
        .ok_or_else(|| GateError::new(GateSubReason::BackendUnavailable, "no resolved addr"))?;
    if !allow_external_egress && addrs.iter().any(|a| !is_allowed_ip(a.ip())) {
        return Err(GateError::new(
            GateSubReason::ExternalEgressDenied,
            "resolved address denied",
        ));
    }
    Ok(first)
}

fn validate_headers_and_key(config: &HttpConfig, resolved_api_key: Option<&str>) -> GateResult<()> {
    if config.model.is_empty() || contains_ctl(&config.model) {
        return Err(GateError::new(GateSubReason::InvalidInput, "invalid model"));
    }
    if let Some(key) = resolved_api_key {
        if key.is_empty() || contains_ctl(key) {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "invalid api key",
            ));
        }
    }
    for (k, v) in &config.custom_headers {
        if !is_valid_header_name(k)
            || k.contains(':')
            || k.chars().any(|c| c.is_control() || c.is_whitespace())
            || contains_ctl(v)
        {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "invalid custom header",
            ));
        }
        if FORBIDDEN_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            return Err(GateError::new(
                GateSubReason::InvalidInput,
                "forbidden framing header override",
            ));
        }
    }
    Ok(())
}

fn build_http_request(
    config: &HttpConfig,
    host: &str,
    port: u16,
    endpoint: &str,
    body_bytes: &[u8],
    resolved_api_key: Option<&str>,
) -> GateResult<Vec<u8>> {
    validate_headers_and_key(config, resolved_api_key)?;
    if endpoint.is_empty()
        || !endpoint.starts_with('/')
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GateError::new(
            GateSubReason::InvalidInput,
            "invalid request endpoint",
        ));
    }
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "POST {endpoint} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_bytes.len()
    );
    if let Some(key) = resolved_api_key {
        req.push_str("Authorization: Bearer ");
        req.push_str(key);
        req.push_str("\r\n");
    }
    for (k, v) in &config.custom_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut wire = Vec::with_capacity(req.len() + body_bytes.len());
    wire.extend_from_slice(req.as_bytes());
    wire.extend_from_slice(body_bytes);
    Ok(wire)
}

fn read_bounded_response(stream: &mut TcpStream, max_bytes: usize) -> GateResult<Vec<u8>> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    stream
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "read failed"))?;
    if buf.len() > max_bytes {
        return Err(GateError::new(
            GateSubReason::BackendUnavailable,
            "http response exceeded max_response_bytes",
        ));
    }
    Ok(buf)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> GateResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = raw.get(pos..).ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "truncated chunk")
        })?;
        let line_end = find_bytes(rest, b"\r\n").ok_or_else(|| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "missing chunk size CRLF",
            )
        })?;
        let size_token = rest[..line_end].split(|&b| b == b';').next().unwrap_or(&[]);
        let size_str = std::str::from_utf8(size_token)
            .map_err(|_| GateError::new(GateSubReason::WirePayloadMalformed, "bad chunk size"))?
            .trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "invalid hex chunk size",
            ));
        }
        let chunk_size = usize::from_str_radix(size_str, 16).map_err(|_| {
            GateError::new(GateSubReason::WirePayloadMalformed, "chunk size overflow")
        })?;
        pos = pos
            .checked_add(line_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "chunk offset overflow")
            })?;
        if chunk_size == 0 {
            let tail = raw.get(pos..).ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "missing final CRLF")
            })?;
            if tail.starts_with(b"\r\n") || find_bytes(tail, b"\r\n\r\n").is_some() {
                return Ok(out);
            }
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "malformed final chunk",
            ));
        }
        let next_len = out.len().checked_add(chunk_size).ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "chunk length overflow")
        })?;
        if next_len > max_bytes {
            return Err(GateError::new(
                GateSubReason::BackendUnavailable,
                "http response exceeded max_response_bytes",
            ));
        }
        let data_end = pos.checked_add(chunk_size).ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "chunk end overflow")
        })?;
        let chunk = raw.get(pos..data_end).ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "truncated chunk data")
        })?;
        if raw.get(data_end..data_end.saturating_add(2)) != Some(b"\r\n") {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "missing chunk trailing CRLF",
            ));
        }
        out.extend_from_slice(chunk);
        pos = data_end.saturating_add(2);
    }
}

fn extract_score(wire_mode: HttpWireMode, body: &[u8]) -> GateResult<f64> {
    let val: Value = serde_json::from_slice(body).map_err(|_| {
        GateError::new(GateSubReason::WirePayloadMalformed, "invalid json response")
    })?;
    let score = match wire_mode {
        HttpWireMode::SystemOne => val
            .get("score")
            .and_then(Value::as_f64)
            .ok_or_else(|| GateError::new(GateSubReason::WirePayloadMalformed, "missing score"))?,
        HttpWireMode::ChatJson => {
            let content = val
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    GateError::new(GateSubReason::WirePayloadMalformed, "missing content")
                })?;
            let inner: Value = serde_json::from_str(content).map_err(|_| {
                GateError::new(GateSubReason::WirePayloadMalformed, "invalid chat json")
            })?;
            inner.get("score").and_then(Value::as_f64).ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "missing score")
            })?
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
        let (host, port, prefix) =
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
        let wire_buf = build_http_request(
            &self.config,
            &host,
            port,
            &endpoint,
            &body_bytes,
            self.resolved_api_key.as_deref(),
        )?;

        let mut stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "connect failed"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(&wire_buf)
            .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "write failed"))?;
        let _ = stream.flush();

        let raw_resp = read_bounded_response(&mut stream, self.config.max_response_bytes)?;
        let head_end = find_bytes(&raw_resp, b"\r\n\r\n").ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "bad http response")
        })?;
        let head = std::str::from_utf8(&raw_resp[..head_end]).map_err(|_| {
            GateError::new(GateSubReason::WirePayloadMalformed, "non-utf8 http headers")
        })?;
        let raw_body = &raw_resp[head_end + 4..];

        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "bad status line")
            })?;

        match status {
            200..=299 => {}
            300..=399 if !self.config.allow_external_egress => {
                return Err(GateError::new(
                    GateSubReason::ExternalEgressDenied,
                    "redirect denied",
                ));
            }
            429 => {
                return Err(GateError::new(
                    GateSubReason::HttpRateLimited,
                    "http rate limited",
                ));
            }
            _ => {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    format!("http status {status}"),
                ));
            }
        }

        let is_chunked = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            })
        });
        let decoded_body;
        let resp_body = if is_chunked {
            decoded_body = decode_chunked_body(raw_body, self.config.max_response_bytes)?;
            decoded_body.as_slice()
        } else {
            raw_body
        };

        extract_score(self.config.wire_mode, resp_body)
    }
}
