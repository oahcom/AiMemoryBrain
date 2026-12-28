use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

use crate::backend::DecisionBackend;
use crate::config::{
    contains_ctl, is_allowed_ip, is_valid_header_name, parse_and_validate_http_url,
    validate_custom_header, HttpConfig, HttpWireMode,
};
use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget, CancelToken, CandidateInput};

const IO_POLL_SLICE: Duration = Duration::from_millis(50);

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
        let _ = parse_and_validate_http_url(&config.base_url, config.allow_external_egress)?;
        if config.api_key_secret_ref.is_some() && resolved_api_key.is_none() {
            return Err(GateError::config_invalid(
                "api_key_secret_ref configured without resolved api key",
            ));
        }
        validate_headers_and_key(&config, resolved_api_key.as_deref())?;
        Ok(Self {
            config,
            resolved_api_key,
        })
    }
}

fn check_cancel_and_budget(budget: &CallBudget, cancel: &CancelToken) -> GateResult<Duration> {
    if cancel.is_cancelled() {
        return Err(GateError::new(GateSubReason::Cancelled, "cancelled"));
    }
    let remaining_ms = budget.remaining_budget_ms();
    if remaining_ms == 0 {
        return Err(GateError::new(
            GateSubReason::BudgetExhausted,
            "budget exhausted",
        ));
    }
    Ok(Duration::from_millis(remaining_ms))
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
        validate_custom_header(k, v)?;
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

fn write_all_with_deadline(
    stream: &mut TcpStream,
    data: &[u8],
    budget: &CallBudget,
    cancel: &CancelToken,
) -> GateResult<()> {
    let mut written = 0usize;
    while written < data.len() {
        let remaining = check_cancel_and_budget(budget, cancel)?;
        stream
            .set_write_timeout(Some(remaining.min(IO_POLL_SLICE)))
            .map_err(|_| {
                GateError::new(
                    GateSubReason::BackendUnavailable,
                    "set write timeout failed",
                )
            })?;
        match stream.write(&data[written..]) {
            Ok(0) => {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "write failed",
                ));
            }
            Ok(n) => {
                written = written.saturating_add(n);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "write failed",
                ));
            }
        }
    }
    let remaining = check_cancel_and_budget(budget, cancel)?;
    stream
        .set_write_timeout(Some(remaining.min(IO_POLL_SLICE)))
        .map_err(|_| {
            GateError::new(
                GateSubReason::BackendUnavailable,
                "set write timeout failed",
            )
        })?;
    let _ = stream.flush();
    Ok(())
}

fn expected_body_len_from_headers(
    raw_headers: &[u8],
    max_bytes: usize,
) -> GateResult<Option<usize>> {
    let Ok(head) = std::str::from_utf8(raw_headers) else {
        return Ok(None);
    };
    let mut has_te = false;
    let mut content_length: Option<usize> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Ok(None);
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let Ok(parsed_len) = parse_content_length_value(val) else {
                return Ok(None);
            };
            if let Some(prev) = content_length {
                if prev != parsed_len {
                    return Ok(None);
                }
            } else {
                content_length = Some(parsed_len);
            }
        }
    }
    if has_te {
        return Ok(None);
    }
    if let Some(expected_len) = content_length {
        if expected_len > max_bytes {
            return Err(GateError::new(
                GateSubReason::BackendUnavailable,
                "http response exceeded max_response_bytes",
            ));
        }
        return Ok(Some(expected_len));
    }
    Ok(None)
}

fn read_bounded_response(
    stream: &mut TcpStream,
    max_bytes: usize,
    budget: &CallBudget,
    cancel: &CancelToken,
) -> GateResult<Vec<u8>> {
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut header_check: Option<(usize, Option<usize>)> = None;

    loop {
        let remaining = check_cancel_and_budget(budget, cancel)?;
        stream
            .set_read_timeout(Some(remaining.min(IO_POLL_SLICE)))
            .map_err(|_| {
                GateError::new(GateSubReason::BackendUnavailable, "set read timeout failed")
            })?;
        let remaining_cap = limit.saturating_sub(buf.len());
        if remaining_cap == 0 {
            return Err(GateError::new(
                GateSubReason::BackendUnavailable,
                "http response exceeded max_response_bytes",
            ));
        }
        let read_len = tmp.len().min(remaining_cap);
        match stream.read(&mut tmp[..read_len]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > max_bytes {
                    return Err(GateError::new(
                        GateSubReason::BackendUnavailable,
                        "http response exceeded max_response_bytes",
                    ));
                }
                let (body_start, expected_len) = match header_check {
                    Some(state) => state,
                    None => {
                        if let Some(head_end) = find_bytes(&buf, b"\r\n\r\n") {
                            let expected =
                                expected_body_len_from_headers(&buf[..head_end], max_bytes)?;
                            let state = (head_end + 4, expected);
                            header_check = Some(state);
                            state
                        } else {
                            continue;
                        }
                    }
                };
                if let Some(expected) = expected_len {
                    if buf.len().saturating_sub(body_start) >= expected {
                        break;
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                return Err(GateError::new(
                    GateSubReason::BackendUnavailable,
                    "read failed",
                ));
            }
        }
    }
    Ok(buf)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_content_length_value(raw: &str) -> GateResult<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::new(
            GateSubReason::WirePayloadMalformed,
            "invalid content-length header",
        ));
    }
    raw.parse::<usize>().map_err(|_| {
        GateError::new(
            GateSubReason::WirePayloadMalformed,
            "content-length overflow",
        )
    })
}

fn validate_chunked_trailers(tail: &[u8]) -> GateResult<()> {
    let mut pos = 0usize;
    loop {
        let rem = tail.get(pos..).ok_or_else(|| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "truncated chunk trailer",
            )
        })?;
        if let Some(after_empty) = rem.strip_prefix(b"\r\n") {
            if after_empty.is_empty() {
                return Ok(());
            }
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "trailing bytes after chunked body",
            ));
        }
        let line_end = find_bytes(rem, b"\r\n").ok_or_else(|| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "unterminated chunk trailer",
            )
        })?;
        let line = std::str::from_utf8(&rem[..line_end]).map_err(|_| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "non-utf8 chunk trailer",
            )
        })?;
        let (name, val) = line.split_once(':').ok_or_else(|| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "malformed chunk trailer",
            )
        })?;
        if !is_valid_header_name(name) || contains_ctl(val) {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "invalid chunk trailer header",
            ));
        }
        pos = pos
            .checked_add(line_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| {
                GateError::new(
                    GateSubReason::WirePayloadMalformed,
                    "chunk trailer offset overflow",
                )
            })?;
    }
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
            validate_chunked_trailers(tail)?;
            return Ok(out);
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
        let _ = check_cancel_and_budget(budget, cancel)?;
        let parsed =
            parse_and_validate_http_url(&self.config.base_url, self.config.allow_external_egress)?;
        let addr =
            resolve_and_validate(&parsed.host, parsed.port, self.config.allow_external_egress)?;
        let prefix = parsed.path.trim_end_matches('/');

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
            &parsed.host,
            parsed.port,
            &endpoint,
            &body_bytes,
            self.resolved_api_key.as_deref(),
        )?;

        let connect_timeout = check_cancel_and_budget(budget, cancel)?;
        let mut stream = TcpStream::connect_timeout(&addr, connect_timeout).map_err(|_| {
            if cancel.is_cancelled() {
                GateError::new(GateSubReason::Cancelled, "cancelled")
            } else if budget.remaining_budget_ms() == 0 {
                GateError::new(GateSubReason::BudgetExhausted, "budget exhausted")
            } else {
                GateError::new(GateSubReason::BackendUnavailable, "connect failed")
            }
        })?;

        write_all_with_deadline(&mut stream, &wire_buf, budget, cancel)?;
        let raw_resp =
            read_bounded_response(&mut stream, self.config.max_response_bytes, budget, cancel)?;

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

        let mut has_transfer_encoding = false;
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;

        for line in lines {
            let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "malformed http header")
            })?;
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if has_transfer_encoding || !val.eq_ignore_ascii_case("chunked") {
                    return Err(GateError::new(
                        GateSubReason::WirePayloadMalformed,
                        "unsupported or ambiguous transfer-encoding",
                    ));
                }
                has_transfer_encoding = true;
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed_len = parse_content_length_value(val)?;
                if let Some(prev) = content_length {
                    if prev != parsed_len {
                        return Err(GateError::new(
                            GateSubReason::WirePayloadMalformed,
                            "conflicting content-length headers",
                        ));
                    }
                } else {
                    content_length = Some(parsed_len);
                }
            }
        }

        if has_transfer_encoding && content_length.is_some() {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "conflicting transfer-encoding and content-length",
            ));
        }

        let decoded_body;
        let resp_body = if is_chunked {
            decoded_body = decode_chunked_body(raw_body, self.config.max_response_bytes)?;
            decoded_body.as_slice()
        } else if has_transfer_encoding {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "unsupported transfer-encoding",
            ));
        } else {
            if let Some(expected_len) = content_length {
                if expected_len > self.config.max_response_bytes {
                    return Err(GateError::new(
                        GateSubReason::BackendUnavailable,
                        "http response exceeded max_response_bytes",
                    ));
                }
                if raw_body.len() != expected_len {
                    return Err(GateError::new(
                        GateSubReason::WirePayloadMalformed,
                        "content-length mismatch",
                    ));
                }
            }
            raw_body
        };

        extract_score(self.config.wire_mode, resp_body)
    }
}
