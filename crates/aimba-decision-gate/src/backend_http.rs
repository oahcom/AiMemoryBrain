use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

use crate::backend::DecisionBackend;
use crate::config::{
    contains_ctl, is_allowed_ip, is_valid_header_name, parse_and_validate_http_url,
    validate_custom_header, HttpConfig, HttpWireMode, ParsedHttpUrl,
};
use crate::error::{GateError, GateResult, GateSubReason};
use crate::types::{BackendKind, CallBudget, CancelToken, CandidateInput};

const IO_POLL_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedResponseHead {
    status_code: u16,
    framing: ResponseFraming,
}

enum ChunkedParseProgress {
    Incomplete,
    Complete(Vec<u8>),
}

pub struct HttpSystemOneBackend {
    config: HttpConfig,
    parsed_url: ParsedHttpUrl,
    resolved_api_key: Option<String>,
}

impl fmt::Debug for HttpSystemOneBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSystemOneBackend")
            .field("config", &self.config)
            .field("parsed_url", &self.parsed_url)
            .field(
                "resolved_api_key",
                &self.resolved_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HttpSystemOneBackend {
    pub fn new(config: HttpConfig, resolved_api_key: Option<String>) -> GateResult<Self> {
        let parsed_url =
            parse_and_validate_http_url(&config.base_url, config.allow_external_egress)?;
        if config.api_key_secret_ref.is_some() && resolved_api_key.is_none() {
            return Err(GateError::config_invalid(
                "api_key_secret_ref configured without resolved api key",
            ));
        }
        if config.api_key_secret_ref.is_none() && resolved_api_key.is_some() {
            return Err(GateError::new(
                GateSubReason::ErrDgConfigInvalidFailClosed,
                "resolved_api_key provided without api_key_secret_ref",
            ));
        }
        validate_headers_and_key(&config, resolved_api_key.as_deref())?;
        Ok(Self {
            config,
            parsed_url,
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
    stream
        .flush()
        .map_err(|_| GateError::new(GateSubReason::BackendUnavailable, "flush failed"))?;
    Ok(())
}

fn parse_response_head(head_bytes: &[u8]) -> GateResult<ParsedResponseHead> {
    let head = std::str::from_utf8(head_bytes).map_err(|_| {
        GateError::new(GateSubReason::WirePayloadMalformed, "non-utf8 http headers")
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(GateError::new(
            GateSubReason::WirePayloadMalformed,
            "bad http version",
        ));
    }
    let status_code: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| GateError::new(GateSubReason::WirePayloadMalformed, "bad status line"))?;

    let mut has_transfer_encoding = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "malformed http header")
        })?;
        if !is_valid_header_name(raw_name) {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "invalid http header name",
            ));
        }
        let val = raw_val.trim();
        if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            if has_transfer_encoding || !val.eq_ignore_ascii_case("chunked") {
                return Err(GateError::new(
                    GateSubReason::WirePayloadMalformed,
                    "unsupported or ambiguous transfer-encoding",
                ));
            }
            has_transfer_encoding = true;
        } else if raw_name.eq_ignore_ascii_case("content-length") {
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

    let framing = if has_transfer_encoding {
        ResponseFraming::Chunked
    } else if let Some(len) = content_length {
        ResponseFraming::ContentLength(len)
    } else {
        ResponseFraming::CloseDelimited
    };

    Ok(ParsedResponseHead {
        status_code,
        framing,
    })
}

fn read_bounded_response(
    stream: &mut TcpStream,
    max_bytes: usize,
    budget: &CallBudget,
    cancel: &CancelToken,
) -> GateResult<(ParsedResponseHead, Vec<u8>)> {
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut parsed_state: Option<(usize, ParsedResponseHead)> = None;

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
                let (body_start, head) = match parsed_state {
                    Some(state) => state,
                    None => {
                        if let Some(head_end) = find_bytes(&buf, b"\r\n\r\n") {
                            let head = parse_response_head(&buf[..head_end])?;
                            if let ResponseFraming::ContentLength(expected_len) = head.framing {
                                if expected_len > max_bytes {
                                    return Err(GateError::new(
                                        GateSubReason::BackendUnavailable,
                                        "http response exceeded max_response_bytes",
                                    ));
                                }
                            }
                            let state = (head_end + 4, head);
                            parsed_state = Some(state);
                            state
                        } else {
                            continue;
                        }
                    }
                };
                match head.framing {
                    ResponseFraming::ContentLength(expected_len) => {
                        if buf.len().saturating_sub(body_start) >= expected_len {
                            break;
                        }
                    }
                    ResponseFraming::Chunked => {
                        if matches!(
                            parse_chunked_body_incremental(&buf[body_start..], max_bytes, false)?,
                            ChunkedParseProgress::Complete(_)
                        ) {
                            break;
                        }
                    }
                    ResponseFraming::CloseDelimited => {}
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

    let (body_start, head) = parsed_state
        .ok_or_else(|| GateError::new(GateSubReason::WirePayloadMalformed, "bad http response"))?;
    let body = buf.split_off(body_start);
    Ok((head, body))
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

fn validate_chunked_trailers_incremental(tail: &[u8]) -> GateResult<bool> {
    let mut pos = 0usize;
    loop {
        let rem = tail.get(pos..).ok_or_else(|| {
            GateError::new(
                GateSubReason::WirePayloadMalformed,
                "truncated chunk trailer",
            )
        })?;
        if rem.is_empty() || (rem.len() == 1 && rem[0] == b'\r') {
            return Ok(false);
        }
        if let Some(after_empty) = rem.strip_prefix(b"\r\n") {
            if after_empty.is_empty() {
                return Ok(true);
            }
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "trailing bytes after chunked body",
            ));
        }
        let Some(line_end) = find_bytes(rem, b"\r\n") else {
            return Ok(false);
        };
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

fn parse_chunked_body_incremental(
    raw: &[u8],
    max_bytes: usize,
    collect_body: bool,
) -> GateResult<ChunkedParseProgress> {
    let mut out = Vec::new();
    let mut decoded_len = 0usize;
    let mut pos = 0usize;
    loop {
        let rest = raw.get(pos..).ok_or_else(|| {
            GateError::new(GateSubReason::WirePayloadMalformed, "truncated chunk")
        })?;
        let Some(line_end) = find_bytes(rest, b"\r\n") else {
            return Ok(ChunkedParseProgress::Incomplete);
        };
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
            return if validate_chunked_trailers_incremental(tail)? {
                Ok(ChunkedParseProgress::Complete(out))
            } else {
                Ok(ChunkedParseProgress::Incomplete)
            };
        }
        let next_len = decoded_len.checked_add(chunk_size).ok_or_else(|| {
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
        if raw.len() < data_end {
            return Ok(ChunkedParseProgress::Incomplete);
        }
        if raw.len() == data_end {
            return Ok(ChunkedParseProgress::Incomplete);
        }
        if raw.len() == data_end.saturating_add(1) {
            if raw[data_end] != b'\r' {
                return Err(GateError::new(
                    GateSubReason::WirePayloadMalformed,
                    "missing chunk trailing CRLF",
                ));
            }
            return Ok(ChunkedParseProgress::Incomplete);
        }
        if raw.get(data_end..data_end.saturating_add(2)) != Some(b"\r\n") {
            return Err(GateError::new(
                GateSubReason::WirePayloadMalformed,
                "missing chunk trailing CRLF",
            ));
        }
        if collect_body {
            let chunk = raw.get(pos..data_end).ok_or_else(|| {
                GateError::new(GateSubReason::WirePayloadMalformed, "truncated chunk data")
            })?;
            out.extend_from_slice(chunk);
        }
        decoded_len = next_len;
        pos = data_end.saturating_add(2);
    }
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> GateResult<Vec<u8>> {
    match parse_chunked_body_incremental(raw, max_bytes, true)? {
        ChunkedParseProgress::Complete(out) => Ok(out),
        ChunkedParseProgress::Incomplete => Err(GateError::new(
            GateSubReason::WirePayloadMalformed,
            "truncated chunk",
        )),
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
        let parsed = &self.parsed_url;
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
        let (parsed_head, raw_body) =
            read_bounded_response(&mut stream, self.config.max_response_bytes, budget, cancel)?;

        let status = parsed_head.status_code;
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

        let decoded_body;
        let resp_body = match parsed_head.framing {
            ResponseFraming::Chunked => {
                decoded_body = decode_chunked_body(&raw_body, self.config.max_response_bytes)?;
                decoded_body.as_slice()
            }
            ResponseFraming::ContentLength(expected_len) => {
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
                raw_body.as_slice()
            }
            ResponseFraming::CloseDelimited => raw_body.as_slice(),
        };

        extract_score(self.config.wire_mode, resp_body)
    }
}
