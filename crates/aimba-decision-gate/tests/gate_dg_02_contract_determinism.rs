use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aimba_decision_gate::backend::{sha256_file_hex, DecisionBackend, LocalOnnxBackend};
use aimba_decision_gate::config::{GateConfig, LocalOnnxConfig};
use aimba_decision_gate::error::{GateErrorClass, GateResult, GateSubReason};
use aimba_decision_gate::gate::DecisionGate;
use aimba_decision_gate::types::{
    BackendKind, CallBudget, CancelToken, CandidateInput, GatePath, GateRequest, PressureLevel,
};
use sha2::{Digest, Sha256};

struct CountingBackend {
    calls: Arc<AtomicUsize>,
    fixed: Option<f64>,
}

impl DecisionBackend for CountingBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::LocalOnnx
    }

    fn score_one(
        &self,
        _query: &str,
        candidate: &CandidateInput,
        _budget: &CallBudget,
        _cancel: &CancelToken,
    ) -> GateResult<f64> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(v) = self.fixed {
            return Ok(v);
        }
        let h = candidate
            .doc_id
            .bytes()
            .fold(0i64, |a, b| a.wrapping_mul(31).wrapping_add(i64::from(b)));
        Ok((h % 97) as f64 / 10.0)
    }
}

fn cand(scope: &str, id: &str, features: Option<Vec<f32>>, hard_floor: bool) -> CandidateInput {
    CandidateInput {
        scope: scope.into(),
        doc_id: id.into(),
        chunk_id: format!("c-{id}"),
        text: format!("t-{id}"),
        features,
        hard_floor,
    }
}

fn req(scope: &str, pressure: PressureLevel, candidates: Vec<CandidateInput>) -> GateRequest {
    GateRequest {
        expected_scope: scope.into(),
        query: "q".into(),
        path: GatePath::Standard,
        pressure,
        available_memory_mb: 1024,
        budget: CallBudget::from_timeout_ms(500),
        cancel: CancelToken::new(),
        candidates,
    }
}

fn make_gate(fixed: Option<f64>) -> (DecisionGate, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(CountingBackend {
        calls: Arc::clone(&calls),
        fixed,
    });
    let gate = DecisionGate::new(GateConfig::default(), backend).expect("gate");
    (gate, calls)
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn dg02_five_closed_error_classes() {
    let classes = [
        GateErrorClass::AuthzDenied,
        GateErrorClass::ValidationInvalid,
        GateErrorClass::ConflictRetryable,
        GateErrorClass::DependencyUnavailable,
        GateErrorClass::InvariantFatal,
    ];
    let mut codes = BTreeSet::new();
    for c in classes {
        let code = match c {
            GateErrorClass::AuthzDenied => c.as_code(),
            GateErrorClass::ValidationInvalid => c.as_code(),
            GateErrorClass::ConflictRetryable => c.as_code(),
            GateErrorClass::DependencyUnavailable => c.as_code(),
            GateErrorClass::InvariantFatal => c.as_code(),
        };
        assert!(!code.is_empty());
        assert!(codes.insert(code));
    }
    assert_eq!(codes.len(), 5);
}

#[test]
fn dg02_cross_scope_mixed_batch_rejected() {
    let (gate, calls) = make_gate(None);
    let secret = "tenant-b-secret-99";
    let err = gate
        .evaluate(req(
            "tenant-a",
            PressureLevel::L0Normal,
            vec![
                cand("tenant-a", "1", None, false),
                cand(secret, "2", None, false),
            ],
        ))
        .expect_err("mixed scope");
    assert_eq!(err.class(), GateErrorClass::AuthzDenied);
    assert_eq!(err.sub_reason(), GateSubReason::CrossScopeBatchRejected);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!err.to_string().contains(secret));
}

#[test]
fn dg02_env_config_fail_closed_matrix() {
    let cases = [
        (
            "AIMBA_DG_BACKEND_KIND",
            "bogus",
            GateSubReason::ErrDgConfigInvalidFailClosed,
        ),
        (
            "AIMBA_DG_EXEC_MODE",
            "turbo",
            GateSubReason::ErrDgConfigInvalidFailClosed,
        ),
        (
            "AIMBA_DG_CALIB_T_EFF",
            "0.0",
            GateSubReason::ErrDgConfigInvalidFailClosed,
        ),
        (
            "AIMBA_DG_L2_CONF_CAP",
            "1.5",
            GateSubReason::ErrDgConfigInvalidFailClosed,
        ),
        (
            "AIMBA_DECISION_CACHE_MODE",
            "enabled",
            GateSubReason::CacheModeLockViolated,
        ),
        (
            "AIMBA_DG_HTTP_CUSTOM_HEADERS_JSON",
            "{bad-json",
            GateSubReason::ErrDgConfigInvalidFailClosed,
        ),
    ];
    for (k, v, expected_sub) in cases {
        let mut map = BTreeMap::new();
        map.insert(k.to_string(), v.to_string());
        let err = GateConfig::from_lookup(|key| map.get(key).cloned()).expect_err("must fail");
        assert_eq!(err.class(), GateErrorClass::InvariantFatal, "{k}={v}");
        assert_eq!(err.sub_reason(), expected_sub, "{k}={v}");
    }
}

#[test]
fn dg02_local_onnx_sha256_verified_and_mismatch_rejected() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("aimba_dg_model_{nanos}.onnx"));
    let payload = b"aimba-dg-model-bytes";
    fs::write(&path, payload).expect("write model");
    let expected: String = Sha256::digest(payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(sha256_file_hex(&path).expect("sha256_file_hex"), expected);
    assert!(LocalOnnxBackend::new(LocalOnnxConfig {
        model_path: path.clone(),
        model_sha256: expected,
    })
    .is_ok());
    let err = LocalOnnxBackend::new(LocalOnnxConfig {
        model_path: path.clone(),
        model_sha256: "0".repeat(64),
    })
    .expect_err("mismatch");
    assert_eq!(err.class(), GateErrorClass::InvariantFatal);
    assert_eq!(err.sub_reason(), GateSubReason::ModelDigestMismatch);
    let _ = fs::remove_file(path);
}

#[test]
fn dg02_permutation_invariance_50_shuffles() {
    let (gate, _) = make_gate(None);
    let base: Vec<CandidateInput> = (0..8)
        .map(|i| cand("t", &format!("d{i}"), None, false))
        .collect();
    let baseline: Vec<(String, i64)> = gate
        .evaluate(req("t", PressureLevel::L0Normal, base.clone()))
        .expect("baseline")
        .decisions
        .into_iter()
        .map(|d| (d.doc_id, d.quantized_score))
        .collect();
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..50 {
        let mut s = base.clone();
        for i in (1..s.len()).rev() {
            let j = (next_u64(&mut seed) as usize) % (i + 1);
            s.swap(i, j);
        }
        let got: Vec<(String, i64)> = gate
            .evaluate(req("t", PressureLevel::L0Normal, s))
            .expect("shuffled")
            .decisions
            .into_iter()
            .map(|d| (d.doc_id, d.quantized_score))
            .collect();
        assert_eq!(got, baseline);
    }
}

#[test]
fn dg02_nan_inf_zero_norm_rejected() {
    let (gate, _) = make_gate(None);
    for bad in [
        vec![f32::NAN, 1.0],
        vec![f32::INFINITY, 0.0],
        vec![0.0, 0.0],
    ] {
        let err = gate
            .evaluate(req(
                "t",
                PressureLevel::L0Normal,
                vec![cand("t", "1", Some(bad.clone()), false)],
            ))
            .expect_err("invalid features");
        assert_eq!(err.class(), GateErrorClass::ValidationInvalid, "{bad:?}");
        assert_eq!(err.sub_reason(), GateSubReason::InvalidInput, "{bad:?}");
    }
}

#[test]
fn dg02_l2_confidence_cap_and_hard_floor() {
    let (gate, _) = make_gate(Some(20.0));
    let resp = gate
        .evaluate(req(
            "t",
            PressureLevel::L2CapConfidence,
            vec![cand("t", "hf", None, true)],
        ))
        .expect("l2 eval");
    let d = &resp.decisions[0];
    assert!(d.l2_capped);
    assert!(d.hard_floor_protected);
    assert!(
        (d.calibrated_prob - 0.75).abs() < 1e-9,
        "got calibrated_prob={}",
        d.calibrated_prob
    );
}

#[cfg(feature = "http-backend")]
mod http_tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use aimba_decision_gate::backend::DecisionBackend;
    use aimba_decision_gate::backend_http::HttpSystemOneBackend;
    use aimba_decision_gate::config::{HttpConfig, HttpWireMode, SecretRef};
    use aimba_decision_gate::error::{GateErrorClass, GateSubReason};
    use aimba_decision_gate::types::{CallBudget, CancelToken, CandidateInput};

    fn read_full_http_request(stream: &mut std::net::TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            raw.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&raw[..end]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if raw.len() >= end + content_len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn serve_once(response: String) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let req = read_full_http_request(&mut stream);
                let _ = tx.send(req);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            }
        });
        (format!("http://{addr}"), rx)
    }

    fn one_cand() -> CandidateInput {
        CandidateInput {
            scope: "t".into(),
            doc_id: "1".into(),
            chunk_id: "c1".into(),
            text: "hi".into(),
            features: None,
            hard_floor: false,
        }
    }

    #[test]
    fn dg02_http_loopback_dual_protocol_and_secret_redaction() {
        let secret = "sk-SENTINEL-DO-NOT-LEAK-98765";
        let c = one_cand();
        for (mode, body) in [
            (HttpWireMode::SystemOne, r#"{"score":0.75}"#),
            (
                HttpWireMode::ChatJson,
                r#"{"choices":[{"message":{"content":"{\"score\":0.75}"}}]}"#,
            ),
        ] {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let (base_url, rx) = serve_once(resp);
            let cfg = HttpConfig {
                base_url,
                wire_mode: mode,
                api_key_secret_ref: Some(SecretRef::parse("env:DG_API_KEY").expect("valid ref")),
                custom_headers: BTreeMap::from([("X-Custom-Gate".into(), "wave1".into())]),
                ..HttpConfig::default()
            };
            assert!(!format!("{cfg:?}").contains(secret));
            let b = HttpSystemOneBackend::new(cfg, Some(secret.into())).expect("http backend");
            assert!(!format!("{b:?}").contains(secret));
            let score = b
                .score_one(
                    "q",
                    &c,
                    &CallBudget::from_timeout_ms(500),
                    &CancelToken::new(),
                )
                .expect("loopback score");
            assert!((score - 0.75).abs() < 1e-9, "got score={score}");
            let raw_req = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("received request");
            assert!(
                raw_req.contains("X-Custom-Gate: wave1"),
                "missing custom header: {raw_req}"
            );
            assert!(
                raw_req.contains(&format!("Authorization: Bearer {secret}")),
                "missing bearer auth header"
            );
        }
    }

    #[test]
    fn dg02_http_egress_ssrf_and_302_redirect_blocked() {
        let c = one_cand();
        let (redir, _rx) = serve_once(
            "HTTP/1.1 302 Found\r\nLocation: https://example.com/evil\r\nContent-Length: 0\r\n\r\n"
                .into(),
        );
        for url in [
            "http://169.254.169.254/latest/meta-data".to_string(),
            "http://[::ffff:169.254.169.254]/".to_string(),
            "https://example.com/score".to_string(),
            redir,
        ] {
            let cfg = HttpConfig {
                base_url: url.clone(),
                ..HttpConfig::default()
            };
            let err = HttpSystemOneBackend::new(cfg, None)
                .and_then(|b| {
                    b.score_one(
                        "q",
                        &c,
                        &CallBudget::from_timeout_ms(500),
                        &CancelToken::new(),
                    )
                })
                .expect_err(&format!("must block {url}"));
            assert_eq!(err.class(), GateErrorClass::AuthzDenied, "{url}");
            assert_eq!(
                err.sub_reason(),
                GateSubReason::ExternalEgressDenied,
                "{url}"
            );
        }
    }
}
