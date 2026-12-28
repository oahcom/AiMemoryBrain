use std::collections::BTreeMap;
use std::process::Command;

use aimba_decision_gate::config::GateConfig;
use aimba_decision_gate::error::{GateErrorClass, GateSubReason};
use aimba_decision_gate::types::BackendKind;

const FORBIDDEN: &[&str] = &[
    "ureq",
    "reqwest",
    "axum",
    "serde-pickle",
    "apfel-rs",
    "candle-",
    "mlx-",
    "xxhash-rust",
    "tokio",
];

fn backend_kind_label(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::LocalOnnx => "local_onnx",
        BackendKind::HttpSystemOne => "http_system_one",
    }
}

#[test]
fn dg01_default_features_zero_forbidden_deps() {
    let out = Command::new("cargo")
        .args([
            "tree",
            "-p",
            "aimba-decision-gate",
            "-e",
            "normal,build",
            "--no-dedupe",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8_lossy(&out.stdout);
    for dep in FORBIDDEN {
        assert!(!tree.contains(dep), "forbidden dep: {dep}");
    }
}

#[test]
fn dg01_backend_kind_closed_binary_enum() {
    assert_eq!(backend_kind_label(BackendKind::LocalOnnx), "local_onnx");
    assert_eq!(
        backend_kind_label(BackendKind::HttpSystemOne),
        "http_system_one"
    );
    for bad in ["http_system_one", "openai", "candle", "mlx", ""] {
        let mut map = BTreeMap::new();
        map.insert("AIMBA_DG_BACKEND_KIND".to_string(), bad.to_string());
        let err = GateConfig::from_lookup(|k| map.get(k).cloned()).expect_err("must fail closed");
        assert_eq!(err.class(), GateErrorClass::InvariantFatal, "bad={bad}");
        assert_eq!(
            err.sub_reason(),
            GateSubReason::ErrDgConfigInvalidFailClosed,
            "bad={bad}"
        );
    }
}
