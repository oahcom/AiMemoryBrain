#![forbid(unsafe_code)]

pub mod backend;
#[cfg(feature = "http-backend")]
pub mod backend_http;
pub mod calibrate;
pub mod config;
pub mod error;
pub mod executor;
pub mod gate;
pub mod types;

pub use backend::{sha256_file_hex, DecisionBackend, LocalOnnxBackend};
#[cfg(feature = "http-backend")]
pub use backend_http::HttpSystemOneBackend;
pub use calibrate::{calibrate_prob, quantize_prob, rank_decisions};
pub use config::{
    contains_ctl, is_allowed_ip, is_sensitive_header, is_valid_header_name,
    parse_and_validate_http_url, validate_custom_header, validate_http_url_egress, ExecMode,
    GateConfig, HttpConfig, HttpWireMode, LocalOnnxConfig, ParsedHttpUrl, SecretRef,
    FORBIDDEN_CUSTOM_HEADERS,
};
pub use error::{GateError, GateErrorClass, GateResult, GateSubReason};
pub use gate::DecisionGate;
pub use types::{
    BackendKind, CallBudget, CancelToken, CandidateInput, GatePath, GateRequest, GateResponse,
    PressureLevel, ScoredDecision,
};
