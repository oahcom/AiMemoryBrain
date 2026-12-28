use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateErrorClass {
    AuthzDenied,
    ValidationInvalid,
    ConflictRetryable,
    DependencyUnavailable,
    InvariantFatal,
}

impl GateErrorClass {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::AuthzDenied => "AUTHZ_DENIED",
            Self::ValidationInvalid => "VALIDATION_INVALID",
            Self::ConflictRetryable => "CONFLICT_RETRYABLE",
            Self::DependencyUnavailable => "DEPENDENCY_UNAVAILABLE",
            Self::InvariantFatal => "INVARIANT_FATAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateSubReason {
    CrossScopeBatchRejected,
    ExternalEgressDenied,
    SecurityPayloadEgressDenied,
    EmptyBatch,
    MaxCandidatesExceeded,
    InvalidInput,
    ConcurrentStateConflict,
    BusyFallback,
    BudgetExhausted,
    Cancelled,
    BackendUnavailable,
    MemoryPressureShed,
    HttpRateLimited,
    WirePayloadMalformed,
    ErrDgConfigInvalidFailClosed,
    ModelDigestMismatch,
    NonFiniteScoreOutput,
    CacheModeLockViolated,
}

impl GateSubReason {
    pub const fn class(self) -> GateErrorClass {
        match self {
            Self::CrossScopeBatchRejected
            | Self::ExternalEgressDenied
            | Self::SecurityPayloadEgressDenied => GateErrorClass::AuthzDenied,
            Self::EmptyBatch | Self::MaxCandidatesExceeded | Self::InvalidInput => {
                GateErrorClass::ValidationInvalid
            }
            Self::ConcurrentStateConflict => GateErrorClass::ConflictRetryable,
            Self::BusyFallback
            | Self::BudgetExhausted
            | Self::Cancelled
            | Self::BackendUnavailable
            | Self::MemoryPressureShed
            | Self::HttpRateLimited
            | Self::WirePayloadMalformed => GateErrorClass::DependencyUnavailable,
            Self::ErrDgConfigInvalidFailClosed
            | Self::ModelDigestMismatch
            | Self::NonFiniteScoreOutput
            | Self::CacheModeLockViolated => GateErrorClass::InvariantFatal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateError {
    pub class: GateErrorClass,
    pub sub_reason: GateSubReason,
    pub message: String,
}

impl GateError {
    pub fn new(sub_reason: GateSubReason, message: impl Into<String>) -> Self {
        Self {
            class: sub_reason.class(),
            sub_reason,
            message: message.into(),
        }
    }

    pub fn config_invalid(message: impl Into<String>) -> Self {
        Self::new(GateSubReason::ErrDgConfigInvalidFailClosed, message)
    }

    pub const fn class(&self) -> GateErrorClass {
        self.class
    }

    pub const fn sub_reason(&self) -> GateSubReason {
        self.sub_reason
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {:?}: {}",
            self.class.as_code(),
            self.sub_reason,
            self.message
        )
    }
}

impl std::error::Error for GateError {}

pub type GateResult<T> = Result<T, GateError>;
