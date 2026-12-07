use serde_json::Value;

/// Stable error codes shared by the core, issuer and agent.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Ok = 0,
    InvalidFormat = 1,
    BadSignature = 2,
    UntrustedKey = 3,
    Expired = 4,
    NotYetValid = 5,
    MachineMismatch = 6,
    ModuleNotLicensed = 7,
    QuotaExceeded = 8,
    ClockRollback = 9,
    StateInvalid = 10,
    StateBindingMismatch = 11,
    ResetLimitExceeded = 12,
    CoreInternal = 13,
    UnsupportedOp = 14,
    InvalidRequest = 15,
    UnsupportedVersion = 16,
}

impl ErrorCode {
    pub const fn code(self) -> i32 {
        self as i32
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::InvalidFormat => "INVALID_FORMAT",
            Self::BadSignature => "BAD_SIGNATURE",
            Self::UntrustedKey => "UNTRUSTED_KEY",
            Self::Expired => "EXPIRED",
            Self::NotYetValid => "NOT_YET_VALID",
            Self::MachineMismatch => "MACHINE_MISMATCH",
            Self::ModuleNotLicensed => "MODULE_NOT_LICENSED",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::ClockRollback => "CLOCK_ROLLBACK",
            Self::StateInvalid => "STATE_INVALID",
            Self::StateBindingMismatch => "STATE_BINDING_MISMATCH",
            Self::ResetLimitExceeded => "RESET_LIMIT_EXCEEDED",
            Self::CoreInternal => "CORE_INTERNAL",
            Self::UnsupportedOp => "UNSUPPORTED_OP",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
        }
    }

    pub const fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::InvalidFormat,
            2 => Self::BadSignature,
            3 => Self::UntrustedKey,
            4 => Self::Expired,
            5 => Self::NotYetValid,
            6 => Self::MachineMismatch,
            7 => Self::ModuleNotLicensed,
            8 => Self::QuotaExceeded,
            9 => Self::ClockRollback,
            10 => Self::StateInvalid,
            11 => Self::StateBindingMismatch,
            12 => Self::ResetLimitExceeded,
            13 => Self::CoreInternal,
            14 => Self::UnsupportedOp,
            15 => Self::InvalidRequest,
            16 => Self::UnsupportedVersion,
            _ => return None,
        })
    }

    pub const fn default_message(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::InvalidFormat => "invalid format",
            Self::BadSignature => "signature verification failed",
            Self::UntrustedKey => "issuer key is not trusted",
            Self::Expired => "license expired",
            Self::NotYetValid => "license is not valid yet",
            Self::MachineMismatch => "machine binding does not match",
            Self::ModuleNotLicensed => "module is not licensed",
            Self::QuotaExceeded => "quota exceeded",
            Self::ClockRollback => "clock rollback detected",
            Self::StateInvalid => "state file is invalid",
            Self::StateBindingMismatch => "state is bound to another license or machine",
            Self::ResetLimitExceeded => "state reset limit exceeded",
            Self::CoreInternal => "internal core error",
            Self::UnsupportedOp => "unsupported operation",
            Self::InvalidRequest => "invalid request",
            Self::UnsupportedVersion => "unsupported format version",
        }
    }
}

/// Error type returned by format parsing and by the core engine.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct CoreError {
    pub code: ErrorCode,
    pub message: String,
    pub detail: Option<Value>,
}

impl CoreError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn code(code: ErrorCode) -> Self {
        Self::new(code, code.default_message())
    }

    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn code_value(&self) -> i32 {
        self.code.code()
    }

    pub fn code_name(&self) -> &'static str {
        self.code.name()
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(value: serde_json::Error) -> Self {
        Self::new(ErrorCode::InvalidFormat, format!("json error: {value}"))
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
