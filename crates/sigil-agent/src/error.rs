use std::fmt;

#[derive(Debug)]
pub enum AgentError {
    /// Arguments, missing files or invalid usage.
    Usage(String),
    /// Core hash mismatch or wasm load/call failure.
    Integrity(String),
    /// Local state or filesystem failure.
    Io(String),
}

impl AgentError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 3,
            Self::Integrity(_) => 4,
            Self::Io(_) => 5,
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "{message}"),
            Self::Integrity(message) => write!(f, "core integrity error: {message}"),
            Self::Io(message) => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for AgentError {}
