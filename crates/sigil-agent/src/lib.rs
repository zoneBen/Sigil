//! Sigil agent: hardware collection, wasm hosting and state persistence.

pub mod error;
pub mod hardware;
pub mod host;
pub mod runner;
pub mod store;

pub use error::AgentError;
pub use hardware::{collect_info, collect_profile, MachineInfo};
pub use host::{pinned_core_hash, verify_core, WasmHost};
pub use runner::{run, RunOptions, RunOutcome};
pub use store::Paths;
