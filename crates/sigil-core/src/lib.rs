//! Sigil core: pure computation, no I/O.
//!
//! Compiled to `wasm32-unknown-unknown` for production and also usable as a
//! native library in tests.

#[cfg(target_arch = "wasm32")]
pub mod abi;
pub mod engine;
pub mod machine;
pub mod quota;
pub mod trusted;

pub use engine::{handle_request_bytes, process, MAX_REQUEST_SIZE};
