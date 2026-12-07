//! Minimal Rust host for `sigil_core.wasm`.
//!
//! This example uses the `sigil-agent` crate, which already implements:
//! - hardware profile collection
//! - wasm host loading (wasmi) and the Sigil ABI
//! - state/anchor locking and atomic writes
//! - device secret generation
//!
//! Applications that only need the core ABI can copy the approach from
//! `crates/sigil-agent/src/host.rs` or the Go example in `examples/go-host`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use sigil_agent::{run, RunOptions};

#[derive(Debug, Parser)]
#[command(
    name = "sigil-host-example",
    version,
    about = "Rust integration example for Sigil"
)]
struct Cli {
    /// Path to the .sigil license.
    #[arg(long)]
    license: PathBuf,

    /// Path to sigil_core.wasm.
    #[arg(long, default_value = "sigil_core.wasm")]
    core: PathBuf,

    /// State file. Defaults to `sigil.state` next to the license.
    #[arg(long)]
    state: Option<PathBuf>,

    /// Anchor file. Defaults to the platform config directory.
    #[arg(long)]
    anchor: Option<PathBuf>,

    /// Per-device secret. Defaults to the platform config directory.
    #[arg(long)]
    secret: Option<PathBuf>,

    /// verify | status | quota
    #[arg(long, default_value = "status")]
    op: String,

    /// Module name for `quota` (optional).
    #[arg(long)]
    module: Option<String>,

    /// Quota amount for `quota`.
    #[arg(long, default_value_t = 1)]
    amount: u32,

    /// Fail if the example binary was not built with SIGIL_CORE_SM3.
    #[arg(long)]
    require_pinned_core: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let options = RunOptions {
        op: &cli.op,
        license: &cli.license,
        core: &cli.core,
        state: cli.state.as_deref(),
        anchor: cli.anchor.as_deref(),
        secret: cli.secret.as_deref(),
        now: None,
        module: cli.module.as_deref(),
        amount: Some(cli.amount),
        require_pinned_core: cli.require_pinned_core,
    };

    match run(&options) {
        Ok(outcome) => {
            match serde_json::to_string_pretty(&outcome.response) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("error: failed to serialize response: {error}");
                    return ExitCode::from(5);
                }
            }
            ExitCode::from(outcome.exit_code() as u8)
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(error.exit_code() as u8)
        }
    }
}
