use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use sigil_agent::host::file_hash;
use sigil_agent::{collect_info, run, AgentError, RunOptions, RunOutcome};
use sigil_format::{ErrorCode, MachineMode};

#[derive(Debug, Parser)]
#[command(
    name = "sigil-agent",
    version,
    about = "Sigil license agent (wasm host + hardware profile)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the hardware profile used for license binding.
    MachineInfo {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        pretty: bool,
    },
    /// Verify the license and initialize/refresh local state.
    Activate(LicenseArgs),
    /// Verify the license and state without consuming quota.
    Check(LicenseArgs),
    /// Consume quota for a module.
    Consume(ConsumeArgs),
    /// Show license details and current usage.
    Status(LicenseArgs),
    /// Print the SM3 digest of the core wasm file.
    CoreHash {
        #[arg(long)]
        core: Option<PathBuf>,
    },
}

#[derive(Debug, Args, Clone)]
struct LicenseArgs {
    #[arg(long)]
    license: PathBuf,
    #[arg(long)]
    core: Option<PathBuf>,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    anchor: Option<PathBuf>,
    /// Per-device secret file (generated on first use if missing).
    #[arg(long)]
    secret: Option<PathBuf>,
    /// Print the core response as JSON.
    #[arg(long)]
    json: bool,
    /// Fail if the core wasm hash was not pinned at build time.
    #[arg(long)]
    require_pinned_core: bool,
}

#[derive(Debug, Args, Clone)]
struct ConsumeArgs {
    #[command(flatten)]
    common: LicenseArgs,
    #[arg(long)]
    module: Option<String>,
    #[arg(long, default_value_t = 1)]
    amount: u32,
}

fn default_core() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("sigil_core.wasm")
}

fn main() {
    match run_cli() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code());
        }
    }
}

fn run_cli() -> Result<i32, AgentError> {
    let cli = Cli::parse();
    match cli.command {
        Command::MachineInfo { out, pretty } => {
            let info = collect_info();
            let text = if pretty {
                serde_json::to_string_pretty(&info)
            } else {
                serde_json::to_string(&info)
            }
            .map_err(|e| AgentError::Io(format!("failed to serialize profile: {e}")))?;
            match out {
                Some(path) => {
                    sigil_agent::store::write_atomic(&path, format!("{text}\n").as_bytes())?;
                    eprintln!("wrote {}", path.display());
                }
                None => println!("{text}"),
            }
            Ok(0)
        }
        Command::CoreHash { core } => {
            let core = core.unwrap_or_else(default_core);
            println!("{}", file_hash(&core)?);
            Ok(0)
        }
        Command::Activate(args) => run_license("status", &args, None, None),
        Command::Check(args) => run_license("status", &args, None, None),
        Command::Status(args) => run_license("status", &args, None, None),
        Command::Consume(args) => run_license(
            "quota",
            &args.common,
            args.module.as_deref(),
            Some(args.amount),
        ),
    }
}

fn run_license(
    op: &str,
    args: &LicenseArgs,
    module: Option<&str>,
    amount: Option<u32>,
) -> Result<i32, AgentError> {
    let core = args.core.clone().unwrap_or_else(default_core);
    let options = RunOptions {
        op,
        license: &args.license,
        core: &core,
        state: args.state.as_deref(),
        anchor: args.anchor.as_deref(),
        secret: args.secret.as_deref(),
        now: None,
        module,
        amount,
        require_pinned_core: args.require_pinned_core,
    };
    let outcome = run(&options)?;
    print_response(&outcome, args.json);
    Ok(outcome.exit_code())
}

fn format_percent(score_bp: u32) -> String {
    format!("{:.2}%", score_bp as f64 / 100.0)
}

fn format_limit(value: Option<u64>) -> String {
    value.map_or_else(|| "unlimited".to_owned(), |v| v.to_string())
}

fn print_response(outcome: &RunOutcome, json: bool) {
    let response = &outcome.response;
    if json {
        match serde_json::to_string(response) {
            Ok(text) => println!("{text}"),
            Err(error) => eprintln!("error: failed to serialize response: {error}"),
        }
        return;
    }

    for warning in &response.warnings {
        eprintln!("warning: {warning}");
    }

    if !response.ok {
        let name = ErrorCode::from_code(response.code)
            .map(ErrorCode::name)
            .unwrap_or("UNKNOWN");
        eprintln!("error {} ({}): {}", response.code, name, response.message);
        if let Some(detail) = &response.detail {
            eprintln!("detail: {detail}");
        }
        return;
    }

    if let Some(license) = &response.license {
        println!("license_id: {}", license.license_id);
        println!("product:    {}", license.product);
        println!("modules:    {}", license.modules.join(","));
        println!(
            "machine:    mode={} score={}",
            mode_name(license.machine_mode),
            format_percent(license.machine_score_bp)
        );
    }
    if let Some(usage) = &response.usage {
        println!(
            "usage:      total={} day={} week={} month={}",
            usage.total, usage.day, usage.week, usage.month
        );
        for (module, value) in &usage.modules {
            println!(
                "  module {module}: total={} day={} week={} month={}",
                value.total, value.day, value.week, value.month
            );
        }
    }
    if let Some(remaining) = &response.remaining {
        let g = &remaining.global;
        println!(
            "remaining:  total={} day={} week={} month={}",
            format_limit(g.total),
            format_limit(g.day),
            format_limit(g.week),
            format_limit(g.month)
        );
        for (module, value) in &remaining.modules {
            println!(
                "  module {module}: total={} day={} week={} month={}",
                format_limit(value.total),
                format_limit(value.day),
                format_limit(value.week),
                format_limit(value.month)
            );
        }
    }
    if response.state_created {
        println!("state:      initialized");
    }
    println!("state file: {}", outcome.paths.state.display());
}

fn mode_name(mode: MachineMode) -> &'static str {
    mode.as_str()
}
