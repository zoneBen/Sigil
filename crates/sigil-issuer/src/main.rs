use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sigil_format::MachineProfile;
use sigil_issuer::{
    generate, hash_file, issue_with_key, now_unix, parse_license, read_json, read_pub, read_secret,
    verify_license, write_atomic, write_secret_file, IssueConfig,
};
use zeroize::Zeroize;

#[derive(Debug, Parser)]
#[command(
    name = "sigil-issuer",
    version,
    about = "Sigil license issuer (SM2/SM3)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate an SM2 issuer key pair.
    Keygen {
        #[arg(long, default_value = "keys")]
        out_dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Sign a license configuration into a .sigil file.
    Issue {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
        /// Override the issuance timestamp (Unix seconds), for tests.
        #[arg(long, hide = true)]
        now: Option<i64>,
    },
    /// Parse a .sigil file and optionally verify its signature.
    Inspect {
        #[arg(long)]
        license: PathBuf,
        /// Public key file used to verify the signature.
        #[arg(long = "pub")]
        public_key: Option<PathBuf>,
    },
    /// Print the SM3 digest of a file.
    Hash {
        #[arg(long)]
        file: PathBuf,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out_dir, force } => keygen(&out_dir, force),
        Command::Issue {
            key,
            config,
            profile,
            out,
            force,
            now,
        } => issue(&key, &config, profile.as_deref(), &out, force, now),
        Command::Inspect {
            license,
            public_key,
        } => inspect(&license, public_key.as_deref()),
        Command::Hash { file } => {
            println!("{}", hash_file(&file)?);
            Ok(())
        }
    }
}

fn keygen(out_dir: &std::path::Path, force: bool) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;

    let secret_path = out_dir.join("issuer.key");
    let public_path = out_dir.join("issuer.pub");
    let key_id_path = out_dir.join("issuer.keyid");
    for path in [&secret_path, &public_path, &key_id_path] {
        if path.exists() && !force {
            anyhow::bail!("{} already exists (use --force)", path.display());
        }
    }

    let key = generate().map_err(|e| anyhow::anyhow!("key generation failed: {e}"))?;
    write_secret_file(&secret_path, &key, true)?;
    write_atomic(&public_path, format!("{}\n", key.public_hex()).as_bytes())?;
    write_atomic(&key_id_path, format!("{}\n", key.key_id_hex()).as_bytes())?;

    println!("private key: {}", secret_path.display());
    println!("public key:  {}", public_path.display());
    println!("key id:      {}", key.key_id_hex());
    Ok(())
}

fn issue(
    key_path: &std::path::Path,
    config_path: &std::path::Path,
    profile_path: Option<&std::path::Path>,
    out: &std::path::Path,
    force: bool,
    now: Option<i64>,
) -> Result<()> {
    if out.exists() && !force {
        anyhow::bail!("{} already exists (use --force)", out.display());
    }
    let mut secret = read_secret(key_path)?;
    let config: IssueConfig = read_json(config_path)?;
    let profile: Option<MachineProfile> = match profile_path {
        Some(path) => Some(read_json(path)?),
        None => None,
    };
    let now = now.unwrap_or_else(now_unix);
    let issued = issue_with_key(&config, &secret, profile.as_ref(), now);
    secret.zeroize();
    let bytes = issued.map_err(|e| anyhow::anyhow!("issuance failed: {e}"))?;
    write_atomic(out, &bytes)?;

    let (file, payload) = parse_license(&bytes)
        .map_err(|e| anyhow::anyhow!("issued license failed to parse: {e}"))?;
    println!("license_id: {}", payload.license_id);
    println!("product:    {}", payload.product);
    println!("modules:    {}", payload.modules.join(","));
    println!("key_id:     {}", hex::encode(file.key_id));
    println!("size:       {} bytes", bytes.len());
    println!("output:     {}", out.display());
    Ok(())
}

fn inspect(path: &std::path::Path, public_key: Option<&std::path::Path>) -> Result<()> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let (file, payload) =
        parse_license(&bytes).map_err(|e| anyhow::anyhow!("failed to parse license: {e}"))?;

    let mut report = serde_json::json!({
        "size": bytes.len(),
        "flags": file.flags,
        "signature": hex::encode(file.signature),
        "key_id": hex::encode(file.key_id),
        "payload": payload,
    });

    if let Some(public_path) = public_key {
        let public = read_pub(public_path)?;
        let valid = verify_license(&bytes, &public)
            .map_err(|e| anyhow::anyhow!("verification failed: {e}"))?;
        report["signature_valid"] = serde_json::Value::Bool(valid);
    }

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
