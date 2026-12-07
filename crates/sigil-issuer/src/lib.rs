use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sigil_crypto::{
    generate_keypair, key_id, public_from_secret, sign_message, sm3_hex, verify_message,
    CryptoError,
};
use sigil_format::{
    CoreError, CoreResult, ErrorCode, LicenseFile, LicensePayload, Limits, MachineBinding,
    MachineComponent, MachineMode, MachineProfile, QuotaRules,
};
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub secret: [u8; 32],
    pub public: Vec<u8>,
    pub key_id: [u8; 8],
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl KeyPair {
    pub fn secret_hex(&self) -> String {
        hex::encode(self.secret)
    }

    pub fn public_hex(&self) -> String {
        hex::encode(&self.public)
    }

    pub fn key_id_hex(&self) -> String {
        hex::encode(self.key_id)
    }
}

pub fn generate() -> Result<KeyPair, CryptoError> {
    let (secret, public) = generate_keypair()?;
    Ok(KeyPair {
        secret,
        key_id: key_id(&public),
        public,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueConfig {
    #[serde(default = "default_fmt")]
    pub fmt: u32,
    pub license_id: String,
    pub product: String,
    #[serde(default)]
    pub issued_at: Option<i64>,
    #[serde(default)]
    pub not_before: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub quotas: Option<QuotaRules>,
    #[serde(default)]
    pub machine: Option<IssuerMachine>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

fn default_fmt() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerMachine {
    pub mode: MachineMode,
    #[serde(default)]
    pub threshold_bp: Option<u32>,
    #[serde(default)]
    pub weights: BTreeMap<String, u32>,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn default_weight(kind: &str) -> u32 {
    match kind.to_ascii_lowercase().as_str() {
        "machine_id" => 100,
        "cpu" => 100,
        "mac" => 30,
        "disk" => 30,
        _ => 10,
    }
}

fn build_binding(
    config: &IssueConfig,
    profile: Option<&MachineProfile>,
) -> CoreResult<Option<MachineBinding>> {
    let Some(machine) = &config.machine else {
        return Ok(None);
    };
    match machine.mode {
        MachineMode::None => Ok(None),
        MachineMode::Strict => {
            let profile = profile.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::InvalidRequest,
                    "strict binding requires --profile",
                )
            })?;
            if profile.machine_id.len() != 64
                || !profile.machine_id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(CoreError::new(
                    ErrorCode::InvalidRequest,
                    "profile.machine_id must be 64 hex chars",
                ));
            }
            Ok(Some(MachineBinding {
                mode: MachineMode::Strict,
                threshold_bp: None,
                machine_id: Some(profile.machine_id.to_ascii_lowercase()),
                components: Vec::new(),
            }))
        }
        MachineMode::Flexible => {
            let profile = profile.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::InvalidRequest,
                    "flexible binding requires --profile",
                )
            })?;
            if profile.components.is_empty() {
                return Err(CoreError::new(
                    ErrorCode::InvalidRequest,
                    "profile has no components",
                ));
            }
            let components = profile
                .components
                .iter()
                .filter(|c| !c.value.is_empty())
                .map(|c| {
                    let kind = c.kind.to_ascii_lowercase();
                    let weight = machine
                        .weights
                        .get(&kind)
                        .copied()
                        .unwrap_or_else(|| default_weight(&kind));
                    MachineComponent {
                        kind,
                        value: c.value.to_ascii_lowercase(),
                        weight,
                    }
                })
                .collect();
            Ok(Some(MachineBinding {
                mode: MachineMode::Flexible,
                threshold_bp: Some(machine.threshold_bp.unwrap_or(7_000).min(10_000)),
                machine_id: None,
                components,
            }))
        }
    }
}

pub fn build_payload(
    config: &IssueConfig,
    profile: Option<&MachineProfile>,
    now: i64,
) -> CoreResult<LicensePayload> {
    let issued_at = config.issued_at.unwrap_or(now);
    let not_before = config.not_before.unwrap_or(issued_at);
    let payload = LicensePayload {
        fmt: config.fmt,
        license_id: config.license_id.clone(),
        product: config.product.clone(),
        issued_at,
        not_before,
        expires_at: config.expires_at,
        modules: config.modules.clone(),
        quotas: config.quotas.clone(),
        machine: build_binding(config, profile)?,
        limits: config.limits.clone(),
        metadata: config.metadata.clone(),
    };
    payload.validate()?;
    Ok(payload)
}

pub fn issue_with_key(
    config: &IssueConfig,
    secret: &[u8],
    profile: Option<&MachineProfile>,
    now: i64,
) -> CoreResult<Vec<u8>> {
    let payload = build_payload(config, profile, now)?;
    let payload_bytes = serde_json::to_vec(&payload).map_err(CoreError::from)?;
    let signature = sign_message(secret, &payload_bytes)
        .map_err(|e| CoreError::new(ErrorCode::CoreInternal, format!("signing failed: {e}")))?;
    let public = public_from_secret(secret)
        .map_err(|e| CoreError::new(ErrorCode::CoreInternal, format!("bad private key: {e}")))?;
    let id = key_id(&public);
    Ok(LicenseFile::new(payload_bytes, signature, id)?.to_bytes())
}

pub fn parse_license(bytes: &[u8]) -> CoreResult<(LicenseFile, LicensePayload)> {
    let file = LicenseFile::parse(bytes)?;
    let payload: LicensePayload = serde_json::from_slice(&file.payload)?;
    payload.validate()?;
    Ok((file, payload))
}

pub fn verify_license(bytes: &[u8], public_hex: &str) -> CoreResult<bool> {
    let file = LicenseFile::parse(bytes)?;
    let public = hex::decode(public_hex.trim())
        .map_err(|e| CoreError::new(ErrorCode::InvalidRequest, format!("bad public key: {e}")))?;
    verify_message(&public, &file.payload, &file.signature)
        .map_err(|e| CoreError::new(ErrorCode::BadSignature, e.to_string()))
}

pub fn read_secret(path: &Path) -> anyhow::Result<[u8; 32]> {
    let text = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim())
        .map_err(|e| anyhow::anyhow!("invalid hex in {}: {e}", path.display()))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key must be exactly 32 bytes"))
}

pub fn read_pub(path: &Path) -> anyhow::Result<String> {
    let text = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
    Ok(text.trim().to_owned())
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("failed to parse {}: {e}", path.display()))
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent)?;
    }
    let suffix = format!(
        ".tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(&suffix);
    let tmp = std::path::PathBuf::from(tmp);

    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(first) = fs::rename(&tmp, path) {
        // Windows cannot always replace an existing file with rename.
        if path.exists() {
            fs::remove_file(path)?;
            fs::rename(&tmp, path)?;
        } else {
            let _ = fs::remove_file(&tmp);
            return Err(first.into());
        }
    }
    Ok(())
}

pub fn write_secret_file(path: &Path, key: &KeyPair, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        anyhow::bail!("{} already exists (use --force)", path.display());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(format!("{}\n", key.secret_hex()).as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn hash_file(path: &Path) -> anyhow::Result<String> {
    let bytes =
        fs::read(path).map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
    Ok(sm3_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_format::ProfileComponent;

    fn test_key() -> KeyPair {
        let secret: [u8; 32] =
            hex::decode("3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8")
                .unwrap()
                .try_into()
                .unwrap();
        let public = public_from_secret(&secret).unwrap();
        KeyPair {
            key_id: key_id(&public),
            public,
            secret,
        }
    }

    fn config() -> IssueConfig {
        IssueConfig {
            fmt: 1,
            license_id: "LIC-TEST".into(),
            product: "demo".into(),
            issued_at: Some(1_000),
            not_before: Some(1_000),
            expires_at: Some(2_000),
            modules: vec!["core".into(), "ai".into()],
            quotas: None,
            machine: None,
            limits: None,
            metadata: None,
        }
    }

    fn profile() -> MachineProfile {
        MachineProfile {
            machine_id: "a".repeat(64),
            os: "linux".into(),
            arch: "x86_64".into(),
            collected_at: Some(1_000),
            components: vec![
                ProfileComponent {
                    kind: "machine_id".into(),
                    value: "a".repeat(64),
                },
                ProfileComponent {
                    kind: "cpu".into(),
                    value: "b".repeat(64),
                },
            ],
        }
    }

    #[test]
    fn issues_and_verifies() {
        let key = test_key();
        let bytes = issue_with_key(&config(), &key.secret, None, 1_000).unwrap();
        let (file, payload) = parse_license(&bytes).unwrap();
        assert_eq!(payload.license_id, "LIC-TEST");
        assert!(verify_message(&key.public, &file.payload, &file.signature).unwrap());
        assert!(verify_license(&bytes, &key.public_hex()).unwrap());
    }

    #[test]
    fn flexible_binding_uses_weights() {
        let key = test_key();
        let mut cfg = config();
        cfg.machine = Some(IssuerMachine {
            mode: MachineMode::Flexible,
            threshold_bp: Some(5_000),
            weights: BTreeMap::from([("cpu".to_string(), 100)]),
        });
        let bytes = issue_with_key(&cfg, &key.secret, Some(&profile()), 1_000).unwrap();
        let (_, payload) = parse_license(&bytes).unwrap();
        let machine = payload.machine.unwrap();
        assert_eq!(machine.mode, MachineMode::Flexible);
        assert_eq!(machine.threshold_bp, Some(5_000));
        assert_eq!(machine.components.len(), 2);
        let cpu = machine.components.iter().find(|c| c.kind == "cpu").unwrap();
        assert_eq!(cpu.weight, 100);
        let machine_id = machine
            .components
            .iter()
            .find(|c| c.kind == "machine_id")
            .unwrap();
        assert_eq!(machine_id.weight, 100);
    }

    #[test]
    fn strict_binding_requires_profile() {
        let key = test_key();
        let mut cfg = config();
        cfg.machine = Some(IssuerMachine {
            mode: MachineMode::Strict,
            threshold_bp: None,
            weights: BTreeMap::new(),
        });
        assert!(issue_with_key(&cfg, &key.secret, None, 1_000).is_err());
    }
}
