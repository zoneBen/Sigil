use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sigil_format::{LicenseFile, LicensePayload};

use crate::error::AgentError;

#[derive(Debug, Clone)]
pub struct Paths {
    pub state: PathBuf,
    pub anchor: PathBuf,
    pub lock: PathBuf,
    pub secret: PathBuf,
}

fn config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata);
        }
        if let Some(home) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(home).join("AppData").join("Roaming");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config");
        }
    }
    PathBuf::from(".")
}

fn anchor_dir() -> PathBuf {
    config_dir().join("Sigil")
}

impl Paths {
    pub fn resolve(
        license: &Path,
        state: Option<&Path>,
        anchor: Option<&Path>,
        secret: Option<&Path>,
        license_id: &str,
    ) -> Self {
        let state = state.map(Path::to_path_buf).unwrap_or_else(|| {
            license
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join("sigil.state")
        });
        let anchor_dir = anchor_dir();
        let anchor = anchor.map(Path::to_path_buf).unwrap_or_else(|| {
            let digest = crate::hardware::sm3_hex(license_id.as_bytes());
            anchor_dir.join(format!("{digest}.anchor"))
        });
        let secret = secret
            .map(Path::to_path_buf)
            .unwrap_or_else(|| anchor_dir.join("device.secret"));
        let mut lock_os = state.clone().into_os_string();
        lock_os.push(".lock");
        let lock = PathBuf::from(lock_os);
        Self {
            state,
            anchor,
            lock,
            secret,
        }
    }
}

fn decode_secret(bytes: &[u8], path: &Path) -> Result<[u8; 32], AgentError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| AgentError::Io(format!("{} is not UTF-8: {e}", path.display())))?
        .trim();
    let decoded = hex::decode(text)
        .map_err(|e| AgentError::Io(format!("{} is not hex: {e}", path.display())))?;
    decoded.try_into().map_err(|_| {
        AgentError::Io(format!(
            "{} must contain exactly 32 bytes (64 hex chars); remove it to regenerate (existing state will become unreadable)",
            path.display()
        ))
    })
}

/// Load the per-device secret, generating it on first use.
///
/// The secret is stored outside the license and state files. It prevents an
/// attacker who only knows the license and public machine information from
/// deriving the state keys. It is not hardware-backed; a same-user attacker
/// can still read it.
pub fn ensure_device_secret(path: &Path) -> Result<[u8; 32], AgentError> {
    match fs::read(path) {
        Ok(bytes) => return decode_secret(&bytes, path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(AgentError::Io(format!(
                "failed to read {}: {error}",
                path.display()
            )))
        }
    }

    // Serialize first-time creation so two processes cannot generate
    // different secrets for the same path.
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    let lock = lock_exclusive(&lock_path)?;
    let result = create_device_secret(path);
    unlock(&lock);
    result
}

fn create_device_secret(path: &Path) -> Result<[u8; 32], AgentError> {
    // Another process may have created it while we waited for the lock.
    match fs::read(path) {
        Ok(bytes) => return decode_secret(&bytes, path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(AgentError::Io(format!(
                "failed to read {}: {error}",
                path.display()
            )))
        }
    }

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| AgentError::Io(format!("failed to create {}: {e}", parent.display())))?;
    }

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)
        .map_err(|e| AgentError::Io(format!("failed to generate device secret: {e}")))?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(format!("{}\n", hex::encode(secret)).as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|e| AgentError::Io(format!("failed to write {}: {e}", path.display())))?;
            Ok(secret)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another process won the race; read the secret it created.
            let bytes = fs::read(path)
                .map_err(|e| AgentError::Io(format!("failed to read {}: {e}", path.display())))?;
            decode_secret(&bytes, path)
        }
        Err(error) => Err(AgentError::Io(format!(
            "failed to create {}: {error}",
            path.display()
        ))),
    }
}

pub fn license_id_from_bytes(bytes: &[u8]) -> Option<String> {
    let file = LicenseFile::parse(bytes).ok()?;
    let payload: LicensePayload = serde_json::from_slice(&file.payload).ok()?;
    Some(payload.license_id)
}

fn backup_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(".bak");
    PathBuf::from(value)
}

/// Restore a file that was moved aside before a failed atomic replace.
///
/// Called while holding the state lock, before reading state/anchor.
pub fn recover_backup(path: &Path) -> Result<(), AgentError> {
    let backup = backup_path(path);
    if !backup.exists() {
        return Ok(());
    }
    if path.exists() {
        // A successful write left a stale backup behind.
        let _ = fs::remove_file(&backup);
        return Ok(());
    }
    fs::rename(&backup, path).map_err(|e| {
        AgentError::Io(format!(
            "failed to restore backup {} -> {}: {e}",
            backup.display(),
            path.display()
        ))
    })
}

fn temp_path(path: &Path) -> PathBuf {
    let suffix = format!(
        ".tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    PathBuf::from(value)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AgentError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| AgentError::Io(format!("failed to create {}: {e}", parent.display())))?;
    }
    let tmp = temp_path(path);
    {
        let mut file = File::create(&tmp)
            .map_err(|e| AgentError::Io(format!("failed to create {}: {e}", tmp.display())))?;
        file.write_all(bytes)
            .map_err(|e| AgentError::Io(format!("failed to write {}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| AgentError::Io(format!("failed to fsync {}: {e}", tmp.display())))?;
    }

    if let Err(first) = fs::rename(&tmp, path) {
        // Windows cannot always replace an existing file with rename. Move the
        // old file aside instead of deleting it, so a failed second rename can
        // restore the only good state.
        if !path.exists() {
            let _ = fs::remove_file(&tmp);
            return Err(AgentError::Io(format!(
                "failed to rename into {}: {first}",
                path.display()
            )));
        }
        let backup = backup_path(path);
        if backup.exists() {
            let _ = fs::remove_file(&backup);
        }
        fs::rename(path, &backup).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            AgentError::Io(format!(
                "failed to move {} aside after rename error {first}: {e}",
                path.display()
            ))
        })?;
        match fs::rename(&tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&backup);
            }
            Err(second) => {
                let _ = fs::rename(&backup, path);
                let _ = fs::remove_file(&tmp);
                return Err(AgentError::Io(format!(
                    "failed to install {} after rename error {first}: {second}",
                    path.display()
                )));
            }
        }
    }

    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn read_optional_hex(path: &Path) -> Result<Option<String>, AgentError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(hex::encode(bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(AgentError::Io(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    }
}

pub fn write_hex_atomic(path: &Path, value: &str) -> Result<(), AgentError> {
    let bytes = hex::decode(value).map_err(|e| {
        AgentError::Integrity(format!(
            "core returned invalid hex for {}: {e}",
            path.display()
        ))
    })?;
    write_atomic(path, &bytes)
}

pub fn lock_exclusive(path: &Path) -> Result<File, AgentError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| AgentError::Io(format!("failed to create {}: {e}", parent.display())))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| AgentError::Io(format!("failed to open lock {}: {e}", path.display())))?;
    fs2::FileExt::lock_exclusive(&file)
        .map_err(|e| AgentError::Io(format!("failed to lock {}: {e}", path.display())))?;
    Ok(file)
}

pub fn unlock(file: &File) {
    let _ = fs2::FileExt::unlock(file);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sigil-store-{name}-{}-{}-{unique}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_default_paths() {
        let license = Path::new("/tmp/demo/license.sigil");
        let paths = Paths::resolve(license, None, None, None, "LIC-1");
        assert!(paths.state.ends_with("sigil.state"));
        assert_eq!(paths.state.parent(), Some(Path::new("/tmp/demo")));
        assert!(paths.lock.to_string_lossy().ends_with("sigil.state.lock"));
        assert!(paths.anchor.to_string_lossy().ends_with(".anchor"));
    }

    #[test]
    fn atomic_roundtrip() {
        let dir = temp_dir("atomic");
        let path = dir.join("state.bin");
        write_atomic(&path, b"hello").unwrap();
        write_atomic(&path, b"world").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"world");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn recovers_backup_when_primary_is_missing() {
        let dir = temp_dir("recover");
        let path = dir.join("sigil.state");
        let backup = backup_path(&path);
        fs::write(&backup, b"old-state").unwrap();
        recover_backup(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"old-state");
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn removes_stale_backup_when_primary_exists() {
        let dir = temp_dir("stale");
        let path = dir.join("sigil.state");
        let backup = backup_path(&path);
        fs::write(&path, b"new-state").unwrap();
        fs::write(&backup, b"old-state").unwrap();
        recover_backup(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new-state");
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn optional_read_missing_is_none() {
        let dir = temp_dir("missing");
        let path = dir.join("none.bin");
        assert_eq!(read_optional_hex(&path).unwrap(), None);
        write_atomic(&path, b"\x01\x02").unwrap();
        assert_eq!(read_optional_hex(&path).unwrap(), Some("0102".into()));
        let _ = fs::remove_dir_all(dir);
    }
}
