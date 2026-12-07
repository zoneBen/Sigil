#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sigil_format::{MachineProfile, ProfileComponent};
use sm3::{Digest, Sm3};
use sysinfo::{Disks, System};

pub(crate) fn sm3_hex(data: &[u8]) -> String {
    let mut hasher = Sm3::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut text = String::with_capacity(64);
    for byte in out {
        use std::fmt::Write;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn os_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    }
}

pub fn arch_name() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "arm") {
        "armv7"
    } else {
        "other"
    }
}

fn normalize(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn component_hash(kind: &str, raw: &str) -> String {
    let input = format!("sigil-comp-v1\0{kind}\0{raw}");
    sm3_hex(input.as_bytes())
}

fn machine_id(os: &str, arch: &str, guid: &str, cores: usize) -> String {
    let input = format!("sigil-machine-v1\0{os}\0{guid}\0{arch}\0{cores}");
    sm3_hex(input.as_bytes())
}

#[cfg(target_os = "windows")]
fn machine_guid() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Cryptography",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()?;
    key.get_value::<String, _>("MachineGuid").ok()
}

#[cfg(target_os = "linux")]
fn machine_guid() -> Option<String> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(text) = std::fs::read_to_string(Path::new(path)) {
            let text = text.trim().to_owned();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn machine_guid() -> Option<String> {
    let output = Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if line.contains("IOPlatformUUID") {
            if let Some(value) = line.split('=').nth(1) {
                let value = value.trim().trim_matches('"').trim().to_owned();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn machine_guid() -> Option<String> {
    None
}

fn primary_mac() -> Option<String> {
    mac_address::get_mac_address()
        .ok()
        .flatten()
        .map(|mac| mac.to_string().to_lowercase())
}

fn primary_disk() -> Option<String> {
    let disks = Disks::new_with_refreshed_list().ok()?;
    let mut candidates: Vec<_> = disks.iter().filter(|disk| !disk.is_removable()).collect();
    candidates.sort_by_key(|disk| disk.mount_point().to_path_buf());
    candidates.first().map(|disk| {
        format!(
            "{}|{}",
            disk.name().to_string_lossy().to_lowercase(),
            disk.total_space()
        )
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RawHint {
    pub cpu_brand: String,
    pub physical_cores: usize,
    pub machine_guid_present: bool,
    pub mac_present: bool,
    pub disk_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachineInfo {
    #[serde(flatten)]
    pub profile: MachineProfile,
    pub raw_hint: RawHint,
}

pub fn collect_info() -> MachineInfo {
    let os = os_name();
    let arch = arch_name();
    let system = System::new_all().ok();
    let cpu_brand = system
        .as_ref()
        .and_then(|system| system.cpus().first())
        .map(|cpu| normalize(cpu.brand()))
        .unwrap_or_default();
    let cores = System::physical_core_count().unwrap_or(0).max(1);
    let guid = machine_guid();
    let guid_raw = guid.clone().unwrap_or_else(|| {
        // Deterministic fallback for containers or stripped-down systems.
        format!("fallback|{os}|{arch}|{cpu_brand}|{cores}")
    });
    let mac = primary_mac();
    let disk = primary_disk();

    let machine_id = machine_id(os, arch, &guid_raw, cores);
    let mut components = vec![ProfileComponent {
        kind: "machine_id".into(),
        value: machine_id.clone(),
    }];
    if !cpu_brand.is_empty() {
        let raw = format!("{cpu_brand}|{cores}|{arch}");
        components.push(ProfileComponent {
            kind: "cpu".into(),
            value: component_hash("cpu", &raw),
        });
    }
    if let Some(mac) = &mac {
        components.push(ProfileComponent {
            kind: "mac".into(),
            value: component_hash("mac", mac),
        });
    }
    if let Some(disk) = &disk {
        components.push(ProfileComponent {
            kind: "disk".into(),
            value: component_hash("disk", disk),
        });
    }

    MachineInfo {
        profile: MachineProfile {
            machine_id,
            os: os.into(),
            arch: arch.into(),
            collected_at: Some(now_unix()),
            components,
        },
        raw_hint: RawHint {
            cpu_brand,
            physical_cores: cores,
            machine_guid_present: guid.is_some(),
            mac_present: mac.is_some(),
            disk_present: disk.is_some(),
        },
    }
}

pub fn collect_profile() -> MachineProfile {
    collect_info().profile
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_a_stable_machine_id() {
        let info = collect_info();
        assert_eq!(info.profile.machine_id.len(), 64);
        assert!(info
            .profile
            .machine_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit()));
        assert!(info
            .profile
            .components
            .iter()
            .any(|c| c.kind == "machine_id"));
    }

    #[test]
    fn components_are_hashed() {
        let info = collect_info();
        for component in &info.profile.components {
            assert_eq!(component.value.len(), 64);
            assert!(component.value.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }
}
