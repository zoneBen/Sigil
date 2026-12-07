use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::license::LICENSE_VERSION;

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MachineMode {
    #[default]
    None,
    Strict,
    Flexible,
}

impl MachineMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Strict => "strict",
            Self::Flexible => "flexible",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Quota {
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub daily: Option<u64>,
    #[serde(default)]
    pub weekly: Option<u64>,
    #[serde(default)]
    pub monthly: Option<u64>,
}

impl Quota {
    pub fn is_unlimited(&self) -> bool {
        self.total.is_none()
            && self.daily.is_none()
            && self.weekly.is_none()
            && self.monthly.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QuotaRules {
    #[serde(default)]
    pub global: Option<Quota>,
    #[serde(default)]
    pub modules: BTreeMap<String, Quota>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MachineComponent {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MachineBinding {
    #[serde(default)]
    pub mode: MachineMode,
    #[serde(default)]
    pub threshold_bp: Option<u32>,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub components: Vec<MachineComponent>,
}

impl MachineBinding {
    pub fn threshold_bp(&self) -> u32 {
        self.threshold_bp.unwrap_or(7_000).min(10_000)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Limits {
    #[serde(default)]
    pub max_resets: Option<u32>,
    #[serde(default)]
    pub max_clock_skew_secs: Option<i64>,
}

impl Limits {
    pub fn max_resets(&self) -> u32 {
        self.max_resets.unwrap_or(3)
    }

    pub fn max_clock_skew_secs(&self) -> i64 {
        self.max_clock_skew_secs.unwrap_or(300).max(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub fmt: u32,
    pub license_id: String,
    pub product: String,
    pub issued_at: i64,
    pub not_before: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub quotas: Option<QuotaRules>,
    #[serde(default)]
    pub machine: Option<MachineBinding>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

impl LicensePayload {
    pub fn machine_mode(&self) -> MachineMode {
        self.machine.as_ref().map(|m| m.mode).unwrap_or_default()
    }

    pub fn limits(&self) -> Limits {
        self.limits.clone().unwrap_or_default()
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.fmt != u32::from(LICENSE_VERSION) {
            return Err(CoreError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported payload fmt {}", self.fmt),
            ));
        }
        if !is_valid_name(&self.license_id) || self.license_id.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "license_id must be 1..=128 chars of [A-Za-z0-9._-]",
            ));
        }
        if self.product.is_empty() || self.product.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "product must be 1..=128 chars",
            ));
        }
        if let Some(expires) = self.expires_at {
            if expires <= self.not_before {
                return Err(CoreError::new(
                    ErrorCode::InvalidFormat,
                    "expires_at must be greater than not_before",
                ));
            }
        }
        if self.not_before < 0 || self.issued_at < 0 {
            return Err(CoreError::new(
                ErrorCode::InvalidFormat,
                "timestamps must be non-negative",
            ));
        }

        let mut seen = BTreeSet::new();
        for module in &self.modules {
            if !is_valid_name(module) {
                return Err(CoreError::new(
                    ErrorCode::InvalidFormat,
                    format!("invalid module name: {module:?}"),
                ));
            }
            if !seen.insert(module.as_str()) {
                return Err(CoreError::new(
                    ErrorCode::InvalidFormat,
                    format!("duplicate module: {module}"),
                ));
            }
        }

        if let Some(quotas) = &self.quotas {
            for module in quotas.modules.keys() {
                if !seen.contains(module.as_str()) {
                    return Err(CoreError::new(
                        ErrorCode::InvalidFormat,
                        format!("quota rule references unlicensed module: {module}"),
                    ));
                }
            }
        }

        if let Some(machine) = &self.machine {
            match machine.mode {
                MachineMode::None => {}
                MachineMode::Strict => {
                    let id = machine.machine_id.as_deref().ok_or_else(|| {
                        CoreError::new(
                            ErrorCode::InvalidFormat,
                            "strict binding requires machine_id",
                        )
                    })?;
                    if !is_hex64(id) {
                        return Err(CoreError::new(
                            ErrorCode::InvalidFormat,
                            "machine_id must be 64 hex chars",
                        ));
                    }
                }
                MachineMode::Flexible => {
                    if machine.threshold_bp.unwrap_or(7_000) > 10_000 {
                        return Err(CoreError::new(
                            ErrorCode::InvalidFormat,
                            "threshold_bp must be <= 10000",
                        ));
                    }
                    if machine.components.is_empty()
                        || machine.components.iter().all(|c| c.weight == 0)
                    {
                        return Err(CoreError::new(
                            ErrorCode::InvalidFormat,
                            "flexible binding requires components with positive weights",
                        ));
                    }
                    for component in &machine.components {
                        if !is_valid_name(&component.kind) {
                            return Err(CoreError::new(
                                ErrorCode::InvalidFormat,
                                "invalid machine component kind",
                            ));
                        }
                        if !is_hex64(&component.value) {
                            return Err(CoreError::new(
                                ErrorCode::InvalidFormat,
                                "machine component value must be 64 hex chars",
                            ));
                        }
                    }
                }
            }
        }

        if let Some(limits) = &self.limits {
            if limits.max_resets.unwrap_or(3) > 1_000 {
                return Err(CoreError::new(
                    ErrorCode::InvalidFormat,
                    "max_resets is unreasonably large",
                ));
            }
            if limits.max_clock_skew_secs.unwrap_or(300) < 0 {
                return Err(CoreError::new(
                    ErrorCode::InvalidFormat,
                    "max_clock_skew_secs must be non-negative",
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> LicensePayload {
        LicensePayload {
            fmt: 1,
            license_id: "LIC-1".into(),
            product: "demo".into(),
            issued_at: 100,
            not_before: 100,
            expires_at: Some(200),
            modules: vec!["core".into()],
            quotas: None,
            machine: None,
            limits: None,
            metadata: None,
        }
    }

    #[test]
    fn accepts_valid_payload() {
        base().validate().unwrap();
    }

    #[test]
    fn rejects_duplicate_modules() {
        let mut p = base();
        p.modules.push("core".into());
        assert_eq!(p.validate().unwrap_err().code, ErrorCode::InvalidFormat);
    }

    #[test]
    fn rejects_quota_for_unlicensed_module() {
        let mut p = base();
        let mut rules = QuotaRules::default();
        rules.modules.insert("other".into(), Quota::default());
        p.quotas = Some(rules);
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_strict_without_machine_id() {
        let mut p = base();
        p.machine = Some(MachineBinding {
            mode: MachineMode::Strict,
            ..Default::default()
        });
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_empty_flexible_components() {
        let mut p = base();
        p.machine = Some(MachineBinding {
            mode: MachineMode::Flexible,
            components: vec![],
            ..Default::default()
        });
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_bad_component_value() {
        let mut p = base();
        p.machine = Some(MachineBinding {
            mode: MachineMode::Flexible,
            components: vec![MachineComponent {
                kind: "cpu".into(),
                value: "xyz".into(),
                weight: 100,
            }],
            ..Default::default()
        });
        assert!(p.validate().is_err());
    }
}
