use serde_json::json;
use sigil_format::{CoreError, CoreResult, ErrorCode, LicensePayload, MachineMode, MachineProfile};

#[derive(Debug, Clone)]
pub struct MachineCheck {
    pub score_bp: u32,
    pub warnings: Vec<String>,
}

fn mismatch(detail: serde_json::Value) -> CoreError {
    CoreError::new(ErrorCode::MachineMismatch, "machine binding does not match").with_detail(detail)
}

pub fn evaluate(payload: &LicensePayload, profile: &MachineProfile) -> CoreResult<MachineCheck> {
    let Some(binding) = &payload.machine else {
        return Ok(MachineCheck {
            score_bp: 10_000,
            warnings: vec!["machine_binding_none".to_owned()],
        });
    };

    match binding.mode {
        MachineMode::None => Ok(MachineCheck {
            score_bp: 10_000,
            warnings: vec!["machine_binding_none".to_owned()],
        }),
        MachineMode::Strict => {
            let expected = binding
                .machine_id
                .as_deref()
                .ok_or_else(|| mismatch(json!({"reason": "license has no machine_id"})))?;
            if expected.eq_ignore_ascii_case(&profile.machine_id) {
                Ok(MachineCheck {
                    score_bp: 10_000,
                    warnings: Vec::new(),
                })
            } else {
                Err(mismatch(json!({
                    "mode": "strict",
                    "score_bp": 0,
                    "expected_machine_id": expected,
                    "actual_machine_id": profile.machine_id.to_ascii_lowercase(),
                })))
            }
        }
        MachineMode::Flexible => {
            let current = profile.normalized_components();
            let total_weight: u64 = binding.components.iter().map(|c| c.weight as u64).sum();
            let matched_weight: u64 = binding
                .components
                .iter()
                .filter(|c| {
                    current.contains(&(c.kind.to_ascii_lowercase(), c.value.to_ascii_lowercase()))
                })
                .map(|c| c.weight as u64)
                .sum();

            if total_weight == 0 {
                return Err(mismatch(json!({
                    "mode": "flexible",
                    "reason": "license has no weighted components",
                })));
            }
            let score_bp = ((matched_weight as u128 * 10_000) / total_weight as u128) as u32;
            let threshold = binding.threshold_bp();

            if score_bp >= threshold {
                Ok(MachineCheck {
                    score_bp,
                    warnings: Vec::new(),
                })
            } else {
                Err(mismatch(json!({
                    "mode": "flexible",
                    "score_bp": score_bp,
                    "threshold_bp": threshold,
                    "matched_weight": matched_weight,
                    "total_weight": total_weight,
                })))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_format::{MachineBinding, MachineComponent, ProfileComponent};

    fn payload(binding: MachineBinding) -> LicensePayload {
        LicensePayload {
            fmt: 1,
            license_id: "LIC".into(),
            product: "p".into(),
            issued_at: 0,
            not_before: 0,
            expires_at: None,
            modules: vec![],
            quotas: None,
            machine: Some(binding),
            limits: None,
            metadata: None,
        }
    }

    fn profile(components: &[(&str, &str)]) -> MachineProfile {
        MachineProfile {
            machine_id: "a".repeat(64),
            os: "linux".into(),
            arch: "x86_64".into(),
            collected_at: None,
            components: components
                .iter()
                .map(|(k, v)| ProfileComponent {
                    kind: (*k).into(),
                    value: (*v).into(),
                })
                .collect(),
        }
    }

    fn component(kind: &str, value: &str, weight: u32) -> MachineComponent {
        MachineComponent {
            kind: kind.into(),
            value: value.into(),
            weight,
        }
    }

    #[test]
    fn strict_accepts_equal_id() {
        let p = payload(MachineBinding {
            mode: MachineMode::Strict,
            machine_id: Some("A".repeat(64)),
            ..Default::default()
        });
        let check = evaluate(&p, &profile(&[])).unwrap();
        assert_eq!(check.score_bp, 10_000);
    }

    #[test]
    fn strict_rejects_different_id() {
        let p = payload(MachineBinding {
            mode: MachineMode::Strict,
            machine_id: Some("b".repeat(64)),
            ..Default::default()
        });
        assert_eq!(
            evaluate(&p, &profile(&[])).unwrap_err().code,
            ErrorCode::MachineMismatch
        );
    }

    #[test]
    fn flexible_score_uses_weights() {
        let p = payload(MachineBinding {
            mode: MachineMode::Flexible,
            threshold_bp: Some(7_000),
            components: vec![
                component("machine_id", &"a".repeat(64), 100),
                component("cpu", &"b".repeat(64), 100),
                component("mac", &"c".repeat(64), 30),
                component("disk", &"d".repeat(64), 30),
            ],
            ..Default::default()
        });
        let profile = profile(&[
            ("machine_id", &"a".repeat(64)),
            ("cpu", &"b".repeat(64)),
            ("mac", &"c".repeat(64)),
        ]);
        let check = evaluate(&p, &profile).unwrap();
        // 230 / 260 = 8846 bp
        assert_eq!(check.score_bp, 8_846);
    }

    #[test]
    fn flexible_rejects_below_threshold() {
        let p = payload(MachineBinding {
            mode: MachineMode::Flexible,
            threshold_bp: Some(7_000),
            components: vec![
                component("machine_id", &"a".repeat(64), 100),
                component("cpu", &"b".repeat(64), 100),
            ],
            ..Default::default()
        });
        let profile = profile(&[("cpu", &"b".repeat(64))]);
        assert_eq!(
            evaluate(&p, &profile).unwrap_err().code,
            ErrorCode::MachineMismatch
        );
    }

    #[test]
    fn extra_profile_components_do_not_help() {
        let p = payload(MachineBinding {
            mode: MachineMode::Flexible,
            threshold_bp: Some(5_000),
            components: vec![component("cpu", &"b".repeat(64), 100)],
            ..Default::default()
        });
        let profile = profile(&[("mac", &"c".repeat(64)), ("disk", &"d".repeat(64))]);
        assert!(evaluate(&p, &profile).is_err());
    }
}
