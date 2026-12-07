use serde_json::json;
use sigil_format::{
    CoreError, CoreResult, ErrorCode, LicensePayload, ModuleRemaining, Quota, Remaining, State,
    WindowRemaining,
};

pub const MAX_AMOUNT: u64 = 1_000_000;

pub fn validate_amount(amount: u64) -> CoreResult<()> {
    if amount == 0 || amount > MAX_AMOUNT {
        return Err(CoreError::new(
            ErrorCode::InvalidRequest,
            format!("amount must be in 1..={MAX_AMOUNT}"),
        ));
    }
    Ok(())
}

fn check_window(
    limit: Option<u64>,
    used: u64,
    amount: u64,
    scope: &'static str,
    module: Option<&str>,
    window: &'static str,
) -> CoreResult<()> {
    let Some(limit) = limit else {
        return Ok(());
    };
    // Treat u64 overflow as "exceeds the limit" rather than saturating.
    if used.checked_add(amount).is_none_or(|next| next > limit) {
        return Err(
            CoreError::new(ErrorCode::QuotaExceeded, "quota exceeded").with_detail(json!({
                "scope": scope,
                "module": module,
                "window": window,
                "limit": limit,
                "used": used,
                "requested": amount,
            })),
        );
    }
    Ok(())
}

fn check_rule(
    rule: Option<&Quota>,
    used: [u64; 4],
    amount: u64,
    scope: &'static str,
    module: Option<&str>,
) -> CoreResult<()> {
    let Some(rule) = rule else {
        return Ok(());
    };
    let [total, day, week, month] = used;
    check_window(rule.total, total, amount, scope, module, "total")?;
    check_window(rule.daily, day, amount, scope, module, "day")?;
    check_window(rule.weekly, week, amount, scope, module, "week")?;
    check_window(rule.monthly, month, amount, scope, module, "month")?;
    Ok(())
}

pub fn check_limits(
    payload: &LicensePayload,
    state: &State,
    module: Option<&str>,
    amount: u64,
) -> CoreResult<()> {
    validate_amount(amount)?;

    if let Some(rules) = &payload.quotas {
        check_rule(
            rules.global.as_ref(),
            [
                state.usage.total,
                state.usage.day,
                state.usage.week,
                state.usage.month,
            ],
            amount,
            "global",
            None,
        )?;

        if let Some(module) = module {
            let used = state.module_usage(module);
            check_rule(
                rules.modules.get(module),
                [used.total, used.day, used.week, used.month],
                amount,
                "module",
                Some(module),
            )?;
        }
    }
    Ok(())
}

fn remaining_for(
    q: Option<&Quota>,
    total: u64,
    day: u64,
    week: u64,
    month: u64,
) -> WindowRemaining {
    let Some(q) = q else {
        return WindowRemaining::default();
    };
    WindowRemaining {
        total: q.total.map(|limit| limit.saturating_sub(total)),
        day: q.daily.map(|limit| limit.saturating_sub(day)),
        week: q.weekly.map(|limit| limit.saturating_sub(week)),
        month: q.monthly.map(|limit| limit.saturating_sub(month)),
    }
}

pub fn remaining(payload: &LicensePayload, state: &State, module: Option<&str>) -> Remaining {
    let Some(rules) = &payload.quotas else {
        return Remaining::default();
    };
    let global = remaining_for(
        rules.global.as_ref(),
        state.usage.total,
        state.usage.day,
        state.usage.week,
        state.usage.month,
    );
    let mut modules = std::collections::BTreeMap::new();
    if let Some(module) = module {
        let used = state.module_usage(module);
        let entry: ModuleRemaining = remaining_for(
            rules.modules.get(module),
            used.total,
            used.day,
            used.week,
            used.month,
        );
        modules.insert(module.to_owned(), entry);
    }
    Remaining { global, modules }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_format::{ModuleUsage, QuotaRules, Usage};

    fn payload(global: Quota, module: Option<(&str, Quota)>) -> LicensePayload {
        let mut rules = QuotaRules {
            global: Some(global),
            modules: Default::default(),
        };
        if let Some((name, quota)) = module {
            rules.modules.insert(name.to_owned(), quota);
        }
        LicensePayload {
            fmt: 1,
            license_id: "LIC".into(),
            product: "p".into(),
            issued_at: 0,
            not_before: 0,
            expires_at: None,
            modules: vec!["ai".into()],
            quotas: Some(rules),
            machine: None,
            limits: None,
            metadata: None,
        }
    }

    fn state() -> State {
        let mut s = State::new("LIC", "mid", 0, 1);
        s.usage = Usage {
            total: 1,
            day: 1,
            week: 1,
            month: 1,
            modules: [(
                "ai".to_owned(),
                ModuleUsage {
                    total: 1,
                    day: 1,
                    week: 1,
                    month: 1,
                },
            )]
            .into_iter()
            .collect(),
        };
        s
    }

    #[test]
    fn rejects_global_daily_overrun() {
        let p = payload(
            Quota {
                daily: Some(1),
                ..Default::default()
            },
            None,
        );
        let err = check_limits(&p, &state(), Some("ai"), 1).unwrap_err();
        assert_eq!(err.code, ErrorCode::QuotaExceeded);
        assert_eq!(err.detail.unwrap()["scope"], "global");
    }

    #[test]
    fn rejects_module_overrun() {
        let p = payload(
            Quota::default(),
            Some((
                "ai",
                Quota {
                    daily: Some(1),
                    ..Default::default()
                },
            )),
        );
        let err = check_limits(&p, &state(), Some("ai"), 1).unwrap_err();
        assert_eq!(err.detail.unwrap()["scope"], "module");
    }

    #[test]
    fn zero_limit_denies_any_use() {
        let p = payload(
            Quota {
                total: Some(0),
                ..Default::default()
            },
            None,
        );
        let err = check_limits(&p, &state(), None, 1).unwrap_err();
        assert_eq!(err.code, ErrorCode::QuotaExceeded);
    }

    #[test]
    fn unlimited_allows() {
        let p = payload(Quota::default(), None);
        check_limits(&p, &state(), Some("ai"), 1_000_000).unwrap();
    }

    #[test]
    fn remaining_reflects_usage() {
        let p = payload(
            Quota {
                total: Some(10),
                daily: Some(5),
                weekly: None,
                monthly: Some(20),
            },
            Some((
                "ai",
                Quota {
                    daily: Some(3),
                    ..Default::default()
                },
            )),
        );
        let r = remaining(&p, &state(), Some("ai"));
        assert_eq!(r.global.total, Some(9));
        assert_eq!(r.global.day, Some(4));
        assert_eq!(r.global.week, None);
        assert_eq!(r.global.month, Some(19));
        assert_eq!(r.modules["ai"].day, Some(2));
    }

    #[test]
    fn invalid_amounts_are_rejected() {
        assert!(validate_amount(0).is_err());
        assert!(validate_amount(MAX_AMOUNT + 1).is_err());
        assert!(validate_amount(1).is_ok());
    }
}
