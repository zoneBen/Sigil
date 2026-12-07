use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::time::{day_key, month_key, week_key};

pub const STATE_FMT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModuleUsage {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub day: u64,
    #[serde(default)]
    pub week: u64,
    #[serde(default)]
    pub month: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Usage {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub day: u64,
    #[serde(default)]
    pub week: u64,
    #[serde(default)]
    pub month: u64,
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StateWindows {
    #[serde(default)]
    pub day: String,
    #[serde(default)]
    pub week: String,
    #[serde(default)]
    pub month: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub fmt: u32,
    pub license_id: String,
    pub machine_id: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_seen: i64,
    #[serde(default)]
    pub global_tick: u64,
    #[serde(default)]
    pub reset_count: u32,
    #[serde(default)]
    pub windows: StateWindows,
    #[serde(default)]
    pub usage: Usage,
}

impl State {
    pub fn new(
        license_id: impl Into<String>,
        machine_id: impl Into<String>,
        now: i64,
        reset_count: u32,
    ) -> Self {
        Self {
            fmt: STATE_FMT,
            license_id: license_id.into(),
            machine_id: machine_id.into(),
            created_at: now,
            updated_at: now,
            last_seen: now,
            global_tick: 1,
            reset_count,
            windows: StateWindows {
                day: day_key(now),
                week: week_key(now),
                month: month_key(now),
            },
            usage: Usage::default(),
        }
    }

    /// Reset counters for every UTC window that has advanced.
    ///
    /// Windows only move forward. A backward key (possible within the allowed
    /// clock skew) is ignored rather than treated as a new window, otherwise
    /// alternating across midnight could reset daily counters indefinitely.
    /// Returns `true` if anything changed.
    pub fn clear_windows(&mut self, now: i64) -> bool {
        let mut changed = false;
        let day = day_key(now);
        if day > self.windows.day {
            self.usage.day = 0;
            for module in self.usage.modules.values_mut() {
                module.day = 0;
            }
            self.windows.day = day;
            changed = true;
        }
        let week = week_key(now);
        if week > self.windows.week {
            self.usage.week = 0;
            for module in self.usage.modules.values_mut() {
                module.week = 0;
            }
            self.windows.week = week;
            changed = true;
        }
        let month = month_key(now);
        if month > self.windows.month {
            self.usage.month = 0;
            for module in self.usage.modules.values_mut() {
                module.month = 0;
            }
            self.windows.month = month;
            changed = true;
        }
        changed
    }

    pub fn module_usage(&self, module: &str) -> ModuleUsage {
        self.usage.modules.get(module).cloned().unwrap_or_default()
    }

    /// Increment all counters. The caller must have checked limits first.
    pub fn bump(&mut self, module: Option<&str>, amount: u64) {
        self.usage.total = self.usage.total.saturating_add(amount);
        self.usage.day = self.usage.day.saturating_add(amount);
        self.usage.week = self.usage.week.saturating_add(amount);
        self.usage.month = self.usage.month.saturating_add(amount);
        if let Some(module) = module {
            let entry = self.usage.modules.entry(module.to_owned()).or_default();
            entry.total = entry.total.saturating_add(amount);
            entry.day = entry.day.saturating_add(amount);
            entry.week = entry.week.saturating_add(amount);
            entry.month = entry.month.saturating_add(amount);
        }
    }

    pub fn is_bound_to(&self, license_id: &str, machine_id: &str) -> bool {
        self.license_id == license_id && self.machine_id.eq_ignore_ascii_case(machine_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anchor {
    pub fmt: u32,
    pub license_id: String,
    pub machine_id: String,
    #[serde(default)]
    pub reset_count: u32,
    #[serde(default)]
    pub global_tick: u64,
    #[serde(default)]
    pub last_seen: i64,
}

impl Anchor {
    pub fn from_state(state: &State) -> Self {
        Self {
            fmt: STATE_FMT,
            license_id: state.license_id.clone(),
            machine_id: state.machine_id.clone(),
            reset_count: state.reset_count,
            global_tick: state.global_tick,
            last_seen: state.last_seen,
        }
    }

    pub fn is_bound_to(&self, license_id: &str, machine_id: &str) -> bool {
        self.license_id == license_id && self.machine_id.eq_ignore_ascii_case(machine_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i64, m: u32, d: u32) -> i64 {
        crate::time::days_from_civil(y, m, d) * 86_400
    }

    #[test]
    fn windows_reset_independently() {
        let t0 = at(2026, 12, 7);
        let mut state = State::new("lic", "mid", t0, 1);
        state.bump(Some("ai"), 5);
        assert_eq!(state.usage.day, 5);

        // Same day: nothing changes.
        assert!(!state.clear_windows(t0 + 3600));
        assert_eq!(state.usage.day, 5);

        // Next day: daily resets, weekly/monthly stay.
        assert!(state.clear_windows(at(2026, 12, 8)));
        assert_eq!(state.usage.day, 0);
        assert_eq!(state.usage.week, 5);
        assert_eq!(state.usage.month, 5);
        assert_eq!(state.usage.total, 5);
        assert_eq!(state.module_usage("ai").day, 0);
        assert_eq!(state.module_usage("ai").week, 5);
    }

    #[test]
    fn backward_window_does_not_reset_counters() {
        let t8 = at(2026, 12, 8);
        let mut state = State::new("lic", "mid", t8, 0);
        state.bump(Some("ai"), 5);

        // Backward within the skew window must not re-open the day.
        assert!(!state.clear_windows(at(2026, 12, 7)));
        assert_eq!(state.usage.day, 5);
        assert_eq!(state.windows.day, "2026-12-08");

        // Moving forward one day resets it once.
        assert!(state.clear_windows(at(2026, 12, 9)));
        assert_eq!(state.usage.day, 0);
        assert_eq!(state.module_usage("ai").day, 0);
    }

    #[test]
    fn monthly_rollover_keeps_iso_week_and_total() {
        // 2027-01-01 is a Friday in ISO week 2026-W53, so only day and month
        // roll over.
        let mut state = State::new("lic", "mid", at(2026, 12, 31), 1);
        state.bump(None, 3);
        assert!(state.clear_windows(at(2027, 1, 1)));
        assert_eq!(state.usage.day, 0);
        assert_eq!(state.usage.week, 3);
        assert_eq!(state.usage.month, 0);
        assert_eq!(state.usage.total, 3);
    }
}
