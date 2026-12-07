//! UTC calendar helpers.
//!
//! Implemented directly (Howard Hinnant's civil-from-days algorithm) so the
//! core does not depend on `chrono` or the host's timezone database.

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn utc_parts(now: i64) -> (i64, u32, u32, u32) {
    let days = now.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let weekday = (days + 3).rem_euclid(7) as u32; // 1970-01-01 was a Thursday; Monday = 0
    (y, m, d, weekday)
}

/// `YYYY-MM-DD`
pub fn day_key(now: i64) -> String {
    let (y, m, d, _) = utc_parts(now);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM`
pub fn month_key(now: i64) -> String {
    let (y, m, _, _) = utc_parts(now);
    format!("{y:04}-{m:02}")
}

/// ISO 8601 week key, e.g. `2026-W49`.
pub fn week_key(now: i64) -> String {
    let days = now.div_euclid(86_400);
    let weekday = (days + 3).rem_euclid(7); // Monday = 0
    let thursday = days - weekday + 3;
    let (iso_year, _, _) = civil_from_days(thursday);
    let jan1 = days_from_civil(iso_year, 1, 1);
    let week = (thursday - jan1).div_euclid(7) + 1;
    format!("{iso_year:04}-W{week:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_roundtrip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn known_dates() {
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
        assert_eq!(days_from_civil(2026, 12, 7), 20_794);
        assert_eq!(civil_from_days(20_794), (2026, 12, 7));
    }

    #[test]
    fn day_and_month_keys() {
        // 2026-12-07T00:00:00Z
        let now = 20_794 * 86_400;
        assert_eq!(day_key(now), "2026-12-07");
        assert_eq!(month_key(now), "2026-12");
        // 23:59:59 still the same UTC day
        assert_eq!(day_key(now + 86_399), "2026-12-07");
        assert_eq!(day_key(now + 86_400), "2026-12-08");
    }

    #[test]
    fn iso_weeks() {
        // 2026-01-01 is a Thursday -> ISO week 1 of 2026
        let jan1 = days_from_civil(2026, 1, 1) * 86_400;
        assert_eq!(week_key(jan1), "2026-W01");
        // 2025-12-29 (Monday) belongs to ISO week 1 of 2026
        let dec29 = days_from_civil(2025, 12, 29) * 86_400;
        assert_eq!(week_key(dec29), "2026-W01");
        // 2026-12-07 is a Monday -> ISO week 50.
        let dec7 = 20_794 * 86_400;
        assert_eq!(week_key(dec7), "2026-W50");
        // 2026-12-31 is Thursday -> week 53 (2026 has 53 ISO weeks)
        let dec31 = days_from_civil(2026, 12, 31) * 86_400;
        assert_eq!(week_key(dec31), "2026-W53");
    }

    #[test]
    fn leap_day() {
        let feb29 = days_from_civil(2024, 2, 29) * 86_400;
        assert_eq!(day_key(feb29), "2024-02-29");
        assert_eq!(civil_from_days(days_from_civil(2024, 2, 29)), (2024, 2, 29));
    }
}
