//! UTC time as `YYYY-MM-DDTHH:MM:SSZ` text and Unix seconds, without a time crate.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub fn now_iso() -> String {
    iso_from_unix(now_unix())
}

/// `YYYY-MM-DDTHH:MM:SSZ` (civil from days, Howard Hinnant).
pub fn iso_from_unix(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rest = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Unix seconds of `YYYY-MM-DDTHH:MM:SS` followed by `Z` or a fraction and `Z`; `None` for anything else.
pub fn unix_from_iso(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
        || bytes.get(10) != Some(&b'T')
        || !text.ends_with('Z')
    {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    u64::try_from(days * 86_400 + hour * 3600 + minute * 60 + second).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(1_796_169_600), "2026-12-02T00:00:00Z");
        assert_eq!(iso_from_unix(951_868_801), "2000-03-01T00:00:01Z");
    }

    #[test]
    fn iso_text_round_trips() {
        for seconds in [0, 951_868_801, 1_796_169_600, 1_796_658_005, 4_102_444_800] {
            assert_eq!(unix_from_iso(&iso_from_unix(seconds)), Some(seconds));
        }
        assert_eq!(
            unix_from_iso("2026-12-02T00:00:00.123Z"),
            Some(1_796_169_600)
        );
        assert_eq!(unix_from_iso("yesterday"), None);
        assert_eq!(unix_from_iso("2026-13-02T00:00:00Z"), None);
    }
}
