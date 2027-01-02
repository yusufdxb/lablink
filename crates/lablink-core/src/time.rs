//! Wall-clock helpers. All persisted timestamps are Unix epoch milliseconds.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Unix milliseconds of an RFC 3339 time (`2026-12-16T15:04:05.1Z`, offsets
/// accepted). `None` for anything else and for times before 1970 (Go's zero
/// time means "never").
pub fn parse_rfc3339_ms(s: &str) -> Option<u64> {
    let num = |a: usize, b: usize| -> Option<i64> {
        let t = s.get(a..b)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let zone = s[19..].trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match zone.as_bytes() {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), rest @ ..] if rest.len() == 5 => {
            let at = s.len() - 5;
            let o = num(at, at + 2)? * 3600 + num(at + 3, at + 5)? * 60;
            if *sign == b'-' {
                -o
            } else {
                o
            }
        }
        _ => return None,
    };
    // Days since 1970-01-01 in the proleptic Gregorian calendar.
    let (yy, mm) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let days =
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * mm + 2) / 5 + d - 1 - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset;
    u64::try_from(secs).ok().map(|s| s * 1000)
}

/// A round trip; `<1 ms` for less than that (e.g. through a gateway on a LAN).
pub fn format_latency(ms: u64) -> String {
    match ms {
        0 => "<1 ms".into(),
        _ => format!("{ms} ms"),
    }
}

/// Human-readable age, e.g. `<1s`, `42s`, `4m`, `3h`, `2d`.
pub fn format_age(age_ms: u64) -> String {
    let s = age_ms / 1000;
    if s < 1 {
        "<1s".into()
    } else if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:01Z"), Some(1000));
        assert_eq!(
            parse_rfc3339_ms("2026-12-16T15:55:46.12Z"),
            Some(1_797_436_546_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-12-16T10:55:46-05:00"),
            Some(1_797_436_546_000)
        );
        for bad in [
            "0001-01-01T00:00:00Z",
            "",
            "2026-12-16",
            "2026-12-16T15:55:46",
            "2026-1é-16T15:55:46Z",
        ] {
            assert_eq!(parse_rfc3339_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn latency_formatting() {
        assert_eq!(format_latency(0), "<1 ms");
        assert_eq!(format_latency(12), "12 ms");
    }

    #[test]
    fn age_formatting() {
        assert_eq!(format_age(0), "<1s");
        assert_eq!(format_age(999), "<1s");
        assert_eq!(format_age(1_000), "1s");
        assert_eq!(format_age(240_000), "4m");
        assert_eq!(format_age(7_200_000), "2h");
        assert_eq!(format_age(172_800_000), "2d");
    }
}
