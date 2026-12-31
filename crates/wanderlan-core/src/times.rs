//! Durations and points in time as text, as the configuration, the commands
//! and the terminal UI read and write them: `90s`, `1h 30m`, `2days`,
//! `2026-12-05T10:00:01Z`.
//!
//! Up to 1.5.3 the crate `humantime` did this. A configuration it read means
//! the same here, and a duration is written as it wrote it.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NANOS_PER_SEC: u64 = 1_000_000_000;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// 30.44 days.
const MONTH: u64 = 2_630_016;
/// 365.25 days.
const YEAR: u64 = 31_557_600;

/// Why a text is no duration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DurationError {
    #[error("it is empty")]
    Empty,
    #[error("a number is expected, not '{0}'")]
    Number(char),
    #[error("'{0}' does not belong there")]
    Character(char),
    #[error("the unit is missing, e.g. {0}s or {0}m")]
    NoUnit(u64),
    #[error(
        "\"{0}\" is no unit of time: ns, us, ms, s, m (minutes), h, d, w, M or months, y, or their names"
    )]
    Unit(String),
    #[error("the number is too large")]
    TooLarge,
    #[error("too many digits after the point")]
    TooFine,
}

/// A unit of time: so many nanoseconds, or so many seconds.
#[derive(Clone, Copy)]
enum Unit {
    Nanos(u64),
    Secs(u64),
}

fn unit(name: &str) -> Option<Unit> {
    Some(match name {
        "ns" | "nsec" | "nanos" => Unit::Nanos(1),
        "us" | "µs" | "usec" => Unit::Nanos(1000),
        "ms" | "msec" | "millis" => Unit::Nanos(1_000_000),
        "s" | "sec" | "secs" | "second" | "seconds" => Unit::Secs(1),
        "m" | "min" | "mins" | "minute" | "minutes" => Unit::Secs(60),
        "h" | "hr" | "hrs" | "hour" | "hours" => Unit::Secs(HOUR),
        "d" | "day" | "days" => Unit::Secs(DAY),
        "w" | "wk" | "wks" | "week" | "weeks" => Unit::Secs(7 * DAY),
        "M" | "month" | "months" => Unit::Secs(MONTH),
        "y" | "yr" | "yrs" | "year" | "years" => Unit::Secs(YEAR),
        _ => return None,
    })
}

/// Reads a duration: numbers, each with a unit, which add up (`90s`,
/// `1h 30m`, `1h30m`, `1.5h`), or a mere `0`. Spaces may stand anywhere but
/// within a unit. A fraction must come out even: in nanoseconds up to
/// minutes, in seconds from hours on.
pub fn parse_duration(text: &str) -> Result<Duration, DurationError> {
    if text == "0" {
        return Ok(Duration::ZERO);
    }
    let mut rest = text.trim_start();
    if rest.is_empty() {
        return Err(DurationError::Empty);
    }
    let mut sum = Duration::ZERO;
    while !rest.is_empty() {
        rest = add_part(rest, &mut sum)?.trim_start();
    }
    Ok(sum)
}

/// Adds the number and the unit `text` begins with to `sum`; what comes
/// after them.
fn add_part<'a>(text: &'a str, sum: &mut Duration) -> Result<&'a str, DurationError> {
    use DurationError::{Character, NoUnit, Number, TooFine, TooLarge};
    let digit = |c: char| c.to_digit(10).map(u64::from);
    let letter = |c: char| c.is_ascii_alphabetic() || c == 'µ';
    if let Some(c) = text.chars().next().filter(|c| !c.is_ascii_digit()) {
        return Err(Number(c));
    }
    // The number: what stands before the point, and behind it the digits and
    // the power of ten they are divided by.
    let mut whole = 0u64;
    let mut fraction: Option<(u64, u64)> = None;
    let mut unit_at = text.len();
    for (at, c) in text.char_indices() {
        if let Some(d) = digit(c) {
            let more = |n: u64| n.checked_mul(10).and_then(|n| n.checked_add(d));
            match &mut fraction {
                None => whole = more(whole).ok_or(TooLarge)?,
                Some((n, power)) => {
                    *n = more(*n).ok_or(TooFine)?;
                    *power = power.checked_mul(10).ok_or(TooFine)?;
                }
            }
        } else if letter(c) {
            unit_at = at;
            break;
        } else if c == '.' && fraction.is_none() {
            fraction = Some((0, 1));
        } else if !c.is_whitespace() {
            return Err(Character(c));
        }
    }
    if matches!(fraction, Some((_, 1))) {
        return Err(Character('.'));
    }
    // The unit: up to a space or the next number.
    let rest = &text[unit_at..];
    let end = rest.find(|c| !letter(c)).unwrap_or(rest.len());
    let (name, rest) = rest.split_at(end);
    if let Some(c) = rest.chars().next()
        && !c.is_ascii_digit()
        && !c.is_whitespace()
    {
        return Err(Character(c));
    }
    if name.is_empty() {
        return Err(NoUnit(whole));
    }
    let unit = unit(name).ok_or_else(|| DurationError::Unit(name.to_string()))?;

    let mut add = |secs: u64, nanos: u64| -> Option<()> {
        let nanos = u64::from(sum.subsec_nanos()).checked_add(nanos)?;
        let secs = secs
            .checked_add(nanos / NANOS_PER_SEC)?
            .checked_add(sum.as_secs())?;
        *sum = Duration::new(secs, u32::try_from(nanos % NANOS_PER_SEC).ok()?);
        Some(())
    };
    match unit {
        Unit::Nanos(per) => whole.checked_mul(per).and_then(|nanos| add(0, nanos)),
        Unit::Secs(per) => whole.checked_mul(per).and_then(|secs| add(secs, 0)),
    }
    .ok_or(TooLarge)?;
    if let Some((n, power)) = fraction {
        let share = |per: u64| {
            let of = n.checked_mul(per).filter(|of| of % power == 0);
            of.map(|of| of / power).ok_or(TooFine)
        };
        match unit {
            Unit::Nanos(1) => return Err(TooFine),
            Unit::Nanos(per) => add(0, share(per)?),
            Unit::Secs(per @ ..=60) => add(0, share(per * NANOS_PER_SEC)?),
            Unit::Secs(per) => add(share(per)?, 0),
        }
        .ok_or(TooLarge)?;
    }
    Ok(rest)
}

/// Writes a duration as the configuration has it, `1h 30m` or `2days 5s`,
/// from years down to nanoseconds; [`parse_duration`] reads the same value
/// from it.
pub fn format_duration(duration: Duration) -> FormattedDuration {
    FormattedDuration(duration)
}

/// See [`format_duration`].
#[derive(Debug, Clone, Copy)]
pub struct FormattedDuration(Duration);

impl fmt::Display for FormattedDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_zero() {
            return f.write_str("0s");
        }
        let (secs, nanos) = (self.0.as_secs(), u64::from(self.0.subsec_nanos()));
        let days = secs % YEAR % MONTH;
        // (The long names have a plural.)
        let parts = [
            (secs / YEAR, "year", "years"),
            (secs % YEAR / MONTH, "month", "months"),
            (days / DAY, "day", "days"),
            (days % DAY / HOUR, "h", "h"),
            (days % HOUR / 60, "m", "m"),
            (days % 60, "s", "s"),
            (nanos / 1_000_000, "ms", "ms"),
            (nanos / 1000 % 1000, "us", "us"),
            (nanos % 1000, "ns", "ns"),
        ];
        let mut space = "";
        for (n, one, more) in parts {
            if n > 0 {
                write!(f, "{space}{n}{}", if n == 1 { one } else { more })?;
                space = " ";
            }
        }
        Ok(())
    }
}

/// A point in time in UTC to the second, as RFC 3339 has it:
/// `2026-12-05T10:00:01Z`. (Before 1970 its beginning, after the year 9999
/// its end.)
pub fn format_rfc3339_seconds(at: SystemTime) -> String {
    /// The last second of the year 9999.
    const LAST: u64 = 253_402_300_799;
    let secs = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .min(LAST);
    // Counted in years that begin in March (a leap day is their last one),
    // in turns of 400 years, from the year 0 on.
    let days = secs / DAY + 719_468;
    let (turn, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    // (Five months have 153 days, twice in a row from March on.)
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = match month {
        0..=9 => (turn * 400 + year, month + 3),
        _ => (turn * 400 + year + 1, month - 9),
    };
    let of_day = secs % DAY;
    let (h, m, s) = (of_day / HOUR, of_day / 60 % 60, of_day % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every value and every refusal here is what humantime 2.4.0 gave, but
    // for the last text refused, where it panicked. (Before it went,
    // both were compared over 6 million texts, 1.4 million durations and
    // every day up to the year 9999.)

    #[test]
    fn durations_are_read() {
        let secs = Duration::from_secs;
        for (text, value) in [
            ("0", Duration::ZERO),
            ("0s", Duration::ZERO),
            ("90s", secs(90)),
            ("007m", secs(420)),
            ("1h 30m", secs(5400)),
            ("1h30m", secs(5400)),
            ("  1 h\t30 min ", secs(5400)),
            // (Spaces within a number too.)
            ("1 0s", secs(10)),
            ("1 . 5 0 m", secs(90)),
            ("30m 1h 30m", secs(7200)),
            ("1.5h", secs(5400)),
            ("0.5s", Duration::from_millis(500)),
            ("0.0001ms", Duration::from_nanos(100)),
            ("0.000000001s", Duration::from_nanos(1)),
            ("999999999ns 1ns", secs(1)),
            ("2days 5s", secs(2 * DAY + 5)),
            ("1M", secs(2_630_016)),
            ("1m", secs(60)),
            ("1y", secs(31_557_600)),
            ("18446744073709551615s", secs(u64::MAX)),
        ] {
            assert_eq!(parse_duration(text), Ok(value), "{text:?}");
        }
        for (names, value) in [
            ("ns nsec nanos", Duration::from_nanos(1)),
            ("us µs usec", Duration::from_micros(1)),
            ("ms msec millis", Duration::from_millis(1)),
            ("s sec secs second seconds", secs(1)),
            ("m min mins minute minutes", secs(60)),
            ("h hr hrs hour hours", secs(3600)),
            ("d day days", secs(DAY)),
            ("w wk wks week weeks", secs(7 * DAY)),
            ("M month months", secs(MONTH)),
            ("y yr yrs year years", secs(YEAR)),
        ] {
            for name in names.split(' ') {
                assert_eq!(parse_duration(&format!("1{name}")), Ok(value), "{name}");
                assert_eq!(parse_duration(&format!("3 {name}")), Ok(value * 3));
            }
        }
    }

    #[test]
    fn what_is_no_duration_is_refused_with_the_reason() {
        use DurationError::{Character, Empty, NoUnit, Number, TooFine, TooLarge, Unit};
        for (text, error) in [
            ("", Empty),
            (" \t", Empty),
            ("0 ", NoUnit(0)),
            ("60", NoUnit(60)),
            ("1h 30", NoUnit(30)),
            ("never", Number('n')),
            ("-5s", Number('-')),
            (".5s", Number('.')),
            ("5s, 3m", Character(',')),
            ("5s x", Number('x')),
            ("1.s", Character('.')),
            ("1.2.3s", Character('.')),
            ("1,5s", Character(',')),
            ("1_000s", Character('_')),
            ("5S", Unit("S".into())),
            ("5sek", Unit("sek".into())),
            ("5é", Character('é')),
            // (A Greek mu is not the micro sign.)
            ("5\u{3bc}s", Character('\u{3bc}')),
        ] {
            assert_eq!(parse_duration(text), Err(error), "{text:?}");
        }
        for (text, error) in [
            ("18446744073709551616s", TooLarge),
            ("18446744073709551615m", TooLarge),
            ("584542046091y", TooLarge),
            ("18446744073709551615s 1s", TooLarge),
            ("0.5ns", TooFine),
            ("0.0000000001s", TooFine),
            ("0.0001h", TooFine),
            ("0.12345678901234567890s", TooFine),
            ("18446744073709551615s 1000000000ns", TooLarge),
        ] {
            assert_eq!(parse_duration(text), Err(error), "{text:?}");
        }
        for (text, reason) in [
            ("60", "the unit is missing, e.g. 60s or 60m"),
            ("never", "a number is expected, not 'n'"),
            (
                "5sek",
                "\"sek\" is no unit of time: ns, us, ms, s, m (minutes), h, d, w, M or months, y, or their names",
            ),
        ] {
            assert_eq!(parse_duration(text).unwrap_err().to_string(), reason);
        }
    }

    #[test]
    fn durations_are_written_and_read_again() {
        for (secs, nanos, text) in [
            (0, 0, "0s"),
            (1, 0, "1s"),
            (60, 0, "1m"),
            (90, 0, "1m 30s"),
            (5400, 0, "1h 30m"),
            (DAY, 0, "1day"),
            (2 * DAY + 5, 0, "2days 5s"),
            (7 * DAY, 0, "7days"),
            (31 * DAY, 0, "1month 13h 26m 24s"),
            // (Twelve months are a little more than a year.)
            (YEAR - 1, 0, "11months 30days 9h 50m 23s"),
            (12 * MONTH, 0, "1year 43m 12s"),
            (YEAR, 0, "1year"),
            (2 * YEAR + 2 * MONTH, 0, "2years 2months"),
            (0, 1, "1ns"),
            (0, 250_000_000, "250ms"),
            (3, 7_008_009, "3s 7ms 8us 9ns"),
            (
                u64::MAX,
                999_999_999,
                "584542046090years 7months 15days 17h 5m 3s 999ms 999us 999ns",
            ),
        ] {
            let duration = Duration::new(secs, nanos);
            assert_eq!(format_duration(duration).to_string(), text);
            assert_eq!(parse_duration(text), Ok(duration));
        }
    }

    #[test]
    fn points_in_time_are_written_in_utc() {
        for (secs, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_518_568_087, "2018-02-14T00:28:07Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (1_798_761_600, "2027-01-01T00:00:00Z"),
            // (No leap year.)
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            let at = UNIX_EPOCH + Duration::new(secs, 999_999_999);
            assert_eq!(format_rfc3339_seconds(at), text);
        }
        // What humantime panicked at: the event of a box whose clock is off.
        let after = UNIX_EPOCH + Duration::from_millis(u64::MAX);
        assert_eq!(format_rfc3339_seconds(after), "9999-12-31T23:59:59Z");
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(format_rfc3339_seconds(before), "1970-01-01T00:00:00Z");
    }
}
