// SPDX-License-Identifier: BSD-3-Clause

//! The dates of section 4.3, as `go/internal/rfc3339` reads them: an RFC 3339
//! date-time with a required offset, as a UTC calendar day, and a
//! `YYYY-MM-DD` calendar day. A leap second is refused.

/// A calendar date as yyyymmdd, so dates compare as integers.
pub(crate) type Day = i64;

/// The value of exactly `width` ASCII digits at `at`.
fn number(bytes: &[u8], at: usize, width: usize) -> Option<i64> {
    bytes.get(at..at + width)?.iter().try_fold(0, |n, b| {
        b.is_ascii_digit().then(|| n * 10 + i64::from(b - b'0'))
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Year, month and day of the `YYYY-MM-DD` prefix: a date that exists, in
/// years 0001 to 9999.
fn date(bytes: &[u8]) -> Option<(i64, i64, i64)> {
    let (year, month, day) = (
        number(bytes, 0, 4)?,
        number(bytes, 5, 2)?,
        number(bytes, 8, 2)?,
    );
    let shaped = bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-');
    let exists =
        year >= 1 && (1..=12).contains(&month) && (1..=days_in_month(year, month)).contains(&day);
    (shaped && exists).then_some((year, month, day))
}

/// Reads a `YYYY-MM-DD` value.
pub(crate) fn calendar_date(value: &str) -> Option<Day> {
    let (year, month, day) = date(value.as_bytes()).filter(|_| value.len() == 10)?;
    Some(year * 10000 + month * 100 + day)
}

/// Minutes east of UTC of `Z` or `+hh:mm`, which must end the value.
fn offset(bytes: &[u8]) -> Option<i64> {
    match bytes {
        [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (hours, minutes) = (number(bytes, 1, 2)?, number(bytes, 4, 2)?);
            let total = hours * 60 + minutes;
            (hours <= 23 && minutes <= 59).then_some(if *sign == b'-' { -total } else { total })
        }
        _ => None,
    }
}

/// The UTC calendar date of an RFC 3339 date-time with an offset, refused
/// when the instant falls outside years 0001 to 9999 in UTC.
pub(crate) fn utc_date(value: &str) -> Option<Day> {
    let bytes = value.as_bytes();
    let (mut year, mut month, mut day) = date(bytes)?;
    let separators = matches!(bytes.get(10), Some(b'T' | b't'))
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':');
    let (hour, minute, second) = (
        number(bytes, 11, 2)?,
        number(bytes, 14, 2)?,
        number(bytes, 17, 2)?,
    );
    if !separators || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut rest = &bytes[19..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    // An offset is under a day, so the UTC date is at most one day away.
    let minutes = hour * 60 + minute - offset(rest)?;
    if minutes < 0 {
        day -= 1;
        if day == 0 {
            month -= 1;
            if month == 0 {
                (year, month) = (year - 1, 12);
            }
            day = days_in_month(year, month);
        }
    } else if minutes >= 24 * 60 {
        day += 1;
        if day > days_in_month(year, month) {
            (month, day) = (month + 1, 1);
            if month == 13 {
                (year, month) = (year + 1, 1);
            }
        }
    }
    (1..=9999)
        .contains(&year)
        .then_some(year * 10000 + month * 100 + day)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The date grammar, case by case, as go/evidenceresult's TestDateGrammar.
    #[test]
    fn date_grammar() {
        for (stamp, want) in [
            ("2026-09-22T23:30:00-05:00", Some("2026-09-23")),
            ("2026-09-22t23:30:00-05:00", Some("2026-09-23")),
            ("2026-09-22T00:30:00+01:00", Some("2026-09-21")),
            ("2026-09-22T10:00:00.123Z", Some("2026-09-22")),
            ("2026-02-30T00:00:00Z", None),
            ("2026-09-22T24:00:00Z", None),
            ("2026-09-22T23:59:60Z", None),
            ("2026-09-22T10:00+00:00", None),
            ("2026-09-22X00:00:00+00:00", None),
            ("2026-09-22T00:00:00+00:00:30", None),
            ("2026-09-22", None),
            ("٢٠٢٦-09-22T00:00:00Z", None),
            ("0001-01-01T00:00:00+01:00", None),
            ("9999-12-31T23:00:00-05:00", None),
            ("2026-09-22T00:00:00Z\n", None),
            // Beyond Go's table: the carries, and the grammar's edges.
            ("2024-02-28T23:00:00-02:00", Some("2024-02-29")),
            ("2026-03-01T00:00:00+00:01", Some("2026-02-28")),
            ("2026-12-31T23:59:59-00:01", Some("2027-01-01")),
            ("2027-01-01T00:00:00+00:01", Some("2026-12-31")),
            ("2026-09-22T00:00:00.Z", None),
            ("2026-09-22T00:00:00+24:00", None),
            ("2026-09-22T00:00:00+00:60", None),
            ("2026-09-22T00:00:00", None),
        ] {
            let want = want.map(|date| calendar_date(date).expect("a date"));
            assert_eq!(utc_date(stamp), want, "{stamp:?}");
        }
        for (value, ok) in [
            ("0099-01-01", true),
            ("2024-02-29", true),
            ("0000-01-01", false),
            ("2027-02-30", false),
            ("1900-02-29", false),
            ("٢٠٢٦-09-22", false),
            ("2026-09-22\n", false),
        ] {
            assert_eq!(calendar_date(value).is_some(), ok, "{value:?}");
        }
    }
}
