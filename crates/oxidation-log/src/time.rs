const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

pub fn parse_time_arg(arg: &str, now_us: i64) -> Result<i64, String> {
    parse_time(arg, now_us).ok_or_else(|| format!("invalid time {arg:?}"))
}

fn parse_time(arg: &str, now_us: i64) -> Option<i64> {
    if let Ok(seconds) = arg.parse::<i64>() {
        return seconds.checked_mul(MICROS_PER_SECOND);
    }
    if let Some(relative) = arg.strip_prefix('-') {
        let (digits, suffix) = relative.split_at_checked(relative.len().checked_sub(1)?)?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let multiplier = match suffix {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => SECONDS_PER_DAY,
            _ => return None,
        };
        let seconds = digits.parse::<i64>().ok()?.checked_mul(multiplier)?;
        return now_us.checked_sub(seconds.checked_mul(MICROS_PER_SECOND)?);
    }

    let (date, clock) = match arg.split_once('T').or_else(|| arg.split_once(' ')) {
        Some((date, clock)) => (date, Some(clock.strip_suffix('Z').unwrap_or(clock))),
        None => (arg, None),
    };
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *date.as_bytes() else {
        return None;
    };
    let year = digits(&[y1, y2, y3, y4])?;
    let month = digits(&[m1, m2])?;
    let day = digits(&[d1, d2])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }

    let mut seconds = days * SECONDS_PER_DAY;
    if let Some(clock) = clock {
        let [h1, h2, b':', m1, m2, b':', s1, s2] = *clock.as_bytes() else {
            return None;
        };
        let hour = digits(&[h1, h2])?;
        let minute = digits(&[m1, m2])?;
        let second = digits(&[s1, s2])?;
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        seconds += hour * 3_600 + minute * 60 + second;
    }
    Some(seconds * MICROS_PER_SECOND)
}

fn digits(bytes: &[u8]) -> Option<i64> {
    bytes.iter().try_fold(0, |value, &byte| {
        byte.is_ascii_digit()
            .then(|| value * 10 + i64::from(byte - b'0'))
    })
}

pub fn format_timestamp_us(timestamp_us: i64) -> String {
    let seconds = timestamp_us.div_euclid(MICROS_PER_SECOND);
    let (year, month, day) = civil_from_days(seconds.div_euclid(SECONDS_PER_DAY));
    let clock = seconds.rem_euclid(SECONDS_PER_DAY);
    let hour = clock / 3_600;
    let minute = clock / 60 % 60;
    let second = clock % 60;
    let formatted_year = if year < 0 {
        format!("-{:04}", -year)
    } else {
        format!("{year:04}")
    };
    format!("{formatted_year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}Z")
}

// Howard Hinnant's civil calendar algorithms, with the epoch at 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let march_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * march_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    (year + i64::from(month <= 2), month, day)
}
