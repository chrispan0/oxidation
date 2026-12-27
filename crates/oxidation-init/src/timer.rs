//! Validation for an explicitly loaded systemd timer unit subset.

use crate::unit::{parse_directives, BoundedWarnings};
use std::time::Duration;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TimerUnit {
    pub description: Option<String>,
    pub on_calendar: Vec<String>,
    pub on_boot_sec: Vec<Duration>,
    pub on_unit_active_sec: Vec<Duration>,
    pub persistent: bool,
    pub unit: Option<String>,
    pub wanted_by: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TimerParseOutcome {
    pub timer: TimerUnit,
    pub warnings: Vec<String>,
}

/// Parse one timer using its filename or timer name in diagnostics.
pub fn parse_timer(name: &str, text: &str) -> Result<TimerParseOutcome, String> {
    let name = name.strip_suffix(".timer").unwrap_or(name);
    if name.is_empty() || name.contains(|ch: char| ch.is_whitespace() || ch.is_control()) {
        return Err(format!("invalid timer name {name:?}"));
    }
    let mut timer = TimerUnit::default();
    let mut warnings = BoundedWarnings::default();
    parse_directives(name, text, |line, section, key, value| {
        let invalid = || format!("invalid {key}={value:?}");
        match (section, key) {
            ("Unit", "Description") => timer.description = Some(value.to_owned()),
            ("Install", "WantedBy") => {
                if value.is_empty() {
                    timer.wanted_by.clear();
                }
                timer
                    .wanted_by
                    .extend(value.split_whitespace().map(str::to_owned));
            }
            // systemd.timer(5): an empty assignment resets every calendar
            // and monotonic expression set so far.
            ("Timer", "OnCalendar" | "OnBootSec" | "OnUnitActiveSec") if value.is_empty() => {
                timer.on_calendar.clear();
                timer.on_boot_sec.clear();
                timer.on_unit_active_sec.clear();
            }
            ("Timer", "OnCalendar") => {
                if !valid_calendar(value) {
                    return Err(invalid());
                }
                timer.on_calendar.push(value.to_owned());
            }
            ("Timer", "OnBootSec" | "OnUnitActiveSec") => {
                let duration = parse_time_span(value).ok_or_else(invalid)?;
                if key == "OnBootSec" {
                    timer.on_boot_sec.push(duration);
                } else {
                    timer.on_unit_active_sec.push(duration);
                }
            }
            ("Timer", "Persistent") => {
                timer.persistent = match value.to_ascii_lowercase().as_str() {
                    "1" | "yes" | "true" | "on" => true,
                    "0" | "no" | "false" | "off" => false,
                    _ => return Err(invalid()),
                };
            }
            ("Timer", "Unit") => {
                if value.is_empty()
                    || value.contains(|ch: char| ch.is_whitespace() || ch.is_control() || ch == '/')
                {
                    return Err(invalid());
                }
                timer.unit = Some(value.to_owned());
            }
            _ => warnings.push(|| format!("{name}:{line}: ignored [{section}] directive {key}")),
        }
        Ok(())
    })?;
    if timer.on_calendar.is_empty()
        && timer.on_boot_sec.is_empty()
        && timer.on_unit_active_sec.is_empty()
    {
        return Err(format!(
            "{name}: missing [Timer] OnCalendar, OnBootSec, or OnUnitActiveSec"
        ));
    }
    Ok(TimerParseOutcome {
        timer,
        warnings: warnings.finish(name),
    })
}

fn parse_time_span(value: &str) -> Option<Duration> {
    let suffix = value.trim_start_matches(|ch: char| ch.is_ascii_digit());
    let amount: u64 = value.strip_suffix(suffix)?.parse().ok()?;
    let seconds = match suffix {
        "us" => return Some(Duration::from_micros(amount)),
        "ms" => return Some(Duration::from_millis(amount)),
        "" | "s" => 1,
        "min" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    Some(Duration::from_secs(amount.checked_mul(seconds)?))
}

fn valid_calendar(value: &str) -> bool {
    if ["daily", "weekly", "monthly", "hourly"]
        .iter()
        .any(|alias| value.eq_ignore_ascii_case(alias))
    {
        return true;
    }

    let mut fields = value.split_whitespace();
    let Some(first) = fields.next() else {
        return false;
    };
    let mut clock = first;
    if first.split(',').all(valid_weekday) {
        let Some(next) = fields.next() else {
            return true;
        };
        clock = next;
    }
    if clock == "*-*-*" {
        clock = fields.next().unwrap_or_default();
    }

    let mut parts = clock.split(':');
    valid_clock_part(parts.next(), 23)
        && valid_clock_part(parts.next(), 59)
        && parts
            .next()
            .is_none_or(|seconds| valid_clock_part(Some(seconds), 59))
        && parts.next().is_none()
        && fields.next().is_none()
}

fn valid_weekday(value: &str) -> bool {
    [
        ("Mon", "Monday"),
        ("Tue", "Tuesday"),
        ("Wed", "Wednesday"),
        ("Thu", "Thursday"),
        ("Fri", "Friday"),
        ("Sat", "Saturday"),
        ("Sun", "Sunday"),
    ]
    .iter()
    .any(|(short, long)| value.eq_ignore_ascii_case(short) || value.eq_ignore_ascii_case(long))
}

fn valid_clock_part(value: Option<&str>, max: u8) -> bool {
    value.is_some_and(|value| {
        value.len() == 2
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && value.parse::<u8>().is_ok_and(|number| number <= max)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_timer_unit_subset() {
        let outcome = parse_timer(
            "backup.timer",
            r#"# Backup schedule
[Unit]
Description = Run backups
[Timer]
OnCalendar=daily
OnCalendar=Mon,Fri *-*-* 07:30
OnBootSec=20s
OnUnitActiveSec=2h
Persistent=YES
Unit=backup.service
AccuracySec=1s
[Install]
WantedBy=timers.target
WantedBy=multi-user.target
"#,
        )
        .unwrap();
        assert_eq!(outcome.timer.description.as_deref(), Some("Run backups"));
        assert_eq!(outcome.timer.on_calendar, ["daily", "Mon,Fri *-*-* 07:30"]);
        assert_eq!(outcome.timer.on_boot_sec, [Duration::from_secs(20)]);
        assert_eq!(
            outcome.timer.on_unit_active_sec,
            [Duration::from_secs(7200)]
        );
        assert!(outcome.timer.persistent);
        assert_eq!(outcome.timer.unit.as_deref(), Some("backup.service"));
        assert_eq!(
            outcome.timer.wanted_by,
            ["timers.target", "multi-user.target"]
        );
        assert_eq!(
            outcome.warnings,
            ["backup:11: ignored [Timer] directive AccuracySec"]
        );
    }

    #[test]
    fn ignored_directive_warnings_are_bounded() {
        let mut text = String::from("[Timer]\nOnCalendar=daily\n");
        for i in 0..500 {
            text.push_str(&format!("Bogus{i}=x\n"));
        }
        let outcome = parse_timer("backup.timer", &text).unwrap();
        assert_eq!(
            outcome.warnings.len(),
            crate::unit::MAX_WARNINGS,
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .last()
                .unwrap()
                .contains("more ignored directives"),
            "{:?}",
            outcome.warnings
        );
    }

    #[test]
    fn empty_schedule_assignment_resets_all_expressions() {
        for key in ["OnCalendar", "OnBootSec", "OnUnitActiveSec"] {
            let text = format!(
                "[Timer]\nOnBootSec=20s\nOnUnitActiveSec=1h\nOnCalendar=weekly\n{key}=\nOnCalendar=daily"
            );
            let timer = parse_timer("backup.timer", &text).unwrap().timer;
            assert_eq!(timer.on_calendar, ["daily"], "{key}");
            assert!(timer.on_boot_sec.is_empty() && timer.on_unit_active_sec.is_empty());
        }
        // A reset with nothing after it still leaves no schedule.
        assert!(
            parse_timer("backup.timer", "[Timer]\nOnBootSec=20s\nOnCalendar=")
                .unwrap_err()
                .contains("missing [Timer]")
        );
    }

    #[test]
    fn rejects_invalid_timer_directives_with_line_numbers() {
        for directive in [
            "OnCalendar=garbage",
            "OnBootSec=-2s",
            "OnUnitActiveSec=2fortnights",
            "Persistent=maybe",
            "Unit=two services",
        ] {
            let (key, _) = directive.split_once('=').unwrap();
            let text = format!("[Timer]\nOnCalendar=weekly\n{directive}");
            let error = parse_timer("backup.timer", &text).unwrap_err();
            assert!(
                error.starts_with(&format!("backup:3: invalid {key}=")),
                "{error}"
            );
        }
        assert_eq!(
            parse_timer("backup.timer", "[Timer]\nPersistent=no").unwrap_err(),
            "backup: missing [Timer] OnCalendar, OnBootSec, or OnUnitActiveSec"
        );
        assert_eq!(
            parse_timer("backup.timer", "OnBootSec=1s").unwrap_err(),
            "backup:1: directive outside a section"
        );
    }

    #[test]
    fn validates_time_spans() {
        for (value, expected) in [
            ("0", Duration::ZERO),
            ("7", Duration::from_secs(7)),
            ("2us", Duration::from_micros(2)),
            ("3ms", Duration::from_millis(3)),
            ("4s", Duration::from_secs(4)),
            ("2min", Duration::from_secs(120)),
            ("2h", Duration::from_secs(7_200)),
            ("2d", Duration::from_secs(172_800)),
            ("2w", Duration::from_secs(1_209_600)),
        ] {
            assert_eq!(parse_time_span(value), Some(expected), "{value}");
        }
        for value in [
            "",
            "ms",
            "-2s",
            "+2s",
            "1.5s",
            "1h30min",
            "1 s",
            "2sec",
            "3ss",
            "18446744073709551616",
            "18446744073709551615w",
        ] {
            assert_eq!(parse_time_span(value), None, "{value}");
        }
    }

    #[test]
    fn validates_calendar_forms_and_clock_ranges() {
        for value in [
            "daily",
            "weekly",
            "monthly",
            "HOURLY",
            "Mon",
            "Mon,Fri",
            "Monday,friday",
            "00:00",
            "23:59:59",
            "Mon,Fri 09:30",
            "Sun *-*-* 21:00:05",
            "*-*-* 06:30",
        ] {
            assert!(valid_calendar(value), "{value}");
        }
        for value in [
            "",
            "garbage",
            "Mon,Funday",
            "Mon,",
            "Mon,,Fri",
            "Mon, Fri",
            "weekly 01:00",
            "24:00",
            "12:60",
            "12:00:60",
            "7:05",
            "08:5",
            "12:+0",
            "12:00:",
            "12:00:00:00",
            "12:00 UTC",
            "2026-01-01 12:00",
            "Mon *-*-*",
        ] {
            assert!(!valid_calendar(value), "{value}");
        }
    }
}
