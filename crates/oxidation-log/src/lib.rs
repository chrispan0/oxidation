//! Parse, filter, and render journalctl output.

mod export;
mod json;
mod stats;
mod time;

pub use export::parse_export;
pub use json::{entry_to_json, parse_json, parse_json_line};
pub use stats::{summarize, Stats};
pub use time::{format_timestamp_us, parse_time_arg};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub timestamp_us: Option<i64>,
    pub priority: u8,
    pub unit: Option<String>,
    pub identifier: Option<String>,
    pub hostname: Option<String>,
    pub pid: Option<String>,
    pub message: String,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            timestamp_us: None,
            priority: 6,
            unit: None,
            identifier: None,
            hostname: None,
            pid: None,
            message: String::new(),
        }
    }
}

impl Entry {
    fn set_field(&mut self, key: &str, value: String) {
        match key {
            "__REALTIME_TIMESTAMP" => self.timestamp_us = value.parse().ok(),
            "PRIORITY" => self.priority = parse_priority(&value).unwrap_or(6),
            "_SYSTEMD_UNIT" => self.unit = Some(value),
            "UNIT" | "_SYSTEMD_USER_UNIT" if self.unit.is_none() => self.unit = Some(value),
            "SYSLOG_IDENTIFIER" => self.identifier = Some(value),
            "_HOSTNAME" => self.hostname = Some(value),
            "_PID" => self.pid = Some(value),
            "MESSAGE" => self.message = value,
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Export,
}

pub fn detect_format(input: &[u8]) -> Format {
    match input.iter().find(|byte| !byte.is_ascii_whitespace()) {
        Some(b'{') => Format::Json,
        _ => Format::Export,
    }
}

#[derive(Debug, Default)]
pub struct Filter {
    pub units: Vec<String>,
    pub priority: Option<u8>,
    pub since_us: Option<i64>,
    pub until_us: Option<i64>,
    /// Literal substring (not a regex) matched against the message.
    pub grep: Option<String>,
    pub grep_ignore_case: bool,
}

impl Filter {
    pub fn matches(&self, entry: &Entry) -> bool {
        (self.units.is_empty()
            || self.units.iter().any(|unit| {
                entry.unit.as_ref() == Some(unit)
                    || entry.identifier.as_ref() == Some(unit)
                    || entry
                        .unit
                        .as_deref()
                        .is_some_and(|actual| actual.strip_suffix(".service") == Some(unit))
            }))
            && self.priority.is_none_or(|level| entry.priority <= level)
            && self
                .since_us
                .is_none_or(|since| entry.timestamp_us >= Some(since))
            && self
                .until_us
                .is_none_or(|until| entry.timestamp_us.is_some_and(|ts| ts <= until))
            && self.grep.as_ref().is_none_or(|needle| {
                if self.grep_ignore_case {
                    entry
                        .message
                        .to_lowercase()
                        .contains(&needle.to_lowercase())
                } else {
                    entry.message.contains(needle)
                }
            })
    }
}

const PRIORITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

pub fn priority_name(priority: u8) -> &'static str {
    PRIORITIES
        .get(usize::from(priority))
        .copied()
        .unwrap_or("unknown")
}

pub fn parse_priority(arg: &str) -> Result<u8, String> {
    match arg.as_bytes() {
        [digit @ b'0'..=b'7'] => Ok(digit - b'0'),
        _ => PRIORITIES
            .iter()
            .position(|name| *name == arg)
            .map(|index| index as u8)
            .ok_or_else(|| format!("invalid priority {arg:?}")),
    }
}

pub fn format_entry(entry: &Entry, color: bool) -> String {
    let timestamp = entry
        .timestamp_us
        .map_or_else(|| "-".to_owned(), format_timestamp_us);
    let label = format!("[{}]", priority_name(entry.priority));
    let (timestamp, label) = if color {
        let style = match entry.priority {
            0..=3 => "\x1b[1;38;2;199;81;36m",
            4 => "\x1b[38;2;199;81;36m",
            5..=6 => "\x1b[38;2;46;139;122m",
            _ => "\x1b[2m",
        };
        (
            format!("\x1b[2m{timestamp}\x1b[0m"),
            format!("{style}{label}\x1b[0m"),
        )
    } else {
        (timestamp, label)
    };
    let unit = sanitize(
        entry
            .unit
            .as_deref()
            .or(entry.identifier.as_deref())
            .unwrap_or("-"),
    );
    let message = sanitize(&entry.message);
    match &entry.pid {
        Some(pid) => format!("{timestamp} {label} {unit}[{}]: {message}", sanitize(pid)),
        None => format!("{timestamp} {label} {unit}: {message}"),
    }
}

/// Replace control characters (except newline/tab) so journal data cannot
/// inject terminal escape sequences into text output.
fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' || !character.is_control() {
                character
            } else {
                '\u{fffd}'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_escapes() {
        let line = r#"{"MESSAGE":"\"\\\/\b\f\n\r\t\u0000\u00e9\uD83D\uDD25"}"#;
        assert_eq!(
            parse_json_line(line).unwrap().message,
            "\"\\/\x08\x0c\n\r\t\0é🔥"
        );
    }

    #[test]
    fn json_decodes_binary_and_repeated_field_values() {
        // Repeated values may mix strings and byte arrays; last wins.
        let entry = parse_json_line(r#"{"MESSAGE":["first",[65,10]]}"#).unwrap();
        assert_eq!(entry.message, "A\n");
        let entry = parse_json_line(r#"{"MESSAGE":[[65,10],"last"]}"#).unwrap();
        assert_eq!(entry.message, "last");
        let entry = parse_json_line(r#"{"MESSAGE":["a","b"]}"#).unwrap();
        assert_eq!(entry.message, "b");
        // A single byte array is one value, for MESSAGE and metadata alike.
        let entry = parse_json_line(r#"{"MESSAGE":[104,105]}"#).unwrap();
        assert_eq!(entry.message, "hi");
        let entry = parse_json_line(r#"{"SYSLOG_IDENTIFIER":[97,10],"MESSAGE":"ok"}"#).unwrap();
        assert_eq!(entry.identifier.as_deref(), Some("a\n"));
        assert_eq!(entry.message, "ok");
        // Repeated metadata decodes each element the same way.
        let entry = parse_json_line(r#"{"SYSLOG_IDENTIFIER":["old",[110,101,119]]}"#).unwrap();
        assert_eq!(entry.identifier.as_deref(), Some("new"));
        // The decoded message is visible to --grep.
        let entry = parse_json_line(r#"{"MESSAGE":["first",[76,105,110,107]]}"#).unwrap();
        let filter = Filter {
            grep: Some("Link".into()),
            ..Filter::default()
        };
        assert!(filter.matches(&entry));
        // Empty arrays: MESSAGE clears, metadata is left unset.
        let entry = parse_json_line(r#"{"MESSAGE":"x","MESSAGE":[]}"#).unwrap();
        assert_eq!(entry.message, "");
        let entry = parse_json_line(r#"{"SYSLOG_IDENTIFIER":[]}"#).unwrap();
        assert_eq!(entry.identifier, None);
        // Non-byte numbers are not decoded as bytes.
        for line in [
            r#"{"MESSAGE":[256]}"#,
            r#"{"MESSAGE":[-1]}"#,
            r#"{"MESSAGE":[1.5]}"#,
            r#"{"MESSAGE":[65,"x"]}"#,
        ] {
            assert_eq!(parse_json_line(line).unwrap().message, "", "{line}");
        }
    }

    #[test]
    fn json_rejects_malformed_syntax() {
        for line in [
            r#"{"MESSAGE":"\uD800"}"#,
            r#"{"MESSAGE":"\uDC00"}"#,
            r#"{"MESSAGE":"\uD800 \uDC00"}"#,
            r#"{"MESSAGE":"\x00"}"#,
            r#"{"unused":[1,]}"#,
            r#"{"unused":{"a":true,}}"#,
            r#"{"unused":01}"#,
            r#"{"unused":1e+}"#,
            r#"{"unused":- 1}"#,
            r#"{"MESSAGE":"good"} trailing"#,
        ] {
            assert!(parse_json_line(line).is_none(), "{line}");
        }
        assert!(parse_json_line("{\"MESSAGE\":\"raw\nnewline\"}").is_none());
    }

    #[test]
    fn json_skips_deep_values() {
        let line = format!(
            r#"{{"other":{}null{},"MESSAGE":"ok"}}"#,
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert_eq!(parse_json_line(&line).unwrap().message, "ok");
    }

    #[test]
    fn export_counts_bad_records_and_checks_binary_length() {
        let mut input =
            b"MESSAGE=before\n\nbad-key=value\nMESSAGE=skip\n\nMESSAGE=after\n\nMESSAGE\n".to_vec();
        input.extend_from_slice(&u64::MAX.to_le_bytes());
        let (entries, skipped) = parse_export(&input);
        assert_eq!(skipped, 2);
        assert_eq!(
            entries
                .into_iter()
                .map(|entry| entry.message)
                .collect::<Vec<_>>(),
            ["before", "after"]
        );
    }

    #[test]
    fn priority_names_roundtrip() {
        for level in 0..=7 {
            assert_eq!(parse_priority(priority_name(level)), Ok(level));
            assert_eq!(parse_priority(&level.to_string()), Ok(level));
        }
        for invalid in ["8", "-1", "error", ""] {
            assert!(parse_priority(invalid).is_err());
        }
    }

    #[test]
    fn text_output_sanitizes_controls_and_bare_unit_matches() {
        let entry = Entry {
            unit: Some("sshd.service".into()),
            message: "bad\x1b[31mred\0".into(),
            ..Entry::default()
        };
        let line = format_entry(&entry, false);
        assert!(!line.contains('\x1b') && !line.contains('\0'));
        assert!(line.contains('\u{fffd}'));
        let filter = Filter {
            units: vec!["sshd".into()],
            ..Filter::default()
        };
        assert!(filter.matches(&entry));
    }

    #[test]
    fn grep_case_modes() {
        let entry = Entry {
            message: "Link DOWN on eth0".into(),
            ..Entry::default()
        };
        let mut filter = Filter {
            grep: Some("link down".into()),
            ..Filter::default()
        };
        assert!(!filter.matches(&entry));
        filter.grep_ignore_case = true;
        assert!(filter.matches(&entry));
        filter.grep = Some("Link.*".into()); // literal, not regex
        assert!(!filter.matches(&entry));
    }

    #[test]
    fn defaults_and_missing_timestamp() {
        let entry = parse_json_line("{}").unwrap();
        assert_eq!(entry, Entry::default());
        assert_eq!(format_entry(&entry, false), "- [info] -: ");
        for filter in [
            Filter {
                since_us: Some(i64::MIN),
                ..Filter::default()
            },
            Filter {
                until_us: Some(i64::MAX),
                ..Filter::default()
            },
        ] {
            assert!(!filter.matches(&entry));
        }
    }
}
