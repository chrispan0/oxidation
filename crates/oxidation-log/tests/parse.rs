use std::io::Write;
use std::process::{Command, Stdio};

use oxidation_log::{
    detect_format, entry_to_json, format_entry, format_timestamp_us, parse_export, parse_json,
    parse_json_line, parse_time_arg, Entry, Filter, Format,
};

const JSON: &str = include_str!("fixtures/journal.json");
const EXPORT: &[u8] = include_bytes!("fixtures/journal.export");
const START: i64 = 1_709_164_800_000_000;

#[test]
fn json_fixture() {
    let (entries, skipped) = parse_json(JSON);
    assert_eq!(detect_format(JSON.as_bytes()), Format::Json);
    assert_eq!(detect_format(b" \t\r\n{}"), Format::Json);
    assert_eq!(skipped, 1);
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].timestamp_us, Some(START));
    assert_eq!(entries[0].unit.as_deref(), Some("sshd.service"));
    assert_eq!(entries[0].identifier.as_deref(), Some("sshd"));
    assert_eq!(entries[0].hostname.as_deref(), Some("oxidation"));
    assert_eq!(entries[0].pid.as_deref(), Some("412"));
    assert_eq!(
        entries[0].message,
        "Connection closed by \"operator\": café 🔥"
    );
    assert_eq!(entries[1].unit.as_deref(), Some("NetworkManager.service"));
    assert_eq!(entries[2].message, "Raw: \u{fffd}\n\0A");
    assert_eq!(entries[3].message, "device initialized");
}

#[test]
fn export_fixture() {
    let (entries, skipped) = parse_export(EXPORT);
    assert_eq!(detect_format(EXPORT), Format::Export);
    assert_eq!(skipped, 0);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.priority)
            .collect::<Vec<_>>(),
        [3, 4, 6, 7]
    );
    assert_eq!(entries[0].timestamp_us, Some(START));
    assert_eq!(entries[0].unit.as_deref(), Some("sshd.service"));
    assert_eq!(entries[1].unit.as_deref(), Some("NetworkManager.service"));
    assert_eq!(entries[2].message, "Raw: \u{fffd}\n\n\0A");
    assert_eq!(entries[2].pid.as_deref(), Some("219"));
}

#[test]
fn filters_match_both_unit_fields_and_combine() {
    let (entries, _) = parse_json(JSON);
    let filter = Filter {
        units: vec!["sshd".into(), "NetworkManager.service".into()],
        priority: Some(4),
        since_us: Some(START),
        until_us: Some(START + 1_000_000),
        grep: Some("closed".into()),
        grep_ignore_case: false,
    };
    assert!(filter.matches(&entries[0]));
    assert!(!filter.matches(&entries[1]));
    let mut filter = Filter {
        grep: None,
        ..filter
    };
    assert!(filter.matches(&entries[1]));
    filter.until_us = Some(START);
    assert!(!filter.matches(&entries[1]));
    filter.since_us = Some(START + 1);
    assert!(!filter.matches(&entries[0]));
    filter.since_us = None;
    filter.priority = Some(2);
    assert!(!filter.matches(&entries[0]));
    filter.priority = None;
    filter.units = vec!["ssh".into()];
    assert!(!filter.matches(&entries[0]));
    filter.units.clear();
    filter.grep = Some("Closed".into());
    assert!(!filter.matches(&entries[0]));
}

#[test]
fn parses_utc_and_relative_time() {
    for (input, expected) in [
        ("0", 0),
        ("-1", -1_000_000),
        ("1970-01-01", 0),
        ("1969-12-31T23:59:59Z", -1_000_000),
        ("2024-02-29", START),
        ("2024-02-29T12:34:56", START + 45_296_000_000),
        ("-30m", START - 1_800_000_000),
        ("-2h", START - 7_200_000_000),
        ("-1d", START - 86_400_000_000),
        ("-90s", START - 90_000_000),
    ] {
        assert_eq!(parse_time_arg(input, START), Ok(expected));
    }
    for invalid in [
        "2023-02-29",
        "1900-02-29",
        "2024-04-31",
        "2024-02-29T24:00:00",
        "2024-02-29T12:34:56+01:00",
        "-1w",
        "-+1s",
        "9223372036855",
    ] {
        assert!(parse_time_arg(invalid, START).is_err(), "{invalid}");
    }
}

#[test]
fn timestamp_roundtrip() {
    for input in [
        "1969-12-31T23:59:59Z",
        "1970-01-01T00:00:00Z",
        "2000-02-29T23:59:59Z",
        "2024-02-29T01:02:03Z",
        "2400-03-01T00:00:00Z",
    ] {
        let timestamp = parse_time_arg(input, 0).unwrap();
        assert_eq!(format_timestamp_us(timestamp), input.replace('T', " "));
    }
    assert_eq!(format_timestamp_us(-1), "1969-12-31 23:59:59Z");
}

#[test]
fn text_output_and_two_tone_colors() {
    let (entries, _) = parse_json(JSON);
    let plain = format_entry(&entries[1], false);
    assert_eq!(
        plain,
        "2024-02-29 00:00:01Z [warning] NetworkManager.service[509]: Link down\nRetry scheduled"
    );
    assert!(!plain.contains('\x1b'));
    for (entry, label) in entries.iter().zip([
        "\x1b[1;38;2;199;81;36m[err]\x1b[0m",
        "\x1b[38;2;199;81;36m[warning]\x1b[0m",
        "\x1b[38;2;46;139;122m[info]\x1b[0m",
        "\x1b[2m[debug]\x1b[0m",
    ]) {
        let colored = format_entry(entry, true);
        assert!(colored.starts_with("\x1b[2m2024"));
        assert!(colored.contains(label));
    }
    assert!(format_entry(&entries[3], false).ends_with("[debug] kernel: device initialized"));
}

#[test]
fn normalized_json_escapes_all_string_fields() {
    let entry = Entry {
        timestamp_us: Some(-1),
        unit: Some("\"quoted\"".into()),
        identifier: Some("path\\name".into()),
        hostname: Some("host\tname".into()),
        pid: Some("123".into()),
        message: "first\nsecond\r\0\u{001f}🔥".into(),
        ..Entry::default()
    };
    let json = entry_to_json(&entry);
    assert_eq!(json.lines().count(), 1);
    assert!(json.contains(r#""MESSAGE":"first\nsecond\r\u0000\u001f🔥""#));
    assert_eq!(parse_json_line(&json), Some(entry));
}

#[test]
fn cli_filters_before_tailing_and_skips_invalid_utf8() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxidation-log"))
        .args([
            "--file",
            "-",
            "--priority",
            "info",
            "-n",
            "1",
            "--output",
            "json",
            "--color",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(JSON.as_bytes()).unwrap();
    stdin.write_all(b"\xff\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    assert!(!stdout.contains('\x1b'));
    assert_eq!(parse_json_line(&stdout).unwrap().priority, 6);
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("skipped 2"));
}

#[test]
fn cli_stats_summarizes_only_the_last_matches() {
    let output = Command::new(env!("CARGO_BIN_EXE_oxidation-log"))
        .args([
            "--file",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/journal.json"),
            "--stats",
            "--output",
            "json",
            "--unit",
            "sshd",
            "--unit",
            "NetworkManager.service",
            "-p",
            "warning",
            "--since",
            "1709164800",
            "--until",
            "1709164801",
            "--grep",
            "e",
            "-n",
            "1",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        concat!(
            r#"{"total":1,"priorities":{"warning":1},"top_units":[{"unit":"NetworkManager.service","count":1}],"earliest_us":1709164801000000,"latest_us":1709164801000000}"#,
            "\n",
        )
    );
}

#[test]
fn cli_stats_and_follow_are_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_oxidation-log"))
        .args(["--stats", "--follow"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("--stats cannot be combined with --follow"));
}

/// The fake-journalctl-on-PATH route is honoured only unprivileged:
/// as root the binary takes journalctl from trusted system
/// directories and never from PATH (root guard), so these tests
/// cannot drive it under a root test runner.
fn euid_is_root() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .is_none_or(|euid| euid == "0")
}

/// A fake `journalctl` for PATH. It records its argv and prints `lines`,
/// or an endless stream of `Hit` messages when `lines` is empty.
fn fake_journalctl(name: &str, lines: &[&str]) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("oxlog-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let args = dir.join("args");
    let body = if lines.is_empty() {
        "while :; do printf '%s\\n' '{\"MESSAGE\":\"Hit\"}'; done".to_owned()
    } else {
        lines
            .iter()
            .map(|line| format!("printf '%s\\n' '{line}'"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let script = dir.join("journalctl");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{body}\n",
            args.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (dir, args)
}

#[test]
fn follow_composes_filters_and_passes_argv_literally() {
    if euid_is_root() {
        return;
    }
    let (dir, args) = fake_journalctl(
        "follow",
        &[
            r#"{"MESSAGE":"Link down","PRIORITY":"3","_SYSTEMD_UNIT":"a.service","__REALTIME_TIMESTAMP":"1700000001000000"}"#,
            r#"{"MESSAGE":"link DOWN","PRIORITY":"3","_SYSTEMD_UNIT":"a.service","__REALTIME_TIMESTAMP":"1700000001000000"}"#,
            r#"{"MESSAGE":"Link down","PRIORITY":"3","_SYSTEMD_UNIT":"b.service","__REALTIME_TIMESTAMP":"1700000001000000"}"#,
            r#"{"MESSAGE":"Link up","PRIORITY":"3","_SYSTEMD_UNIT":"a.service","__REALTIME_TIMESTAMP":"1700000001000000"}"#,
        ],
    );
    let output = Command::new(env!("CARGO_BIN_EXE_oxidation-log"))
        .args([
            "--follow",
            "--grep",
            "link down",
            "--grep-ignore-case",
            "--unit",
            "a.service",
            "--unit",
            "x;id",
            "-p",
            "err",
            "--since",
            "1700000000",
            "--no-color",
        ])
        .env("PATH", &dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 2, "{stdout}");
    assert!(stdout.contains("Link down") && stdout.contains("link DOWN"));
    let args = std::fs::read_to_string(args).unwrap();
    let args: Vec<_> = args.lines().collect();
    assert!(args.contains(&"-f"), "{args:?}");
    // Units go upstream as literal match terms, never via `-u` or a shell.
    assert!(args.contains(&"SYSLOG_IDENTIFIER=x;id"), "{args:?}");
    assert!(!args.contains(&"-u"), "{args:?}");
    assert!(args
        .windows(2)
        .any(|pair| pair == ["--since", "@1700000000"]));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn follow_exits_zero_when_reader_closes_pipe() {
    use std::io::BufRead;
    if euid_is_root() {
        return;
    }
    let (dir, _) = fake_journalctl("pipe", &[]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxidation-log"))
        .args(["--follow", "--grep", "Hit"])
        .env("PATH", &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    // The temporary reader owns the pipe and is dropped here, so the next write is EPIPE.
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    assert!(first.contains("Hit"));
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    std::fs::remove_dir_all(dir).unwrap();
}
