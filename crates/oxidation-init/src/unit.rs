//! Explicitly loaded systemd service unit subset.

use crate::spec::{
    parse_start_limit_burst, validate_restart_delay, validate_start_timeout, RestartPolicy,
    ServiceSpec,
};
use std::{mem, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub struct ParseOutcome {
    pub spec: ServiceSpec,
    pub warnings: Vec<String>,
}

/// Parse one unit, using its filename or service name as the supervisor name.
pub fn parse_unit(name: &str, text: &str) -> Result<ParseOutcome, String> {
    let name = name.strip_suffix(".service").unwrap_or(name);
    if name.is_empty() || name.contains(|ch: char| ch.is_whitespace() || ch.is_control()) {
        return Err(format!("invalid service name {name:?}"));
    }
    let mut spec = ServiceSpec::new(name);
    let mut warnings = Vec::new();
    parse_directives(name, text, |line, section, key, value| {
        match (section, key) {
            ("Unit", "After" | "Before" | "Requires" | "Wants") => {
                let dependencies = match key {
                    "After" => &mut spec.after,
                    "Before" => &mut spec.before,
                    "Requires" => &mut spec.requires,
                    _ => &mut spec.wants,
                };
                if value.is_empty() {
                    dependencies.clear();
                }
                dependencies.extend(
                    value
                        .split_whitespace()
                        .filter_map(|entry| entry.strip_suffix(".service"))
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned),
                );
            }
            ("Unit", "StartLimitBurst") => {
                spec.start_limit_burst = parse_start_limit_burst(value)
                    .ok_or_else(|| format!("invalid StartLimitBurst={value}"))?;
            }
            ("Unit", "StartLimitIntervalSec") => {
                spec.start_limit_interval = parse_duration(value)
                    .ok_or_else(|| format!("invalid StartLimitIntervalSec={value}"))?;
            }
            ("Service", "ExecStart") => {
                if !spec.argv.is_empty() {
                    return Err("multiple ExecStart directives are unsupported".into());
                }
                spec.argv = parse_exec_start(value)?;
            }
            ("Service", "Restart") => {
                spec.restart = match value {
                    "no" => RestartPolicy::No,
                    "on-failure" => RestartPolicy::OnFailure,
                    "always" => RestartPolicy::Always,
                    _ => return Err(format!("unsupported Restart={value}")),
                };
            }
            ("Service", "RestartSec") => {
                let duration =
                    parse_duration(value).ok_or_else(|| format!("invalid RestartSec={value}"))?;
                spec.restart_delay = validate_restart_delay(duration)
                    .map_err(|error| format!("invalid RestartSec={value}: {error}"))?;
            }
            ("Service", "WatchdogSec") => {
                let duration =
                    parse_duration(value).ok_or_else(|| format!("invalid WatchdogSec={value}"))?;
                spec.watchdog = (!duration.is_zero()).then_some(duration);
            }
            ("Service", "TimeoutStartSec") => {
                let duration = parse_duration(value)
                    .ok_or_else(|| format!("invalid TimeoutStartSec={value}"))?;
                spec.start_timeout = validate_start_timeout(duration)
                    .map_err(|error| format!("invalid TimeoutStartSec={value}: {error}"))?;
            }
            // Only the default is implemented: datagrams are accepted from the
            // service's main PID. Anything wider must not be silently narrowed.
            ("Service", "NotifyAccess") if value == "main" => {}
            ("Service", "NotifyAccess") => {
                return Err(format!("unsupported NotifyAccess={value}"));
            }
            ("Service", "X-OxidationSession") => {
                spec.session = value
                    .parse()
                    .map_err(|_| format!("invalid X-OxidationSession={value}"))?;
            }
            ("Service", "Type") if matches!(value, "simple" | "notify") => {
                spec.notify = value == "notify";
            }
            ("Service", "Type") => return Err(format!("unsupported Type={value}")),
            ("Unit", "Description") | ("Install", "WantedBy") => {}
            _ => warnings.push(format!(
                "{name}:{line}: ignored [{section}] directive {key}"
            )),
        }
        Ok(())
    })?;
    if spec.argv.is_empty() {
        return Err(format!("{name}: missing [Service] ExecStart"));
    }
    Ok(ParseOutcome { spec, warnings })
}

pub(crate) fn parse_directives(
    name: &str,
    text: &str,
    mut parse: impl FnMut(usize, &str, &str, &str) -> Result<(), String>,
) -> Result<(), String> {
    let mut section = "";
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let line_number = index + 1;
        let error = |message: &str| format!("{name}:{line_number}: {message}");
        if line.ends_with('\\') {
            return Err(error("line continuations are unsupported"));
        }
        if let Some(header) = line.strip_prefix('[') {
            section = header
                .strip_suffix(']')
                .filter(|header| !header.is_empty() && !header.contains(['[', ']']))
                .ok_or_else(|| error("invalid section header"))?;
            continue;
        }
        if section.is_empty() {
            return Err(error("directive outside a section"));
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| error("expected key=value"))?;
        let (key, value) = (key.trim(), value.trim());
        if key.is_empty() {
            return Err(error("empty directive name"));
        }
        parse(line_number, section, key, value).map_err(|message| error(&message))?;
    }
    Ok(())
}

fn parse_exec_start(value: &str) -> Result<Vec<String>, String> {
    let mut argv = Vec::new();
    let mut argument = String::new();
    let mut quoted = false;
    let mut started = false;
    for ch in value.chars() {
        match ch {
            ';' | '|' | '&' | '$' | '`' => {
                return Err(format!(
                    "ExecStart contains unsupported shell metacharacter {ch:?}"
                ));
            }
            '%' => return Err("ExecStart contains an unsupported % specifier".into()),
            '\\' | '\0' => return Err(format!("ExecStart contains unsupported character {ch:?}")),
            '\'' if !quoted => return Err("ExecStart only supports double quotes".into()),
            '"' => {
                quoted = !quoted;
                started = true;
            }
            ch if ch.is_whitespace() && !quoted => {
                if started {
                    argv.push(mem::take(&mut argument));
                    started = false;
                }
            }
            _ => {
                argument.push(ch);
                started = true;
            }
        }
    }
    if quoted {
        return Err("ExecStart has an unclosed double quote".into());
    }
    if started {
        argv.push(argument);
    }
    let program = argv
        .first()
        .filter(|program| !program.is_empty())
        .ok_or("ExecStart requires an executable")?;
    if program.starts_with(['-', '@', '+', '!', ':']) {
        return Err(format!("unsupported ExecStart prefix in {program:?}"));
    }
    Ok(argv)
}

fn parse_duration(value: &str) -> Option<Duration> {
    if let Some(milliseconds) = value.strip_suffix("ms") {
        return Some(Duration::from_millis(milliseconds.parse().ok()?));
    }
    if let Some(minutes) = value.strip_suffix("min") {
        return Some(Duration::from_secs(
            minutes.parse::<u64>().ok()?.checked_mul(60)?,
        ));
    }
    Some(Duration::from_secs(
        value.strip_suffix('s').unwrap_or(value).parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_limit_directives_are_validated() {
        for (value, expected) in [
            ("0", Duration::ZERO),
            ("10", Duration::from_secs(10)),
            ("200ms", Duration::from_millis(200)),
            ("1min", Duration::from_secs(60)),
        ] {
            let text = format!("[Unit]\nStartLimitBurst=3\nStartLimitIntervalSec={value}\n[Service]\nExecStart=cmd");
            let outcome = parse_unit("worker", &text).unwrap();
            assert!(outcome.warnings.is_empty());
            assert_eq!(outcome.spec.start_limit_burst, 3);
            assert_eq!(outcome.spec.start_limit_interval, expected);
        }
        for (key, value) in [
            ("StartLimitBurst", "0"),
            ("StartLimitBurst", "-1"),
            ("StartLimitBurst", "4294967296"),
            ("StartLimitIntervalSec", "-1"),
            ("StartLimitIntervalSec", "soon"),
            ("StartLimitIntervalSec", "18446744073709551615min"),
        ] {
            let text = format!("[Unit]\n{key}={value}\n[Service]\nExecStart=cmd");
            assert!(parse_unit("worker", &text)
                .unwrap_err()
                .contains(&format!("worker:2: invalid {key}=")));
        }
    }

    #[test]
    fn parses_service_unit_subset() {
        let outcome = parse_unit(
            "worker.service",
            r#"
# Worker unit
[Unit]
Description=Worker
After=network.target prep.service
After=cache.service
Requires=prep.service
Wants=metrics.service worker.socket

[Service]
Type=notify
ExecStart=/bin/worker --label "two words" "" key="two words"
Restart=always
RestartSec=250ms
WatchdogSec=2min
X-OxidationSession=true
Environment=DEMO=1

[Install]
WantedBy=multi-user.target
"#,
        )
        .unwrap();
        let service = outcome.spec;
        assert_eq!(service.name, "worker");
        assert_eq!(
            service.argv,
            ["/bin/worker", "--label", "two words", "", "key=two words"]
        );
        assert!(service.notify);
        assert_eq!(service.after, ["prep", "cache"]);
        assert_eq!(service.requires, ["prep"]);
        assert_eq!(service.wants, ["metrics"]);
        assert_eq!(service.restart, RestartPolicy::Always);
        assert_eq!(service.restart_delay, Duration::from_millis(250));
        assert_eq!(service.watchdog, Some(Duration::from_secs(120)));
        assert!(service.session);
        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].contains("ignored [Service] directive Environment"));
    }

    #[test]
    fn rejects_unsupported_exec_start_and_type() {
        for (directive, expected) in [
            ("ExecStart=cmd \"open", "unclosed double quote"),
            ("ExecStart=\"\" arg", "requires an executable"),
            ("ExecStart=-cmd", "unsupported ExecStart prefix"),
            ("ExecStart=@cmd", "unsupported ExecStart prefix"),
            ("ExecStart=+cmd", "unsupported ExecStart prefix"),
            ("ExecStart=cmd %n", "unsupported % specifier"),
            ("ExecStart=cmd\nExecStart=other", "multiple ExecStart"),
            ("ExecStart=cmd\nType=forking", "unsupported Type=forking"),
            ("Type=simple", "missing [Service] ExecStart"),
            ("ExecStart=cmd\nRestart=on-abort", "unsupported Restart"),
        ] {
            let error = parse_unit("worker", &format!("[Service]\n{directive}")).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        for ch in [';', '|', '&', '$', '`'] {
            let error =
                parse_unit("worker", &format!("[Service]\nExecStart=cmd \"{ch}\"")).unwrap_err();
            assert!(error.contains("shell metacharacter"), "{error}");
        }
    }

    #[test]
    fn notify_readiness_directives_are_validated() {
        let text = "[Unit]\nBefore=web.service db.target\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=1500ms\nExecStart=cmd";
        let outcome = parse_unit("api", text).unwrap();
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(outcome.spec.notify);
        assert_eq!(outcome.spec.before, ["web"]);
        assert_eq!(outcome.spec.start_timeout, Duration::from_millis(1500));
        let simple = parse_unit("api", "[Service]\nType=simple\nExecStart=cmd").unwrap();
        assert!(!simple.spec.notify);
        assert_eq!(
            simple.spec.start_timeout,
            crate::spec::DEFAULT_START_TIMEOUT
        );
        let zero = parse_unit("api", "[Service]\nTimeoutStartSec=0\nExecStart=cmd").unwrap();
        assert_eq!(zero.spec.start_timeout, Duration::ZERO);
        for (directive, expected) in [
            ("TimeoutStartSec=2h", "invalid TimeoutStartSec"),
            ("TimeoutStartSec=61min", "invalid TimeoutStartSec"),
            ("TimeoutStartSec=-1", "invalid TimeoutStartSec"),
            ("NotifyAccess=all", "unsupported NotifyAccess=all"),
            ("NotifyAccess=none", "unsupported NotifyAccess=none"),
        ] {
            let error =
                parse_unit("api", &format!("[Service]\nExecStart=cmd\n{directive}")).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn restart_sec_is_validated() {
        for (input, millis) in [("2", 2000), ("2s", 2000), ("50ms", 50), ("1min", 60_000)] {
            let text = format!("[Service]\nExecStart=cmd\nRestartSec={input}");
            let spec = parse_unit("worker", &text).unwrap().spec;
            assert_eq!(spec.restart_delay, Duration::from_millis(millis), "{input}");
        }
        // Zero (tight respawn loop, no rate-limit window yet) and over-cap
        // values are rejected instead of silently honoured.
        for input in ["0", "0s", "61min", "-1s", "5h"] {
            let text = format!("[Service]\nExecStart=cmd\nRestartSec={input}");
            assert!(
                parse_unit("worker", &text)
                    .unwrap_err()
                    .contains("invalid RestartSec"),
                "{input}"
            );
        }
    }

    #[test]
    fn parses_watchdog_units_and_rejects_bad_values() {
        for (input, millis) in [("2", 2000), ("2s", 2000), ("50ms", 50), ("3min", 180_000)] {
            let text = format!("[Service]\nExecStart=cmd\nWatchdogSec={input}");
            let spec = parse_unit("worker", &text).unwrap().spec;
            assert_eq!(spec.watchdog, Some(Duration::from_millis(millis)));
        }
        let disabled = parse_unit("worker", "[Service]\nExecStart=cmd\nWatchdogSec=0s").unwrap();
        assert_eq!(disabled.spec.watchdog, None);
        for input in ["-1s", "5h", "18446744073709551615min"] {
            let text = format!("[Service]\nExecStart=cmd\nWatchdogSec={input}");
            assert!(parse_unit("worker", &text)
                .unwrap_err()
                .contains("invalid WatchdogSec"));
        }
    }
}
