//! Explicitly loaded systemd service unit subset.

use crate::{
    cgroup::valid_service_name,
    condition::parse_condition,
    signals::Signal,
    spec::{
        parse_id, parse_start_limit_burst, validate_restart_delay, validate_start_timeout,
        validate_stop_timeout, RestartPolicy, ServiceSpec,
    },
};
use std::{
    mem,
    path::{Component, Path, PathBuf},
    time::Duration,
};

#[derive(Debug, PartialEq, Eq)]
pub struct ParseOutcome {
    pub spec: ServiceSpec,
    pub warnings: Vec<String>,
}

/// Most ignored-directive warnings a unit/timer parse returns,
/// truncation summary included. One warning per ignored line
/// would let a hostile unit file dictate the diagnostic count
/// (and the caller's stderr volume); past the cap warnings are
/// counted, not formatted or stored.
pub(crate) const MAX_WARNINGS: usize = 64;

#[derive(Default)]
pub(crate) struct BoundedWarnings {
    warnings: Vec<String>,
    suppressed: usize,
}

impl BoundedWarnings {
    pub(crate) fn push(&mut self, warning: impl FnOnce() -> String) {
        if self.warnings.len() < MAX_WARNINGS - 1 {
            self.warnings.push(warning());
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
        }
    }

    pub(crate) fn finish(mut self, name: &str) -> Vec<String> {
        if self.suppressed > 0 {
            self.warnings.push(format!(
                "{name}: ... and {} more ignored directives (warnings truncated at \
                 {MAX_WARNINGS} entries)",
                self.suppressed
            ));
        }
        self.warnings
    }
}

/// Parse one unit, using its filename or service name as the supervisor name.
pub fn parse_unit(name: &str, text: &str) -> Result<ParseOutcome, String> {
    let name = name.strip_suffix(".service").unwrap_or(name);
    if !valid_service_name(name) {
        return Err(format!("invalid service name {name:?}"));
    }
    let mut spec = ServiceSpec::new(name);
    let mut warnings = BoundedWarnings::default();
    parse_directives(name, text, |line, section, key, value| {
        let timeout = |validate: fn(Duration) -> Result<Duration, String>| {
            let duration = parse_duration(value).ok_or_else(|| format!("invalid {key}={value}"))?;
            validate(duration).map_err(|error| format!("invalid {key}={value}: {error}"))
        };
        match (section, key) {
            ("Unit", "After" | "Before" | "Requires" | "Wants") => {
                // Requires= is a hard dependency: an entry this subset cannot
                // model (target, socket, suffixless name) must not be dropped.
                if let Some(entry) = value.split_whitespace().find(|entry| {
                    key == "Requires" && entry.strip_suffix(".service").is_none_or(str::is_empty)
                }) {
                    return Err(format!(
                        "unsupported Requires={entry}: only .service units are supported"
                    ));
                }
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
            ("Service", "WatchdogSignal") => {
                spec.watchdog_signal = match value {
                    "SIGABRT" => Signal::Abrt,
                    "SIGQUIT" => Signal::Quit,
                    "SIGTERM" => Signal::Term,
                    "SIGKILL" => Signal::Kill,
                    _ => return Err(format!("unsupported WatchdogSignal={value}")),
                };
            }
            (_, "WatchdogSignal") => return Err("WatchdogSignal requires [Service]".into()),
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
            ("Service", "TimeoutStopSec") => {
                spec.stop_timeout = Some(timeout(validate_stop_timeout)?)
            }
            ("Service", "KillSignal") => {
                // Empty value resets to the default, as in systemd.
                spec.stop_signal = if value.is_empty() {
                    None
                } else {
                    Some(
                        Signal::from_name(value)
                            .filter(|signal| signal.is_stop_signal())
                            .ok_or_else(|| format!("unsupported KillSignal={value}"))?,
                    )
                };
            }
            (_, "KillSignal") => return Err("KillSignal requires [Service]".into()),
            ("Service", "TimeoutSec") => {
                spec.start_timeout = timeout(validate_start_timeout)?;
                spec.stop_timeout = Some(timeout(validate_stop_timeout)?);
            }
            ("Service", "SuccessExitStatus") => spec
                .success_exit_status
                .extend_from(value)
                .map_err(|error| format!("invalid {key}=: {error}"))?,
            ("Service", "RestartPreventExitStatus") => spec
                .restart_prevent_exit_status
                .extend_from(value)
                .map_err(|error| format!("invalid {key}=: {error}"))?,
            ("Service", "Environment") => spec.environment.extend_from_directive(value)?,
            ("Service", "EnvironmentFile") if value.is_empty() => spec.environment_files.clear(),
            ("Service", "EnvironmentFile") => spec
                .environment_files
                .push(optional_absolute_path(key, value)?),
            ("Service", "WorkingDirectory") => {
                spec.working_directory = (!value.is_empty())
                    .then(|| optional_absolute_path(key, value))
                    .transpose()?;
            }
            ("Service", "User" | "Group") => {
                let id = (!value.is_empty())
                    .then(|| {
                        parse_id(value).ok_or_else(|| {
                            format!("unsupported {key}={value}: only numeric ids are supported (no NSS lookup)")
                        })
                    })
                    .transpose()?;
                if key == "User" {
                    spec.user = id;
                } else {
                    spec.group = id;
                }
            }
            ("Unit", _) if key.starts_with("Condition") || key.starts_with("Assert") => {
                match parse_condition(key, value)? {
                    Some(condition) => spec.conditions.push(condition),
                    // The empty assignment resets conditions (or asserts).
                    None => {
                        let assert = key.starts_with("Assert");
                        spec.conditions
                            .retain(|condition| condition.assert != assert);
                    }
                }
            }
            ("Unit", "Description") | ("Install", "WantedBy") => {}
            _ if refused_directive(key) => {
                return Err(format!(
                    "unsupported [{section}] {key}=: ignoring it would run the service with fewer restrictions or guards than requested"
                ));
            }
            _ => warnings.push(|| format!("{name}:{line}: ignored [{section}] directive {key}")),
        }
        Ok(())
    })?;
    if spec.argv.is_empty() {
        return Err(format!("{name}: missing [Service] ExecStart"));
    }
    // Without NSS the primary group is unknown; keeping the supervisor's
    // (often root) group would be a silent privilege leak.
    if spec.user.is_some_and(|uid| uid != 0) && spec.group.is_none() {
        return Err(format!("{name}: User= needs an explicit numeric Group="));
    }
    Ok(ParseOutcome {
        spec,
        warnings: warnings.finish(name),
    })
}

/// Directives outside the subset that restrict credentials, sandboxing,
/// capabilities, or resources, run extra commands, gate startup, or add
/// hard dependencies. Ignoring one would start the service with more
/// privilege or fewer guards than written, so they are errors, not warnings.
fn refused_directive(key: &str) -> bool {
    const PREFIXES: [&str; 18] = [
        "SocketBind",
        "Condition",
        "Assert",
        "Exec",
        "Protect",
        "Private",
        "Restrict",
        "Limit",
        "SystemCall",
        "Capability",
        "IPAddress",
        "Device",
        "Bind",
        "Root",
        "Memory",
        "LoadCredential",
        "SetCredential",
        "ImportCredential",
    ];
    const EXACT: [&str; 30] = [
        "DynamicUser",
        "SupplementaryGroups",
        "AmbientCapabilities",
        "NoNewPrivileges",
        "SecureBits",
        "ReadOnlyPaths",
        "ReadWritePaths",
        "InaccessiblePaths",
        "NoExecPaths",
        "TemporaryFileSystem",
        "LockPersonality",
        "SELinuxContext",
        "AppArmorProfile",
        "SmackProcessLabel",
        "UMask",
        "PAMName",
        "PassEnvironment",
        "UnsetEnvironment",
        "NetworkNamespacePath",
        "RemoveIPC",
        "KeyringMode",
        "Personality",
        "Delegate",
        "Slice",
        "CPUQuota",
        "CPUWeight",
        "TasksMax",
        "Requisite",
        "Conflicts",
        "RequiresMountsFor",
    ];
    // No reload operation exists, so ignoring ExecReload= never changes
    // start or stop behaviour; *Accounting= only toggles bookkeeping.
    key != "ExecReload"
        && !key.ends_with("Accounting")
        && (EXACT.contains(&key) || PREFIXES.iter().any(|prefix| key.starts_with(prefix)))
}

/// `[-]/absolute/path` without `..` components or `%` specifiers; a `-`
/// prefix marks it optional.
fn optional_absolute_path(key: &str, value: &str) -> Result<(PathBuf, bool), String> {
    let (optional, path) = value
        .strip_prefix('-')
        .map_or((false, value), |path| (true, path));
    let path = Path::new(path);
    if !path.is_absolute()
        || value.contains('%')
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(format!(
            "unsupported {key}={value}: needs an absolute path without '..' or % specifiers"
        ));
    }
    Ok((path.to_owned(), optional))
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
SyslogIdentifier=worker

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
        assert_eq!(service.environment.0, [("DEMO".to_owned(), "1".to_owned())]);
        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].contains("ignored [Service] directive SyslogIdentifier"));
    }

    #[test]
    fn ignored_directive_warnings_are_bounded() {
        let mut text = String::from("[Service]\nExecStart=cmd\n");
        for i in 0..500 {
            text.push_str(&format!("Bogus{i}=x\n"));
        }
        let outcome = parse_unit("worker", &text).unwrap();
        assert_eq!(
            outcome.warnings.len(),
            MAX_WARNINGS,
            "{:?}",
            outcome.warnings
        );
        let summary = outcome.warnings.last().unwrap();
        assert!(
            summary.contains("more ignored directives") && summary.contains("truncated"),
            "{summary}"
        );
    }

    fn unit_error(directives: &str) -> String {
        parse_unit("worker", &format!("[Service]\nExecStart=cmd\n{directives}")).unwrap_err()
    }

    #[test]
    fn refuses_directives_that_would_weaken_confinement_or_start_guards() {
        for directive in [
            "User=example",
            "User=root",
            "User=+5",
            "User=4294967295",
            "Group=wheel",
            "DynamicUser=yes",
            "SupplementaryGroups=wheel",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=CAP_NET_ADMIN",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "ProtectSystem=strict",
            "PrivateTmp=yes",
            "RestrictNamespaces=yes",
            "SystemCallFilter=@system-service",
            "ReadOnlyPaths=/etc",
            "RootDirectory=/srv/root",
            "BindPaths=/a:/b",
            "LimitCORE=0",
            "MemoryMax=512M",
            "TasksMax=64",
            "DeviceAllow=/dev/null rw",
            "IPAddressDeny=any",
            "SocketBindDeny=any",
            "SocketBindAllow=tcp:80",
            "SELinuxContext=system_u:system_r:svc_t:s0",
            "UMask=0077",
            "LoadCredential=token:/etc/token",
            "PassEnvironment=HOME",
            "ExecStartPre=/bin/check",
            "ExecCondition=/bin/check",
            "ExecStop=/bin/stop",
            "ExecStopPost=/bin/cleanup",
            "ConditionPathExists=/etc/x",
        ] {
            let error = unit_error(directive);
            let key = directive.split_once('=').unwrap().0;
            assert!(error.contains(key), "{directive}: {error}");
            assert!(error.starts_with("worker:3: "), "{directive}: {error}");
        }
        for directive in [
            "BindsTo=db.service",
            "Requisite=db.service",
            "Conflicts=other.service",
            "RequiresMountsFor=/var",
            "ConditionVirtualization=vm",
            "AssertKernelVersion=>=6",
        ] {
            let error = parse_unit(
                "worker",
                &format!("[Unit]\n{directive}\n[Service]\nExecStart=cmd"),
            )
            .unwrap_err();
            assert!(error.starts_with("worker:2: "), "{directive}: {error}");
        }
        // Reload is never performed and accounting is bookkeeping: warn only.
        let outcome = parse_unit(
            "worker",
            "[Service]\nExecStart=cmd\nExecReload=/bin/kill -HUP\nMemoryAccounting=yes\nNice=5",
        )
        .unwrap();
        assert_eq!(outcome.warnings.len(), 3, "{:?}", outcome.warnings);
    }

    #[test]
    fn requires_accepts_only_service_units() {
        for value in ["network-online.target", "db", ".service", "db.socket"] {
            let error = parse_unit(
                "worker",
                &format!("[Unit]\nRequires=db.service {value}\n[Service]\nExecStart=cmd"),
            )
            .unwrap_err();
            assert!(
                error.contains(&format!("unsupported Requires={value}")),
                "{error}"
            );
        }
        // Ordering and soft dependencies on other unit types stay skipped.
        let spec = parse_unit(
            "worker",
            "[Unit]\nAfter=network.target db.service\nWants=x.socket\n[Service]\nExecStart=cmd",
        )
        .unwrap()
        .spec;
        assert_eq!(spec.after, ["db"]);
        assert!(spec.wants.is_empty());
    }

    #[test]
    fn rejects_unsafe_service_names() {
        for name in ["../x.service", "a b", "a/b", "a..b", "x\u{0}", ""] {
            assert!(parse_unit(name, "[Service]\nExecStart=cmd")
                .unwrap_err()
                .contains("invalid service name"));
        }
        assert!(parse_unit("getty@tty1.service", "[Service]\nExecStart=cmd").is_ok());
    }

    #[test]
    fn exec_environment_directives() {
        let spec = parse_unit(
            "worker",
            "[Service]\nExecStart=cmd\nEnvironment=A=1 \"B=two words\"\nEnvironment=A=3\nEnvironmentFile=/etc/a.env\nEnvironmentFile=-/etc/b.env\nWorkingDirectory=-/srv/app\nUser=1000\nGroup=1000",
        )
        .unwrap()
        .spec;
        assert_eq!(
            spec.environment.0,
            [("B", "two words"), ("A", "3")].map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
        assert_eq!(
            spec.environment_files,
            [
                (PathBuf::from("/etc/a.env"), false),
                (PathBuf::from("/etc/b.env"), true)
            ]
        );
        assert_eq!(spec.working_directory, Some(("/srv/app".into(), true)));
        assert_eq!((spec.user, spec.group), (Some(1000), Some(1000)));
        // Empty assignments reset.
        let reset = parse_unit(
            "worker",
            "[Service]\nExecStart=cmd\nEnvironment=A=1\nEnvironment=\nEnvironmentFile=/a\nEnvironmentFile=\nWorkingDirectory=/srv\nWorkingDirectory=\nUser=5\nUser=",
        )
        .unwrap()
        .spec;
        assert!(reset.environment.0.is_empty() && reset.environment_files.is_empty());
        assert_eq!((reset.working_directory, reset.user), (None, None));
        // Root without a group keeps the supervisor's group, which is root's.
        assert_eq!(
            parse_unit("worker", "[Service]\nExecStart=cmd\nUser=0")
                .unwrap()
                .spec
                .user,
            Some(0)
        );
        for (directive, expected) in [
            ("User=1000", "User= needs an explicit numeric Group="),
            ("EnvironmentFile=relative.env", "absolute path"),
            ("EnvironmentFile=-", "absolute path"),
            ("EnvironmentFile=/etc/%n.env", "absolute path"),
            ("WorkingDirectory=~", "absolute path"),
            ("WorkingDirectory=/srv/../etc", "absolute path"),
            (
                "Environment=NOTIFY_SOCKET=/tmp/x",
                "NOTIFY_SOCKET is reserved",
            ),
            ("Environment=hunter2", "assignment 1: expected KEY=VALUE"),
        ] {
            let error = unit_error(directive);
            assert!(error.contains(expected), "{directive}: {error}");
        }
        assert!(!unit_error("Environment=hunter2").contains("hunter2"));
    }

    #[test]
    fn stop_timeout_and_exit_status_directives() {
        let spec = parse_unit(
            "worker",
            "[Service]\nExecStart=cmd\nTimeoutStopSec=250ms\nSuccessExitStatus=3 SIGUSR1\nSuccessExitStatus=4\nRestartPreventExitStatus=7",
        )
        .unwrap()
        .spec;
        assert_eq!(spec.stop_timeout, Some(Duration::from_millis(250)));
        let kill = parse_unit(
            "worker",
            "[Service]\nExecStart=cmd\nKillSignal=SIGINT\nKillSignal=",
        )
        .unwrap()
        .spec;
        assert_eq!(kill.stop_signal, None, "empty KillSignal= resets");
        let kill = parse_unit("worker", "[Service]\nExecStart=cmd\nKillSignal=SIGUSR1")
            .unwrap()
            .spec;
        assert_eq!(kill.stop_signal, Some(Signal::Usr1));
        for directive in ["KillSignal=SIGCHLD", "KillSignal=nope", "KillSignal=15"] {
            assert!(
                unit_error(directive).contains("unsupported KillSignal="),
                "{directive}"
            );
        }
        let misplaced = parse_unit(
            "worker",
            "[Unit]\nKillSignal=SIGINT\n[Service]\nExecStart=cmd",
        );
        assert!(misplaced.unwrap_err().contains("KillSignal requires"));
        assert_eq!(spec.success_exit_status.codes, [3, 4]);
        assert_eq!(spec.success_exit_status.signals.len(), 1);
        assert_eq!(spec.restart_prevent_exit_status.codes, [7]);
        let both = parse_unit("worker", "[Service]\nExecStart=cmd\nTimeoutSec=2s")
            .unwrap()
            .spec;
        assert_eq!(both.start_timeout, Duration::from_secs(2));
        assert_eq!(both.stop_timeout, Some(Duration::from_secs(2)));
        for (directive, expected) in [
            ("TimeoutStopSec=0", "invalid TimeoutStopSec=0"),
            ("TimeoutStopSec=2h", "invalid TimeoutStopSec=2h"),
            ("TimeoutStopSec=soon", "invalid TimeoutStopSec=soon"),
            ("TimeoutSec=0", "invalid TimeoutSec=0"),
            ("SuccessExitStatus=TEMPFAIL", "invalid SuccessExitStatus="),
            (
                "RestartPreventExitStatus=300",
                "invalid RestartPreventExitStatus=",
            ),
        ] {
            let error = unit_error(directive);
            assert!(error.contains(expected), "{directive}: {error}");
        }
    }

    #[test]
    fn condition_directives_accumulate_and_reset() {
        let text = "[Unit]\nConditionPathExists=/a\nConditionPathExists=\nConditionPathIsDirectory=|/b\nAssertArchitecture=native\nAssertPathExists=/c\nAssertPathExists=\n[Service]\nExecStart=cmd";
        let conditions = parse_unit("worker", text).unwrap().spec.conditions;
        assert_eq!(conditions.len(), 1);
        assert!(conditions[0].trigger && !conditions[0].assert);
        let error = parse_unit(
            "worker",
            "[Unit]\nConditionPathExists=rel\n[Service]\nExecStart=cmd",
        )
        .unwrap_err();
        assert!(
            error.contains("worker:2: ConditionPathExists= needs an absolute path"),
            "{error}"
        );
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
    fn watchdog_signal_accepts_supported_names_and_rejects_other_values() {
        for signal in [Signal::Abrt, Signal::Quit, Signal::Term, Signal::Kill] {
            let unit = format!(
                "[Service]\nExecStart=/bin/true\nWatchdogSignal={}",
                signal.name()
            );
            let parsed = parse_unit("worker", &unit).unwrap();
            assert_eq!(parsed.spec.watchdog_signal, signal);
            assert!(parsed.warnings.is_empty());
        }
        for value in ["", "15", "SIGSTOP", "SIGCHLD", "SIGTERM SIGKILL"] {
            let unit = format!(
                "[Service]\nExecStart=/bin/true\nWatchdogSignal={value}\nWatchdogSignal=SIGTERM"
            );
            assert!(parse_unit("worker", &unit)
                .unwrap_err()
                .contains("WatchdogSignal"));
        }
        let misplaced = "[Unit]\nWatchdogSignal=SIGTERM\n[Service]\nExecStart=/bin/true";
        assert!(parse_unit("worker", misplaced)
            .unwrap_err()
            .contains("requires [Service]"));
        let default = parse_unit("worker", "[Service]\nExecStart=/bin/true").unwrap();
        assert_eq!(default.spec.watchdog_signal, Signal::Kill);
    }

    #[test]
    fn omitted_restart_defaults_to_no() {
        let spec = parse_unit("worker", "[Service]\nExecStart=/bin/false")
            .unwrap()
            .spec;
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(spec.restart, RestartPolicy::No);
        assert!(!spec.restarts_after(std::process::ExitStatus::from_raw(1 << 8)));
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
