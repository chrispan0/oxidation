//! Service configuration. Arguments use the original whitespace splitting.

use crate::{
    cgroup::{valid_cgroup_parent, valid_service_name},
    condition::Condition,
    environment::Environment,
    signals::Signal,
};
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGPIPE, SIGTERM},
    low_level::signal_name,
};
use std::{
    collections::HashSet, os::unix::process::ExitStatusExt, path::PathBuf, process::ExitStatus,
    time::Duration,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RestartPolicy {
    /// systemd's default when `Restart=` is absent.
    #[default]
    No,
    OnFailure,
    Always,
}

/// Default base restart delay, matching systemd's `RestartSec=` default.
pub const DEFAULT_RESTART_DELAY: Duration = Duration::from_millis(100);
/// Longest accepted base restart delay. A larger value is almost certainly a
/// unit mistake (for example seconds written as milliseconds), and systemd
/// would otherwise keep the service down for that long between attempts.
pub const MAX_RESTART_DELAY: Duration = Duration::from_secs(60 * 60);
pub const DEFAULT_START_LIMIT_BURST: u32 = 5;
pub const DEFAULT_START_LIMIT_INTERVAL: Duration = Duration::from_secs(10);
/// systemd's `DefaultTimeoutStartSec=`.
pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(90);
/// Longest accepted start timeout; zero disables it.
pub const MAX_START_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Validate a start timeout: at most [`MAX_START_TIMEOUT`]; zero disables.
pub fn validate_start_timeout(timeout: Duration) -> Result<Duration, String> {
    if timeout > MAX_START_TIMEOUT {
        return Err(format!(
            "start timeout {timeout:?} must be at most {MAX_START_TIMEOUT:?}"
        ));
    }
    Ok(timeout)
}

/// Validate a stop timeout: nonzero (an unbounded stop would hang
/// `stop_all`) and at most [`MAX_START_TIMEOUT`].
pub fn validate_stop_timeout(timeout: Duration) -> Result<Duration, String> {
    if timeout.is_zero() || timeout > MAX_START_TIMEOUT {
        return Err(format!(
            "stop timeout {timeout:?} must be nonzero and at most {MAX_START_TIMEOUT:?}"
        ));
    }
    Ok(timeout)
}

/// Exit codes and termination signals named by `SuccessExitStatus=` or
/// `RestartPreventExitStatus=`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitStatusSet {
    pub codes: Vec<i32>,
    pub signals: Vec<i32>,
}

impl ExitStatusSet {
    /// Add whitespace-separated exit codes (0-255) and signal names
    /// (`SIGTERM`). The empty value resets the set. Symbolic exit-status
    /// names such as `TEMPFAIL` are refused, not ignored.
    pub fn extend_from(&mut self, value: &str) -> Result<(), String> {
        if value.is_empty() {
            *self = Self::default();
        }
        for entry in value.split_whitespace() {
            if entry.bytes().all(|byte| byte.is_ascii_digit()) {
                let code = entry
                    .parse::<u8>()
                    .map_err(|_| format!("exit code {entry} is out of range"))?;
                self.codes.push(code.into());
            } else {
                let signal = (1..=64)
                    .find(|&number| entry.starts_with("SIG") && signal_name(number) == Some(entry))
                    .ok_or_else(|| format!("unsupported exit status {entry:?}"))?;
                self.signals.push(signal);
            }
        }
        Ok(())
    }

    pub fn matches(&self, status: ExitStatus) -> bool {
        status.code().is_some_and(|code| self.codes.contains(&code))
            || status
                .signal()
                .is_some_and(|signal| self.signals.contains(&signal))
    }
}

/// Parse a numeric `User=`/`Group=` id. `(uid_t)-1` and the 16-bit `-1`
/// are not real ids (systemd refuses them too).
pub(crate) fn parse_id(value: &str) -> Option<u32> {
    Some(value)
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse::<u32>()
        .ok()
        .filter(|id| *id != u32::MAX && *id != u32::from(u16::MAX))
}

pub(crate) fn parse_start_limit_burst(value: &str) -> Option<u32> {
    value.parse::<u32>().ok().filter(|burst| *burst > 0)
}

/// Validate a configured base restart delay: nonzero and at most
/// [`MAX_RESTART_DELAY`]. A positive delay also protects against tight
/// respawn loops when the start limit is disabled.
pub fn validate_restart_delay(delay: Duration) -> Result<Duration, String> {
    if delay.is_zero() || delay > MAX_RESTART_DELAY {
        return Err(format!(
            "restart delay {delay:?} must be nonzero and at most {MAX_RESTART_DELAY:?}"
        ));
    }
    Ok(delay)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub argv: Vec<String>,
    pub after: Vec<String>,
    /// Orders the named services after this one (reverse of `after`).
    pub before: Vec<String>,
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub session: bool,
    pub restart: RestartPolicy,
    /// Base delay before the first restart; doubles per attempt (see supervisor).
    pub restart_delay: Duration,
    /// Maximum spawn attempts within the start-limit interval.
    pub start_limit_burst: u32,
    /// Sliding window for spawn attempts. Zero disables rate limiting.
    pub start_limit_interval: Duration,
    pub watchdog: Option<Duration>,
    /// Initial watchdog expiry signal. SIGKILL retains immediate escalation.
    pub watchdog_signal: Signal,
    /// `Type=notify`: dependents wait for READY=1 from this service.
    pub notify: bool,
    /// Time allowed to reach READY for a notify service; zero disables.
    pub start_timeout: Duration,
    pub socket: Option<PathBuf>,
    /// `LISTEN_FDNAMES` name for the activation socket (`fdname=`).
    pub socket_name: Option<String>,
    /// SIGTERM-to-SIGKILL grace for this service; `None` uses the
    /// supervisor's stop policy (default 10 s).
    pub stop_timeout: Option<Duration>,
    /// `KillSignal=`: signal sent to stop this service. `None` uses the
    /// signal the supervisor itself received (SIGTERM/SIGINT/SIGQUIT
    /// forwarding) or the supervisor policy default (SIGTERM). An
    /// explicit value always wins over the received signal, as in
    /// systemd where the unit's KillSignal is authoritative.
    pub stop_signal: Option<Signal>,
    /// Exits counted as clean in addition to 0/SIGHUP/SIGINT/SIGTERM/SIGPIPE.
    pub success_exit_status: ExitStatusSet,
    /// Exits that never restart, whatever `restart` says.
    pub restart_prevent_exit_status: ExitStatusSet,
    pub environment: Environment,
    /// `EnvironmentFile=` paths read at each spawn, in order; `true` marks
    /// a `-` prefixed file whose absence is ignored.
    pub environment_files: Vec<(PathBuf, bool)>,
    /// Spawn with a cleared environment: only `environment`,
    /// `environment_files`, and the supervisor protocol variables
    /// reach the child; nothing is inherited from the supervisor
    /// process. Pure PID 1 sets this for every service (its own
    /// environment carries kernel-cmdline-fed variables); the
    /// container profile leaves it off, preserving inheritance.
    pub clear_environment: bool,
    /// Absolute directory and whether a missing one is ignored (`-`).
    pub working_directory: Option<(PathBuf, bool)>,
    /// SELinux context the exec launcher transitions to before
    /// exec (Pure service domains; see crate::selinux). `None`
    /// runs in the supervisor's domain.
    pub selinux_context: Option<String>,
    /// Numeric credentials applied at spawn; never ignored.
    pub user: Option<u32>,
    pub group: Option<u32>,
    pub conditions: Vec<Condition>,
    /// Cgroup parent below `oxidation.slice` (e.g.
    /// `user-1000.slice` for the admin session services, which must
    /// live inside the delegated subtree for rootless containers).
    /// `None` places the service directly under `oxidation.slice`.
    pub cgroup_parent: Option<String>,
}

impl ServiceSpec {
    /// systemd's clean-exit rule for services: exit 0, SIGHUP, SIGINT,
    /// SIGTERM, SIGPIPE, or a `SuccessExitStatus=` entry.
    pub fn clean_exit(&self, status: ExitStatus) -> bool {
        status.code() == Some(0)
            || status
                .signal()
                .is_some_and(|signal| [SIGHUP, SIGINT, SIGTERM, SIGPIPE].contains(&signal))
            || self.success_exit_status.matches(status)
    }

    /// Whether this main-process exit triggers an automatic restart.
    pub fn restarts_after(&self, status: ExitStatus) -> bool {
        !self.restart_prevent_exit_status.matches(status)
            && match self.restart {
                RestartPolicy::No => false,
                RestartPolicy::OnFailure => !self.clean_exit(status),
                RestartPolicy::Always => true,
            }
    }

    /// `Environment=` overlaid by each `EnvironmentFile=` in order (files
    /// win, as in systemd). Only a missing `-` file is skipped; unreadable
    /// or malformed files fail the spawn.
    pub fn exec_environment(&self) -> std::io::Result<Vec<(String, String)>> {
        let mut environment = self.environment.clone();
        for (path, optional) in &self.environment_files {
            match crate::environment::read_environment_file(path) {
                Ok(assignments) => {
                    for (key, value) in assignments {
                        environment.set(key, value);
                    }
                }
                Err(error) if *optional && error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(environment.0)
    }

    pub(crate) fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            argv: Vec::new(),
            after: Vec::new(),
            before: Vec::new(),
            requires: Vec::new(),
            wants: Vec::new(),
            session: false,
            restart: RestartPolicy::default(),
            restart_delay: DEFAULT_RESTART_DELAY,
            start_limit_burst: DEFAULT_START_LIMIT_BURST,
            start_limit_interval: DEFAULT_START_LIMIT_INTERVAL,
            watchdog: None,
            watchdog_signal: Signal::Kill,
            notify: false,
            start_timeout: DEFAULT_START_TIMEOUT,
            socket: None,
            socket_name: None,
            stop_timeout: None,
            stop_signal: None,
            success_exit_status: ExitStatusSet::default(),
            restart_prevent_exit_status: ExitStatusSet::default(),
            environment: Environment::default(),
            environment_files: Vec::new(),
            clear_environment: false,
            working_directory: None,
            selinux_context: None,
            user: None,
            group: None,
            conditions: Vec::new(),
            cgroup_parent: None,
        }
    }
}

pub fn parse(input: &str) -> Result<Vec<ServiceSpec>, String> {
    let mut names = HashSet::new();
    let mut services = Vec::new();
    for entry in input
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (header, command) = entry.split_once(':').unwrap_or(("svc", entry));
        let (name, attributes) = match header.split_once('[') {
            Some((name, attributes)) => (
                name.trim(),
                attributes
                    .trim()
                    .strip_suffix(']')
                    .ok_or_else(|| format!("service {name:?} has an unclosed attribute list"))?,
            ),
            None => (header.trim(), ""),
        };
        if name.is_empty() {
            return Err("service name is empty".into());
        }
        if !valid_service_name(name) {
            return Err(format!("invalid service name {name:?}"));
        }
        if !names.insert(name) {
            return Err(format!("duplicate service name {name:?}"));
        }
        let mut service = ServiceSpec::new(name);
        service.argv = command.split_whitespace().map(str::to_owned).collect();
        // The environment format has always retried even after a clean exit.
        service.restart = RestartPolicy::Always;
        if service.argv.is_empty() {
            return Err(format!("service {name:?} has empty argv"));
        }
        for attribute in attributes
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let (key, value) = attribute
                .split_once('=')
                .ok_or_else(|| format!("service {name:?} attribute {attribute:?} needs a value"))?;
            let value = value.trim();
            let dependencies = || {
                value
                    .split('+')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            };
            match key.trim() {
                "after" => service.after.extend(dependencies()),
                "before" => service.before.extend(dependencies()),
                "requires" => service.requires.extend(dependencies()),
                "wants" => service.wants.extend(dependencies()),
                "session" => {
                    service.session = value
                        .parse()
                        .map_err(|_| format!("service {name:?} has invalid session {value:?}"))?;
                }
                "watchdog_ms" => {
                    let milliseconds =
                        value
                            .parse::<u64>()
                            .ok()
                            .filter(|ms| *ms > 0)
                            .ok_or_else(|| {
                                format!("service {name:?} has invalid watchdog_ms {value:?}")
                            })?;
                    service.watchdog = Some(Duration::from_millis(milliseconds));
                }
                "restart_ms" => {
                    let milliseconds = value.parse::<u64>().map_err(|_| {
                        format!("service {name:?} has invalid restart_ms {value:?}")
                    })?;
                    service.restart_delay = validate_restart_delay(Duration::from_millis(
                        milliseconds,
                    ))
                    .map_err(|error| {
                        format!("service {name:?} has invalid restart_ms {value:?}: {error}")
                    })?;
                }
                "type" => {
                    service.notify = match value {
                        "notify" => true,
                        "simple" => false,
                        _ => {
                            return Err(format!("service {name:?} has unsupported type {value:?}"))
                        }
                    };
                }
                "start_timeout_ms" => {
                    let milliseconds = value.parse::<u64>().map_err(|_| {
                        format!("service {name:?} has invalid start_timeout_ms {value:?}")
                    })?;
                    service.start_timeout = validate_start_timeout(Duration::from_millis(
                        milliseconds,
                    ))
                    .map_err(|error| {
                        format!("service {name:?} has invalid start_timeout_ms {value:?}: {error}")
                    })?;
                }
                "start_limit_burst" => {
                    service.start_limit_burst =
                        parse_start_limit_burst(value).ok_or_else(|| {
                            format!("service {name:?} has invalid start_limit_burst {value:?}")
                        })?;
                }
                "start_limit_interval_ms" => {
                    let milliseconds = value.parse::<u64>().map_err(|_| {
                        format!("service {name:?} has invalid start_limit_interval_ms {value:?}")
                    })?;
                    service.start_limit_interval = Duration::from_millis(milliseconds);
                }
                "stop_signal" => {
                    let signal = Signal::from_name(value)
                        .filter(|signal| signal.is_stop_signal())
                        .ok_or_else(|| {
                            format!("service {name:?} has invalid stop_signal {value:?}")
                        })?;
                    service.stop_signal = Some(signal);
                }
                "stop_timeout_ms" => {
                    let milliseconds = value.parse::<u64>().map_err(|_| {
                        format!("service {name:?} has invalid stop_timeout_ms {value:?}")
                    })?;
                    service.stop_timeout =
                        Some(validate_stop_timeout(Duration::from_millis(milliseconds)).map_err(
                            |error| {
                                format!(
                                    "service {name:?} has invalid stop_timeout_ms {value:?}: {error}"
                                )
                            },
                        )?);
                }
                "cgroup_parent" => {
                    if !valid_cgroup_parent(value) {
                        return Err(format!(
                            "service {name:?} has invalid cgroup_parent {value:?}"
                        ));
                    }
                    service.cgroup_parent = Some(value.to_owned());
                }
                "env_file" => {
                    // EnvironmentFile= semantics in compact form:
                    // a leading `-` makes a missing file non-fatal,
                    // and the path must be absolute, as in unit
                    // files. This is the operator-config route for
                    // service environment knobs (OXIDATION_WEB_*,
                    // OX_AGENT_*) on a cleared-environment spawn:
                    // values come from a file the operator owns,
                    // never from the supervisor's own environment.
                    let (path, optional) = match value.strip_prefix('-') {
                        Some(rest) => (rest, true),
                        None => (value, false),
                    };
                    if !path.starts_with('/') {
                        return Err(format!(
                            "service {name:?} env_file {value:?} is not an absolute path"
                        ));
                    }
                    service.environment_files.push((path.into(), optional));
                }
                "socket" if !value.is_empty() => service.socket = Some(value.into()),
                "socket" => return Err(format!("service {name:?} has an empty socket path")),
                "fdname" => {
                    crate::activation::validate_fd_name(value).map_err(|error| {
                        format!("service {name:?} has invalid fdname {value:?}: {error}")
                    })?;
                    service.socket_name = Some(value.to_owned());
                }
                key => return Err(format!("service {name:?} has unknown attribute {key:?}")),
            }
        }
        if service.socket_name.is_some() && service.socket.is_none() {
            return Err(format!("service {name:?} sets fdname without a socket"));
        }
        services.push(service);
    }
    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_compatibility() {
        let services = parse("one:/bin/echo hello; two:/bin/true;").unwrap();
        assert_eq!(services[0].name, "one");
        assert_eq!(services[0].argv, ["/bin/echo", "hello"]);
        assert_eq!(services[1].name, "two");
        assert_eq!(services[0].start_limit_burst, 5);
        assert_eq!(services[0].start_limit_interval, Duration::from_secs(10));
        assert_eq!(parse("/bin/true").unwrap()[0].name, "svc");
        // The compact format keeps retrying even though the default is No.
        assert_eq!(services[0].restart, RestartPolicy::Always);
        assert_eq!(RestartPolicy::default(), RestartPolicy::No);
    }

    #[test]
    fn extended_attributes() {
        let services = parse(
            "x[after=a+b,requires=a,wants=b,watchdog_ms=5000,socket=/tmp/x.sock,fdname=http,start_limit_burst=2,start_limit_interval_ms=0]:cmd",
        )
        .unwrap();
        let service = &services[0];
        assert_eq!(service.after, ["a", "b"]);
        assert_eq!(service.requires, ["a"]);
        assert_eq!(service.wants, ["b"]);
        assert_eq!(service.watchdog, Some(Duration::from_secs(5)));
        assert_eq!(
            service.socket.as_deref(),
            Some(std::path::Path::new("/tmp/x.sock"))
        );
        assert_eq!(service.socket_name.as_deref(), Some("http"));
        assert_eq!(service.start_limit_burst, 2);
        assert_eq!(service.start_limit_interval, Duration::ZERO);
    }

    #[test]
    fn restart_ms_sets_base_delay_within_bounds() {
        assert_eq!(
            parse("x:cmd").unwrap()[0].restart_delay,
            DEFAULT_RESTART_DELAY
        );
        let services = parse("x[restart_ms=250]:cmd;y[restart_ms=3600000]:cmd").unwrap();
        assert_eq!(services[0].restart_delay, Duration::from_millis(250));
        assert_eq!(services[1].restart_delay, MAX_RESTART_DELAY);
    }

    #[test]
    fn notify_type_before_and_start_timeout_attributes() {
        let defaults = &parse("x:cmd").unwrap()[0];
        assert!(!defaults.notify && defaults.before.is_empty());
        assert_eq!(defaults.start_timeout, DEFAULT_START_TIMEOUT);
        let services =
            parse("x[type=notify,before=a+b,start_timeout_ms=250]:cmd;y[type=simple,start_timeout_ms=0]:cmd")
                .unwrap();
        assert!(services[0].notify);
        assert_eq!(services[0].before, ["a", "b"]);
        assert_eq!(services[0].start_timeout, Duration::from_millis(250));
        assert!(!services[1].notify);
        assert_eq!(services[1].start_timeout, Duration::ZERO);
    }

    #[test]
    fn session_is_opt_in_and_requires_a_boolean() {
        let services =
            parse("default:cmd;isolated[session=true]:cmd;shared[session=false]:cmd").unwrap();
        assert!(!services[0].session);
        assert!(services[1].session);
        assert!(!services[2].session);
        assert!(parse("broken[session=yes]:cmd")
            .unwrap_err()
            .contains("service \"broken\" has invalid session \"yes\""));
    }

    #[test]
    fn cgroup_parent_attribute_is_validated() {
        let services = parse("ssh[cgroup_parent=user-1000.slice]:cmd;agent:cmd").unwrap();
        assert_eq!(
            services[0].cgroup_parent.as_deref(),
            Some("user-1000.slice")
        );
        assert_eq!(services[1].cgroup_parent, None);
        for input in [
            "x[cgroup_parent=/etc]:cmd",
            "x[cgroup_parent=../escape]:cmd",
            "x[cgroup_parent=]:cmd",
        ] {
            assert!(parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn env_file_attribute_is_absolute_with_optional_dash() {
        let services =
            parse("web[env_file=/var/lib/oxidation/web.env,env_file=-/etc/oxidation/web.env]:cmd")
                .unwrap();
        assert_eq!(
            services[0].environment_files,
            [
                (PathBuf::from("/var/lib/oxidation/web.env"), false),
                (PathBuf::from("/etc/oxidation/web.env"), true),
            ]
        );
        // Cleared-environment spawning is a supervisor/Pure choice,
        // never a compact-format attribute: parsing alone must not
        // turn it on (container-profile inheritance is unchanged).
        assert!(!services[0].clear_environment);
        for input in [
            "x[env_file=relative.env]:cmd",
            "x[env_file=-relative.env]:cmd",
            "x[env_file=]:cmd",
            "x[env_file=-]:cmd",
        ] {
            assert!(parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn stop_signal_and_stop_timeout_attributes() {
        let services =
            parse("a[stop_signal=SIGINT,stop_timeout_ms=250]:cmd;b:cmd;c[stop_signal=KILL]:cmd")
                .unwrap();
        assert_eq!(services[0].stop_signal, Some(Signal::Int));
        assert_eq!(services[0].stop_timeout, Some(Duration::from_millis(250)));
        assert_eq!(services[1].stop_signal, None);
        assert_eq!(services[1].stop_timeout, None);
        assert_eq!(services[2].stop_signal, Some(Signal::Kill));
        for input in [
            "x[stop_signal=SIGCHLD]:cmd",
            "x[stop_signal=SIGABRT]:cmd",
            "x[stop_signal=nope]:cmd",
            "x[stop_timeout_ms=0]:cmd",
            "x[stop_timeout_ms=3600001]:cmd",
        ] {
            assert!(parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn invalid_specs() {
        for (input, error) in [
            ("x[unknown=y]:cmd", "unknown attribute"),
            ("x:cmd;x:cmd", "duplicate service"),
            ("x:", "empty argv"),
            (":cmd", "name is empty"),
            ("x[watchdog_ms=-1]:cmd", "invalid watchdog_ms"),
            ("x[watchdog_ms=0]:cmd", "invalid watchdog_ms"),
            ("x[restart_ms=0]:cmd", "invalid restart_ms"),
            ("x[restart_ms=3600001]:cmd", "invalid restart_ms"),
            ("x[restart_ms=-5]:cmd", "invalid restart_ms"),
            ("x[start_limit_burst=0]:cmd", "invalid start_limit_burst"),
            ("x[start_limit_burst=-1]:cmd", "invalid start_limit_burst"),
            (
                "x[start_limit_burst=4294967296]:cmd",
                "invalid start_limit_burst",
            ),
            (
                "x[start_limit_interval_ms=-1]:cmd",
                "invalid start_limit_interval_ms",
            ),
            (
                "x[start_limit_interval_ms=18446744073709551616]:cmd",
                "invalid start_limit_interval_ms",
            ),
            ("x[type=forking]:cmd", "unsupported type"),
            ("x[start_timeout_ms=-1]:cmd", "invalid start_timeout_ms"),
            (
                "x[start_timeout_ms=3600001]:cmd",
                "invalid start_timeout_ms",
            ),
            ("x[fdname=http]:cmd", "fdname without a socket"),
            ("x[socket=/tmp/x.sock,fdname=]:cmd", "invalid fdname"),
            ("../x:cmd", "invalid service name"),
            ("a/b:cmd", "invalid service name"),
            ("two words:cmd", "invalid service name"),
            ("a..b:cmd", "invalid service name"),
        ] {
            assert!(parse(input).unwrap_err().contains(error), "{input}");
        }
    }

    fn exited(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    fn signalled(signal: i32) -> ExitStatus {
        ExitStatus::from_raw(signal)
    }

    #[test]
    fn exit_status_sets_parse_codes_and_signal_names_only() {
        let mut set = ExitStatusSet::default();
        set.extend_from("3 255 SIGKILL").unwrap();
        set.extend_from("SIGUSR1").unwrap();
        assert_eq!(set.codes, [3, 255]);
        assert_eq!(
            set.signals,
            [signal_hook::consts::SIGKILL, signal_hook::consts::SIGUSR1]
        );
        set.extend_from("").unwrap();
        assert_eq!(set, ExitStatusSet::default());
        for value in ["256", "-1", "+3", "TEMPFAIL", "KILL", "SIGNOPE", "sigterm"] {
            assert!(
                ExitStatusSet::default().extend_from(value).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn restart_decisions_follow_systemd_clean_exit_rules() {
        let mut spec = ServiceSpec::new("x");
        spec.restart = RestartPolicy::OnFailure;
        // Clean: exit 0 and the four clean signals never restart on-failure.
        for status in [
            exited(0),
            signalled(SIGHUP),
            signalled(SIGINT),
            signalled(SIGTERM),
            signalled(SIGPIPE),
        ] {
            assert!(spec.clean_exit(status) && !spec.restarts_after(status));
        }
        for status in [
            exited(1),
            exited(3),
            signalled(signal_hook::consts::SIGKILL),
        ] {
            assert!(spec.restarts_after(status), "{status:?}");
        }
        spec.success_exit_status.extend_from("3 SIGKILL").unwrap();
        assert!(!spec.restarts_after(exited(3)));
        assert!(!spec.restarts_after(signalled(signal_hook::consts::SIGKILL)));
        assert!(spec.restarts_after(exited(1)));

        spec.restart = RestartPolicy::Always;
        assert!(spec.restarts_after(exited(0)) && spec.restarts_after(signalled(SIGTERM)));
        spec.restart_prevent_exit_status
            .extend_from("4 SIGABRT")
            .unwrap();
        assert!(!spec.restarts_after(exited(4)));
        assert!(!spec.restarts_after(signalled(signal_hook::consts::SIGABRT)));
        assert!(spec.restarts_after(exited(5)));

        spec.restart = RestartPolicy::No;
        assert!(!spec.restarts_after(exited(1)));
    }

    #[test]
    fn numeric_ids_only() {
        assert_eq!(parse_id("0"), Some(0));
        assert_eq!(parse_id("1000"), Some(1000));
        assert_eq!(parse_id("65534"), Some(65534));
        for value in [
            "",
            "root",
            "+1",
            "-1",
            "1 0",
            "65535",
            "4294967295",
            "4294967296",
        ] {
            assert_eq!(parse_id(value), None, "{value}");
        }
    }

    #[test]
    fn exec_environment_overlays_files_and_skips_only_missing_optional_ones() {
        let temp = crate::test_support::TempDir::new();
        let first = temp.0.join("first.env");
        let second = temp.0.join("second.env");
        std::fs::write(&first, "A=file\nB=first\n").unwrap();
        std::fs::write(&second, "B=second\n").unwrap();
        let mut spec = ServiceSpec::new("x");
        spec.environment
            .extend_from_directive("A=directive C=kept")
            .unwrap();
        spec.environment_files = vec![
            (first, false),
            (temp.0.join("absent.env"), true),
            (second, false),
        ];
        let mut environment = spec.exec_environment().unwrap();
        environment.sort();
        assert_eq!(
            environment,
            [("A", "file"), ("B", "second"), ("C", "kept")]
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
        spec.environment_files
            .push((temp.0.join("absent.env"), false));
        assert_eq!(
            spec.exec_environment().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        // `-` only forgives absence, not a malformed file.
        let bad = temp.0.join("bad.env");
        std::fs::write(&bad, "not an assignment\n").unwrap();
        spec.environment_files = vec![(bad, true)];
        assert!(spec.exec_environment().is_err());
    }
}
