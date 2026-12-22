//! Service configuration. Arguments use the original whitespace splitting.

use std::{collections::HashSet, path::PathBuf, time::Duration};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RestartPolicy {
    No,
    #[default]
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
    /// `Type=notify`: dependents wait for READY=1 from this service.
    pub notify: bool,
    /// Time allowed to reach READY for a notify service; zero disables.
    pub start_timeout: Duration,
    pub socket: Option<PathBuf>,
    /// `LISTEN_FDNAMES` name for the activation socket (`fdname=`).
    pub socket_name: Option<String>,
}

impl ServiceSpec {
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
            notify: false,
            start_timeout: DEFAULT_START_TIMEOUT,
            socket: None,
            socket_name: None,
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
        ] {
            assert!(parse(input).unwrap_err().contains(error), "{input}");
        }
    }
}
