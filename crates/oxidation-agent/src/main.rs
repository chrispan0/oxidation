//! oxidation-agent: Rust health/metrics/update service (std-only).
//! Serves Prometheus metrics plus JSON liveness and readiness on 127.0.0.1:9109 (override OX_AGENT_ADDR).
//!
//! Staged-reboot policy (oxidation-update crate): the agent *evaluates
//! and reports* the decision (/healthz field, --reboot-check, journal
//! log on change) but never reboots. Its unit runs DynamicUser +
//! NoNewPrivileges, so it could not reboot even if it tried; actuation
//! is `oxpkg reboot-window --apply` as root (timer shipped disabled),
//! and only when auto_reboot=true is set in the update config.
use oxidation_update::{
    evaluate, BootcProbe, Config, Decision, SystemClock, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROBE_OUTPUT: u64 = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST_LINE: usize = 2048;

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}
fn cmd(program: &str, args: &[&str]) -> Option<String> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let (sender, receiver) = std::sync::mpsc::channel();
    // Drain stdout while the child runs, even if it fills the pipe.
    let reader = std::thread::Builder::new().spawn(move || {
        let mut output = Vec::new();
        let result = stdout.take(MAX_PROBE_OUTPUT + 1).read_to_end(&mut output);
        let _ = sender.send(
            result
                .ok()
                .filter(|&len| len as u64 <= MAX_PROBE_OUTPUT)
                .map(|_| output),
        );
    });
    if reader.is_ok() {
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    let output = receiver.recv_timeout(remaining).ok()??;
                    return Some(String::from_utf8_lossy(&output).trim().to_owned());
                }
                Ok(None) => std::thread::sleep(remaining.min(Duration::from_millis(10))),
                _ => break,
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn failed_units() -> Option<usize> {
    cmd(
        "systemctl",
        &["--failed", "--no-legend", "--plain", "--no-pager"],
    )
    .map(|output| {
        output
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    })
}

fn disk_used_percent(output: &str, mountpoint: &str) -> Option<f64> {
    // df -P prints one line per filesystem; the mountpoint is the last field.
    // Only an exact mountpoint match counts, so /var on the root filesystem
    // (reported as /) does not fake a separate /var metric.
    output.lines().skip(1).find_map(|line| {
        let (fields, mount) = line.rsplit_once(char::is_whitespace)?;
        if mount != mountpoint {
            return None;
        }
        fields
            .split_whitespace()
            .next_back()?
            .strip_suffix('%')?
            .parse()
            .ok()
    })
}

fn meminfo(info: &str, key: &str) -> Option<u64> {
    info.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|line| line.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
}

struct LoadAvg {
    one: Option<f64>,
    five: Option<f64>,
    fifteen: Option<f64>,
    running: Option<u64>,
    total: Option<u64>,
}

fn loadavg(input: &str) -> LoadAvg {
    fn average(field: Option<&str>) -> Option<f64> {
        field?
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite() && *value >= 0.0)
    }

    let mut fields = input.split_whitespace();
    let one = fields.next().and_then(|value| value.parse().ok());
    let five = average(fields.next());
    let fifteen = average(fields.next());
    let (running, total) = fields
        .next()
        .and_then(|counts| counts.split_once('/'))
        .map_or((None, None), |(running, total)| {
            (running.parse().ok(), total.parse().ok())
        });
    LoadAvg {
        one,
        five,
        fifteen,
        running,
        total,
    }
}

fn update_config_path() -> PathBuf {
    std::env::var_os("OX_UPDATE_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// Current staged-reboot decision. Config errors defer (fail closed).
/// When auto_reboot is false (default) this is a config read only:
/// evaluate() returns Disabled before probing clock/bootc/health.
fn reboot_decision() -> Decision {
    let config = match Config::load(&update_config_path()) {
        Ok(config) => config,
        Err(err) => {
            return Decision::Defer {
                reason: format!("update config invalid ({err}); failing closed"),
            }
        }
    };
    evaluate(
        &config,
        &SystemClock,
        &BootcProbe {
            program: PathBuf::from("bootc"),
        },
        &SystemdHealth {
            program: Some(PathBuf::from("systemctl")),
        },
        config.defer_until(),
    )
}

fn metrics() -> String {
    let up: f64 = read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    let load = loadavg(&read("/proc/loadavg"));
    let selinux = if read("/sys/fs/selinux/enforce").trim() == "1" {
        1
    } else {
        0
    };
    let memory = read("/proc/meminfo");
    let total = meminfo(&memory, "MemTotal:");
    let available = meminfo(&memory, "MemAvailable:");
    let memory_used = match (total, available) {
        (Some(total), Some(available)) if total > 0 => {
            100.0 * total.saturating_sub(available) as f64 / total as f64
        }
        _ => f64::NAN,
    };
    let df = cmd("df", &["-P", "/", "/var", "/boot"]).unwrap_or_default();
    let disk_used = disk_used_percent(&df, "/").unwrap_or(f64::NAN);
    let failed = failed_units().map_or_else(|| "NaN".to_owned(), |count| count.to_string());
    let mut output = String::new();
    gauge(
        &mut output,
        "oxidation_uptime_seconds",
        "Seconds since system boot.",
        "",
        up,
    );
    gauge(
        &mut output,
        "oxidation_load1",
        "One-minute system load average.",
        "",
        load.one.unwrap_or(0.0),
    );
    gauge(
        &mut output,
        "oxidation_memory_total_bytes",
        "Total physical memory in bytes.",
        "",
        total.unwrap_or(0),
    );
    gauge(
        &mut output,
        "oxidation_memory_available_bytes",
        "Memory available without swapping in bytes.",
        "",
        available.unwrap_or(0),
    );
    gauge(
        &mut output,
        "oxidation_memory_used_percent",
        "Percentage of physical memory in use.",
        "",
        memory_used,
    );
    gauge(
        &mut output,
        "oxidation_disk_root_used_percent",
        "Root filesystem capacity used as reported by df.",
        "",
        disk_used,
    );
    gauge(
        &mut output,
        "oxidation_failed_units",
        "Number of failed systemd units.",
        "",
        failed,
    );
    gauge(
        &mut output,
        "oxidation_selinux_enforcing",
        "Whether SELinux is enforcing.",
        "",
        selinux,
    );
    gauge(
        &mut output,
        "oxidation_staged_reboot_decision",
        "Current staged-reboot decision.",
        &label("state", reboot_decision().token()),
        1,
    );
    gauge(
        &mut output,
        "oxidation_agent_build_info",
        "Agent build version.",
        &label("version", VERSION),
        1,
    );
    optional_gauge(
        &mut output,
        "oxidation_disk_var_used_percent",
        "/var filesystem capacity used as reported by df; absent when /var is not a separate mount.",
        disk_used_percent(&df, "/var"),
    );
    optional_gauge(
        &mut output,
        "oxidation_disk_boot_used_percent",
        "/boot filesystem capacity used as reported by df; absent when /boot is not a separate mount.",
        disk_used_percent(&df, "/boot"),
    );
    proc_gauges(&mut output, &load, &memory);
    output
}

fn proc_gauges(output: &mut String, load: &LoadAvg, memory: &str) {
    optional_gauge(
        output,
        "oxidation_load5",
        "Five-minute system load average.",
        load.five,
    );
    optional_gauge(
        output,
        "oxidation_load15",
        "Fifteen-minute system load average.",
        load.fifteen,
    );
    optional_gauge(
        output,
        "oxidation_swap_total_bytes",
        "Total swap space in bytes.",
        meminfo(memory, "SwapTotal:"),
    );
    optional_gauge(
        output,
        "oxidation_swap_free_bytes",
        "Unused swap space in bytes.",
        meminfo(memory, "SwapFree:"),
    );
    optional_gauge(
        output,
        "oxidation_processes_running",
        "Number of currently runnable kernel scheduling entities (processes and threads).",
        load.running,
    );
    optional_gauge(
        output,
        "oxidation_processes_total",
        "Total number of kernel scheduling entities (processes and threads).",
        load.total,
    );
}

fn optional_gauge(
    output: &mut String,
    name: &str,
    help: &str,
    value: Option<impl std::fmt::Display>,
) {
    if let Some(value) = value {
        gauge(output, name, help, "", value);
    }
}

fn label(key: &str, value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("{{{key}=\"{escaped}\"}}")
}

fn gauge(output: &mut String, name: &str, help: &str, labels: &str, value: impl std::fmt::Display) {
    writeln!(
        output,
        "# HELP {name} {help}\n# TYPE {name} gauge\n{name}{labels} {value}"
    )
    .expect("writing to a String cannot fail");
}

fn json_string(value: &str) -> String {
    let mut output = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => {
                write!(output, "\\u{:04x}", ch as u32).expect("writing to a String cannot fail")
            }
            _ => output.push(ch),
        }
    }
    output.push('"');
    output
}

fn health() -> String {
    let failed = failed_units().unwrap_or(0);
    let bootc = cmd("bootc", &["status", "--json"])
        .filter(|output| !output.is_empty())
        .unwrap_or_else(|| "null".into());
    format!(
        "{{\"host\":{},\"selinux_enforcing\":{},\"failed_units\":{failed},\"staged_reboot\":\"{}\",\"bootc\":{bootc}}}",
        json_string(read("/proc/sys/kernel/hostname").trim()),
        read("/sys/fs/selinux/enforce").trim() == "1",
        reboot_decision().token(),
    )
}

fn readiness(failed: Option<usize>) -> (&'static str, String) {
    match failed {
        Some(0) => ("200 OK", r#"{"ready":true}"#.into()),
        Some(count) => (
            "503 Service Unavailable",
            format!(r#"{{"ready":false,"reason":"failed_units","failed_units":{count}}}"#),
        ),
        None => (
            "503 Service Unavailable",
            r#"{"ready":false,"reason":"systemctl_unavailable"}"#.into(),
        ),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Health,
    Ready,
    Metrics,
    Version,
    NotFound,
    MethodNotAllowed,
    BadRequest,
}

fn route(line: &str) -> (Route, bool) {
    let mut parts = line.split_ascii_whitespace();
    let (Some(method), Some(target), Some("HTTP/1.0" | "HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return (Route::BadRequest, false);
    };
    let head = method == "HEAD";
    if method != "GET" && !head {
        return (Route::MethodNotAllowed, false);
    }
    let path = target.split('?').next().unwrap_or(target);
    let route = match path {
        "/healthz" => Route::Health,
        "/readyz" => Route::Ready,
        "/metrics" => Route::Metrics,
        "/version" if !head => Route::Version,
        _ => Route::NotFound,
    };
    (route, head)
}

fn read_request_line(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut line = [0; MAX_REQUEST_LINE];
    let mut used = 0;
    while used < line.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let n = stream.read(&mut line[used..])?;
        if let Some(end) = line[used..used + n].iter().position(|&byte| byte == b'\n') {
            return Ok(std::str::from_utf8(&line[..used + end])
                .ok()
                .map(str::to_owned));
        }
        if n == 0 {
            break;
        }
        used += n;
    }
    Ok(None)
}

fn serve(mut stream: TcpStream) -> io::Result<()> {
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let (route, head) = read_request_line(&mut stream)?
        .as_deref()
        .map(route)
        .unwrap_or((Route::BadRequest, false));
    respond(stream, route, head)
}

fn respond(mut output: impl Write, route: Route, head: bool) -> io::Result<()> {
    let content_type = if route == Route::Metrics {
        "text/plain; version=0.0.4"
    } else {
        "application/json"
    };
    let allow = if route == Route::MethodNotAllowed {
        "Allow: GET, HEAD\r\n"
    } else {
        ""
    };
    let (status, body) = match route {
        Route::Health => ("200 OK", health()),
        Route::Ready => readiness(failed_units()),
        Route::Metrics => ("200 OK", metrics()),
        Route::Version => (
            "200 OK",
            format!(r#"{{"name":"oxidation-agent","version":"{VERSION}"}}"#),
        ),
        Route::NotFound => ("404 Not Found", r#"{"error":"not_found"}"#.into()),
        Route::MethodNotAllowed => (
            "405 Method Not Allowed",
            r#"{"error":"method_not_allowed"}"#.into(),
        ),
        Route::BadRequest => ("400 Bad Request", r#"{"error":"bad_request"}"#.into()),
    };
    write!(
        output,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{allow}\r\n",
        body.len()
    )?;
    if !head {
        output.write_all(body.as_bytes())?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Serve,
    Once,
    RebootCheck,
    Version,
    Help,
}

fn parse_flags<T: AsRef<OsStr>>(args: impl IntoIterator<Item = T>) -> Result<Mode, T> {
    let mut mode = Mode::Serve;
    for arg in args {
        let requested = match arg.as_ref().to_str() {
            Some("--once") => Mode::Once,
            Some("--reboot-check") => Mode::RebootCheck,
            Some("--version" | "-V") => Mode::Version,
            Some("--help" | "-h") => Mode::Help,
            _ => return Err(arg),
        };
        mode = mode.max(requested);
    }
    Ok(mode)
}

fn main() {
    match parse_flags(std::env::args_os().skip(1)) {
        Ok(Mode::Serve) => {}
        Ok(Mode::Help) => {
            println!(
                "Usage: oxidation-agent [--once | --reboot-check | --help | --version]\n\n\
                 Serve /healthz, /readyz, /metrics, and /version on 127.0.0.1:9109 (OX_AGENT_ADDR overrides).\n\
                 --once          Print metrics and health, then exit.\n\
                 --reboot-check  Print the staged-reboot decision, then exit.\n\
                 -h, --help      Print help.\n\
                 -V, --version   Print version."
            );
            return;
        }
        Ok(Mode::Version) => {
            println!("oxidation-agent {VERSION}");
            return;
        }
        Ok(Mode::Once) => {
            print!("{}", metrics());
            println!("{}", health());
            return;
        }
        Ok(Mode::RebootCheck) => {
            let decision = reboot_decision();
            println!("{}", decision.describe());
            std::process::exit(if matches!(decision, Decision::Unhealthy { .. }) {
                1
            } else {
                0
            });
        }
        Err(arg) => {
            eprintln!("oxidation-agent: unknown argument {arg:?}. See --help.");
            std::process::exit(2);
        }
    }
    let addr = std::env::var("OX_AGENT_ADDR").unwrap_or_else(|_| "127.0.0.1:9109".into());
    let listener = TcpListener::bind(&addr).expect("bind agent");
    spawn_reboot_reporter();
    eprintln!("oxidation-agent listening on {addr} (/healthz /readyz /metrics /version)");
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = serve(stream);
        });
    }
}

/// Periodically evaluate the staged-reboot policy and log decision
/// *changes* to the journal. Reporting only, never actuation.
/// OX_AGENT_REBOOT_CHECK_SECS overrides the 60s interval; 0 disables.
fn spawn_reboot_reporter() {
    let secs: u64 = std::env::var("OX_AGENT_REBOOT_CHECK_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(60);
    if secs == 0 {
        return;
    }
    std::thread::spawn(move || {
        let mut last = String::new();
        loop {
            let report = reboot_decision().describe();
            if report != last {
                eprintln!("oxidation-agent staged-reboot: {report}");
                last = report;
            }
            std::thread::sleep(std::time::Duration::from_secs(secs));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_only_by_method_and_request_target() {
        for (line, expected) in [
            ("GET /healthz HTTP/1.1\r", (Route::Health, false)),
            ("GET /readyz HTTP/1.0", (Route::Ready, false)),
            ("HEAD /metrics?probe=1 HTTP/1.1", (Route::Metrics, true)),
            ("GET /version HTTP/1.1", (Route::Version, false)),
            ("GET /version?probe=1 HTTP/1.0", (Route::Version, false)),
            ("GET /version-extra HTTP/1.1", (Route::NotFound, false)),
            ("HEAD /version HTTP/1.1", (Route::NotFound, true)),
            ("POST /version HTTP/1.1", (Route::MethodNotAllowed, false)),
            ("HEAD /nope HTTP/1.1", (Route::NotFound, true)),
            ("GET /nope?/metrics HTTP/1.1", (Route::NotFound, false)),
            ("GET /metrics-extra HTTP/1.1", (Route::NotFound, false)),
            ("POST /healthz HTTP/1.1", (Route::MethodNotAllowed, false)),
            ("GET /healthz", (Route::BadRequest, false)),
        ] {
            assert_eq!(route(line), expected, "{line:?}");
        }
    }

    #[test]
    fn sends_version_as_json() {
        let mut output = Vec::new();
        respond(&mut output, Route::Version, false).unwrap();
        let response = String::from_utf8(output).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            headers,
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close",
                body.len()
            )
        );
        assert_eq!(
            body,
            concat!(
                r#"{"name":"oxidation-agent","version":""#,
                env!("CARGO_PKG_VERSION"),
                r#""}"#
            )
        );
    }

    #[test]
    fn sends_json_errors_and_omits_head_body() {
        let mut output = Vec::new();
        respond(&mut output, Route::NotFound, true).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n"
        );

        let mut output = Vec::new();
        respond(&mut output, Route::MethodNotAllowed, false).unwrap();
        let response = String::from_utf8(output).unwrap();
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(response.ends_with("Allow: GET, HEAD\r\n\r\n{\"error\":\"method_not_allowed\"}"));
    }

    #[test]
    fn readiness_requires_a_successful_probe_with_no_failures() {
        let (status, body) = readiness(Some(0));
        assert_eq!((status, body.as_str()), ("200 OK", r#"{"ready":true}"#));
        let (status, body) = readiness(Some(3));
        assert_eq!(status, "503 Service Unavailable");
        assert_eq!(
            body,
            r#"{"ready":false,"reason":"failed_units","failed_units":3}"#
        );
        let (status, body) = readiness(None);
        assert_eq!(status, "503 Service Unavailable");
        assert_eq!(body, r#"{"ready":false,"reason":"systemctl_unavailable"}"#);
    }

    #[test]
    fn required_metrics_have_help_and_type() {
        let output = metrics();
        let mut lines = output.lines();
        for name in [
            "oxidation_uptime_seconds",
            "oxidation_load1",
            "oxidation_memory_total_bytes",
            "oxidation_memory_available_bytes",
            "oxidation_memory_used_percent",
            "oxidation_disk_root_used_percent",
            "oxidation_failed_units",
            "oxidation_selinux_enforcing",
            "oxidation_staged_reboot_decision",
            "oxidation_agent_build_info",
        ] {
            assert!(lines
                .next()
                .unwrap()
                .starts_with(&format!("# HELP {name} ")));
            assert_eq!(lines.next().unwrap(), format!("# TYPE {name} gauge"));
            let (sample, value) = lines.next().unwrap().rsplit_once(' ').unwrap();
            assert_eq!(sample.split('{').next(), Some(name));
            assert!(value.parse::<f64>().is_ok());
            if name == "oxidation_agent_build_info" {
                assert_eq!(sample, format!("{name}{{version=\"{VERSION}\"}}"));
                assert_eq!(value, "1");
            }
        }
    }

    #[test]
    fn disk_percent_requires_exact_mountpoint_match() {
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n                  /dev/vda 100 30 70 30% /\n                  /dev/vdb 100 55 45 55% /var\n";
        assert_eq!(disk_used_percent(df, "/"), Some(30.0));
        assert_eq!(disk_used_percent(df, "/var"), Some(55.0));
        assert_eq!(disk_used_percent(df, "/boot"), None);
        assert_eq!(disk_used_percent("", "/"), None);
        assert_eq!(
            disk_used_percent("junk\n/dev/vda x y z nope /\n", "/"),
            None
        );
    }

    #[test]
    fn parses_load_averages_and_process_counts_independently() {
        let load = loadavg("0.25 0.50\t1.25 2/123 456\n");
        assert_eq!(load.one, Some(0.25));
        assert_eq!(load.five, Some(0.5));
        assert_eq!(load.fifteen, Some(1.25));
        assert_eq!(load.running, Some(2));
        assert_eq!(load.total, Some(123));

        let load = loadavg("bad NaN 0.0 bad/123 456");
        assert_eq!(load.one, None);
        assert_eq!(load.five, None);
        assert_eq!(load.fifteen, Some(0.0));
        assert_eq!(load.running, None);
        assert_eq!(load.total, Some(123));

        let load = loadavg("0.25 0.50 inf 0/");
        assert_eq!(load.five, Some(0.5));
        assert_eq!(load.fifteen, None);
        assert_eq!(load.running, Some(0));
        assert_eq!(load.total, None);
    }

    #[test]
    fn parses_swap_values_as_bytes() {
        let memory = "MemTotal: 100 kB\nSwapCached: 10 kB\nSwapTotal: 2048 kB\nSwapFree: 0 kB\n";
        assert_eq!(meminfo(memory, "SwapTotal:"), Some(2_097_152));
        assert_eq!(meminfo(memory, "SwapFree:"), Some(0));
        assert_eq!(meminfo("SwapTotal: bad kB", "SwapTotal:"), None);
        assert_eq!(
            meminfo("SwapTotal: 18446744073709551615 kB", "SwapTotal:"),
            None
        );
        assert_eq!(meminfo("SwapCached: 10 kB", "SwapFree:"), None);
    }

    #[test]
    fn optional_proc_gauges_have_help_and_type() {
        let mut output = String::new();
        let load = loadavg("0.25 0.5 0.75 2/123 456");
        proc_gauges(&mut output, &load, "SwapTotal: 4 kB\nSwapFree: 0 kB\n");
        let mut lines = output.lines();
        for (name, value) in [
            ("oxidation_load5", "0.5"),
            ("oxidation_load15", "0.75"),
            ("oxidation_swap_total_bytes", "4096"),
            ("oxidation_swap_free_bytes", "0"),
            ("oxidation_processes_running", "2"),
            ("oxidation_processes_total", "123"),
        ] {
            assert!(lines
                .next()
                .unwrap()
                .starts_with(&format!("# HELP {name} ")));
            assert_eq!(lines.next().unwrap(), format!("# TYPE {name} gauge"));
            assert_eq!(lines.next().unwrap(), format!("{name} {value}"));
        }
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn optional_proc_gauges_omit_missing_or_invalid_fields() {
        let mut output = String::new();
        proc_gauges(&mut output, &loadavg(""), "");
        assert!(output.is_empty());

        proc_gauges(
            &mut output,
            &loadavg("0.25 bad 0.75 2/bad"),
            "SwapTotal: bad kB\nSwapFree: 0 kB\n",
        );
        let names: Vec<_> = output
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .collect();
        assert_eq!(
            names,
            [
                "oxidation_load15 gauge",
                "oxidation_swap_free_bytes gauge",
                "oxidation_processes_running gauge",
            ]
        );
        assert!(!output.contains("oxidation_load5"));
        assert!(!output.contains("oxidation_swap_total_bytes"));
        assert!(!output.contains("oxidation_processes_total"));
    }

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(label("state", "a\\b\"c\nd"), r#"{state="a\\b\"c\nd"}"#);
    }

    #[test]
    fn parses_root_filesystem_usage() {
        let header = "Filesystem 1024-blocks Used Available Capacity Mounted on";
        assert_eq!(
            disk_used_percent(&format!("{header}\n/dev/root volume 100 30 70 30% /"), "/"),
            Some(30.0)
        );
        assert_eq!(
            disk_used_percent(&format!("{header}\n/dev/root 100 30 70 30% /mnt"), "/"),
            None
        );
        assert_eq!(disk_used_percent(header, "/"), None);
    }

    #[test]
    fn parses_cli_flags_before_selecting_a_mode() {
        assert_eq!(parse_flags(Vec::<&str>::new()), Ok(Mode::Serve));
        assert_eq!(parse_flags(["--once"]), Ok(Mode::Once));
        assert_eq!(
            parse_flags(["--once", "--reboot-check"]),
            Ok(Mode::RebootCheck)
        );
        assert_eq!(parse_flags(["--help"]), Ok(Mode::Help));
        assert_eq!(parse_flags(["--version"]), Ok(Mode::Version));
        assert_eq!(parse_flags(["--help", "--bogus"]), Err("--bogus"));
        assert_eq!(parse_flags(["unexpected"]), Err("unexpected"));
    }
}
