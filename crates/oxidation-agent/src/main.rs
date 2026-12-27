//! oxidation-agent: Rust health/metrics/update service (std-only).
//! Serves Prometheus metrics plus JSON liveness and readiness on 127.0.0.1:9109 (override OX_AGENT_ADDR).
//!
//! Staged-reboot policy (oxidation-update crate): the agent *evaluates
//! and reports* the decision (/healthz field, --reboot-check, journal
//! log on change) but never reboots. Its unit runs DynamicUser +
//! NoNewPrivileges, so it could not reboot even if it tried; actuation
//! is `oxpkg reboot-window --apply` as root (timer shipped disabled,
//! opt-in), gated by auto_reboot=true in the update config; a missing
//! or invalid config fails closed.
use oxidation_update::{
    evaluate, BootcProbe, Config, Decision, SystemClock, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROBE_OUTPUT: u64 = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// Whole request head (request line + headers) cap.
const MAX_REQUEST_HEAD: usize = 8192;
/// Concurrent connection cap. Each connection is a thread and a /metrics
/// scrape spawns subprocesses, so an unbounded accept loop is a resource
/// exhaustion path. Excess connections are closed and counted.
const MAX_CONNECTIONS: usize = 64;
/// Upper bound for OX_AGENT_REBOOT_CHECK_SECS (one day). A larger interval is
/// indistinguishable from "never" and is almost certainly a typo; 0 disables.
const MAX_REBOOT_CHECK_SECS: u64 = 86_400;

// Self-observability state. Label sets are fixed arrays, so cardinality is
// bounded by construction (7 routes, 4 probes).
const ROUTE_LABELS: [&str; 7] = [
    "healthz",
    "readyz",
    "metrics",
    "version",
    "not_found",
    "method_not_allowed",
    "bad_request",
];
const PROBE_LABELS: [&str; 4] = ["systemctl", "df", "bootc", "update_config"];
static REQUESTS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
static PROBE_FAILURES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static REJECTED_CONNECTIONS: AtomicU64 = AtomicU64::new(0);
static ACCEPT_ERRORS: AtomicU64 = AtomicU64::new(0);
static CONNECTION_ERRORS: AtomicU64 = AtomicU64::new(0);
static START: OnceLock<(Instant, Option<u64>)> = OnceLock::new();

/// Record process start once. Called first in main so every mode (including
/// --once) reports the same start-time series.
fn init_start() {
    START.get_or_init(|| {
        (
            Instant::now(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|elapsed| elapsed.as_secs()),
        )
    });
}

/// Usable CPUs. This is available_parallelism: it honours CPU affinity and
/// cgroup CPU quotas, so inside a limited cgroup it is smaller than the host
/// core count that the host-wide load average is measured against.
fn cpu_count() -> Option<usize> {
    std::thread::available_parallelism().ok().map(Into::into)
}

fn probe_failed(label: &str) {
    if let Some(index) = PROBE_LABELS.iter().position(|known| *known == label) {
        PROBE_FAILURES[index].fetch_add(1, Relaxed);
    }
}

/// RAII slot in the connection cap; released on drop, including panics.
struct ConnSlot<'a>(&'a AtomicUsize);

impl<'a> ConnSlot<'a> {
    fn try_acquire(active: &'a AtomicUsize, max: usize) -> Option<Self> {
        if active.fetch_add(1, Relaxed) >= max {
            active.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Self(active))
    }
}

impl Drop for ConnSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// Read a /proc or /sys file. A missing or unreadable file is `None`, never
/// an empty string, so callers cannot turn a failed read into a fake value.
fn read_opt(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}
fn read(p: &str) -> String {
    read_opt(p).unwrap_or_default()
}
/// Directories a root run may take probe helpers (`bootc`,
/// `systemctl`, `df`) from, in order — the same fixed list
/// oxidation-fw uses. The shipped unit is DynamicUser, but a
/// manual root start must not resolve helpers through a spoofed
/// inherited `PATH` either.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Pin the child's `PATH` to [`TRUSTED_PATH`] for a root run so
/// a probe helper's own subprocess lookups cannot resolve
/// through an inherited, possibly spoofed, search path.
/// Unprivileged runs (the shipped DynamicUser unit) inherit
/// `PATH` unchanged.
fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// Effective uid is root, from `/proc/self/status`; unreadable or
/// unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve a helper name to the path that will be exec'd. Root
/// takes the first existing candidate in [`TRUSTED_DIRS`] only,
/// or a deliberately nonexistent absolute path when none exists
/// so the probe fails closed instead of falling back to `PATH`.
/// Unprivileged runs keep the plain name (PATH lookup), as
/// before. `exists` is the filesystem seam for tests.
fn helper_program(name: &str, root: bool, exists: impl Fn(&std::path::Path) -> bool) -> PathBuf {
    if !root {
        return PathBuf::from(name);
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| std::path::Path::new(dir).join(name))
        .find(|candidate| exists(candidate))
        .unwrap_or_else(|| PathBuf::from(format!("/nonexistent/{name}")))
}

fn cmd(program: &str, args: &[&str]) -> Option<String> {
    let output = run_probe(program, args);
    if output.is_none() {
        probe_failed(program);
    }
    output
}
fn run_probe(program: &str, args: &[&str]) -> Option<String> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let root = euid_is_root();
    let resolved = helper_program(program, root, |candidate| candidate.is_file());
    let mut command = Command::new(&resolved);
    pin_child_path(&mut command, root);
    let mut child = command
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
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
        let mut poll_attempt = 0u32;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    let output = receiver.recv_timeout(remaining).ok()??;
                    return Some(String::from_utf8_lossy(&output).trim().to_owned());
                }
                Ok(None) => {
                    std::thread::sleep(remaining.min(probe_poll_delay(poll_attempt)));
                    poll_attempt = poll_attempt.saturating_add(1);
                }
                _ => break,
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// How long `run_probe` sleeps between `try_wait` polls on attempt
/// `attempt` (0-based). Probes are TTL-cached, but a cache miss runs
/// on the `/healthz`/`/readyz` request path with the cache lock held,
/// and the helpers (`df`, `systemctl --failed`) finish in a few
/// milliseconds, so the previous flat 10ms poll added ~10ms to every
/// miss: measured 2026-12-27 on BITSoc, median 10.38ms for
/// `/bin/true` through this loop shape vs 0.50ms for a blocking
/// wait. Backing off from 100us doubling to the same 10ms cap (the
/// scheme oxctl's `run_probe` already uses) detects fast probes
/// promptly — 0.68ms median in the same measurement — while a hung
/// probe still wakes no more often than before and is killed at the
/// same `PROBE_TIMEOUT` deadline.
fn probe_poll_delay(attempt: u32) -> Duration {
    const FIRST: Duration = Duration::from_micros(100);
    const CAP: Duration = Duration::from_millis(10);
    FIRST
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(CAP)
}

/// TTL cache for subprocess probes. Measured 2026-12-20
/// (docs/benchmarks.md): /healthz cost 130-400 ms because every
/// request forked `systemctl --failed` and `bootc status --json`,
/// while /metrics (mostly /proc) cost ~11 ms including curl.
/// bootc deployment state changes on update/stage/reboot, not per
/// second, so 30 s staleness is invisible to operators; failed-unit
/// count feeds /readyz, so its TTL stays at 2 s (readiness can lag
/// a unit failure/recovery by at most that). Failures are cached
/// too: a broken systemctl must not turn health polling into a
/// fork storm. The lock is held across the probe so concurrent
/// requests share one subprocess instead of stampeding.
struct ProbeCache<T> {
    ttl: Duration,
    slot: Mutex<Option<(Instant, Option<T>)>>,
}

impl<T: Clone> ProbeCache<T> {
    const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            slot: Mutex::new(None),
        }
    }

    fn get(&self, probe: impl FnOnce() -> Option<T>) -> Option<T> {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, value)) = &*slot {
            if at.elapsed() < self.ttl {
                return value.clone();
            }
        }
        let value = probe();
        *slot = Some((Instant::now(), value.clone()));
        value
    }
}

static BOOTC_CACHE: ProbeCache<String> = ProbeCache::new(Duration::from_secs(30));
static FAILED_CACHE: ProbeCache<usize> = ProbeCache::new(Duration::from_secs(2));
static DF_CACHE: ProbeCache<String> = ProbeCache::new(Duration::from_secs(5));

fn bootc_status_json() -> Option<String> {
    BOOTC_CACHE.get(|| cmd("bootc", &["status", "--json"]))
}

fn failed_units() -> Option<usize> {
    FAILED_CACHE.get(|| {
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
            .parse::<f64>()
            .ok()
            // f64 parsing accepts "NaN"/"inf"/"-5": none is a reading.
            // df can print >100% when reserved blocks are in use; the
            // gauge is a 0-100 share, so clamp rather than drop it.
            .filter(|percent| percent.is_finite() && *percent >= 0.0)
            .map(|percent| percent.min(100.0))
    })
}

fn meminfo(info: &str, key: &str) -> Option<u64> {
    let line = info.lines().find_map(|line| line.strip_prefix(key))?;
    let mut fields = line.split_whitespace();
    // For byte-valued fields, the kernel reports KiB with the unit "kB".
    let (Some(kib), Some("kB"), None) = (fields.next(), fields.next(), fields.next()) else {
        return None;
    };
    kib.parse::<u64>().ok()?.checked_mul(1024)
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
    let one = average(fields.next());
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

/// Fixed staged-reboot config path. There is deliberately no
/// environment override: nothing set or documented one, and the
/// agent inherits its supervisor's environment, so an override
/// would let inherited env redirect the auto-reboot policy read
/// to an attacker-chosen file. Operators edit the fixed file.
fn update_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

/// Current staged-reboot decision. Config errors defer (fail closed).
/// When auto_reboot is false (opt-out, or missing config) this is a config read only:
/// evaluate() returns Disabled before probing clock/bootc/health.
fn reboot_decision() -> Decision {
    let config = match Config::load(&update_config_path()) {
        Ok(config) => config,
        Err(err) => {
            probe_failed("update_config");
            return Decision::Defer {
                reason: format!("update config invalid ({err}); failing closed"),
            };
        }
    };
    evaluate(
        &config,
        &SystemClock,
        &BootcProbe {
            program: helper_program("bootc", euid_is_root(), |candidate| candidate.is_file()),
        },
        &SystemdHealth {
            program: Some(helper_program("systemctl", euid_is_root(), |candidate| {
                candidate.is_file()
            })),
        },
        config.defer_until(),
    )
}

/// SELinux enforcement from /sys/fs/selinux/enforce. No selinuxfs means
/// SELinux is off, a real "not enforcing"; an unreadable or garbled file
/// is unknown, never a fake 0.
fn selinux_enforcing(read: io::Result<String>) -> Option<bool> {
    match read {
        Ok(text) => match text.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn read_selinux() -> Option<bool> {
    selinux_enforcing(std::fs::read_to_string("/sys/fs/selinux/enforce"))
}

/// Used share of memory, 0-100. `None` (NaN on the wire) unless both
/// figures are present and consistent: MemAvailable above MemTotal is a
/// broken source, and saturating it would fake a 0% reading.
fn memory_used_percent(total: Option<u64>, available: Option<u64>) -> Option<f64> {
    match (total, available) {
        (Some(total), Some(available)) if total > 0 && available <= total => {
            Some(100.0 * (total - available) as f64 / total as f64)
        }
        _ => None,
    }
}

fn metrics() -> String {
    let started = Instant::now();
    let up: Option<f64> = read_opt("/proc/uptime").and_then(|text| uptime_seconds(&text));
    let load = loadavg(&read("/proc/loadavg"));
    let selinux = read_selinux().map(u8::from);
    let memory = read("/proc/meminfo");
    let total = meminfo(&memory, "MemTotal:");
    let available = meminfo(&memory, "MemAvailable:");
    let memory_used = memory_used_percent(total, available);
    // df exits non-zero if any operand is missing, which would turn the root
    // metric into NaN on hosts without /boot, so only ask for what exists.
    let mut df_args = vec!["-P", "/", "/var"];
    if std::path::Path::new("/boot").exists() {
        df_args.push("/boot");
    }
    let df = DF_CACHE.get(|| cmd("df", &df_args)).unwrap_or_default();
    let disk_used = disk_used_percent(&df, "/").unwrap_or(f64::NAN);
    let failed = failed_units().map_or_else(|| "NaN".to_owned(), |count| count.to_string());
    let mut output = String::new();
    // An unreadable source is NaN, not 0: a fake zero would read as a real
    // measurement (and make memory/load alerts and dashboards lie).
    gauge_or_nan(
        &mut output,
        "oxidation_uptime_seconds",
        "Seconds since system boot; NaN if /proc/uptime is unreadable.",
        up,
    );
    gauge_or_nan(
        &mut output,
        "oxidation_load1",
        "One-minute system load average; NaN if /proc/loadavg is unreadable.",
        load.one,
    );
    gauge_or_nan(
        &mut output,
        "oxidation_memory_total_bytes",
        "Total physical memory in bytes; NaN if unreadable.",
        total,
    );
    gauge_or_nan(
        &mut output,
        "oxidation_memory_available_bytes",
        "Memory available without swapping in bytes; NaN if unreadable.",
        available,
    );
    gauge_or_nan(
        &mut output,
        "oxidation_memory_used_percent",
        "Percentage of physical memory in use; NaN if meminfo is unreadable or inconsistent.",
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
    gauge_or_nan(
        &mut output,
        "oxidation_selinux_enforcing",
        "Whether SELinux is enforcing (0 when selinuxfs is absent); NaN if unreadable.",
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
    gauge_or_nan(
        &mut output,
        "oxidation_cpu_count",
        "Usable CPUs (available_parallelism: honours affinity and cgroup quota, so it can be below the host core count); NaN if unavailable.",
        cpu_count(),
    );
    self_metrics(&mut output, started.elapsed().as_secs_f64());
    output
}

fn uptime_seconds(text: &str) -> Option<f64> {
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value >= 0.0)
}

/// Agent self-metrics. Every value is read from live state mutated on the
/// real request/probe/accept paths; nothing is precomputed or constant.
fn self_metrics(output: &mut String, scrape_seconds: f64) {
    if let Some((_, Some(start))) = START.get() {
        gauge(
            output,
            "oxidation_agent_process_start_time_seconds",
            "Unix time the agent process started; changes indicate restarts.",
            "",
            start,
        );
    }
    gauge(
        output,
        "oxidation_agent_scrape_duration_seconds",
        "Seconds spent collecting this scrape's host metrics, including subprocess probes.",
        "",
        scrape_seconds,
    );
    counter_family(
        output,
        "oxidation_agent_http_requests_total",
        "HTTP requests handled, by route (fixed set; unknown paths share not_found).",
        "route",
        &ROUTE_LABELS,
        &REQUESTS,
    );
    counter_family(
        output,
        "oxidation_agent_probe_failures_total",
        "Failed host probes (spawn error, timeout, non-zero exit, oversize output, or invalid update config), by probe.",
        "probe",
        &PROBE_LABELS,
        &PROBE_FAILURES,
    );
    gauge(
        output,
        "oxidation_agent_connections_active",
        "Connections currently being served.",
        "",
        ACTIVE_CONNECTIONS.load(Relaxed),
    );
    gauge(
        output,
        "oxidation_agent_connections_max",
        "Configured concurrent connection cap.",
        "",
        MAX_CONNECTIONS,
    );
    for (name, help, counter) in [
        (
            "oxidation_agent_connections_rejected_total",
            "Connections closed unserved because the connection cap was reached.",
            &REJECTED_CONNECTIONS,
        ),
        (
            "oxidation_agent_accept_errors_total",
            "Errors returned by accept() on the listener.",
            &ACCEPT_ERRORS,
        ),
        (
            "oxidation_agent_connection_errors_total",
            "Connections that ended in an I/O error or request timeout.",
            &CONNECTION_ERRORS,
        ),
    ] {
        writeln!(
            output,
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
            counter.load(Relaxed)
        )
        .expect("writing to a String cannot fail");
    }
}

fn counter_family(
    output: &mut String,
    name: &str,
    help: &str,
    key: &str,
    labels: &[&str],
    values: &[AtomicU64],
) {
    writeln!(output, "# HELP {name} {help}\n# TYPE {name} counter")
        .expect("writing to a String cannot fail");
    for (value_label, counter) in labels.iter().zip(values) {
        writeln!(
            output,
            "{name}{} {}",
            label(key, value_label),
            counter.load(Relaxed)
        )
        .expect("writing to a String cannot fail");
    }
}

fn gauge_or_nan(
    output: &mut String,
    name: &str,
    help: &str,
    value: Option<impl std::fmt::Display>,
) {
    let value = value.map_or_else(|| "NaN".to_owned(), |value| value.to_string());
    gauge(output, name, help, "", value);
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
    // null (not 0) when systemd cannot be queried, so liveness JSON never
    // claims a clean unit state it did not observe.
    let failed = failed_json(failed_units());
    let bootc = bootc_status_json()
        .filter(|output| !output.is_empty())
        .unwrap_or_else(|| "null".into());
    // Unreadable host/SELinux state is null, not "" or false.
    let host = read_opt("/proc/sys/kernel/hostname")
        .map_or_else(|| "null".to_owned(), |name| json_string(name.trim()));
    let selinux = read_selinux().map_or_else(|| "null".to_owned(), |on| on.to_string());
    format!(
        "{{\"host\":{host},\"selinux_enforcing\":{selinux},\"failed_units\":{failed},\"staged_reboot\":\"{}\",\"bootc\":{bootc}}}",
        reboot_decision().token(),
    )
}

fn failed_json(failed: Option<usize>) -> String {
    failed.map_or_else(|| "null".to_owned(), |count| count.to_string())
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

impl Route {
    fn label(&self) -> &'static str {
        match self {
            Route::Health => "healthz",
            Route::Ready => "readyz",
            Route::Metrics => "metrics",
            Route::Version => "version",
            Route::NotFound => "not_found",
            Route::MethodNotAllowed => "method_not_allowed",
            Route::BadRequest => "bad_request",
        }
    }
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
        "/version" => Route::Version,
        _ => Route::NotFound,
    };
    (route, head)
}

/// End of the request head (index just past the blank line), accepting
/// CRLF or bare-LF line endings; the earliest terminator wins.
fn head_end(bytes: &[u8]) -> Option<usize> {
    let crlf = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    let lf = bytes.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    crlf.into_iter().chain(lf).min()
}

/// Read the whole request head under one deadline and size cap. The old
/// reader stopped at the first line, leaving headers unread in the
/// socket; closing with unread input makes the kernel send a reset that
/// can truncate the response. `None` for an oversized or incomplete head.
fn read_head(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut head = Vec::new();
    let mut buf = [0; 2048];
    loop {
        if let Some(end) = head_end(&head) {
            head.truncate(end);
            return Ok(Some(head));
        }
        let room = MAX_REQUEST_HEAD.saturating_sub(head.len()).min(buf.len());
        if room == 0 {
            return Ok(None);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let n = stream.read(&mut buf[..room])?;
        if n == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&buf[..n]);
    }
}

/// Request line and every Host header value from a request head.
fn parse_head(head: &[u8]) -> Option<(&str, Vec<&str>)> {
    let mut lines = std::str::from_utf8(head).ok()?.lines();
    let line = lines.next()?;
    let hosts = lines
        .filter_map(|header| header.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())
        .collect();
    Some((line, hosts))
}

/// DNS-rebinding guard for a loopback-bound agent: a web page can point
/// its own name at 127.0.0.1 and read the unauthenticated endpoints as
/// same-origin, but cannot make a browser send a loopback Host. No Host
/// at all is not a browser and is allowed.
fn loopback_host(hosts: &[&str]) -> bool {
    let port_ok = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    match hosts {
        [] => true,
        [host] => {
            if let Some(rest) = host.strip_prefix('[') {
                let Some((addr, tail)) = rest.split_once(']') else {
                    return false;
                };
                let tail_ok = tail.is_empty() || tail.strip_prefix(':').is_some_and(port_ok);
                return tail_ok && addr.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
            }
            let name = match host.rsplit_once(':') {
                Some((name, port)) if port_ok(port) => name,
                Some(_) => return false,
                None => host,
            };
            name.eq_ignore_ascii_case("localhost")
                || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
        }
        _ => false,
    }
}

/// Route one request head. A non-loopback Host on a loopback-bound agent
/// is a 400 (the label set is fixed, and rejecting a bad Host as a bad
/// request is the common convention).
fn route_head(head: Option<&[u8]>, loopback_only: bool) -> (Route, bool) {
    match head.and_then(parse_head) {
        Some((_, hosts)) if loopback_only && !loopback_host(&hosts) => (Route::BadRequest, false),
        Some((line, _)) => route(line),
        None => (Route::BadRequest, false),
    }
}

fn serve(mut stream: TcpStream, loopback_only: bool) -> io::Result<()> {
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let (route, head) = route_head(read_head(&mut stream)?.as_deref(), loopback_only);
    if let Some(index) = ROUTE_LABELS
        .iter()
        .position(|known| *known == route.label())
    {
        REQUESTS[index].fetch_add(1, Relaxed);
    }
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
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{allow}\r\n",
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
    init_start();
    match parse_flags(std::env::args_os().skip(1)) {
        Ok(Mode::Serve) => {}
        Ok(Mode::Help) => {
            println!(
                "Usage: oxidation-agent [--once | --reboot-check | --help | --version]\n\n\
                 Serve /healthz, /readyz, /metrics, and /version on 127.0.0.1:9109 (OX_AGENT_ADDR overrides;\n\
                 a non-loopback bind is refused unless OX_AGENT_ALLOW_NONLOOPBACK=1, and is unauthenticated).\n\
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
    // Non-UTF-8 values are kept (lossily) so they fail loudly instead of
    // silently falling back to the default.
    let env_lossy = |name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    let addr = env_lossy("OX_AGENT_ADDR").unwrap_or_else(|| "127.0.0.1:9109".into());
    let listener = TcpListener::bind(&addr).unwrap_or_else(|err| {
        eprintln!("oxidation-agent: cannot bind {addr}: {err}");
        std::process::exit(1);
    });
    // The surface is unauthenticated: say so loudly if it is not loopback-only.
    // On loopback, enforce loopback Host names (DNS-rebinding guard); a
    // non-loopback bind is scraped by name/IP, so the guard cannot apply.
    let loopback_only = listener
        .local_addr()
        .is_ok_and(|bound| bound.ip().is_loopback());
    if !loopback_only {
        // Fail closed, mirroring oxidation-web's --allow-lan: the
        // surface is unauthenticated, so a stray OX_AGENT_ADDR must
        // not quietly expose /metrics. The listener is dropped on
        // exit; nothing has been served yet. Guard policy
        // (allow_tcp/web_sources) is the second layer, not the only.
        if env_lossy("OX_AGENT_ALLOW_NONLOOPBACK").as_deref() != Some("1") {
            eprintln!(
                "oxidation-agent: refusing non-loopback bind {addr}: /healthz and /metrics are \
                 unauthenticated; set OX_AGENT_ALLOW_NONLOOPBACK=1 only on a trusted LAN with \
                 guard web_sources naming that LAN"
            );
            std::process::exit(2);
        }
        eprintln!(
            "oxidation-agent: WARNING {addr} is not loopback; /healthz and /metrics are unauthenticated"
        );
    }
    let reboot_secs = reboot_check_secs(env_lossy("OX_AGENT_REBOOT_CHECK_SECS").as_deref())
        .unwrap_or_else(|err| {
            eprintln!("oxidation-agent: {err}");
            std::process::exit(2);
        });
    spawn_reboot_reporter(reboot_secs);
    eprintln!("oxidation-agent listening on {addr} (/healthz /readyz /metrics /version)");
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            ACCEPT_ERRORS.fetch_add(1, Relaxed);
            // EMFILE/ENFILE persist until a connection closes: back off
            // instead of spinning the accept loop at full CPU.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let Some(slot) = ConnSlot::try_acquire(&ACTIVE_CONNECTIONS, MAX_CONNECTIONS) else {
            REJECTED_CONNECTIONS.fetch_add(1, Relaxed);
            continue;
        };
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            if serve(stream, loopback_only).is_err() {
                CONNECTION_ERRORS.fetch_add(1, Relaxed);
            }
        });
        if spawned.is_err() {
            // The closure (and its slot) was dropped with the failed spawn.
            REJECTED_CONNECTIONS.fetch_add(1, Relaxed);
        }
    }
}

/// OX_AGENT_REBOOT_CHECK_SECS: unset means 60; 0 disables; 1..=86400 is the
/// interval. Anything else (non-integer, negative, over a day) is a hard
/// config error rather than a silent fallback to the default.
fn reboot_check_secs(value: Option<&str>) -> Result<u64, String> {
    let Some(value) = value else { return Ok(60) };
    match value.trim().parse::<u64>() {
        Ok(secs) if secs <= MAX_REBOOT_CHECK_SECS => Ok(secs),
        Ok(_) => Err(format!(
            "OX_AGENT_REBOOT_CHECK_SECS={value:?} exceeds the maximum of {MAX_REBOOT_CHECK_SECS} seconds"
        )),
        Err(_) => Err(format!(
            "OX_AGENT_REBOOT_CHECK_SECS={value:?} is not a non-negative integer"
        )),
    }
}

/// Periodically evaluate the staged-reboot policy and log decision
/// *changes* to the journal. Reporting only, never actuation.
/// OX_AGENT_REBOOT_CHECK_SECS overrides the 60s interval; 0 disables.
fn spawn_reboot_reporter(secs: u64) {
    if secs == 0 {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("reboot-reporter".into())
        .spawn(move || {
            let mut last = String::new();
            loop {
                let report = reboot_decision().describe();
                if report != last {
                    // eprintln! would panic (killing reporting for good)
                    // if stderr became a broken pipe.
                    let _ = writeln!(
                        io::stderr().lock(),
                        "oxidation-agent staged-reboot: {report}"
                    );
                    last = report;
                }
                std::thread::sleep(std::time::Duration::from_secs(secs));
            }
        });
    if let Err(err) = spawned {
        eprintln!("oxidation-agent: WARNING staged-reboot reporter not started: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_resolves_helpers_from_trusted_dirs_only() {
        assert_eq!(
            helper_program("bootc", true, |candidate| {
                candidate == std::path::Path::new("/usr/bin/bootc")
            }),
            PathBuf::from("/usr/bin/bootc")
        );
        assert_eq!(
            helper_program("bootc", true, |_| false),
            PathBuf::from("/nonexistent/bootc")
        );
        assert_eq!(
            helper_program("bootc", false, |_| false),
            PathBuf::from("bootc")
        );
    }

    #[test]
    fn root_child_path_is_pinned_to_trusted_dirs() {
        assert_eq!(TRUSTED_PATH, TRUSTED_DIRS.join(":"));
        let mut root_cmd = Command::new("/usr/bin/bootc");
        pin_child_path(&mut root_cmd, true);
        assert!(root_cmd.get_envs().any(|(key, value)| {
            key == "PATH" && value.is_some_and(|value| value == TRUSTED_PATH)
        }));
        let mut user_cmd = Command::new("bootc");
        pin_child_path(&mut user_cmd, false);
        assert_eq!(user_cmd.get_envs().count(), 0, "non-root inherits PATH");
    }

    #[test]
    fn probe_poll_delay_backs_off_to_the_old_flat_poll() {
        // Fast probes are re-checked sub-millisecond at first...
        assert_eq!(probe_poll_delay(0), Duration::from_micros(100));
        assert!(probe_poll_delay(3) < Duration::from_millis(1));
        // ...the delay only ever grows...
        for attempt in 0..16 {
            assert!(probe_poll_delay(attempt) <= probe_poll_delay(attempt + 1));
        }
        // ...and it caps at the previous flat 10ms poll, so a hung
        // probe wakes no more often than it used to.
        assert_eq!(probe_poll_delay(7), Duration::from_millis(10));
        assert_eq!(probe_poll_delay(u32::MAX), Duration::from_millis(10));
    }

    #[test]
    fn probe_cache_serves_ttl_then_refreshes() {
        use std::sync::atomic::AtomicUsize;
        let calls = AtomicUsize::new(0);
        let cache = ProbeCache::new(Duration::from_millis(30));
        let probe = || {
            calls.fetch_add(1, Relaxed);
            Some(calls.load(Relaxed))
        };
        assert_eq!(cache.get(probe), Some(1));
        assert_eq!(cache.get(probe), Some(1), "within TTL: no new probe");
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(cache.get(probe), Some(2), "after TTL: probe again");
        // Failures are cached too (no fork storm on broken systemctl).
        let failing: ProbeCache<usize> = ProbeCache::new(Duration::from_secs(60));
        assert_eq!(failing.get(|| None), None);
        assert_eq!(failing.get(|| Some(9)), None);
    }

    #[test]
    fn routes_only_by_method_and_request_target() {
        for (line, expected) in [
            ("GET /healthz HTTP/1.1\r", (Route::Health, false)),
            ("GET /readyz HTTP/1.0", (Route::Ready, false)),
            ("HEAD /metrics?probe=1 HTTP/1.1", (Route::Metrics, true)),
            ("GET /version HTTP/1.1", (Route::Version, false)),
            ("GET /version?probe=1 HTTP/1.0", (Route::Version, false)),
            ("GET /version-extra HTTP/1.1", (Route::NotFound, false)),
            ("HEAD /version HTTP/1.1", (Route::Version, true)),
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
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close",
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
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 21\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
        );

        let mut output = Vec::new();
        respond(&mut output, Route::MethodNotAllowed, false).unwrap();
        let response = String::from_utf8(output).unwrap();
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(response.ends_with("Allow: GET, HEAD\r\n\r\n{\"error\":\"method_not_allowed\"}"));
    }

    #[test]
    fn loopback_host_guard_blocks_dns_rebinding_names() {
        assert!(loopback_host(&[]));
        for ok in [
            "localhost",
            "LOCALHOST:9109",
            "127.0.0.1",
            "127.1.2.3:9109",
            "[::1]",
            "[::1]:9109",
        ] {
            assert!(loopback_host(&[ok]), "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:9109",
            "192.168.1.5",
            "[2001:db8::1]",
            "localhost:abc",
            "localhost:",
            "127.0.0.1:9109:extra",
            "[::1]x",
            "",
        ] {
            assert!(!loopback_host(&[bad]), "{bad}");
        }
        // Duplicate Host headers are ambiguous, even if both loopback.
        assert!(!loopback_host(&["127.0.0.1", "127.0.0.1"]));
        // route_head applies the guard only on a loopback bind.
        let head = b"GET /metrics HTTP/1.1\r\nHost: evil.example\r\n\r\n";
        assert_eq!(route_head(Some(head), true), (Route::BadRequest, false));
        assert_eq!(route_head(Some(head), false), (Route::Metrics, false));
        let ok = b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:9109\r\n\r\n";
        assert_eq!(route_head(Some(ok), true), (Route::Metrics, false));
        assert_eq!(route_head(None, true), (Route::BadRequest, false));
    }

    #[test]
    fn unavailable_readings_are_unknown_never_fake_zero() {
        // SELinux: absent selinuxfs is a real "off"; unreadable/garbled
        // is unknown.
        assert_eq!(selinux_enforcing(Ok("1\n".into())), Some(true));
        assert_eq!(selinux_enforcing(Ok("0".into())), Some(false));
        assert_eq!(selinux_enforcing(Ok("yes".into())), None);
        assert_eq!(
            selinux_enforcing(Err(io::ErrorKind::NotFound.into())),
            Some(false)
        );
        assert_eq!(
            selinux_enforcing(Err(io::ErrorKind::PermissionDenied.into())),
            None
        );
        // Memory: inconsistent meminfo must not saturate to 0%.
        assert_eq!(memory_used_percent(Some(100), Some(25)), Some(75.0));
        assert_eq!(memory_used_percent(Some(100), Some(100)), Some(0.0));
        assert_eq!(memory_used_percent(Some(100), Some(101)), None);
        assert_eq!(memory_used_percent(Some(0), Some(0)), None);
        assert_eq!(memory_used_percent(None, Some(1)), None);
        assert_eq!(memory_used_percent(Some(100), None), None);
        // Disk: NaN/inf/negative df output is not a reading; >100%
        // (reserved blocks) clamps to the 0-100 gauge.
        let df = |pct: &str| {
            format!("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 {pct} /\n")
        };
        assert_eq!(disk_used_percent(&df("50%"), "/"), Some(50.0));
        assert_eq!(disk_used_percent(&df("105%"), "/"), Some(100.0));
        assert_eq!(disk_used_percent(&df("NaN%"), "/"), None);
        assert_eq!(disk_used_percent(&df("inf%"), "/"), None);
        assert_eq!(disk_used_percent(&df("-5%"), "/"), None);
    }

    #[test]
    fn head_end_finds_earliest_terminator() {
        assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r\nbody"), Some(18));
        assert_eq!(head_end(b"GET / HTTP/1.1\n\n"), Some(16));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: x\r\n"), None);
        assert_eq!(head_end(b""), None);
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
    fn malformed_meminfo_fields_do_not_emit_numeric_readings() {
        for malformed in ["0", "0 B", "0 kB extra"] {
            let memory = format!("MemAvailable: {malformed}\nSwapFree: {malformed}\n");
            let mut output = String::new();
            gauge_or_nan(
                &mut output,
                "oxidation_memory_available_bytes",
                "Memory available without swapping in bytes.",
                meminfo(&memory, "MemAvailable:"),
            );
            proc_gauges(&mut output, &loadavg(""), &memory);

            assert!(
                output.contains("\noxidation_memory_available_bytes NaN\n"),
                "{malformed:?}: {output}"
            );
            assert!(!output.contains("oxidation_swap_free_bytes"), "{output}");
        }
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

    fn quoted_or_bare_names(text: &str, require_quote: bool) -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        for (index, _) in text.match_indices("oxidation_") {
            let prev = text[..index].chars().next_back();
            let ok = if require_quote {
                prev == Some('"')
            } else {
                !prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
            };
            if ok {
                names.insert(
                    text[index..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect(),
                );
            }
        }
        names
    }

    fn emitted_names() -> std::collections::BTreeSet<String> {
        let source = include_str!("main.rs");
        let production = source.split_once("#[cfg(test)]").unwrap().0;
        quoted_or_bare_names(production, true)
    }

    // These two files are read from the monorepo's observability/ directory at
    // compile time, so the tests only build inside the full Oxidation checkout.
    // Packaging this crate standalone (e.g. cargo package/publish) needs these
    // include_str! paths vendored or the two tests below gated out.
    const RULES: &str = include_str!("../../../observability/prometheus/oxidation-agent.rules.yml");
    const DASHBOARD: &str = include_str!("../../../observability/grafana/oxidation-agent.json");

    #[test]
    fn alerts_and_dashboard_reference_only_emitted_metrics() {
        let emitted = emitted_names();
        assert!(emitted.contains("oxidation_load1"));
        for (file, text) in [("rules", RULES), ("dashboard", DASHBOARD)] {
            for name in quoted_or_bare_names(text, false) {
                assert!(
                    emitted.contains(&name),
                    "{file} references unknown metric {name}"
                );
            }
        }
    }

    #[test]
    fn every_emitted_metric_is_alerted_or_charted_unless_listed() {
        // Deliberately unalerted: build_info is an identity series, and
        // memory_used_percent duplicates the available/total ratio alerts use.
        let exempt = [
            "oxidation_agent_build_info",
            "oxidation_memory_used_percent",
        ];
        let referenced: String = [RULES, DASHBOARD].concat();
        for name in emitted_names() {
            assert!(
                exempt.contains(&name.as_str()) || referenced.contains(&name),
                "{name} is emitted but neither alerted nor charted"
            );
        }
    }

    #[test]
    fn connection_cap_is_enforced_and_released() {
        let active = AtomicUsize::new(0);
        let first = ConnSlot::try_acquire(&active, 2).unwrap();
        let second = ConnSlot::try_acquire(&active, 2).unwrap();
        assert!(ConnSlot::try_acquire(&active, 2).is_none());
        assert_eq!(
            active.load(Relaxed),
            2,
            "a rejected acquire must not leak a slot"
        );
        drop(first);
        assert!(ConnSlot::try_acquire(&active, 2).is_some());
        drop(second);
        assert_eq!(active.load(Relaxed), 0);
    }

    #[test]
    fn route_labels_are_a_bounded_unique_set() {
        let routes = [
            Route::Health,
            Route::Ready,
            Route::Metrics,
            Route::Version,
            Route::NotFound,
            Route::MethodNotAllowed,
            Route::BadRequest,
        ];
        let labels: std::collections::BTreeSet<_> = routes.iter().map(Route::label).collect();
        assert_eq!(labels.len(), ROUTE_LABELS.len());
        assert!(labels.iter().all(|label| ROUTE_LABELS.contains(label)));
    }

    #[test]
    fn probe_failures_count_real_failures_with_bounded_labels() {
        let before = PROBE_FAILURES[0].load(Relaxed);
        // Missing binary and non-zero exit both fail the probe.
        assert_eq!(cmd("systemctl", &["--oxidation-no-such-flag"]), None);
        assert!(PROBE_FAILURES[0].load(Relaxed) > before);

        probe_failed("not-a-known-probe");
        let mut output = String::new();
        self_metrics(&mut output, 0.5);
        assert_eq!(
            output
                .matches("oxidation_agent_probe_failures_total{probe=")
                .count(),
            4
        );
        assert_eq!(
            output
                .matches("oxidation_agent_http_requests_total{route=")
                .count(),
            7
        );
        assert!(output.contains("# TYPE oxidation_agent_probe_failures_total counter"));
        assert!(output.contains("# TYPE oxidation_agent_connections_rejected_total counter"));
        assert!(output.contains("oxidation_agent_scrape_duration_seconds 0.5\n"));
        assert!(output.contains("oxidation_agent_connections_max 64\n"));
    }

    #[test]
    fn unreadable_sources_are_nan_not_zero() {
        let mut output = String::new();
        gauge_or_nan(&mut output, "m", "h", None::<u64>);
        assert!(output.ends_with("m NaN\n"));
        assert_eq!(uptime_seconds("123.5 99.0"), Some(123.5));
        assert_eq!(uptime_seconds(""), None);
        assert_eq!(uptime_seconds("-1 0"), None);
        assert_eq!(uptime_seconds("inf 0"), None);
        assert_eq!(failed_json(None), "null");
        assert_eq!(failed_json(Some(0)), "0");
    }

    #[test]
    fn update_config_path_is_the_fixed_default() {
        assert_eq!(update_config_path(), PathBuf::from(DEFAULT_CONFIG_PATH));
        assert_eq!(
            update_config_path(),
            PathBuf::from("/etc/oxidation/update.conf")
        );
    }

    #[test]
    fn reboot_check_interval_is_validated() {
        assert_eq!(reboot_check_secs(None), Ok(60));
        assert_eq!(reboot_check_secs(Some("0")), Ok(0));
        assert_eq!(reboot_check_secs(Some(" 30 ")), Ok(30));
        assert!(reboot_check_secs(Some("soon")).is_err());
        assert!(reboot_check_secs(Some("-5")).is_err());
        assert!(reboot_check_secs(Some("")).is_err());
        assert_eq!(reboot_check_secs(Some("86400")), Ok(86_400));
        for over in ["86401", "18446744073709551615"] {
            let err = reboot_check_secs(Some(over)).unwrap_err();
            assert!(err.contains("exceeds the maximum of 86400"), "{err}");
        }
        // Overflows u64: rejected as not an integer, never wrapped.
        assert!(reboot_check_secs(Some("18446744073709551616")).is_err());
    }

    #[test]
    fn start_time_is_reported_once_initialised() {
        init_start();
        let mut output = String::new();
        self_metrics(&mut output, 0.0);
        let line = output
            .lines()
            .find(|l| l.starts_with("oxidation_agent_process_start_time_seconds "))
            .expect("start time series present");
        let secs: u64 = line.rsplit_once(' ').unwrap().1.parse().unwrap();
        assert!(secs > 1_600_000_000);
    }

    #[test]
    fn cpu_count_is_a_positive_number_or_nan_never_zero() {
        let mut output = String::new();
        gauge_or_nan(&mut output, "oxidation_cpu_count", "h", cpu_count());
        let value = output.lines().last().unwrap().rsplit_once(' ').unwrap().1;
        assert!(
            value == "NaN" || value.parse::<usize>().is_ok_and(|n| n >= 1),
            "{value}"
        );
        let mut output = String::new();
        gauge_or_nan(&mut output, "oxidation_cpu_count", "h", None::<usize>);
        assert!(output.ends_with("oxidation_cpu_count NaN\n"));
    }
}
