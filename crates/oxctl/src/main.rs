//! oxctl: Oxidation admin CLI.
//!
//! Std-only. Read-only probes by default (status/doctor/update-check/
//! rollback-list read /proc, /sys and, when present, bootc/systemctl).
//! The only mutating paths are `update --apply` and `rollback --apply`
//! (root + bootc) and, on Pure, `web-token rotate`, which only asks
//! PID 1 to rotate the dashboard token (the admin shell cannot write
//! the token file or restart the web service itself). On a
//! non-bootc host (dev laptop, container) every probe reports that
//! plainly instead of faking an atomic-update state.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

mod completions;
mod compose;
mod doctor_pure;
mod net_diag;
mod selinux_status;
mod service_pure;
mod tui;

// ------------------------------------------------------------- utilities

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Directories a root run may take helper binaries (`bootc`,
/// `systemctl`, `stty`, …) from, in order — the same fixed list
/// oxidation-fw and oxidation-web's mutation executor use.
pub(crate) const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// [`TRUSTED_DIRS`] as a `PATH` value, pinned into root helpers'
/// environment so their own subprocess lookups (bootc/ostree,
/// systemctl, youki, stty) cannot resolve through an inherited,
/// possibly spoofed, search path either.
pub(crate) const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Pin `command`'s child `PATH` to [`TRUSTED_PATH`] for a root
/// run; unprivileged runs inherit `PATH` unchanged.
pub(crate) fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// [`pin_child_path`] with the live root-for-exec check.
pub(crate) fn pin_root_child_path(command: &mut Command) {
    pin_child_path(command, root_for_exec());
}

/// Effective uid is root for exec-resolution purposes. Unlike
/// [`euid_root`] (the `--apply` gate, where unreadable status must
/// refuse), unreadable/unparsable status counts as root here so
/// the trusted-directory restriction applies (fail closed).
pub(crate) fn root_for_exec() -> bool {
    read_trim("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve `prog` to the path that will be exec'd. Root never
/// resolves through the inherited `PATH` — a spoofed `PATH` could
/// redirect e.g. `sudo oxctl update --apply`'s `bootc` — and
/// takes the first existing candidate in [`TRUSTED_DIRS`] only,
/// failing closed (`None`) when none exists. Unprivileged runs
/// keep the plain `PATH` lookup. `exists` is the test seam.
pub(crate) fn resolve_program(
    prog: &str,
    root: bool,
    path_var: Option<&std::ffi::OsStr>,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    if root {
        return TRUSTED_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(prog))
            .find(|candidate| exists(candidate))
            .map(|candidate| candidate.to_string_lossy().into_owned());
    }
    std::env::split_paths(path_var?)
        .map(|dir| dir.join(prog))
        .find(|candidate| exists(candidate))
        .map(|candidate| candidate.to_string_lossy().into_owned())
}

pub(crate) fn which(prog: &str) -> Option<String> {
    resolve_program(
        prog,
        root_for_exec(),
        std::env::var_os("PATH").as_deref(),
        |candidate| candidate.is_file(),
    )
}

/// Run a probe with a hard timeout; a hung systemctl/bootc must not hang
/// oxctl. Returns (success, combined stdout+stderr trimmed).
pub(crate) fn run_probe(prog: &str, args: &[&str], timeout: Duration) -> Option<(bool, String)> {
    // Exec the resolved path, never the bare name: spawn-time PATH
    // lookup would undo `which`'s root trusted-directory rule.
    // A prog already carrying a path separator is used as given.
    let resolved;
    let prog = if prog.contains('/') {
        prog
    } else {
        resolved = which(prog)?;
        &resolved
    };
    let mut command = Command::new(prog);
    pin_root_child_path(&mut command);
    let mut child = command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    // Drain both pipes while the child runs, or a full pipe stalls it.
    let (done, finished) = mpsc::channel();
    let stdout = drain(child.stdout.take()?, done.clone());
    let stderr = drain(child.stderr.take()?, done);
    let start = Instant::now();
    let mut poll_attempt = 0u32;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Some((false, format!("{prog} timed out after {timeout:?}")));
                }
                std::thread::sleep(poll_delay(poll_attempt, Duration::from_millis(25)));
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(_) => return None,
        }
    };
    // A background descendant can hold a pipe open after the child exits, so
    // wait for EOF only until the deadline (at least 100ms) and keep what
    // arrived. The reader thread ends when the last holder closes the pipe.
    let deadline = (start + timeout).max(Instant::now() + Duration::from_millis(100));
    for _ in 0..2 {
        if finished
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_err()
        {
            break;
        }
    }
    let take = |buffer: Arc<Mutex<Vec<u8>>>| buffer.lock().map(|b| b.clone()).ok();
    let out = take(stdout)?;
    let err = take(stderr)?;
    let mut text = String::from_utf8_lossy(&out).into_owned();
    let err = String::from_utf8_lossy(&err);
    if !err.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&err);
    }
    Some((status.success(), text.trim().to_string()))
}

/// How long a poll loop sleeps between checks on attempt `attempt`
/// (0-based), backing off from 100us doubling to `cap` -- the flat
/// interval the loop used before. Most probes (`df`, `systemctl
/// is-active`, `timedatectl`) finish in a few milliseconds, so
/// `run_probe`'s flat 25ms poll made 25ms the floor for every probe
/// and `doctor` paid it once per check (~160ms total on the bench
/// host, 2026-12-27); the web-token rotation done-file likewise
/// usually appears long before its old flat 100ms poll first
/// re-checked (loop-shape harness, same host: done at 1ms, median
/// 100.12ms flat -> 1.82ms adaptive; at 20ms, 100.12ms -> 26.26ms,
/// still bounded by PID 1's tick in production). The cap keeps
/// long waits (`bootc upgrade`, 1800s timeout; a hung rotation,
/// 30s) waking no more often than before.
pub(crate) fn poll_delay(attempt: u32, cap: Duration) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(cap)
}

fn drain(mut pipe: impl Read + Send + 'static, done: mpsc::Sender<()>) -> Arc<Mutex<Vec<u8>>> {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&buffer);
    std::thread::spawn(move || {
        let mut chunk = [0; 8192];
        loop {
            // A read error keeps whatever arrived before it.
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => match sink.lock() {
                    Ok(mut bytes) => bytes.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                },
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
    buffer
}

fn probe(prog: &str, args: &[&str]) -> Option<(bool, String)> {
    which(prog)?;
    run_probe(prog, args, Duration::from_secs(10))
}

/// A probe running on its own thread. `doctor`'s external probes
/// (systemctl x3, df x2, timedatectl, bootc) are independent and
/// read-only, but run serially they summed: ~64ms median on the
/// bench host (2026-12-27), most of it waiting on subprocesses
/// that do not depend on each other. Spawning them up front and
/// joining each at its existing use site keeps the check order,
/// per-probe 10s timeout, and every detail string identical;
/// only the wall clock changes (a hung probe now overlaps the
/// others instead of stacking its timeout behind theirs).
type ProbeHandle = std::thread::JoinHandle<Option<(bool, String)>>;

fn spawn_probe_with(
    run: impl FnOnce() -> Option<(bool, String)> + Send + 'static,
) -> Option<ProbeHandle> {
    // Thread spawn can fail under resource exhaustion; `None`
    // makes `join_probe` run the probe inline, serially, exactly
    // as before parallel probes existed.
    std::thread::Builder::new().spawn(run).ok()
}

fn spawn_probe(prog: &'static str, args: &'static [&'static str]) -> Option<ProbeHandle> {
    spawn_probe_with(move || probe(prog, args))
}

fn join_probe(handle: Option<ProbeHandle>, prog: &str, args: &[&str]) -> Option<(bool, String)> {
    match handle {
        // A panicked probe thread is a probe failure (`None`),
        // which every call site already words as unavailable /
        // unknown, never as a pass.
        Some(handle) => handle.join().unwrap_or_default(),
        None => probe(prog, args),
    }
}

pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            m.insert(k.trim().to_string(), v.to_string());
        }
    }
    m
}

fn os_release() -> BTreeMap<String, String> {
    for p in ["/etc/os-release", "/usr/lib/os-release"] {
        if let Ok(t) = std::fs::read_to_string(p) {
            return parse_os_release(&t);
        }
    }
    BTreeMap::new()
}

pub fn parse_meminfo(text: &str) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(n) = rest.split_whitespace().next().and_then(|v| v.parse().ok()) {
                m.insert(k.trim().to_string(), n);
            }
        }
    }
    m
}

pub fn fmt_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Is /usr (or /) mounted read-only? The immutable-rootfs signal.
pub fn mount_readonly(mounts: &str, target: &str) -> Option<bool> {
    // Longest matching mountpoint wins (e.g. /usr over /).
    let mut best: Option<(usize, bool)> = None;
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let mp = f[1].replace("\\040", " ");
        if target == mp || target.starts_with(&format!("{}/", mp.trim_end_matches('/'))) {
            let ro = f[3].split(',').any(|o| o == "ro");
            if best.is_none_or(|(len, _)| mp.len() >= len) {
                best = Some((mp.len(), ro));
            }
        }
    }
    best.map(|(_, ro)| ro)
}

fn is_ostree_booted() -> bool {
    Path::new("/run/ostree-booted").exists()
}

fn bootc_status() -> Option<(bool, String)> {
    probe("bootc", &["status"])
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn euid_root() -> bool {
    // /proc/self/status Uid: real effective saved fs
    read_trim("/proc/self/status")
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
        })
        .is_some_and(|u| u == "0")
}

// ---------------------------------------------------------------- status

pub(crate) struct Status {
    pub(crate) hostname: String,
    pub(crate) os: String,
    pub(crate) os_id: String,
    pub(crate) kernel: String,
    pub(crate) arch: String,
    pub(crate) uptime_secs: u64,
    pub(crate) load: String,
    pub(crate) mem_total_kib: u64,
    pub(crate) mem_avail_kib: u64,
    pub(crate) usr_readonly: Option<bool>,
    pub(crate) ostree_booted: bool,
    pub(crate) bootc_present: bool,
    pub(crate) bootc_summary: Option<String>,
}

pub(crate) fn collect_status() -> Status {
    let osr = os_release();
    let mem = parse_meminfo(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default());
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let bootc = bootc_status();
    Status {
        hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "?".into()),
        os: osr
            .get("PRETTY_NAME")
            .cloned()
            .unwrap_or_else(|| "unknown".into()),
        os_id: osr.get("ID").cloned().unwrap_or_else(|| "unknown".into()),
        kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "?".into()),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: read_trim("/proc/uptime")
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .unwrap_or(0.0) as u64,
        load: read_trim("/proc/loadavg")
            .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
            .unwrap_or_else(|| "?".into()),
        mem_total_kib: *mem.get("MemTotal").unwrap_or(&0),
        mem_avail_kib: *mem.get("MemAvailable").unwrap_or(&0),
        usr_readonly: mount_readonly(&mounts, "/usr"),
        ostree_booted: is_ostree_booted(),
        bootc_present: which("bootc").is_some(),
        bootc_summary: bootc.map(|(ok, text)| {
            if ok {
                // First non-empty lines only; full output is `bootc status`.
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .take(6)
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                format!("bootc status failed: {}", text.lines().next().unwrap_or(""))
            }
        }),
    }
}

/// JSON contract versions (see docs/oxctl.md "JSON stability"). Bump only
/// on a breaking change: field removed/renamed, type or meaning changed.
const STATUS_SCHEMA_VERSION: u32 = 1;
const METRICS_SCHEMA_VERSION: u32 = 1;
const DISK_SCHEMA_VERSION: u32 = 1;
const USER_SCHEMA_VERSION: u32 = 1;

fn status_json(s: &Status) -> String {
    format!(
        "{{\"schema_version\":{STATUS_SCHEMA_VERSION},\"hostname\":\"{}\",\"os\":\"{}\",\"os_id\":\"{}\",\"kernel\":\"{}\",\"arch\":\"{}\",\"uptime_secs\":{},\"load\":\"{}\",\"mem_total_kib\":{},\"mem_available_kib\":{},\"usr_readonly\":{},\"ostree_booted\":{},\"bootc_present\":{}}}",
        json_escape(&s.hostname), json_escape(&s.os), json_escape(&s.os_id),
        json_escape(&s.kernel), json_escape(&s.arch), s.uptime_secs, json_escape(&s.load),
        s.mem_total_kib, s.mem_avail_kib,
        s.usr_readonly.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        s.ostree_booted, s.bootc_present
    )
}

fn status(json: bool) -> (String, u8) {
    let s = collect_status();
    if json {
        return (status_json(&s), 0);
    }
    let mut out = format!(
        "host=      {}\nos:        {} (ID={})\nkernel:    {} ({})\nuptime:    {}  load: {}\nmemory:    {:.1} GiB available / {:.1} GiB total\n/usr:      {}\nostree:    {}\nbootc:     {}",
        s.hostname, s.os, s.os_id, s.kernel, s.arch,
        fmt_uptime(s.uptime_secs), s.load,
        s.mem_avail_kib as f64 / 1_048_576.0, s.mem_total_kib as f64 / 1_048_576.0,
        match s.usr_readonly { Some(true) => "read-only (immutable)", Some(false) => "read-write", None => "unknown" },
        if s.ostree_booted { "booted deployment" } else { "not an OSTree-booted system" },
        if s.bootc_present { "present" } else { "not found (not an image-mode host?)" },
    );
    if let Some(b) = &s.bootc_summary {
        out += &format!("\nbootc status:\n{}", indent(b));
    }
    out += "\nhealth:    not checked here - run `oxctl doctor` for what is OK, what is broken, and the next step";
    (out, 0)
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------- doctor

#[derive(PartialEq, Clone, Copy, Debug)]
pub(crate) enum Level {
    Pass,
    Warn,
    Fail,
    Unknown,
}
impl Level {
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Level::Pass => "PASS",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
            Level::Unknown => "????",
        }
    }
}

pub(crate) struct Check {
    pub(crate) name: &'static str,
    pub(crate) level: Level,
    pub(crate) detail: String,
}

fn secure_boot_state() -> &'static str {
    let Ok(rd) = std::fs::read_dir("/sys/firmware/efi/efivars") else {
        return "unknown";
    };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().starts_with("SecureBoot-") {
            return match std::fs::read(e.path()) {
                Ok(b) if b.len() >= 5 => {
                    if b[4] == 1 {
                        "enabled"
                    } else {
                        "disabled"
                    }
                }
                _ => "unknown",
            };
        }
    }
    "unknown"
}

fn parse_df_usage(text: &str) -> Option<u32> {
    // df -P for a single path: header + one line, Use% is field 5.
    text.lines()
        .nth(1)?
        .split_whitespace()
        .nth(4)?
        .strip_suffix('%')?
        .parse()
        .ok()
}

fn disk_level(percent: u32) -> Level {
    match percent {
        95.. => Level::Fail,
        85.. => Level::Warn,
        _ => Level::Pass,
    }
}

fn memory_available(mem: &BTreeMap<String, u64>) -> (Level, String) {
    let (Some(&total), Some(&available)) = (mem.get("MemTotal"), mem.get("MemAvailable")) else {
        return (
            Level::Warn,
            "missing or invalid MemTotal or MemAvailable".into(),
        );
    };
    if total == 0 || available > total {
        return (Level::Warn, "inconsistent MemTotal and MemAvailable".into());
    }
    let scaled = u128::from(available) * 100;
    let total = u128::from(total);
    let level = if scaled < total * 5 {
        Level::Fail
    } else if scaled < total * 10 {
        Level::Warn
    } else {
        Level::Pass
    };
    (
        level,
        format!("{:.2}% memory available", scaled as f64 / total as f64),
    )
}

fn swap_usage(mem: &BTreeMap<String, u64>) -> (Level, String) {
    let Some(&total) = mem.get("SwapTotal") else {
        return (Level::Warn, "missing or invalid SwapTotal".into());
    };
    if total == 0 {
        return (Level::Pass, "no swap configured".into());
    }
    let Some(used) = mem
        .get("SwapFree")
        .and_then(|&free| total.checked_sub(free))
    else {
        return (Level::Warn, "missing or invalid SwapFree".into());
    };
    let level = if used > total / 2 {
        Level::Warn
    } else {
        Level::Pass
    };
    (
        level,
        format!("{:.2}% swap used", used as f64 * 100.0 / total as f64),
    )
}

fn parse_load1(text: &str) -> Option<f64> {
    let load: f64 = text.split_whitespace().next()?.parse().ok()?;
    (load.is_finite() && load >= 0.0).then_some(load)
}

fn load_per_cpu(load: f64, cpus: std::num::NonZeroUsize) -> (Level, String) {
    let ratio = load / cpus.get() as f64;
    let level = if ratio > 3.0 {
        Level::Fail
    } else if ratio > 1.5 {
        Level::Warn
    } else {
        Level::Pass
    };
    (
        level,
        format!("{ratio:.2}x load per CPU (1 min, {cpus} available CPUs)"),
    )
}

fn parse_staged_bootc(text: &str) -> Option<bool> {
    let mut booted = false;
    let mut staged = None;
    for line in text.lines() {
        let line = line.trim().trim_start_matches(['●', '•', '*', ' ', '\t']);
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let has_image = !value.is_empty()
            && !value.eq_ignore_ascii_case("none")
            && !value.eq_ignore_ascii_case("n/a");
        match label.trim().to_ascii_lowercase().as_str() {
            "staged image" => staged = Some(has_image),
            "booted image" | "current booted image" => booted = has_image,
            _ => {}
        }
    }
    staged.or(booted.then_some(false))
}

fn pending_reboot(bootc_present: bool, bootc: Option<&(bool, String)>) -> (Level, String) {
    let marker = "/run/reboot-required";
    match std::fs::metadata(marker) {
        Ok(_) => return (Level::Warn, format!("{marker} exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return (Level::Warn, format!("could not check {marker}: {err}")),
    }

    if !bootc_present {
        return (Level::Pass, format!("{marker} absent; bootc not installed"));
    }
    let Some((true, output)) = bootc else {
        return (
            Level::Warn,
            "could not check staged deployment: bootc status failed".into(),
        );
    };
    match parse_staged_bootc(output) {
        Some(true) => (Level::Warn, "bootc deployment staged for reboot".into()),
        Some(false) => (
            Level::Pass,
            "reboot marker absent and no staged bootc deployment".into(),
        ),
        None => (
            Level::Warn,
            "could not determine staged deployment from bootc status".into(),
        ),
    }
}

/// Unit records are parsed only from a successful probe.
fn failed_units_check(probe: Option<&(bool, String)>) -> (Level, String) {
    match probe {
        Some((true, t)) if t.trim().is_empty() => (Level::Pass, "no failed systemd units".into()),
        Some((true, t)) => {
            // Name the units (first field, bullet stripped) so the
            // reader knows what to inspect without re-running systemctl.
            let names: Vec<&str> = t
                .lines()
                .filter_map(|l| l.split_whitespace().find(|w| *w != "\u{25cf}"))
                .collect();
            let shown = names.iter().take(3).copied().collect::<Vec<_>>().join(", ");
            let more = names.len().saturating_sub(3);
            (
                Level::Fail,
                if more > 0 {
                    format!("{} failed unit(s): {shown}, +{more} more", names.len())
                } else {
                    format!("{} failed unit(s): {shown}", names.len())
                },
            )
        }
        Some((false, t)) => (
            Level::Unknown,
            format!("systemctl probe failed: {}", t.lines().next().unwrap_or("")),
        ),
        None => (Level::Unknown, "systemctl not available".into()),
    }
}

pub(crate) fn doctor_checks() -> Vec<Check> {
    let mut c: Vec<Check> = Vec::new();
    let mut push = |name, level, detail: String| {
        c.push(Check {
            name,
            level,
            detail,
        })
    };

    // Oxidation Pure has no systemd/bootc/OSTree: native probes
    // (doctor_pure) replace the UNKNOWNs those would produce.
    let pure_root = Path::new("/");
    let is_pure = doctor_pure::is_pure(pure_root);
    let systemctl_present = which("systemctl").is_some();
    let bootc_present = which("bootc").is_some();
    // Every external probe this run will need, started now so
    // they overlap each other and the file reads below. Each is
    // joined at the same place its serial `probe` call used to
    // be, so check order and wording are unchanged.
    let guard_probe =
        (is_pure && !systemctl_present).then(|| spawn_probe("oxidation-guard", &["status"]));
    let bootc_probe = bootc_present.then(|| spawn_probe("bootc", &["status"]));
    let systemd_probes = !(is_pure && !systemctl_present);
    let failed_probe =
        systemd_probes.then(|| spawn_probe("systemctl", &["--failed", "--no-legend", "--plain"]));
    let sshd_probe = systemd_probes.then(|| spawn_probe("systemctl", &["is-active", "sshd"]));
    let firewalld_probe =
        systemd_probes.then(|| spawn_probe("systemctl", &["is-active", "firewalld"]));
    let root_df_probe = spawn_probe("df", &["-P", "/"]);
    let time_probe = spawn_probe("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]);
    let var_df_probe = spawn_probe("df", &["-P", "/var"]);
    let pure = if is_pure && !systemctl_present {
        let guard_status = join_probe(guard_probe.flatten(), "oxidation-guard", &["status"]);
        Some(doctor_pure::pure_checks(pure_root, guard_status.as_ref()))
    } else if is_pure {
        // systemd present (dev/appliance): still surface the
        // Pure-only checks, keep systemctl for the shared names.
        Some(doctor_pure::pure_checks(pure_root, None))
    } else {
        None
    };

    let osr = os_release();
    let id = osr.get("ID").cloned().unwrap_or_default();
    push(
        "os-release",
        if id == "oxidation" {
            Level::Pass
        } else {
            Level::Warn
        },
        format!(
            "ID={} PRETTY_NAME={:?}",
            if id.is_empty() { "?" } else { &id },
            osr.get("PRETTY_NAME").map(String::as_str).unwrap_or("?")
        ),
    );

    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    match mount_readonly(&mounts, "/usr") {
        Some(true) => push(
            "immutable /usr",
            Level::Pass,
            "/usr mounted read-only".into(),
        ),
        Some(false) => push(
            "immutable /usr",
            Level::Warn,
            "/usr is read-write (dev host or mutable install; image-mode expects ro)".into(),
        ),
        None => push(
            "immutable /usr",
            Level::Unknown,
            "no /usr mount found".into(),
        ),
    }

    let bootc = if bootc_present {
        join_probe(bootc_probe.flatten(), "bootc", &["status"])
    } else {
        None
    };
    if bootc_present {
        match &bootc {
            Some((true, _)) => push("bootc", Level::Pass, "bootc status ok".into()),
            Some((false, t)) => push(
                "bootc",
                Level::Fail,
                format!("bootc status failed: {}", t.lines().next().unwrap_or("")),
            ),
            None => push(
                "bootc",
                Level::Unknown,
                "bootc present but probe failed".into(),
            ),
        }
    } else if is_pure {
        push(
            "bootc",
            Level::Pass,
            "bootc not used on Oxidation Pure (A/B slot updates instead)".into(),
        );
    } else {
        push(
            "bootc",
            Level::Warn,
            "bootc not found: atomic update/rollback unavailable on this host".into(),
        );
    }
    if is_pure {
        push(
            "ostree-booted",
            Level::Pass,
            "not an OSTree system: Oxidation Pure boots A/B slots (see pure-ready)".into(),
        );
    } else {
        push(
            "ostree-booted",
            if is_ostree_booted() {
                Level::Pass
            } else {
                Level::Warn
            },
            if is_ostree_booted() {
                "/run/ostree-booted present".into()
            } else {
                "not booted from an OSTree deployment".into()
            },
        );
    }

    // SELinux: live enforce flag beats config file.
    match read_trim("/sys/fs/selinux/enforce") {
        Some(v) if v == "1" => push("selinux", Level::Pass, "enforcing".into()),
        Some(v) if v == "0" => push(
            "selinux",
            Level::Warn,
            "permissive (Oxidation default: enforcing)".into(),
        ),
        _ => {
            let cfg = read_trim("/etc/selinux/config").unwrap_or_default();
            let mode = cfg
                .lines()
                .find(|l| l.starts_with("SELINUX="))
                .map(|l| l.trim_start_matches("SELINUX=").to_string());
            match mode.as_deref() {
                Some("enforcing") => push(
                    "selinux",
                    Level::Warn,
                    "config says enforcing but no live /sys/fs/selinux (container?)".into(),
                ),
                Some(m) => push(
                    "selinux",
                    Level::Warn,
                    format!("config SELINUX={m}, not live"),
                ),
                None => push("selinux", Level::Unknown, "no SELinux state found".into()),
            }
        }
    }

    push(
        "secure-boot",
        match secure_boot_state() {
            "enabled" => Level::Pass,
            "disabled" => Level::Warn,
            _ => Level::Unknown,
        },
        format!("Secure Boot {}", secure_boot_state()),
    );
    let tpm = ["/dev/tpmrm0", "/dev/tpm0"]
        .iter()
        .any(|p| Path::new(p).exists());
    push(
        "tpm",
        if tpm { Level::Pass } else { Level::Warn },
        if tpm {
            "TPM device present".into()
        } else {
            "no /dev/tpm* found".into()
        },
    );

    if let Some(pure) = &pure {
        if !systemctl_present {
            push(
                "failed-units",
                pure.failed_units.0,
                pure.failed_units.1.clone(),
            );
            push("sshd", pure.sshd.0, pure.sshd.1.clone());
            push("firewalld", pure.firewalld.0, pure.firewalld.1.clone());
        }
    }
    if systemd_probes {
        let failed = join_probe(
            failed_probe.flatten(),
            "systemctl",
            &["--failed", "--no-legend", "--plain"],
        );
        let (level, detail) = failed_units_check(failed.as_ref());
        push("failed-units", level, detail);
        for (unit, handle) in [("sshd", sshd_probe), ("firewalld", firewalld_probe)] {
            match join_probe(handle.flatten(), "systemctl", &["is-active", unit]) {
                Some((true, _)) => push(
                    if unit == "sshd" { "sshd" } else { "firewalld" },
                    Level::Pass,
                    format!("{unit} active"),
                ),
                Some((false, t)) => push(
                    if unit == "sshd" { "sshd" } else { "firewalld" },
                    Level::Warn,
                    format!("{unit} {}", t.lines().next().unwrap_or("not active")),
                ),
                None => push(
                    if unit == "sshd" { "sshd" } else { "firewalld" },
                    Level::Unknown,
                    "systemctl not available".into(),
                ),
            }
        }
    }

    match join_probe(root_df_probe, "df", &["-P", "/"]) {
        Some((true, t)) => match parse_df_usage(&t) {
            Some(p) => push("root-disk", disk_level(p), format!("/ is {p}% full")),
            None => push(
                "root-disk",
                Level::Unknown,
                "could not parse df output".into(),
            ),
        },
        _ => push("root-disk", Level::Unknown, "df not available".into()),
    }

    let resolv = match doctor_pure::read_capped_path(Path::new("/etc/resolv.conf"), 16 * 1024) {
        doctor_pure::Capped::Text(text) => text,
        _ => String::new(),
    };
    let (nameservers, bad_nameservers) = doctor_pure::parse_resolv(&resolv);
    push(
        "dns",
        if !nameservers.is_empty() && bad_nameservers == 0 {
            Level::Pass
        } else {
            Level::Warn
        },
        if nameservers.is_empty() {
            "no usable nameserver in /etc/resolv.conf: name lookups will fail. Next step: check DHCP/DNS config, then `cat /etc/resolv.conf`".into()
        } else if bad_nameservers > 0 {
            format!(
                "{} nameserver(s) in /etc/resolv.conf ({}), plus {bad_nameservers} malformed nameserver line(s) that will be ignored",
                nameservers.len(),
                nameservers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            format!(
                "{} nameserver(s) in /etc/resolv.conf: {}",
                nameservers.len(),
                nameservers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
    );

    // Default route from /proc/net/route (gateway decoded), with
    // an IPv6 ::/0 fallback from /proc/net/ipv6_route.
    let routes = match doctor_pure::read_capped_path(Path::new("/proc/net/route"), 1024 * 1024) {
        doctor_pure::Capped::Text(text) => text,
        _ => String::new(),
    };
    let routes6 =
        match doctor_pure::read_capped_path(Path::new("/proc/net/ipv6_route"), 1024 * 1024) {
            doctor_pure::Capped::Text(text) => text,
            _ => String::new(),
        };
    match doctor_pure::parse_default_route_v4(&routes) {
        Some((iface, gateway)) => push(
            "default-route",
            Level::Pass,
            format!("IPv4 default route via {gateway} dev {iface}"),
        ),
        None if doctor_pure::has_default_route_v6(&routes6) => push(
            "default-route",
            Level::Pass,
            "IPv6 default route present (no IPv4 default route)".into(),
        ),
        None => push(
            "default-route",
            Level::Warn,
            "no default route: this host cannot reach other networks (DHCP lease or gateway missing). Next step: `ip`, then check cabling/DHCP".into(),
        ),
    }

    match join_probe(
        time_probe,
        "timedatectl",
        &["show", "-p", "NTPSynchronized", "--value"],
    ) {
        Some((true, t)) if t.trim() == "yes" => {
            push("time-sync", Level::Pass, "NTP synchronized".into())
        }
        Some((true, _)) => push("time-sync", Level::Warn, "NTP not synchronized".into()),
        _ => push(
            "time-sync",
            Level::Unknown,
            if is_pure {
                "no NTP probe on Pure yet, so clock sync is unknown. Manual check: `date -u` and compare with a known-good clock".into()
            } else {
                "timedatectl unavailable".into()
            },
        ),
    }
    let (level, detail) = match join_probe(var_df_probe, "df", &["-P", "/var"]) {
        Some((true, output)) => match parse_df_usage(&output) {
            Some(percent) => (disk_level(percent), format!("/var is {percent}% full")),
            None => (Level::Warn, "could not parse df output for /var".into()),
        },
        Some((false, output)) => (Level::Warn, format!("df -P /var failed: {output}")),
        None => (Level::Warn, "could not run df -P /var".into()),
    };
    push("var-disk", level, detail);

    match std::fs::read_to_string("/proc/meminfo") {
        Ok(text) => {
            let mem = parse_meminfo(&text);
            let (level, detail) = memory_available(&mem);
            push("memory-available", level, detail);
            let (level, detail) = swap_usage(&mem);
            push("swap-usage", level, detail);
        }
        Err(err) => {
            let detail = format!("could not read /proc/meminfo: {err}");
            push("memory-available", Level::Warn, detail.clone());
            push("swap-usage", Level::Warn, detail);
        }
    }

    let (level, detail) = match std::fs::read_to_string("/proc/loadavg") {
        Ok(text) => match parse_load1(&text) {
            Some(load) => match std::thread::available_parallelism() {
                Ok(cpus) => load_per_cpu(load, cpus),
                Err(err) => (
                    Level::Warn,
                    format!("could not determine available CPUs: {err}"),
                ),
            },
            None => (
                Level::Warn,
                "could not parse 1-minute load from /proc/loadavg".into(),
            ),
        },
        Err(err) => (Level::Warn, format!("could not read /proc/loadavg: {err}")),
    };
    push("load-per-cpu", level, detail);

    let (level, detail) = pending_reboot(bootc_present, bootc.as_ref());
    push("pending-reboot", level, detail);
    if let Some(pure) = pure {
        c.extend(pure.extra);
    }
    c
}

/// Structured facts for `doctor --json`, alongside the check list.
/// Every field degrades to `None` (JSON null) when its probe is
/// unavailable; collecting facts never fails and never mutates.
struct DoctorFacts {
    os_id: Option<String>,
    selinux_mode: Option<&'static str>,
    failed_units: Option<usize>,
    bootc_present: bool,
    /// (available KiB, total KiB, used percent) for `/`.
    root_disk: Option<(u64, u64, u32)>,
}

/// Live enforce flag wins; otherwise the configured mode. Anything
/// unrecognised is unknown (`None`), never guessed.
fn selinux_mode(enforce: Option<&str>, config: Option<&str>) -> Option<&'static str> {
    match enforce.map(str::trim) {
        Some("1") => return Some("enforcing"),
        Some("0") => return Some("permissive"),
        _ => {}
    }
    let mode = config?
        .lines()
        .find_map(|l| l.trim().strip_prefix("SELINUX="))?
        .trim();
    match mode {
        "enforcing" => Some("enforcing"),
        "permissive" => Some("permissive"),
        "disabled" => Some("disabled"),
        _ => None,
    }
}

/// Parse `df -P -k <path>`: header plus one line of
/// filesystem, 1024-blocks, used, available, capacity, mount.
fn parse_df_kib(text: &str) -> Option<(u64, u64, u32)> {
    let f: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    let total: u64 = f.get(1)?.parse().ok()?;
    let available: u64 = f.get(3)?.parse().ok()?;
    let percent: u32 = f.get(4)?.strip_suffix('%')?.parse().ok()?;
    (total > 0 && available <= total && percent <= 100).then_some((available, total, percent))
}

/// Count `systemctl --failed --no-legend --plain` lines; `None` when
/// systemctl was unavailable or failed, so unknown is not read as zero.
fn failed_units_count(probe: Option<&(bool, String)>) -> Option<usize> {
    let (true, text) = probe? else { return None };
    Some(text.lines().filter(|l| !l.trim().is_empty()).count())
}

fn collect_doctor_facts() -> DoctorFacts {
    // Same overlap as `doctor_checks`: both probes start before
    // the file reads and are joined where their results are used.
    let failed_probe = spawn_probe("systemctl", &["--failed", "--no-legend", "--plain"]);
    let root_disk_probe = spawn_probe("df", &["-P", "-k", "/"]);
    let os_id = os_release()
        .get("ID")
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty());
    let enforce = read_trim("/sys/fs/selinux/enforce");
    let config = read_trim("/etc/selinux/config");
    let failed = join_probe(
        failed_probe,
        "systemctl",
        &["--failed", "--no-legend", "--plain"],
    );
    let root_disk = match join_probe(root_disk_probe, "df", &["-P", "-k", "/"]) {
        Some((true, text)) => parse_df_kib(&text),
        _ => None,
    };
    DoctorFacts {
        os_id,
        selinux_mode: selinux_mode(enforce.as_deref(), config.as_deref()),
        failed_units: failed_units_count(failed.as_ref()),
        bootc_present: which("bootc").is_some(),
        root_disk,
    }
}

fn opt_json_str(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".into(),
    }
}

fn doctor_json(checks: &[Check], facts: &DoctorFacts) -> String {
    let count = |level: Level| checks.iter().filter(|c| c.level == level).count();
    let items: Vec<String> = checks
        .iter()
        .map(|c| {
            format!(
                "{{\"check\":\"{}\",\"level\":\"{}\",\"detail\":\"{}\",\"hint\":{}}}",
                c.name,
                c.level.tag(),
                json_escape(&c.detail),
                opt_json_str(hint_for(c.name, c.level))
            )
        })
        .collect();
    let (free, total, percent) = match facts.root_disk {
        Some((avail_kib, total_kib, percent)) => (
            avail_kib
                .checked_mul(1024)
                .map_or("null".into(), |b| b.to_string()),
            total_kib
                .checked_mul(1024)
                .map_or("null".into(), |b| b.to_string()),
            percent.to_string(),
        ),
        None => ("null".into(), "null".into(), "null".into()),
    };
    format!(
        "{{\"schema_version\":{DOCTOR_SCHEMA_VERSION},\"fails\":{},\"warns\":{},\"passes\":{},\"unknowns\":{},\"facts\":{{\"os_id\":{},\"selinux_mode\":{},\"failed_units\":{},\"bootc_present\":{},\"root_disk_free_bytes\":{free},\"root_disk_total_bytes\":{total},\"root_disk_used_percent\":{percent}}},\"checks\":[{}]}}",
        count(Level::Fail),
        count(Level::Warn),
        count(Level::Pass),
        count(Level::Unknown),
        opt_json_str(facts.os_id.as_deref()),
        opt_json_str(facts.selinux_mode),
        facts.failed_units.map_or("null".into(), |n| n.to_string()),
        facts.bootc_present,
        items.join(",")
    )
}

/// JSON contract version for `doctor --json`. Bump only on a breaking
/// change (field removed/renamed/retyped); adding fields is not breaking.
pub(crate) const DOCTOR_SCHEMA_VERSION: u32 = 2;

/// Remediation text per check name. Advice only: oxctl never runs these.
/// Every name `doctor_checks` can emit must appear here (tested).
const HINTS: &[(&str, &str)] = &[
    ("os-release", "Expected ID=oxidation in /etc/os-release; on a non-Oxidation host this is informational."),
    ("immutable /usr", "Image-mode hosts mount /usr read-only. If it is read-write, check for a manual remount or a non-image install."),
    ("bootc", "Run `bootc status` for details; on a bootc host a failure usually means the deployment or its registry config is broken. Without bootc, atomic update/rollback is unavailable."),
    ("ostree-booted", "Not booted from an OSTree deployment: update and rollback are unavailable. Informational on dev hosts and containers."),
    ("selinux", "Check `oxctl getenforce` (or bare `getenforce`); on Pure there is no setenforce (policy neverallow: only PID 1 flips enforcement) - set selinux=enforcing in /etc/oxidation/pure.conf and reboot; on systemd hosts `sudo setenforce 1` plus SELINUX=enforcing in /etc/selinux/config. Not applicable in containers."),
    ("secure-boot", "Check `mokutil --sb-state`; enable Secure Boot in firmware setup. Unknown is normal on non-UEFI hosts and VMs."),
    ("tpm", "No TPM device node found; enable the TPM/fTPM in firmware, or ignore on hosts without one."),
    ("failed-units", "Run `systemctl --failed`, then `journalctl -u <unit> -b` for the cause; after fixing, `sudo systemctl reset-failed`. On Oxidation Pure there is no systemd: run `oxctl service list` and `oxctl service logs <name>`, fix the cause, then reboot."),
    ("sshd", "If remote access is expected: `sudo systemctl enable --now sshd`. Ignore on hosts that should not accept SSH. On Oxidation Pure: `oxctl service ssh` and `oxctl service logs ssh`; fix the cause and reboot."),
    ("firewalld", "If a firewall is expected: `sudo systemctl enable --now firewalld`. On Oxidation Pure the guard is the firewall: `oxidation-guard check` validates the config, and live `oxidation-guard status` needs root (console), so a non-root doctor WARN there means unverified, not down."),
    ("root-disk", "Find what is using space with `du -xh / --max-depth=1`; `sudo journalctl --vacuum-size=200M` frees journal space."),
    ("dns", "Add a nameserver to /etc/resolv.conf or check your resolver service (`resolvectl status`)."),
    ("default-route", "Check link and addressing with `ip -4 route` and `ip addr`; verify DHCP or static gateway configuration."),
    ("time-sync", "Check `timedatectl status`; enable time sync with `sudo timedatectl set-ntp true` (needs chronyd or timesyncd)."),
    ("var-disk", "Find what is using space with `du -xh /var --max-depth=2`; `sudo journalctl --vacuum-size=200M` frees journal space."),
    ("memory-available", "Find memory users with `ps aux --sort=-%mem | head`; consider restarting leaking services or adding RAM."),
    ("swap-usage", "High swap use means memory pressure; check `free -h` and `ps aux --sort=-%mem | head`."),
    ("load-per-cpu", "Find busy processes with `top` or `ps aux --sort=-%cpu | head`; sustained load above CPU count needs investigation."),
    ("pending-reboot", "Reboot to finish applying the staged update or reboot-required change; `oxctl rollback-list` shows the fallback."),
    ("pure-ready", "Pure PID 1 readiness: `cat /run/oxidation/ready` and `tail -n 50 /var/log/oxidation-init.log`. Not-ready means network services were withheld and the console is the rescue path; fix the cause and reboot."),
    ("ssh-host-key", "Host key lives at /var/lib/oxidation/ssh/host_key (0600, generated on first boot, never baked into the image). Check `ls -l /var/lib/oxidation/ssh/`; do not delete it casually - SSH clients pin this identity."),
    ("ssh-authorized-keys", "Admin keys live in /var/home/<admin>/.ssh/authorized_keys as plain ssh-ed25519 lines. Add your public key from the console; see docs/pure-installer.md. Never put a private key on the server."),
    ("guard-config", "Guard policy is /etc/oxidation/guard.conf (default-deny; allow_tcp lists open ports). Verify edits with `oxidation-guard check` before rebooting."),
    ("network-address", "Check `ip` for interfaces/address/route, then DHCP or the static config in /etc/oxidation/pure.conf and cabling/VM adapter."),
];

/// Remediation hint for a non-passing check; `None` for PASS or an
/// unknown check name (never invent advice).
pub(crate) fn hint_for(name: &str, level: Level) -> Option<&'static str> {
    if level == Level::Pass {
        return None;
    }
    HINTS.iter().find(|(n, _)| *n == name).map(|(_, h)| *h)
}

/// Exit code: 1 on any FAIL; with `strict`, WARN also fails. UNKNOWN
/// never fails (an absent probe is not evidence of a fault).
fn doctor_exit_code(checks: &[Check], strict: bool) -> u8 {
    u8::from(
        checks
            .iter()
            .any(|c| c.level == Level::Fail || (strict && c.level == Level::Warn)),
    )
}

/// One-line verdict plus the single most useful next step, so a
/// reader does not have to scan every check to know where to start.
/// FAIL outranks WARN; UNKNOWN alone is "could not tell", not healthy.
fn health_summary(checks: &[Check]) -> String {
    let count = |level: Level| checks.iter().filter(|c| c.level == level).count();
    let (fails, warns, unknowns) = (
        count(Level::Fail),
        count(Level::Warn),
        count(Level::Unknown),
    );
    let first = |level: Level| checks.iter().find(|c| c.level == level);
    if let Some(c) = first(Level::Fail) {
        let hint = hint_for(c.name, c.level).unwrap_or("see the FAIL line below");
        format!(
            "health: BROKEN - {fails} check(s) failed. Fix first: {} ({}). Next step: {hint}",
            c.name, c.detail
        )
    } else if let Some(c) = first(Level::Warn) {
        let hint = hint_for(c.name, c.level).unwrap_or("see the WARN line below");
        format!(
            "health: DEGRADED - nothing failed, {warns} warning(s). Look first: {} ({}). Next step: {hint}",
            c.name, c.detail
        )
    } else if unknowns > 0 {
        format!(
            "health: UNKNOWN - no failures found, but {unknowns} check(s) could not run (probe missing or timed out), so this is not a clean bill of health. Next step: check the ???? lines below; on a Pure/container host some probes are expected to be absent."
        )
    } else {
        "health: OK - all checks passed. No action needed.".into()
    }
}

fn doctor_text(checks: &[Check]) -> String {
    let count = |level: Level| checks.iter().filter(|c| c.level == level).count();
    let mut out = format!("oxctl doctor\n{}\n", health_summary(checks));
    for c in checks {
        out += &format!("[{}] {:<14} {}\n", c.level.tag(), c.name, c.detail);
        if let Some(h) = hint_for(c.name, c.level) {
            out += &format!("       hint: {h}\n");
        }
    }
    out += &format!(
        "summary: {} fail, {} warn, {} pass, {} unknown",
        count(Level::Fail),
        count(Level::Warn),
        count(Level::Pass),
        count(Level::Unknown)
    );
    out
}

fn doctor(json: bool, strict: bool) -> (String, u8) {
    let checks = doctor_checks();
    let code = doctor_exit_code(&checks, strict);
    if json {
        return (doctor_json(&checks, &collect_doctor_facts()), code);
    }
    (doctor_text(&checks), code)
}

// ------------------------------------------------- update / rollback

/// What PID 1's ready marker says about the A/B slot. The
/// cases are kept apart because they need different words and
/// different next steps: PID 1 writes `slot=-` when the
/// bootloader passed no `oxidation.slot=` (direct-kernel, live
/// or proof boot — there is no A/B slot in that boot at all),
/// which is not a missing or broken marker, and doctor reading
/// `guard=on` from the same marker proves it parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PureSlot {
    /// Installed A/B boot: `slot=a` or `slot=b`.
    Known(&'static str),
    /// Marker parsed but names no slot (`slot=-`, or no slot
    /// field): this boot is not running from an A/B slot.
    NoSlot,
    /// No ready marker file: boot may not have finished, or
    /// this is not Pure PID 1.
    MarkerMissing,
    /// Marker present but not understood (not a ready line, a
    /// slot value PID 1 never writes, oversized, unreadable):
    /// never guessed, never echoed unsanitized.
    MarkerUnparsable,
}

fn pure_slot_from_marker(text: &str) -> PureSlot {
    let Some(ready) = doctor_pure::parse_ready(text) else {
        return PureSlot::MarkerUnparsable;
    };
    match ready.fields.get("slot").map(String::as_str) {
        Some("a") => PureSlot::Known("a"),
        Some("b") => PureSlot::Known("b"),
        Some("-") | None => PureSlot::NoSlot,
        Some(_) => PureSlot::MarkerUnparsable,
    }
}

fn pure_slot(root: &Path) -> PureSlot {
    // Bounded read: the real marker is one short line; anything
    // larger is broken, not parsed.
    match std::fs::read_to_string(root.join("run/oxidation/ready")) {
        Ok(text) if text.len() <= 16 * 1024 => pure_slot_from_marker(&text),
        Ok(_) => PureSlot::MarkerUnparsable,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PureSlot::MarkerMissing,
        Err(_) => PureSlot::MarkerUnparsable,
    }
}

/// One plain-English line naming the slot state, for the
/// update/rollback verbs. Each case says what is true and
/// what to do next; no case borrows another case's diagnosis.
fn pure_slot_line(slot: PureSlot) -> String {
    match slot {
        PureSlot::Known(slot) => {
            format!("current slot: {slot} (from PID 1's ready marker)")
        }
        PureSlot::NoSlot => "current slot: none - this boot has no A/B slot (the ready marker says slot=-, a direct-kernel, live or proof boot, not the installed A/B system). A/B updates and rollback apply to the installed system: boot it from its disk entry, then run this again there. Check: `cat /run/oxidation/ready`".into(),
        PureSlot::MarkerMissing => "current slot: unknown - there is no ready marker /run/oxidation/ready, so boot may not have finished or this is not Pure PID 1. Next step: wait for boot to finish, then `oxctl doctor`; check `cat /run/oxidation/ready`".into(),
        PureSlot::MarkerUnparsable => "current slot: unknown - the ready marker /run/oxidation/ready is present but could not be understood, so the slot is not guessed. Next step: `cat /run/oxidation/ready`, then `oxctl doctor` and `tail -n 50 /var/log/oxidation-init.log`".into(),
    }
}

/// `oxctl update*` / `rollback*` on Oxidation Pure. Pure has no
/// bootc (and no dnf/rpm for the old hint to point at): updates
/// are signed A/B slot bundles. Doctor/service/log/net already
/// speak Pure; these four verbs used to dead-end with "bootc not
/// found" and exit 1 on a healthy host, which reads as a broken
/// install and names no next step. Fail-closed: check/apply/
/// rollback-apply still exit 1 and change nothing (a script must
/// not read "not checked / not staged" as success);
/// rollback-list exits 0 only when it can name the current
/// slot; with no slot in this boot (or a missing/unparsable
/// marker) it exits 1 and says which case it is, so a script
/// never reads "no slots listed" as success.
fn pure_update_message(verb: &str, slot: PureSlot) -> (String, u8) {
    let current = pure_slot_line(slot);
    let abupdate = "in-guest apply/mark-good/rollback are not yet available to the admin account (the admin cannot write the disk and has no sudo/root shell), so today a signed A/B bundle is applied host-side against the disk image or from installer/rescue media with `oxidation-abupdate apply`, or by booting the newer Pure installer image; an init-owned staging path is the planned design for in-guest updates";
    match verb {
        "update-check" => (
            format!("oxctl update-check: this is Oxidation Pure, so there is no bootc update to check - Pure updates are signed A/B slot bundles, and bootc/dnf/rpm are not part of Pure. Nothing was checked or changed.\n{current}. Next step: `oxctl doctor` for slot and health; to move to a newer release, {abupdate}."),
            1,
        ),
        "update --apply" => (
            format!("oxctl update --apply: refused on Oxidation Pure - there is no bootc deployment to stage, and re-running with sudo does not change that (the Pure admin has no sudo/root shell). Nothing was staged or changed.\n{current}. Next step: {abupdate}. Once a bundle is staged that way, the new slot boots on the next reboot and a slot that fails its health checks rolls back automatically."),
            1,
        ),
        "rollback-list" => match slot {
            PureSlot::Known(slot) => {
                let other = if slot == "a" { "b" } else { "a" };
                (
                    format!("Pure A/B slots (no bootc deployments here):\n  current slot: {slot}\n  other slot: {other} (kept intact until the next update overwrites it; its contents and any pending state are not readable from the ready marker)\nNext step: `oxctl doctor` for slot and health. A new slot that fails its health checks rolls back to this one automatically (bootloader try-count)."),
                    0,
                )
            }
            _ => (
                format!("oxctl rollback-list: this is Oxidation Pure (A/B slots, no bootc deployments), but no slots can be listed from this boot.\n{current}. Next step: `oxctl doctor` for slot and health."),
                1,
            ),
        },
        _ => (
            format!("oxctl rollback --apply: refused on Oxidation Pure - there is no bootc deployment to roll back, and nothing was changed. Do not hand-edit slot.conf.\n{current}. Next step: a new slot that fails its health checks already rolls back automatically (bootloader try-count). Manual rollback is not yet available to the admin account in-guest (the admin cannot write the disk and has no sudo/root shell): today `oxidation-abupdate rollback --disk <disk>` and `oxidation-abupdate mark-good --disk <disk>` run host-side against the disk image or from installer/rescue media - rollback drops a pending slot, or if the update was already promoted it stages the previous slot for the next boot with a fresh try budget (and refuses if that slot was never populated), and mark-good promotes it once healthy. An init-owned staging path is the planned design for in-guest updates. `oxctl doctor` shows slot and health first."),
            1,
        ),
    }
}

fn pure_update(verb: &str) -> Option<(String, u8)> {
    let root = Path::new("/");
    doctor_pure::is_pure(root).then(|| pure_update_message(verb, pure_slot(root)))
}

fn update_check() -> (String, u8) {
    if let Some(out) = pure_update("update-check") {
        return out;
    }
    if which("bootc").is_none() {
        return (
            "update-check: bootc not found on this host, so there is no staged\n\
             atomic update to check. On an Oxidation (image-mode) host this runs\n\
             `bootc upgrade --check` against the booted image's registry.\n\
             (oxpkg search/info still work read-only via dnf/rpm.)"
                .into(),
            1,
        );
    }
    match run_probe("bootc", &["upgrade", "--check"], Duration::from_secs(120)) {
        Some((true, t)) => (
            format!(
                "update-check (bootc upgrade --check):\n{}",
                if t.is_empty() {
                    "  no update available".into()
                } else {
                    indent(&t)
                }
            ),
            0,
        ),
        Some((false, t)) => (
            format!(
                "update-check failed (bootc upgrade --check):\n{}",
                indent(&t)
            ),
            1,
        ),
        None => ("update-check: could not run bootc".into(), 1),
    }
}

fn update_apply() -> (String, u8) {
    if let Some(out) = pure_update("update --apply") {
        return out;
    }
    if which("bootc").is_none() {
        return (
            "update --apply: bootc not found; nothing to apply on this host".into(),
            1,
        );
    }
    if !euid_root() {
        return (
            "update --apply: needs root (re-run with sudo); staged update not started".into(),
            1,
        );
    }
    println!("running: bootc upgrade   (stages the new deployment; reboot to apply)");
    match run_probe("bootc", &["upgrade"], Duration::from_secs(1800)) {
        Some((true, t)) => (
            format!(
                "{}\nstaged. Reboot to apply; `oxctl rollback-list` shows the fallback.",
                indent(&t)
            ),
            0,
        ),
        Some((false, t)) => (format!("bootc upgrade failed:\n{}", indent(&t)), 1),
        None => ("could not run bootc upgrade".into(), 1),
    }
}

/// Extract image refs from `bootc status` text (booted/staged/rollback).
pub fn bootc_image_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("booted image")
                || low.contains("staged image")
                || low.contains("rollback image")
                || low.starts_with("image:")
        })
        .map(str::to_string)
        .collect()
}

fn rollback_list() -> (String, u8) {
    if let Some(out) = pure_update("rollback-list") {
        return out;
    }
    if which("bootc").is_some() {
        return match bootc_status() {
            Some((true, t)) => {
                let lines = bootc_image_lines(&t);
                if lines.is_empty() {
                    (format!("rollback-list (bootc status):\n{}", indent(&t)), 0)
                } else {
                    (format!("deployments (bootc status):\n{}\nrollback with: sudo oxctl rollback --apply", indent(&lines.join("\n"))), 0)
                }
            }
            Some((false, t)) => (
                format!("rollback-list: bootc status failed:\n{}", indent(&t)),
                1,
            ),
            None => ("rollback-list: could not run bootc".into(), 1),
        };
    }
    if which("ostree").is_some() {
        return match probe("ostree", &["admin", "status"]) {
            Some((true, t)) => (
                format!("deployments (ostree admin status):\n{}", indent(&t)),
                0,
            ),
            Some((false, t)) => (
                format!("rollback-list: ostree admin status failed:\n{}", indent(&t)),
                1,
            ),
            None => ("rollback-list: could not run ostree".into(), 1),
        };
    }
    (
        "rollback-list: neither bootc nor ostree found on this host; there are\n\
         no atomic deployments to roll back to here."
            .into(),
        1,
    )
}

fn rollback_apply() -> (String, u8) {
    if let Some(out) = pure_update("rollback --apply") {
        return out;
    }
    if which("bootc").is_none() {
        return ("rollback --apply: bootc not found on this host".into(), 1);
    }
    if !euid_root() {
        return ("rollback --apply: needs root (re-run with sudo)".into(), 1);
    }
    println!("running: bootc rollback   (previous deployment becomes the boot default)");
    match run_probe("bootc", &["rollback"], Duration::from_secs(300)) {
        Some((true, t)) => (
            format!("{}\nreboot to boot the rolled-back deployment.", indent(&t)),
            0,
        ),
        Some((false, t)) => (format!("bootc rollback failed:\n{}", indent(&t)), 1),
        None => ("could not run bootc rollback".into(), 1),
    }
}

// ------------------------------------------------------- other read-only

fn format_metrics_json(
    uptime_seconds: Option<u64>,
    load1: Option<f64>,
    memory_total_bytes: Option<u64>,
    memory_available_bytes: Option<u64>,
) -> String {
    fn number(value: Option<impl ToString>) -> String {
        value.map_or_else(|| "null".into(), |n| n.to_string())
    }

    format!(
        "{{\"schema_version\":{METRICS_SCHEMA_VERSION},\"oxidation_uptime_seconds\":{},\"oxidation_load1\":{},\
         \"oxidation_memory_total_bytes\":{},\"oxidation_memory_available_bytes\":{}}}",
        number(uptime_seconds),
        number(load1.filter(|n| n.is_finite())),
        number(memory_total_bytes),
        number(memory_available_bytes),
    )
}

fn metrics(json: bool) -> (String, u8) {
    let uptime_seconds = read_trim("/proc/uptime")
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .filter(|secs| secs.is_finite() && *secs >= 0.0 && *secs < u64::MAX as f64)
        .map(|secs| secs as u64);
    let load = read_trim("/proc/loadavg");
    let mem = parse_meminfo(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default());
    let memory_total_bytes = mem.get("MemTotal").and_then(|kib| kib.checked_mul(1024));
    let memory_available_bytes = mem
        .get("MemAvailable")
        .and_then(|kib| kib.checked_mul(1024));

    if json {
        return (
            format_metrics_json(
                uptime_seconds,
                load.as_deref().and_then(parse_load1),
                memory_total_bytes,
                memory_available_bytes,
            ),
            0,
        );
    }

    let cpu = read_trim("/proc/stat").unwrap_or_default();
    let cpu_line = cpu.lines().next().unwrap_or("");
    let load1 = match load.as_deref() {
        Some(load) => load.split_whitespace().next().unwrap_or("0"),
        None => "?",
    };
    (
        format!(
            "# oxctl metrics (text exposition, node-exporter style names)\n\
             oxidation_uptime_seconds {}\n\
             oxidation_load1 {}\n\
             oxidation_memory_total_bytes {}\n\
             oxidation_memory_available_bytes {}\n\
             # {cpu_line}",
            uptime_seconds.unwrap_or(0),
            load1,
            memory_total_bytes.unwrap_or(0),
            memory_available_bytes.unwrap_or(0),
        ),
        0,
    )
}

fn format_disk(devices: &[(String, u64)], df: Option<&str>, json: bool) -> String {
    let size_gib = |sectors| sectors as f64 * 512.0 / 1_073_741_824.0;
    if json {
        let items: Vec<String> = devices
            .iter()
            .map(|(name, sectors)| {
                format!(
                    "{{\"path\":\"/dev/{}\",\"size_gib\":{:.1}}}",
                    json_escape(name),
                    size_gib(*sectors),
                )
            })
            .collect();
        let df = df.map_or_else(|| "null".into(), |t| format!("\"{}\"", json_escape(t)));
        return format!(
            "{{\"schema_version\":{DISK_SCHEMA_VERSION},\"devices\":[{}],\"df\":{df}}}",
            items.join(","),
        );
    }

    let mut out = String::new();
    for (name, sectors) in devices {
        out += &format!("/dev/{name}  {:.1} GiB\n", size_gib(*sectors));
    }
    if let Some(t) = df {
        out += &format!("\n{t}");
    }
    out.trim_end().into()
}

fn disk(json: bool) -> (String, u8) {
    let mut devices = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/block") {
        let mut names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("loop") && !n.starts_with("ram") && !n.starts_with("zram"))
            .collect();
        names.sort();
        for n in names {
            let sectors = read_trim(&format!("/sys/block/{n}/size"))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            devices.push((n, sectors));
        }
    }
    let df = probe("df", &["-hP", "/", "/var", "/boot"]).and_then(|(ok, t)| ok.then_some(t));
    (format_disk(&devices, df.as_deref(), json), 0)
}

/// `oxctl net`: interfaces, address, route, DNS and Wi-Fi state
/// plus one diagnosis and next step (see net_diag). Exit 1 when
/// the diagnosis is not ok, so scripts do not see a dead network
/// as success.
fn net(json: bool) -> (String, u8) {
    net_diag::format(&net_diag::collect(Path::new("/")), json)
}

fn format_users(passwd: &str, json: bool) -> String {
    let users = passwd.lines().filter_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let [name, _, uid, _, _, home, shell, ..] = f.as_slice() else {
            return None;
        };
        let uid = uid.parse::<u32>().ok()?;
        (uid == 0 || (1000..60000).contains(&uid)).then_some((*name, uid, *home, *shell))
    });
    if json {
        let items: Vec<String> = users
            .map(|(name, uid, home, shell)| {
                format!(
                    "{{\"name\":\"{}\",\"uid\":{uid},\"home\":\"{}\",\"shell\":\"{}\"}}",
                    json_escape(name),
                    json_escape(home),
                    json_escape(shell),
                )
            })
            .collect();
        return format!(
            "{{\"schema_version\":{USER_SCHEMA_VERSION},\"users\":[{}]}}",
            items.join(","),
        );
    }
    let mut out = String::new();
    for (name, uid, home, shell) in users {
        out += &format!("{name:<16} uid={uid:<6} home={home} shell={shell}\n");
    }
    if out.is_empty() {
        out = "no human users found in /etc/passwd".into();
    }
    out.trim_end().into()
}

fn users(json: bool) -> (String, u8) {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    (format_users(&passwd, json), 0)
}

const SERVICE_USAGE: &str =
    "usage: oxctl service [list] | oxctl service [status] <name> | oxctl service logs <name>";

/// `oxctl service …`: on Pure (no systemd) list/status/logs read
/// PID 1's own state via [`service_pure`]; on systemd hosts they
/// delegate to systemctl/journalctl as before. Start/stop/
/// restart are refused plainly on both — oxctl is read-only
/// apart from `--apply`, and Pure has no start command yet —
/// never faked.
fn service(args: &[String]) -> (String, u8) {
    let pure = doctor_pure::is_pure(Path::new("/"));
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["list"] => {
            if pure {
                service_pure::list(Path::new("/"))
            } else {
                match probe(
                    "systemctl",
                    &["list-units", "--type=service", "--all", "--no-pager"],
                ) {
                    Some((ok, t)) if !t.trim().is_empty() => (t, u8::from(!ok)),
                    _ => (
                        "oxctl service: systemctl not available on this host, so services cannot be listed. Next step: run `oxctl doctor` for a health summary and `oxctl status` for host state.".into(),
                        1,
                    ),
                }
            }
        }
        ["logs", name] if !name.starts_with('-') => {
            if pure {
                service_pure::logs(Path::new("/"), Some(name))
            } else {
                log(&[name.to_string()])
            }
        }
        [verb @ ("start" | "stop" | "restart"), name] if !name.starts_with('-') => {
            if pure {
                service_pure::mutate_refusal(verb, name)
            } else {
                (
                    format!(
                        "oxctl service: {verb} is not done by oxctl (read-only apart from `update --apply` / `rollback --apply`) - nothing was {verb}ed. Next step: `sudo systemctl {verb} {name}`, then `oxctl service {name}` to check it."
                    ),
                    1,
                )
            }
        }
        ["status", name] if !name.starts_with('-') => service_status(name, pure),
        [name]
            if !name.starts_with('-')
                && !matches!(
                    *name,
                    "list" | "status" | "logs" | "start" | "stop" | "restart"
                ) =>
        {
            service_status(name, pure)
        }
        _ => (SERVICE_USAGE.into(), 2),
    }
}

fn service_status(unit: &str, pure: bool) -> (String, u8) {
    if pure {
        return service_pure::status(Path::new("/"), unit);
    }
    match probe("systemctl", &["status", unit, "--no-pager", "-n", "20"]) {
        Some((ok, t)) if !t.trim().is_empty() => (t, u8::from(!ok)),
        Some((_, _)) => (
            format!(
                "oxctl service: no status for {unit:?} - the unit may not exist or systemd did not answer. Next step: `oxctl service list` to check the exact name, then `oxctl doctor`."
            ),
            1,
        ),
        None => (
            "oxctl service: systemctl not available on this host, so unit status cannot be shown. Next step: run `oxctl doctor` for a health summary and `oxctl status` for host state.".into(),
            1,
        ),
    }
}

fn log(args: &[String]) -> (String, u8) {
    if args.len() > 1 || args.first().is_some_and(|u| u.starts_with('-')) {
        return ("usage: oxctl log [unit]".into(), 2);
    }
    let unit = args.first();
    if doctor_pure::is_pure(Path::new("/")) {
        return service_pure::logs(Path::new("/"), unit.map(String::as_str));
    }
    let mut a = vec!["--no-pager", "-n", "50"];
    if let Some(u) = unit {
        a.push("-u");
        a.push(u.as_str());
    }
    match probe("journalctl", &a) {
        Some((ok, t)) if !t.trim().is_empty() => (t, u8::from(!ok)),
        Some((_, _)) => (
            "oxctl log: journal returned nothing - the unit may not exist or has not logged this boot. Next step: `oxctl log` for the whole journal, or `oxctl doctor` if a service is failing.".into(),
            1,
        ),
        None => (
            "oxctl log: journalctl not available on this host, so logs cannot be shown. Next step: run `oxctl doctor` for a health summary; boot messages are on the console.".into(),
            1,
        ),
    }
}

// ------------------------------------------------------------------ main

/// True when every arg is one of `allowed` and none repeats.
fn flags_ok(args: &[String], allowed: &[&str]) -> bool {
    args.iter()
        .enumerate()
        .all(|(i, a)| allowed.contains(&a.as_str()) && !args[..i].contains(a))
}

/// `oxctl web-token rotate` (Pure only): ask PID 1 to rotate the
/// web dashboard token. The admin shell may read
/// /var/lib/oxidation/web-token but SELinux neverallows writing it,
/// and there is no service-restart verb, so rotation goes through
/// the same request-file channel as shutdown: oxctl writes
/// /run/oxidation/web-token-rotate, PID 1 generates the replacement
/// (0600, admin-owned, web_token_t), restarts the web service so
/// the old token and its session cookies stop working, and leaves
/// the result in web-token-rotate.done. The token value is never
/// printed here; the admin reads the new one the usual way.
fn web_token(args: &[String]) -> (String, u8) {
    match args {
        [verb] if verb == "rotate" => web_token_rotate(Path::new("/"), Duration::from_secs(30)),
        _ => ("usage: oxctl web-token rotate".into(), 2),
    }
}

fn web_token_rotate(root: &Path, wait: Duration) -> (String, u8) {
    if !doctor_pure::is_pure(root) {
        return (
            "oxctl web-token rotate: this is not an Oxidation Pure host, so there is no PID 1 rotation channel - nothing was changed. Next step: replace the token file (oxidation-web --generate-token) and restart the oxidation-web service.".into(),
            1,
        );
    }
    let dir = root.join("run/oxidation");
    let request = dir.join("web-token-rotate");
    let done = dir.join("web-token-rotate.done");
    // A stale result from an earlier rotation must not be read as
    // this request's outcome.
    let _ = std::fs::remove_file(&done);
    if let Err(error) = std::fs::write(&request, "rotate\n") {
        return (
            format!(
                "oxctl web-token rotate: cannot write {}: {error} - nothing was changed. Next step: run this as the admin user on the console or over SSH.",
                request.display()
            ),
            1,
        );
    }
    let deadline = Instant::now() + wait;
    let mut poll_attempt = 0u32;
    loop {
        if let Ok(result) = std::fs::read_to_string(&done) {
            let _ = std::fs::remove_file(&done);
            let result = result.trim();
            return match result {
                "ok" => (
                    "web token rotated; the web service is restarting with the new token, so the old token and existing dashboard sessions no longer work. Read the new token with: cat /var/lib/oxidation/web-token".into(),
                    0,
                ),
                "ok-no-web-service" => (
                    "web token rotated; no web service is configured, so the new token takes effect when it next starts. Read it with: cat /var/lib/oxidation/web-token".into(),
                    0,
                ),
                other => (
                    format!(
                        "oxctl web-token rotate: PID 1 reported a failure ({}) - the old token is still in place. Next step: check `oxctl service logs web` and the init log.",
                        other.strip_prefix("error: ").unwrap_or(other)
                    ),
                    1,
                ),
            };
        }
        if Instant::now() >= deadline {
            // Withdraw the request so a late-polling PID 1 cannot
            // rotate unattended after the operator gave up waiting.
            let _ = std::fs::remove_file(&request);
            return (
                "oxctl web-token rotate: PID 1 did not answer in time and the request was withdrawn - rotation is not confirmed. Next step: check `oxctl service web`, then try again.".into(),
                1,
            );
        }
        std::thread::sleep(
            poll_delay(poll_attempt, Duration::from_millis(100))
                .min(deadline.saturating_duration_since(Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
}

fn run(args: &[String]) -> (String, u8) {
    // `oxctl <cmd> --help` / `oxctl help <cmd>`: help, exit 0, like
    // oxhelp/ip/ps. Before this, doctor/net/service --help were
    // usage errors (exit 2) and `help doctor` silently showed the
    // top-level help. Unknown help topics are usage errors.
    match args {
        [cmd, flag] if matches!(flag.as_str(), "--help" | "-h" | "help") => {
            if let Some(text) = completions::subcommand_help(cmd) {
                return (text, 0);
            }
        }
        [cmd, topic] if cmd == "help" => {
            return match completions::subcommand_help(topic) {
                Some(text) => (text, 0),
                None => (completions::unknown_command(topic), 2),
            };
        }
        [cmd, ..] if cmd == "help" && args.len() > 2 => {
            return ("usage: oxctl help [command]".into(), 2);
        }
        _ => {}
    }
    let json = args.iter().any(|a| a == "--json");
    let apply = args.iter().any(|a| a == "--apply");
    let rest: Vec<String> = args
        .iter()
        .skip(1)
        .filter(|a| !matches!(a.as_str(), "--json" | "--apply"))
        .cloned()
        .collect();
    let tail = args.get(1..).unwrap_or_default();
    // Commands with a fixed flag set: anything else is a usage error (exit 2).
    let flag_set: Option<(&[&str], &str)> = match args.first().map(String::as_str) {
        Some("status") => Some((&["--json"], "usage: oxctl status [--json]")),
        Some("metrics") => Some((&["--json"], "usage: oxctl metrics [--json]")),
        Some("disk") => Some((&["--json"], "usage: oxctl disk [--json]")),
        Some("net") => Some((&["--json"], "usage: oxctl net [--json]")),
        Some("user") => Some((&["--json"], "usage: oxctl user [--json]")),
        Some("update-check") => Some((&[], "usage: oxctl update-check")),
        Some("rollback-list") => Some((&[], "usage: oxctl rollback-list")),
        Some("update") => Some((&["--apply"], "usage: oxctl update [--apply]")),
        Some("rollback") => Some((&["--apply"], "usage: oxctl rollback [--apply]")),
        _ => None,
    };
    if let Some((allowed, usage)) = flag_set {
        if !flags_ok(tail, allowed) {
            return (usage.into(), 2);
        }
    }
    match args.first().map(String::as_str) {
        Some("status") => status(json),
        Some("doctor") => {
            if apply || rest.iter().any(|a| a != "--strict") {
                ("usage: oxctl doctor [--json] [--strict]".into(), 2)
            } else {
                doctor(json, !rest.is_empty())
            }
        }
        Some("update-check") => update_check(),
        Some("update") => {
            if apply {
                update_apply()
            } else {
                update_check()
            }
        }
        Some("rollback-list") => rollback_list(),
        Some("rollback") => {
            if apply {
                rollback_apply()
            } else {
                rollback_list()
            }
        }
        Some("service") => service(tail),
        Some("web-token") => web_token(tail),
        Some("log") => log(tail),
        Some("metrics") => metrics(json),
        Some("disk") => disk(json),
        Some("net") => net(json),
        Some("user") => users(json),
        Some(tool @ ("getenforce" | "sestatus")) => selinux_status::run(tool, tail, false),
        Some("completions") => completions::run(&args[1..]),
        Some("compose") => compose::run(tail),
        Some("--help" | "-h" | "help") | None => (completions::usage(), 0),
        Some(other) => (completions::unknown_command(other), 2),
    }
}

fn main() -> ExitCode {
    // Bare-name SELinux tools: the rootfs builders install
    // `getenforce`/`sestatus` symlinks to oxctl, and invoked
    // under those names oxctl follows the GNU tools' argument
    // and exit-code behaviour (selinux_status.rs). argv0
    // dispatch is the established Pure pattern (coreutils
    // applets, oxsh).
    let argv0 = std::env::args().next().unwrap_or_default();
    let tool = Path::new(&argv0)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if matches!(tool.as_str(), "getenforce" | "sestatus") {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let (out, err, code) = selinux_status::run_argv0(&tool, &args);
        if !out.is_empty() {
            println!("{out}");
        }
        if !err.is_empty() {
            eprintln!("{err}");
        }
        return ExitCode::from(code);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("tui") {
        return tui::main(&args[1..]);
    }
    let (out, code) = run(&args);
    if code == 0 {
        println!("{out}");
    } else {
        eprintln!("{out}");
    }
    ExitCode::from(code)
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_resolves_helpers_from_trusted_dirs_only() {
        let hostile = std::ffi::OsString::from("/tmp/evil:/usr/bin");
        assert_eq!(
            resolve_program("bootc", true, Some(&hostile), |candidate| {
                candidate == Path::new("/usr/bin/bootc")
                    || candidate == Path::new("/tmp/evil/bootc")
            })
            .as_deref(),
            Some("/usr/bin/bootc")
        );
        // Only the hostile copy exists: fail closed, never PATH.
        assert_eq!(
            resolve_program("bootc", true, Some(&hostile), |candidate| {
                candidate == Path::new("/tmp/evil/bootc")
            }),
            None
        );
        // Unprivileged: plain PATH lookup, first hit wins as before.
        assert_eq!(
            resolve_program("bootc", false, Some(&hostile), |candidate| {
                candidate == Path::new("/tmp/evil/bootc")
            })
            .as_deref(),
            Some("/tmp/evil/bootc")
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
    fn poll_delay_backs_off_to_the_old_flat_poll() {
        // Every caller's cap: compose nfnetlink ACK 5ms, compose
        // handshake files 20ms, run_probe 25ms, compose daemon
        // ready 50ms, web-token / compose stop 100ms.
        for cap in [5, 20, 25, 50, 100].map(Duration::from_millis) {
            // Fast completions are re-checked sub-millisecond...
            assert_eq!(poll_delay(0, cap), Duration::from_micros(100));
            assert!(poll_delay(3, cap) < Duration::from_millis(1));
            // ...the delay only ever grows, never past the cap...
            for attempt in 0..16 {
                assert!(poll_delay(attempt, cap) <= poll_delay(attempt + 1, cap));
                assert!(poll_delay(attempt, cap) <= cap);
            }
            // ...and it caps at the previous flat poll, so long
            // waits wake no more often than they used to.
            assert_eq!(poll_delay(u32::MAX, cap), cap);
        }
        assert_eq!(
            poll_delay(8, Duration::from_millis(25)),
            Duration::from_millis(25)
        );
        assert_eq!(
            poll_delay(10, Duration::from_millis(100)),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn parallel_probes_join_in_call_order_and_panic_is_probe_failure() {
        // The slow probe is spawned first and joined first: the
        // result order is the join order, never completion order,
        // so doctor's check order cannot shuffle.
        let slow = spawn_probe_with(|| {
            std::thread::sleep(Duration::from_millis(50));
            Some((true, "slow".to_string()))
        });
        let fast = spawn_probe_with(|| Some((true, "fast".to_string())));
        assert_eq!(
            join_probe(slow, "unused", &[]),
            Some((true, "slow".to_string()))
        );
        assert_eq!(
            join_probe(fast, "unused", &[]),
            Some((true, "fast".to_string()))
        );
        // A panicked probe thread reports probe failure, the
        // `None` every doctor call site words as unknown.
        let panicked = spawn_probe_with(|| panic!("probe blew up"));
        assert_eq!(join_probe(panicked, "unused", &[]), None);
        // No handle (spawn refused) falls back to running the
        // probe inline: a missing program is still `None`.
        assert_eq!(join_probe(None, "oxidation-no-such-prog", &[]), None);
    }

    #[test]
    fn run_probe_drains_output_larger_than_the_pipe_buffer() {
        let (ok, text) = run_probe(
            "sh",
            &["-c", "head -c 300000 /dev/zero | tr '\\0' x"],
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(ok, "{text}");
        assert_eq!(text.len(), 300_000);
    }

    #[test]
    fn run_probe_does_not_wait_for_a_background_pipe_holder() {
        let start = Instant::now();
        let (ok, text) = run_probe(
            "sh",
            &["-c", "sleep 5 & printf ok"],
            Duration::from_millis(500),
        )
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(ok);
        assert_eq!(text, "ok");
    }

    #[test]
    fn failed_probe_is_unknown_not_a_failed_unit() {
        let check = |ok, text: &str| failed_units_check(Some(&(ok, text.into()))).0;
        assert_eq!(
            check(false, "systemctl timed out after 10s"),
            Level::Unknown
        );
        assert_eq!(check(false, ""), Level::Unknown);
        assert_eq!(check(true, ""), Level::Pass);
        assert_eq!(check(true, "a.service loaded failed failed A"), Level::Fail);
    }

    #[test]
    fn os_release_and_meminfo_parse() {
        let m = parse_os_release("NAME=\"Oxidation OS\"\nID=oxidation\n# comment\nBADLINE\n");
        assert_eq!(m["ID"], "oxidation");
        assert_eq!(m["NAME"], "Oxidation OS");
        let mem = parse_meminfo("MemTotal:       16384 kB\nMemAvailable:    8192 kB\n");
        assert_eq!(mem["MemTotal"], 16384);
    }

    #[test]
    fn uptime_format() {
        assert_eq!(fmt_uptime(90), "1m");
        assert_eq!(fmt_uptime(3661), "1h 1m");
        assert_eq!(fmt_uptime(90061), "1d 1h 1m");
    }

    #[test]
    fn mount_readonly_longest_match_wins() {
        let mounts = "/dev/vda3 / xfs rw,relatime 0 0\n\
                      /dev/vda3 /usr xfs ro,relatime 0 0\n\
                      tmpfs /run tmpfs rw,nosuid 0 0\n";
        assert_eq!(mount_readonly(mounts, "/usr"), Some(true));
        assert_eq!(mount_readonly(mounts, "/etc"), Some(false));
        assert_eq!(mount_readonly("", "/usr"), None);
    }

    #[test]
    fn df_parse() {
        let t = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/vda3 100 74 26 74% /\n";
        assert_eq!(parse_df_usage(t), Some(74));
        assert_eq!(parse_df_usage("garbage"), None);
        assert_eq!(parse_df_usage(&t.replace("74%", "74")), None);
        for (percent, expected) in [
            (84, Level::Pass),
            (85, Level::Warn),
            (94, Level::Warn),
            (95, Level::Fail),
        ] {
            assert_eq!(disk_level(percent), expected);
        }
    }

    #[test]
    fn memory_available_thresholds_and_invalid_data() {
        for (available, expected) in [
            (100, Level::Pass),
            (99, Level::Warn),
            (50, Level::Warn),
            (49, Level::Fail),
            (0, Level::Fail),
            (1001, Level::Warn),
        ] {
            let mem = parse_meminfo(&format!("MemTotal: 1000 kB\nMemAvailable: {available} kB"));
            assert_eq!(memory_available(&mem).0, expected);
        }
        for text in [
            "MemTotal: 0\nMemAvailable: 0",
            "MemTotal: 100\nMemAvailable: invalid",
        ] {
            assert_eq!(memory_available(&parse_meminfo(text)).0, Level::Warn);
        }
    }

    #[test]
    fn swap_threshold_and_no_swap() {
        for (free, expected) in [(51, Level::Pass), (50, Level::Pass), (49, Level::Warn)] {
            let mem = parse_meminfo(&format!("SwapTotal: 100 kB\nSwapFree: {free} kB"));
            assert_eq!(swap_usage(&mem).0, expected);
        }
        assert_eq!(
            swap_usage(&parse_meminfo("SwapTotal: 0 kB\nSwapFree: 0 kB")),
            (Level::Pass, "no swap configured".into())
        );
        for text in ["", "SwapTotal: 100", "SwapTotal: 100\nSwapFree: 101"] {
            assert_eq!(swap_usage(&parse_meminfo(text)).0, Level::Warn);
        }
    }

    #[test]
    fn load_parser_and_cpu_thresholds() {
        let cpus = std::num::NonZeroUsize::new(2).unwrap();
        for (load, expected) in [
            ("3.00", Level::Pass),
            ("3.01", Level::Warn),
            ("6.00", Level::Warn),
            ("6.01", Level::Fail),
        ] {
            let load = parse_load1(&format!("{load} 0.85 0.50 1/123 456")).unwrap();
            assert_eq!(load_per_cpu(load, cpus).0, expected);
        }
        for text in ["", "invalid", "NaN", "inf", "-0.01"] {
            assert_eq!(parse_load1(text), None);
        }
    }

    #[test]
    fn staged_bootc_status_parses_deployment_and_placeholders() {
        let booted = "● Booted image: example/os:current";
        assert_eq!(
            parse_staged_bootc(&format!("  * Staged image: example/os:next\n{booted}")),
            Some(true)
        );
        assert_eq!(parse_staged_bootc(booted), Some(false));
        for placeholder in ["", "none", "N/A"] {
            assert_eq!(
                parse_staged_bootc(&format!("Staged image: {placeholder}\n{booted}")),
                Some(false)
            );
        }
        assert_eq!(parse_staged_bootc("Warning: staged image unknown"), None);
    }

    #[test]
    fn bootc_lines_extracted() {
        let t = "● Booted image: ghcr.io/x/y:1\n  Staged image: ghcr.io/x/y:2\n  Rollback image: ghcr.io/x/y:0\nrandom\n";
        let lines = bootc_image_lines(t);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("ghcr.io/x/y:1"));
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn metrics_json_emits_one_object_with_numeric_values() {
        assert_eq!(
            format_metrics_json(Some(120), Some(0.25), Some(16_777_216), Some(8_388_608)),
            r#"{"schema_version":1,"oxidation_uptime_seconds":120,"oxidation_load1":0.25,"oxidation_memory_total_bytes":16777216,"oxidation_memory_available_bytes":8388608}"#,
        );
    }

    #[test]
    fn metrics_json_distinguishes_unavailable_values_from_zero() {
        for load in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            assert_eq!(
                format_metrics_json(None, load, None, Some(0)),
                r#"{"schema_version":1,"oxidation_uptime_seconds":null,"oxidation_load1":null,"oxidation_memory_total_bytes":null,"oxidation_memory_available_bytes":0}"#,
            );
        }
    }

    #[test]
    fn disk_formats_devices_and_df() {
        let devices = [("vd\"a".into(), 3_145_728), ("vdb".into(), 0)];
        let df = "Filesystem Size\n/dev/vd\"a 1.5G \\";
        assert_eq!(
            format_disk(&devices, Some(df), true),
            r#"{"schema_version":1,"devices":[{"path":"/dev/vd\"a","size_gib":1.5},{"path":"/dev/vdb","size_gib":0.0}],"df":"Filesystem Size\n/dev/vd\"a 1.5G \\"}"#,
        );
        assert_eq!(
            format_disk(&devices, Some(df), false),
            format!("/dev/vd\"a  1.5 GiB\n/dev/vdb  0.0 GiB\n\n{df}"),
        );
        assert_eq!(
            format_disk(&[], None, true),
            r#"{"schema_version":1,"devices":[],"df":null}"#,
        );
    }

    #[test]
    fn users_format_selected_passwd_entries() {
        let passwd = "root:x:0:0::/root:/bin/sh\n\
                      daemon:x:999:0::/:/bin/false\n\
                      al\"ice:x:1000:1000::/home/al\\ice:/bin/\tsh\n\
                      last:x:59999:0::/:/bin/sh:extra\n\
                      nobody:x:60000:0::/:/bin/false\n\
                      invalid:x:uid:0::/:/bin/sh\n\
                      short:x:1001:0::/\n";
        assert_eq!(
            format_users(passwd, true),
            r#"{"schema_version":1,"users":[{"name":"root","uid":0,"home":"/root","shell":"/bin/sh"},{"name":"al\"ice","uid":1000,"home":"/home/al\\ice","shell":"/bin/\tsh"},{"name":"last","uid":59999,"home":"/","shell":"/bin/sh"}]}"#,
        );
        assert_eq!(
            format_users(passwd, false),
            concat!(
                "root             uid=0      home=/root shell=/bin/sh\n",
                "al\"ice           uid=1000   home=/home/al\\ice shell=/bin/\tsh\n",
                "last             uid=59999  home=/ shell=/bin/sh",
            ),
        );
        assert_eq!(format_users("", true), r#"{"schema_version":1,"users":[]}"#);
        assert_eq!(
            format_users("", false),
            "no human users found in /etc/passwd",
        );
    }

    #[test]
    fn disk_net_and_user_reject_extra_args() {
        for cmd in ["disk", "net", "user"] {
            for extras in [
                &["extra"][..],
                &["--bogus"],
                &["--apply"],
                &["--json", "extra"],
                &["--json", "--json"],
            ] {
                let args: Vec<String> = [cmd]
                    .into_iter()
                    .chain(extras.iter().copied())
                    .map(str::to_string)
                    .collect();
                assert_eq!(run(&args), (format!("usage: oxctl {cmd} [--json]"), 2));
            }
        }
    }

    #[test]
    fn doctor_fact_parsers_degrade_to_unknown() {
        assert_eq!(selinux_mode(Some("1"), None), Some("enforcing"));
        assert_eq!(
            selinux_mode(Some("0"), Some("SELINUX=enforcing")),
            Some("permissive")
        );
        assert_eq!(
            selinux_mode(None, Some("# c\nSELINUX=disabled\n")),
            Some("disabled")
        );
        assert_eq!(selinux_mode(Some("?"), Some("SELINUX=bogus")), None);
        assert_eq!(selinux_mode(None, None), None);

        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 400 600 40% /\n";
        assert_eq!(parse_df_kib(df), Some((600, 1000, 40)));
        assert_eq!(parse_df_kib("header only\n"), None);
        assert_eq!(parse_df_kib("h\n/dev/vda1 1000 400 1600 40% /\n"), None);

        assert_eq!(failed_units_count(None), None);
        assert_eq!(failed_units_count(Some(&(false, "dbus down".into()))), None);
        assert_eq!(failed_units_count(Some(&(true, String::new()))), Some(0));
        assert_eq!(
            failed_units_count(Some(&(
                true,
                "a.service failed\n\nb.service failed\n".into()
            ))),
            Some(2)
        );
    }

    #[test]
    fn doctor_json_shape_with_facts_and_nulls() {
        let checks = vec![
            Check {
                name: "os-release",
                level: Level::Pass,
                detail: "ID=oxidation".into(),
            },
            Check {
                name: "selinux",
                level: Level::Unknown,
                detail: "none".into(),
            },
        ];
        let facts = DoctorFacts {
            os_id: Some("oxidation".into()),
            selinux_mode: Some("enforcing"),
            failed_units: Some(0),
            bootc_present: true,
            root_disk: Some((600, 1000, 40)),
        };
        assert_eq!(
            doctor_json(&checks, &facts),
            r#"{"schema_version":2,"fails":0,"warns":0,"passes":1,"unknowns":1,"facts":{"os_id":"oxidation","selinux_mode":"enforcing","failed_units":0,"bootc_present":true,"root_disk_free_bytes":614400,"root_disk_total_bytes":1024000,"root_disk_used_percent":40},"checks":[{"check":"os-release","level":"PASS","detail":"ID=oxidation","hint":null},{"check":"selinux","level":"????","detail":"none","hint":"Check `oxctl getenforce` (or bare `getenforce`); on Pure there is no setenforce (policy neverallow: only PID 1 flips enforcement) - set selinux=enforcing in /etc/oxidation/pure.conf and reboot; on systemd hosts `sudo setenforce 1` plus SELINUX=enforcing in /etc/selinux/config. Not applicable in containers."}]}"#
        );
        let unknown = DoctorFacts {
            os_id: None,
            selinux_mode: None,
            failed_units: None,
            bootc_present: false,
            root_disk: None,
        };
        let out = doctor_json(&[], &unknown);
        assert!(out.contains(r#""os_id":null,"selinux_mode":null,"failed_units":null,"bootc_present":false,"root_disk_free_bytes":null"#), "{out}");
    }

    fn chk(name: &'static str, level: Level) -> Check {
        Check {
            name,
            level,
            detail: "d".into(),
        }
    }

    #[test]
    fn every_emitted_check_name_has_a_hint() {
        // Names come from the live probe list, so a newly added check
        // without a HINTS entry fails here.
        for c in doctor_checks() {
            assert!(
                HINTS.iter().any(|(n, _)| *n == c.name),
                "no remediation hint for check {:?}",
                c.name
            );
        }
    }

    #[test]
    fn hints_are_unique_nonempty_single_line() {
        for (i, (name, hint)) in HINTS.iter().enumerate() {
            assert!(!hint.trim().is_empty() && !hint.contains('\n'), "{name}");
            assert!(HINTS[i + 1..].iter().all(|(n, _)| n != name), "dup {name}");
        }
    }

    #[test]
    fn hint_only_for_non_pass_known_checks() {
        assert_eq!(hint_for("failed-units", Level::Pass), None);
        assert_eq!(hint_for("no-such-check", Level::Fail), None);
        for level in [Level::Warn, Level::Fail, Level::Unknown] {
            assert!(hint_for("failed-units", level)
                .unwrap()
                .contains("systemctl --failed"));
        }
    }

    #[test]
    fn exit_code_fail_always_warn_only_when_strict() {
        let pass = [chk("a", Level::Pass), chk("b", Level::Unknown)];
        let warn = [chk("a", Level::Pass), chk("b", Level::Warn)];
        let fail = [chk("a", Level::Warn), chk("b", Level::Fail)];
        assert_eq!(doctor_exit_code(&pass, false), 0);
        assert_eq!(doctor_exit_code(&pass, true), 0, "UNKNOWN never fails");
        assert_eq!(doctor_exit_code(&warn, false), 0);
        assert_eq!(doctor_exit_code(&warn, true), 1);
        assert_eq!(doctor_exit_code(&fail, false), 1);
        assert_eq!(doctor_exit_code(&[], true), 0);
    }

    #[test]
    fn doctor_text_shows_hints_under_problems_only() {
        let checks = [
            chk("dns", Level::Pass),
            chk("tpm", Level::Warn),
            chk("failed-units", Level::Fail),
            chk("mystery", Level::Fail),
        ];
        let out = doctor_text(&checks);
        assert_eq!(out.matches("hint:").count(), 2, "{out}");
        let lines: Vec<&str> = out.lines().collect();
        let tpm = lines
            .iter()
            .position(|l| l.starts_with("[WARN] tpm"))
            .unwrap();
        assert!(
            lines[tpm + 1].trim_start().starts_with("hint: No TPM"),
            "{out}"
        );
        assert!(lines
            .last()
            .unwrap()
            .starts_with("summary: 2 fail, 1 warn, 1 pass, 0 unknown"));
    }

    #[test]
    fn health_summary_verdict_and_next_step() {
        let ok = health_summary(&[chk("dns", Level::Pass)]);
        assert!(ok.starts_with("health: OK"), "{ok}");
        let broken = health_summary(&[chk("dns", Level::Warn), chk("failed-units", Level::Fail)]);
        assert!(broken.starts_with("health: BROKEN"), "{broken}");
        assert!(broken.contains("Fix first: failed-units"), "{broken}");
        assert!(broken.contains("systemctl --failed"), "{broken}");
        let degraded = health_summary(&[chk("tpm", Level::Warn), chk("dns", Level::Pass)]);
        assert!(degraded.starts_with("health: DEGRADED"), "{degraded}");
        assert!(degraded.contains("Look first: tpm"), "{degraded}");
        // Unknown alone must not read as healthy.
        let unknown = health_summary(&[chk("selinux", Level::Unknown)]);
        assert!(unknown.starts_with("health: UNKNOWN"), "{unknown}");
        assert!(unknown.contains("not a clean bill of health"), "{unknown}");
        // Doctor text leads with the verdict, before the check list.
        let out = doctor_text(&[chk("failed-units", Level::Fail)]);
        assert!(
            out.lines().nth(1).unwrap().starts_with("health: BROKEN"),
            "{out}"
        );
    }

    #[test]
    fn failed_units_detail_names_units() {
        let (_, detail) = failed_units_check(Some(&(
            true,
            "\u{25cf} a.service loaded failed failed A\nb.service loaded failed failed B\nc.service loaded failed failed C\nd.service loaded failed failed D".into(),
        )));
        assert_eq!(
            detail,
            "4 failed unit(s): a.service, b.service, c.service, +1 more"
        );
    }

    #[test]
    fn doctor_json_hint_is_string_or_null_and_escaped() {
        let facts = DoctorFacts {
            os_id: None,
            selinux_mode: None,
            failed_units: None,
            bootc_present: false,
            root_disk: None,
        };
        let out = doctor_json(&[chk("dns", Level::Pass), chk("tpm", Level::Warn)], &facts);
        assert!(out.starts_with(r#"{"schema_version":2,"#), "{out}");
        assert!(
            out.contains(r#""check":"dns","level":"PASS","detail":"d","hint":null"#),
            "{out}"
        );
        assert!(
            out.contains(r#""check":"tpm","level":"WARN","detail":"d","hint":"No TPM"#),
            "{out}"
        );
        // Unknown check name: null, not invented advice.
        let out = doctor_json(&[chk("mystery", Level::Fail)], &facts);
        assert!(out.contains(r#""hint":null"#), "{out}");
    }

    #[test]
    fn doctor_schema_version_is_pinned() {
        assert_eq!(DOCTOR_SCHEMA_VERSION, 2);
    }

    #[test]
    fn doctor_rejects_unknown_args_and_accepts_strict() {
        for extras in [
            &["extra"][..],
            &["--bogus"],
            &["--apply"],
            &["--strict", "x"],
        ] {
            let args: Vec<String> = ["doctor"]
                .into_iter()
                .chain(extras.iter().copied())
                .map(str::to_string)
                .collect();
            assert_eq!(
                run(&args),
                ("usage: oxctl doctor [--json] [--strict]".into(), 2)
            );
        }
        for extras in [
            &["--strict"][..],
            &["--json", "--strict"],
            &["--strict", "--json"],
        ] {
            let args: Vec<String> = ["doctor"]
                .into_iter()
                .chain(extras.iter().copied())
                .map(str::to_string)
                .collect();
            assert_ne!(run(&args).1, 2, "{extras:?}");
        }
    }

    #[test]
    fn subcommand_help_exits_zero_and_unknown_topic_exits_two() {
        for cmd in ["doctor", "net", "service", "log", "status"] {
            for args in [
                vec![cmd.to_string(), "--help".into()],
                vec!["help".into(), cmd.into()],
            ] {
                let (out, code) = run(&args);
                assert_eq!(code, 0, "{args:?}: {out}");
                assert!(out.starts_with(&format!("usage: oxctl {cmd}")), "{out}");
            }
        }
        let (out, _code) = run(&["service".into(), "--help".into()]);
        assert!(out.contains("start/stop/restart"), "{out}");
        assert_eq!(run(&["help".into(), "nope".into()]).1, 2);
        assert_eq!(run(&["help".into(), "net".into(), "x".into()]).1, 2);
        // Help interception must not swallow real usage errors.
        assert_eq!(run(&["doctor".into(), "--bogus".into()]).1, 2);
        assert_eq!(run(&["net".into(), "--bogus".into()]).1, 2);
    }

    #[test]
    fn pure_update_verbs_explain_ab_slots_and_change_nothing() {
        // Healthy Pure: no bootc dead-end, no dnf/rpm hint, the
        // current slot and one next step are named, and only
        // rollback-list (which did list) exits 0.
        for (verb, code) in [
            ("update-check", 1),
            ("update --apply", 1),
            ("rollback-list", 0),
            ("rollback --apply", 1),
        ] {
            let (out, got) = pure_update_message(verb, PureSlot::Known("a"));
            assert_eq!(got, code, "{verb}: {out}");
            assert!(out.contains("Pure"), "{verb}: {out}");
            assert!(
                out.contains("slot: a") || out.contains("current slot: a"),
                "{verb}: {out}"
            );
            assert!(!out.contains("bootc not found"), "{verb}: {out}");
            assert!(!out.contains("via dnf/rpm"), "{verb}: {out}");
        }
        let (out, _) = pure_update_message("rollback --apply", PureSlot::Known("b"));
        assert!(out.contains("oxidation-abupdate rollback"), "{out}");
        assert!(out.contains("previous slot"), "{out}");
        assert!(out.contains("mark-good"), "{out}");
        // Honest privilege wording: manual rollback/mark-good are
        // not an admin in-guest next step today.
        assert!(
            out.contains("not yet available to the admin account"),
            "{out}"
        );
        assert!(out.contains("host-side"), "{out}");
        assert!(out.contains("init-owned staging"), "{out}");
        let (out, _) = pure_update_message("update --apply", PureSlot::Known("b"));
        assert!(out.contains("Nothing was staged or changed"), "{out}");
        assert!(out.contains("oxidation-abupdate apply"), "{out}");
        // Honest privilege wording: apply is not an admin
        // in-guest next step today.
        assert!(
            out.contains("not yet available to the admin account"),
            "{out}"
        );
        assert!(out.contains("host-side"), "{out}");
        assert!(out.contains("installer/rescue"), "{out}");
        assert!(out.contains("init-owned staging"), "{out}");
        let (out, _) = pure_update_message("update-check", PureSlot::Known("b"));
        assert!(
            out.contains("not yet available to the admin account"),
            "{out}"
        );
        let (out, code) = pure_update_message("rollback-list", PureSlot::Known("b"));
        assert_eq!(code, 0);
        assert!(out.contains("other slot: a"), "{out}");
        // No slot in this boot (direct-kernel/live/proof,
        // marker slot=-): say so plainly, never "missing or
        // unparsable", and rollback-list must not claim success.
        for verb in ["update-check", "rollback-list"] {
            let (out, code) = pure_update_message(verb, PureSlot::NoSlot);
            assert_eq!(code, 1, "{verb}: {out}");
            assert!(out.contains("no A/B slot"), "{verb}: {out}");
            assert!(out.contains("installed"), "{verb}: {out}");
            assert!(!out.contains("missing or unparsable"), "{verb}: {out}");
            assert!(!out.contains("unknown"), "{verb}: {out}");
        }
        let (out, code) = pure_update_message("update-check", PureSlot::NoSlot);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("Nothing was checked or changed"), "{out}");
        // Missing and unparsable markers are different cases
        // with different next steps; both exit 1.
        let (out, code) = pure_update_message("rollback-list", PureSlot::MarkerMissing);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("no ready marker"), "{out}");
        assert!(!out.contains("no A/B slot"), "{out}");
        let (out, code) = pure_update_message("rollback-list", PureSlot::MarkerUnparsable);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("could not be understood"), "{out}");
        assert!(!out.contains("no A/B slot"), "{out}");
    }

    #[test]
    fn web_token_rotate_refuses_non_pure_and_times_out_cleanly() {
        let temp = std::env::temp_dir().join(format!(
            "oxctl-web-token-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(temp.join("run/oxidation")).unwrap();
        // Not Pure: plain refusal, no request file written.
        let (out, code) = web_token_rotate(&temp, Duration::from_millis(200));
        assert_eq!(code, 1);
        assert!(out.contains("not an Oxidation Pure host"), "{out}");
        assert!(!temp.join("run/oxidation/web-token-rotate").exists());
        // Pure marker but no PID 1 answering: timeout withdraws the
        // request so it cannot fire later unattended.
        std::fs::write(temp.join("run/oxidation/ready"), "ready\n").unwrap();
        let (out, code) = web_token_rotate(&temp, Duration::from_millis(300));
        assert_eq!(code, 1);
        assert!(out.contains("did not answer"), "{out}");
        assert!(!temp.join("run/oxidation/web-token-rotate").exists());
        // PID 1 answers ok: success, request consumed by the fake
        // PID 1, done file cleaned up, token never printed.
        let dir = temp.join("run/oxidation");
        let fake = std::thread::spawn(move || {
            for _ in 0..100 {
                if dir.join("web-token-rotate").exists() {
                    let _ = std::fs::remove_file(dir.join("web-token-rotate"));
                    std::fs::write(dir.join("web-token-rotate.done"), "ok\n").unwrap();
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let (out, code) = web_token_rotate(&temp, Duration::from_secs(5));
        fake.join().unwrap();
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("cat /var/lib/oxidation/web-token"), "{out}");
        assert!(!temp.join("run/oxidation/web-token-rotate.done").exists());
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn pure_slot_from_marker_distinguishes_each_case() {
        assert_eq!(
            pure_slot_from_marker("ready pid=1 services=ssh slot=a root=persistent"),
            PureSlot::Known("a")
        );
        assert_eq!(
            pure_slot_from_marker("not-ready pid=1 services= slot=b root=initramfs"),
            PureSlot::Known("b")
        );
        // What PID 1 actually writes with no oxidation.slot=
        // (direct-kernel/live/proof boot): slot=-, guard and
        // all. That is "no slot in this boot", not a broken
        // marker. A parsed marker with no slot field is the
        // same case.
        assert_eq!(
            pure_slot_from_marker(
                "ready pid=1 services=ssh var=ephemeral guard=on slot=- root=initramfs selinux=enforcing"
            ),
            PureSlot::NoSlot
        );
        assert_eq!(
            pure_slot_from_marker("ready pid=1 services=ssh guard=on"),
            PureSlot::NoSlot
        );
        // Planted/hostile values are never echoed or guessed,
        // and a non-ready line is genuinely unparsable.
        for text in [
            "ready slot=c",
            "ready slot=\u{1b}[31ma",
            "garbage slot=a",
            "",
        ] {
            assert_eq!(
                pure_slot_from_marker(text),
                PureSlot::MarkerUnparsable,
                "{text:?}"
            );
        }
    }

    #[test]
    fn pure_slot_missing_marker_is_its_own_case() {
        // No marker file at all under the root: MarkerMissing,
        // distinct from a present slot=- marker (NoSlot) and
        // from a present-but-unparsable one.
        let root = std::env::temp_dir().join(format!("oxctl-slot-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(pure_slot(&root), PureSlot::MarkerMissing);
        let dir = root.join("run/oxidation");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ready"), "ready pid=1 guard=on slot=-\n").unwrap();
        assert_eq!(pure_slot(&root), PureSlot::NoSlot);
        std::fs::write(dir.join("ready"), "nonsense\n").unwrap();
        assert_eq!(pure_slot(&root), PureSlot::MarkerUnparsable);
        std::fs::write(dir.join("ready"), "ready pid=1 guard=on slot=b\n").unwrap();
        assert_eq!(pure_slot(&root), PureSlot::Known("b"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn update_help_names_pure_ab_slots() {
        for cmd in ["update-check", "update", "rollback-list", "rollback"] {
            let (out, code) = run(&["help".into(), cmd.into()]);
            assert_eq!(code, 0, "{cmd}: {out}");
            assert!(out.contains("Pure"), "{cmd}: {out}");
            assert!(out.contains("A/B"), "{cmd}: {out}");
        }
    }

    #[test]
    fn strict_flag_is_in_help_and_completions() {
        let (help, _) = run(&["help".into()]);
        assert!(help.contains("doctor [--json] [--strict]"), "{help}");
        let (zsh, _) = run(&["completions".into(), "zsh".into()]);
        assert!(zsh.contains("doctor) compadd -- --json --strict"), "{zsh}");
    }

    #[test]
    fn status_and_doctor_run_on_this_host() {
        // Smoke: real probes must not panic and must produce output.
        let (out, code) = status(false);
        assert_eq!(code, 0);
        assert!(out.contains("host="), "{out}");
        let (out, _) = doctor(true, false);
        assert!(out.starts_with("{\"schema_version\":2,\"fails\":"), "{out}");
    }

    // ---- minimal JSON parser (no deps): proves emitted text is well-formed.
    #[derive(Debug, PartialEq)]
    enum J {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
        Arr(Vec<J>),
        Obj(Vec<(String, J)>),
    }

    impl J {
        fn get(&self, k: &str) -> Option<&J> {
            match self {
                J::Obj(v) => v.iter().find(|(n, _)| n == k).map(|(_, v)| v),
                _ => None,
            }
        }
        fn keys(&self) -> Vec<&str> {
            match self {
                J::Obj(v) => v.iter().map(|(k, _)| k.as_str()).collect(),
                _ => vec![],
            }
        }
    }

    fn parse_json(text: &str) -> Result<J, String> {
        struct P<'a>(&'a [u8], usize);
        impl P<'_> {
            fn ws(&mut self) {
                while self.0.get(self.1).is_some_and(u8::is_ascii_whitespace) {
                    self.1 += 1;
                }
            }
            fn eat(&mut self, c: u8) -> Result<(), String> {
                self.ws();
                if self.0.get(self.1) == Some(&c) {
                    self.1 += 1;
                    Ok(())
                } else {
                    Err(format!("expected {:?} at {}", c as char, self.1))
                }
            }
            fn lit(&mut self, w: &str, v: J) -> Result<J, String> {
                if self.0[self.1..].starts_with(w.as_bytes()) {
                    self.1 += w.len();
                    Ok(v)
                } else {
                    Err(format!("bad literal at {}", self.1))
                }
            }
            fn string(&mut self) -> Result<String, String> {
                self.eat(b'"')?;
                let mut out = Vec::new();
                loop {
                    let c = *self.0.get(self.1).ok_or("unterminated string")?;
                    self.1 += 1;
                    match c {
                        b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                        0..=0x1f => return Err("raw control char in string".into()),
                        b'\\' => {
                            let e = *self.0.get(self.1).ok_or("bad escape")?;
                            self.1 += 1;
                            match e {
                                b'"' | b'\\' | b'/' => out.push(e),
                                b'n' => out.push(b'\n'),
                                b'r' => out.push(b'\r'),
                                b't' => out.push(b'\t'),
                                b'b' => out.push(8),
                                b'f' => out.push(12),
                                b'u' => {
                                    let h = self.0.get(self.1..self.1 + 4).ok_or("short \\u")?;
                                    let n = u32::from_str_radix(
                                        std::str::from_utf8(h).map_err(|e| e.to_string())?,
                                        16,
                                    )
                                    .map_err(|e| e.to_string())?;
                                    self.1 += 4;
                                    let ch = char::from_u32(n).ok_or("surrogate")?;
                                    out.extend(ch.to_string().as_bytes());
                                }
                                _ => return Err("bad escape".into()),
                            }
                        }
                        _ => out.push(c),
                    }
                }
            }
            fn value(&mut self) -> Result<J, String> {
                self.ws();
                match self.0.get(self.1).copied() {
                    Some(b'n') => self.lit("null", J::Null),
                    Some(b't') => self.lit("true", J::Bool(true)),
                    Some(b'f') => self.lit("false", J::Bool(false)),
                    Some(b'"') => self.string().map(J::Str),
                    Some(b'[') => {
                        self.1 += 1;
                        let mut v = Vec::new();
                        self.ws();
                        if self.0.get(self.1) == Some(&b']') {
                            self.1 += 1;
                            return Ok(J::Arr(v));
                        }
                        loop {
                            v.push(self.value()?);
                            self.ws();
                            match self.0.get(self.1) {
                                Some(b',') => self.1 += 1,
                                Some(b']') => {
                                    self.1 += 1;
                                    return Ok(J::Arr(v));
                                }
                                _ => return Err(format!("bad array at {}", self.1)),
                            }
                        }
                    }
                    Some(b'{') => {
                        self.1 += 1;
                        let mut v: Vec<(String, J)> = Vec::new();
                        self.ws();
                        if self.0.get(self.1) == Some(&b'}') {
                            self.1 += 1;
                            return Ok(J::Obj(v));
                        }
                        loop {
                            let k = self.string()?;
                            if v.iter().any(|(n, _)| *n == k) {
                                return Err(format!("duplicate key {k}"));
                            }
                            self.eat(b':')?;
                            v.push((k, self.value()?));
                            self.ws();
                            match self.0.get(self.1) {
                                Some(b',') => self.1 += 1,
                                Some(b'}') => {
                                    self.1 += 1;
                                    return Ok(J::Obj(v));
                                }
                                _ => return Err(format!("bad object at {}", self.1)),
                            }
                        }
                    }
                    Some(b'-' | b'0'..=b'9') => {
                        let st = self.1;
                        while self.0.get(self.1).is_some_and(|c| {
                            matches!(c, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                        }) {
                            self.1 += 1;
                        }
                        let t =
                            std::str::from_utf8(&self.0[st..self.1]).map_err(|e| e.to_string())?;
                        t.parse::<f64>().map(J::Num).map_err(|e| e.to_string())
                    }
                    _ => Err(format!("unexpected input at {}", self.1)),
                }
            }
        }
        let mut p = P(text.as_bytes(), 0);
        let v = p.value()?;
        p.ws();
        if p.1 == text.len() {
            Ok(v)
        } else {
            Err("trailing data".into())
        }
    }

    fn fixture_status() -> Status {
        Status {
            hostname: "ho\"st".into(),
            os: "Oxidation \\ OS".into(),
            os_id: "oxidation".into(),
            kernel: "7.0".into(),
            arch: "x86_64".into(),
            uptime_secs: 90,
            load: "0.1 0.2 0.3".into(),
            mem_total_kib: 2048,
            mem_avail_kib: 1024,
            usr_readonly: None,
            ostree_booted: true,
            bootc_present: false,
            bootc_summary: None,
        }
    }

    fn assert_shape(out: &str, version: u32, keys: &[&str]) -> J {
        let j = parse_json(out).unwrap_or_else(|e| panic!("invalid JSON ({e}): {out}"));
        assert!(matches!(j, J::Obj(_)), "top level must be an object: {out}");
        assert_eq!(j.get("schema_version"), Some(&J::Num(f64::from(version))));
        assert_eq!(j.keys()[0], "schema_version", "version comes first");
        let mut want: Vec<&str> = keys.to_vec();
        want.insert(0, "schema_version");
        assert_eq!(j.keys(), want, "{out}");
        j
    }

    #[test]
    fn test_parser_rejects_malformed_json() {
        for bad in [
            "",
            "{",
            "{\"a\":1,}",
            "{\"a\":1}x",
            "{\"a\":\"\n\"}",
            "{\"a\":1,\"a\":2}",
            "[1 2]",
        ] {
            assert!(parse_json(bad).is_err(), "accepted {bad:?}");
        }
        assert!(parse_json("{\"a\":[1,null,true,\"x\\u0041\"]}").is_ok());
    }

    #[test]
    fn status_json_shape_and_values() {
        let j = assert_shape(
            &status_json(&fixture_status()),
            1,
            &[
                "hostname",
                "os",
                "os_id",
                "kernel",
                "arch",
                "uptime_secs",
                "load",
                "mem_total_kib",
                "mem_available_kib",
                "usr_readonly",
                "ostree_booted",
                "bootc_present",
            ],
        );
        assert_eq!(j.get("hostname"), Some(&J::Str("ho\"st".into())));
        assert_eq!(j.get("usr_readonly"), Some(&J::Null));
        assert_eq!(j.get("ostree_booted"), Some(&J::Bool(true)));
        assert_eq!(j.get("uptime_secs"), Some(&J::Num(90.0)));
        let mut s = fixture_status();
        s.usr_readonly = Some(true);
        let j = parse_json(&status_json(&s)).unwrap();
        assert_eq!(j.get("usr_readonly"), Some(&J::Bool(true)));
    }

    #[test]
    fn metrics_json_shape_parses_with_and_without_values() {
        let keys = [
            "oxidation_uptime_seconds",
            "oxidation_load1",
            "oxidation_memory_total_bytes",
            "oxidation_memory_available_bytes",
        ];
        let j = assert_shape(
            &format_metrics_json(Some(5), Some(1.5), Some(10), Some(4)),
            1,
            &keys,
        );
        assert_eq!(j.get("oxidation_load1"), Some(&J::Num(1.5)));
        let j = assert_shape(&format_metrics_json(None, None, None, None), 1, &keys);
        assert_eq!(j.get("oxidation_uptime_seconds"), Some(&J::Null));
    }

    #[test]
    fn disk_json_shape_parses_with_hostile_strings() {
        let devices = [("vd\"a\n".into(), 2048)];
        let j = assert_shape(
            &format_disk(&devices, Some("a\tb\u{1}\\"), true),
            1,
            &["devices", "df"],
        );
        let Some(J::Arr(d)) = j.get("devices") else {
            panic!("devices not array")
        };
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].keys(), ["path", "size_gib"]);
        assert_eq!(j.get("df"), Some(&J::Str("a\tb\u{1}\\".into())));
        let j = assert_shape(&format_disk(&[], None, true), 1, &["devices", "df"]);
        assert_eq!(j.get("df"), Some(&J::Null));
    }

    #[test]
    fn net_json_shape_parses() {
        // Schema v1 fields kept, diagnosis fields additive.
        let facts = net_diag::Facts {
            interfaces: vec![net_diag::Iface {
                name: "lo".into(),
                state: "unknown".into(),
                mac: "00:00:00:00:00:00".into(),
                carrier: Some(true),
                wireless: false,
            }],
            ..net_diag::Facts::default()
        };
        let (out, code) = net_diag::format(&facts, true);
        assert_eq!(code, 1, "loopback only is not a working network");
        let j = assert_shape(
            &out,
            1,
            &[
                "interfaces",
                "has_default_route",
                "addresses",
                "primary_address",
                "default_route",
                "nameservers",
                "wifi",
                "diagnosis",
            ],
        );
        let Some(J::Arr(a)) = j.get("interfaces") else {
            panic!("interfaces not array")
        };
        assert_eq!(a[0].keys(), ["name", "state", "mac", "carrier", "wireless"]);
        assert_eq!(j.get("has_default_route"), Some(&J::Bool(false)));
    }

    #[test]
    fn user_json_shape_parses() {
        let j = assert_shape(
            &format_users("a\"b:x:1000:1:::/bin/sh\n", true),
            1,
            &["users"],
        );
        let Some(J::Arr(u)) = j.get("users") else {
            panic!("users not array")
        };
        assert_eq!(u[0].keys(), ["name", "uid", "home", "shell"]);
        assert_eq!(u[0].get("name"), Some(&J::Str("a\"b".into())));
        assert_shape(&format_users("", true), 1, &["users"]);
    }

    #[test]
    fn doctor_json_still_parses_at_version_2() {
        let facts = DoctorFacts {
            os_id: None,
            selinux_mode: None,
            failed_units: None,
            bootc_present: false,
            root_disk: None,
        };
        let j = parse_json(&doctor_json(&[], &facts)).expect("doctor json parses");
        assert_eq!(j.get("schema_version"), Some(&J::Num(2.0)));
    }

    #[test]
    fn json_outputs_are_all_top_level_objects_with_a_version() {
        for out in [
            status_json(&fixture_status()),
            format_metrics_json(None, None, None, None),
            format_disk(&[], None, true),
            net_diag::format(&net_diag::Facts::default(), true).0,
            format_users("", true),
        ] {
            assert!(out.starts_with("{\"schema_version\":1,"), "{out}");
        }
    }

    #[test]
    fn status_metrics_and_update_commands_reject_bad_args() {
        let usage = [
            ("status", "usage: oxctl status [--json]"),
            ("metrics", "usage: oxctl metrics [--json]"),
            ("update-check", "usage: oxctl update-check"),
            ("rollback-list", "usage: oxctl rollback-list"),
            ("update", "usage: oxctl update [--apply]"),
            ("rollback", "usage: oxctl rollback [--apply]"),
        ];
        for (cmd, u) in usage {
            for extra in [&["extra"][..], &["--bogus"], &["--json", "--json"]] {
                let a: Vec<String> = std::iter::once(cmd)
                    .chain(extra.iter().copied())
                    .map(Into::into)
                    .collect();
                assert_eq!(run(&a), (u.to_string(), 2), "{a:?}");
            }
        }
        for cmd in ["update-check", "rollback-list"] {
            assert_eq!(run(&[cmd.into(), "--apply".into()]).1, 2);
            assert_eq!(run(&[cmd.into(), "--json".into()]).1, 2);
        }
        for cmd in ["update", "rollback"] {
            assert_eq!(run(&[cmd.into(), "--json".into()]).1, 2);
            assert_eq!(run(&[cmd.into(), "--apply".into(), "--apply".into()]).1, 2);
        }
        assert_eq!(run(&["status".into(), "--apply".into()]).1, 2);
    }

    #[test]
    fn service_and_log_validate_positionals() {
        for a in [
            &["service", "a", "b", "c"][..],
            &["service", "--json"],
            &["service", "-x"],
            &["service", "logs"],
            &["service", "status"],
            &["service", "restart"],
            &["service", "list", "extra"],
        ] {
            let a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            assert_eq!(run(&a), (SERVICE_USAGE.to_string(), 2), "{a:?}");
        }
        for a in [&["log", "a", "b"][..], &["log", "--json"], &["log", "-f"]] {
            let a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            assert_eq!(run(&a), ("usage: oxctl log [unit]".into(), 2));
        }
    }

    #[test]
    fn flags_ok_rejects_unknown_and_duplicates() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(flags_ok(&v(&[]), &[]));
        assert!(flags_ok(&v(&["--json"]), &["--json"]));
        assert!(!flags_ok(&v(&["--json", "--json"]), &["--json"]));
        assert!(!flags_ok(&v(&["--x"]), &["--json"]));
    }
}
