use crate::net::collect_interfaces;
use crate::runner::run;
use crate::storage::{parse_df, parse_mounts};
use crate::{collect_status, parse_deployments, read_trim, Deployments, Interface, Mount, Status};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const LOG_CAP: usize = 256 * 1024;
const SERVICE_CAP: usize = 500;
const SUMMARY_CAP: usize = 16 * 1024;
const BOOTC_STATUS_UNAVAILABLE: &str =
    "bootc is absent from PATH. Image-mode status is unavailable on this host.";
/// Explicit format: the runner gives bootc a socket, not a terminal,
/// and non-terminal `bootc status` defaults to YAML, which
/// `parse_bootc_status` cannot read (empty image fields, no error).
/// Same explicit format the oxpkg and oxidation-update callers use.
const BOOTC_STATUS_ARGS: &[&str] = &["status", "--format=humanreadable"];
const PROPERTIES: &str = "--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStatus,ActiveEnterTimestamp,FragmentPath";
pub(crate) const JOURNAL_NOTE: &str =
    "Journal access depends on the server process user and groups.";
pub(crate) const MUTATIONS_NOTE: &str = "Mutations are disabled by default. When the operator \
     enables them they require token auth, a CSRF header, an exact unit allowlist, and explicit \
     confirmation; see docs/web-ui-mutations.md.";

pub type Probe<T> = Result<T, String>;

#[derive(Debug)]
pub struct Service {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Default)]
pub struct ServiceList {
    pub units: Vec<Service>,
    pub counts: ServiceCounts,
    pub counts_partial: bool,
    pub truncated: bool,
}

#[derive(Default)]
pub struct ServiceCounts {
    pub total: usize,
    pub active: usize,
    pub failed: usize,
    pub inactive: usize,
    pub other: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct LogOptions {
    pub lines: usize,
    pub unit: Option<String>,
    pub priority: Option<String>,
}

#[derive(Clone, Default)]
pub struct Lines {
    pub lines: Vec<String>,
    pub truncated: bool,
}

pub struct Update {
    pub bootc_present: bool,
    pub ostree_booted: bool,
    pub status: Probe<UpdateStatus>,
}

#[derive(Default)]
pub struct UpdateStatus {
    pub booted: Option<String>,
    pub staged: Option<String>,
    pub rollback: Option<String>,
    pub summary: Lines,
}

#[derive(Clone)]
pub struct UpdateCheck {
    pub checked_at_unix: u64,
    pub cached: bool,
    pub result: Probe<Lines>,
    pub update_available: Option<bool>,
}

#[derive(Default, Debug, PartialEq)]
pub struct HealthInputs {
    pub memory: Option<Memory>,
    pub load1: Option<f64>,
    pub cpus: Option<usize>,
    pub bootc_present: bool,
}

#[derive(Debug, PartialEq)]
pub struct Memory {
    pub total_kib: u64,
    pub available_kib: u64,
}

pub trait Probes {
    fn status(&self) -> Status;
    fn services(&self, state: Option<&str>) -> Probe<ServiceList>;
    fn service_detail(&self, unit: &str) -> Probe<BTreeMap<String, String>>;
    fn logs(&self, options: &LogOptions) -> Probe<Lines>;
    fn update(&self) -> Update;
    fn deployments(&self) -> Probe<Deployments> {
        Err("Deployment status is unavailable.".into())
    }
    fn storage(&self) -> Probe<Vec<Mount>> {
        Err("Storage status is unavailable.".into())
    }
    fn net(&self) -> Probe<Vec<Interface>> {
        Err("Network status is unavailable.".into())
    }
    fn update_check(&self) -> UpdateCheck;
    fn health_inputs(&self) -> HealthInputs;
}

#[derive(Default)]
pub struct SystemProbes {
    cache: CheckCache,
}

#[derive(Default)]
struct CheckCache(Mutex<Option<(Instant, UpdateCheck)>>);

impl CheckCache {
    fn get(&self, ttl: Duration, run: impl FnOnce() -> Probe<Lines>) -> UpdateCheck {
        // Keep the lock for the bounded check so concurrent refreshes share one result.
        let mut entry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((finished, check)) = entry.as_ref() {
            if finished.elapsed() < ttl {
                return UpdateCheck {
                    cached: true,
                    ..check.clone()
                };
            }
        }
        let result = run();
        let check = UpdateCheck {
            checked_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            cached: false,
            update_available: result.as_ref().ok().and_then(update_available),
            result,
        };
        *entry = Some((Instant::now(), check.clone()));
        check
    }
}

fn bootc_present() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into());
    std::env::split_paths(&path).any(|dir| {
        dir.join("bootc")
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

impl Probes for SystemProbes {
    fn status(&self) -> Status {
        collect_status()
    }

    fn services(&self, state: Option<&str>) -> Probe<ServiceList> {
        let output = run(
            "systemctl",
            &[
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            PROBE_TIMEOUT,
            1024 * 1024,
        )?;
        let text = output.text();
        let text = if output.truncated {
            complete_lines(&text)
        } else {
            &text
        };
        let mut list = parse_services(text, state);
        list.counts_partial = output.truncated;
        list.truncated |= output.truncated;
        Ok(list)
    }

    fn service_detail(&self, unit: &str) -> Probe<BTreeMap<String, String>> {
        if !valid_unit(unit) {
            return Err("invalid service unit".into());
        }
        let output = run(
            "systemctl",
            &["show", unit, "--no-pager", PROPERTIES],
            PROBE_TIMEOUT,
            32 * 1024,
        )?;
        if output.truncated {
            return Err("systemctl show output exceeded 32 KiB".into());
        }
        Ok(parse_show(&output.text()))
    }

    fn logs(&self, options: &LogOptions) -> Probe<Lines> {
        let lines = options.lines.clamp(1, 500).to_string();
        let mut args = vec!["--system", "--no-pager", "-o", "short-iso", "-n", &lines];
        let unit_arg;
        if let Some(unit) = &options.unit {
            if !valid_unit(unit) {
                return Err("invalid service unit".into());
            }
            unit_arg = format!("--unit={unit}");
            args.push(&unit_arg);
        }
        if let Some(priority) = &options.priority {
            if !valid_priority(priority) {
                return Err("invalid journal priority".into());
            }
            args.extend(["-p", priority]);
        }
        let output = run("journalctl", &args, PROBE_TIMEOUT, LOG_CAP)?;
        Ok(parse_lines(
            &output.text(),
            LOG_CAP,
            options.lines.clamp(1, 500),
            output.truncated,
        ))
    }

    fn update(&self) -> Update {
        let present = bootc_present();
        let status = if present {
            run("bootc", BOOTC_STATUS_ARGS, PROBE_TIMEOUT, SUMMARY_CAP).map(|output| {
                parse_bootc_status(parse_lines(
                    &output.text(),
                    SUMMARY_CAP,
                    80,
                    output.truncated,
                ))
            })
        } else {
            Err(BOOTC_STATUS_UNAVAILABLE.into())
        };
        Update {
            bootc_present: present,
            ostree_booted: Path::new("/run/ostree-booted").exists(),
            status,
        }
    }

    fn deployments(&self) -> Probe<Deployments> {
        if !bootc_present() {
            return Err(BOOTC_STATUS_UNAVAILABLE.into());
        }
        let output = run("bootc", &["status", "--json"], PROBE_TIMEOUT, SUMMARY_CAP)?;
        if output.truncated {
            return Err("bootc status JSON exceeded 16 KiB".into());
        }
        let text = std::str::from_utf8(&output.bytes).map_err(|_| "bootc status is not UTF-8")?;
        parse_deployments(text)
    }

    fn storage(&self) -> Probe<Vec<Mount>> {
        let mounts = std::fs::read("/proc/mounts").map_err(|e| format!("/proc/mounts: {e}"))?;
        let mut mounts = parse_mounts(&String::from_utf8_lossy(&mounts));
        if !mounts.is_empty() {
            if let Ok(output) = run("df", &["-hP"], PROBE_TIMEOUT, 256 * 1024) {
                let text = output.text();
                let usage = parse_df(if output.truncated {
                    complete_lines(&text)
                } else {
                    &text
                });
                for mount in &mut mounts {
                    mount.usage = usage.get(&mount.mountpoint).cloned();
                }
            }
        }
        Ok(mounts)
    }

    fn net(&self) -> Probe<Vec<Interface>> {
        collect_interfaces()
    }

    fn update_check(&self) -> UpdateCheck {
        self.cache.get(Duration::from_secs(60), || {
            if !bootc_present() {
                return Err(
                    "bootc is absent from PATH. Image update checks are unavailable.".into(),
                );
            }
            let output = run(
                "bootc",
                &["upgrade", "--check"],
                Duration::from_secs(60),
                SUMMARY_CAP,
            )?;
            Ok(parse_lines(
                &output.text(),
                SUMMARY_CAP,
                80,
                output.truncated,
            ))
        })
    }

    fn health_inputs(&self) -> HealthInputs {
        HealthInputs {
            memory: read_trim("/proc/meminfo").and_then(|text| parse_meminfo(&text)),
            load1: read_trim("/proc/loadavg").and_then(|text| parse_loadavg(&text)),
            cpus: std::thread::available_parallelism().ok().map(|n| n.get()),
            bootc_present: bootc_present(),
        }
    }
}

/// Read-only unit validator. Accepts valid systemd `\xHH` escapes
/// (e.g. `example@a\x20b.service`, as `systemctl list-units` prints
/// them) so detail/log queries work for such units. This is not the
/// mutation gate: `mutations::unit_allowlistable` additionally
/// rejects escapes, template instances and `:` names.
pub fn valid_unit(unit: &str) -> bool {
    if unit.len() > 128
        || !unit.ends_with(".service")
        || unit.starts_with(['-', '.', '\\'])
        || unit.contains("..")
    {
        return false;
    }
    let bytes = unit.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                // Exactly \xHH with a non-zero byte value.
                let hex = |b: u8| (b as char).to_digit(16);
                let (Some(&x), Some(&hi), Some(&lo)) =
                    (bytes.get(i + 1), bytes.get(i + 2), bytes.get(i + 3))
                else {
                    return false;
                };
                if x != b'x' || hex(hi).is_none() || hex(lo).is_none() {
                    return false;
                }
                if hex(hi).unwrap() * 16 + hex(lo).unwrap() == 0 {
                    return false;
                }
                i += 4;
            }
            b if b.is_ascii_alphanumeric() || b"@._:-".contains(&b) => i += 1,
            _ => return false,
        }
    }
    true
}

pub(crate) fn valid_priority(priority: &str) -> bool {
    matches!(
        priority,
        "emerg" | "alert" | "crit" | "err" | "warning" | "notice" | "info" | "debug"
    ) || matches!(priority.as_bytes(), [b'0'..=b'7'])
}

pub fn parse_services(text: &str, state: Option<&str>) -> ServiceList {
    let mut list = ServiceList::default();
    for line in text.lines() {
        let mut rest = line
            .trim_start()
            .trim_start_matches(['●', '○', '◌', '×', '✗', '*', '•']);
        let mut field = || {
            rest = rest.trim_start();
            let (word, tail) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
            rest = tail;
            word
        };
        let (unit, load, active, sub) = (field(), field(), field(), field());
        if !unit.ends_with(".service") || sub.is_empty() {
            continue;
        }
        let counts = &mut list.counts;
        counts.total += 1;
        match active {
            "active" => counts.active += 1,
            "failed" => counts.failed += 1,
            "inactive" => counts.inactive += 1,
            _ => counts.other += 1,
        }
        if state.is_some_and(|state| state != active) {
            continue;
        }
        if list.units.len() == SERVICE_CAP {
            list.truncated = true;
            continue;
        }
        list.units.push(Service {
            unit: unit.into(),
            load: load.into(),
            active: active.into(),
            sub: sub.into(),
            description: rest.trim().into(),
        });
    }
    list
}

pub fn parse_show(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| !key.is_empty())
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}

fn complete_lines(text: &str) -> &str {
    text.rfind('\n').map_or("", |end| &text[..=end])
}

pub fn parse_lines(text: &str, cap: usize, max_lines: usize, mut truncated: bool) -> Lines {
    let text = if truncated {
        complete_lines(text)
    } else {
        text
    };
    let mut lines = Vec::new();
    let mut bytes = 0;
    for line in text.split_inclusive('\n') {
        bytes += line.len();
        if bytes > cap || lines.len() == max_lines {
            truncated = true;
            break;
        }
        lines.push(
            line.strip_suffix('\n')
                .unwrap_or(line)
                .trim_end_matches('\r')
                .into(),
        );
    }
    Lines { lines, truncated }
}

pub fn parse_bootc_status(summary: Lines) -> UpdateStatus {
    let mut status = UpdateStatus::default();
    for line in &summary.lines {
        let line = line.trim_start().trim_start_matches('●').trim_start();
        let Some((label, image)) = line.split_once(':') else {
            continue;
        };
        let label = label.to_ascii_lowercase();
        let field = match label.strip_prefix("current ").unwrap_or(&label) {
            "booted image" => &mut status.booted,
            "staged image" => &mut status.staged,
            "rollback image" | "rollback image (queued)" => &mut status.rollback,
            _ => continue,
        };
        let image = image.trim();
        if !matches!(image, "" | "none" | "(none)") {
            *field = Some(image.into());
        }
    }
    status.summary = summary;
    status
}

fn update_available(output: &Lines) -> Option<bool> {
    if output.truncated {
        return None;
    }
    let has_image = |text: &str, prefix| {
        text.strip_prefix(prefix)
            .is_some_and(|image| !image.trim().is_empty())
    };
    let mut found = None;
    for line in &output.lines {
        let text = line.trim().trim_end_matches('.').to_ascii_lowercase();
        let value = match text.as_str() {
            "no changes" | "no update available" | "no updates available" => false,
            "update available" | "an update is available" => true,
            _ if has_image(&text, "no changes in:") => false,
            _ if has_image(&text, "update available for:") => true,
            _ => continue,
        };
        if found.is_some_and(|old| old != value) {
            return None;
        }
        found = Some(value);
    }
    found
}

pub fn parse_meminfo(text: &str) -> Option<Memory> {
    let value = |key| {
        let rest = text.lines().find_map(|line| line.strip_prefix(key))?;
        let mut fields = rest.split_whitespace();
        let n = fields.next()?.parse::<u64>().ok()?;
        (fields.next() == Some("kB")).then_some(n)
    };
    let total_kib = value("MemTotal:")?;
    let available_kib = value("MemAvailable:")?;
    (total_kib > 0 && available_kib <= total_kib).then_some(Memory {
        total_kib,
        available_kib,
    })
}

pub fn parse_loadavg(text: &str) -> Option<f64> {
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

/// Ordered by severity for the overall verdict (the max of all checks).
/// Unknown ranks above Pass so a check that could not be evaluated is
/// never hidden behind an overall "pass".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Pass,
    Unknown,
    Warn,
    Fail,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

pub struct Check {
    pub name: &'static str,
    pub level: Level,
    pub detail: String,
}

pub struct Health {
    pub checks: [Check; 4],
    pub level: Level,
    pub inputs: HealthInputs,
    pub memory_available_percent: Option<f64>,
    pub load_per_cpu: Option<f64>,
}

pub fn health(services: &Probe<ServiceList>, inputs: HealthInputs) -> Health {
    let check = |name, (level, detail)| Check {
        name,
        level,
        detail,
    };
    let memory_available_percent = inputs
        .memory
        .as_ref()
        .filter(|m| m.total_kib > 0)
        .map(|m| m.available_kib as f64 / m.total_kib as f64 * 100.0);
    let load_per_cpu = inputs
        .load1
        .zip(inputs.cpus.filter(|&n| n > 0))
        .map(|(load, n)| load / n as f64);
    let checks = [
        check(
            "Failed units",
            match services {
                Ok(list) if list.counts.failed > 0 => (
                    Level::Fail,
                    format!("{} failed service units", list.counts.failed),
                ),
                Ok(list) if !list.counts_partial => {
                    (Level::Pass, "No failed service units found".into())
                }
                Ok(_) => (Level::Unknown, "Service list was truncated".into()),
                Err(error) => (Level::Unknown, format!("Services unavailable: {error}")),
            },
        ),
        check(
            "Memory available",
            match memory_available_percent {
                Some(p) => (
                    if p < 5.0 {
                        Level::Fail
                    } else if p < 15.0 {
                        Level::Warn
                    } else {
                        Level::Pass
                    },
                    format!("{p:.1}% available"),
                ),
                None => (Level::Unknown, "Memory figures unavailable".into()),
            },
        ),
        check(
            "Load per CPU",
            match load_per_cpu {
                Some(ratio) => (
                    if ratio > 2.0 {
                        Level::Fail
                    } else if ratio > 1.0 {
                        Level::Warn
                    } else {
                        Level::Pass
                    },
                    format!("{ratio:.2}× CPU count over one minute"),
                ),
                None => (Level::Unknown, "Load or CPU count unavailable".into()),
            },
        ),
        check(
            "Bootc",
            if inputs.bootc_present {
                (Level::Pass, "bootc found on PATH".into())
            } else {
                (
                    Level::Warn,
                    "bootc absent. Atomic updates are unavailable.".into(),
                )
            },
        ),
    ];
    let level = checks
        .iter()
        .map(|c| c.level)
        .max()
        .unwrap_or(Level::Unknown);
    Health {
        checks,
        level,
        inputs,
        memory_available_percent,
        load_per_cpu,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_units_handle_markers_descriptions_and_counts() {
        let source = "  ● broken.service loaded failed failed Service with spaces\n\
                      × second.service loaded inactive dead Second\n\
                      good@x.service loaded active running A  B\n\
                      start.service loaded activating start Starting\n\
                      summary line\n";
        let list = parse_services(source, None);
        assert_eq!(list.units.len(), 4);
        assert_eq!(list.units[0].unit, "broken.service");
        assert_eq!(list.units[0].description, "Service with spaces");
        assert_eq!(list.units[1].sub, "dead");
        assert_eq!(list.units[2].description, "A  B");
        assert_eq!(list.counts.total, 4);
        assert_eq!(list.counts.active, 1);
        assert_eq!(list.counts.failed, 1);
        assert_eq!(list.counts.inactive, 1);
        assert_eq!(list.counts.other, 1);
    }

    #[test]
    fn service_filter_selects_before_cap() {
        let mut source = "ok.service loaded active running A\n".repeat(501);
        source.push_str("bad.service loaded failed failed B\n");
        let all = parse_services(&source, None);
        assert!(all.truncated);
        assert_eq!(all.units.len(), 500);
        assert_eq!(all.counts.total, 502);
        let failed = parse_services(&source, Some("failed"));
        assert!(!failed.truncated);
        assert_eq!(failed.units[0].unit, "bad.service");
        assert_eq!(failed.counts.total, 502);
    }

    #[test]
    fn valid_unit_accepts_systemd_escapes_for_read_only_queries() {
        for unit in [
            "example.service",
            r"example@a\x20b.service",
            r"foo\x2dbar.service",
            r"foo\x2Ebar.service",
            "good@x.service",
        ] {
            assert!(valid_unit(unit), "{unit}");
        }
        for unit in [
            r"example@a\x2.service",
            r"example@a\xzzb.service",
            r"example@a\x00b.service",
            r"example@a\qb.service",
            r"\x2dfoo.service",
            "a b.service",
            "a/b.service",
            "../a.service",
            "-a.service",
            "a.socket",
            "",
        ] {
            assert!(!valid_unit(unit), "{unit}");
        }
    }

    #[test]
    fn show_splits_only_at_first_equals() {
        let props = parse_show(
            "Id=example.service\nDescription=One = Two\nFragmentPath=\n=ignored\ninvalid",
        );
        assert_eq!(props.len(), 3);
        assert_eq!(props["Description"], "One = Two");
        assert_eq!(props["FragmentPath"], "");
    }

    #[test]
    fn journal_limits_bytes_count_and_incomplete_lines() {
        let capped = parse_lines("é\nlong\n", 4, 2, false);
        assert_eq!(capped.lines, ["é"]);
        assert!(capped.truncated);
        let capped = parse_lines("first\npartial", 256, 10, true);
        assert_eq!(capped.lines, ["first"]);
        assert!(capped.truncated);
        let capped = parse_lines("one\r\ntwo\n", 256, 1, false);
        assert_eq!(capped.lines, ["one"]);
        assert!(capped.truncated);
        let full = parse_lines("one\ntwo", 256, 2, false);
        assert_eq!(full.lines, ["one", "two"]);
        assert!(!full.truncated);
    }

    #[test]
    fn bootc_status_requests_explicit_humanreadable_format() {
        // Regression: bare `bootc status` on a non-terminal stdout
        // emits YAML, which parse_bootc_status reads as no images.
        assert_eq!(BOOTC_STATUS_ARGS, ["status", "--format=humanreadable"]);
    }

    #[test]
    fn bootc_images_and_check_messages() {
        let status = parse_bootc_status(parse_lines(
            "● Booted image: quay.io/org/os:v1\nCurrent staged image: quay.io/org/os:v2\nRollback image (queued): quay.io/org/os:v0\n",
            4096, 10, false,
        ));
        assert_eq!(status.booted.as_deref(), Some("quay.io/org/os:v1"));
        assert_eq!(status.staged.as_deref(), Some("quay.io/org/os:v2"));
        assert_eq!(status.rollback.as_deref(), Some("quay.io/org/os:v0"));
        let absent = parse_bootc_status(parse_lines(
            "Staged image: none\nNo rollback image present",
            4096,
            10,
            false,
        ));
        assert_eq!(absent.staged, None);
        assert_eq!(absent.rollback, None);
        for (message, expected) in [
            ("No changes", Some(false)),
            ("No changes in: docker://example/os:v1", Some(false)),
            ("Update available for: docker://example/os:v1", Some(true)),
            ("Update available for:", None),
            ("Registry available", None),
            ("An update may be available", None),
            ("Update available\nNo update available", None),
        ] {
            assert_eq!(
                update_available(&parse_lines(message, 4096, 10, false)),
                expected,
                "{message}"
            );
        }
    }

    #[test]
    fn memory_and_load_require_valid_figures() {
        let mem = parse_meminfo("MemTotal:  100 kB\nMemFree: 1 kB\nMemAvailable: 15 kB").unwrap();
        assert_eq!(
            mem,
            Memory {
                total_kib: 100,
                available_kib: 15
            }
        );
        assert!(parse_meminfo("MemTotal: 100 kB\nMemFree: 6 kB").is_none());
        assert!(parse_meminfo("MemTotal: 0 kB\nMemAvailable: 0 kB").is_none());
        assert!(parse_meminfo("MemTotal: 100 kB\nMemAvailable: 101 kB").is_none());
        assert_eq!(parse_loadavg("1.25 0.88 0.98 1/48 123"), Some(1.25));
        for invalid in ["", "NaN", "inf", "-0.1", "junk"] {
            assert_eq!(parse_loadavg(invalid), None);
        }
    }

    #[test]
    fn health_aggregates_known_levels_and_reports_exact_boundaries() {
        let services = Ok(ServiceList::default());
        for (mem, load, mem_level, load_level) in [
            (15, 2.0, Level::Pass, Level::Pass),
            (14, 2.01, Level::Warn, Level::Warn),
            (5, 4.0, Level::Warn, Level::Warn),
            (4, 4.01, Level::Fail, Level::Fail),
        ] {
            let health = health(
                &services,
                HealthInputs {
                    memory: Some(Memory {
                        total_kib: 100,
                        available_kib: mem,
                    }),
                    load1: Some(load),
                    cpus: Some(2),
                    bootc_present: true,
                },
            );
            assert_eq!(health.checks[1].level, mem_level);
            assert_eq!(health.checks[2].level, load_level);
            assert_eq!(health.level, mem_level.max(load_level));
        }
        let unknown = health(&Err("no systemd".into()), HealthInputs::default());
        assert_eq!(unknown.checks[0].level, Level::Unknown);
        assert_eq!(unknown.level, Level::Warn);
        // Regression: with bootc present and every other probe failing,
        // the overall verdict used to be "pass". It must be unknown.
        let blind = health(
            &Err("no systemd".into()),
            HealthInputs {
                bootc_present: true,
                ..HealthInputs::default()
            },
        );
        assert_eq!(blind.checks[3].level, Level::Pass);
        assert_eq!(blind.level, Level::Unknown);
        let failed = Ok(parse_services(
            "unit.service loaded failed failed example",
            None,
        ));
        assert_eq!(health(&failed, HealthInputs::default()).level, Level::Fail);
    }

    #[test]
    fn cache_reuses_results_and_expires_without_sleep() {
        let cache = CheckCache::default();
        let ttl = Duration::from_secs(60);
        let first = cache.get(ttl, || Ok(parse_lines("No changes", 100, 10, false)));
        assert!(!first.cached);
        assert_eq!(first.update_available, Some(false));
        let cached = cache.get(ttl, || panic!("cache should prevent probing"));
        assert!(cached.cached);
        assert_eq!(first.checked_at_unix, cached.checked_at_unix);
        let next = cache.get(Duration::ZERO, || Err("timeout".into()));
        assert!(!next.cached);
        assert_eq!(next.update_available, None);
        let cached = cache.get(ttl, || panic!("failed checks should also be cached"));
        assert!(cached.cached);
        assert_eq!(cached.result.err().as_deref(), Some("timeout"));
    }
}
