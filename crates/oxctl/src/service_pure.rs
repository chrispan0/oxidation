//! Pure-native `oxctl service` / `oxctl log`.
//!
//! Pure has no systemd, so the systemctl/journalctl-backed forms
//! used to dead-end there with "expected on Oxidation Pure" —
//! exactly where an operator needs to see what is running and
//! why something is not. These forms read only Pure's own state,
//! the same sources the `services` applet and `oxctl doctor` use:
//!
//! - `/run/oxidation/ready` (services PID 1 started at boot),
//! - `/etc/oxidation/pure.conf` `service=` lines (configured
//!   services and their program names),
//! - `/proc` (live state/PID per started service, matched the
//!   same way `services` matches: PID 1 children first, one
//!   process never covers two services),
//! - `/var/log/oxidation-init.log` (bounded tail; PID 1 plain
//!   lines plus the supervisor's journal-native entries, whose
//!   `OX_UNIT` field names the service).
//!
//! There is still no start/stop/restart command: the supervisor
//! control socket is root-only and Pure has no sudo/root shell
//! for the admin, so inventing one here would either fake
//! success or widen a security boundary. Those verbs refuse
//! plainly and give the real recovery path instead.
//!
//! Every function takes a filesystem `root` (`/` in production)
//! so tests run against fixture trees. Zero `unsafe`.

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use crate::doctor_pure::{
    join_capped, parse_ready, parse_service_executables, read_capped_path, sanitize_display,
    Capped, Ready, MAX_SERVICES,
};

/// Cap for the ready marker / pure.conf reads (doctor's bound).
const SMALL_CAP: u64 = 16 * 1024;
/// Only the tail of the init log is read, however large it grew.
const LOG_TAIL_CAP: u64 = 256 * 1024;
/// Log entries shown, matching `oxctl log` on systemd hosts.
const LOG_LINES: usize = 50;
/// Per-entry display cap so one huge line cannot flood the shell.
const LOG_ENTRY_CAP: usize = 500;
/// Log entries retained from the tail scan. Only the last
/// LOG_LINES are shown; retaining every 2-byte line in a
/// 256 KiB tail would be ~128k allocations for nothing.
const MAX_LOG_ENTRIES: usize = 4096;
/// Service rows shown by `list`; the verdict still counts all.
const MAX_LIST_ROWS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub name: String,
    /// Plain-English state: running/sleeping/… (from /proc),
    /// "not running", or "not started at boot".
    pub state: String,
    pub pid: Option<u32>,
    pub program: String,
    pub started_at_boot: bool,
}

struct ProcInfo {
    pid: u32,
    ppid: u32,
    state: char,
    comm: String,
    exe_base: String,
}

fn proc_snapshot(root: &Path) -> Vec<ProcInfo> {
    let mut procs = Vec::new();
    let Ok(entries) = std::fs::read_dir(root.join("proc")) else {
        return procs;
    };
    for entry in entries.take(8192).flatten().take(4096) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let (state, ppid) = match read_capped_path(&root.join(format!("proc/{pid}/stat")), 4096) {
            Capped::Text(stat) => stat
                .rsplit_once(')')
                .map(|(_, rest)| {
                    let mut fields = rest.split_whitespace();
                    let state = fields.next().and_then(|s| s.chars().next()).unwrap_or('?');
                    let ppid = fields.next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    (state, ppid)
                })
                .unwrap_or(('?', 0)),
            _ => ('?', 0),
        };
        let comm = match read_capped_path(&root.join(format!("proc/{pid}/comm")), 256) {
            Capped::Text(text) => text.trim().to_owned(),
            _ => String::new(),
        };
        let exe_base = std::fs::read_link(root.join(format!("proc/{pid}/exe")))
            .ok()
            .and_then(|p| p.file_name().map(|b| b.to_string_lossy().into_owned()))
            .unwrap_or_default();
        procs.push(ProcInfo {
            pid,
            ppid,
            state,
            comm,
            exe_base,
        });
    }
    procs
}

fn state_word(state: char) -> &'static str {
    match state {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk-wait",
        'Z' => "zombie",
        'T' | 't' => "stopped",
        'I' => "idle",
        'X' | 'x' => "dead",
        _ => "unknown",
    }
}

/// One row per configured-or-started service: started-at-boot
/// services first (ready-marker order), then configured services
/// PID 1 did not start. A started service with no matching live
/// process is "not running" — stated, never guessed.
pub(crate) fn rows(ready: &Ready, executables: &[(String, String)], root: &Path) -> Vec<Row> {
    let procs = proc_snapshot(root);
    // Indexed lookups: names x executables x procs x claimed
    // scans are quadratic in hostile marker/config sizes.
    let mut program_by_name: HashMap<&str, &str> = HashMap::new();
    for (service, exe) in executables {
        program_by_name
            .entry(service.as_str())
            .or_insert(exe.as_str());
    }
    let mut by_exe: HashMap<&str, Vec<&ProcInfo>> = HashMap::new();
    let mut by_comm: HashMap<&str, Vec<&ProcInfo>> = HashMap::new();
    for proc in &procs {
        by_exe.entry(proc.exe_base.as_str()).or_default().push(proc);
        by_comm.entry(proc.comm.as_str()).or_default().push(proc);
    }
    let started_names: HashSet<&str> = ready.services.iter().map(String::as_str).collect();
    let mut claimed: HashSet<u32> = HashSet::new();
    let mut out = Vec::new();
    let mut names: Vec<&String> = ready.services.iter().collect();
    let mut seen: HashSet<&str> = started_names.clone();
    for (name, _) in executables {
        if seen.insert(name.as_str()) {
            names.push(name);
        }
    }
    for name in names {
        let started = started_names.contains(name.as_str());
        let program = program_by_name
            .get(name.as_str())
            .map(|exe| (*exe).to_owned())
            .unwrap_or_default();
        let found = if started && !program.is_empty() {
            // Kernel comm is truncated to 15 bytes; `get` keeps
            // a multibyte program name from panicking on a
            // non-char-boundary slice.
            let truncated = if program.len() > 15 {
                program.get(..15)
            } else {
                None
            };
            let mut candidates: Vec<&ProcInfo> = Vec::new();
            if let Some(list) = by_exe.get(program.as_str()) {
                candidates.extend(list.iter().copied());
            }
            if let Some(list) = by_comm.get(program.as_str()) {
                candidates.extend(list.iter().copied());
            }
            if let Some(short) = truncated {
                if let Some(list) = by_comm.get(short) {
                    candidates.extend(list.iter().copied());
                }
            }
            candidates
                .iter()
                .filter(|proc| proc.ppid == 1 && !claimed.contains(&proc.pid))
                .min_by_key(|proc| proc.pid)
                .or_else(|| {
                    candidates
                        .iter()
                        .filter(|proc| !claimed.contains(&proc.pid))
                        .min_by_key(|proc| proc.pid)
                })
                .copied()
        } else {
            None
        };
        match found {
            Some(proc) => {
                claimed.insert(proc.pid);
                out.push(Row {
                    name: name.clone(),
                    state: state_word(proc.state).to_owned(),
                    pid: Some(proc.pid),
                    program,
                    started_at_boot: true,
                });
            }
            None => out.push(Row {
                name: name.clone(),
                state: if started {
                    "not running".into()
                } else {
                    "not started at boot".into()
                },
                pid: None,
                program,
                started_at_boot: started,
            }),
        }
    }
    out
}

enum Loaded {
    Ready(Ready, Vec<(String, String)>),
    /// Plain-English failure, exit 1.
    Failed(String),
}

fn load(root: &Path) -> Loaded {
    let ready = match read_capped_path(&root.join("run/oxidation/ready"), SMALL_CAP) {
        Capped::Text(text) => match parse_ready(&text) {
            Some(ready) => ready,
            None => {
                return Loaded::Failed(
                    "oxctl service: the readiness marker /run/oxidation/ready exists but could not be understood, so service state cannot be shown. Next step: `cat /run/oxidation/ready`, then `oxctl doctor`.".into(),
                )
            }
        },
        Capped::Missing => {
            return Loaded::Failed(
                "oxctl service: no readiness marker /run/oxidation/ready - boot may not have finished, or this is not Pure PID 1. Next step: wait for boot to finish, then `oxctl doctor`; on the console, `services` shows the same marker.".into(),
            )
        }
        Capped::TooBig => {
            return Loaded::Failed(
                "oxctl service: /run/oxidation/ready is unexpectedly large and was not parsed. Next step: `cat /run/oxidation/ready`, then `oxctl doctor`.".into(),
            )
        }
        Capped::Err(e) => {
            return Loaded::Failed(format!(
                "oxctl service: could not read /run/oxidation/ready ({e}), so service state is unknown. Next step: `oxctl doctor`."
            ))
        }
    };
    let executables = match read_capped_path(&root.join("etc/oxidation/pure.conf"), SMALL_CAP) {
        Capped::Text(text) => parse_service_executables(&text),
        _ => Vec::new(),
    };
    Loaded::Ready(ready, executables)
}

fn known_names(rows: &[Row]) -> String {
    if rows.is_empty() {
        "none".into()
    } else {
        let names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
        join_capped(&names, 16)
    }
}

/// Accept `ssh` and the systemd habit `ssh.service`.
fn resolve<'a>(rows: &'a [Row], name: &str) -> Option<&'a Row> {
    rows.iter().find(|r| r.name == name).or_else(|| {
        name.strip_suffix(".service")
            .and_then(|bare| rows.iter().find(|r| r.name == bare))
    })
}

pub(crate) fn list(root: &Path) -> (String, u8) {
    let (ready, executables) = match load(root) {
        Loaded::Ready(r, e) => (r, e),
        Loaded::Failed(msg) => return (msg, 1),
    };
    let rows = rows(&ready, &executables, root);
    let mut out = String::new();
    if ready.ready {
        out.push_str("Pure boot: ready (PID 1 started the services below)\n");
    } else {
        out.push_str(
            "Pure boot: NOT ready - PID 1 withheld network services; the console is the rescue path. Next step: `oxctl log`, fix the cause, then reboot.\n",
        );
    }
    out.push_str(&format!(
        "{:<24} {:<20} {:>6}  PROGRAM\n",
        "SERVICE", "STATE", "PID"
    ));
    for row in rows.iter().take(MAX_LIST_ROWS) {
        let pid = row.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{:<24} {:<20} {:>6}  {}\n",
            sanitize_display(&row.name, 64),
            row.state,
            pid,
            sanitize_display(&row.program, 64)
        ));
    }
    if rows.len() > MAX_LIST_ROWS {
        out.push_str(&format!(
            "... and {} more service(s) not shown\n",
            rows.len() - MAX_LIST_ROWS
        ));
    }
    if ready.services_truncated {
        out.push_str(&format!(
            "note: the ready marker lists more than {MAX_SERVICES} services; only the first {} were checked. Next step: `cat /run/oxidation/ready`.\n",
            ready.services.len()
        ));
    }
    if rows.is_empty() {
        out.push_str(
            "no services configured or started - SSH/web/agent are not running. Next step: check service= lines in /etc/oxidation/pure.conf, then reboot.\n",
        );
    }
    let unhealthy: Vec<String> = rows
        .iter()
        .filter(|r| r.pid.is_none())
        .map(|r| r.name.clone())
        .collect();
    if !unhealthy.is_empty() {
        out.push_str(&format!(
            "not running: {}. Next step: `oxctl service logs <name>` for the cause; there is no start command yet - fix the cause and reboot.\n",
            join_capped(&unhealthy, 16)
        ));
    }
    let ok = ready.ready && !ready.services_truncated && !rows.is_empty() && unhealthy.is_empty();
    (out.trim_end().into(), u8::from(!ok))
}

pub(crate) fn status(root: &Path, name: &str) -> (String, u8) {
    let (ready, executables) = match load(root) {
        Loaded::Ready(r, e) => (r, e),
        Loaded::Failed(msg) => return (msg, 1),
    };
    let rows = rows(&ready, &executables, root);
    let Some(row) = resolve(&rows, name) else {
        return (
            format!(
                "oxctl service: no Pure service named {:?}. Known services: {}. Next step: `oxctl service list`.",
                sanitize_display(name, 64),
                known_names(&rows)
            ),
            1,
        );
    };
    let display_name = sanitize_display(&row.name, 64);
    let mut out = format!("{}: {}\n", display_name, row.state);
    if let Some(pid) = row.pid {
        out.push_str(&format!("  pid: {pid}\n"));
    }
    if !row.program.is_empty() {
        out.push_str(&format!(
            "  program: {}\n",
            sanitize_display(&row.program, 64)
        ));
    }
    out.push_str(if row.started_at_boot {
        "  started at boot: yes (listed in /run/oxidation/ready)\n"
    } else {
        "  started at boot: no (configured in /etc/oxidation/pure.conf but PID 1 did not start it)\n"
    });
    match row.pid {
        Some(_) => out.push_str(&format!(
            "  logs: `oxctl service logs {}`",
            display_name
        )),
        None if row.started_at_boot => out.push_str(&format!(
            "  It started at boot but is not running now (crashed, restarting, or stopped). Next step: `oxctl service logs {}` for the cause; PID 1 restarts crashed services on its own, and there is no start command yet - if it stays down, fix the cause and reboot.",
            display_name
        )),
        None => out.push_str(
            "  Next step: `oxctl log` for why PID 1 withheld it, check its service= line in /etc/oxidation/pure.conf, then reboot.",
        ),
    }
    (out, u8::from(row.pid.is_none()))
}

/// Start/stop/restart refuse plainly: no fake success, and the
/// real recovery path instead of a dead end.
pub(crate) fn mutate_refusal(verb: &str, name: &str) -> (String, u8) {
    let verb = sanitize_display(verb, 32);
    let name = sanitize_display(name, 64);
    (
        format!(
            "oxctl service: {verb} is not available on Oxidation Pure yet - nothing was {verb}ed. PID 1 supervises {name:?} from /etc/oxidation/pure.conf and restarts it on its own if it crashes. Next step: `oxctl service {name}` and `oxctl service logs {name}`; to change how it runs, edit /etc/oxidation/pure.conf and reboot."
        ),
        1,
    )
}

// ------------------------------------------------------------------ logs

#[derive(Debug, PartialEq, Eq)]
struct LogEntry {
    unit: Option<String>,
    message: String,
}

/// Parse the mixed init log: plain `oxidation-init[pure]: …`
/// lines and journal-native entries (`MESSAGE=`/`PRIORITY=`/
/// `SYSLOG_IDENTIFIER=`/`OX_UNIT=` field lines, no separator —
/// a new `MESSAGE=` starts a new entry). Best-effort and
/// bounded by the caller's tail cap; a length-prefixed binary
/// MESSAGE (multi-line) is skipped rather than misparsed.
fn parse_init_log(text: &str) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    let mut current: Option<LogEntry> = None;
    fn push_capped(entries: &mut Vec<LogEntry>, entry: LogEntry) {
        if entry.message.is_empty() {
            return;
        }
        entries.push(entry);
        if entries.len() > MAX_LOG_ENTRIES {
            // Keep the newest half; only the last LOG_LINES
            // matching entries are ever shown.
            entries.drain(..MAX_LOG_ENTRIES / 2);
        }
    }
    let flush = |current: &mut Option<LogEntry>, entries: &mut Vec<LogEntry>| {
        if let Some(entry) = current.take() {
            push_capped(entries, entry);
        }
    };
    for line in text.lines() {
        if let Some(message) = line.strip_prefix("MESSAGE=") {
            flush(&mut current, &mut entries);
            current = Some(LogEntry {
                unit: None,
                message: message.to_owned(),
            });
        } else if let Some(unit) = line.strip_prefix("OX_UNIT=") {
            if let Some(entry) = &mut current {
                entry.unit = Some(unit.chars().take(128).collect());
            }
        } else if line.starts_with("PRIORITY=") || line.starts_with("SYSLOG_IDENTIFIER=") {
            // Journal-native metadata; not operator-facing.
        } else if line == "MESSAGE" {
            // Length-prefixed binary message: cannot resync
            // reliably inside a text tail, so drop the entry.
            flush(&mut current, &mut entries);
        } else if !line.trim().is_empty() {
            flush(&mut current, &mut entries);
            push_capped(
                &mut entries,
                LogEntry {
                    unit: None,
                    message: line.to_owned(),
                },
            );
        }
    }
    flush(&mut current, &mut entries);
    entries
}

fn mentions(message: &str, name: &str) -> bool {
    message
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|token| token == name)
}

fn read_log_tail(root: &Path) -> Result<String, String> {
    let path = root.join("var/log/oxidation-init.log");
    // Refuse FIFOs/devices before opening (a FIFO with no
    // writer would block forever); symlinks to regular files
    // still work.
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err("not a regular file".into()),
        Err(e) => return Err(e.to_string()),
    }
    let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len > LOG_TAIL_CAP {
        file.seek(SeekFrom::Start(len - LOG_TAIL_CAP))
            .map_err(|e| e.to_string())?;
    }
    let mut buf = Vec::new();
    file.take(LOG_TAIL_CAP)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    // Lossy: a tail cut mid-line/mid-character must not hide
    // the rest of the log.
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn logs(root: &Path, name: Option<&str>) -> (String, u8) {
    // Validate the name against real services when we can, so a
    // typo gets the known list instead of an empty log.
    let mut canonical: Option<String> = None;
    if let Some(name) = name {
        if let Loaded::Ready(ready, executables) = load(root) {
            let rows = rows(&ready, &executables, root);
            match resolve(&rows, name) {
                Some(row) => canonical = Some(row.name.clone()),
                None => {
                    return (
                        format!(
                            "oxctl log: no Pure service named {:?}. Known services: {}. Next step: `oxctl service list`, or `oxctl log` for the whole init log.",
                            sanitize_display(name, 64),
                            known_names(&rows)
                        ),
                        1,
                    )
                }
            }
        }
    }
    let text = match read_log_tail(root) {
        Ok(text) => text,
        Err(e) => {
            return (
                format!(
                    "oxctl log: could not read /var/log/oxidation-init.log ({e}), so logs cannot be shown. Next step: `oxctl doctor`; boot messages are also on the console."
                ),
                1,
            )
        }
    };
    let entries = parse_init_log(&text);
    let filtered: Vec<&LogEntry> = entries
        .iter()
        .filter(|entry| match &canonical {
            None => true,
            Some(name) => {
                entry.unit.as_deref() == Some(name.as_str()) || mentions(&entry.message, name)
            }
        })
        .collect();
    if filtered.is_empty() {
        return (
            match &canonical {
                Some(name) => format!(
                    "oxctl log: no log entries for {:?} in /var/log/oxidation-init.log - it may not have logged this boot. Next step: `oxctl log` for the whole init log, or `oxctl service {}` for its state.",
                    sanitize_display(name, 64),
                    sanitize_display(name, 64)
                ),
                None => "oxctl log: /var/log/oxidation-init.log has no entries yet. Next step: `oxctl doctor`; boot messages are also on the console.".into(),
            },
            1,
        );
    }
    let shown = &filtered[filtered.len().saturating_sub(LOG_LINES)..];
    let mut out = match &canonical {
        Some(name) => format!(
            "last {} log entr{} for {} (from /var/log/oxidation-init.log):\n",
            shown.len(),
            if shown.len() == 1 { "y" } else { "ies" },
            sanitize_display(name, 64)
        ),
        None => format!(
            "last {} init log entr{} (from /var/log/oxidation-init.log):\n",
            shown.len(),
            if shown.len() == 1 { "y" } else { "ies" }
        ),
    };
    for entry in shown {
        // Log lines are file content: neutralize terminal
        // escapes/control characters (tab kept for columns)
        // and cap without scanning the whole line first.
        let mut chars = entry.message.chars();
        let mut message: String = chars
            .by_ref()
            .take(LOG_ENTRY_CAP)
            .map(|c| if c.is_control() && c != '\t' { '?' } else { c })
            .collect();
        if chars.next().is_some() {
            message.push('…');
        }
        match &entry.unit {
            Some(unit) if canonical.is_none() => {
                out.push_str(&format!("[{}] {message}\n", sanitize_display(unit, 64)));
            }
            _ => out.push_str(&format!("{message}\n")),
        }
    }
    (out.trim_end().into(), 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn fixture(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("oxctl-service-pure-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("run/oxidation")).unwrap();
        fs::create_dir_all(root.join("etc/oxidation")).unwrap();
        fs::create_dir_all(root.join("var/log")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        root
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn proc(root: &Path, pid: u32, ppid: u32, state: char, comm: &str, exe: &str) {
        write(
            root,
            &format!("proc/{pid}/stat"),
            &format!("{pid} ({comm}) {state} {ppid} 0 0"),
        );
        write(root, &format!("proc/{pid}/comm"), &format!("{comm}\n"));
        symlink(format!("/bin/{exe}"), root.join(format!("proc/{pid}/exe"))).unwrap();
    }

    fn healthy(tag: &str) -> PathBuf {
        let root = fixture(tag);
        write(
            &root,
            "run/oxidation/ready",
            "ready pid=1 services=ssh,web var=persistent guard=on slot=a root=persistent\n",
        );
        write(
            &root,
            "etc/oxidation/pure.conf",
            "hostname=pure\nservice=ssh:/bin/oxidation-ssh --config /var/lib/oxidation/ssh/config\nservice=web:/bin/oxidation-web\nservice=agent:/bin/oxidation-agent\n",
        );
        proc(&root, 10, 1, 'S', "oxidation-ssh", "oxidation-ssh");
        proc(&root, 11, 1, 'R', "oxidation-web", "oxidation-web");
        root
    }

    #[test]
    fn list_shows_running_and_not_started_with_recovery_hint() {
        let root = healthy("list");
        let (out, code) = list(&root);
        assert_eq!(code, 1, "agent not started: {out}");
        assert!(out.contains("ssh"), "{out}");
        assert!(out.contains("sleeping"), "{out}");
        assert!(out.contains("agent"), "{out}");
        assert!(out.contains("not started at boot"), "{out}");
        assert!(out.contains("oxctl service logs <name>"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn status_resolves_service_suffix_and_unknown_lists_known() {
        let root = healthy("status");
        let (out, code) = status(&root, "ssh.service");
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("ssh: sleeping"), "{out}");
        assert!(out.contains("pid: 10"), "{out}");
        let (out, code) = status(&root, "nope");
        assert_eq!(code, 1);
        assert!(out.contains("Known services: ssh, web, agent"), "{out}");
        let (out, code) = status(&root, "agent");
        assert_eq!(code, 1);
        assert!(out.contains("did not start it"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn crashed_service_is_not_running_never_faked() {
        let root = healthy("crashed");
        fs::remove_dir_all(root.join("proc/11")).unwrap();
        let (out, code) = status(&root, "web");
        assert_eq!(code, 1);
        assert!(out.contains("web: not running"), "{out}");
        assert!(out.contains("oxctl service logs web"), "{out}");
        assert!(out.contains("no start command yet"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_marker_fails_closed_with_next_step() {
        let root = fixture("nomarker");
        let (out, code) = list(&root);
        assert_eq!(code, 1);
        assert!(out.contains("no readiness marker"), "{out}");
        assert!(out.contains("oxctl doctor"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_refusal_is_plain_and_actionable() {
        let (out, code) = mutate_refusal("restart", "ssh");
        assert_eq!(code, 1);
        assert!(out.contains("nothing was restarted"), "{out}");
        assert!(out.contains("oxctl service logs ssh"), "{out}");
        assert!(out.contains("pure.conf and reboot"), "{out}");
    }

    #[test]
    fn init_log_parses_plain_and_journal_native_entries() {
        let text = "oxidation-init[pure]: services started: ssh, web\n\
                    MESSAGE=ssh exited status=1\nPRIORITY=3\nSYSLOG_IDENTIFIER=oxidation-init\nOX_UNIT=ssh\n\
                    MESSAGE=web ready\nPRIORITY=6\nSYSLOG_IDENTIFIER=oxidation-init\nOX_UNIT=web\n";
        let entries = parse_init_log(text);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].unit, None);
        assert_eq!(entries[1].unit.as_deref(), Some("ssh"));
        assert_eq!(entries[1].message, "ssh exited status=1");
        assert_eq!(entries[2].unit.as_deref(), Some("web"));
    }

    #[test]
    fn logs_filter_by_unit_and_validate_name() {
        let root = healthy("logs");
        write(
            &root,
            "var/log/oxidation-init.log",
            "oxidation-init[pure]: services started: ssh, web\n\
             MESSAGE=ssh exited status=1\nPRIORITY=3\nSYSLOG_IDENTIFIER=oxidation-init\nOX_UNIT=ssh\n\
             MESSAGE=web ready\nPRIORITY=6\nSYSLOG_IDENTIFIER=oxidation-init\nOX_UNIT=web\n",
        );
        let (out, code) = logs(&root, Some("ssh"));
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("ssh exited status=1"), "{out}");
        assert!(!out.contains("web ready"), "{out}");
        let (out, code) = logs(&root, Some("nope"));
        assert_eq!(code, 1);
        assert!(out.contains("Known services:"), "{out}");
        let (out, code) = logs(&root, None);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("[web] web ready"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn logs_missing_file_fails_closed() {
        let root = healthy("nolog");
        let (out, code) = logs(&root, Some("ssh"));
        assert_eq!(code, 1);
        assert!(
            out.contains("could not read /var/log/oxidation-init.log"),
            "{out}"
        );
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn hostile_log_escapes_and_units_are_sanitized() {
        let root = healthy("log-escapes");
        write(
            &root,
            "var/log/oxidation-init.log",
            "MESSAGE=evil\u{1b}[2Jline\nOX_UNIT=ssh\u{1b}[31m\nplain\u{7}bell\n",
        );
        let (out, code) = logs(&root, None);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn log_scan_retains_bounded_entries_and_last_wins() {
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("line {i}\n"));
        }
        let entries = parse_init_log(&text);
        assert!(entries.len() <= MAX_LOG_ENTRIES, "{}", entries.len());
        assert_eq!(entries.last().unwrap().message, "line 19999");
        // One huge line is display-capped, not flooded.
        let root = healthy("log-huge");
        write(
            &root,
            "var/log/oxidation-init.log",
            &format!("{}\n", "x".repeat(100_000)),
        );
        let (out, code) = logs(&root, None);
        assert_eq!(code, 0);
        assert!(out.len() < 1000, "{}", out.len());
        // Invalid UTF-8 in the tail does not hide the log.
        fs::write(
            root.join("var/log/oxidation-init.log"),
            b"\xff\xfe broken\nssh ready\n",
        )
        .unwrap();
        let (out, code) = logs(&root, None);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("ssh ready"), "{out}");
        // Device symlink instead of a log file: error, no hang.
        fs::remove_file(root.join("var/log/oxidation-init.log")).unwrap();
        symlink("/dev/null", root.join("var/log/oxidation-init.log")).unwrap();
        let (out, code) = logs(&root, None);
        assert_eq!(code, 1);
        assert!(out.contains("could not read"), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hostile_service_names_are_capped_and_sanitized() {
        let root = fixture("many-services");
        let names: Vec<String> = (0..200).map(|i| format!("svc{i}")).collect();
        write(
            &root,
            "run/oxidation/ready",
            &format!(
                "ready services={} var=persistent guard=on slot=a root=persistent\n",
                names.join(",")
            ),
        );
        write(&root, "etc/oxidation/pure.conf", "hostname=pure\n");
        let (out, code) = list(&root);
        assert_eq!(code, 1, "truncated marker must not exit 0: {out}");
        assert!(out.contains("more than 64 services"), "{out}");
        assert!(out.lines().count() < 80, "{}", out.lines().count());
        let _ = fs::remove_dir_all(&root);

        let root = healthy("escape-name");
        write(
            &root,
            "run/oxidation/ready",
            "ready services=ssh,evil\u{1b}[31m var=persistent guard=on slot=a root=persistent\n",
        );
        let (out, _) = list(&root);
        assert!(!out.contains('\u{1b}'), "{out}");
        let (out, code) = mutate_refusal("restart", "evil\u{1b}[2J");
        assert_eq!(code, 1);
        assert!(!out.contains('\u{1b}'), "{out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multibyte_program_name_does_not_panic_rows() {
        let root = healthy("multibyte");
        let program = format!("{}é-long-program", "a".repeat(14));
        write(
            &root,
            "etc/oxidation/pure.conf",
            &format!("service=ssh:/bin/{program}\n"),
        );
        let (out, code) = status(&root, "ssh");
        assert_eq!(code, 1, "{out}");
        let _ = fs::remove_dir_all(&root);
    }
}
