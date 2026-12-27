//! Native Oxidation Pure probes for `oxctl doctor`.
//!
//! Pure has no systemd, so the systemctl-backed checks used to
//! report UNKNOWN there — exactly where an operator most needs a
//! plain answer. These probes read only Pure's own state, with
//! bounded reads and no mutation:
//!
//! - `/run/oxidation/ready` (PID 1 readiness marker: services
//!   started, var/guard/slot/root state),
//! - `/etc/oxidation/pure.conf` service lines matched against
//!   `/proc` (the same source the `services` command uses),
//! - `/proc/net/tcp{,6}` for the SSH listener on port 22,
//! - `/var/lib/oxidation/ssh/config` for the host-key and
//!   authorized_keys paths (metadata and key *count* only; key
//!   material is never read for the host key and never printed),
//! - `/etc/oxidation/guard.conf` parsed with the guard's own
//!   rules (unknown/duplicate keys, port/CIDR/rate validation),
//!   plus the live `oxidation-guard status` readback when the
//!   caller could run it,
//! - `/run/oxidation/address`, `/proc/net/route`,
//!   `/proc/net/ipv6_route` and `/etc/resolv.conf` for network
//!   state (also used to sharpen the generic dns/route checks).
//!
//! Every function takes a filesystem `root` (`/` in production)
//! so tests run against fixture trees. Zero `unsafe`.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use crate::{Check, Level};

/// Cap for config/marker/resolver reads. Real files are far
/// smaller; anything bigger is treated as broken, not parsed.
const SMALL_CAP: u64 = 16 * 1024;
/// Cap for authorized_keys (firstboot caps seeds at 64 KiB too).
const KEYS_CAP: u64 = 64 * 1024;
/// Cap for /proc/net tables (many sockets on a busy host).
const PROC_NET_CAP: u64 = 1024 * 1024;

pub(crate) enum Capped {
    Missing,
    TooBig,
    Text(String),
    Err(String),
}

/// Read at most `cap` bytes of `path` as UTF-8 text. Never reads
/// an unbounded file into memory.
pub(crate) fn read_capped_path(path: &Path, cap: u64) -> Capped {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Capped::Missing,
        Err(e) => return Capped::Err(e.to_string()),
    };
    let mut buf = Vec::new();
    match file.take(cap + 1).read_to_end(&mut buf) {
        Ok(_) if buf.len() as u64 > cap => Capped::TooBig,
        Ok(_) => match String::from_utf8(buf) {
            Ok(text) => Capped::Text(text),
            Err(_) => Capped::Err("not valid UTF-8".into()),
        },
        Err(e) => Capped::Err(e.to_string()),
    }
}

fn read_capped(root: &Path, rel: &str, cap: u64) -> Capped {
    read_capped_path(&root.join(rel), cap)
}

/// Map an absolute guest path from a config file under `root`,
/// refusing `..` so a planted config cannot point doctor at
/// arbitrary files.
fn under_root(root: &Path, guest: &str) -> Option<PathBuf> {
    let path = Path::new(guest);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(root.join(path.strip_prefix("/").ok()?))
}

/// True when this root looks like Oxidation Pure: PID 1 wrote
/// the readiness marker, or the Pure config is installed.
pub(crate) fn is_pure(root: &Path) -> bool {
    root.join("run/oxidation/ready").exists() || root.join("etc/oxidation/pure.conf").is_file()
}

// ---------------------------------------------------------- ready marker

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Ready {
    pub ready: bool,
    pub services: Vec<String>,
    pub fields: BTreeMap<String, String>,
}

/// Parse `/run/oxidation/ready`:
/// `ready pid=1 services=agent,web,ssh var=persistent guard=on
/// slot=a root=persistent selinux=enforcing` (or `not-ready …`).
pub(crate) fn parse_ready(text: &str) -> Option<Ready> {
    let mut tokens = text.split_whitespace();
    let ready = match tokens.next()? {
        "ready" => true,
        "not-ready" => false,
        _ => return None,
    };
    let mut out = Ready {
        ready,
        ..Ready::default()
    };
    for token in tokens {
        if let Some((key, value)) = token.split_once('=') {
            if key == "services" {
                out.services = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            out.fields.insert(key.to_owned(), value.to_owned());
        }
    }
    Some(out)
}

fn ready_check(ready: Option<&Ready>, present: bool) -> (Level, String) {
    match ready {
        Some(r) if r.ready => {
            let var = r.fields.get("var").map(String::as_str).unwrap_or("?");
            let root = r.fields.get("root").map(String::as_str).unwrap_or("?");
            let slot = r.fields.get("slot").map(String::as_str).unwrap_or("?");
            if var == "ephemeral" {
                (
                    Level::Warn,
                    format!(
                        "boot ready (slot {slot}) but /var is ephemeral: host key, admin keys and logs will not survive reboot. Next step: check the var partition mounted - `tail -n 50 /var/log/oxidation-init.log`"
                    ),
                )
            } else if root == "initramfs" {
                (
                    Level::Warn,
                    format!(
                        "boot ready (slot {slot}) but still running from the initramfs, not the installed root. Next step: `tail -n 50 /var/log/oxidation-init.log` and check switch_root"
                    ),
                )
            } else {
                (
                    Level::Pass,
                    format!(
                        "PID 1 reports ready: {} service(s) started, var={var}, root={root}, slot={slot}",
                        r.services.len()
                    ),
                )
            }
        }
        Some(r) => (
            Level::Fail,
            format!(
                "PID 1 reports NOT ready (var={}, guard={}, root={}): network services were withheld, console is the rescue path. Next step: `tail -n 50 /var/log/oxidation-init.log`, fix the cause, then reboot",
                r.fields.get("var").map(String::as_str).unwrap_or("?"),
                r.fields.get("guard").map(String::as_str).unwrap_or("?"),
                r.fields.get("root").map(String::as_str).unwrap_or("?"),
            ),
        ),
        None if present => (
            Level::Unknown,
            "readiness marker /run/oxidation/ready exists but could not be parsed. Manual check: `cat /run/oxidation/ready`".into(),
        ),
        None => (
            Level::Unknown,
            "no readiness marker /run/oxidation/ready: boot may not have finished, or this is not Pure PID 1. Manual check: `cat /run/oxidation/ready; services`".into(),
        ),
    }
}

// ---------------------------------------------------------- services

/// `name -> executable basename` from pure.conf `service=`
/// entries; lenient scan mirroring the `services` command so a
/// broken unrelated key does not hide service state.
pub(crate) fn parse_service_executables(config: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in config.lines() {
        let Some(entry) = line.trim().strip_prefix("service=") else {
            continue;
        };
        let entry = entry.trim();
        let name_end = entry.find(['[', '@', ':']).unwrap_or(entry.len());
        let name = &entry[..name_end];
        if name.is_empty() {
            continue;
        }
        let argv = if let Some(rest) = entry[name_end..].strip_prefix('@') {
            match rest.splitn(3, ':').nth(2) {
                Some(argv) => argv,
                None => continue,
            }
        } else if entry[name_end..].starts_with('[') {
            match entry.find("]:") {
                Some(at) => &entry[at + 2..],
                None => continue,
            }
        } else {
            match entry[name_end..].strip_prefix(':') {
                Some(argv) => argv,
                None => continue,
            }
        };
        let program = argv.split_whitespace().next().unwrap_or_default();
        if let Some(base) = Path::new(program).file_name() {
            out.push((name.to_owned(), base.to_string_lossy().into_owned()));
        }
    }
    out
}

struct ProcInfo {
    pid: u32,
    ppid: u32,
    comm: String,
    exe_base: String,
}

fn proc_snapshot(root: &Path) -> Vec<ProcInfo> {
    let mut procs = Vec::new();
    let Ok(entries) = std::fs::read_dir(root.join("proc")) else {
        return procs;
    };
    for entry in entries.flatten().take(4096) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let ppid = match read_capped(root, &format!("proc/{pid}/stat"), 4096) {
            Capped::Text(stat) => stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                .and_then(|ppid| ppid.parse().ok())
                .unwrap_or(0),
            _ => 0,
        };
        let comm = match read_capped(root, &format!("proc/{pid}/comm"), 256) {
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
            comm,
            exe_base,
        });
    }
    procs
}

/// Names from the ready marker with no matching live process.
/// One process never covers two services; PID 1 children win.
pub(crate) fn missing_services(
    names: &[String],
    executables: &[(String, String)],
    procs: &[(u32, u32, String, String)],
) -> Vec<String> {
    let mut claimed: Vec<u32> = Vec::new();
    let mut missing = Vec::new();
    for name in names {
        let exe = executables
            .iter()
            .find(|(service, _)| service == name)
            .map(|(_, exe)| exe.as_str());
        let found = exe.and_then(|exe| {
            let matches = |p: &(u32, u32, String, String)| {
                !claimed.contains(&p.0)
                    && (p.3 == exe || p.2 == exe || (exe.len() > 15 && p.2 == exe[..15]))
            };
            procs
                .iter()
                .filter(|p| p.1 == 1 && matches(p))
                .min_by_key(|p| p.0)
                .or_else(|| procs.iter().filter(|p| matches(p)).min_by_key(|p| p.0))
        });
        match found {
            Some(p) => claimed.push(p.0),
            None => missing.push(name.clone()),
        }
    }
    missing
}

fn services_check(root: &Path, ready: Option<&Ready>) -> (Level, String) {
    let Some(ready) = ready else {
        return (
            Level::Unknown,
            "cannot list Pure services without the readiness marker. Manual check: `services`"
                .into(),
        );
    };
    if !ready.ready {
        return (
            Level::Fail,
            "Pure services were withheld at boot (not-ready marker); see the pure-ready check. Next step: `tail -n 50 /var/log/oxidation-init.log`".into(),
        );
    }
    if ready.services.is_empty() {
        return (
            Level::Fail,
            "ready marker lists no services: SSH/web/agent are not running. Next step: check service= lines in /etc/oxidation/pure.conf, then reboot".into(),
        );
    }
    let executables = match read_capped(root, "etc/oxidation/pure.conf", SMALL_CAP) {
        Capped::Text(text) => parse_service_executables(&text),
        _ => Vec::new(),
    };
    let procs: Vec<(u32, u32, String, String)> = proc_snapshot(root)
        .into_iter()
        .map(|p| (p.pid, p.ppid, p.comm, p.exe_base))
        .collect();
    let missing = missing_services(&ready.services, &executables, &procs);
    if missing.is_empty() {
        (
            Level::Pass,
            format!(
                "all {} Pure service(s) running: {}",
                ready.services.len(),
                ready.services.join(", ")
            ),
        )
    } else {
        (
            Level::Fail,
            format!(
                "Pure service(s) started at boot but not running now: {}. Next step: `services`, then `tail -n 50 /var/log/oxidation-init.log`; there is no start command yet - fix the cause and reboot",
                missing.join(", ")
            ),
        )
    }
}

// ---------------------------------------------------------- ssh

/// Count listening (state 0A) sockets for `port` in a
/// /proc/net/tcp{,6} table.
pub(crate) fn count_listeners(table: &str, port: u16) -> usize {
    let want = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .filter(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1).unwrap_or_default();
            let state = fields.nth(1).unwrap_or_default();
            local.ends_with(&want) && state == "0A"
        })
        .count()
}

fn sshd_check(root: &Path, ready: Option<&Ready>) -> (Level, String) {
    let mut found = 0usize;
    let mut families = Vec::new();
    let mut read_any = false;
    for (rel, label) in [("proc/net/tcp", "IPv4"), ("proc/net/tcp6", "IPv6")] {
        if let Capped::Text(text) = read_capped(root, rel, PROC_NET_CAP) {
            read_any = true;
            let n = count_listeners(&text, 22);
            if n > 0 {
                families.push(label);
                found += n;
            }
        }
    }
    if !read_any {
        return (
            Level::Unknown,
            "could not read /proc/net/tcp, so SSH listening state is unknown. Manual check: `services` (ssh row) or try `ssh <admin>@<host>`".into(),
        );
    }
    if found > 0 {
        (
            Level::Pass,
            format!(
                "SSH server listening on port 22 ({}) - remote login should reach it if the guard and network allow",
                families.join("+")
            ),
        )
    } else if ready.is_some_and(|r| r.ready) {
        (
            Level::Fail,
            "nothing is listening on port 22, so SSH login will fail even though boot reported ready. Next step: `services` (ssh row), then `tail -n 50 /var/log/oxidation-init.log`; fix the cause and reboot (no start command yet)".into(),
        )
    } else {
        (
            Level::Warn,
            "nothing is listening on port 22 yet (boot not ready). Next step: `cat /run/oxidation/ready; services`".into(),
        )
    }
}

/// Parse the russh daemon config (`key=value`, firstboot-written
/// at /var/lib/oxidation/ssh/config). Unknown keys are ignored
/// here: doctor reports paths, the daemon enforces strictness.
pub(crate) fn parse_ssh_config(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            out.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    out
}

fn mode_of(path: &Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

fn host_key_check(root: &Path, config: &BTreeMap<String, String>) -> (Level, String) {
    let guest = config
        .get("host_key")
        .map(String::as_str)
        .unwrap_or("/var/lib/oxidation/ssh/host_key");
    let Some(path) = under_root(root, guest) else {
        return (
            Level::Fail,
            format!(
                "SSH config names an invalid host_key path ({guest:?}); the daemon will refuse it. Next step: check /var/lib/oxidation/ssh/config, then reboot so firstboot rewrites it"
            ),
        );
    };
    // Metadata only: doctor never reads private key material.
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return (
            Level::Fail,
            format!(
                "SSH host key {guest} is missing: first boot should have generated it, so SSH identity is broken. Next step: `ls -l /var/lib/oxidation/ssh/` and `tail -n 50 /var/log/oxidation-init.log`"
            ),
        );
    };
    if meta.file_type().is_symlink() {
        return (
            Level::Fail,
            format!(
                "SSH host key {guest} is a symlink; firstboot refuses symlinked key paths. Next step: replace it with the real key file from the console, then reboot"
            ),
        );
    }
    if !meta.is_file() || meta.len() == 0 || meta.len() > 64 * 1024 {
        return (
            Level::Fail,
            format!(
                "SSH host key {guest} is not a plausible key file ({} bytes). Next step: `tail -n 50 /var/log/oxidation-init.log`; do not delete it casually - clients pin this identity",
                meta.len()
            ),
        );
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return (
            Level::Fail,
            format!(
                "SSH host key {guest} has mode {mode:04o}; anyone local can read the server identity (must be 0600). Next step from the console: `chmod 600 {guest}`, then reboot"
            ),
        );
    }
    let pub_note = if path.with_extension("pub").exists() {
        ", public key file present"
    } else {
        ""
    };
    (
        Level::Pass,
        format!("SSH host key present at {guest} (mode {mode:04o}{pub_note})"),
    )
}

/// Count usable plain `ssh-ed25519` lines and other non-empty
/// lines. Returns (valid, invalid); key material is not kept.
pub(crate) fn count_authorized_keys(text: &str) -> (usize, usize) {
    let mut valid = 0;
    let mut invalid = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let ok = fields.next() == Some("ssh-ed25519")
            && fields.next().is_some_and(|blob| {
                blob.len() >= 40
                    && blob
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            });
        if ok {
            valid += 1;
        } else {
            invalid += 1;
        }
    }
    (valid, invalid)
}

fn authorized_keys_check(root: &Path, config: &BTreeMap<String, String>) -> (Level, String) {
    let guest_owned;
    let guest = match config.get("authorized_keys") {
        Some(path) => path.as_str(),
        None => {
            let admin = config
                .get("admin_user")
                .cloned()
                .or_else(
                    || match read_capped(root, "var/lib/oxidation/admin-user", 1024) {
                        Capped::Text(text) => Some(text.trim().to_owned()),
                        _ => None,
                    },
                )
                .filter(|name| {
                    !name.is_empty()
                        && name.len() <= 32
                        && name.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')
                        })
                })
                .unwrap_or_else(|| "oxidation".into());
            guest_owned = format!("/var/home/{admin}/.ssh/authorized_keys");
            &guest_owned
        }
    };
    let Some(path) = under_root(root, guest) else {
        return (
            Level::Fail,
            format!(
                "SSH config names an invalid authorized_keys path ({guest:?}). Next step: check /var/lib/oxidation/ssh/config, then reboot so firstboot rewrites it"
            ),
        );
    };
    if mode_of(&path).is_some_and(|_| {
        std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }) {
        return (
            Level::Fail,
            format!(
                "authorized_keys {guest} is a symlink; the daemon refuses symlinked key paths. Next step: replace it with a real file from the console"
            ),
        );
    }
    let text = match read_capped_path(&path, KEYS_CAP) {
        Capped::Missing => {
            return (
                Level::Fail,
                format!(
                    "no authorized_keys at {guest}: nobody can log in over SSH (console password is the only way in). Next step: add your public key from the console - see docs/pure-installer.md"
                ),
            );
        }
        Capped::TooBig => {
            return (
                Level::Fail,
                format!(
                    "authorized_keys {guest} is over the 64 KiB cap; the daemon will refuse it. Next step: trim it from the console to the keys you actually use"
                ),
            );
        }
        Capped::Err(e) => {
            return (
                Level::Unknown,
                format!(
                    "could not read authorized_keys {guest}: {e}. Manual check from the console: `ls -l {guest}`"
                ),
            );
        }
        Capped::Text(text) => text,
    };
    if text.contains("PRIVATE KEY") {
        return (
            Level::Fail,
            format!(
                "authorized_keys {guest} contains private key material; remove it and rotate that key - it must never live on the server"
            ),
        );
    }
    let (valid, invalid) = count_authorized_keys(&text);
    let mode = mode_of(&path).unwrap_or(0);
    if valid == 0 {
        (
            Level::Fail,
            format!(
                "authorized_keys {guest} has no usable ssh-ed25519 key ({invalid} unusable line(s)): nobody can log in over SSH. Next step: add a plain `ssh-ed25519 AAAA...` public key line from the console"
            ),
        )
    } else if invalid > 0 {
        (
            Level::Warn,
            format!(
                "{valid} admin SSH key(s) authorized, but {invalid} line(s) in {guest} are not plain ssh-ed25519 keys and will be ignored/refused. Next step: clean those lines from the console"
            ),
        )
    } else if mode & 0o022 != 0 {
        (
            Level::Warn,
            format!(
                "{valid} admin SSH key(s) authorized, but {guest} mode {mode:04o} is group/other-writable; StrictModes may refuse it. Next step: `chmod 600 {guest}`"
            ),
        )
    } else {
        (
            Level::Pass,
            format!("{valid} admin SSH key(s) authorized in {guest} (mode {mode:04o})"),
        )
    }
}

// ---------------------------------------------------------- guard

fn valid_cidr(text: &str) -> bool {
    match text.split_once('/') {
        Some((addr, prefix)) => {
            let Ok(prefix) = prefix.parse::<u8>() else {
                return false;
            };
            match addr.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => prefix <= 32,
                Ok(IpAddr::V6(_)) => prefix <= 128,
                Err(_) => false,
            }
        }
        None => text.parse::<IpAddr>().is_ok(),
    }
}

fn cidr_parts(text: &str) -> Option<(bool, u128, u8)> {
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
        None => (text, if text.contains(':') { 128 } else { 32 }),
    };
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::from(u32::MAX << (32 - prefix))
            };
            Some((false, u128::from(u32::from(v4)) & mask, prefix))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Some((true, u128::from(v6) & mask, prefix))
        }
    }
}

fn is_lan_cidr(text: &str) -> bool {
    const LAN: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ];
    let Some((v6, net, prefix)) = cidr_parts(text) else {
        return false;
    };
    LAN.iter().any(|range| {
        cidr_parts(range).is_some_and(|(rv6, rnet, rprefix)| {
            if rv6 != v6 || rprefix > prefix {
                return false;
            }
            let mask = if rprefix == 0 {
                0
            } else if rv6 {
                u128::MAX << (128 - rprefix)
            } else {
                u128::from(u32::MAX << (32 - rprefix))
            };
            net & mask == rnet
        })
    })
}

/// Validate guard.conf with the guard's own rules (mirrors
/// oxidation-guard `parse_config` + `validate`; error text here
/// names the line/key only, never echoes values). On success
/// returns the allowed TCP ports.
pub(crate) fn validate_guard_config(text: &str) -> Result<Vec<u16>, String> {
    let mut allow_tcp: Vec<u16> = vec![22];
    let mut allow_no_ssh = false;
    let mut ssh_sources = 0usize;
    let mut exempt_sources = 0usize;
    let mut web_sources: Vec<String> = Vec::new();
    let mut ssh_rate: u32 = 60;
    let mut seen: Vec<&str> = Vec::new();
    let parse_ports = |key: &str, value: &str| -> Result<Vec<u16>, String> {
        let mut ports = Vec::new();
        if value.trim().is_empty() {
            return Ok(ports);
        }
        for item in value.split(',') {
            let item = item.trim();
            if item.contains('-') {
                return Err(format!("{key}: port ranges are refused; list ports"));
            }
            let port: u16 = item.parse().map_err(|_| format!("{key}: invalid port"))?;
            if port == 0 || ports.contains(&port) {
                return Err(format!("{key}: port 0 or duplicate port"));
            }
            ports.push(port);
        }
        if ports.len() > 64 {
            return Err(format!("{key}: more than 64 ports"));
        }
        Ok(ports)
    };
    let parse_sources = |key: &str, value: &str| -> Result<Vec<String>, String> {
        let mut sources = Vec::new();
        if value.trim().is_empty() {
            return Ok(sources);
        }
        for item in value.split(',') {
            let item = item.trim();
            if !valid_cidr(item) {
                return Err(format!("{key}: invalid CIDR"));
            }
            if sources.iter().any(|s: &String| s == item) {
                return Err(format!("{key}: duplicate CIDR"));
            }
            sources.push(item.to_owned());
        }
        if sources.len() > 64 {
            return Err(format!("{key}: more than 64 networks"));
        }
        Ok(sources)
    };
    let parse_bool = |key: &str, value: &str| -> Result<bool, String> {
        match value.trim() {
            "on" | "yes" | "true" => Ok(true),
            "off" | "no" | "false" => Ok(false),
            _ => Err(format!("{key}: expected on/off")),
        }
    };
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected key=value", index + 1))?;
        let key = key.trim();
        if seen.contains(&key) {
            return Err(format!("line {}: duplicate key {key}", index + 1));
        }
        seen.push(key);
        match key {
            "allow_tcp" => allow_tcp = parse_ports(key, value)?,
            "allow_udp" => {
                parse_ports(key, value)?;
            }
            "icmp" | "dhcp_client" | "log_drops" => {
                parse_bool(key, value)?;
            }
            "forward" => match value.trim() {
                "drop" | "accept" => {}
                _ => return Err("forward: expected drop or accept".into()),
            },
            "allow_no_ssh" => allow_no_ssh = parse_bool(key, value)?,
            "ssh_sources" => ssh_sources = parse_sources(key, value)?.len(),
            "ssh_rate_exempt_sources" => {
                let sources = parse_sources(key, value)?;
                if sources
                    .iter()
                    .any(|s| cidr_parts(s).is_some_and(|(_, _, p)| p == 0))
                {
                    return Err(
                        "ssh_rate_exempt_sources: a /0 exemption disables the meter for everyone; use ssh_rate=0"
                            .into(),
                    );
                }
                exempt_sources = sources.len();
            }
            "web_sources" => web_sources = parse_sources(key, value)?,
            "ssh_rate" => {
                ssh_rate = value
                    .trim()
                    .parse()
                    .map_err(|_| "ssh_rate: invalid rate".to_string())?;
                if ssh_rate > 600 {
                    return Err("ssh_rate must be in 0..=600".into());
                }
            }
            "web_rate" => {
                let rate: u32 = value
                    .trim()
                    .parse()
                    .map_err(|_| "web_rate: invalid rate".to_string())?;
                if rate > 600 {
                    return Err("web_rate must be in 0..=600".into());
                }
            }
            other => return Err(format!("line {}: unknown key {other}", index + 1)),
        }
    }
    if !allow_tcp.contains(&22) && !allow_no_ssh {
        return Err(
            "allow_tcp has no port 22 and allow_no_ssh is not yes; this locks out SSH".into(),
        );
    }
    if ssh_sources > 0 && !allow_tcp.contains(&22) {
        return Err("ssh_sources is set but allow_tcp has no port 22".into());
    }
    if exempt_sources > 0 && (!allow_tcp.contains(&22) || ssh_rate == 0) {
        return Err("ssh_rate_exempt_sources needs port 22 open and ssh_rate above 0".into());
    }
    if allow_tcp.contains(&9091) && web_sources.is_empty() {
        return Err(
            "allow_tcp opens web port 9091 but web_sources is empty; the plain-HTTP dashboard must be LAN-only"
                .into(),
        );
    }
    if !web_sources.is_empty() && !allow_tcp.contains(&9091) {
        return Err("web_sources is set but allow_tcp has no port 9091".into());
    }
    if web_sources.iter().any(|s| !is_lan_cidr(s)) {
        return Err("web_sources must be LAN ranges only, never the public internet".into());
    }
    Ok(allow_tcp)
}

fn guard_config_check(root: &Path) -> (Level, String) {
    match read_capped(root, "etc/oxidation/guard.conf", SMALL_CAP) {
        Capped::Missing => (
            Level::Warn,
            "no /etc/oxidation/guard.conf: the guard applies its default policy (SSH only). Next step: restore guard.conf from the image if you meant to customise ports".into(),
        ),
        Capped::TooBig => (
            Level::Fail,
            "/etc/oxidation/guard.conf is implausibly large; the guard will refuse it and boot fails closed. Next step: restore the shipped guard.conf".into(),
        ),
        Capped::Err(e) => (
            Level::Unknown,
            format!(
                "could not read /etc/oxidation/guard.conf: {e}. Manual check: `oxidation-guard check`"
            ),
        ),
        Capped::Text(text) => match validate_guard_config(&text) {
            Ok(ports) => (
                Level::Pass,
                format!(
                    "guard config valid: default-deny, allowed TCP port(s) {}",
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
            Err(e) => (
                Level::Fail,
                format!(
                    "guard config /etc/oxidation/guard.conf is invalid ({e}); at boot the guard fails closed and network services are withheld. Next step: fix that line, verify with `oxidation-guard check`, then reboot"
                ),
            ),
        },
    }
}

fn guard_live_check(ready: Option<&Ready>, status: Option<&(bool, String)>) -> (Level, String) {
    match status {
        Some((true, text)) => {
            let first = text.lines().next().unwrap_or("guard table loaded");
            (
                Level::Pass,
                format!("firewall guard live in the kernel: {first}"),
            )
        }
        Some((false, text)) => (
            Level::Fail,
            format!(
                "firewall guard table is NOT loaded ({}): inbound traffic is not default-deny. Next step: `oxidation-guard status`, check /etc/oxidation/guard.conf with `oxidation-guard check`, then reboot",
                text.lines().next().unwrap_or("status failed")
            ),
        ),
        None => match ready.and_then(|r| r.fields.get("guard")).map(String::as_str) {
            Some("on") => (
                Level::Warn,
                "guard was on at boot (ready marker) but doctor could not read the live ruleset. Manual check: `oxidation-guard status`".into(),
            ),
            Some("off") => (
                Level::Warn,
                "guard is OFF (ready marker guard=off, rescue setting): inbound traffic is not default-deny. Next step: remove ox.guard=off / set guard=on in /etc/oxidation/pure.conf, then reboot".into(),
            ),
            _ => (
                Level::Unknown,
                "guard state unknown (no live readback, no ready marker). Manual check: `oxidation-guard status`".into(),
            ),
        },
    }
}

// ---------------------------------------------------------- network

/// Valid nameserver IPs and count of malformed nameserver lines.
pub(crate) fn parse_resolv(text: &str) -> (Vec<IpAddr>, usize) {
    let mut servers = Vec::new();
    let mut invalid = 0;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        match fields.next().and_then(|v| v.parse::<IpAddr>().ok()) {
            Some(ip) => servers.push(ip),
            None => invalid += 1,
        }
    }
    (servers, invalid)
}

/// IPv4 default route as (interface, gateway) from
/// /proc/net/route; gateway is little-endian hex there.
pub(crate) fn parse_default_route_v4(text: &str) -> Option<(String, IpAddr)> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[1] == "00000000" {
            let raw = u32::from_str_radix(fields[2], 16).ok()?;
            return Some((
                fields[0].to_owned(),
                IpAddr::V4(std::net::Ipv4Addr::from(raw.to_be())),
            ));
        }
    }
    None
}

/// True when /proc/net/ipv6_route has a ::/0 entry.
pub(crate) fn has_default_route_v6(text: &str) -> bool {
    text.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 2 && fields[0].chars().all(|c| c == '0') && fields[1] == "00"
    })
}

fn network_address_check(root: &Path) -> (Level, String) {
    let up: Vec<String> = std::fs::read_dir(root.join("sys/class/net"))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == "lo" {
                        return None;
                    }
                    match read_capped(root, &format!("sys/class/net/{name}/operstate"), 256) {
                        Capped::Text(state) if state.trim() == "up" => Some(name),
                        _ => None,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    match read_capped(root, "run/oxidation/address", 1024) {
        Capped::Text(text) => {
            let addr = text.trim();
            let ip_part = addr.split('/').next().unwrap_or_default();
            if ip_part.parse::<IpAddr>().is_ok() {
                (
                    Level::Pass,
                    format!(
                        "primary address {addr}{}",
                        if up.is_empty() {
                            String::new()
                        } else {
                            format!(" (interface up: {})", up.join(", "))
                        }
                    ),
                )
            } else {
                (
                    Level::Warn,
                    "recorded primary address in /run/oxidation/address is not a valid IP. Next step: `ip` and check DHCP/static config".into(),
                )
            }
        }
        _ if up.is_empty() => (
            Level::Warn,
            "no network interface is up and no primary address is recorded: this host is unreachable. Next step: check cable/VM adapter, then `ip`".into(),
        ),
        _ => (
            Level::Warn,
            format!(
                "interface(s) up ({}) but no primary address recorded in /run/oxidation/address: DHCP may not have completed. Next step: `ip`, then check DHCP/static config in /etc/oxidation/pure.conf",
                up.join(", ")
            ),
        ),
    }
}

// ---------------------------------------------------------- assembly

/// Pure replacements for the systemctl-backed checks plus the
/// extra Pure-only checks. `guard_status` is the caller's
/// `oxidation-guard status` probe result, if it could run.
pub(crate) struct PureChecks {
    pub failed_units: (Level, String),
    pub sshd: (Level, String),
    pub firewalld: (Level, String),
    pub extra: Vec<Check>,
}

pub(crate) fn pure_checks(root: &Path, guard_status: Option<&(bool, String)>) -> PureChecks {
    let ready_text = read_capped(root, "run/oxidation/ready", SMALL_CAP);
    let (ready, ready_present) = match &ready_text {
        Capped::Text(text) => (parse_ready(text), true),
        Capped::Missing => (None, false),
        _ => (None, true),
    };
    let ssh_config = match read_capped(root, "var/lib/oxidation/ssh/config", SMALL_CAP) {
        Capped::Text(text) => parse_ssh_config(&text),
        _ => BTreeMap::new(),
    };
    let mut extra = Vec::new();
    let mut push = |name: &'static str, (level, detail): (Level, String)| {
        extra.push(Check {
            name,
            level,
            detail,
        });
    };
    push("pure-ready", ready_check(ready.as_ref(), ready_present));
    push("ssh-host-key", host_key_check(root, &ssh_config));
    push(
        "ssh-authorized-keys",
        authorized_keys_check(root, &ssh_config),
    );
    push("guard-config", guard_config_check(root));
    push("network-address", network_address_check(root));
    PureChecks {
        failed_units: services_check(root, ready.as_ref()),
        sshd: sshd_check(root, ready.as_ref()),
        firewalld: guard_live_check(ready.as_ref(), guard_status),
        extra,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oxctl-doctor-pure-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
    }

    const KEY_BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrnotarealkeymaterial0123456789abcd";

    fn healthy_pure(root: &Path) {
        write(
            root,
            "run/oxidation/ready",
            "ready pid=1 services=agent,web,ssh var=persistent guard=on slot=a root=persistent selinux=enforcing\n",
        );
        write(root, "run/oxidation/address", "192.168.1.50\n");
        write(
            root,
            "etc/oxidation/pure.conf",
            "service=agent:/bin/oxidation-agent\nservice=web:/bin/oxidation-web --bind 127.0.0.1:9091\nservice=ssh:/bin/oxidation-ssh-beta serve --privsep --listen 0.0.0.0:22\n",
        );
        write(root, "etc/oxidation/guard.conf", "allow_tcp=22\nicmp=on\n");
        write(
            root,
            "var/lib/oxidation/ssh/config",
            "profile=pure\nadmin_user=oxidation\nhost_key=/var/lib/oxidation/ssh/host_key\nauthorized_keys=/var/home/oxidation/.ssh/authorized_keys\n",
        );
        write(
            root,
            "var/lib/oxidation/ssh/host_key",
            "fixture-not-a-key\n",
        );
        std::fs::set_permissions(
            root.join("var/lib/oxidation/ssh/host_key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        write(
            root,
            "var/home/oxidation/.ssh/authorized_keys",
            &format!("ssh-ed25519 {KEY_BLOB} laptop\n"),
        );
        std::fs::set_permissions(
            root.join("var/home/oxidation/.ssh/authorized_keys"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        write(
            root,
            "proc/net/tcp",
            "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n   1: 0100007F:238B 00000000:0000 0A\n",
        );
        write(
            root,
            "proc/net/route",
            "Iface Destination Gateway Flags\neth0 00000000 0101A8C0 0003\n",
        );
        write(root, "sys/class/net/eth0/operstate", "up\n");
        for (pid, comm) in [
            (10, "oxidation-agent"),
            (11, "oxidation-web"),
            (12, "oxidation-ssh-b"),
        ] {
            write(root, &format!("proc/{pid}/comm"), &format!("{comm}\n"));
            write(
                root,
                &format!("proc/{pid}/stat"),
                &format!("{pid} ({comm}) S 1 0 0\n"),
            );
        }
    }

    #[test]
    fn healthy_pure_fixture_passes_native_checks() {
        let root = fixture("healthy");
        healthy_pure(&root);
        assert!(is_pure(&root));
        let status = (
            true,
            "table inet oxidation_guard loaded (nfnetlink): chains [input], 0 sets, 9 rules\n"
                .into(),
        );
        let checks = pure_checks(&root, Some(&status));
        assert_eq!(
            checks.failed_units.0,
            Level::Pass,
            "{}",
            checks.failed_units.1
        );
        assert_eq!(checks.sshd.0, Level::Pass, "{}", checks.sshd.1);
        assert_eq!(checks.firewalld.0, Level::Pass, "{}", checks.firewalld.1);
        for check in &checks.extra {
            assert_eq!(check.level, Level::Pass, "{}: {}", check.name, check.detail);
            assert!(!check.detail.contains(KEY_BLOB), "key material leaked");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn broken_pure_fixture_fails_with_next_steps() {
        let root = fixture("broken");
        healthy_pure(&root);
        // ssh service process gone, nothing on :22, host key
        // world-readable, no authorized keys, bad guard config.
        std::fs::remove_dir_all(root.join("proc/12")).unwrap();
        write(
            &root,
            "proc/net/tcp",
            "  sl  local_address rem_address   st\n   0: 0100007F:238B 00000000:0000 0A\n",
        );
        std::fs::set_permissions(
            root.join("var/lib/oxidation/ssh/host_key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        write(&root, "var/home/oxidation/.ssh/authorized_keys", "# none\n");
        write(&root, "etc/oxidation/guard.conf", "allow_tcp=9091\n");
        let status = (
            false,
            "table inet oxidation_guard is not loaded (apply it first)".into(),
        );
        let checks = pure_checks(&root, Some(&status));
        assert_eq!(checks.failed_units.0, Level::Fail);
        assert!(
            checks.failed_units.1.contains("ssh"),
            "{}",
            checks.failed_units.1
        );
        assert_eq!(checks.sshd.0, Level::Fail);
        assert!(checks.sshd.1.contains("port 22"));
        assert_eq!(checks.firewalld.0, Level::Fail);
        let by_name = |name: &str| checks.extra.iter().find(|c| c.name == name).unwrap();
        assert_eq!(by_name("ssh-host-key").level, Level::Fail);
        assert!(by_name("ssh-host-key").detail.contains("chmod 600"));
        assert_eq!(by_name("ssh-authorized-keys").level, Level::Fail);
        assert_eq!(by_name("guard-config").level, Level::Fail);
        assert!(by_name("guard-config")
            .detail
            .contains("oxidation-guard check"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn not_ready_and_missing_marker_are_honest() {
        let root = fixture("notready");
        write(
            &root,
            "run/oxidation/ready",
            "not-ready pid=1 services= var=failed guard=on slot=- root=initramfs selinux=permissive\n",
        );
        let checks = pure_checks(&root, None);
        let ready = checks
            .extra
            .iter()
            .find(|c| c.name == "pure-ready")
            .unwrap();
        assert_eq!(ready.level, Level::Fail);
        assert!(ready.detail.contains("console is the rescue"));
        assert_eq!(checks.failed_units.0, Level::Fail);
        // No live guard readback and guard=on at boot: WARN, not PASS.
        assert_eq!(checks.firewalld.0, Level::Warn);
        assert!(checks.firewalld.1.contains("oxidation-guard status"));
        let _ = std::fs::remove_dir_all(&root);

        let root = fixture("nomarker");
        write(&root, "etc/oxidation/pure.conf", "guard=on\n");
        let checks = pure_checks(&root, None);
        let ready = checks
            .extra
            .iter()
            .find(|c| c.name == "pure-ready")
            .unwrap();
        assert_eq!(ready.level, Level::Unknown);
        assert!(ready.detail.contains("cat /run/oxidation/ready"));
        assert_eq!(checks.firewalld.0, Level::Unknown);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parsers_route_dns_listeners_keys() {
        let (servers, invalid) = parse_resolv(
            "nameserver 192.168.1.1\nnameserver not-an-ip\nsearch lan\nnameserver 2606:4700:4700::1111\n",
        );
        assert_eq!(servers.len(), 2);
        assert_eq!(invalid, 1);
        let (iface, gateway) = parse_default_route_v4(
            "Iface Destination Gateway\neth0 0001A8C0 00000000\neth0 00000000 0101A8C0\n",
        )
        .unwrap();
        assert_eq!(iface, "eth0");
        assert_eq!(gateway.to_string(), "192.168.1.1");
        assert!(has_default_route_v6(
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00\n"
        ));
        assert!(!has_default_route_v6(
            "00000000000000000000000000000000 40 00000000000000000000000000000000 00\n"
        ));
        assert_eq!(
            count_listeners(
                "h\n 0: 00000000:0016 00000000:0000 0A\n 1: 00000000:0016 0101A8C0:C350 01\n",
                22
            ),
            1
        );
        let (valid, invalid) = count_authorized_keys(&format!(
            "ssh-ed25519 {KEY_BLOB} a\nssh-rsa AAAA b\n# comment\n\n"
        ));
        assert_eq!((valid, invalid), (1, 1));
    }

    #[test]
    fn guard_config_validation_mirrors_guard_rules() {
        assert_eq!(validate_guard_config("allow_tcp=22\n").unwrap(), vec![22]);
        assert!(validate_guard_config("allow_tcp=22,22\n").is_err());
        assert!(validate_guard_config("allow_tcp=8000-8010\n").is_err());
        assert!(validate_guard_config("bogus=1\n").is_err());
        assert!(validate_guard_config("allow_tcp=22\nallow_tcp=22\n").is_err());
        assert!(
            validate_guard_config("allow_tcp=443\n").is_err(),
            "ssh lockout"
        );
        assert!(validate_guard_config("allow_tcp=443\nallow_no_ssh=yes\n").is_ok());
        assert!(
            validate_guard_config("allow_tcp=22,9091\n").is_err(),
            "web exposed"
        );
        assert!(validate_guard_config("allow_tcp=22,9091\nweb_sources=192.168.1.0/24\n").is_ok());
        assert!(validate_guard_config("allow_tcp=22,9091\nweb_sources=8.8.8.0/24\n").is_err());
        assert!(validate_guard_config("ssh_rate=601\n").is_err());
        assert!(validate_guard_config("ssh_sources=999.0.0.0/8\n").is_err());
    }

    #[test]
    fn ready_and_service_parsers() {
        let ready = parse_ready(
            "ready pid=1 services=agent,ssh var=persistent guard=off slot=b root=persistent selinux=permissive\n",
        )
        .unwrap();
        assert!(ready.ready);
        assert_eq!(ready.services, vec!["agent", "ssh"]);
        assert_eq!(ready.fields["guard"], "off");
        assert!(parse_ready("garbage\n").is_none());
        let executables = parse_service_executables(
            "service=ssh:/bin/oxidation-ssh-beta serve\nservice=web[env_file=/var/x.env]:/bin/oxidation-web\nservice=agent@1000:1000:/bin/oxidation-agent\n",
        );
        assert_eq!(executables.len(), 3);
        assert_eq!(executables[0].1, "oxidation-ssh-beta");
        // Truncated comm (15 bytes) still matches a long exe name.
        let procs = vec![(5, 1, "oxidation-ssh-b".into(), String::new())];
        assert!(missing_services(&["ssh".into()], &executables, &procs).is_empty());
    }
}
