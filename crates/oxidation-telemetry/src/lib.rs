//! Opt-in only telemetry for Oxidation OS. Disabled by default.
//!
//! Design invariants (see `docs/telemetry.md`):
//! - No config file, or `enabled=false`, means nothing is collected or sent.
//!   The client and a weekly timer ship in the image, but the timer is a
//!   no-op unless the operator opted in (installer ask, default no, or
//!   `opt-in --endpoint`); only then is an endpoint recorded in config.
//! - The payload schema is a strict allowlist (schema v2): schema, anonymous
//!   rotating install id, OS version, codename, arch, update channel, update
//!   success, boot success, coarse failure-reason enum, coarse hardware
//!   class. Schema v1 payloads are still accepted on ingest (exact v1 field
//!   set) so older opt-in clients keep working; clients now emit v2.
//!   No hostname, IP address, username, machine-id, serial, or timestamp.
//! - Preview and dry-run never touch the network and never create state.
//! - The server side validates the same allowlist, rate-limits per install
//!   id plus globally (never by retained IP), and purges by retention.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod tls;

#[cfg(test)]
mod tests;

pub const SCHEMA: u32 = 2;
/// Previous schema, still accepted by the receiver (exact v1 field set).
pub const SCHEMA_V1: u32 = 1;
pub const DEFAULT_CODENAME: &str = "azure";
pub const DEFAULT_UPDATE_CHANNEL: &str = "beta";
pub const MAX_PAYLOAD_BYTES: usize = 1024;
pub const DEFAULT_ROTATION_DAYS: u64 = 30;
pub const DEFAULT_RETENTION_DAYS: u64 = 90;
pub const DEFAULT_CONFIG_PATH: &str = "/etc/oxidation/telemetry.conf";
/// Endpoint the installer records when (and only when) the operator
/// answers yes to the install-time telemetry ask. It is never used
/// without that opt-in: no config, no send, whatever this constant says.
pub const OPT_IN_ENDPOINT: &str = "https://telemetry.oxidation.me";
pub const DEFAULT_STATE_PATH: &str = "/var/lib/oxidation/telemetry.state";
/// Placeholder shown by `preview` before opt-in, so preview creates no state.
pub const PREVIEW_INSTALL_ID: &str = "00000000000000000000000000000000";

pub const ALLOWED_FIELDS: [&str; 10] = [
    "schema",
    "install_id",
    "os_version",
    "codename",
    "arch",
    "update_channel",
    "update_success",
    "boot_success",
    "failure_reason",
    "hardware_class",
];
pub const ALLOWED_FIELDS_V1: [&str; 6] = [
    "schema",
    "install_id",
    "os_version",
    "arch",
    "update_success",
    "hardware_class",
];
pub const ALLOWED_UPDATE_CHANNEL: [&str; 4] = ["beta", "stable", "lts", "rolling"];
/// Coarse enum only: never free text, logs, or stack traces.
pub const ALLOWED_FAILURE_REASON: [&str; 11] = [
    "none",
    "bootloader",
    "kernel-panic",
    "init-failed",
    "disk-full",
    "network",
    "update-rollback",
    "secure-boot",
    "installer",
    "driver",
    "unknown",
];
pub const ALLOWED_ARCH: [&str; 6] = ["x86_64", "aarch64", "arm", "riscv64", "ppc64le", "s390x"];
pub const ALLOWED_HARDWARE_CLASS: [&str; 10] = [
    "unknown",
    "vm-small",
    "vm-medium",
    "vm-large",
    "bare-small",
    "bare-medium",
    "bare-large",
    "sbc",
    "laptop",
    "server",
];

#[derive(Debug)]
pub enum Error {
    Disabled,
    PolicyLocked,
    Invalid(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "telemetry is disabled (opt-in required)"),
            Self::PolicyLocked => write!(f, "telemetry is locked off by policy"),
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;
fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(m.into()))
}

// ---------------------------------------------------------------- config

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    /// No default endpoint: `None` until an operator explicitly opts in.
    pub endpoint: Option<String>,
    /// Enterprise/homelab policy: when true, opt-in is refused entirely.
    pub policy_locked_off: bool,
    pub rotation_days: u64,
    /// Optional SPKI pins for the https endpoint (empty = system roots +
    /// hostname verification only).
    pub tls_pins: tls::PinSet,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            policy_locked_off: false,
            rotation_days: DEFAULT_ROTATION_DAYS,
            tls_pins: tls::PinSet::default(),
        }
    }
}

impl Config {
    /// Missing file is the normal, disabled state — not an error.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut cfg = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return invalid(format!("config line {}: expected key=value", n + 1));
            };
            let (key, value) = (key.trim(), value.trim());
            // A later duplicate must not silently override (e.g. unlock) an earlier line.
            if seen.contains(&key) {
                return invalid(format!("duplicate config key {key:?}"));
            }
            seen.push(key);
            match key {
                "enabled" => cfg.enabled = parse_bool(key, value)?,
                "endpoint" => {
                    cfg.endpoint = if value.is_empty() {
                        None
                    } else {
                        Some(validate_endpoint(value)?.to_owned())
                    }
                }
                "policy" => {
                    cfg.policy_locked_off = match value {
                        "opt-in" => false,
                        "disabled" => true,
                        _ => return invalid("policy must be opt-in or disabled"),
                    }
                }
                "rotation_days" => {
                    cfg.rotation_days = value
                        .parse::<u64>()
                        .ok()
                        .filter(|d| (1..=365).contains(d))
                        .ok_or_else(|| Error::Invalid("rotation_days must be 1..=365".into()))?
                }
                "tls_pins" => cfg.tls_pins = tls::PinSet::parse_config_value(value)?,
                // Strict: unknown keys fail closed rather than being ignored.
                other => return invalid(format!("unknown config key {other:?}")),
            }
        }
        if cfg.policy_locked_off {
            cfg.enabled = false;
        }
        if cfg.enabled && cfg.endpoint.is_none() {
            return invalid("enabled=true requires an explicit endpoint");
        }
        Ok(cfg)
    }

    /// Best-effort read of the policy lock from a config that failed to parse,
    /// so resetting a broken file can never drop `policy=disabled`.
    pub fn salvage_policy_lock(text: &str) -> bool {
        text.lines()
            .filter_map(|l| l.trim().split_once('='))
            .any(|(k, v)| k.trim() == "policy" && v.trim() == "disabled")
    }

    pub fn to_text(&self) -> String {
        format!(
            "# Oxidation telemetry. Disabled unless enabled=true after explicit opt-in.\n\
             enabled={}\nendpoint={}\npolicy={}\nrotation_days={}\ntls_pins={}\n",
            self.enabled,
            self.endpoint.as_deref().unwrap_or(""),
            if self.policy_locked_off {
                "disabled"
            } else {
                "opt-in"
            },
            self.rotation_days,
            self.tls_pins.to_config_value()
        )
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, self.to_text().as_bytes())
    }

    /// Explicit opt-in. This is the only path that sets `enabled=true`.
    pub fn opt_in(&mut self, endpoint: &str) -> Result<()> {
        if self.policy_locked_off {
            return Err(Error::PolicyLocked);
        }
        self.endpoint = Some(validate_endpoint(endpoint)?.to_owned());
        self.enabled = true;
        Ok(())
    }

    pub fn opt_out(&mut self) {
        self.enabled = false;
        self.endpoint = None;
        // Pins are tied to the endpoint they were configured for.
        self.tls_pins = tls::PinSet::default();
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => invalid(format!("{key} must be true or false")),
    }
}

/// HTTPS anywhere; plain HTTP only to loopback (local receiver testing).
/// HTTPS endpoints must satisfy the strict `tls::TlsEndpoint` grammar, so
/// config/opt-in can never hold an endpoint the TLS transport would refuse.
/// HTTPS sends require the optional `rustls` feature.
pub fn validate_endpoint(endpoint: &str) -> Result<&str> {
    if endpoint.len() > 512
        || endpoint
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '\\'))
    {
        return invalid("endpoint is malformed");
    }
    if endpoint.starts_with("https://") {
        tls::TlsEndpoint::parse(endpoint)?;
        return Ok(endpoint);
    }
    if let Some(rest) = endpoint.strip_prefix("http://") {
        if rest.contains(['?', '#']) {
            return invalid("endpoint must not contain query or fragment");
        }
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.strip_prefix("[::1]") {
            Some("") => ("[::1]", None),
            Some(tail) => ("[::1]", Some(tail.strip_prefix(':').unwrap_or("x"))),
            None => match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            },
        };
        // An empty/garbled port ("localhost:", ":abc", ":0", ":99999") is rejected.
        let port_ok = port.is_none_or(|p| {
            !p.starts_with('0')
                && p.len() <= 5
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok()
        });
        if matches!(host, "127.0.0.1" | "localhost" | "[::1]") && port_ok {
            return Ok(endpoint);
        }
        return invalid("plain http endpoint is only allowed on loopback (valid port)");
    }
    invalid("endpoint must start with https:// (http:// loopback only)")
}

/// Atomic 0600 write. The temp name is unique per process and call, so
/// concurrent writers can never rename each other's half-written file, and
/// `create_new` never follows a planted file or symlink.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = private_tmp_path(path, SEQ.fetch_add(1, Ordering::Relaxed));
    write_private_via_tmp(path, &tmp, bytes)
}

/// The exact temporary name `write_private` opens for a given sequence.
/// Split out so tests can plant a symlink at the real name (finding: a
/// test planting some other name proves nothing about `create_new`).
fn private_tmp_path(path: &Path, seq: u64) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".tmp.{}.{}", std::process::id(), seq));
    path.with_file_name(name)
}

fn write_private_via_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // If create_new fails (planted file/symlink), nothing was created by
    // us, so nothing is removed: the planted entry is left exactly as found.
    let mut f = opts.open(tmp)?;
    let result = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(tmp);
        return Err(Error::Io(e));
    }
    Ok(())
}

// ---------------------------------------------------------------- state / id

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub install_id: String,
    /// Local only; never sent. Day granularity is enough for rotation.
    pub created_day: u64,
    /// Rotated-away ids with their rotation day, kept locally (never
    /// sent as telemetry) only so opt-out/delete can erase records
    /// filed under earlier ids too, not just the current one. Entries
    /// are pruned once the server retention window has passed, after
    /// which those records are gone anyway.
    pub previous_ids: Vec<(String, u64)>,
}

impl State {
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut id = None;
        let mut day = None;
        let mut previous_ids: Vec<(String, u64)> = Vec::new();
        for line in text.lines() {
            if let Some((k, v)) = line.trim().split_once('=') {
                match k.trim() {
                    "install_id" => id = Some(v.trim().to_owned()),
                    "created_day" => day = v.trim().parse::<u64>().ok(),
                    // Older state files have no previous_ids line; that
                    // simply means no rotated ids are known locally.
                    "previous_ids" => {
                        for entry in v.trim().split(',').filter(|e| !e.is_empty()) {
                            let Some((pid, pday)) = entry.split_once(':') else {
                                return invalid("corrupt telemetry state");
                            };
                            let Ok(pday) = pday.parse::<u64>() else {
                                return invalid("corrupt telemetry state");
                            };
                            if !valid_install_id(pid) || previous_ids.len() >= 16 {
                                return invalid("corrupt telemetry state");
                            }
                            if !previous_ids.iter().any(|(existing, _)| existing == pid) {
                                previous_ids.push((pid.to_owned(), pday));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        match (id, day) {
            (Some(install_id), Some(created_day)) if valid_install_id(&install_id) => {
                previous_ids.retain(|(pid, _)| pid != &install_id);
                Ok(Some(Self {
                    install_id,
                    created_day,
                    previous_ids,
                }))
            }
            _ => invalid("corrupt telemetry state"),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let previous: Vec<String> = self
            .previous_ids
            .iter()
            .map(|(id, day)| format!("{id}:{day}"))
            .collect();
        write_private(
            path,
            format!(
                "install_id={}\ncreated_day={}\nprevious_ids={}\n",
                self.install_id,
                self.created_day,
                previous.join(",")
            )
            .as_bytes(),
        )
    }

    /// Current id first, then rotated-away ids still inside the server
    /// retention window. This is the deletion set for opt-out/delete.
    pub fn all_ids(&self, today: u64) -> Vec<String> {
        let mut ids = vec![self.install_id.clone()];
        for (id, rotated_day) in &self.previous_ids {
            if *rotated_day <= today
                && today - rotated_day < DEFAULT_RETENTION_DAYS
                && !ids.contains(id)
            {
                ids.push(id.clone());
            }
        }
        ids
    }

    pub fn rotation_due(&self, today: u64, rotation_days: u64) -> bool {
        // A future-dated state (clock rolled back or tampered) rotates now
        // rather than pinning one id indefinitely.
        self.created_day > today || today - self.created_day >= rotation_days
    }
}

pub fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

/// `unknown` or a version-shaped token starting with a digit, so a
/// hostname-like word cannot ride in the one free-form field.
pub fn valid_os_version(v: &str) -> bool {
    v == "unknown"
        || (v.len() <= 32
            && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
}

pub fn valid_install_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Random 128-bit id from the OS RNG. Not derived from any machine property,
/// so successive ids are unlinkable.
pub fn new_install_id() -> Result<String> {
    let mut buf = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Return current state, creating/rotating only when enabled. When disabled
/// this creates nothing and returns `None`.
pub fn ensure_state(cfg: &Config, path: &Path, day: u64) -> Result<Option<State>> {
    if !cfg.enabled || cfg.policy_locked_off {
        return Ok(None);
    }
    let previous = match State::load(path)? {
        Some(state) if !state.rotation_due(day, cfg.rotation_days) => {
            return Ok(Some(state));
        }
        Some(state) => state,
        None => {
            let state = State {
                install_id: new_install_id()?,
                created_day: day,
                previous_ids: Vec::new(),
            };
            state.save(path)?;
            return Ok(Some(state));
        }
    };
    let state = rotated_state(previous, day)?;
    state.save(path)?;
    Ok(Some(state))
}

/// New current id, with the outgoing id kept in local history so a
/// later opt-out can still delete its records. History entries older
/// than the server retention window are pruned: their records have
/// already expired server-side.
fn rotated_state(previous: State, day: u64) -> Result<State> {
    let mut previous_ids: Vec<(String, u64)> = previous
        .previous_ids
        .into_iter()
        .filter(|(_, rotated_day)| {
            *rotated_day <= day && day - rotated_day < DEFAULT_RETENTION_DAYS
        })
        .collect();
    previous_ids.push((previous.install_id, day));
    // Cap evicts the oldest entries, never the just-rotated-away id
    // appended above: it is the one most likely to still have live
    // server records for a later opt-out/delete to erase.
    let excess = previous_ids.len().saturating_sub(16);
    previous_ids.drain(..excess);
    Ok(State {
        install_id: new_install_id()?,
        created_day: day,
        previous_ids,
    })
}

/// Explicit rotation (`rotate` command): same history preservation as
/// the scheduled rotation in `ensure_state`, never a bare state clear.
pub fn rotate_state(cfg: &Config, path: &Path, day: u64) -> Result<Option<State>> {
    if !cfg.enabled || cfg.policy_locked_off {
        return Ok(None);
    }
    let state = match State::load(path)? {
        Some(previous) => rotated_state(previous, day)?,
        None => State {
            install_id: new_install_id()?,
            created_day: day,
            previous_ids: Vec::new(),
        },
    };
    state.save(path)?;
    Ok(Some(state))
}

pub fn clear_state(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io(e)),
    }
}

/// Deletion-only retry record, kept when a remote deletion request fails
/// after local consent has already been revoked. It preserves exactly
/// what a retry needs (install id, endpoint, pins) and nothing that
/// grants send permission: `send_payload` never reads it, and the config
/// it came from is already disabled. Lives beside the state file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDelete {
    pub install_id: String,
    /// Further ids (rotated-away) whose deletion is also still owed.
    pub extra_ids: Vec<String>,
    pub endpoint: String,
    pub tls_pins: tls::PinSet,
}

pub fn pending_delete_path(state_path: &Path) -> PathBuf {
    let mut name = state_path.file_name().unwrap_or_default().to_os_string();
    name.push(".pending-delete");
    state_path.with_file_name(name)
}

impl PendingDelete {
    /// Every id whose deletion is owed, current first, de-duplicated.
    pub fn all_ids(&self) -> Vec<String> {
        let mut ids = vec![self.install_id.clone()];
        for id in &self.extra_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    pub fn save(&self, state_path: &Path) -> Result<()> {
        if !valid_install_id(&self.install_id)
            || self.extra_ids.iter().any(|id| !valid_install_id(id))
            || self.extra_ids.len() > 16
        {
            return invalid("install_id must be 32 lowercase hex chars");
        }
        validate_endpoint(&self.endpoint)?;
        write_private(
            &pending_delete_path(state_path),
            format!(
                "install_id={}\nextra_ids={}\nendpoint={}\ntls_pins={}\n",
                self.install_id,
                self.extra_ids.join(","),
                self.endpoint,
                self.tls_pins.to_config_value()
            )
            .as_bytes(),
        )
    }

    pub fn load(state_path: &Path) -> Result<Option<Self>> {
        let text = match fs::read_to_string(pending_delete_path(state_path)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        let (mut id, mut endpoint, mut pins, mut extra) = (None, None, None, None);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let Some((k, v)) = line.trim().split_once('=') else {
                return invalid("corrupt pending-delete record");
            };
            let slot = match k.trim() {
                "install_id" => &mut id,
                // Absent in records written before multi-id deletion.
                "extra_ids" => &mut extra,
                "endpoint" => &mut endpoint,
                "tls_pins" => &mut pins,
                _ => return invalid("corrupt pending-delete record"),
            };
            if slot.is_some() {
                return invalid("corrupt pending-delete record");
            }
            *slot = Some(v.trim().to_owned());
        }
        let extra_ids: Vec<String> = extra
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter(|e| !e.is_empty())
            .map(str::to_owned)
            .collect();
        match (id, endpoint) {
            (Some(install_id), Some(endpoint))
                if valid_install_id(&install_id)
                    && extra_ids.len() <= 16
                    && extra_ids.iter().all(|id| valid_install_id(id)) =>
            {
                validate_endpoint(&endpoint)?;
                Ok(Some(Self {
                    install_id,
                    extra_ids,
                    endpoint,
                    tls_pins: tls::PinSet::parse_config_value(pins.as_deref().unwrap_or(""))?,
                }))
            }
            _ => invalid("corrupt pending-delete record"),
        }
    }

    /// A disabled config carrying only what `send_delete` needs.
    pub fn delete_config(&self) -> Config {
        Config {
            enabled: false,
            endpoint: Some(self.endpoint.clone()),
            tls_pins: self.tls_pins.clone(),
            ..Config::default()
        }
    }
}

pub fn clear_pending_delete(state_path: &Path) -> Result<()> {
    clear_state(&pending_delete_path(state_path))
}

// ---------------------------------------------------------------- payload

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSuccess {
    Yes,
    No,
    Unknown,
}
impl UpdateSuccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "true",
            Self::No => "false",
            Self::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        Self::parse_field(s, "update_success")
    }
    pub fn parse_field(s: &str, field: &str) -> Result<Self> {
        match s {
            "true" | "yes" => Ok(Self::Yes),
            "false" | "no" => Ok(Self::No),
            "unknown" => Ok(Self::Unknown),
            _ => invalid(format!("{field} must be true, false, or unknown")),
        }
    }
}

/// Coarse bucket only — exact CPU/memory figures would fingerprint a host.
pub fn classify_hardware(is_vm: Option<bool>, cpus: u32, mem_gib: u32) -> &'static str {
    let size = if cpus <= 2 || mem_gib <= 4 {
        "small"
    } else if cpus <= 8 || mem_gib <= 16 {
        "medium"
    } else {
        "large"
    };
    match (is_vm, size) {
        (Some(true), "small") => "vm-small",
        (Some(true), "medium") => "vm-medium",
        (Some(true), _) => "vm-large",
        (Some(false), "small") => "bare-small",
        (Some(false), "medium") => "bare-medium",
        (Some(false), _) => "bare-large",
        (None, _) => "unknown",
    }
}

/// Boot outcome uses the same tri-state as update outcome.
pub type BootSuccess = UpdateSuccess;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    pub install_id: String,
    pub os_version: String,
    pub codename: String,
    pub arch: String,
    pub update_channel: String,
    pub update_success: UpdateSuccess,
    pub boot_success: BootSuccess,
    pub failure_reason: String,
    pub hardware_class: String,
}

/// Codename is a bounded release label, not free text: lowercase ASCII
/// letter, then lowercase letters/digits/hyphens, at most 32 chars.
pub fn valid_codename(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.ends_with('-')
}

impl Payload {
    /// v1-shaped constructor kept for existing callers; v2 fields take
    /// conservative defaults (azure/beta/unknown/none).
    pub fn new(
        install_id: &str,
        os_version: &str,
        arch: &str,
        update_success: UpdateSuccess,
        hardware_class: &str,
    ) -> Result<Self> {
        Self::new_v2(
            install_id,
            os_version,
            DEFAULT_CODENAME,
            arch,
            DEFAULT_UPDATE_CHANNEL,
            update_success,
            BootSuccess::Unknown,
            "none",
            hardware_class,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_v2(
        install_id: &str,
        os_version: &str,
        codename: &str,
        arch: &str,
        update_channel: &str,
        update_success: UpdateSuccess,
        boot_success: BootSuccess,
        failure_reason: &str,
        hardware_class: &str,
    ) -> Result<Self> {
        let p = Self {
            install_id: install_id.to_owned(),
            os_version: os_version.to_owned(),
            codename: codename.to_owned(),
            arch: arch.to_owned(),
            update_channel: update_channel.to_owned(),
            update_success,
            boot_success,
            failure_reason: failure_reason.to_owned(),
            hardware_class: hardware_class.to_owned(),
        };
        p.validate()?;
        Ok(p)
    }

    /// Override the v2 fields on a payload built with `new`.
    pub fn with_v2(
        mut self,
        codename: &str,
        update_channel: &str,
        boot_success: BootSuccess,
        failure_reason: &str,
    ) -> Result<Self> {
        self.codename = codename.to_owned();
        self.update_channel = update_channel.to_owned();
        self.boot_success = boot_success;
        self.failure_reason = failure_reason.to_owned();
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        if !valid_install_id(&self.install_id) {
            return invalid("install_id must be 32 lowercase hex chars");
        }
        if !valid_os_version(&self.os_version) {
            return invalid("os_version has an unexpected shape");
        }
        if !valid_codename(&self.codename) {
            return invalid("codename has an unexpected shape");
        }
        if !ALLOWED_ARCH.contains(&self.arch.as_str()) {
            return invalid("arch is not in the allowlist");
        }
        if !ALLOWED_UPDATE_CHANNEL.contains(&self.update_channel.as_str()) {
            return invalid("update_channel is not in the allowlist");
        }
        if !ALLOWED_FAILURE_REASON.contains(&self.failure_reason.as_str()) {
            return invalid("failure_reason is not in the allowlist");
        }
        if !ALLOWED_HARDWARE_CLASS.contains(&self.hardware_class.as_str()) {
            return invalid("hardware_class is not in the allowlist");
        }
        Ok(())
    }

    /// Exact bytes that would be sent (schema v2). All values are
    /// allowlist-validated, so no JSON escaping cases can occur.
    pub fn to_json(&self) -> String {
        let tri = |v: UpdateSuccess| match v {
            UpdateSuccess::Unknown => "\"unknown\"".to_owned(),
            other => other.as_str().to_owned(),
        };
        format!(
            "{{\"schema\":{SCHEMA},\"install_id\":\"{}\",\"os_version\":\"{}\",\
             \"codename\":\"{}\",\"arch\":\"{}\",\"update_channel\":\"{}\",\
             \"update_success\":{},\"boot_success\":{},\"failure_reason\":\"{}\",\
             \"hardware_class\":\"{}\"}}",
            self.install_id,
            self.os_version,
            self.codename,
            self.arch,
            self.update_channel,
            tri(self.update_success),
            tri(self.boot_success),
            self.failure_reason,
            self.hardware_class
        )
    }

    /// Strict server-side parse. Schema v1 requires exactly the v1 field
    /// set; schema v2 exactly the v2 set. No duplicates, no unknown fields
    /// (hostname/ip/user/free-text are rejected, not ignored), no mixing.
    pub fn from_json(text: &str) -> Result<Self> {
        if text.len() > MAX_PAYLOAD_BYTES {
            return invalid("payload too large");
        }
        let fields = parse_flat_json_object(text)?;
        let schema = match fields.get("schema") {
            Some(JsonValue::Number(n)) => *n,
            _ => return invalid("missing or invalid schema"),
        };
        let allowed: &[&str] = match schema {
            n if n == i64::from(SCHEMA_V1) => &ALLOWED_FIELDS_V1,
            n if n == i64::from(SCHEMA) => &ALLOWED_FIELDS,
            _ => return invalid("unsupported schema"),
        };
        for key in fields.keys() {
            if !allowed.contains(&key.as_str()) {
                return invalid(format!("field {key:?} is not in the allowlist"));
            }
        }
        if fields.len() != allowed.len() {
            return invalid("payload must contain exactly the allowlisted fields");
        }
        let get_str = |k: &str| -> Result<String> {
            match fields.get(k) {
                Some(JsonValue::Str(s)) => Ok(s.clone()),
                _ => invalid(format!("{k} must be a string")),
            }
        };
        let get_tri = |k: &str| -> Result<UpdateSuccess> {
            match fields.get(k) {
                Some(JsonValue::Bool(true)) => Ok(UpdateSuccess::Yes),
                Some(JsonValue::Bool(false)) => Ok(UpdateSuccess::No),
                Some(JsonValue::Str(s)) if s == "unknown" => Ok(UpdateSuccess::Unknown),
                _ => invalid(format!("{k} must be true, false, or \"unknown\"")),
            }
        };
        if schema == i64::from(SCHEMA_V1) {
            return Self::new(
                &get_str("install_id")?,
                &get_str("os_version")?,
                &get_str("arch")?,
                get_tri("update_success")?,
                &get_str("hardware_class")?,
            );
        }
        Self::new_v2(
            &get_str("install_id")?,
            &get_str("os_version")?,
            &get_str("codename")?,
            &get_str("arch")?,
            &get_str("update_channel")?,
            get_tri("update_success")?,
            get_tri("boot_success")?,
            &get_str("failure_reason")?,
            &get_str("hardware_class")?,
        )
    }
}

/// Deletion request: possession of the (rotating, anonymous) install id is
/// the credential. Separate strict schema from telemetry ingest.
pub fn delete_payload_json(install_id: &str) -> Result<String> {
    if !valid_install_id(install_id) {
        return invalid("install_id must be 32 lowercase hex chars");
    }
    Ok(format!(
        "{{\"schema\":{SCHEMA},\"action\":\"delete\",\"install_id\":\"{install_id}\"}}"
    ))
}

pub fn parse_delete_json(text: &str) -> Result<String> {
    if text.len() > MAX_PAYLOAD_BYTES {
        return invalid("payload too large");
    }
    let fields = parse_flat_json_object(text)?;
    if fields.len() != 3
        || !matches!(
            fields.get("schema"),
            Some(JsonValue::Number(n))
                if *n == i64::from(SCHEMA_V1) || *n == i64::from(SCHEMA)
        )
        || fields.get("action") != Some(&JsonValue::Str("delete".into()))
    {
        return invalid("not a valid delete request");
    }
    match fields.get("install_id") {
        Some(JsonValue::Str(id)) if valid_install_id(id) => Ok(id.clone()),
        _ => invalid("install_id must be 32 lowercase hex chars"),
    }
}

// Minimal flat-object JSON parser: string keys, string/bool/int values.
// Nested objects, arrays, floats, null, and escapes are all rejected —
// the allowlisted schema needs none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Str(String),
    Bool(bool),
    Number(i64),
}

fn parse_flat_json_object(text: &str) -> Result<HashMap<String, JsonValue>> {
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut out = HashMap::new();
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let expect = |i: &mut usize, c: u8| -> Result<()> {
        ws(i);
        if b.get(*i) == Some(&c) {
            *i += 1;
            Ok(())
        } else {
            invalid(format!("expected {:?} in JSON", c as char))
        }
    };
    let string = |i: &mut usize| -> Result<String> {
        expect(i, b'"')?;
        let start = *i;
        while *i < b.len() && b[*i] != b'"' {
            // No escapes/control chars: allowlisted values never need them.
            if b[*i] == b'\\' || b[*i] < 0x20 {
                return invalid("escapes/control chars are not allowed");
            }
            *i += 1;
        }
        if *i >= b.len() {
            return invalid("unterminated JSON string");
        }
        let s = text[start..*i].to_owned();
        *i += 1;
        Ok(s)
    };

    expect(&mut i, b'{')?;
    ws(&mut i);
    if b.get(i) == Some(&b'}') {
        i += 1;
        ws(&mut i);
        if i != b.len() {
            return invalid("trailing data after JSON object");
        }
        return Ok(out);
    }
    loop {
        let key = string(&mut i)?;
        expect(&mut i, b':')?;
        ws(&mut i);
        let value = match b.get(i) {
            Some(b'"') => JsonValue::Str(string(&mut i)?),
            Some(_) if text[i..].starts_with("true") => {
                i += 4;
                JsonValue::Bool(true)
            }
            Some(_) if text[i..].starts_with("false") => {
                i += 5;
                JsonValue::Bool(false)
            }
            Some(c) if c.is_ascii_digit() || *c == b'-' => {
                let start = i;
                if b[i] == b'-' {
                    i += 1;
                }
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                match text[start..i].parse::<i64>() {
                    Ok(n) => JsonValue::Number(n),
                    Err(_) => return invalid("bad JSON number"),
                }
            }
            _ => return invalid("unsupported JSON value"),
        };
        if out.insert(key.clone(), value).is_some() {
            return invalid(format!("duplicate field {key:?}"));
        }
        ws(&mut i);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => {
                i += 1;
                break;
            }
            _ => return invalid("expected , or } in JSON"),
        }
    }
    ws(&mut i);
    if i != b.len() {
        return invalid("trailing data after JSON object");
    }
    Ok(out)
}

// ---------------------------------------------------------------- sending

pub trait Transport {
    fn post(&self, endpoint: &str, path: &str, body: &str) -> Result<u16>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Sent(u16),
    DryRun,
}

/// The gate every send goes through. Disabled or dry-run returns without
/// ever calling the transport — tests prove this with a counting transport.
pub fn send_payload(
    cfg: &Config,
    payload: &Payload,
    dry_run: bool,
    transport: &dyn Transport,
) -> Result<SendOutcome> {
    payload.validate()?;
    if dry_run {
        return Ok(SendOutcome::DryRun);
    }
    if !cfg.enabled || cfg.policy_locked_off {
        return Err(Error::Disabled);
    }
    let endpoint = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| Error::Invalid("no endpoint configured".into()))?;
    let code = transport.post(endpoint, "/v1/telemetry", &payload.to_json())?;
    require_success(code)?;
    Ok(SendOutcome::Sent(code))
}

pub fn send_delete(
    cfg: &Config,
    install_id: &str,
    dry_run: bool,
    transport: &dyn Transport,
) -> Result<SendOutcome> {
    let body = delete_payload_json(install_id)?;
    if dry_run {
        return Ok(SendOutcome::DryRun);
    }
    // Deletion is allowed after opt-out using the last endpoint, but only
    // when the caller explicitly asks; it is never sent automatically.
    let endpoint = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| Error::Invalid("no endpoint configured for delete".into()))?;
    let code = transport.post(endpoint, "/v1/delete", &body)?;
    require_success(code)?;
    Ok(SendOutcome::Sent(code))
}

/// A non-2xx receiver response is a failure, never `Sent`: otherwise a
/// failed deletion would be reported as success and the client would
/// discard the install id that is the deletion credential.
fn require_success(code: u16) -> Result<()> {
    if (200..300).contains(&code) {
        Ok(())
    } else {
        invalid(format!("telemetry receiver returned HTTP {code:03}"))
    }
}

/// Split a validated loopback HTTP endpoint into (connect address, Host
/// authority, base path). The default port 80 is supplied when omitted
/// (TcpStream needs one), and the base path is preserved so
/// `http://127.0.0.1:8797/ingest` posts to `/ingest/v1/telemetry`,
/// matching the HTTPS transport.
fn http_endpoint_parts(endpoint: &str) -> Result<(String, String, String)> {
    validate_endpoint(endpoint)?;
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| Error::Invalid("HttpTransport requires an http:// endpoint".into()))?;
    let (authority, base) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let has_port = match authority.strip_prefix("[::1]") {
        Some(tail) => tail.starts_with(':'),
        None => authority.contains(':'),
    };
    let connect = if has_port {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Ok((connect, authority.to_owned(), base.to_owned()))
}

/// Strict status-line parse, same rules as the TLS transport.
fn parse_http_status(resp: &[u8]) -> Result<u16> {
    let line_end = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| Error::Invalid("malformed HTTP response status line".into()))?;
    let line = &resp[..line_end];
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "));
    let Some([a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', reason @ ..]) = status
    else {
        return invalid("malformed HTTP response status line");
    };
    if reason
        .iter()
        .any(|&byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        return invalid("malformed HTTP response status line");
    }
    let code = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
    require_success(code)?;
    Ok(code)
}

/// Plain HTTP transport for loopback endpoints. Use [`tls::TlsTransport`]
/// for HTTPS endpoints.
pub struct HttpTransport;
impl Transport for HttpTransport {
    fn post(&self, endpoint: &str, path: &str, body: &str) -> Result<u16> {
        let (connect, authority, base) = http_endpoint_parts(endpoint)?;
        // One absolute deadline across connect/write/read, so a
        // drip-feeding peer cannot stall the client indefinitely.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let remaining = |deadline: std::time::Instant| {
            deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .map(|d| d.min(Duration::from_secs(5)))
                .ok_or_else(|| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP telemetry exchange exceeded overall timeout",
                    ))
                })
        };
        // The API path is a crate constant; never let a stray caller
        // inject a different path or request headers.
        if !matches!(path, "/v1/telemetry" | "/v1/delete") {
            return Err(Error::Invalid("unknown telemetry API path".into()));
        }
        // Bounded connect across resolved addresses: a plain
        // TcpStream::connect can hang far past the exchange deadline.
        let mut stream = None;
        let mut last_err = None;
        for addr in connect.to_socket_addrs()?.take(4) {
            match TcpStream::connect_timeout(&addr, remaining(deadline)?) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = match stream {
            Some(s) => s,
            None => {
                return Err(Error::Io(last_err.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no resolved addresses")
                })))
            }
        };
        // No User-Agent / host-identifying headers beyond HTTP Host.
        let req = format!(
            "POST {base}{path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        stream.write_all(req.as_bytes())?;
        let mut resp = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            if resp.windows(4).any(|w| w == b"\r\n\r\n") || resp.len() >= 4096 {
                break;
            }
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => resp.extend_from_slice(&buf[..n]),
                // Linux reports an expired socket timeout as WouldBlock.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP telemetry exchange exceeded overall timeout",
                    )))
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        parse_http_status(&resp)
    }
}

// ---------------------------------------------------------------- server side

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub receipt_day: u64,
    pub payload: Payload,
}

/// A deleted install id, retained (hashed) for the retention window so a
/// send that was authorised before the deletion cannot recreate records
/// under the deleted id when it arrives afterwards. Only a hash of the
/// 128-bit random id is kept, never the id itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub deleted_day: u64,
    pub id_hash: String,
}

/// Deterministic 128-bit hash of an install id for tombstones. The id is
/// 128 bits of OS randomness, so a fast non-cryptographic hash still
/// leaves preimage search infeasible; this is not a password hash.
fn tombstone_key(install_id: &str) -> String {
    let mut out = String::with_capacity(32);
    for seed in [0xcbf29ce484222325u64, 0x84222325cbf29ce4u64] {
        let mut h = seed;
        for b in install_id.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x00000100000001b3);
        }
        // SplitMix64 finaliser for avalanche.
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58476d1ce4e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d049bb133111eb);
        h ^= h >> 31;
        out.push_str(&format!("{h:016x}"));
    }
    out
}

/// In-memory/file store logic for the example receiver. Records carry only
/// the receipt *day* (for retention), never a timestamp or source address.
#[derive(Debug, Default)]
pub struct Store {
    pub records: Vec<Record>,
    pub tombstones: Vec<Tombstone>,
    pub retention_days: u64,
}

impl Store {
    pub fn new(retention_days: u64) -> Self {
        Self {
            records: Vec::new(),
            tombstones: Vec::new(),
            retention_days,
        }
    }
    pub fn is_tombstoned(&self, install_id: &str, today: u64) -> bool {
        let key = tombstone_key(install_id);
        self.tombstones.iter().any(|t| {
            t.id_hash == key
                && t.deleted_day <= today
                && today - t.deleted_day < self.retention_days
        })
    }
    /// True when this exact payload is already stored for the day: a
    /// retransmission (timer retry, manual resend) is idempotent and
    /// must neither create a second record nor burn rate-limit budget.
    pub fn has_exact(&self, payload: &Payload, receipt_day: u64) -> bool {
        self.records
            .iter()
            .any(|r| r.receipt_day == receipt_day && &r.payload == payload)
    }
    /// One record per install id per receipt day: a changed payload
    /// from the same id on the same day replaces that day's record
    /// (latest boot/update outcome wins) instead of stacking duplicates
    /// that overcount installs in aggregates.
    fn upsert(&mut self, payload: Payload, receipt_day: u64) {
        if let Some(existing) = self
            .records
            .iter_mut()
            .find(|r| r.receipt_day == receipt_day && r.payload.install_id == payload.install_id)
        {
            existing.payload = payload;
        } else {
            self.records.push(Record {
                receipt_day,
                payload,
            });
        }
    }
    /// Returns false when the payload's id was deleted within the
    /// retention window: the record is dropped, never recreated.
    pub fn ingest(&mut self, payload: Payload, receipt_day: u64) -> bool {
        if self.is_tombstoned(&payload.install_id, receipt_day) {
            return false;
        }
        self.upsert(payload, receipt_day);
        self.purge(receipt_day);
        true
    }
    /// Drop records and tombstones older than the retention window.
    /// Returns total count removed (either kind changing means the
    /// on-disk store is stale and must be persisted).
    pub fn purge(&mut self, today: u64) -> usize {
        let before = self.records.len() + self.tombstones.len();
        let retention = self.retention_days;
        // Future-dated records (clock stepped back, or a tampered store) are
        // dropped too: retention is a privacy promise, so fail toward deleting.
        self.records
            .retain(|r| r.receipt_day <= today && today - r.receipt_day < retention);
        self.tombstones
            .retain(|t| t.deleted_day <= today && today - t.deleted_day < retention);
        before - self.records.len() - self.tombstones.len()
    }
    /// Delete an id's records and tombstone the id (even when it had no
    /// records yet, so an in-flight send arriving later is dropped).
    pub fn delete(&mut self, install_id: &str, today: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|r| r.payload.install_id != install_id);
        let key = tombstone_key(install_id);
        if let Some(t) = self.tombstones.iter_mut().find(|t| t.id_hash == key) {
            t.deleted_day = today;
        } else {
            self.tombstones.push(Tombstone {
                deleted_day: today,
                id_hash: key,
            });
        }
        before - self.records.len()
    }
    /// One JSON line per record: receipt_day + the allowlisted payload,
    /// plus `deleted <day> <id-hash>` tombstone lines.
    pub fn to_lines(&self) -> String {
        let mut out: String = self
            .records
            .iter()
            .map(|r| format!("{} {}\n", r.receipt_day, r.payload.to_json()))
            .collect();
        for t in &self.tombstones {
            out.push_str(&format!("deleted {} {}\n", t.deleted_day, t.id_hash));
        }
        out
    }
    pub fn from_lines(text: &str, retention_days: u64) -> Result<Self> {
        let mut store = Self::new(retention_days);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Some(rest) = line.strip_prefix("deleted ") {
                let (day, hash) = rest
                    .split_once(' ')
                    .ok_or_else(|| Error::Invalid("corrupt store tombstone".into()))?;
                let deleted_day = day
                    .parse::<u64>()
                    .map_err(|_| Error::Invalid("corrupt store tombstone day".into()))?;
                if !valid_install_id(hash) {
                    return invalid("corrupt store tombstone hash");
                }
                if let Some(existing) = store.tombstones.iter_mut().find(|t| t.id_hash == hash) {
                    existing.deleted_day = existing.deleted_day.max(deleted_day);
                } else {
                    store.tombstones.push(Tombstone {
                        deleted_day,
                        id_hash: hash.to_owned(),
                    });
                }
                continue;
            }
            let (day, json) = line
                .split_once(' ')
                .ok_or_else(|| Error::Invalid("corrupt store line".into()))?;
            let receipt_day = day
                .parse::<u64>()
                .map_err(|_| Error::Invalid("corrupt store day".into()))?;
            // Collapse legacy duplicate lines (same id, same day) on
            // load so a pre-dedup store stops overcounting at restart.
            store.upsert(Payload::from_json(json)?, receipt_day);
        }
        Ok(store)
    }
}

/// Token bucket keyed by install id, plus a global bucket. Source IPs are
/// never stored or logged; per-id limiting plus the global cap is the
/// privacy-preserving tradeoff (documented in docs/telemetry.md).
#[derive(Debug)]
pub struct RateLimiter {
    pub per_id_per_day: u32,
    pub global_per_day: u32,
    day: u64,
    per_id: HashMap<String, u32>,
    global: u32,
}

impl RateLimiter {
    pub fn new(per_id_per_day: u32, global_per_day: u32) -> Self {
        Self {
            per_id_per_day,
            global_per_day,
            day: 0,
            per_id: HashMap::new(),
            global: 0,
        }
    }
    pub fn allow(&mut self, install_id: &str, day: u64) -> bool {
        if day != self.day {
            self.day = day;
            self.per_id.clear();
            self.global = 0;
        }
        // Check before inserting: a flood of random ids must not grow the map
        // once the global cap is hit. A zero per-id budget rejects every id,
        // so it must also return before insertion or the map grows unbounded
        // while `global` never increases.
        if self.per_id_per_day == 0 || self.global >= self.global_per_day {
            return false;
        }
        let count = self.per_id.entry(install_id.to_owned()).or_insert(0);
        if *count >= self.per_id_per_day {
            return false;
        }
        *count += 1;
        self.global += 1;
        true
    }
}

/// Detect coarse facts locally. Defaults are conservative (`unknown`)
/// rather than probing anything identifying.
pub fn detect_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "powerpc64" => "ppc64le",
        "s390x" => "s390x",
        _ => "x86_64",
    }
}

fn os_release_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)
            .map(|v| v.trim().trim_matches('"').trim_matches('\''))
    })
}

/// Parse (os_version, codename) from os-release text.
///
/// Oxidation's VERSION is the release version ("1.0.0", or
/// "1.0.0 (Azure)" in installer branding); VERSION_ID is the EL
/// platform version ("10") bootc-image-builder requires and must
/// never be reported as the Oxidation version. An earlier client
/// rejected the parenthesised VERSION as malformed and fell back to
/// VERSION_ID, so installs reported os_version "10". Take the leading
/// version token of VERSION, and on Oxidation (ID=oxidation) report
/// "unknown" rather than the platform version when VERSION is absent
/// or unparseable. Codename comes from VARIANT_ID, else the
/// parenthesised VERSION suffix, else the current default.
pub fn parse_os_release(text: &str) -> (String, String) {
    let version_field = os_release_value(text, "VERSION=");
    let version = version_field
        .and_then(|v| v.split_whitespace().next())
        .filter(|v| valid_os_version(v))
        .map(str::to_owned)
        .or_else(|| {
            if os_release_value(text, "ID=") == Some("oxidation") {
                None
            } else {
                os_release_value(text, "VERSION_ID=")
                    .and_then(|v| v.split_whitespace().next())
                    .filter(|v| valid_os_version(v))
                    .map(str::to_owned)
            }
        })
        .unwrap_or_else(|| "unknown".to_owned());
    let codename = os_release_value(text, "VARIANT_ID=")
        .filter(|v| valid_codename(v))
        .map(str::to_owned)
        .or_else(|| {
            version_field.and_then(|v| {
                let start = v.find('(')?;
                let end = v[start..].find(')')? + start;
                let name = v[start + 1..end].trim().to_ascii_lowercase();
                valid_codename(&name).then_some(name)
            })
        })
        .unwrap_or_else(|| DEFAULT_CODENAME.to_owned());
    (version, codename)
}

pub fn detect_os_version() -> String {
    fs::read_to_string("/etc/os-release")
        .map(|text| parse_os_release(&text).0)
        .unwrap_or_else(|_| "unknown".to_owned())
}

pub fn detect_codename() -> String {
    fs::read_to_string("/etc/os-release")
        .map(|text| parse_os_release(&text).1)
        .unwrap_or_else(|_| DEFAULT_CODENAME.to_owned())
}
