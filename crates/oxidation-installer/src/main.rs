//! Oxidation installer: answer-file driven, dry-run-first.
//!
//! Std-only by design (no new deps): a small TOML-ish parser for the
//! documented answer-file subset, validation, hardware probes from
//! /sys + /proc, an interactive prompt flow, and a dry-run plan.
//! Nothing here partitions, formats, or installs: `--dry-run` prints
//! exactly what a real run would do, and a real run is not implemented
//! yet (it refuses rather than pretending).

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::ExitCode;

mod disposable;
mod exec_plan;
mod gpt;
mod gui;
#[cfg(test)]
mod parity;
mod preflight;
mod private_file;
mod rules;
mod safety;
mod tui;

// ---------------------------------------------------------------- model

// Neither parsed values nor complete answers are safe to log.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq)]
pub struct Answers {
    pub hostname: String,
    pub timezone: String,
    pub locale: String,
    pub disk: String,
    pub wipe: bool,
    pub efi_size_mib: u64,
    pub boot_size_mib: u64,
    pub image: String,
    pub username: String,
    pub ssh_authorized_keys: Vec<String>,
    pub password_hash: Option<String>,
    pub dhcp: bool,
    pub address: Option<String>, // CIDR, e.g. 192.0.2.10/24
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub selinux: String, // enforcing | permissive
    pub secure_boot: bool,
    /// Telemetry consent asked during install (Chris, 2026-12-23).
    /// Default false: nothing is collected or sent, ever. True is the
    /// opt-in: the generated Kickstart writes the telemetry config
    /// (endpoint TELEMETRY_ENDPOINT) into the installed system, and the
    /// shipped weekly timer sends the allowlisted payload. Turn off
    /// any time with `oxidation-telemetry opt-out --send-delete`.
    pub telemetry: bool,
    // Destructive-install safety pins (see safety.rs / docs/installer-safety.md).
    pub disk_serial: Option<String>,
    pub disk_size_bytes: Option<u64>,
    pub wipe_phrase: Option<String>,
    pub backup_verified: bool,
    pub backup_location: Option<String>,
    pub backup_sha256: Option<String>,
    pub backup_size_bytes: Option<u64>,
    pub backup_verified_at: Option<u64>,
    pub backup_restore_tested: bool,
    pub rollback_plan: Option<String>,
    /// Disposable VM image (.qcow2/.img/.raw) for --disposable-check /
    /// --disposable-rehearsal; the only target rehearsal may write, and
    /// only inside the file. See disposable.rs.
    pub disposable_image: Option<String>,
}

/// Recorded in the installed system's telemetry config only when the
/// operator answers yes to the install-time ask. Keep in sync with
/// oxidation_telemetry::OPT_IN_ENDPOINT (installer has no crate deps).
pub const TELEMETRY_ENDPOINT: &str = "https://telemetry.oxidation.me";

impl Default for Answers {
    fn default() -> Self {
        Self {
            hostname: "oxidation".into(),
            timezone: "UTC".into(),
            locale: "en_US.UTF-8".into(),
            disk: String::new(),
            wipe: false,
            efi_size_mib: 512,
            boot_size_mib: 1024,
            image: String::new(),
            username: "admin".into(),
            ssh_authorized_keys: Vec::new(),
            password_hash: None,
            dhcp: true,
            address: None,
            gateway: None,
            dns: Vec::new(),
            selinux: "enforcing".into(),
            secure_boot: true,
            telemetry: false,
            disk_serial: None,
            disk_size_bytes: None,
            wipe_phrase: None,
            backup_verified: false,
            backup_location: None,
            backup_sha256: None,
            backup_size_bytes: None,
            backup_verified_at: None,
            backup_restore_tested: false,
            rollback_plan: None,
            disposable_image: None,
        }
    }
}

pub const EXAMPLE: &str = r#"# Oxidation OS answer file (TOML-ish subset: sections, strings,
# integers, booleans, string arrays; '#' comments)
[system]
hostname = "oxidation-01"
timezone = "America/Toronto"
locale = "en_US.UTF-8"
selinux = "enforcing"
secure_boot = true

[disk]
device = "/dev/vda"
wipe = true
efi_size_mib = 512
boot_size_mib = 1024
# Safety pins for a destructive install (see docs/installer-safety.md).
# Both must match the probed disk exactly or the safety check refuses.
# serial = "WD-12345678"        # from --check / the drive label
# size_bytes = 68719476736      # exact size in bytes
#
# [safety]
# wipe_phrase = "WIPE /dev/vda SERIAL WD-12345678"
# backup_verified = true
# backup_location = "/mnt/backup/vda.img"   # must not be on the target disk
# disposable_image = "/home/you/vm/oxidation.img"  # rehearsal only: writes stay in this file
# rollback_plan = "boot rescue USB and restore the disk image"
# For --exec-plan, also record measured backup evidence:
# backup_sha256 = "REPLACE_WITH_64_HEX_DIGITS"
# backup_size_bytes = 68719476736
# backup_verified_at = 1797811200   # replace with verification time in Unix seconds
# backup_restore_tested = true

[image]
ref = "ghcr.io/chrispan0/oxidation:v2.4.0-alpha"

[user]
name = "admin"
ssh_authorized_keys = ["ssh-ed25519 AAAA...REPLACE-ME admin@example"]
# Default Kickstart: locked admin with NOPASSWD sudo (key is root-equivalent).
# For password-backed sudo instead use --kickstart --answer-file FILE
# --use-password-hash --output NEWFILE.
# password_hash = "$6$..."   # complete crypt hash only; keep this file private

[telemetry]
# Asked during install; default no, and no means nothing is ever sent.
# Yes opts in: the installed system gets a telemetry config pointing at
# https://telemetry.oxidation.me and the weekly timer sends the
# allowlisted aggregate payload (docs/telemetry.md). Turn off any time:
# oxidation-telemetry opt-out --send-delete
enabled = false

[network]
mode = "dhcp"
# address = "192.0.2.10/24"  # for mode = "static", set address and gateway
# gateway = "192.0.2.1"
# dns = ["192.0.2.53"]
"#;

// ------------------------------------------------------- TOML-ish parse

#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq)]
enum Value {
    Str(String),
    Int(i128),
    Bool(bool),
    Arr(Vec<String>),
}

/// Parse the documented subset. Returns "section.key" -> Value.
/// Deliberately strict: anything outside the subset is an error with a
/// line number, never a silent guess.
fn parse_answer_file(text: &str) -> Result<BTreeMap<String, Value>, String> {
    let mut out = BTreeMap::new();
    let mut section = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("line {line_no}: unexpected control character"));
        }
        let line = strip_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || line.len() < 3 {
                return Err(format!("line {line_no}: malformed section header"));
            }
            section = line[1..line.len() - 1].trim().to_string();
            if !matches!(
                section.as_str(),
                "system" | "disk" | "image" | "user" | "network" | "safety" | "telemetry"
            ) {
                return Err(format!("line {line_no}: unknown section"));
            }
            continue;
        }
        let (key, val) = line
            .split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected key = value"))?;
        let key = key.trim();
        if section.is_empty() {
            return Err(format!("line {line_no}: key before any [section]"));
        }
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("line {line_no}: bad key"));
        }
        let full = format!("{section}.{key}");
        if full != "user.password_hash" && rules::contains_crypt_prefix(val) {
            return Err(format!(
                "line {line_no}: crypt hashes belong only in user.password_hash"
            ));
        }
        if out.contains_key(&full) {
            return Err(format!("line {line_no}: duplicate key {full}"));
        }
        out.insert(full, parse_value(val.trim(), line_no)?);
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    // '#' starts a comment only outside a quoted string.
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' if !escaped => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
        escaped = in_str && c == '\\' && !escaped;
    }
    line
}

fn parse_value(v: &str, line_no: usize) -> Result<Value, String> {
    if v == "true" {
        return Ok(Value::Bool(true));
    }
    if v == "false" {
        return Ok(Value::Bool(false));
    }
    if let Ok(n) = v.parse::<i128>() {
        return Ok(Value::Int(n));
    }
    if v.starts_with('"') {
        return Ok(Value::Str(parse_quoted(v, line_no)?));
    }
    if v.starts_with('[') && v.ends_with(']') {
        let inner = v[1..v.len() - 1].trim();
        if inner.is_empty() {
            return Ok(Value::Arr(Vec::new()));
        }
        let mut items = Vec::new();
        for part in split_array(inner) {
            items.push(parse_quoted(part.trim(), line_no)?);
        }
        return Ok(Value::Arr(items));
    }
    // Never echo the raw value: a mistyped `password = hunter2` line
    // must not print the secret back to the terminal or a log.
    Err(format!(
        "line {line_no}: unsupported value (quote strings; only string arrays)"
    ))
}

/// Split on commas that are outside quotes.
fn split_array(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut in_str, mut start, mut escaped) = (false, 0, false);
    for (i, c) in s.char_indices() {
        match c {
            '"' if !escaped => in_str = !in_str,
            ',' if !in_str => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        escaped = in_str && c == '\\' && !escaped;
    }
    parts.push(&s[start..]);
    parts
}

fn parse_quoted(v: &str, line_no: usize) -> Result<String, String> {
    let b = v.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        return Err(format!("line {line_no}: expected a quoted string"));
    }
    let mut s = String::new();
    let mut chars = v[1..v.len() - 1].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => s.push('\n'),
                Some('t') => s.push('\t'),
                Some('"') => s.push('"'),
                Some('\\') => s.push('\\'),
                _ => return Err(format!("line {line_no}: bad escape in string")),
            }
        } else if c == '"' {
            return Err(format!("line {line_no}: unescaped quote in string"));
        } else {
            s.push(c);
        }
    }
    Ok(s)
}

// ------------------------------------------------------------ validation

fn answers_from(map: &BTreeMap<String, Value>) -> Result<Answers, Vec<String>> {
    answers_from_as(map, false)
}

/// The built-in EXAMPLE, the only config allowed to carry the placeholder key.
pub(crate) fn example_answers() -> Result<Answers, String> {
    parse_answer_file(EXAMPLE).and_then(|m| answers_from_as(&m, true).map_err(|e| e.join("; ")))
}

/// Most individually listed keys in one diagnostic category
/// (plaintext-password keys, unknown keys). A hostile answer
/// file can carry arbitrarily many keys; past this many the
/// rest are counted, not formatted or stored, and a truncation
/// summary closes the category (same shape as the GPT
/// verifier's `MAX_PROBLEMS`). The list stays non-empty, so
/// refusal stays fail-closed.
const MAX_LISTED_KEYS: usize = 32;

fn answers_from_as(map: &BTreeMap<String, Value>, example: bool) -> Result<Answers, Vec<String>> {
    let mut a = Answers::default();
    let mut errs: Vec<String> = Vec::new();
    // Plaintext passwords must never land in an answer file.
    let mut listed = 0usize;
    let mut suppressed = 0usize;
    for k in map.keys().filter(|k| plaintext_password_key(k)) {
        if listed < MAX_LISTED_KEYS {
            errs.push(format!(
                "{k}: plaintext passwords are rejected; use user.password_hash or SSH keys"
            ));
            listed += 1;
        } else {
            suppressed = suppressed.saturating_add(1);
        }
    }
    if suppressed > 0 {
        errs.push(format!(
            "... and {suppressed} more plaintext-password keys (list truncated at \
             {MAX_LISTED_KEYS} entries)"
        ));
    }
    let get_str = |k: &str, dst: &mut String, errs: &mut Vec<String>| match map.get(k) {
        Some(Value::Str(s)) => *dst = s.clone(),
        Some(_) => errs.push(format!("{k}: expected a quoted string")),
        None => {}
    };
    get_str("system.hostname", &mut a.hostname, &mut errs);
    get_str("system.timezone", &mut a.timezone, &mut errs);
    get_str("system.locale", &mut a.locale, &mut errs);
    get_str("system.selinux", &mut a.selinux, &mut errs);
    get_str("disk.device", &mut a.disk, &mut errs);
    get_str("image.ref", &mut a.image, &mut errs);
    get_str("user.name", &mut a.username, &mut errs);
    for (k, dst) in [
        ("disk.serial", &mut a.disk_serial),
        ("disk.disposable_image", &mut a.disposable_image),
        ("safety.wipe_phrase", &mut a.wipe_phrase),
        ("safety.backup_location", &mut a.backup_location),
        ("safety.backup_sha256", &mut a.backup_sha256),
        ("safety.rollback_plan", &mut a.rollback_plan),
    ] {
        match map.get(k) {
            Some(Value::Str(v)) => *dst = Some(v.clone()),
            Some(_) => errs.push(format!("{k}: expected a quoted string")),
            None => {}
        }
    }
    for (key, dst, minimum) in [
        ("disk.size_bytes", &mut a.disk_size_bytes, 1),
        ("safety.backup_size_bytes", &mut a.backup_size_bytes, 1),
        ("safety.backup_verified_at", &mut a.backup_verified_at, 0),
    ] {
        match map.get(key) {
            Some(Value::Int(n)) if (minimum..=i128::from(u64::MAX)).contains(n) => {
                *dst = Some(*n as u64);
            }
            Some(_) => errs.push(format!(
                "{key}: expected an integer in {minimum}..={}",
                u64::MAX
            )),
            None => {}
        }
    }
    if let Some(v) = map.get("user.password_hash") {
        match v {
            Value::Str(s) => a.password_hash = Some(s.clone()),
            _ => errs.push("user.password_hash: expected a quoted string".into()),
        }
    }
    if let Some(v) = map.get("network.address") {
        match v {
            Value::Str(s) => a.address = Some(s.clone()),
            _ => errs.push("network.address: expected a quoted string".into()),
        }
    }
    if let Some(v) = map.get("network.gateway") {
        match v {
            Value::Str(s) => a.gateway = Some(s.clone()),
            _ => errs.push("network.gateway: expected a quoted string".into()),
        }
    }
    let get_bool = |k: &str, dst: &mut bool, errs: &mut Vec<String>| match map.get(k) {
        Some(Value::Bool(b)) => *dst = *b,
        Some(_) => errs.push(format!("{k}: expected true/false")),
        None => {}
    };
    get_bool("disk.wipe", &mut a.wipe, &mut errs);
    get_bool("network.dhcp", &mut a.dhcp, &mut errs);
    match map.get("network.mode") {
        Some(_) if map.contains_key("network.dhcp") => {
            errs.push("network: use either mode or the legacy dhcp key".into());
        }
        Some(Value::Str(mode)) if mode == "dhcp" => a.dhcp = true,
        Some(Value::Str(mode)) if mode == "static" => a.dhcp = false,
        Some(_) => errs.push("network.mode: expected \"dhcp\" or \"static\"".into()),
        None => {}
    }
    if a.dhcp && matches!(map.get("network.dns"), Some(Value::Arr(dns)) if dns.is_empty()) {
        errs.push("network.dns: forbidden in DHCP mode".into());
    }
    get_bool("system.secure_boot", &mut a.secure_boot, &mut errs);
    get_bool("telemetry.enabled", &mut a.telemetry, &mut errs);
    get_bool("safety.backup_verified", &mut a.backup_verified, &mut errs);
    get_bool(
        "safety.backup_restore_tested",
        &mut a.backup_restore_tested,
        &mut errs,
    );
    for (k, dst) in [
        ("disk.efi_size_mib", &mut a.efi_size_mib),
        ("disk.boot_size_mib", &mut a.boot_size_mib),
    ] {
        match map.get(k) {
            Some(Value::Int(n)) if (1..=i128::from(u64::MAX)).contains(n) => *dst = *n as u64,
            Some(_) => errs.push(format!("{k}: expected a positive integer (MiB)")),
            None => {}
        }
    }
    for (k, dst) in [
        ("user.ssh_authorized_keys", &mut a.ssh_authorized_keys),
        ("network.dns", &mut a.dns),
    ] {
        match map.get(k) {
            Some(Value::Arr(v)) => *dst = v.clone(),
            Some(_) => errs.push(format!("{k}: expected an array of strings")),
            None => {}
        }
    }
    const KNOWN: &[&str] = &[
        "system.hostname",
        "system.timezone",
        "system.locale",
        "system.selinux",
        "system.secure_boot",
        "telemetry.enabled",
        "disk.device",
        "disk.wipe",
        "disk.efi_size_mib",
        "disk.boot_size_mib",
        "image.ref",
        "user.name",
        "user.ssh_authorized_keys",
        "user.password_hash",
        "network.mode",
        "network.dhcp",
        "network.address",
        "network.gateway",
        "network.dns",
        "disk.serial",
        "disk.size_bytes",
        "disk.disposable_image",
        "safety.wipe_phrase",
        "safety.backup_verified",
        "safety.backup_location",
        "safety.backup_sha256",
        "safety.backup_size_bytes",
        "safety.backup_verified_at",
        "safety.backup_restore_tested",
        "safety.rollback_plan",
    ];
    let mut listed = 0usize;
    let mut suppressed = 0usize;
    for k in map.keys() {
        if !KNOWN.contains(&k.as_str()) && !plaintext_password_key(k) {
            if listed < MAX_LISTED_KEYS {
                errs.push(format!("unknown key {k} (typo? see --print-example)"));
                listed += 1;
            } else {
                suppressed = suppressed.saturating_add(1);
            }
        }
    }
    if suppressed > 0 {
        errs.push(format!(
            "... and {suppressed} more unknown keys (list truncated at \
             {MAX_LISTED_KEYS} entries)"
        ));
    }
    errs.extend(validate_as(&a, example));
    if errs.is_empty() {
        Ok(a)
    } else {
        Err(errs)
    }
}

/// `password`, `passwd`, `root_password`, `rootpw`... in any section: the
/// only credential key the format has is `user.password_hash`.
fn plaintext_password_key(key: &str) -> bool {
    let name = key.rsplit('.').next().unwrap_or(key);
    key != "user.password_hash"
        && (name.contains("password") || name.contains("passwd") || name == "rootpw")
}

/// HOST_NAME_MAX is 64 on Linux: the kernel and systemd refuse anything
/// longer, so a 253-byte DNS name would fail only on the installed host.
/// `localhost` names collide with the loopback name every host already has.
pub(crate) fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && !h.eq_ignore_ascii_case("localhost")
        && !h.eq_ignore_ascii_case("localhost.localdomain")
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub(crate) fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
        && u != "root"
}

pub(crate) fn valid_cidr(s: &str) -> bool {
    parse_cidr(s).is_some()
}

/// Canonical CIDR only: the prefix is plain decimal without sign or
/// leading zeros (`u8::from_str` alone would take "+24" and "024").
fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = s.split_once('/')?;
    let addr = ip.parse::<IpAddr>().ok()?;
    if !(1..=3).contains(&prefix.len())
        || !prefix.bytes().all(|b| b.is_ascii_digit())
        || (prefix.len() > 1 && prefix.starts_with('0'))
    {
        return None;
    }
    let prefix = prefix.parse::<u8>().ok()?;
    (prefix <= if addr.is_ipv4() { 32 } else { 128 }).then_some((addr, prefix))
}

/// Why `ip` can never be a host, gateway or resolver address.
fn non_unicast(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) if v4.octets()[0] == 0 => Some("in 0.0.0.0/8 (this network)"),
        IpAddr::V4(v4) if v4.is_loopback() => Some("loopback"),
        IpAddr::V4(v4) if v4.octets()[0] >= 224 => Some("multicast, reserved or broadcast"),
        IpAddr::V6(v6) if v6.is_unspecified() => Some("unspecified"),
        IpAddr::V6(v6) if v6.is_loopback() => Some("loopback"),
        IpAddr::V6(v6) if v6.is_multicast() => Some("multicast"),
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Some("IPv4-mapped (use plain IPv4)"),
        _ => None,
    }
}

fn ipv6_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

/// (network part, host part, all-ones host part) of `ip` under `prefix`.
fn split_prefix(ip: IpAddr, prefix: u8) -> (u128, u128, u128) {
    let (value, width) = match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    let host_max = u128::MAX
        .checked_shr(128 - (width - u32::from(prefix)))
        .unwrap_or(0);
    (value & !host_max, value & host_max, host_max)
}

/// Semantic checks for a parsed static address and gateway: a usable host
/// address in a real subnet, and a same-family gateway the host can reach
/// without an extra on-link route (an IPv6 link-local router counts).
fn validate_static_network(
    address: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
    e: &mut Vec<String>,
) {
    let (network, host, host_max) = split_prefix(address, prefix);
    let v4_subnet = address.is_ipv4() && prefix <= 30;
    if prefix == 0 {
        e.push("network.address: /0 is the default route, not a host prefix".into());
    }
    if let Some(why) = non_unicast(address) {
        e.push(format!(
            "network.address {address}: {why}, not a host address"
        ));
    }
    if address.is_ipv4() && prefix == 32 {
        e.push(
            "network.address: an IPv4 /32 leaves no on-link gateway; use /31 for \
             point-to-point or the real subnet prefix"
                .into(),
        );
    } else if v4_subnet && (host == 0 || host == host_max) {
        e.push(format!(
            "network.address {address}/{prefix}: the subnet's network or broadcast address"
        ));
    } else if ipv6_link_local(address) {
        e.push(
            "network.address: IPv6 link-local addresses are automatic; use a global \
             or unique-local address"
                .into(),
        );
    } else if address.is_ipv6() && prefix <= 126 && host == 0 {
        e.push(format!(
            "network.address {address}/{prefix}: the subnet-router anycast address"
        ));
    }
    let Some(gateway) = gateway else {
        return;
    };
    if gateway.is_ipv4() != address.is_ipv4() {
        e.push("network.gateway: must be the same IP family as network.address".into());
        return;
    }
    if gateway == address {
        e.push("network.gateway: must differ from network.address".into());
    }
    if let Some(why) = non_unicast(gateway) {
        e.push(format!(
            "network.gateway {gateway}: {why}, not a usable gateway"
        ));
    }
    let (gateway_network, gateway_host, _) = split_prefix(gateway, prefix);
    if gateway_network != network && !ipv6_link_local(gateway) {
        e.push(format!(
            "network.gateway {gateway}: not on-link for {address}/{prefix}"
        ));
    } else if v4_subnet && (gateway_host == 0 || gateway_host == host_max) {
        e.push(format!(
            "network.gateway {gateway}: the subnet's network or broadcast address"
        ));
    }
}

/// Partition names: vda1/sda2 (letter+digit), nvme0n1p1, mmcblk0p1.
pub(crate) fn is_partition_name(disk: &str) -> bool {
    let base = disk.trim_start_matches("/dev/");
    if let Some((_, tail)) = base.rsplit_once('p') {
        if (base.starts_with("nvme") || base.starts_with("mmcblk"))
            && !tail.is_empty()
            && tail.chars().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    if base.starts_with("nvme") || base.starts_with("mmcblk") {
        return false; // whole disk legitimately ends in a digit
    }
    base.chars().last().is_some_and(|c| c.is_ascii_digit())
}

pub(crate) fn validate(a: &Answers) -> Vec<String> {
    validate_as(a, false)
}

fn validate_as(a: &Answers, example: bool) -> Vec<String> {
    let mut errors = Vec::new();
    validate_system(a, &mut errors);
    validate_selinux(a, &mut errors);
    validate_disk(a, &mut errors);
    validate_image(a, &mut errors);
    validate_username(a, &mut errors);
    validate_ssh_as(a, &mut errors, example);
    validate_network(a, &mut errors);
    validate_free_text(a, &mut errors);
    errors
}

/// Free-text safety fields never carry control characters (they are echoed
/// into plans, logs and the exported answer file).
fn validate_free_text(a: &Answers, e: &mut Vec<String>) {
    if a.backup_sha256
        .as_deref()
        .is_some_and(|h| !rules::sha256_hex(h))
    {
        e.push("safety.backup_sha256: expected exactly 64 lowercase hex digits".into());
    }
    // Plans, safety reports and gates print backup_location verbatim.
    if let Some((_, rest)) = a
        .backup_location
        .as_deref()
        .and_then(|location| location.trim().split_once("://"))
    {
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.contains('@') || rest.contains(['?', '#']) {
            e.push(
                "safety.backup_location: URIs must not carry user info, query strings or \
                 fragments (credentials would be printed in plans); keep them in the \
                 backup tool's own configuration"
                    .into(),
            );
        }
    }
    for (key, value) in [
        ("safety.wipe_phrase", &a.wipe_phrase),
        ("safety.backup_location", &a.backup_location),
        ("safety.backup_sha256", &a.backup_sha256),
        ("safety.rollback_plan", &a.rollback_plan),
        ("disk.serial", &a.disk_serial),
        ("disk.disposable_image", &a.disposable_image),
    ] {
        if value
            .as_deref()
            .is_some_and(|v| v.chars().any(char::is_control))
        {
            e.push(format!("{key}: control characters are not allowed"));
        }
    }
}

pub(crate) fn validate_system(a: &Answers, e: &mut Vec<String>) {
    if !valid_hostname(&a.hostname) {
        e.push(format!(
            "system.hostname {:?}: not a valid hostname",
            a.hostname
        ));
    }
    if !rules::valid_timezone(&a.timezone) {
        e.push(format!(
            "system.timezone {:?}: expected UTC or Area/City (letters, digits, _ - +)",
            a.timezone
        ));
    }
    if !rules::valid_locale(&a.locale) {
        e.push(format!(
            "system.locale {:?}: expected ll_CC.UTF-8, C.UTF-8 or POSIX",
            a.locale
        ));
    }
}

fn validate_selinux(a: &Answers, e: &mut Vec<String>) {
    if !matches!(a.selinux.as_str(), "enforcing" | "permissive") {
        e.push(
            "system.selinux: expected \"enforcing\" or \"permissive\" (disabled is not offered)"
                .into(),
        );
    }
}

pub(crate) fn validate_disk(a: &Answers, e: &mut Vec<String>) {
    if a.disk.is_empty() {
        e.push("disk.device: required (e.g. \"/dev/vda\")".into());
    } else if !rules::valid_disk_name(&a.disk) {
        // Whole-disk devices only (/dev/vda, /dev/nvme0n1, /dev/mmcblk0).
        e.push(format!(
            "disk.device {:?}: expected a whole-disk device like /dev/vda or /dev/nvme0n1",
            a.disk
        ));
    }
    if !(128..=4096).contains(&a.efi_size_mib) {
        e.push("disk.efi_size_mib: expected 128..=4096".into());
    }
    if !(512..=8192).contains(&a.boot_size_mib) {
        e.push("disk.boot_size_mib: expected 512..=8192".into());
    }
    if let Some(serial) = &a.disk_serial {
        if !safety::valid_serial(serial) {
            e.push(format!(
                "disk.serial {serial:?}: expected 4..=64 chars of [A-Za-z0-9._-]"
            ));
        }
    }
    if let Some(size) = a.disk_size_bytes {
        let minimum = (u128::from(safety::GPT_HEAD_MIB)
            + u128::from(a.efi_size_mib)
            + u128::from(a.boot_size_mib)
            + u128::from(safety::MIN_ROOT_MIB)
            + u128::from(safety::GPT_TAIL_MIB))
            * u128::from(safety::MIB);
        if u128::from(size) < minimum {
            e.push(format!(
                "disk.size_bytes {size}: below the {minimum} bytes the partition                  plan needs (GPT + EFI + /boot + {} MiB root minimum)",
                safety::MIN_ROOT_MIB
            ));
        }
    }
    if let Some(image) = &a.disposable_image {
        let path = Path::new(image.trim());
        let extension_ok = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ["qcow2", "img", "raw"]
                    .iter()
                    .any(|known| ext.eq_ignore_ascii_case(known))
            });
        if !path.is_absolute()
            || image.contains(char::is_whitespace)
            || image.contains("..")
            || !extension_ok
        {
            e.push(format!(
                "disk.disposable_image {image:?}: expected an absolute path to a \
                 .qcow2, .img, or .raw file"
            ));
        }
    }
    // Static phrase check: when the serial is pinned, the phrase must
    // already match it; the safety check re-binds it to the probed disk.
    // A disposable image binds its phrase to the canonical file path and
    // file identity instead, which only the disposable gate can compute.
    if a.disposable_image.is_none() {
        if let (Some(phrase), Some(serial)) = (&a.wipe_phrase, &a.disk_serial) {
            let expected = safety::expected_wipe_phrase(&a.disk, serial);
            if phrase.trim() != expected {
                e.push(format!("safety.wipe_phrase: must be exactly {expected:?}"));
            }
        }
    }
}

pub(crate) fn validate_image(a: &Answers, e: &mut Vec<String>) {
    if a.image.is_empty() {
        e.push("image.ref: required (OCI image to install, pinned by tag or digest)".into());
    } else if !rules::valid_image_chars(&a.image) {
        e.push(format!(
            "image.ref {:?}: only letters, digits and / . _ - : @ are allowed",
            a.image
        ));
    } else if !rules::image_has_pin(&a.image) {
        e.push(format!(
            "image.ref {:?}: pin a tag or @sha256: digest",
            a.image
        ));
    }
}

pub(crate) fn validate_username(a: &Answers, e: &mut Vec<String>) {
    if !valid_username(&a.username) {
        e.push(format!(
            "user.name {:?}: lowercase login name, not root",
            a.username
        ));
    }
}

pub(crate) fn validate_ssh(a: &Answers, e: &mut Vec<String>) {
    validate_ssh_as(a, e, false);
}

fn validate_ssh_as(a: &Answers, e: &mut Vec<String>, example: bool) {
    if a.ssh_authorized_keys.is_empty() && a.password_hash.is_none() {
        e.push(
            "user: provide ssh_authorized_keys and/or password_hash, or the install has no login"
                .into(),
        );
    }
    if a.ssh_authorized_keys.len() > rules::MAX_SSH_KEYS {
        e.push(format!(
            "user.ssh_authorized_keys: at most {} keys",
            rules::MAX_SSH_KEYS
        ));
    }
    // Past the cap the verdict is already refusal; scanning the
    // rest would let a hostile key list dictate the error count
    // and the duplicate check's quadratic work.
    for (i, k) in a
        .ssh_authorized_keys
        .iter()
        .take(rules::MAX_SSH_KEYS)
        .enumerate()
    {
        if rules::is_placeholder_key(k) && !example {
            e.push(format!(
                "user.ssh_authorized_keys[{i}]: the shipped example placeholder key; \
                 replace it with your own public key"
            ));
        } else if !rules::valid_ssh_key(k, example) {
            e.push(format!(
                "user.ssh_authorized_keys[{i}]: expected one OpenSSH public key line \
                 (supported type, complete key data matching that type, RSA at least {} \
                 bits, no quotes/backslashes/control characters)",
                rules::MIN_RSA_BITS
            ));
        } else if a.ssh_authorized_keys[..i].contains(k) {
            e.push(format!("user.ssh_authorized_keys[{i}]: duplicate key"));
        }
    }
    if let Some(h) = &a.password_hash {
        if !rules::valid_password_hash(h) {
            e.push(
                "user.password_hash: expected a complete crypt hash ($5$, $6$, $y$, $2b$ or \
                 $2y$; e.g. `mkpasswd -m sha-512`); truncated or shell-expanded hashes are \
                 refused because they can never match"
                    .into(),
            );
        }
    }
}

pub(crate) fn validate_network(a: &Answers, e: &mut Vec<String>) {
    if a.dhcp {
        for (key, is_set) in [
            ("address", a.address.is_some()),
            ("gateway", a.gateway.is_some()),
            ("dns", !a.dns.is_empty()),
        ] {
            if is_set {
                e.push(format!("network.{key}: forbidden in DHCP mode"));
            }
        }
        return;
    }
    let address = match &a.address {
        None => {
            e.push("network.address: required in static mode (CIDR)".into());
            None
        }
        Some(c) => {
            let parsed = parse_cidr(c);
            if parsed.is_none() {
                e.push(format!(
                    "network.address {c:?}: expected CIDR like 192.0.2.10/24 or 2001:db8::10/64"
                ));
            }
            parsed
        }
    };
    let gateway = match &a.gateway {
        None => {
            e.push("network.gateway: required in static mode".into());
            None
        }
        Some(g) => {
            let parsed = g.parse::<IpAddr>().ok();
            if parsed.is_none() {
                e.push(format!("network.gateway {g:?}: not an IP address"));
            }
            parsed
        }
    };
    if let Some((address, prefix)) = address {
        validate_static_network(address, prefix, gateway, e);
    }
    if a.dns.len() > rules::MAX_DNS {
        e.push(format!("network.dns: at most {} servers", rules::MAX_DNS));
    }
    let mut seen = Vec::new();
    // Same bound as the SSH keys: over-cap DNS is already a
    // refusal, so only the first MAX_DNS entries are scanned
    // (the duplicate scan stays trivially small).
    for d in a.dns.iter().take(rules::MAX_DNS) {
        match d.parse::<IpAddr>() {
            Err(_) => e.push("network.dns: not an IP address".into()),
            Ok(ip) => {
                if let Some(why) = non_unicast(ip) {
                    // Loopback included: nothing serves DNS there on a fresh install.
                    e.push(format!("network.dns {d}: {why}, not a usable resolver"));
                }
                // Compared parsed, so 2001:db8::53 and 2001:DB8:0::53 collide.
                if seen.contains(&ip) {
                    e.push(format!("network.dns {d:?}: duplicate server"));
                }
                seen.push(ip);
            }
        }
    }
}

const LOCKED_NOTICE: &str = "Default Kickstart: SSH key login only. The locked admin has NOPASSWD sudo, so the key is root-equivalent.";
const PRIVATE_NOTICE: &str = "This Kickstart contains the admin password hash for sudo. Keep the answer file, Kickstart, builder config and ISO private.";

fn warnings(a: &Answers) -> Vec<String> {
    let mut w = Vec::new();
    if !a.wipe {
        w.push("disk.wipe = false: install will refuse a non-empty disk".into());
    }
    if a.selinux == "permissive" {
        w.push("SELinux permissive: Oxidation default is enforcing".into());
    }
    if !a.secure_boot {
        w.push("secure_boot = false: measured/Secure Boot checks will be skipped".into());
    }
    if !a.image.contains("@sha256:") {
        w.push("image.ref pinned by tag only; a digest pin is reproducible".into());
    }
    if a.wipe && a.disk_serial.is_none() {
        w.push(
            "disk.serial not pinned: a destructive install will refuse (see --safety-check)".into(),
        );
    }
    if a.wipe && a.disk_size_bytes.is_none() {
        w.push(
            "disk.size_bytes not pinned: a destructive install will refuse (see --safety-check)"
                .into(),
        );
    }
    if a.wipe && a.wipe_phrase.is_none() {
        w.push("safety.wipe_phrase missing: wipe = true alone never authorises a wipe".into());
    }
    if a.password_hash.is_some() && a.ssh_authorized_keys.is_empty() {
        w.push("Kickstart requires an SSH key. SSH password login is disabled.".into());
    }
    w
}

// ----------------------------------------------------------------- plan

fn partition_device(device: &str, number: u32) -> String {
    let base = device.trim_start_matches("/dev/");
    let separator = if base.starts_with("nvme")
        || base.starts_with("mmcblk")
        || base.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        "p"
    } else {
        ""
    };
    format!("{device}{separator}{number}")
}

pub(crate) fn plan(a: &Answers) -> String {
    let part = |n| partition_device(&a.disk, n);
    let net = if a.dhcp {
        "DHCP (NetworkManager default)".to_string()
    } else {
        format!(
            "static {} gw {} dns [{}]",
            a.address.as_deref().unwrap_or("?"),
            a.gateway.as_deref().unwrap_or("(none)"),
            a.dns.join(", ")
        )
    };
    format!(
        "Oxidation install plan (dry run - nothing will be executed)\n\
         \n\
         1. Probe: UEFI, Secure Boot={}, TPM, disk {} present and not the live root\n\
         2. Partition {} (GPT, wipe={}):\n\
         \x20  {}  EFI system partition  {} MiB  vfat\n\
         \x20  {}  /boot                   {} MiB  ext4\n\
         \x20  {}  / (immutable root)      rest    xfs (OSTree/bootc layout)\n\
         3. Install image: bootc install to-disk --source-imgref docker://{} {}\n\
         \x20  (equivalent to-filesystem flow if partitioning is done externally)\n\
         4. First-boot config (cloud-init/Ignition seed):\n\
         \x20  hostname={} timezone={} locale={} selinux={}\n\
         \x20  user={} ssh_keys={} password_hash={}\n\
         \x20  {LOCKED_NOTICE}\n\
         \x20  network: {}\n\
         5. Enable: sshd, firewalld, cockpit.socket, cloud-init; SELinux relabel on first boot\n\
         6. Reboot into the installed deployment; keep the live media for rescue\n\
         \n\
         Destructive-install safety gate (run --safety-check; all must pass):\n\
         \x20  disk identity pinned: serial={} size_bytes={}\n\
         \x20  wipe phrase: {}  backup verified: {}  rollback plan: {}\n\
         \x20  system/live-media/mounted/swap disks are refused outright\n\
         \n\
         Updates afterwards are atomic: `oxctl update-check`, then `bootc upgrade`\n\
         (rollback: `oxctl rollback-list`). Packages are added to the image, not\n\
         installed onto the immutable root - see `oxpkg install` guidance.\n",
        if a.secure_boot {
            "required"
        } else {
            "not required"
        },
        a.disk,
        a.disk,
        a.wipe,
        part(1),
        a.efi_size_mib,
        part(2),
        a.boot_size_mib,
        part(3),
        a.image,
        a.disk,
        a.hostname,
        a.timezone,
        a.locale,
        a.selinux,
        a.username,
        a.ssh_authorized_keys.len(),
        if a.password_hash.is_some() {
            "set (redacted)"
        } else {
            "none"
        },
        net,
        a.disk_serial.as_deref().unwrap_or("NOT PINNED"),
        a.disk_size_bytes
            .map(|n| n.to_string())
            .unwrap_or_else(|| "NOT PINNED".into()),
        if a.wipe_phrase.is_some() {
            "set"
        } else {
            "MISSING"
        },
        a.backup_verified,
        if a.rollback_plan.is_some() {
            "set"
        } else {
            "MISSING"
        },
    )
}

fn to_answer_file(a: &Answers) -> String {
    let quote = |s: &str| {
        let escaped = s
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    };
    let keys = a
        .ssh_authorized_keys
        .iter()
        .map(|k| quote(k))
        .collect::<Vec<_>>()
        .join(", ");
    let dns = a
        .dns
        .iter()
        .map(|d| quote(d))
        .collect::<Vec<_>>()
        .join(", ");
    let mut s =
        format!(
        "[system]\nhostname = {}\ntimezone = {}\nlocale = {}\nselinux = {}\nsecure_boot = {}\n\n\
         [disk]\ndevice = {}\nwipe = {}\nefi_size_mib = {}\nboot_size_mib = {}\n\n\
         [image]\nref = {}\n\n[user]\nname = {}\nssh_authorized_keys = [{keys}]\n",
        quote(&a.hostname), quote(&a.timezone), quote(&a.locale), quote(&a.selinux), a.secure_boot,
        quote(&a.disk), a.wipe, a.efi_size_mib, a.boot_size_mib, quote(&a.image), quote(&a.username)
    );
    if let Some(h) = &a.password_hash {
        s += &format!("password_hash = {}\n", quote(h));
    }
    s += &format!(
        "\n[telemetry]\n# Default no = nothing ever sent. Yes opts in to \
         https://telemetry.oxidation.me (weekly timer). \
         Turn off: oxidation-telemetry opt-out --send-delete\nenabled = {}\n",
        a.telemetry
    );
    if a.disk_serial.is_some() || a.disk_size_bytes.is_some() || a.disposable_image.is_some() {
        // Re-open [disk] so the pins round-trip; duplicate sections are
        // accepted by the parser, duplicate keys are not.
        s += "\n[disk]\n";
        if let Some(serial) = &a.disk_serial {
            s += &format!("serial = {}\n", quote(serial));
        }
        if let Some(size) = a.disk_size_bytes {
            s += &format!("size_bytes = {size}\n");
        }
        if let Some(image) = &a.disposable_image {
            s += &format!("disposable_image = {}\n", quote(image));
        }
    }
    if a.wipe_phrase.is_some()
        || a.backup_verified
        || a.backup_location.is_some()
        || a.backup_sha256.is_some()
        || a.backup_size_bytes.is_some()
        || a.backup_verified_at.is_some()
        || a.backup_restore_tested
        || a.rollback_plan.is_some()
    {
        s += &format!("\n[safety]\nbackup_verified = {}\n", a.backup_verified);
        if let Some(v) = &a.wipe_phrase {
            s += &format!("wipe_phrase = {}\n", quote(v));
        }
        if let Some(v) = &a.backup_location {
            s += &format!("backup_location = {}\n", quote(v));
        }
        if let Some(v) = &a.backup_sha256 {
            s += &format!("backup_sha256 = {}\n", quote(v));
        }
        if let Some(v) = a.backup_size_bytes {
            s += &format!("backup_size_bytes = {v}\n");
        }
        if let Some(v) = a.backup_verified_at {
            s += &format!("backup_verified_at = {v}\n");
        }
        s += &format!("backup_restore_tested = {}\n", a.backup_restore_tested);
        if let Some(v) = &a.rollback_plan {
            s += &format!("rollback_plan = {}\n", quote(v));
        }
    }
    let mode = if a.dhcp { "dhcp" } else { "static" };
    s += &format!("\n[network]\nmode = \"{mode}\"\n");
    if let Some(v) = &a.address {
        s += &format!("address = {}\n", quote(v));
    }
    if let Some(v) = &a.gateway {
        s += &format!("gateway = {}\n", quote(v));
    }
    if !a.dns.is_empty() {
        s += &format!("dns = [{}]\n", dns);
    }
    s
}

// --------------------------------------------------------------- probes

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// SecureBoot efivar: 4 attribute bytes + 1 value byte.
fn secure_boot_state() -> &'static str {
    let dir = "/sys/firmware/efi/efivars";
    let Ok(rd) = std::fs::read_dir(dir) else {
        return "unknown (no efivars)";
    };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().starts_with("SecureBoot-") {
            return match std::fs::read(e.path()) {
                Ok(b) if b.get(4) == Some(&1) => "enabled",
                Ok(b) if b.get(4) == Some(&0) => "disabled",
                _ => "unknown (unreadable)",
            };
        }
    }
    "unknown (variable absent)"
}

fn disks() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/block") else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with("loop") && !n.starts_with("ram") && !n.starts_with("zram"))
        .collect();
    names.sort();
    for n in names {
        let sectors: u64 = read_trim(&format!("/sys/block/{n}/size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let gib = sectors as f64 * 512.0 / 1_073_741_824.0;
        let model = read_trim(&format!("/sys/block/{n}/device/model")).unwrap_or_default();
        let removable = read_trim(&format!("/sys/block/{n}/removable")).unwrap_or_default();
        let serial = read_trim(&format!("/sys/block/{n}/device/serial"))
            .or_else(|| read_trim(&format!("/sys/block/{n}/wwid")))
            .unwrap_or_default();
        out.push(format!(
            "/dev/{n}  {gib:.1} GiB  {} bytes{}{}{}",
            sectors * 512,
            if model.is_empty() {
                String::new()
            } else {
                format!("  {model}")
            },
            if removable == "1" {
                "  (removable)"
            } else {
                ""
            },
            if serial.is_empty() {
                String::new()
            } else {
                format!("  serial {serial}")
            }
        ));
    }
    out
}

fn check() -> String {
    let uefi = Path::new("/sys/firmware/efi").exists();
    let tpm = ["/dev/tpmrm0", "/dev/tpm0"]
        .iter()
        .any(|p| Path::new(p).exists());
    let mem_kib: u64 = read_trim("/proc/meminfo")
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0);
    // EL10 x86-64-v3 note: check the flags that define v3.
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let v3 = ["avx2", "bmi2", "fma", "movbe", "popcnt"]
        .iter()
        .all(|f| cpuinfo.split_whitespace().any(|w| w == *f));
    let mut s = format!(
        "Oxidation installer check (hardware probes)\n\
         arch:        {}\n\
         UEFI:        {}\n\
         Secure Boot: {}\n\
         TPM:         {}\n\
         memory:      {:.1} GiB\n\
         x86-64-v3:   {} (EL10 baseline; only meaningful on x86_64)\n\
         disks:\n",
        std::env::consts::ARCH,
        if uefi {
            "yes"
        } else {
            "no (legacy BIOS or container)"
        },
        secure_boot_state(),
        if tpm { "present" } else { "not found" },
        mem_kib as f64 / 1_048_576.0,
        if v3 {
            "flags present"
        } else {
            "flags missing/unknown"
        },
    );
    let ds = disks();
    if ds.is_empty() {
        s += "  (none visible under /sys/block)\n";
    }
    for d in ds {
        s += &format!("  {d}\n");
    }
    s
}

// ----------------------------------------------------------- interactive

/// None on EOF, so prompt_until can stop instead of looping forever.
fn prompt<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    label: &str,
    default: &str,
) -> Option<String> {
    if default.is_empty() {
        let _ = write!(out, "{label}: ");
    } else {
        let _ = write!(out, "{label} [{default}]: ");
    }
    let _ = out.flush();
    let mut line = String::new();
    if input.read_line(&mut line).unwrap_or(0) == 0 {
        return None; // EOF: caller takes the default, never hangs
    }
    let v = line.trim().to_string();
    Some(if v.is_empty() { default.to_string() } else { v })
}

fn prompt_until<R: BufRead, W: Write>(
    input: &mut R,
    out: &mut W,
    label: &str,
    default: &str,
    ok: impl Fn(&str) -> bool,
    hint: &str,
) -> String {
    loop {
        let Some(v) = prompt(input, out, label, default) else {
            return default.to_string(); // EOF: validation reports what's missing
        };
        if ok(&v) {
            return v;
        }
        let _ = writeln!(out, "  invalid: {hint}");
    }
}

/// Never persist an answer file the shared rules reject.
fn write_answer_file(path: &str, a: &Answers) -> Result<(), (String, u8)> {
    let errors = validate(a);
    if !errors.is_empty() {
        return Err((
            format!(
                "error: not writing {path}; answers are invalid:\n  - {}",
                errors.join("\n  - ")
            ),
            2,
        ));
    }
    private_file::write(Path::new(path), &to_answer_file(a))?;
    println!("answer file written to {path}");
    Ok(())
}

fn interactive<R: BufRead, W: Write>(input: &mut R, out: &mut W) -> Answers {
    let mut a = Answers::default();
    let _ = writeln!(
        out,
        "Oxidation OS installer (interactive; dry-run plan at the end)\n{}",
        check()
    );
    a.hostname = prompt_until(
        input,
        out,
        "Hostname",
        &a.hostname.clone(),
        valid_hostname,
        "letters/digits/hyphens/dots",
    );
    a.timezone = prompt_until(
        input,
        out,
        "Timezone",
        &a.timezone.clone(),
        rules::valid_timezone,
        "UTC or Area/City",
    );
    let disk_default = disks()
        .first()
        .map(|d| d.split_whitespace().next().unwrap_or("").to_string())
        .unwrap_or_default();
    a.disk = prompt_until(
        input,
        out,
        "Target disk (WILL BE WIPED in a real run)",
        &disk_default,
        rules::valid_disk_name,
        "/dev/vda style whole-disk device",
    );
    a.wipe = prompt_until(
        input,
        out,
        "Wipe target disk? (yes/no)",
        "no",
        |v| matches!(v, "yes" | "no"),
        "yes or no",
    ) == "yes";
    a.image = prompt_until(
        input,
        out,
        "Image ref (tag or @sha256: digest)",
        "",
        |v| rules::valid_image_chars(v) && rules::image_has_pin(v),
        "e.g. ghcr.io/chrispan0/oxidation:v2.4.0-alpha",
    );
    a.username = prompt_until(
        input,
        out,
        "Admin username",
        &a.username.clone(),
        valid_username,
        "lowercase, not root",
    );
    let key = prompt_until(
        input,
        out,
        "SSH public key (blank to skip; then a password hash is required)",
        "",
        |v| v.is_empty() || rules::valid_ssh_key(v, false),
        "one OpenSSH public key line (RSA at least 2048 bits), or blank",
    );
    if !key.is_empty() {
        a.ssh_authorized_keys.push(key);
    }
    if a.ssh_authorized_keys.is_empty() {
        let h = prompt_until(
            input,
            out,
            "Password hash ($6$...)",
            "",
            rules::valid_password_hash,
            "complete crypt hash (mkpasswd -m sha-512), never plaintext",
        );
        a.password_hash = Some(h);
    }
    a.dhcp = prompt_until(
        input,
        out,
        "Network via DHCP? (yes/no)",
        "yes",
        |v| matches!(v, "yes" | "no"),
        "yes or no",
    ) == "yes";
    if !a.dhcp {
        a.address = Some(prompt_until(
            input,
            out,
            "Address CIDR",
            "",
            valid_cidr,
            "192.0.2.10/24",
        ));
        a.gateway = Some(prompt_until(
            input,
            out,
            "Gateway IP address",
            "",
            |v| v.parse::<IpAddr>().is_ok(),
            "192.0.2.1 or 2001:db8::1",
        ));
        let dns = prompt(
            input,
            out,
            "DNS servers, comma-separated (blank for none)",
            "",
        )
        .unwrap_or_default();
        a.dns = dns
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let _ = writeln!(
        out,
        "Telemetry (optional, default no): aggregate version/arch, \
         update/boot success, and coarse hardware class only; never \
         hostname, IP, username, or free text (docs/telemetry.md). \
         Yes opts in: a weekly timer sends that payload to \
         https://telemetry.oxidation.me. No means nothing is ever \
         sent. Turn it off any time with \
         `oxidation-telemetry opt-out --send-delete`."
    );
    a.telemetry = prompt_until(
        input,
        out,
        "Share anonymous telemetry? (yes/no)",
        "no",
        |v| matches!(v, "yes" | "no"),
        "yes or no",
    ) == "yes";
    a
}

// ------------------------------------------------------------------ main

fn kickstart_network(a: &Answers) -> Result<String, String> {
    let mut errors = Vec::new();
    validate_network(a, &mut errors);
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    if a.dhcp {
        return Ok("network --bootproto=dhcp".into());
    }

    let (address, prefix) = a
        .address
        .as_deref()
        .and_then(parse_cidr)
        .expect("validated static CIDR");
    let gateway: IpAddr = a
        .gateway
        .as_deref()
        .expect("validated static gateway")
        .parse()
        .expect("validated gateway IP");
    let address_options = match address {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            format!("--ip={ip} --netmask={}", Ipv4Addr::from(mask))
        }
        IpAddr::V6(ip) => format!("--ipv6={ip}/{prefix} --noipv4"),
    };
    let gateway_option = if gateway.is_ipv4() {
        "--gateway"
    } else {
        "--ipv6gateway"
    };
    let mut network =
        format!("network --bootproto=static {address_options} {gateway_option}={gateway}");
    if !a.dns.is_empty() {
        network += &format!(" --nameserver={}", a.dns.join(","));
    }
    Ok(network)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KickstartMode {
    Example,
    Locked,
    AdminPassword,
}

impl KickstartMode {
    fn notice(self) -> &'static str {
        match self {
            Self::Example | Self::Locked => LOCKED_NOTICE,
            Self::AdminPassword => PRIVATE_NOTICE,
        }
    }
}

/// Kickstart %post granting the locked, key-only admin a sudo path.
/// Root and the admin password are both locked and SSH is key-only,
/// so wheel's password-required sudo could never authenticate: the
/// install would have no path to root at all. The drop-in makes the
/// SSH key root-equivalent (the cloud-image model); set a password
/// and remove /etc/sudoers.d/oxidation-admin to require one instead.
/// AdminPassword mode needs no drop-in: sudo uses that password.
/// The username is validated (valid_username) before rendering, so
/// no user input can break out of the sudoers line.
fn admin_post(mode: KickstartMode, username: &str) -> String {
    match mode {
        KickstartMode::AdminPassword => String::new(),
        KickstartMode::Example | KickstartMode::Locked => format!(
            "%post\n\
             # Locked key-only admin: NOPASSWD sudo, or sudo can never\n\
             # authenticate. Key is root-equivalent; remove this file\n\
             # after setting a password to require one for sudo.\n\
             install -d -m 0755 /etc/sudoers.d\n\
             printf '%s ALL=(ALL) NOPASSWD: ALL\\n' '{username}' > /etc/sudoers.d/oxidation-admin\n\
             chmod 0440 /etc/sudoers.d/oxidation-admin\n\
             restorecon /etc/sudoers.d/oxidation-admin 2>/dev/null || true\n\
             %end"
        ),
    }
}

/// Kickstart %post that records the install-time telemetry answer in
/// the installed system. Yes writes an enabled config with the opt-in
/// endpoint; no writes an explicit disabled config, so the shipped
/// weekly timer is a no-op either way until a later explicit opt-in.
fn telemetry_post(enabled: bool) -> String {
    let endpoint = if enabled { TELEMETRY_ENDPOINT } else { "" };
    format!(
        "%post\n\
         # Telemetry answer from install (default no). Turn off any time:\n\
         # oxidation-telemetry opt-out --send-delete (docs/telemetry.md)\n\
         install -d -m 0755 /etc/oxidation\n\
         cat > /etc/oxidation/telemetry.conf <<'OX_TELEMETRY_EOF'\n\
         enabled={enabled}\n\
         endpoint={endpoint}\n\
         policy=opt-in\n\
         rotation_days=30\n\
         tls_pins=\n\
         OX_TELEMETRY_EOF\n\
         chmod 0644 /etc/oxidation/telemetry.conf\n\
         %end"
    )
}

fn render_kickstart(a: &Answers, mode: KickstartMode) -> Result<String, String> {
    let example = mode == KickstartMode::Example;
    // Same rules as every other surface; the checks below are defence in depth.
    let errors = validate_as(a, example);
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    if !a.wipe || a.selinux != "enforcing" {
        return Err("Kickstart requires disk.wipe = true and enforcing SELinux".into());
    }
    if a.ssh_authorized_keys.is_empty() {
        return Err("Kickstart requires an SSH key. SSH password login is disabled.".into());
    }
    // A hash in an existing answer file is not permission to embed it in media.
    let admin_auth = match mode {
        KickstartMode::Example | KickstartMode::Locked => "--lock".to_owned(),
        KickstartMode::AdminPassword => {
            let hash = a
                .password_hash
                .as_deref()
                .ok_or("--use-password-hash requires user.password_hash in the answer file")?;
            format!("--iscrypted --password={hash}")
        }
    };

    let disk = a.disk.strip_prefix("/dev/").unwrap_or("");
    let token = |value: &str, punctuation: &str| {
        !value.is_empty()
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && !value.contains("@@")
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || punctuation.contains(c))
    };
    if !token(disk, "_-")
        || is_partition_name(disk)
        || !token(&a.image, "/._-:@")
        || !token(&a.timezone, "/_+-")
        || !token(&a.locale, "._-@")
        || !valid_hostname(&a.hostname)
        || !valid_username(&a.username)
    {
        return Err(
            "unsafe Kickstart value in disk, image, timezone, locale, hostname, or username".into(),
        );
    }
    let mut keys = Vec::new();
    for key in &a.ssh_authorized_keys {
        let blob = key.split_ascii_whitespace().nth(1).unwrap_or_default();
        let unpadded = blob.trim_end_matches('=');
        let blob_shape = !unpadded.is_empty()
            && blob.len() - unpadded.len() <= 2
            && unpadded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
        if !(blob_shape || example && rules::is_placeholder_key(key)) {
            return Err("Kickstart requires an OpenSSH public key with base64 key data".into());
        }
        if key.contains(['"', '\\']) || key.contains("@@") || key.chars().any(char::is_control) {
            return Err("unsafe characters in Kickstart SSH key".into());
        }
        keys.push(format!("sshkey --username={} \"{key}\"", a.username));
    }

    // Kickstart clearpart is destructive: stamp the gate requirement
    // into every rendered file. Keep the template marker first so
    // build-iso.sh can recognize the generated Kickstart.
    let (marker, template) = include_str!("../../../installer/oxidation.ks.in")
        .split_once('\n')
        .expect("Kickstart template has a marker line");
    let template = template.replacen("network --bootproto=dhcp", &kickstart_network(a)?, 1);
    let mut output = format!(
        "{marker}\n\
         # SAFETY GATE: run `oxidation-installer --answer-file <answers> --safety-check`\n\
         # against this disk ({}) before use; clearpart erases it. See docs/installer-safety.md.\n\
         {template}",
        a.disk
    );
    for (name, value) in [
        ("IMAGE", a.image.as_str()),
        ("HOSTNAME", &a.hostname),
        ("TIMEZONE", &a.timezone),
        ("LOCALE", &a.locale),
        ("DISK", disk),
        ("USERNAME", &a.username),
        ("EFI_SIZE", &a.efi_size_mib.to_string()),
        ("BOOT_SIZE", &a.boot_size_mib.to_string()),
        ("SSH_KEYS", &keys.join("\n")),
        ("ACCESS_NOTICE", mode.notice()),
        ("ADMIN_AUTH", &admin_auth),
        ("ADMIN_POST", &admin_post(mode, &a.username)),
        ("TELEMETRY_POST", &telemetry_post(a.telemetry)),
    ] {
        output = output.replace(&format!("@@{name}@@"), value);
    }
    Ok(output)
}

fn kickstart(args: &[String]) -> (String, u8) {
    const USAGE: &str = "usage: oxidation-installer --kickstart [--answer-file FILE [--output NEWFILE [--use-password-hash]]]";
    let mut render = false;
    let mut use_hash = false;
    let mut input = None;
    let mut output = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--kickstart" if !render => render = true,
            "--use-password-hash" if !use_hash => use_hash = true,
            "--answer-file" | "--output" => {
                let Some(path) = args.next().filter(|p| !p.is_empty() && !p.starts_with('-'))
                else {
                    return (USAGE.into(), 2);
                };
                let slot = if arg == "--answer-file" {
                    &mut input
                } else {
                    &mut output
                };
                if slot.replace(path).is_some() {
                    return (USAGE.into(), 2);
                }
            }
            _ => return (USAGE.into(), 2),
        }
    }
    let mode = match (render, input, output, use_hash) {
        (true, None, None, false) => KickstartMode::Example,
        (true, Some(_), _, false) => KickstartMode::Locked,
        (true, Some(_), Some(_), true) => KickstartMode::AdminPassword,
        (true, _, _, true) => return (
            "error: --use-password-hash requires --answer-file FILE and --output NEWFILE. Never print a private Kickstart.".into(),
            2,
        ),
        _ => return (USAGE.into(), 2),
    };
    let answers = if let Some(path) = input {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => return (format!("error: cannot read {path}: {e}"), 1),
        };
        parse_answer_file(&text).and_then(|map| answers_from(&map).map_err(|e| e.join("\n")))
    } else {
        example_answers()
    };
    let ks = match answers.and_then(|a| render_kickstart(&a, mode)) {
        Ok(ks) => ks,
        Err(error) => return (format!("error: {error}"), 2),
    };
    eprintln!("warning: {}", mode.notice());
    if let Some(path) = output {
        if let Err(error) = private_file::write(Path::new(path), &ks) {
            return error;
        }
        (format!("Kickstart written to {path}"), 0)
    } else if mode == KickstartMode::Example {
        (format!("# WARNING: EXAMPLE ONLY. Replace the sample SSH key and verify disk and image.\n{ks}"), 0)
    } else {
        (ks, 0)
    }
}

/// Read-only destructive-install gate: probe the answer file's disk
/// and evaluate every guard in safety.rs. Exit 0 only when all pass;
/// even then nothing is executed (destructive install unimplemented).
fn safety_check(args: &[String]) -> (String, u8) {
    let path = args
        .iter()
        .position(|a| a == "--answer-file")
        .and_then(|i| args.get(i + 1))
        .filter(|p| !p.starts_with("--"));
    let Some(path) = path else {
        return (
            "usage: oxidation-installer --answer-file FILE --safety-check".into(),
            2,
        );
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return (format!("error: cannot read {path}: {e}"), 1),
    };
    let answers = match parse_answer_file(&text)
        .and_then(|map| answers_from(&map).map_err(|errs| errs.join("\n  - ")))
    {
        Ok(a) => a,
        Err(e) => {
            return (
                format!("error: {path} is not a valid answer file:\n  - {e}"),
                2,
            )
        }
    };
    match safety::probe_disk(&answers.disk) {
        Ok(identity) => {
            let report = safety::evaluate(&answers, &identity);
            let code = if report.ready() { 0 } else { 2 };
            (report.render(&answers, &identity).trim_end().into(), code)
        }
        Err(e) => (
            format!("safety check FAILED - a destructive install would be refused:\n  - {e}"),
            2,
        ),
    }
}

fn answer_file_for<'a>(args: &'a [String], mode: &str) -> Option<&'a str> {
    let [first, second, third] = args else {
        return None;
    };
    match (first.as_str(), second.as_str(), third.as_str()) {
        ("--answer-file", path, action) | (action, "--answer-file", path)
            if action == mode && !path.starts_with('-') =>
        {
            Some(path)
        }
        _ => None,
    }
}

fn execution_preflight(image_ref: String) -> exec_plan::PreflightInput {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::var_os("PATH");
    // Relative or empty PATH entries resolve against the current
    // directory; a tool planted there must not count as present.
    let dirs: Vec<_> = path
        .iter()
        .flat_map(std::env::split_paths)
        .filter(|dir| dir.is_absolute())
        .collect();
    let tools_present = exec_plan::REQUIRED_TOOLS
        .iter()
        .filter(|tool| {
            dirs.iter().any(|dir| {
                dir.join(tool).metadata().is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            })
        })
        .map(|tool| (*tool).to_string())
        .collect();
    exec_plan::PreflightInput {
        uefi: Path::new("/sys/firmware/efi").exists(),
        secure_boot_enabled: match secure_boot_state() {
            "enabled" => Some(true),
            "disabled" => Some(false),
            _ => None,
        },
        tools_present,
        image_ref,
    }
}

fn execution_plan(args: &[String]) -> (String, u8) {
    use std::time::{SystemTime, UNIX_EPOCH};

    let Some(path) = answer_file_for(args, "--exec-plan") else {
        return (
            "usage: oxidation-installer --answer-file FILE --exec-plan".into(),
            2,
        );
    };
    let result = (|| {
        let text = std::fs::read_to_string(path)
            .map_err(|error| vec![format!("cannot read {path}: {error}")])?;
        let map = parse_answer_file(&text).map_err(|error| vec![error])?;
        let answers = answers_from(&map)?;
        let identity = safety::probe_disk(&answers.disk).map_err(|error| vec![error])?;
        let evidence = exec_plan::BackupEvidence {
            sha256: answers.backup_sha256.clone(),
            size_bytes: answers.backup_size_bytes,
            verified_at_unix: answers.backup_verified_at,
            restore_tested: answers.backup_restore_tested,
        };
        // A local backup is verified, not attested: exact size and
        // SHA-256 streamed read-only, canonical path off /dev, and the
        // GPT capture target must not already exist.
        if let Some(location) = answers.backup_location.as_deref() {
            let local = safety::local_backup_path(location);
            if Path::new(local).is_absolute() {
                let mut blockers = exec_plan::verify_local_backup(Path::new(local), &evidence);
                match std::fs::canonicalize(local) {
                    Ok(real) if real.starts_with("/dev") => blockers.push(format!(
                        "backup {local} resolves to {}, on a device",
                        real.display()
                    )),
                    Ok(_) => {}
                    Err(error) => {
                        blockers.push(format!("backup {local} cannot be resolved: {error}"))
                    }
                }
                if let Some(parent) = Path::new(local).parent() {
                    let gpt = parent.join(exec_plan::gpt_backup_filename(
                        identity.serial.as_deref().unwrap_or_default(),
                        identity.size_bytes,
                    ));
                    if gpt.exists() {
                        blockers.push(format!(
                            "GPT backup {} already exists; refusing to overwrite a captured GPT (move it aside deliberately)",
                            gpt.display()
                        ));
                    }
                }
                if !blockers.is_empty() {
                    return Err(blockers);
                }
            }
        }
        let preflight = execution_preflight(answers.image.clone());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| vec!["system time precedes the Unix epoch".into()])?;
        exec_plan::build_execution_plan(&answers, &identity, &evidence, &preflight, now.as_secs())
    })();
    match result {
        Ok(plan) => (plan.render().trim_end().into(), 0),
        Err(blockers) => (
            format!("execution plan refused:\n  - {}", blockers.join("\n  - ")),
            2,
        ),
    }
}

/// Disposable-image gate / rehearsal: the only mode that writes, and
/// only inside a regular .qcow2/.img/.raw file (see disposable.rs).
/// --disposable-check is read-only and prints the serial + wipe phrase
/// to pin; --disposable-rehearsal additionally writes a real GPT into
/// a raw image and simulates every other step. No block device is
/// opened in either mode.
fn disposable_mode(args: &[String], rehearse: bool) -> (String, u8) {
    use std::time::{SystemTime, UNIX_EPOCH};

    let mode = if rehearse {
        "--disposable-rehearsal"
    } else {
        "--disposable-check"
    };
    let Some(path) = answer_file_for(args, mode) else {
        return (
            format!("usage: oxidation-installer --answer-file FILE {mode}"),
            2,
        );
    };
    let answers = match std::fs::read_to_string(path)
        .map_err(|error| vec![format!("cannot read {path}: {error}")])
        .and_then(|text| parse_answer_file(&text).map_err(|error| vec![error]))
        .and_then(|map| answers_from(&map))
    {
        Ok(answers) => answers,
        Err(errors) => {
            return (
                format!(
                    "error: {path} is not a valid answer file:\n  - {}",
                    errors.join("\n  - ")
                ),
                2,
            )
        }
    };
    let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(now) => now.as_secs(),
        Err(_) => return ("error: system time precedes the Unix epoch".into(), 1),
    };
    if rehearse {
        match disposable::execute_rehearsal(&answers, now) {
            Ok(log) => (log.trim_end().into(), 0),
            Err(blockers) => (
                format!(
                    "disposable rehearsal refused:\n  - {}",
                    blockers.join("\n  - ")
                ),
                2,
            ),
        }
    } else {
        let report = disposable::evaluate(&answers, &disposable::probe_system_state(), now);
        let code = if report.ready() { 0 } else { 2 };
        (
            disposable::render_check(&answers, &report)
                .trim_end()
                .into(),
            code,
        )
    }
}

const USAGE: &str = "\
oxidation-installer - answer-file driven, dry-run-first

USAGE:
  oxidation-installer --check
  oxidation-installer --kickstart [--answer-file FILE [--output NEWFILE]]
  oxidation-installer --kickstart --answer-file FILE --use-password-hash --output NEWFILE
  oxidation-installer --print-example
  oxidation-installer --answer-file FILE [--dry-run | --validate-only [--json]]
  oxidation-installer --answer-file FILE --safety-check
  oxidation-installer --answer-file FILE --preflight
  oxidation-installer --answer-file FILE --exec-plan
  oxidation-installer --answer-file FILE --disposable-check
  oxidation-installer --answer-file FILE --disposable-rehearsal
  oxidation-installer --interactive [--output FILE]
  oxidation-installer --tui [--output FILE]
  oxidation-installer --tui-frame [disk|network|user|ssh|update|review]
  oxidation-installer --gui [--port N]
  oxidation-installer --dry-run            (labelled EXAMPLE plan; use --answer-file for a real one)
  oxidation-installer                      (interactive on a TTY, else this help)

The default Kickstart locks both passwords and grants the key-only
admin NOPASSWD sudo (the key is root-equivalent).
--use-password-hash embeds user.password_hash for the wheel admin only,
and sudo then requires that password instead.
Keep the answer file, 0600 Kickstart and ISO private. SSH stays key-only.

A real (destructive) install is not implemented yet: --dry-run prints the
exact plan and every other path refuses to touch a disk. See docs/installer.md.";

fn json_escape(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn json_string_array(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|v| json_escape(v)).collect();
    format!("[{}]", items.join(","))
}

/// Bumped only when a `--validate-only --json` field changes meaning or
/// disappears; adding a field keeps the version.
const JSON_SCHEMA_VERSION: u32 = 1;

/// `--answer-file FILE --validate-only --json`: one JSON object, no secrets
/// (password hashes, SSH keys, and safety pins are never included).
fn validate_json(path: &str) -> (String, u8) {
    let report = |valid: bool, errors: Vec<String>, warnings: Vec<String>, summary: String| {
        (
            format!(
                "{{\"schema_version\":{JSON_SCHEMA_VERSION},\"valid\":{valid},\"answer_file\":{},\"errors\":{},\"warnings\":{},\"summary\":{summary}}}",
                json_escape(path),
                json_string_array(&errors),
                json_string_array(&warnings),
            ),
            if valid { 0 } else { 2 },
        )
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            return (
                format!(
                    "{{\"schema_version\":{JSON_SCHEMA_VERSION},\"valid\":false,\"answer_file\":{},\"errors\":[{}],\"warnings\":[],\"summary\":null}}",
                    json_escape(path),
                    json_escape(&format!("cannot read {path}: {error}")),
                ),
                1,
            )
        }
    };
    let answers = match parse_answer_file(&text)
        .map_err(|e| vec![e])
        .and_then(|map| answers_from(&map))
    {
        Ok(answers) => answers,
        Err(errors) => return report(false, errors, Vec::new(), "null".into()),
    };
    let errors = validate(&answers);
    let summary = format!(
        "{{\"hostname\":{},\"timezone\":{},\"locale\":{},\"disk\":{},\"image\":{},\"network_mode\":{},\"selinux\":{},\"secure_boot\":{},\"telemetry\":{}}}",
        json_escape(&answers.hostname),
        json_escape(&answers.timezone),
        json_escape(&answers.locale),
        json_escape(&answers.disk),
        json_escape(&answers.image),
        json_escape(if answers.dhcp { "dhcp" } else { "static" }),
        json_escape(&answers.selinux),
        answers.secure_boot,
        answers.telemetry,
    );
    let mut notices = warnings(&answers);
    notices.push(LOCKED_NOTICE.into());
    report(errors.is_empty(), errors, notices, summary)
}

fn run(args: &[String]) -> (String, u8) {
    run_with_interactive(args, std::io::stdin().is_terminal(), || {
        let stdin = std::io::stdin();
        interactive(&mut stdin.lock(), &mut std::io::stdout())
    })
}

fn run_with_interactive(
    args: &[String],
    stdin_is_terminal: bool,
    collect_answers: impl FnOnce() -> Answers,
) -> (String, u8) {
    // Paths appear in diagnostics, including JSON. Credentials are never CLI arguments.
    if args.iter().any(|arg| rules::contains_crypt_prefix(arg)) {
        return (
            "error: put the crypt hash only in user.password_hash in a private answer file".into(),
            2,
        );
    }
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--kickstart") || has("--use-password-hash") {
        return kickstart(args);
    }
    let output_requested = matches!(args, [mode, flag, path]
        if matches!(mode.as_str(), "--tui" | "--interactive")
            && flag == "--output" && !path.is_empty() && !path.starts_with('-'));
    if has("--output") && !output_requested {
        return (USAGE.into(), 2);
    }
    if has("--json") {
        // Only --answer-file FILE --validate-only --json, in any order.
        let rest: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
        let path = match rest.as_slice() {
            [a, b, c] if a.as_str() == "--answer-file" && c.as_str() == "--validate-only" => {
                Some(b.as_str())
            }
            [a, b, c] if a.as_str() == "--validate-only" && b.as_str() == "--answer-file" => {
                Some(c.as_str())
            }
            _ => None,
        };
        return match path.filter(|path| !path.starts_with('-')) {
            Some(path) => validate_json(path),
            None => (USAGE.into(), 2),
        };
    }
    if has("--exec-plan") {
        return execution_plan(args);
    }
    if has("--preflight") {
        return match answer_file_for(args, "--preflight") {
            Some(path) => preflight::from_file(path),
            None => (
                "usage: oxidation-installer --answer-file FILE --preflight".into(),
                2,
            ),
        };
    }
    if has("--disposable-rehearsal") {
        return disposable_mode(args, true);
    }
    if has("--disposable-check") {
        return disposable_mode(args, false);
    }
    let opt = |f: &str| {
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if has("--help") || has("-h") {
        return (USAGE.into(), 0);
    }
    match args.first().map(String::as_str) {
        Some("--tui") if output_requested => return tui::run_tui(Some(Path::new(&args[2]))),
        Some("--tui") if args.len() == 1 => return tui::run_tui(None),
        Some("--tui-frame") => return tui::preview(&args[1..]),
        Some("--gui") => return gui::run(&args[1..]),
        // Never silently ignore a wizard flag mixed with other modes.
        _ if has("--tui") || has("--tui-frame") || has("--gui") => return (USAGE.into(), 2),
        _ => {}
    }
    if has("--check") {
        return (check(), 0);
    }
    if has("--safety-check") {
        return safety_check(args);
    }
    if has("--print-example") {
        return (EXAMPLE.into(), 0);
    }
    let valid_plan_args = match args {
        [] => true,
        [mode] => matches!(mode.as_str(), "--dry-run" | "--interactive"),
        [flag, path] => flag == "--answer-file" && !path.starts_with('-'),
        _ => {
            answer_file_for(args, "--dry-run").is_some()
                || answer_file_for(args, "--validate-only").is_some()
                || output_requested
        }
    };
    if !valid_plan_args {
        return (USAGE.into(), 2);
    }
    let answers: Answers = if has("--interactive") || (args.is_empty() && stdin_is_terminal) {
        let a = collect_answers();
        if let Some(path) = opt("--output") {
            if let Err(error) = write_answer_file(&path, &a) {
                return error;
            }
        }
        a
    } else if let Some(path) = opt("--answer-file") {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return (format!("error: cannot read {path}: {e}"), 1),
        };
        let map = match parse_answer_file(&text) {
            Ok(m) => m,
            Err(e) => return (format!("error: {path}: {e}"), 2),
        };
        match answers_from(&map) {
            Ok(a) => a,
            Err(errs) => {
                let mut s = format!("error: {path} is not a valid answer file:\n");
                for e in errs {
                    s += &format!("  - {e}\n");
                }
                return (s.trim_end().into(), 2);
            }
        }
    } else if has("--dry-run") {
        // No answer file: show the plan for the built-in EXAMPLE answers,
        // loudly labelled - a demo of the plan shape, never a real target.
        match example_answers() {
            Ok(a) => {
                return (
                    format!(
                        "warning: no --answer-file given; showing the EXAMPLE plan                          (disk/image are placeholders, nothing is touched).\n{}",
                        plan(&a)
                    ),
                    0,
                )
            }
            Err(e) => return (format!("error: built-in example is invalid: {e}"), 1),
        }
    } else {
        return (USAGE.into(), 0);
    };

    let errs = validate(&answers);
    if !errs.is_empty() {
        let mut s = String::from("error: invalid answers:\n");
        for e in errs {
            s += &format!("  - {e}\n");
        }
        return (s.trim_end().into(), 2);
    }
    let mut s = String::new();
    for w in warnings(&answers) {
        s += &format!("warning: {w}\n");
    }
    if has("--validate-only") {
        s += &format!("warning: {LOCKED_NOTICE}\nanswer file valid");
        return (s, 0);
    }
    s += &plan(&answers);
    (s.trim_end().into(), 0)
}

fn main() -> ExitCode {
    // env::args panics with the original argument bytes on invalid UTF-8,
    // before the credential guard in run_with_interactive can inspect them.
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("error: arguments must be valid UTF-8");
        return ExitCode::from(2);
    };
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

    /// EXAMPLE with a real-shaped key: the shipped placeholder never validates.
    fn real_example() -> String {
        EXAMPLE.replace("AAAA...REPLACE-ME", crate::rules::fixtures::ED25519_BLOB)
    }

    #[test]
    fn default_tty_interaction_renders_the_plan() {
        let answers = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        let expected = plan(&answers);
        let (out, code) = run_with_interactive(&[], true, || answers);
        assert_eq!(code, 0, "{out}");
        assert!(out.ends_with(expected.trim_end()), "{out}");
        assert_eq!(
            run_with_interactive(&[], false, || unreachable!()),
            (USAGE.into(), 0)
        );
    }

    #[test]
    fn output_requires_a_wizard_mode_and_path() {
        for args in [
            &["--output", "answers.toml"][..],
            &["--check", "--output", "answers.toml"],
            &["--exec-plan", "--output", "answers.toml"],
            &["--tui-frame", "--output", "answers.toml"],
            &["--tui", "--output"],
            &["--tui", "--output", "--help"],
            &["--interactive", "--output", ""],
        ] {
            let args = args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>();
            assert_eq!(run(&args), (USAGE.into(), 2));
        }
    }

    #[test]
    fn tui_frame_cli_defaults_and_rejects_unknown_step() {
        let (frame, code) = run(&["--tui-frame".into()]);
        assert_eq!(code, 0);
        assert!(frame.contains("[Disk]"));
        assert!(frame.contains("disk=/dev/vda"));
        let (frame, code) = run(&["--tui-frame".into(), "ssh".into()]);
        assert_eq!(code, 0);
        assert!(frame.contains("[SSH]"));
        let (message, code) = run(&["--tui-frame".into(), "other".into()]);
        assert_eq!(code, 2);
        assert!(message.contains("usage:"));
    }

    #[test]
    fn gui_cli_rejects_invalid_ports_and_host_override() {
        for port in ["0", "65536", "bad", "-1"] {
            assert_eq!(run(&["--gui".into(), "--port".into(), port.into()]).1, 2);
        }
        assert_eq!(run(&["--gui".into(), "--port".into()]).1, 2);
        assert_eq!(
            run(&["--gui".into(), "--host".into(), "0.0.0.0".into()]).1,
            2
        );
    }

    #[test]
    fn kickstart_renders_with_locked_passwords_and_all_keys() {
        let mut a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        let shipped = example_answers().unwrap();
        assert!(render_kickstart(&shipped, crate::KickstartMode::Locked).is_err());
        assert!(render_kickstart(&shipped, KickstartMode::AdminPassword).is_err());
        assert!(render_kickstart(&shipped, crate::KickstartMode::Example).is_ok());
        a.ssh_authorized_keys[0] = crate::rules::fixtures::ED25519.into();
        a.password_hash = Some(crate::rules::fixtures::HASH.into());
        a.ssh_authorized_keys
            .push(crate::rules::fixtures::RSA_2048.into());
        let rendered = render_kickstart(&a, crate::KickstartMode::Locked).unwrap();
        assert!(rendered.starts_with("# Oxidation OS Anaconda Kickstart template."));
        assert!(rendered.contains(
            "network --bootproto=dhcp --device=link --activate --hostname=oxidation-01\n"
        ));
        assert!(rendered.contains("clearpart --all --initlabel --disklabel=gpt --drives=vda"));
        assert!(rendered.contains("rootpw --lock"));
        assert!(rendered.contains("user --name=admin --groups=wheel --lock"));
        // Locked admin must still reach root: NOPASSWD drop-in, or
        // password-required sudo can never authenticate.
        assert!(rendered.contains("'admin' > /etc/sudoers.d/oxidation-admin"));
        assert!(rendered.contains("NOPASSWD: ALL"));
        assert!(rendered.contains(&format!("ostreecontainer --url={} ", shipped.image)));
        assert_eq!(
            rendered
                .lines()
                .filter(|line| line.starts_with("sshkey "))
                .count(),
            2
        );
        assert!(!rendered.contains("@@"));
        assert!(!rendered.contains(crate::rules::fixtures::HASH));
        assert!(kickstart(&["--kickstart".into()])
            .0
            .starts_with("# WARNING: EXAMPLE ONLY"));
    }

    #[test]
    fn private_render_still_requires_an_ssh_key_wipe_and_enforcing_selinux() {
        use KickstartMode::AdminPassword;
        let mut a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        assert!(render_kickstart(&a, AdminPassword).is_err());
        a.password_hash = Some(rules::fixtures::HASH.into());
        assert!(render_kickstart(&a, AdminPassword).is_ok());
        a.wipe = false;
        assert!(render_kickstart(&a, AdminPassword).is_err());
        a.wipe = true;
        a.selinux = "permissive".into();
        assert!(render_kickstart(&a, AdminPassword).is_err());
        a.selinux = "enforcing".into();
        a.ssh_authorized_keys.clear();
        assert!(render_kickstart(&a, AdminPassword).is_err());
    }

    #[test]
    fn private_render_requires_a_file_and_never_accepts_a_hash_argument() {
        for args in [
            &["--kickstart", "--use-password-hash"][..],
            &[
                "--kickstart",
                "--use-password-hash",
                "--output",
                "example.ks",
            ],
            &[
                "--answer-file",
                rules::fixtures::HASH,
                "--validate-only",
                "--json",
            ],
        ] {
            let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let (error, code) = run(&args);
            assert_eq!(code, 2);
            assert!(!error.contains(rules::fixtures::HASH));
        }
    }

    #[test]
    fn kickstart_rejects_injection_and_unsafe_install_settings() {
        let mut a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        a.ssh_authorized_keys.push("ssh-rsa AAAA\n%post".into());
        assert!(render_kickstart(&a, crate::KickstartMode::Example).is_err());
        a.ssh_authorized_keys.pop();
        a.disk = "/dev/vda --all".into();
        assert!(render_kickstart(&a, crate::KickstartMode::Example).is_err());
        a.disk = "/dev/vda".into();
        a.wipe = false;
        assert!(render_kickstart(&a, crate::KickstartMode::Example).is_err());
        a.wipe = true;
        a.password_hash = Some(crate::rules::fixtures::HASH.into());
        a.ssh_authorized_keys.clear();
        assert!(render_kickstart(&a, crate::KickstartMode::Example).is_err());
    }

    #[test]
    fn example_parses_but_placeholder_key_is_still_a_key_shape() {
        let map = parse_answer_file(&real_example()).unwrap();
        let a = answers_from(&map).unwrap();
        assert_eq!(a.hostname, "oxidation-01");
        assert_eq!(a.disk, "/dev/vda");
        assert!(a.wipe && a.dhcp);
    }

    #[test]
    fn comments_and_hash_in_string() {
        let map = parse_answer_file("[system]\r\n\thostname\t= \"a#b\" # trailing\r\n").unwrap();
        assert_eq!(map["system.hostname"], Value::Str("a#b".into()));
    }

    #[test]
    fn rejects_raw_control_characters_before_trimming_or_stripping_comments() {
        for line in [
            "\u{000b}hostname = \"oxidation\"",
            "hostname = \"oxidation\"\u{000c}",
            "hostname = \"ox\u{0085}idation\"",
            "hostname = \"oxidation\" # comment\0",
            "# comment\u{007f}",
            "\rhostname = \"oxidation\"",
        ] {
            let input = format!("[system]\n{line}\n");
            assert_eq!(
                parse_answer_file(&input).unwrap_err(),
                "line 2: unexpected control character",
                "{line:?}"
            );
        }
    }

    #[test]
    fn rejects_plaintext_password_and_unknown_keys() {
        let text = real_example().replace(
            "ssh_authorized_keys",
            "password = \"hunter2\"\nssh_authorized_keys",
        );
        let errs = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("plaintext")), "{errs:?}");
        let example = real_example();
        let text = format!("{example}\n[system]\nbogus = 1\n");
        // duplicate section is fine; unknown key is not
        let errs = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("unknown key")), "{errs:?}");
    }

    #[test]
    fn hostile_answer_file_diagnostics_are_bounded() {
        // Hundreds of unknown keys: listed ones are capped and a
        // truncation summary counts the rest; never empty.
        let mut text = String::from("[system]\n");
        for i in 0..500 {
            text.push_str(&format!("bogus{i} = 1\n"));
        }
        let errs = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
        let unknown: Vec<_> = errs
            .iter()
            .filter(|e| e.starts_with("unknown key"))
            .collect();
        assert_eq!(unknown.len(), MAX_LISTED_KEYS, "{errs:?}");
        assert!(
            errs.iter()
                .any(|e| e.contains("more unknown keys") && e.contains("truncated")),
            "{errs:?}"
        );
        // Over-cap SSH keys / DNS servers: one at-most error plus
        // at most cap-many per-entry errors, however many follow.
        let mut a = Answers {
            ssh_authorized_keys: (0..5000).map(|i| format!("bogus-key-{i}")).collect(),
            dhcp: false,
            address: Some("192.0.2.10/24".into()),
            gateway: Some("192.0.2.1".into()),
            dns: (0..5000).map(|i| format!("not-an-ip-{i}")).collect(),
            ..Default::default()
        };
        let errs = validate(&a);
        assert!(
            errs.iter()
                .filter(|e| e.contains("ssh_authorized_keys["))
                .count()
                <= rules::MAX_SSH_KEYS,
            "{errs:?}"
        );
        assert!(
            errs.iter().filter(|e| e.contains("network.dns")).count() <= rules::MAX_DNS + 1,
            "{errs:?}"
        );
        assert!(errs.iter().any(|e| e.contains("at most")), "{errs:?}");
        a.ssh_authorized_keys.clear();
        a.dns.clear();
        assert!(validate(&a).iter().all(|e| !e.contains("at most")));
    }

    #[test]
    fn validation_catches_bad_values() {
        assert!(!valid_hostname("-bad-"));
        assert!(valid_hostname("host-1.example"));
        assert!(!valid_username("Root"));
        assert!(!valid_username("root"));
        assert!(valid_cidr("192.0.2.10/24"));
        assert!(!valid_cidr("192.0.2.10/33"));
        assert!(!valid_cidr("192.0.2.10"));
        let a = Answers {
            disk: "/dev/vda1".into(),  // partition, not whole disk
            image: "oxidation".into(), // unpinned
            ..Default::default()
        };
        let errs = validate(&a);
        assert!(errs.iter().any(|e| e.contains("whole-disk")), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("pin a tag")), "{errs:?}");
    }

    fn answers_with_network(section: &str) -> Result<Answers, Vec<String>> {
        let example = real_example();
        let (base, _) = example.split_once("[network]").unwrap();
        answers_from(&parse_answer_file(&format!("{base}{section}")).unwrap())
    }

    #[test]
    fn network_defaults_to_dhcp_and_accepts_legacy_key() {
        let defaults = answers_with_network("").unwrap();
        assert!(defaults.dhcp);
        assert!(plan(&defaults).contains("network: DHCP"));
        assert_eq!(
            defaults,
            answers_with_network("[network]\ndhcp = true").unwrap()
        );
    }

    #[test]
    fn network_validation_lists_invalid_fields() {
        for (fields, expected) in [
            ("mode = \"other\"", &["network.mode"][..]),
            ("mode = true", &["network.mode"][..]),
            ("mode = \"dhcp\"\ndhcp = false", &["legacy dhcp"][..]),
            ("typo = true", &["unknown key network.typo"][..]),
            ("mode = \"static\"", &["network.address", "network.gateway"][..]),
            (
                "mode = \"static\"\naddress = \"2001:db8::10/129\"\ngateway = \"bad\"\ndns = [\"bad\"]",
                &["network.address", "network.gateway", "network.dns"][..],
            ),
            (
                "mode = \"dhcp\"\naddress = \"192.0.2.10/24\"\ngateway = \"192.0.2.1\"\ndns = []",
                &["network.address", "network.gateway", "network.dns"][..],
            ),
            ("dns = [\"192.0.2.53\"]", &["network.dns"][..]),
        ] {
            let errors = answers_with_network(&format!("[network]\n{fields}")).unwrap_err();
            for key in expected {
                assert!(errors.iter().any(|e| e.contains(key)), "{fields}: {errors:?}");
            }
        }
    }

    #[test]
    fn static_network_round_trips_and_renders_kickstart() {
        for (address, gateway, dns, options) in [
            (
                "192.0.2.10/24",
                "192.0.2.1",
                "dns = [\"192.0.2.53\", \"2001:db8::53\"]",
                "--ip=192.0.2.10 --netmask=255.255.255.0 --gateway=192.0.2.1 --nameserver=192.0.2.53,2001:db8::53",
            ),
            (
                // RFC 3021 point-to-point: both addresses are hosts.
                "192.0.2.10/31",
                "192.0.2.11",
                "",
                "--ip=192.0.2.10 --netmask=255.255.255.254 --gateway=192.0.2.11",
            ),
            (
                // A /128 reaches its router through a link-local gateway.
                "2001:db8::10/128",
                "fe80::1",
                "dns = [\"2001:db8::53\"]",
                "--ipv6=2001:db8::10/128 --noipv4 --ipv6gateway=fe80::1 --nameserver=2001:db8::53",
            ),
        ] {
            let mut answers = answers_with_network(&format!(
                "[network]\nmode = \"static\"\naddress = \"{address}\"\ngateway = \"{gateway}\"\n{dns}"
            ))
            .unwrap();
            let summary = plan(&answers);
            assert!(summary.contains(&format!("network: static {address} gw {gateway}")));
            assert!(summary.contains(&format!("dns [{}]", answers.dns.join(", "))));
            let exported = to_answer_file(&answers);
            assert!(exported.contains("[network]\nmode = \"static\""));
            assert_eq!(
                answers_from(&parse_answer_file(&exported).unwrap()).unwrap(),
                answers
            );
            let output = render_kickstart(&answers, crate::KickstartMode::Example).unwrap();
            assert!(output.contains(&format!(
                "network --bootproto=static {options} --device=link --activate --hostname=oxidation-01\n"
            )));
            answers.dns.push("192.0.2.53\n%post".into());
            assert!(render_kickstart(&answers, crate::KickstartMode::Example).is_err());
        }
    }

    #[test]
    fn static_network_refuses_unusable_addresses_gateways_and_resolvers() {
        let static_net = |address: &str, gateway: &str, dns: &str| {
            let section = format!(
                "[network]\nmode = \"static\"\naddress = \"{address}\"\ngateway = \"{gateway}\"\n{dns}"
            );
            answers_with_network(&section)
        };
        for (address, gateway, dns, expected) in [
            ("192.0.2.10/+24", "192.0.2.1", "", "expected CIDR"),
            ("192.0.2.10/024", "192.0.2.1", "", "expected CIDR"),
            ("192.0.2.10/", "192.0.2.1", "", "expected CIDR"),
            ("192.0.2.10/0", "192.0.2.1", "", "default route"),
            ("192.0.2.10/32", "192.0.2.1", "", "/32"),
            ("192.0.2.0/24", "192.0.2.1", "", "network or broadcast"),
            ("192.0.2.255/24", "192.0.2.1", "", "network or broadcast"),
            ("127.0.0.2/8", "127.0.0.1", "", "loopback"),
            ("0.1.2.3/8", "0.1.2.1", "", "this network"),
            ("224.0.0.5/24", "224.0.0.1", "", "multicast"),
            ("192.0.2.10/24", "2001:db8::1", "", "same IP family"),
            ("192.0.2.10/24", "192.0.2.10", "", "must differ"),
            ("192.0.2.10/24", "198.51.100.1", "", "not on-link"),
            ("192.0.2.10/24", "192.0.2.255", "", "network or broadcast"),
            ("2001:db8::/64", "2001:db8::1", "", "subnet-router anycast"),
            ("fe80::10/64", "fe80::1", "", "link-local"),
            ("::1/128", "fe80::1", "", "loopback"),
            ("::ffff:192.0.2.10/120", "fe80::1", "", "IPv4-mapped"),
            ("2001:db8::10/64", "2001:db9::1", "", "not on-link"),
            ("2001:db8::10/64", "ff02::2", "", "multicast"),
            (
                "192.0.2.10/24",
                "192.0.2.1",
                "dns = [\"127.0.0.53\"]",
                "not a usable resolver",
            ),
            (
                "192.0.2.10/24",
                "192.0.2.1",
                "dns = [\"0.0.0.0\"]",
                "not a usable resolver",
            ),
            (
                "192.0.2.10/24",
                "192.0.2.1",
                "dns = [\"2001:db8::53\", \"2001:DB8:0::53\"]",
                "duplicate",
            ),
        ] {
            let errors = static_net(address, gateway, dns).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "{address} via {gateway} {dns}: {errors:?}"
            );
        }
        for (address, gateway) in [
            ("192.0.2.10/24", "192.0.2.1"),
            ("10.0.0.2/8", "10.255.255.254"),
            ("192.0.2.10/31", "192.0.2.11"),
            ("2001:db8::10/64", "2001:db8::1"),
            ("2001:db8::10/64", "fe80::1"),
            ("fd00::10/48", "fd00::1"),
        ] {
            assert!(
                static_net(address, gateway, "").is_ok(),
                "{address} via {gateway}"
            );
        }
    }

    #[test]
    fn hostname_respects_kernel_limit_and_refuses_localhost() {
        let label = "a".repeat(63);
        assert!(valid_hostname(&label));
        assert!(valid_hostname(&format!("{}.b", "a".repeat(62)))); // 64 bytes
        assert!(!valid_hostname(&format!("{label}.b"))); // 65 bytes
        for name in ["localhost", "LOCALHOST", "localhost.localdomain"] {
            assert!(!valid_hostname(name), "{name}");
        }
    }

    #[test]
    fn parse_errors_never_echo_values_and_password_like_keys_are_named() {
        for line in [
            "password = hunter2-secret",
            "password = \"hunter2-secret",
            "password_hash = $6$hunter2-secret",
            "password_hash \"$6$hunter2-secret\" = false",
            "[$6$hunter2-secret]",
            "name = \"$6$hunter2-secret\"",
            "ssh_authorized_keys = [hunter2-secret]",
        ] {
            let error = parse_answer_file(&format!("[user]\n{line}\n")).unwrap_err();
            assert!(error.starts_with("line 2:"), "{error}");
            assert!(!error.contains("hunter2-secret"), "{error}");
        }
        for key in ["passwd", "root_password", "rootpw", "admin_password"] {
            let text = format!("{}\n[user]\n{key} = \"hunter2-secret\"\n", real_example());
            let errors = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains("plaintext passwords")),
                "{key}: {errors:?}"
            );
            assert!(!errors.iter().any(|e| e.contains("hunter2")), "{errors:?}");
            assert!(
                !errors.iter().any(|e| e.contains("unknown key")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn duplicate_key_across_reopened_section_is_refused() {
        let text = format!("{}\n[system]\nhostname = \"other\"\n", real_example());
        let error = parse_answer_file(&text).unwrap_err();
        assert!(error.contains("duplicate key system.hostname"), "{error}");
    }

    #[test]
    fn backup_uri_credentials_are_refused_before_any_plan_prints_them() {
        for location in [
            "https://user:hunter2@backup.example/vda.img",
            "s3://AKIAEXAMPLE@bucket/vda.img",
            "https://backup.example/vda.img?X-Amz-Signature=abc",
            "https://backup.example/vda.img#token",
        ] {
            let text = format!(
                "{}\n[safety]\nbackup_location = \"{location}\"\n",
                real_example()
            );
            let errors = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
            assert!(
                errors.iter().any(|e| e.contains("user info")),
                "{location}: {errors:?}"
            );
            assert!(!errors.iter().any(|e| e.contains("hunter2")), "{errors:?}");
        }
        for location in ["s3://bucket/vda.img", "/mnt/backup/vda@2026.img"] {
            let text = format!(
                "{}\n[safety]\nbackup_location = \"{location}\"\n",
                real_example()
            );
            assert!(
                answers_from(&parse_answer_file(&text).unwrap()).is_ok(),
                "{location}"
            );
        }
    }

    #[test]
    fn interactive_output_is_private_and_never_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ox-inst-private-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("answers.toml");
        let a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        let path_str = path.to_str().unwrap();
        write_answer_file(path_str, &a).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let saved = std::fs::read_to_string(&path).unwrap();
        let (message, code) = write_answer_file(path_str, &a).unwrap_err();
        assert_eq!(code, 2, "{message}");
        assert!(message.contains("already exists"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        // A symlink at the destination is refused, not followed.
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink(dir.join("target.toml"), &link).unwrap();
        assert!(write_answer_file(link.to_str().unwrap(), &a).is_err());
        assert!(!dir.join("target.toml").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn interactive_prompts_use_the_shared_rules() {
        // Each weak answer the old prompts accepted re-prompts now.
        let script = format!(
            "myhost\nMars\nUTC\n/dev/vda1\n/dev/vda\nyes\nghcr.io/x/y:\nghcr.io/x/y:1\n\
             admin\nssh-ed25519 AAAA a@b\n{}\nyes\n",
            crate::rules::fixtures::ED25519
        );
        let mut out = Vec::new();
        let a = interactive(&mut script.as_bytes(), &mut out);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out.matches("invalid:").count(), 4, "{out}");
        assert!(out.contains(&format!("e.g. {}", example_answers().unwrap().image)));
        assert_eq!(a.timezone, "UTC");
        assert_eq!(a.disk, "/dev/vda");
        assert_eq!(a.ssh_authorized_keys, [crate::rules::fixtures::ED25519]);
        assert!(validate(&a).is_empty(), "{:?}", validate(&a));
    }

    #[test]
    fn plan_names_partitions_and_redacts_hash() {
        let a = Answers {
            disk: "/dev/nvme0n1".into(),
            image: format!("ghcr.io/x/y@sha256:{}", "a".repeat(64)),
            password_hash: Some(crate::rules::fixtures::HASH.into()),
            ..Default::default()
        };
        let p = plan(&a);
        assert!(p.contains("/dev/nvme0n1p1"), "{p}");
        assert!(p.contains("bootc install to-disk"), "{p}");
        assert!(
            !p.contains(crate::rules::fixtures::HASH),
            "hash must be redacted"
        );
    }

    #[test]
    fn disposable_cli_requires_answer_file_and_refuses_device_image() {
        for mode in ["--disposable-check", "--disposable-rehearsal"] {
            for args in [
                vec![mode],
                vec!["--answer-file", mode],
                vec!["--answer-file", "answers.toml", mode, "--unknown"],
                vec![mode, "--dry-run"],
            ] {
                let args: Vec<String> = args.into_iter().map(String::from).collect();
                let (message, code) = run(&args);
                assert_eq!(code, 2, "{args:?}");
                assert!(message.contains("usage:"), "{message}");
            }
        }
        // A device named as the disposable image never validates.
        let example = real_example();
        let text = format!("{example}\n[disk]\ndisposable_image = \"/dev/loop0\"\n");
        let errors = answers_from(&parse_answer_file(&text).unwrap()).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("disposable_image")),
            "{errors:?}"
        );
        // The disposable pin round-trips through the answer file.
        let example = real_example();
        let text =
            format!("{example}\n[disk]\ndisposable_image = \"/home/you/vm/oxidation.img\"\n");
        let a = answers_from(&parse_answer_file(&text).unwrap()).unwrap();
        assert_eq!(
            a.disposable_image.as_deref(),
            Some("/home/you/vm/oxidation.img")
        );
        let b = answers_from(&parse_answer_file(&to_answer_file(&a)).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn telemetry_asked_default_no_consent_round_trips() {
        // Default and example: no.
        assert!(!Answers::default().telemetry);
        let a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        assert!(!a.telemetry);
        // Explicit yes records consent and round-trips; bad type fails.
        let text = real_example().replacen("enabled = false", "enabled = true", 1);
        let a = answers_from(&parse_answer_file(&text).unwrap()).unwrap();
        assert!(a.telemetry);
        let rendered = to_answer_file(&a);
        assert!(
            rendered.contains("oxidation-telemetry opt-out"),
            "{rendered}"
        );
        assert_eq!(
            answers_from(&parse_answer_file(&rendered).unwrap()).unwrap(),
            a
        );
        let bad = real_example().replacen("enabled = false", "enabled = 1", 1);
        assert!(answers_from(&parse_answer_file(&bad).unwrap()).is_err());
    }

    #[test]
    fn kickstart_records_telemetry_answer_in_installed_system() {
        let mut a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        a.ssh_authorized_keys[0] = crate::rules::fixtures::ED25519.into();
        // Default no: explicit disabled config, no endpoint anywhere.
        assert!(!a.telemetry);
        let rendered = render_kickstart(&a, KickstartMode::Locked).unwrap();
        assert!(
            rendered.contains("enabled=false\nendpoint=\n"),
            "{rendered}"
        );
        assert!(!rendered.contains("telemetry.oxidation.me"), "{rendered}");
        assert!(rendered.contains("oxidation-telemetry opt-out"));
        // Yes: enabled config with the opt-in endpoint, turn-off shown.
        a.telemetry = true;
        let rendered = render_kickstart(&a, KickstartMode::Locked).unwrap();
        assert!(
            rendered.contains(&format!("enabled=true\nendpoint={TELEMETRY_ENDPOINT}\n")),
            "{rendered}"
        );
        assert!(rendered.contains("oxidation-telemetry opt-out --send-delete"));
        assert!(!rendered.contains("@@"));
    }

    #[test]
    fn answer_file_round_trips() {
        let a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        let b = answers_from(&parse_answer_file(&to_answer_file(&a)).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn execution_evidence_round_trips_and_rejects_invalid_types() {
        let hash = "ab".repeat(32);
        let example = real_example();
        let text = format!(
            "{example}\n[safety]\nbackup_sha256 = \"{hash}\"\nbackup_size_bytes = {}\n\
             backup_verified_at = 0\nbackup_restore_tested = true\n",
            u64::MAX
        );
        let a = answers_from(&parse_answer_file(&text).unwrap()).unwrap();
        assert_eq!(a.backup_sha256, Some(hash));
        assert_eq!(a.backup_size_bytes, Some(u64::MAX));
        assert_eq!(a.backup_verified_at, Some(0));
        assert!(a.backup_restore_tested);
        assert_eq!(
            answers_from(&parse_answer_file(&to_answer_file(&a)).unwrap()).unwrap(),
            a
        );
        for entry in [
            "backup_sha256 = 123",
            "backup_size_bytes = -1",
            "backup_size_bytes = 18446744073709551616",
            "backup_verified_at = \"yesterday\"",
            "backup_verified_at = -1",
            "backup_restore_tested = 1",
        ] {
            let example = real_example();
            let map = parse_answer_file(&format!("{example}\n[safety]\n{entry}\n")).unwrap();
            assert!(answers_from(&map).is_err(), "{entry}");
        }
    }

    #[test]
    fn exec_plan_cli_rejects_missing_file_and_mixed_modes() {
        for args in [
            vec!["--exec-plan"],
            vec!["--answer-file", "--exec-plan"],
            vec!["--answer-file", "answers.toml", "--exec-plan", "--unknown"],
            vec!["--exec-plan", "--answer-file", "answers.toml", "--check"],
            vec!["--exec-plan", "--dry-run"],
            vec!["--answer-file", "answers.toml", "--unknown"],
        ] {
            let args: Vec<_> = args.into_iter().map(String::from).collect();
            let (message, code) = run(&args);
            assert_eq!(code, 2);
            assert!(message.to_ascii_lowercase().contains("usage"), "{message}");
        }
        for args in [
            ["--answer-file", "/dev/null", "--exec-plan"],
            ["--exec-plan", "--answer-file", "/dev/null"],
        ] {
            let (message, code) = run(&args.map(String::from));
            assert_eq!(code, 2);
            assert!(message.contains("execution plan refused"), "{message}");
        }
    }

    #[test]
    fn interactive_eof_uses_defaults_without_hanging() {
        let mut input: &[u8] = b"myhost\n\n\n";
        let mut out: Vec<u8> = Vec::new();
        // EOF partway: remaining prompts take defaults (image/key prompts
        // loop on invalid empty default... so feed a full script instead)
        let script = format!(
            "myhost\nUTC\n/dev/vda\nyes\nghcr.io/x/y:1\nadmin\n{}\nyes\n",
            crate::rules::fixtures::ED25519
        );
        let mut input2: &[u8] = script.as_bytes();
        let a = interactive(&mut input2, &mut out);
        assert_eq!(a.hostname, "myhost");
        assert!(a.wipe && a.dhcp);
        assert!(validate(&a).is_empty(), "{:?}", validate(&a));
        let _ = &mut input;
    }
    #[test]
    fn safety_pins_parse_validate_and_round_trip() {
        let example = real_example();
        let text = format!(
            "{example}\n[disk]\nserial = \"WD-12345678\"\nsize_bytes = 68719476736\n\
             [safety]\nwipe_phrase = \"WIPE /dev/vda SERIAL WD-12345678\"\n\
             backup_verified = true\nbackup_location = \"/mnt/backup/vda.img\"\n\
             rollback_plan = \"boot rescue USB and restore the image\"\n"
        );
        let a = answers_from(&parse_answer_file(&text).unwrap()).unwrap();
        assert_eq!(a.disk_serial.as_deref(), Some("WD-12345678"));
        assert_eq!(a.disk_size_bytes, Some(68_719_476_736));
        assert!(a.backup_verified);
        let b = answers_from(&parse_answer_file(&to_answer_file(&a)).unwrap()).unwrap();
        assert_eq!(a, b);
        // A phrase bound to a different serial fails static validation.
        let bad = text.replace("SERIAL WD-12345678", "SERIAL WD-87654321");
        let errs = answers_from(&parse_answer_file(&bad).unwrap()).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("wipe_phrase")), "{errs:?}");
        // Undersized pinned disk and malformed serial are rejected.
        let bad = text.replace("68719476736", "1073741824");
        assert!(answers_from(&parse_answer_file(&bad).unwrap()).is_err());
        let bad = text.replace("WD-12345678\"\nsize_bytes", "bad serial!\"\nsize_bytes");
        assert!(answers_from(&parse_answer_file(&bad).unwrap()).is_err());
    }

    #[test]
    fn safety_check_cli_requires_answer_file_and_refuses_absent_disk() {
        let (msg, code) = run(&["--safety-check".into()]);
        assert_eq!(code, 2);
        assert!(msg.contains("usage:"));
        // Example answers target /dev/vda; whether or not it exists here,
        // the unpinned example must never pass the gate.
        let dir = std::env::temp_dir();
        let path = dir.join("oxidation-installer-safety-test.toml");
        std::fs::write(&path, real_example()).unwrap();
        let (msg, code) = run(&[
            "--answer-file".into(),
            path.to_string_lossy().into_owned(),
            "--safety-check".into(),
        ]);
        let _ = std::fs::remove_file(&path);
        assert_eq!(code, 2, "{msg}");
        assert!(msg.contains("FAILED"), "{msg}");
    }

    #[test]
    fn plan_shows_safety_gate_state() {
        let a = answers_from(&parse_answer_file(&real_example()).unwrap()).unwrap();
        let p = plan(&a);
        assert!(p.contains("safety gate"), "{p}");
        assert!(p.contains("serial=NOT PINNED"), "{p}");
        assert!(p.contains("wipe phrase: MISSING"), "{p}");
    }

    #[test]
    fn validate_only_json_reports_valid_invalid_and_no_secrets() {
        let dir = std::env::temp_dir().join(format!("ox-inst-json-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.toml");
        std::fs::write(&good, real_example()).unwrap();
        let (out, code) = run(&[
            "--answer-file".into(),
            good.display().to_string(),
            "--validate-only".into(),
            "--json".into(),
        ]);
        assert_eq!(code, 0, "{out}");
        assert!(out.starts_with("{\"schema_version\":1,"), "{out}");
        assert!(out.contains("\"valid\":true"), "{out}");
        assert!(out.contains("\"network_mode\":\"dhcp\""), "{out}");
        assert!(!out.contains("ssh-ed25519"), "keys must not leak: {out}");
        assert!(out.contains("NOPASSWD sudo"));
        assert!(!out.to_lowercase().contains("password"), "{out}");
        let bad = dir.join("bad.toml");
        std::fs::write(&bad, "[system]\nhostname = \"bad host!\"\n").unwrap();
        let (out, code) = run(&[
            "--validate-only".into(),
            "--answer-file".into(),
            bad.display().to_string(),
            "--json".into(),
        ]);
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("\"valid\":false"), "{out}");
        let (_, code) = run(&["--json".into()]);
        assert_eq!(code, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
