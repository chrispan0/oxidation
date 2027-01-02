//! Cloud-init subset for Oxidation Pure, in Rust.
//!
//! Pure does not ship Python cloud-init. This module implements the
//! subset a server image actually needs on first boot, with the same
//! inputs so existing seed media and cloud metadata keep working:
//!
//! - **NoCloud seed**: a directory (or `cidata` volume) with
//!   `meta-data` (`instance-id`, `local-hostname`) and `user-data`
//!   (`#cloud-config` YAML subset: `hostname`, `ssh_authorized_keys`,
//!   `users[].name` + `users[].ssh_authorized_keys`).
//! - **Oracle Cloud (OCI) metadata**: the instance metadata JSON shape
//!   from `http://169.254.169.254/opc/v2/instance/` (`hostname`,
//!   `metadata.ssh_authorized_keys`), fetched with the required
//!   `Authorization: Bearer Oracle` header over plain HTTP on the
//!   link-local address, exactly as OCI specifies. Other clouds'
//!   metadata services are the same pattern (documented in
//!   `docs/pure-boot-update.md`); HTTPS metadata endpoints wait on the
//!   rustls client integration, link-local HTTP needs no TLS.
//!
//! Deliberately NOT supported (rejected loudly, never silently
//! half-applied): `runcmd`, `packages`, `write_files` with arbitrary
//! paths, arbitrary shell user-data (`#!/bin/sh`). Pure first boot is
//! declarative; imperative provisioning belongs in the update/image
//! pipeline, not in a boot-time shell.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloudConfig {
    pub instance_id: Option<String>,
    pub hostname: Option<String>,
    /// user -> authorized keys
    pub ssh_keys: BTreeMap<String, Vec<String>>,
}

/// Caps on cloud-config identity material. Seed files are capped
/// at 64 KiB and the OCI response at 1 MiB, but within that a
/// hostile seed could still name thousands of users/keys and
/// bloat `authorized_keys` (and the dedup scan) at first boot.
/// Real seeds name one admin and a handful of keys.
pub const MAX_CLOUD_USERS: usize = 32;
pub const MAX_KEYS_PER_USER: usize = 32;

fn valid_ssh_key(key: &str) -> bool {
    // Same spirit as oxidation-firstboot's syntax check: known key type,
    // base64 body, no whitespace/control injection into authorized_keys.
    // The body must be canonical base64 (length a multiple of 4,
    // padding only as the last one or two chars) and bounded: an
    // RSA-4096 body is ~724 chars, so 8192 is generous. Loose
    // bodies (`====...`, padding in the middle) were stored and
    // only failed much later in apply's strict Ed25519 check.
    let mut parts = key.split_whitespace();
    let kind = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    let padding = body.bytes().rev().take_while(|b| *b == b'=').count();
    matches!(
        kind,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
    ) && (40..=8192).contains(&body.len())
        && body.len().is_multiple_of(4)
        && padding <= 2
        && body[..body.len() - padding]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
}

fn add_key(config: &mut CloudConfig, user: &str, key: &str) -> Result<(), String> {
    let key = key.trim().trim_matches('"').trim_matches('\'');
    if !valid_ssh_key(key) {
        return Err(format!("invalid ssh authorized key for user {user}"));
    }
    // Store type+body only; drop comments so dedup is stable.
    let mut parts = key.split_whitespace();
    let normalised = format!("{} {}", parts.next().unwrap(), parts.next().unwrap());
    if !config.ssh_keys.contains_key(user) && config.ssh_keys.len() >= MAX_CLOUD_USERS {
        return Err(format!(
            "cloud-config names more than {MAX_CLOUD_USERS} users with keys"
        ));
    }
    let keys = config.ssh_keys.entry(user.to_string()).or_default();
    if !keys.contains(&normalised) {
        if keys.len() >= MAX_KEYS_PER_USER {
            return Err(format!(
                "cloud-config gives user {user} more than {MAX_KEYS_PER_USER} keys"
            ));
        }
        keys.push(normalised);
    }
    Ok(())
}

/// Parse the NoCloud `meta-data` file (flat YAML subset).
pub fn parse_meta_data(text: &str, config: &mut CloudConfig) {
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            // An empty value is no value: it must not clobber a
            // real one parsed earlier (or install an empty
            // hostname/instance-id that apply then rejects).
            if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                continue;
            }
            match key.trim() {
                "instance-id" => config.instance_id = Some(value.to_string()),
                "local-hostname" | "hostname" => config.hostname = Some(value.to_string()),
                _ => {}
            }
        }
    }
}

/// Parse the `#cloud-config` user-data YAML subset. This is a small
/// indentation-aware parser for the supported keys only; unsupported
/// top-level keys that would change system state are an error.
pub fn parse_user_data(text: &str, config: &mut CloudConfig) -> Result<(), String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with("#!") {
        return Err("shell user-data is not supported on Pure (declarative only)".to_string());
    }
    let mut section = "";
    let mut current_user: Option<String> = None;
    for raw_line in text.lines() {
        if raw_line.trim().is_empty() || raw_line.trim_start().starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        let line = raw_line.trim();
        if indent == 0 {
            current_user = None;
            if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key.trim() {
                    "hostname" | "fqdn" => {
                        let name = value.trim_matches('"').trim_matches('\'');
                        if name.is_empty()
                            || name.chars().any(|c| c.is_whitespace() || c.is_control())
                        {
                            return Err(format!("cloud-config: invalid hostname {name:?}"));
                        }
                        config.hostname = Some(name.to_string());
                        section = "";
                    }
                    "ssh_authorized_keys" => section = "keys",
                    "users" => section = "users",
                    "runcmd" | "packages" | "write_files" | "bootcmd" => {
                        return Err(format!(
                            "cloud-config key {key:?} is not supported on Pure; \
                             bake it into the image or an update bundle instead"
                        ));
                    }
                    _ => section = "ignore",
                }
            }
            continue;
        }
        match section {
            "keys" => {
                if let Some(key) = line.strip_prefix("- ") {
                    add_key(config, "admin", key)?;
                }
            }
            "users" => {
                if let Some(rest) = line.strip_prefix("- name:") {
                    let name = rest.trim().trim_matches('"').trim_matches('\'');
                    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(format!("cloud-config: invalid user name {name:?}"));
                    }
                    current_user = Some(name.to_string());
                } else if line == "- default" {
                    current_user = Some("admin".to_string());
                } else if line.starts_with("ssh_authorized_keys:") {
                    section = "user-keys";
                }
            }
            "user-keys" => {
                if let Some(rest) = line.strip_prefix("- name:") {
                    // Next user in the list ends the previous
                    // user's key block.
                    let name = rest.trim().trim_matches('"').trim_matches('\'');
                    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(format!("cloud-config: invalid user name {name:?}"));
                    }
                    current_user = Some(name.to_string());
                    section = "users";
                } else if line == "- default" {
                    current_user = Some("admin".to_string());
                    section = "users";
                } else if let Some(key) = line.strip_prefix("- ") {
                    let user = current_user.clone().unwrap_or_else(|| "admin".to_string());
                    add_key(config, &user, key)?;
                } else if line.starts_with("name:") {
                    section = "users";
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---- Minimal JSON parser for cloud metadata (objects/arrays/strings) ----

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Nesting cap for the metadata JSON parser: the value parser (and
/// `Json` drop) recurse per level, so unbounded nesting in a
/// metadata response is a stack-overflow abort at first boot, not
/// a parse error. Same cap as oxidation-contain's JSON reader;
/// real OCI metadata nests a handful of levels.
const MAX_JSON_DEPTH: usize = 64;

/// Cap on the fetched metadata response body, enforced while
/// reading: link-local HTTP must not be able to exhaust memory
/// before the parser even runs.
const MAX_ORACLE_RESPONSE_BYTES: u64 = 1024 * 1024;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep in cloud metadata".to_string());
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut entries = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) => s,
                        _ => return Err("object key is not a string".to_string()),
                    };
                    if self.peek()? != b':' {
                        return Err("expected ':' in JSON object".to_string());
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    entries.push((key, value));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(entries));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".to_string()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".to_string()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && matches!(
                        self.bytes[self.pos],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.pos += 1;
                }
                if start == self.pos {
                    return Err("invalid JSON value".to_string());
                }
                Ok(Json::Num(
                    String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
                ))
            }
        }
    }
    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }
    fn string(&mut self) -> Result<String, String> {
        // Assumes current byte is the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or("unterminated JSON string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("bad \\u escape")?;
                            let code = u32::from_str_radix(
                                std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?,
                                16,
                            )
                            .map_err(|_| "bad \\u escape")?;
                            self.pos += 4;
                            // Combine a UTF-16 surrogate pair;
                            // a lone surrogate becomes U+FFFD.
                            if (0xD800..0xDC00).contains(&code) {
                                let low = self
                                    .bytes
                                    .get(self.pos..self.pos + 6)
                                    .filter(|s| s.starts_with(b"\\u"))
                                    .and_then(|s| {
                                        u32::from_str_radix(std::str::from_utf8(&s[2..]).ok()?, 16)
                                            .ok()
                                    })
                                    .filter(|c| (0xDC00..0xE000).contains(c));
                                match low {
                                    Some(low) => {
                                        self.pos += 6;
                                        let combined =
                                            0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                        out.push(char::from_u32(combined).unwrap_or('\u{FFFD}'));
                                    }
                                    None => out.push('\u{FFFD}'),
                                }
                            } else {
                                out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err("unknown JSON escape".to_string()),
                    }
                }
                0x00..=0x1F => {
                    // Raw control characters are not legal JSON
                    // string content; a metadata value carrying
                    // one (e.g. a newline inside a hostname) is
                    // malformed, not a hostname.
                    return Err("control character in JSON string".to_string());
                }
                _ => {
                    // Reassemble UTF-8: push raw bytes via lossy chunk of
                    // the remaining sequence length.
                    let mut buf = vec![byte];
                    while buf.len() < 4
                        && self.pos < self.bytes.len()
                        && (self.bytes[self.pos] & 0xC0) == 0x80
                    {
                        buf.push(self.bytes[self.pos]);
                        self.pos += 1;
                    }
                    out.push_str(&String::from_utf8_lossy(&buf));
                }
            }
        }
    }
}

/// Parse Oracle Cloud instance metadata JSON
/// (`GET http://169.254.169.254/opc/v2/instance/`).
pub fn parse_oracle_metadata(text: &str) -> Result<CloudConfig, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let root = parser.value(0)?;
    // Nothing may follow the root value: trailing bytes (or a
    // second JSON document) were previously ignored, so two
    // different metadata responses parsed as the same config.
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing data after cloud metadata JSON".to_string());
    }
    if !matches!(root, Json::Obj(_)) {
        return Err("cloud metadata JSON root is not an object".to_string());
    }
    // Known fields, when present, must be strings. A non-string
    // hostname/key field was previously ignored silently, which
    // turns a malformed metadata response into a no-key boot
    // instead of a loud parse error.
    let field_str = |obj: &Json, key: &str| -> Result<Option<String>, String> {
        match obj.get(key) {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Str(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("cloud metadata field {key:?} is not a string")),
        }
    };
    // Empty strings are absent values, not empty hostnames.
    let nonempty = |value: Option<String>| value.filter(|s| !s.is_empty());
    let hostname = match nonempty(field_str(&root, "hostname")?) {
        Some(name) => Some(name),
        None => nonempty(field_str(&root, "displayName")?),
    };
    let mut config = CloudConfig {
        instance_id: nonempty(field_str(&root, "id")?),
        hostname,
        ..CloudConfig::default()
    };
    // OCI puts SSH keys in metadata.ssh_authorized_keys, newline-joined.
    if let Some(metadata) = root.get("metadata") {
        if !matches!(metadata, Json::Obj(_) | Json::Null) {
            return Err("cloud metadata field \"metadata\" is not an object".to_string());
        }
        if let Some(keys) = field_str(metadata, "ssh_authorized_keys")? {
            for key in keys.lines() {
                if !key.trim().is_empty() {
                    add_key(&mut config, "admin", key)?;
                }
            }
        }
    }
    Ok(config)
}

/// Fetch OCI metadata over link-local HTTP (no TLS on 169.254.169.254,
/// per OCI design; the `Authorization: Bearer Oracle` header is the
/// anti-SSRF gate). Hand-rolled HTTP/1.0 client: no C, no dependency.
pub fn fetch_oracle_metadata() -> Result<CloudConfig, String> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect("169.254.169.254:80")
        .map_err(|e| format!("OCI metadata connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    stream
        .write_all(
            b"GET /opc/v2/instance/ HTTP/1.0\r\nHost: 169.254.169.254\r\n\
              Authorization: Bearer Oracle\r\n\r\n",
        )
        .map_err(|e| format!("OCI metadata request failed: {e}"))?;
    let mut response = String::new();
    stream
        .take(MAX_ORACLE_RESPONSE_BYTES + 1)
        .read_to_string(&mut response)
        .map_err(|e| format!("OCI metadata read failed: {e}"))?;
    if response.len() as u64 > MAX_ORACLE_RESPONSE_BYTES {
        return Err(format!(
            "OCI metadata response over the {MAX_ORACLE_RESPONSE_BYTES} byte cap; refusing"
        ));
    }
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .ok_or("OCI metadata response had no body")?;
    parse_oracle_metadata(body)
}

/// Read one seed file with a size cap and symlink refusal: seed
/// media is operator-supplied removable storage, and a planted
/// link must not turn first boot into a read of some other file.
fn read_seed_file(path: &Path) -> Result<Option<String>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{} is a symlink; refusing seed file",
            path.display()
        )),
        Ok(meta) => {
            if meta.len() > 64 * 1024 {
                return Err(format!(
                    "{} is {} bytes, over the 65536 byte seed cap; refusing",
                    path.display(),
                    meta.len()
                ));
            }
            std::fs::read_to_string(path)
                .map(Some)
                .map_err(|e| format!("read {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Load a NoCloud seed directory (`meta-data` + `user-data`).
pub fn load_nocloud_seed(seed_dir: &Path) -> Result<CloudConfig, String> {
    let mut config = CloudConfig::default();
    if let Some(text) = read_seed_file(&seed_dir.join("meta-data"))? {
        parse_meta_data(&text, &mut config);
    }
    if let Some(text) = read_seed_file(&seed_dir.join("user-data"))? {
        parse_user_data(&text, &mut config)?;
    }
    Ok(config)
}

#[derive(Debug, Default)]
pub struct ApplyReport {
    pub hostname: Option<String>,
    pub keys_injected: usize,
    pub users: Vec<String>,
}

/// Apply a parsed config under `root` (the target system root, or `/`
/// on first boot): hostname file, per-user `authorized_keys` with
/// strict permissions, and an instance marker so re-runs are idempotent
/// per instance-id (cloud-init semantics).
pub fn apply(config: &CloudConfig, root: &Path) -> Result<ApplyReport, String> {
    // Validate everything before writing anything: usernames and
    // hostnames come from removable seed media and become paths.
    if let Some(hostname) = &config.hostname {
        if !crate::seed::valid_hostname(hostname) {
            return Err(format!("cloud-init: invalid hostname {hostname:?}"));
        }
    }
    if let Some(instance_id) = &config.instance_id {
        let ok = !instance_id.is_empty()
            && instance_id.len() <= 128
            && instance_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
        if !ok {
            return Err("cloud-init: invalid instance-id".to_string());
        }
    }
    for (user, keys) in &config.ssh_keys {
        if user != "admin" && !crate::firstboot::valid_admin_user(user) {
            return Err(format!("cloud-init: invalid user {user:?}"));
        }
        if !keys.is_empty() {
            // Ed25519 only: that is what the Pure SSH daemon can
            // use, so an RSA-only seed fails loudly here instead
            // of producing a login nobody can use.
            crate::firstboot::validate_authorized_keys(&keys.join("\n"))
                .map_err(|e| format!("cloud-init: {e}"))?;
        }
    }
    let mut report = ApplyReport::default();
    let marker_dir = root.join("var/lib/oxidation");
    std::fs::create_dir_all(&marker_dir).map_err(|e| e.to_string())?;
    if let Some(instance_id) = &config.instance_id {
        let marker = marker_dir.join("cloudinit-instance");
        if let Ok(previous) = std::fs::read_to_string(&marker) {
            if previous.trim() == instance_id {
                // Same instance: cloud-init would not re-run per-instance
                // modules. Keys/hostname are already applied.
                return Ok(report);
            }
        }
        // The marker is written only after the hostname and keys
        // below are on disk (see the end of this function): writing
        // it here would make a failure mid-apply permanent, since
        // every re-run for this instance would then no-op and the
        // keys would never land. seed.rs writes its applied marker
        // last for the same reason.
    }
    if let Some(hostname) = &config.hostname {
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).map_err(|e| e.to_string())?;
        std::fs::write(etc.join("hostname"), format!("{hostname}\n")).map_err(|e| e.to_string())?;
        report.hostname = Some(hostname.clone());
    }
    for (user, keys) in &config.ssh_keys {
        let ssh_dir: PathBuf = root.join("home").join(user).join(".ssh");
        std::fs::create_dir_all(&ssh_dir).map_err(|e| e.to_string())?;
        set_mode(&ssh_dir, 0o700)?;
        let authorized = ssh_dir.join("authorized_keys");
        if std::fs::symlink_metadata(&authorized).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(format!("{} is a symlink; refusing", authorized.display()));
        }
        let mut existing = std::fs::read_to_string(&authorized).unwrap_or_default();
        for key in keys {
            if !existing.lines().any(|line| line.trim() == key) {
                existing.push_str(key);
                existing.push('\n');
                report.keys_injected += 1;
            }
        }
        std::fs::write(&authorized, existing).map_err(|e| e.to_string())?;
        set_mode(&authorized, 0o600)?;
        report.users.push(user.clone());
    }
    if let Some(instance_id) = &config.instance_id {
        let marker = marker_dir.join("cloudinit-instance");
        std::fs::write(&marker, format!("{instance_id}\n")).map_err(|e| e.to_string())?;
    }
    Ok(report)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example";

    #[test]
    fn nocloud_seed_parses_and_applies() {
        let mut config = CloudConfig::default();
        parse_meta_data(
            "instance-id: iid-123\nlocal-hostname: pure-01\n",
            &mut config,
        );
        parse_user_data(
            &format!("#cloud-config\nhostname: pure-01\nssh_authorized_keys:\n  - {KEY}\n"),
            &mut config,
        )
        .unwrap();
        assert_eq!(config.instance_id.as_deref(), Some("iid-123"));
        assert_eq!(config.ssh_keys["admin"].len(), 1);

        let root = std::env::temp_dir().join(format!("oxpure-ci-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let report = apply(&config, &root).unwrap();
        assert_eq!(report.keys_injected, 1);
        let keys = std::fs::read_to_string(root.join("home/admin/.ssh/authorized_keys")).unwrap();
        assert!(keys.contains("ssh-ed25519 AAAAC3"));
        // Second apply for same instance is a no-op.
        let report = apply(&config, &root).unwrap();
        assert_eq!(report.keys_injected, 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn oracle_metadata_parses() {
        let json = format!(
            r#"{{"id":"ocid1.instance.oc1..aaaa","hostname":"pure-oci","metadata":{{"ssh_authorized_keys":"{KEY}\n"}}}}"#
        );
        let config = parse_oracle_metadata(&json).unwrap();
        assert_eq!(config.hostname.as_deref(), Some("pure-oci"));
        assert_eq!(config.ssh_keys["admin"].len(), 1);
    }

    #[test]
    fn oracle_metadata_rejects_deep_nesting() {
        // Regression (run-1955 fuzz slice 2): the recursive JSON
        // parser had no depth cap, so ~50k nested brackets in a
        // metadata response aborted first boot with a stack
        // overflow instead of returning a parse error.
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(parse_oracle_metadata(&deep).is_err());
        let deep_obj = format!("{}1{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
        assert!(parse_oracle_metadata(&deep_obj).is_err());
        // Ordinary nesting still parses.
        assert!(parse_oracle_metadata(r#"{"a":{"b":{"c":[1,2,3]}}}"#).is_ok());
    }

    #[test]
    fn multiple_users_parse_as_separate_accounts() {
        let mut config = CloudConfig::default();
        parse_user_data(
            &format!(
                "#cloud-config\nusers:\n  - name: alice\n    ssh_authorized_keys:\n      - {KEY}\n  - name: bob\n    ssh_authorized_keys:\n      - {KEY}\n"
            ),
            &mut config,
        )
        .unwrap();
        assert_eq!(config.ssh_keys.len(), 2);
        assert!(config.ssh_keys.contains_key("alice"));
        assert!(config.ssh_keys.contains_key("bob"));
    }

    #[test]
    fn apply_rejects_traversal_user_and_rsa_keys() {
        let root = std::env::temp_dir().join(format!("oxpure-ci-bad-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = CloudConfig::default();
        config
            .ssh_keys
            .insert("../evil".to_string(), vec![KEY.to_string()]);
        assert!(apply(&config, &root).is_err());
        let mut config = CloudConfig::default();
        config.ssh_keys.insert(
            "admin".to_string(),
            vec![
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7abcdefghijklmnopqrstuvwxyz0123456789"
                    .to_string(),
            ],
        );
        assert!(apply(&config, &root).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn oracle_metadata_rejects_trailing_and_mistyped() {
        // Regression (run-0055 fuzz slice): trailing data after
        // the root value, a non-object root, and non-string
        // known fields were all silently ignored.
        for bad in [
            r#"{"hostname":"pure-oci"} trailing"#,
            r#"{"hostname":"pure-oci"}{"hostname":"evil"}"#,
            r#"["pure-oci"]"#,
            r#""pure-oci""#,
            r#"{"hostname":42}"#,
            r#"{"metadata":{"ssh_authorized_keys":42}}"#,
            r#"{"metadata":"nope"}"#,
            "{\"hostname\":\"pure\noci\"}",
        ] {
            assert!(parse_oracle_metadata(bad).is_err(), "accepted: {bad}");
        }
        // Valid escapes, including a surrogate pair and \b/\f.
        let config = parse_oracle_metadata(r#"{"hostname":"pure-\uD83D\uDE00\b\f"}"#).unwrap();
        assert_eq!(config.hostname.as_deref(), Some("pure-\u{1F600}\u{8}\u{C}"));
        // Null known fields are absent, not errors.
        assert!(parse_oracle_metadata(r#"{"hostname":null,"metadata":null}"#).is_ok());
    }

    #[test]
    fn cloud_config_key_and_user_caps() {
        // Distinct valid-shaped keys: vary the body tail.
        let key = |i: usize| {
            format!(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9{:04}",
                i
            )
        };
        let mut config = CloudConfig::default();
        for i in 0..MAX_KEYS_PER_USER {
            add_key(&mut config, "admin", &key(i)).unwrap();
        }
        assert!(add_key(&mut config, "admin", &key(9999)).is_err());
        // Re-adding an existing key at the cap is still fine.
        add_key(&mut config, "admin", &key(0)).unwrap();
        let mut config = CloudConfig::default();
        for i in 0..MAX_CLOUD_USERS {
            add_key(&mut config, &format!("user{i}"), &key(i)).unwrap();
        }
        assert!(add_key(&mut config, "onemore", &key(0)).is_err());
        // Non-canonical base64 bodies are refused at parse time.
        for bad in [
            "ssh-ed25519 ========================================",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJ",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl===",
        ] {
            let mut config = CloudConfig::default();
            assert!(
                add_key(&mut config, "admin", bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn empty_hostname_and_user_are_rejected() {
        let mut config = CloudConfig::default();
        parse_meta_data("local-hostname: pure-01\nlocal-hostname:\n", &mut config);
        assert_eq!(config.hostname.as_deref(), Some("pure-01"));
        let mut config = CloudConfig::default();
        assert!(parse_user_data("#cloud-config\nhostname:\n", &mut config).is_err());
        assert!(parse_user_data(
            "#cloud-config\nusers:\n  - name:\n    ssh_authorized_keys:\n",
            &mut config
        )
        .is_err());
    }

    #[test]
    fn failed_apply_does_not_mark_instance_applied() {
        // Regression (run-0855): apply wrote the per-instance
        // marker before the hostname/keys, so any failure after
        // that point (here the authorized_keys symlink refusal)
        // was permanent: re-runs for the same instance no-opped
        // and the keys never landed.
        let root = std::env::temp_dir().join(format!("oxpure-ci-retry-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let ssh_dir = root.join("home/admin/.ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/dev/null", ssh_dir.join("authorized_keys")).unwrap();
        let mut config = CloudConfig {
            instance_id: Some("iid-retry".to_string()),
            ..Default::default()
        };
        parse_user_data(
            &format!("#cloud-config\nssh_authorized_keys:\n  - {KEY}\n"),
            &mut config,
        )
        .unwrap();
        assert!(apply(&config, &root).is_err());
        // Operator fixes the cause; the retry must actually apply.
        std::fs::remove_file(ssh_dir.join("authorized_keys")).unwrap();
        let report = apply(&config, &root).unwrap();
        assert_eq!(report.keys_injected, 1);
        // And a third run for the same instance is the no-op.
        assert_eq!(apply(&config, &root).unwrap().keys_injected, 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn imperative_user_data_is_rejected() {
        let mut config = CloudConfig::default();
        assert!(parse_user_data("#!/bin/sh\nrm -rf /\n", &mut config).is_err());
        assert!(parse_user_data("#cloud-config\nruncmd:\n  - echo hi\n", &mut config).is_err());
    }
}
