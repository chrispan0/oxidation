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

fn valid_ssh_key(key: &str) -> bool {
    // Same spirit as oxidation-firstboot's syntax check: known key type,
    // base64 body, no whitespace/control injection into authorized_keys.
    let mut parts = key.split_whitespace();
    let kind = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    matches!(
        kind,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
    ) && body.len() >= 40
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

fn add_key(config: &mut CloudConfig, user: &str, key: &str) -> Result<(), String> {
    let key = key.trim().trim_matches('"').trim_matches('\'');
    if !valid_ssh_key(key) {
        return Err(format!("invalid ssh authorized key for user {user}"));
    }
    // Store type+body only; drop comments so dedup is stable.
    let mut parts = key.split_whitespace();
    let normalised = format!("{} {}", parts.next().unwrap(), parts.next().unwrap());
    let keys = config.ssh_keys.entry(user.to_string()).or_default();
    if !keys.contains(&normalised) {
        keys.push(normalised);
    }
    Ok(())
}

/// Parse the NoCloud `meta-data` file (flat YAML subset).
pub fn parse_meta_data(text: &str, config: &mut CloudConfig) {
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let value = value.trim().trim_matches('"').trim_matches('\'');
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
                        config.hostname =
                            Some(value.trim_matches('"').trim_matches('\'').to_string());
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
                    current_user = Some(rest.trim().trim_matches('"').to_string());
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
                    current_user = Some(rest.trim().trim_matches('"').to_string());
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
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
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
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                            self.pos += 4;
                        }
                        _ => return Err("unknown JSON escape".to_string()),
                    }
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
    let mut config = CloudConfig {
        instance_id: root.get("id").and_then(Json::as_str).map(str::to_string),
        hostname: root
            .get("hostname")
            .and_then(Json::as_str)
            .or_else(|| root.get("displayName").and_then(Json::as_str))
            .map(str::to_string),
        ..CloudConfig::default()
    };
    // OCI puts SSH keys in metadata.ssh_authorized_keys, newline-joined.
    if let Some(keys) = root
        .get("metadata")
        .and_then(|m| m.get("ssh_authorized_keys"))
        .and_then(Json::as_str)
    {
        for key in keys.lines() {
            if !key.trim().is_empty() {
                add_key(&mut config, "admin", key)?;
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
        std::fs::write(&marker, format!("{instance_id}\n")).map_err(|e| e.to_string())?;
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
    fn imperative_user_data_is_rejected() {
        let mut config = CloudConfig::default();
        assert!(parse_user_data("#!/bin/sh\nrm -rf /\n", &mut config).is_err());
        assert!(parse_user_data("#cloud-config\nruncmd:\n  - echo hi\n", &mut config).is_err());
    }
}
