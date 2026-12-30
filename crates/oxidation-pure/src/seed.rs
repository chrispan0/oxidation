//! First-boot seed identity: the `oxidation-seed.toml` USB file and
//! the NoCloud (`cidata`) mapping, plus the var-side state they
//! write (admin user, hostname, static network, applied marker).
//!
//! Why this exists: a keyless release image has no admin credential
//! baked in, so first boot used to fail closed with nobody able to
//! log in (correct security, unusable first run). The seed paths
//! give the operator three ways to supply the first credential
//! without weakening that posture (docs/pure-installer.md):
//!
//! 1. **OXSEED volume**: a partition/filesystem labelled `OXSEED`
//!    (FAT32, ext4 or ISO9660) carrying `oxidation-seed.toml` at its
//!    root. Public keys only; a plaintext password is refused, an
//!    Argon2id hash is accepted. Applied once: a marker on var
//!    (`lib/oxidation/seed-applied`, with the seed SHA-256) makes
//!    later boots ignore the volume, existing var identity always
//!    wins over any seed, and firstboot best-effort wipes the seed
//!    file after a successful apply.
//! 2. **NoCloud `cidata` volume**: the cloud-init subset in
//!    [`crate::cloudinit`] mapped onto the same [`SeedConfig`], so
//!    existing seed media keep working. Keys must be Ed25519 (the
//!    russh daemon's usable type); an RSA-only seed is a loud
//!    error, not a silent no-login boot.
//! 3. **Console wizard** ([`crate::wizard`]): local TTY only, when
//!    no seed volume is present.
//!
//! The TOML parser is a deliberately small subset (string values,
//! string arrays, `[network]` and `[wifi]` tables): no new
//! dependency, and unknown keys are rejected so a typo cannot
//! silently drop the credential the operator thought they
//! seeded. Zero `unsafe`.
//!
//! Wi-Fi provisioning (`[wifi]`): SSID plus the WPA2 PMK as
//! 64-hex (`pmk_hex`, alias `passphrase_hash`) -- the
//! PBKDF2-HMAC-SHA1 passphrase hash, e.g. from
//! `oxidation-wpa pmk <ssid> --passphrase-file PATH`. A
//! plaintext `passphrase` is refused, exactly like
//! `console_password`: the seed stick must never carry a
//! reusable secret in the clear. (The PMK is still
//! credential-equivalent for that one SSID -- anyone holding it
//! can join the network -- so the seed is wiped after apply as
//! usual and the var copy lands 0600 in
//! `lib/oxidation/wifi.conf`, consumed by
//! `oxidation-wpa connect --wifi-config`. It is never logged:
//! `WifiSeed` Debug is redacted and parse errors never echo
//! values.)

use crate::cloudinit::CloudConfig;
use crate::firstboot::{
    ensure_dir, refuse_symlink, stage_var_identity, valid_admin_user, validate_authorized_keys,
    validate_console_shadow, write_atomic, write_if_drifted,
};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Seed file name at the root of an `OXSEED` volume.
pub const SEED_FILE: &str = "oxidation-seed.toml";
/// Filesystem label of the USB seed volume.
pub const OXSEED_LABEL: &str = "OXSEED";
/// Filesystem label of a NoCloud seed volume.
pub const CIDATA_LABEL: &str = "cidata";
/// Hard cap on seed file size; a seed is a few lines, anything
/// bigger is not a seed and is refused before parsing.
pub const MAX_SEED_BYTES: usize = 64 * 1024;
/// Cap on static DNS servers in a seed `[network]` table.
pub const MAX_SEED_DNS_SERVERS: usize = 8;

/// Where a first-boot identity came from, for logs and the marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    Oxseed,
    NoCloud,
    Wizard,
    ImageSeed,
}

impl SeedSource {
    pub fn as_str(self) -> &'static str {
        match self {
            SeedSource::Oxseed => "oxseed",
            SeedSource::NoCloud => "nocloud",
            SeedSource::Wizard => "wizard",
            SeedSource::ImageSeed => "image-seed",
        }
    }
}

/// Optional static IPv4 configuration from a seed. Written to var
/// as `lib/oxidation/network.conf` in pure.conf syntax; PID 1
/// adopts it after firstboot unless `ox.ip=` was given on the
/// kernel command line (cmdline always wins).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticIpv4 {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

impl StaticIpv4 {
    /// pure.conf-compatible rendering (parsed back by PID 1 with
    /// its own config parser, so the format cannot drift).
    pub fn to_network_conf(&self) -> String {
        let mut out = format!(
            "# Written by oxidation-pure-firstboot from the first-boot seed.\n\
             ip_mode=static\nstatic_addr={}/{}\n",
            self.addr, self.prefix
        );
        if let Some(gateway) = self.gateway {
            out.push_str(&format!("gateway={gateway}\n"));
        }
        if !self.dns.is_empty() {
            let dns: Vec<String> = self.dns.iter().map(ToString::to_string).collect();
            out.push_str(&format!("dns={}\n", dns.join(",")));
        }
        out
    }
}

/// Wi-Fi provisioning from a seed: SSID + WPA2 PMK (the
/// passphrase hash). Debug is redacted by hand; the PMK must
/// never reach a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiSeed {
    pub ssid: String,
    pub pmk: [u8; 32],
}

impl std::fmt::Debug for WifiSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WifiSeed {{ ssid: {:?}, pmk: <redacted> }}", self.ssid)
    }
}

impl WifiSeed {
    /// `wifi.conf` rendering consumed by
    /// `oxidation-wpa connect --wifi-config`. Written 0600.
    pub fn to_wifi_conf(&self) -> String {
        let pmk_hex: String = self.pmk.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "# Written by oxidation-pure-firstboot from the first-boot seed.\n\
             ssid={}\npmk_hex={pmk_hex}\n",
            self.ssid
        )
    }
}

/// SSID validation for the seed: 1-32 bytes (802.11 limit), no
/// control characters. Non-UTF-8 SSIDs cannot be spelled in the
/// TOML seed and are a documented limit, not silently mangled.
/// Leading/trailing whitespace is refused: `wifi.conf` is a
/// trimmed `key=value` file, so an SSID spelled with edge
/// spaces would render and re-parse as a different network
/// name. Bidi format characters are refused for the same
/// reason controls are: the SSID lands in logs and reports.
pub fn valid_ssid(ssid: &str) -> bool {
    !ssid.is_empty()
        && ssid.len() <= 32
        && ssid.trim() == ssid
        && !ssid.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

/// Parse a 64-hex WPA PMK. Errors never echo the value.
pub fn parse_pmk_hex(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("PMK must be exactly 64 hex characters".to_string());
    }
    let mut pmk = [0u8; 32];
    for (i, byte) in pmk.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| "PMK must be exactly 64 hex characters".to_string())?;
    }
    Ok(pmk)
}

/// A validated first-boot identity, from any seed source. At least
/// one credential is always present: SSH keys, a console password
/// hash, or both (enforced by every constructor path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedConfig {
    pub admin_user: Option<String>,
    pub hostname: Option<String>,
    pub authorized_keys: Vec<String>,
    pub console_password_hash: Option<String>,
    pub static_ipv4: Option<StaticIpv4>,
    pub wifi: Option<WifiSeed>,
    pub source: SeedSource,
}

impl SeedConfig {
    pub fn has_credential(&self) -> bool {
        !self.authorized_keys.is_empty() || self.console_password_hash.is_some()
    }
}

/// Hostname validation shared by seed, NoCloud and wizard: DNS
/// labels, lowercase, no leading/trailing hyphen, FQDN allowed.
pub fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

pub(crate) fn validate_static(
    addr: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
) -> Result<(), String> {
    if prefix == 0 || prefix > 32 {
        return Err(format!("seed network: prefix /{prefix} out of range"));
    }
    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
        return Err(format!(
            "seed network: address {addr} is not a usable host address"
        ));
    }
    if let Some(gateway) = gateway {
        if gateway == addr {
            return Err("seed network: gateway equals the host address".to_string());
        }
        if gateway.is_unspecified() || gateway.is_multicast() {
            return Err(format!("seed network: gateway {gateway} is not usable"));
        }
        // A gateway outside the subnet is almost always a typo on a
        // LAN seed; /31 and /32 point-to-point setups are exempt.
        if prefix < 31 {
            let mask = u32::MAX << (32 - u32::from(prefix));
            if (u32::from(addr) & mask) != (u32::from(gateway) & mask) {
                return Err(format!(
                    "seed network: gateway {gateway} is outside {addr}/{prefix}"
                ));
            }
        }
    }
    Ok(())
}

fn parse_cidr(text: &str) -> Result<(Ipv4Addr, u8), String> {
    let (addr, prefix) = text
        .split_once('/')
        .ok_or_else(|| format!("seed network: address {text:?} needs CIDR form a.b.c.d/nn"))?;
    let addr: Ipv4Addr = addr
        .trim()
        .parse()
        .map_err(|_| format!("seed network: bad address {addr:?}"))?;
    let prefix: u8 = prefix
        .trim()
        .parse()
        .map_err(|_| format!("seed network: bad prefix in {text:?}"))?;
    Ok((addr, prefix))
}

fn parse_ipv4(text: &str, what: &str) -> Result<Ipv4Addr, String> {
    let addr: Ipv4Addr = text
        .trim()
        .parse()
        .map_err(|_| format!("seed network: bad {what} {text:?}"))?;
    if addr.is_unspecified() || addr.is_multicast() {
        return Err(format!("seed network: {what} {addr} is not usable"));
    }
    Ok(addr)
}

// ---- TOML subset parser -------------------------------------------
//
// Supported: `key = "string"`, `key = 'string'`,
// `key = ["a", "b"]` (arrays may span lines), `#` comments, and a
// single `[network]` table. Everything else is an error naming the
// line. Values are never echoed in errors beyond the key name, so a
// mistyped credential field cannot leak into the boot log.

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlValue {
    Str(String),
    Arr(Vec<String>),
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut in_lit = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_str => escaped = true,
            '"' if !in_lit => in_str = !in_str,
            '\'' if !in_str => in_lit = !in_lit,
            '#' if !in_str && !in_lit => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(text: &str, line_no: usize) -> Result<(String, &str), String> {
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix('\'') {
        let end = rest
            .find('\'')
            .ok_or_else(|| format!("seed line {line_no}: unterminated string"))?;
        // Literal strings get the same control-character rule
        // as basic strings; otherwise `'...<ESC>...'` smuggles
        // escapes into values the basic form refuses.
        if rest[..end].chars().any(char::is_control) {
            return Err(format!(
                "seed line {line_no}: control character in string value"
            ));
        }
        return Ok((rest[..end].to_string(), &rest[end + 1..]));
    }
    let rest = text
        .strip_prefix('"')
        .ok_or_else(|| format!("seed line {line_no}: expected a quoted string value"))?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &rest[index + 1..])),
            '\\' => {
                let (_, esc) = chars
                    .next()
                    .ok_or_else(|| format!("seed line {line_no}: dangling escape"))?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    other => {
                        return Err(format!("seed line {line_no}: unsupported escape \\{other}"))
                    }
                }
            }
            c if c.is_control() => {
                return Err(format!(
                    "seed line {line_no}: control character in string value"
                ))
            }
            c => out.push(c),
        }
    }
    Err(format!("seed line {line_no}: unterminated string"))
}

fn parse_toml_value(text: &str, line_no: usize) -> Result<TomlValue, String> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('[') {
        let mut items = Vec::new();
        let mut rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            if !after.trim().is_empty() {
                return Err(format!("seed line {line_no}: trailing content after array"));
            }
            return Ok(TomlValue::Arr(items));
        }
        loop {
            let (item, after) = parse_toml_string(rest, line_no)?;
            items.push(item);
            let after = after.trim_start();
            if let Some(next) = after.strip_prefix(',') {
                rest = next.trim_start();
                if let Some(done) = rest.strip_prefix(']') {
                    if !done.trim().is_empty() {
                        return Err(format!("seed line {line_no}: trailing content after array"));
                    }
                    return Ok(TomlValue::Arr(items));
                }
            } else if let Some(done) = after.strip_prefix(']') {
                if !done.trim().is_empty() {
                    return Err(format!("seed line {line_no}: trailing content after array"));
                }
                return Ok(TomlValue::Arr(items));
            } else {
                return Err(format!("seed line {line_no}: expected ',' or ']' in array"));
            }
        }
    }
    let (value, after) = parse_toml_string(text, line_no)?;
    if !after.trim().is_empty() {
        return Err(format!("seed line {line_no}: trailing content after value"));
    }
    Ok(TomlValue::Str(value))
}

/// Parse and validate `oxidation-seed.toml` text.
///
/// Example:
/// ```toml
/// admin_user = "chris"
/// hostname = "pure-01"
/// ssh_authorized_keys = ["ssh-ed25519 AAAA... laptop"]
/// # console_password_hash = "$argon2id$..."  # optional, hash only
///
/// [network]
/// address = "192.168.1.50/24"
/// gateway = "192.168.1.1"
/// dns = ["1.1.1.1", "9.9.9.9"]
///
/// [wifi]
/// ssid = "HomeNet"
/// pmk_hex = "0123...64 hex chars...cdef"  # oxidation-wpa pmk
/// ```
pub fn parse_seed_toml(text: &str) -> Result<SeedConfig, String> {
    if text.len() > MAX_SEED_BYTES {
        return Err(format!(
            "seed file is {} bytes, over the {MAX_SEED_BYTES} byte cap; refusing",
            text.len()
        ));
    }
    if text.contains("PRIVATE KEY") {
        return Err("seed contains private key material; refusing".to_string());
    }
    // Join multi-line arrays into one logical line first.
    let mut logical: Vec<(usize, String)> = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim().to_string();
        match &mut pending {
            Some((_, buf)) => {
                buf.push(' ');
                buf.push_str(&line);
                if line.contains(']') {
                    logical.push(pending.take().unwrap());
                }
            }
            None => {
                if line.is_empty() {
                    continue;
                }
                if line.contains('[')
                    && !line.starts_with('[')
                    && !line[line.find('[').unwrap()..].contains(']')
                {
                    pending = Some((index + 1, line));
                } else {
                    logical.push((index + 1, line));
                }
            }
        }
    }
    if let Some((line_no, _)) = pending {
        return Err(format!("seed line {line_no}: unterminated array"));
    }

    let mut seed = SeedConfig {
        admin_user: None,
        hostname: None,
        authorized_keys: Vec::new(),
        console_password_hash: None,
        static_ipv4: None,
        wifi: None,
        source: SeedSource::Oxseed,
    };
    let mut seen: Vec<String> = Vec::new();
    // Current table: "", "network" or "wifi" (TOML semantics:
    // keys after a table header belong to that table).
    let mut table = "";
    let mut seen_tables: Vec<&str> = Vec::new();
    let mut net_addr: Option<(Ipv4Addr, u8)> = None;
    let mut net_gateway: Option<Ipv4Addr> = None;
    let mut net_dns: Vec<Ipv4Addr> = Vec::new();
    let mut wifi_ssid: Option<String> = None;
    let mut wifi_pmk: Option<[u8; 32]> = None;

    for (line_no, line) in &logical {
        let line_no = *line_no;
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let header = header.trim();
            if (header == "network" || header == "wifi") && !seen_tables.contains(&header) {
                seen_tables.push(header);
                table = if header == "network" {
                    "network"
                } else {
                    "wifi"
                };
                continue;
            }
            return Err(format!(
                "seed line {line_no}: unsupported or duplicate table [{header}] \
                 (only [network] and [wifi], once each)"
            ));
        }
        let (key, value_text) = line
            .split_once('=')
            .ok_or_else(|| format!("seed line {line_no}: expected key = value"))?;
        let key = key.trim();
        let scoped = if table.is_empty() {
            key.to_string()
        } else {
            format!("{table}.{key}")
        };
        if seen.contains(&scoped) {
            return Err(format!("seed line {line_no}: duplicate key {scoped}"));
        }
        seen.push(scoped);
        let value = parse_toml_value(value_text, line_no)?;
        let as_str = |value: &TomlValue| -> Result<String, String> {
            match value {
                TomlValue::Str(s) => Ok(s.clone()),
                TomlValue::Arr(_) => Err(format!(
                    "seed line {line_no}: {key} must be a string, not an array"
                )),
            }
        };
        let as_arr = |value: &TomlValue| -> Result<Vec<String>, String> {
            match value {
                TomlValue::Arr(items) => Ok(items.clone()),
                TomlValue::Str(s) => Ok(vec![s.clone()]),
            }
        };
        if table == "network" {
            match key {
                "address" => net_addr = Some(parse_cidr(&as_str(&value)?)?),
                "gateway" => net_gateway = Some(parse_ipv4(&as_str(&value)?, "gateway")?),
                "dns" => {
                    for entry in as_arr(&value)? {
                        for part in entry.split(',') {
                            if !part.trim().is_empty() {
                                // A seed needs a resolver or two;
                                // an unbounded list only bloats
                                // network.conf on var.
                                if net_dns.len() >= MAX_SEED_DNS_SERVERS {
                                    return Err(format!(
                                        "seed line {line_no}: more than \
                                         {MAX_SEED_DNS_SERVERS} dns servers"
                                    ));
                                }
                                net_dns.push(parse_ipv4(part, "dns server")?);
                            }
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "seed line {line_no}: unknown network key {other:?} \
                         (address, gateway, dns)"
                    ))
                }
            }
            continue;
        }
        if table == "wifi" {
            match key {
                "ssid" => {
                    let ssid = as_str(&value)?;
                    if !valid_ssid(&ssid) {
                        return Err(format!(
                            "seed line {line_no}: invalid wifi ssid (1-32 bytes, \
                             no control characters)"
                        ));
                    }
                    wifi_ssid = Some(ssid);
                }
                "pmk_hex" | "passphrase_hash" => {
                    if wifi_pmk.is_some() {
                        return Err(format!(
                            "seed line {line_no}: wifi PMK given twice \
                             (pmk_hex and passphrase_hash are the same field)"
                        ));
                    }
                    wifi_pmk = Some(
                        parse_pmk_hex(&as_str(&value)?)
                            .map_err(|e| format!("seed line {line_no}: wifi {e}"))?,
                    );
                }
                "passphrase" => {
                    return Err(format!(
                        "seed line {line_no}: plaintext wifi passphrase is refused; \
                         use pmk_hex (the 64-hex passphrase hash from \
                         `oxidation-wpa pmk <ssid> --passphrase-file PATH`)"
                    ));
                }
                other => {
                    return Err(format!(
                        "seed line {line_no}: unknown wifi key {other:?} \
                         (ssid, pmk_hex)"
                    ))
                }
            }
            continue;
        }
        match key {
            "admin_user" => {
                let user = as_str(&value)?;
                if !valid_admin_user(&user) {
                    return Err(format!("seed line {line_no}: invalid admin_user"));
                }
                seed.admin_user = Some(user);
            }
            "hostname" => {
                let hostname = as_str(&value)?;
                if !valid_hostname(&hostname) {
                    return Err(format!("seed line {line_no}: invalid hostname"));
                }
                seed.hostname = Some(hostname);
            }
            "ssh_authorized_key" | "ssh_authorized_keys" => {
                let keys = as_arr(&value)?;
                // One array element is one key: an embedded
                // newline (TOML `\n` escape) must not smuggle
                // extra keys past the per-element spelling.
                if keys.iter().any(|k| k.chars().any(char::is_control)) {
                    return Err(format!(
                        "seed line {line_no}: control character in ssh_authorized_keys"
                    ));
                }
                let validated = validate_authorized_keys(&keys.join("\n"))
                    .map_err(|e| format!("seed line {line_no}: {e}"))?;
                seed.authorized_keys = validated;
            }
            "console_password_hash" => {
                let hash = as_str(&value)?;
                // A hash is one line: an embedded newline
                // (TOML `\n` escape) would inject extra shadow
                // lines (a duplicate root lock bricks the
                // getty parse; a root hash is refused by
                // validate_console_shadow, but neither may be
                // staged in the first place).
                if hash.chars().any(char::is_control) {
                    return Err(format!(
                        "seed line {line_no}: control character in console_password_hash"
                    ));
                }
                // Validate against a placeholder user now; the real
                // admin name is checked again when staging shadow.
                validate_console_shadow(&format!("seedcheck:{hash}"), "seedcheck")
                    .map_err(|e| format!("seed line {line_no}: {e}"))?;
                seed.console_password_hash = Some(hash);
            }
            "console_password" => {
                return Err(format!(
                    "seed line {line_no}: plaintext console_password is refused; \
                     use console_password_hash (Argon2id) or the console wizard"
                ));
            }
            other => {
                return Err(format!(
                    "seed line {line_no}: unknown key {other:?} (admin_user, hostname, \
                     ssh_authorized_keys, console_password_hash, [network], [wifi])"
                ));
            }
        }
    }
    if seen_tables.contains(&"network") || net_addr.is_some() {
        let (addr, prefix) =
            net_addr.ok_or("seed [network] table needs an address (a.b.c.d/nn)".to_string())?;
        validate_static(addr, prefix, net_gateway)?;
        seed.static_ipv4 = Some(StaticIpv4 {
            addr,
            prefix,
            gateway: net_gateway,
            dns: net_dns,
        });
    }
    if seen_tables.contains(&"wifi") {
        match (wifi_ssid, wifi_pmk) {
            (Some(ssid), Some(pmk)) => seed.wifi = Some(WifiSeed { ssid, pmk }),
            _ => return Err("seed [wifi] table needs both ssid and pmk_hex".to_string()),
        }
    }
    if !seed.has_credential() {
        return Err(
            "seed has no credential: set ssh_authorized_keys and/or console_password_hash"
                .to_string(),
        );
    }
    Ok(seed)
}

/// Map a parsed NoCloud/OCI cloud config onto a seed. Returns
/// `None` when the volume carries no keys and no hostname (an
/// empty cidata volume is not a seed; the wizard may still run).
/// Pure is single-admin: keys for several distinct users are an
/// error, the cloud-init `admin` placeholder means the configured
/// default admin.
pub fn seed_from_cloud_config(
    config: &CloudConfig,
    default_admin: &str,
) -> Result<Option<SeedConfig>, String> {
    let hostname = match &config.hostname {
        Some(name) if valid_hostname(name) => Some(name.clone()),
        Some(name) => return Err(format!("cloud-init seed: invalid hostname {name:?}")),
        None => None,
    };
    let users_with_keys: Vec<(&String, &Vec<String>)> = config
        .ssh_keys
        .iter()
        .filter(|(_, keys)| !keys.is_empty())
        .collect();
    if users_with_keys.is_empty() {
        if hostname.is_none() {
            return Ok(None);
        }
        return Err(
            "cloud-init seed sets a hostname but no ssh_authorized_keys; \
             nobody could log in"
                .to_string(),
        );
    }
    if users_with_keys.len() > 1 {
        let names: Vec<&str> = users_with_keys.iter().map(|(u, _)| u.as_str()).collect();
        return Err(format!(
            "cloud-init seed has keys for multiple users ({}); Pure is single-admin",
            names.join(", ")
        ));
    }
    let (user, keys) = users_with_keys[0];
    let admin_user = if user == "admin" {
        None
    } else if valid_admin_user(user) {
        Some(user.clone())
    } else {
        return Err(format!("cloud-init seed: invalid user {user:?}"));
    };
    let _ = default_admin;
    // Strict Ed25519 validation (the daemon's usable type). An
    // RSA/ECDSA-only cloud seed fails here with a clear message
    // instead of booting to a login nobody can use.
    let authorized_keys =
        validate_authorized_keys(&keys.join("\n")).map_err(|e| format!("cloud-init seed: {e}"))?;
    Ok(Some(SeedConfig {
        admin_user,
        hostname,
        authorized_keys,
        console_password_hash: None,
        static_ipv4: None,
        wifi: None,
        source: SeedSource::NoCloud,
    }))
}

// ---- Var-side state ------------------------------------------------

fn lib_dir(var_dir: &Path) -> PathBuf {
    var_dir.join("lib/oxidation")
}

/// The admin user recorded on var by a seed/wizard/installer, if
/// any. PID 1 and firstboot both adopt it over the image default.
pub fn recorded_admin_user(var_dir: &Path) -> Option<String> {
    let text = crate::firstboot::read_capped_text(
        &lib_dir(var_dir).join("admin-user"),
        "admin-user",
        1024,
    )
    .ok()??;
    let name = text.trim();
    valid_admin_user(name).then(|| name.to_string())
}

/// True when var already carries a usable credential (admin SSH
/// keys or a console password) for `admin_user` or any recorded
/// admin. Existing identity always wins: seed volumes are then
/// ignored entirely, even a malformed one left plugged in.
pub fn identity_exists(var_dir: &Path, admin_user: &str) -> bool {
    let mut candidates = vec![admin_user.to_string()];
    if let Some(recorded) = recorded_admin_user(var_dir) {
        if recorded != admin_user {
            candidates.push(recorded);
        }
    }
    for user in &candidates {
        let keys = var_dir.join("home").join(user).join(".ssh/authorized_keys");
        // Any non-whitespace byte counts, valid UTF-8 or not:
        // a corrupt keys file is an existing identity to fail
        // closed on, not an absence a seed may overwrite.
        if file_has_non_whitespace(&keys) {
            return true;
        }
    }
    let shadow = lib_dir(var_dir).join("console/shadow");
    if let Ok(Some(text)) = crate::firstboot::read_capped_text(
        &shadow,
        "console shadow",
        crate::firstboot::MAX_CONSOLE_SHADOW_BYTES,
    ) {
        for user in &candidates {
            if validate_console_shadow(&text, user).unwrap_or(false) {
                return true;
            }
        }
        // A shadow carrying any non-locked hash line is an
        // existing identity even when the hash is malformed:
        // firstboot then fails closed on it instead of a seed
        // silently replacing the credential. A locked-only
        // shadow (key-only identity, keys since removed) is
        // not a credential and does not block re-setup.
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((_, hash)) = line.split_once(':') {
                if hash != "!" && hash != "*" && !hash.is_empty() {
                    return true;
                }
            }
        }
    } else if file_has_non_whitespace(&shadow) {
        // Present but unreadable/oversize/non-UTF-8: existing
        // identity material, fail closed.
        return true;
    }
    false
}

/// True when `path` exists and holds a non-whitespace byte in
/// its first chunk, or is larger than the chunk (a huge
/// identity file is identity material, not an absence).
fn file_has_non_whitespace(path: &Path) -> bool {
    use std::io::Read as _;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 8192];
    match file.read(&mut buf) {
        Ok(0) => false,
        Ok(n) => {
            buf[..n].iter().any(|b| !b.is_ascii_whitespace())
                || (n == buf.len() && file.read(&mut [0u8; 1]).is_ok_and(|m| m > 0))
        }
        Err(_) => true,
    }
}

/// True when a seed was already applied to this var (marker
/// present). The seed volume is then ignored even if the identity
/// was later removed; the console wizard remains available.
pub fn seed_already_applied(var_dir: &Path) -> bool {
    lib_dir(var_dir).join("seed-applied").exists()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSeed {
    pub admin_user: String,
    pub hostname: String,
    pub authorized_keys: usize,
    pub console_password: bool,
    pub static_ipv4: bool,
    /// SSID provisioned from the seed, if any. The PMK is never
    /// part of this report (it would end up in logs).
    pub wifi_ssid: Option<String>,
}

/// Write a validated seed identity into var: admin home + keys,
/// console shadow (hash only, root locked), hostname, admin-user
/// record, static network config, and the applied marker (source
/// and seed digest, no secret material).
///
/// `seed_digest` is the SHA-256 hex of the seed file bytes when
/// the source is a file.
pub fn apply_seed_to_var(
    var_dir: &Path,
    seed: &SeedConfig,
    default_admin: &str,
    seed_digest: Option<&str>,
) -> Result<AppliedSeed, String> {
    if !seed.has_credential() {
        return Err("refusing to apply a seed with no credential".to_string());
    }
    let admin_user = seed
        .admin_user
        .clone()
        .unwrap_or_else(|| default_admin.to_string());
    if !valid_admin_user(&admin_user) {
        return Err(format!("invalid admin user {admin_user:?}"));
    }
    // Re-validate everything that is rendered into var files,
    // whatever constructor built the SeedConfig: hostname and
    // SSID into config/marker/report lines, the hash into the
    // shadow, the digest into the marker. Parsers validate
    // already; apply is the gate that cannot be bypassed.
    if let Some(name) = &seed.hostname {
        if !valid_hostname(name) {
            return Err(format!("invalid hostname {name:?}"));
        }
    }
    if let Some(wifi) = &seed.wifi {
        if !valid_ssid(&wifi.ssid) {
            return Err("invalid wifi ssid".to_string());
        }
    }
    if let Some(hash) = &seed.console_password_hash {
        if hash.chars().any(char::is_control) {
            return Err("console password hash contains control characters".to_string());
        }
        validate_console_shadow(&format!("{admin_user}:{hash}"), &admin_user)?;
    }
    if let Some(digest) = seed_digest {
        let ok = !digest.is_empty()
            && digest.len() <= 128
            && digest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
        if !ok {
            return Err("invalid seed reference".to_string());
        }
    }
    let hostname = match &seed.hostname {
        Some(name) => name.clone(),
        None => fs::read_to_string(lib_dir(var_dir).join("hostname"))
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|name| valid_hostname(name))
            .unwrap_or_else(|| "oxidation".to_string()),
    };
    let keys_text = if seed.authorized_keys.is_empty() {
        None
    } else {
        Some(seed.authorized_keys.join("\n"))
    };
    let shadow_text = seed
        .console_password_hash
        .as_ref()
        .map(|hash| format!("{admin_user}:{hash}\nroot:!\n"));
    let key_count = stage_var_identity(
        var_dir,
        &admin_user,
        &hostname,
        keys_text.as_deref(),
        shadow_text.as_deref(),
    )?;
    ensure_dir(&lib_dir(var_dir), 0o755, None)?;
    write_if_drifted(
        &lib_dir(var_dir).join("admin-user"),
        format!("{admin_user}\n").as_bytes(),
        0o644,
    )?;
    let network_path = lib_dir(var_dir).join("network.conf");
    refuse_symlink(&network_path)?;
    match &seed.static_ipv4 {
        Some(static_ipv4) => {
            write_atomic(
                &network_path,
                static_ipv4.to_network_conf().as_bytes(),
                0o644,
            )?;
        }
        None => {
            // The seed is authoritative for first-boot network
            // state: no static config in the seed means DHCP, so a
            // stale file from a crashed earlier attempt must not
            // silently pin an address.
            let _ = fs::remove_file(&network_path);
        }
    }
    let wifi_path = lib_dir(var_dir).join("wifi.conf");
    refuse_symlink(&wifi_path)?;
    match &seed.wifi {
        Some(wifi) => {
            // 0600: the PMK is credential-equivalent for this
            // SSID. Consumed by `oxidation-wpa connect
            // --wifi-config`; never logged.
            write_atomic(&wifi_path, wifi.to_wifi_conf().as_bytes(), 0o600)?;
        }
        None => {
            // Same authoritative-seed rule as network.conf: no
            // [wifi] in the seed means no provisioned network,
            // and a stale PMK from a crashed attempt must not
            // linger on var.
            let _ = fs::remove_file(&wifi_path);
        }
    }
    let marker = format!(
        "source={}\nadmin_user={admin_user}\nhostname={hostname}\nseed_ref={}\n",
        seed.source.as_str(),
        seed_digest.unwrap_or("-")
    );
    write_atomic(
        &lib_dir(var_dir).join("seed-applied"),
        marker.as_bytes(),
        0o600,
    )?;
    Ok(AppliedSeed {
        admin_user,
        hostname,
        authorized_keys: key_count,
        console_password: seed.console_password_hash.is_some(),
        static_ipv4: seed.static_ipv4.is_some(),
        wifi_ssid: seed.wifi.as_ref().map(|w| w.ssid.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firstboot::hash_console_password;

    const TEST_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example";

    fn temp_var(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxpure-seed-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_full_seed_with_static_network() {
        let seed = parse_seed_toml(&format!(
            "# my seed\nadmin_user = \"chris\"\nhostname = \"pure-01\"\n\
             ssh_authorized_keys = [\n  \"{TEST_PUB}\",\n]\n\n\
             [network]\naddress = \"192.168.1.50/24\"\ngateway = \"192.168.1.1\"\n\
             dns = [\"1.1.1.1\", \"9.9.9.9\"]\n"
        ))
        .unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("chris"));
        assert_eq!(seed.hostname.as_deref(), Some("pure-01"));
        assert_eq!(seed.authorized_keys.len(), 1);
        let net = seed.static_ipv4.unwrap();
        assert_eq!(net.addr, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(net.prefix, 24);
        assert_eq!(net.gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(net.dns.len(), 2);
        let conf = net.to_network_conf();
        assert!(conf.contains("ip_mode=static"));
        assert!(conf.contains("static_addr=192.168.1.50/24"));
        assert!(conf.contains("dns=1.1.1.1,9.9.9.9"));
    }

    #[test]
    fn rejects_bad_seeds_loudly() {
        // No credential.
        assert!(parse_seed_toml("hostname = \"pure-01\"\n").is_err());
        // Plaintext password, private key, unknown key, duplicates.
        assert!(parse_seed_toml("console_password = \"hunter2hunter2\"\n").is_err());
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"-----{} OPENSSH PRIVATE KEY-----\"]\n",
            "BEGIN"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\ntypo_key = \"x\"\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "hostname = \"a\"\nhostname = \"b\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .is_err());
        // RSA key: daemon cannot use it, fail at seed time.
        assert!(parse_seed_toml(
            "ssh_authorized_keys = [\"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 x\"]\n"
        )
        .is_err());
        // Bad admin / hostname / network values.
        assert!(parse_seed_toml(&format!(
            "admin_user = \"root\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "hostname = \"-bad-\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[network]\naddress = \"192.168.1.50/24\"\ngateway = \"10.0.0.1\"\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[network]\ngateway = \"192.168.1.1\"\n"
        ))
        .is_err());
        // Oversize.
        assert!(parse_seed_toml(&"x".repeat(MAX_SEED_BYTES + 1)).is_err());
        // DNS list cap (run-0055 fuzz slice).
        let dns: Vec<String> = (1..=MAX_SEED_DNS_SERVERS + 1)
            .map(|i| format!("\"10.0.0.{i}\""))
            .collect();
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[network]\n\
             address = \"192.168.1.50/24\"\ndns = [{}]\n",
            dns.join(", ")
        ))
        .is_err());
    }

    #[test]
    fn console_hash_only_seed_is_a_credential() {
        let hash = hash_console_password("a long console password").unwrap();
        let seed = parse_seed_toml(&format!(
            "admin_user = \"chris\"\nconsole_password_hash = \"{hash}\"\n"
        ))
        .unwrap();
        assert!(seed.has_credential());
        assert!(seed.authorized_keys.is_empty());
    }

    #[test]
    fn apply_writes_identity_marker_and_network() {
        let var = temp_var("apply");
        let seed = parse_seed_toml(&format!(
            "admin_user = \"chris\"\nhostname = \"pure-01\"\n\
             ssh_authorized_keys = [\"{TEST_PUB}\"]\n\
             [network]\naddress = \"10.0.2.15/24\"\ngateway = \"10.0.2.2\"\n"
        ))
        .unwrap();
        assert!(!identity_exists(&var, "oxidation"));
        let applied = apply_seed_to_var(&var, &seed, "oxidation", Some("abc123")).unwrap();
        assert_eq!(applied.admin_user, "chris");
        assert_eq!(applied.authorized_keys, 1);
        assert!(identity_exists(&var, "oxidation"));
        assert_eq!(recorded_admin_user(&var).as_deref(), Some("chris"));
        assert!(seed_already_applied(&var));
        let marker = fs::read_to_string(var.join("lib/oxidation/seed-applied")).unwrap();
        assert!(marker.contains("source=oxseed"));
        assert!(marker.contains("seed_ref=abc123"));
        let keys = fs::read_to_string(var.join("home/chris/.ssh/authorized_keys")).unwrap();
        assert!(keys.contains("ssh-ed25519"));
        let net = fs::read_to_string(var.join("lib/oxidation/network.conf")).unwrap();
        assert!(net.contains("static_addr=10.0.2.15/24"));
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn nocloud_mapping_strictness() {
        let mut config = CloudConfig::default();
        crate::cloudinit::parse_meta_data(
            "instance-id: iid-1\nlocal-hostname: pure-01\n",
            &mut config,
        );
        crate::cloudinit::parse_user_data(
            &format!("#cloud-config\nssh_authorized_keys:\n  - {TEST_PUB}\n"),
            &mut config,
        )
        .unwrap();
        let seed = seed_from_cloud_config(&config, "oxidation")
            .unwrap()
            .unwrap();
        assert_eq!(seed.source, SeedSource::NoCloud);
        assert_eq!(seed.admin_user, None, "admin placeholder = image default");
        assert_eq!(seed.hostname.as_deref(), Some("pure-01"));

        // Empty cidata is not a seed.
        assert!(seed_from_cloud_config(&CloudConfig::default(), "oxidation")
            .unwrap()
            .is_none());

        // RSA-only cloud seed: loud error, not a no-login boot.
        let mut rsa = CloudConfig::default();
        crate::cloudinit::parse_user_data(
            "#cloud-config\nssh_authorized_keys:\n  - ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJAB x\n",
            &mut rsa,
        )
        .unwrap();
        assert!(seed_from_cloud_config(&rsa, "oxidation").is_err());

        // Multiple users: single-admin error.
        let mut multi = CloudConfig::default();
        crate::cloudinit::parse_user_data(
            &format!(
                "#cloud-config\nusers:\n  - name: alice\n    ssh_authorized_keys:\n      - {TEST_PUB}\n  - name: bob\n    ssh_authorized_keys:\n      - {TEST_PUB}\n"
            ),
            &mut multi,
        )
        .unwrap();
        assert!(seed_from_cloud_config(&multi, "oxidation").is_err());
    }

    const TEST_PMK_HEX: &str = "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e";

    #[test]
    fn parses_wifi_seed_and_applies_0600() {
        use std::os::unix::fs::PermissionsExt;
        let seed = parse_seed_toml(&format!(
            "admin_user = \"chris\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n\n\
             [wifi]\nssid = \"IEEE\"\npmk_hex = \"{TEST_PMK_HEX}\"\n"
        ))
        .unwrap();
        let wifi = seed.wifi.clone().expect("wifi");
        assert_eq!(wifi.ssid, "IEEE");
        assert_eq!(&wifi.pmk[..4], &[0xf4, 0x2c, 0x6f, 0xc5]);
        // Debug and the applied report never carry the PMK.
        let debug = format!("{seed:?}");
        assert!(!debug.contains(TEST_PMK_HEX), "PMK leaked in Debug");
        assert!(debug.contains("<redacted>"));

        let var = temp_var("wifi");
        let applied = apply_seed_to_var(&var, &seed, "oxidation", Some("abc123")).unwrap();
        assert_eq!(applied.wifi_ssid.as_deref(), Some("IEEE"));
        let path = var.join("lib/oxidation/wifi.conf");
        let conf = fs::read_to_string(&path).unwrap();
        assert!(conf.contains("ssid=IEEE\n"));
        assert!(conf.contains(&format!("pmk_hex={TEST_PMK_HEX}\n")));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "wifi.conf must be 0600"
        );
        // Marker carries no secret material either.
        let marker = fs::read_to_string(var.join("lib/oxidation/seed-applied")).unwrap();
        assert!(!marker.contains(TEST_PMK_HEX));

        // A seed without [wifi] removes a stale wifi.conf.
        let plain = parse_seed_toml(&format!(
            "admin_user = \"chris\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .unwrap();
        let applied = apply_seed_to_var(&var, &plain, "oxidation", None).unwrap();
        assert_eq!(applied.wifi_ssid, None);
        assert!(!path.exists(), "stale wifi.conf must be removed");
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn wifi_seed_rejects_plaintext_and_bad_hashes_without_echo() {
        let base = format!("ssh_authorized_keys = [\"{TEST_PUB}\"]\n[wifi]\nssid = \"IEEE\"\n");
        // Plaintext passphrase: refused, value never echoed.
        let err = parse_seed_toml(&format!("{base}passphrase = \"hunter2hunter2\"\n")).unwrap_err();
        assert!(
            err.contains("plaintext wifi passphrase is refused"),
            "{err}"
        );
        assert!(!err.contains("hunter2"), "passphrase echoed: {err}");
        // Bad PMK spellings: short, non-hex, both aliases at once.
        for bad in [
            "pmk_hex = \"abcd\"",
            "pmk_hex = \"zzzz6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e\"",
        ] {
            let err = parse_seed_toml(&format!("{base}{bad}\n")).unwrap_err();
            assert!(err.contains("64 hex"), "{err}");
            assert!(!err.contains("zzzz"), "PMK echoed: {err}");
        }
        let err = parse_seed_toml(&format!(
            "{base}pmk_hex = \"{TEST_PMK_HEX}\"\npassphrase_hash = \"{TEST_PMK_HEX}\"\n"
        ))
        .unwrap_err();
        assert!(err.contains("given twice"), "{err}");
        // passphrase_hash alias alone is the same field.
        let seed =
            parse_seed_toml(&format!("{base}passphrase_hash = \"{TEST_PMK_HEX}\"\n")).unwrap();
        assert_eq!(seed.wifi.expect("wifi").ssid, "IEEE");
        // Incomplete table, bad SSID, unknown key, duplicate table.
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[wifi]\nssid = \"IEEE\"\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[wifi]\nssid = \"{}\"\npmk_hex = \"{TEST_PMK_HEX}\"\n",
            "x".repeat(33)
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "{base}pmk_hex = \"{TEST_PMK_HEX}\"\ntypo = \"x\"\n"
        ))
        .is_err());
        assert!(parse_seed_toml(&format!(
            "{base}pmk_hex = \"{TEST_PMK_HEX}\"\n[wifi]\nssid = \"Other\"\n"
        ))
        .is_err());
        // [network] and [wifi] coexist, either order.
        let seed = parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[wifi]\nssid = \"IEEE\"\n\
             pmk_hex = \"{TEST_PMK_HEX}\"\n[network]\naddress = \"10.0.2.15/24\"\n"
        ))
        .unwrap();
        assert!(seed.wifi.is_some() && seed.static_ipv4.is_some());
    }
    #[test]
    fn seed_refuses_newline_injection_in_hash_and_keys() {
        // Regression (run-0155 fuzz slice): a TOML \n escape
        // in console_password_hash injected extra shadow
        // lines; in a key element it smuggled extra keys.
        let hash = hash_console_password("a long console password").unwrap();
        let err =
            parse_seed_toml(&format!("console_password_hash = \"{hash}\\nroot:!\"\n")).unwrap_err();
        assert!(err.contains("control character"), "{err}");
        let err = parse_seed_toml(&format!(
            "ssh_authorized_keys = [\"{TEST_PUB}\\n{TEST_PUB}\"]\n"
        ))
        .unwrap_err();
        assert!(err.contains("control character"), "{err}");
        // Literal strings refuse controls too.
        assert!(parse_seed_toml(&format!(
            "hostname = 'pure\x1b[31m-01'\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .is_err());
    }

    #[test]
    fn ssid_edge_whitespace_and_bidi_refused() {
        // wifi.conf is trimmed key=value: an edge-space SSID
        // would re-parse as a different network name.
        for bad in [" HomeNet", "HomeNet ", "Home\u{202e}Net", "\tHomeNet"] {
            assert!(!valid_ssid(bad), "{bad:?}");
            assert!(parse_seed_toml(&format!(
                "ssh_authorized_keys = [\"{TEST_PUB}\"]\n[wifi]\nssid = \"{bad}\"\npmk_hex = \"{TEST_PMK_HEX}\"\n"
            ))
            .is_err());
        }
        assert!(valid_ssid("Home Net 5G"));
    }

    #[test]
    fn apply_revalidates_rendered_fields() {
        // SeedConfig is a pub struct; apply must not render
        // an unvalidated hostname/hash/digest/SSID into var
        // files whatever constructor built it.
        let var = temp_var("apply-revalidate");
        let base = parse_seed_toml(&format!(
            "admin_user = \"chris\"\nhostname = \"pure-01\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
        ))
        .unwrap();
        let mut seed = base.clone();
        seed.hostname = Some("pure-01\nseed_ref=forged".to_string());
        assert!(apply_seed_to_var(&var, &seed, "oxidation", None).is_err());
        let mut seed = base.clone();
        seed.console_password_hash = Some("$argon2id$bad\nroot:!".to_string());
        assert!(apply_seed_to_var(&var, &seed, "oxidation", None).is_err());
        assert!(apply_seed_to_var(&var, &base, "oxidation", Some("abc\nsource=wizard")).is_err());
        let mut seed = base.clone();
        seed.wifi = Some(WifiSeed {
            ssid: " HomeNet".to_string(),
            pmk: [0u8; 32],
        });
        assert!(apply_seed_to_var(&var, &seed, "oxidation", None).is_err());
        assert!(!identity_exists(&var, "chris"));
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn invalid_existing_credential_still_counts_as_identity() {
        // A malformed hash / non-UTF-8 keys file is existing
        // identity material: seeds must not replace it. A
        // locked-only shadow is not a credential.
        let var = temp_var("identity-invalid");
        fs::create_dir_all(var.join("lib/oxidation/console")).unwrap();
        fs::write(
            var.join("lib/oxidation/console/shadow"),
            "oxidation:$argon2id$garbage\nroot:!\n",
        )
        .unwrap();
        assert!(identity_exists(&var, "oxidation"));
        fs::write(
            var.join("lib/oxidation/console/shadow"),
            "oxidation:!\nroot:!\n",
        )
        .unwrap();
        assert!(!identity_exists(&var, "oxidation"));
        fs::create_dir_all(var.join("home/oxidation/.ssh")).unwrap();
        fs::write(
            var.join("home/oxidation/.ssh/authorized_keys"),
            [0xff, 0xfe],
        )
        .unwrap();
        assert!(identity_exists(&var, "oxidation"));
        let _ = fs::remove_dir_all(&var);
    }
}
