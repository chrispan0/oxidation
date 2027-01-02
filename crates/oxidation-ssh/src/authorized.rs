//! Fail-closed `authorized_keys` and trusted-CA parsing for the russh beta.
//!
//! OpenSSH semantics are deliberately narrowed, never widened:
//!
//! * Only `ssh-ed25519` keys can authenticate. Other well-formed key
//!   types are validated syntactically and skipped (they simply cannot
//!   log in through the beta; OpenSSH on port 22 still honours them).
//! * Any malformed line, unknown key type, unknown option, or option
//!   the beta cannot enforce (`environment=`, `permitopen=`,
//!   `cert-authority`, `principals=`, `tunnel=`, pattern `from=`, ...)
//!   rejects the *whole file*. A half-understood file must never
//!   authenticate anyone; fix the file or use port 22.
//! * Supported restrictions are enforced exactly: `restrict`, `pty`,
//!   `no-pty`, `command="..."`, `expiry-time="..."`, `from="CIDR,..."`,
//!   and the `no-*-forwarding` / `no-user-rc` family (forwarding, X11,
//!   agent and user-rc are always off in the beta, so these are
//!   accepted as no-ops rather than silently dropped).

use std::net::IpAddr;

pub const MAX_AUTHORIZED_KEYS: usize = 256;
pub const MAX_CA_KEYS: usize = 16;
pub const MAX_LINE_BYTES: usize = 8192;
pub const MAX_COMMAND_BYTES: usize = 4096;

const KNOWN_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = addr_text
            .parse()
            .map_err(|_| format!("unsupported from= pattern {text:?} (CIDR/IP only)"))?;
        let max_prefix: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            None => max_prefix,
            Some(p) => {
                let parsed: u8 = p
                    .parse()
                    .map_err(|_| format!("bad CIDR prefix in {text:?}"))?;
                if parsed > max_prefix {
                    return Err(format!("CIDR prefix too large in {text:?}"));
                }
                parsed
            }
        };
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (network, candidate): (u128, u128) = match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b)),
            // An IPv4-mapped IPv6 peer matches an IPv4 CIDR and vice versa
            // is *not* assumed: family mismatch never matches (fail closed).
            _ => return false,
        };
        let bits: u32 = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == 0 {
            return true;
        }
        let shift = bits - u32::from(self.prefix);
        (network >> shift) == (candidate >> shift)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restrictions {
    pub forced_command: Option<String>,
    pub allow_pty: bool,
    pub expiry_unix: Option<u64>,
    pub source_cidrs: Vec<Cidr>,
}

impl Default for Restrictions {
    fn default() -> Self {
        Self {
            forced_command: None,
            allow_pty: true,
            expiry_unix: None,
            source_cidrs: Vec::new(),
        }
    }
}

impl Restrictions {
    /// Source/expiry gate shared by key and certificate auth. An unknown
    /// peer address never satisfies a source restriction.
    pub fn permits(&self, peer: Option<IpAddr>, now_unix: u64) -> bool {
        if let Some(expiry) = self.expiry_unix {
            if now_unix >= expiry {
                return false;
            }
        }
        if self.source_cidrs.is_empty() {
            return true;
        }
        match peer {
            Some(ip) => self.source_cidrs.iter().any(|cidr| cidr.contains(ip)),
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    /// Base64 key blob exactly as written; the daemon compares SHA-256
    /// fingerprints, never raw blobs, against the verified offer.
    pub key_b64: String,
    pub restrictions: Restrictions,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorizedKeys {
    pub keys: Vec<AuthorizedKey>,
    /// Well-formed non-Ed25519 lines that cannot authenticate here.
    pub skipped_unsupported: usize,
}

/// Split the first whitespace-delimited field, honouring double quotes
/// and backslash escapes inside them (options like `command="echo hi"`).
fn split_first_field(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b' ' | b'\t' if !in_quotes => {
                return (&line[..index], line[index..].trim_start());
            }
            _ => {}
        }
    }
    (line, "")
}

/// Split an options field on commas outside quotes.
fn split_options(field: &str) -> Result<Vec<String>, String> {
    let mut options = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in field.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                current.push(ch);
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                options.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if in_quotes {
        return Err("unterminated quote in authorized_keys options".into());
    }
    options.push(current);
    if options.iter().any(|option| option.is_empty()) {
        return Err("empty authorized_keys option".into());
    }
    Ok(options)
}

fn unquote(value: &str) -> Result<String, String> {
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some(escaped @ ('"' | '\\')) => out.push(escaped),
                    _ => return Err(format!("unsupported escape in option value {value:?}")),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else if value.contains('"') {
        Err(format!("misplaced quote in option value {value:?}"))
    } else {
        Ok(value.to_string())
    }
}

/// `expiry-time` is UTC `YYYYMMDD[HHMM[SS]]` in OpenSSH.
fn parse_expiry(value: &str) -> Result<u64, String> {
    let digits = |range: std::ops::Range<usize>| -> Result<i64, String> {
        value
            .get(range)
            .and_then(|part| part.parse::<i64>().ok())
            .ok_or_else(|| format!("bad expiry-time {value:?}"))
    };
    if !matches!(value.len(), 8 | 12 | 14) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad expiry-time {value:?}"));
    }
    let (year, month, day) = (digits(0..4)?, digits(4..6)?, digits(6..8)?);
    let (hour, minute, second) = if value.len() >= 12 {
        (
            digits(8..10)?,
            digits(10..12)?,
            if value.len() == 14 {
                digits(12..14)?
            } else {
                0
            },
        )
    } else {
        (0, 0, 0)
    };
    // Real calendar dates only: days-from-civil would otherwise roll
    // an impossible date (Feb 30, Apr 31, Feb 29 in a non-leap year)
    // into the next month, keeping the key alive past the date the
    // operator wrote.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if !(1970..=9999).contains(&year)
        || day < 1
        || day > days_in_month
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("expiry-time out of range {value:?}"));
    }
    // Days-from-civil (Howard Hinnant's algorithm), no date crate needed.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let unix = days * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(unix).map_err(|_| format!("expiry-time before epoch {value:?}"))
}

fn parse_options(field: &str) -> Result<Restrictions, String> {
    let mut restrictions = Restrictions::default();
    for option in split_options(field)? {
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(unquote(value)?)),
            None => (option.as_str(), None),
        };
        let no_value = |name: &str| -> Result<(), String> {
            if value.is_some() {
                Err(format!("authorized_keys option {name} takes no value"))
            } else {
                Ok(())
            }
        };
        match name {
            "restrict" => {
                no_value(name)?;
                restrictions.allow_pty = false;
            }
            "pty" => {
                no_value(name)?;
                restrictions.allow_pty = true;
            }
            "no-pty" => {
                no_value(name)?;
                restrictions.allow_pty = false;
            }
            // Always off in the beta; accepting these is exact, not a drop.
            "no-port-forwarding" | "no-agent-forwarding" | "no-X11-forwarding" | "no-user-rc" => {
                no_value(name)?;
            }
            "command" => {
                let command = value.ok_or("command option needs a value")?;
                if command.is_empty()
                    || command.len() > MAX_COMMAND_BYTES
                    || command.contains(['\0', '\n', '\r'])
                {
                    return Err("invalid forced command in authorized_keys".into());
                }
                if restrictions.forced_command.is_some() {
                    return Err("duplicate command option in authorized_keys".into());
                }
                restrictions.forced_command = Some(command);
            }
            "expiry-time" => {
                let expiry = value.ok_or("expiry-time option needs a value")?;
                if restrictions.expiry_unix.is_some() {
                    return Err("duplicate expiry-time option in authorized_keys".into());
                }
                restrictions.expiry_unix = Some(parse_expiry(&expiry)?);
            }
            "from" => {
                let from = value.ok_or("from option needs a value")?;
                if !restrictions.source_cidrs.is_empty() {
                    return Err("duplicate from option in authorized_keys".into());
                }
                for pattern in from.split(',') {
                    restrictions.source_cidrs.push(Cidr::parse(pattern)?);
                }
                if restrictions.source_cidrs.len() > 32 {
                    return Err("too many from= patterns".into());
                }
            }
            other => {
                return Err(format!(
                    "unsupported authorized_keys option {other:?}: beta refuses the whole file (use OpenSSH on port 22 for this key)"
                ));
            }
        }
    }
    Ok(restrictions)
}

fn valid_b64(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 16_384
        && text.len().is_multiple_of(4)
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

pub fn parse_authorized_keys(text: &str) -> Result<AuthorizedKeys, String> {
    let mut parsed = AuthorizedKeys::default();
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(format!("authorized_keys line {line_number} too long"));
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (first, rest) = split_first_field(line);
        let (restrictions, key_field) = if KNOWN_KEY_TYPES.contains(&first) {
            (Restrictions::default(), line)
        } else {
            // Any non-key first field is an options field. parse_options
            // fails closed on anything unknown, which also covers a
            // bogus key type here; standalone `restrict`/`pty` (no
            // `-`, `=`, `,` or `@`) must reach it too.
            let restrictions = parse_options(first)
                .map_err(|error| format!("authorized_keys line {line_number}: {error}"))?;
            (restrictions, rest)
        };
        let mut fields = key_field.split_whitespace();
        let key_type = fields
            .next()
            .ok_or_else(|| format!("authorized_keys line {line_number}: missing key type"))?;
        if !KNOWN_KEY_TYPES.contains(&key_type) {
            return Err(format!(
                "authorized_keys line {line_number}: unknown key type {key_type:?}"
            ));
        }
        let key_b64 = fields
            .next()
            .ok_or_else(|| format!("authorized_keys line {line_number}: missing key blob"))?;
        if !valid_b64(key_b64) {
            return Err(format!(
                "authorized_keys line {line_number}: malformed key blob"
            ));
        }
        if key_type == "ssh-ed25519" {
            if parsed.keys.len() >= MAX_AUTHORIZED_KEYS {
                return Err("too many authorized_keys entries".into());
            }
            parsed.keys.push(AuthorizedKey {
                key_b64: key_b64.to_string(),
                restrictions,
            });
        } else {
            parsed.skipped_unsupported += 1;
        }
    }
    Ok(parsed)
}

/// Trusted user CA keys: bare `ssh-ed25519 <blob> [comment]` lines only.
/// Options here (e.g. `cert-authority,principals=...`) are refused:
/// principals are checked against the single configured admin instead.
pub fn parse_trusted_ca_keys(text: &str) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(format!("trusted CA line {line_number} too long"));
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let key_type = fields.next().unwrap_or_default();
        if key_type != "ssh-ed25519" {
            return Err(format!(
                "trusted CA line {line_number}: only bare ssh-ed25519 CA keys are supported, got {key_type:?}"
            ));
        }
        let key_b64 = fields
            .next()
            .ok_or_else(|| format!("trusted CA line {line_number}: missing key blob"))?;
        if !valid_b64(key_b64) {
            return Err(format!("trusted CA line {line_number}: malformed key blob"));
        }
        if keys.len() >= MAX_CA_KEYS {
            return Err("too many trusted CA keys".into());
        }
        keys.push(key_b64.to_string());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Syntactically valid base64 blob; fingerprint comparison is the
    // daemon's job, the parser only checks shape.
    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn plain_and_commented_keys_parse() {
        let parsed =
            parse_authorized_keys(&format!("# hi\n\nssh-ed25519 {BLOB} laptop\n")).unwrap();
        assert_eq!(parsed.keys.len(), 1);
        assert!(parsed.keys[0].restrictions.allow_pty);
    }

    #[test]
    fn restrictions_are_enforced_not_dropped() {
        let parsed = parse_authorized_keys(
            "restrict,pty,command=\"echo hi there\",from=\"10.0.0.0/8,192.168.1.5\"\n",
        );
        assert!(parsed.is_err(), "missing key after options must fail");
        let parsed = parse_authorized_keys(&format!(
            "restrict,command=\"echo hi there\",from=\"10.0.0.0/8\" ssh-ed25519 {BLOB}\n"
        ))
        .unwrap();
        let restrictions = &parsed.keys[0].restrictions;
        assert!(!restrictions.allow_pty);
        assert_eq!(
            restrictions.forced_command.as_deref(),
            Some("echo hi there")
        );
        assert!(restrictions.permits(Some("10.1.2.3".parse().unwrap()), 0));
        assert!(!restrictions.permits(Some("11.0.0.1".parse().unwrap()), 0));
        assert!(!restrictions.permits(None, 0), "unknown peer fails closed");
    }

    #[test]
    fn standalone_restrict_and_pty_options_parse() {
        let parsed = parse_authorized_keys(&format!("restrict ssh-ed25519 {BLOB}\n")).unwrap();
        assert!(!parsed.keys[0].restrictions.allow_pty);
        let parsed = parse_authorized_keys(&format!("pty ssh-ed25519 {BLOB}\n")).unwrap();
        assert!(parsed.keys[0].restrictions.allow_pty);
    }

    #[test]
    fn unknown_option_rejects_whole_file() {
        for line in [
            format!("environment=\"X=1\" ssh-ed25519 {BLOB}"),
            format!("permitopen=\"*:22\" ssh-ed25519 {BLOB}"),
            format!("cert-authority,principals=\"admin\" ssh-ed25519 {BLOB}"),
            format!("tunnel=\"0\" ssh-ed25519 {BLOB}"),
            format!("from=\"*.example.com\" ssh-ed25519 {BLOB}"),
            format!("from=\"!10.0.0.0/8\" ssh-ed25519 {BLOB}"),
            format!("bogus-option ssh-ed25519 {BLOB}"),
            "ssh-ed25519 not!base64".to_string(),
            "ssh-unknowntype AAAA".to_string(),
            format!("command=\"unterminated ssh-ed25519 {BLOB}"),
        ] {
            assert!(parse_authorized_keys(&line).is_err(), "{line}");
        }
        // One bad line poisons an otherwise good file.
        let mixed = format!("ssh-ed25519 {BLOB}\nenvironment=\"X=1\" ssh-ed25519 {BLOB}\n");
        assert!(parse_authorized_keys(&mixed).is_err());
    }

    #[test]
    fn unsupported_key_types_skip_but_stay_validated() {
        let parsed =
            parse_authorized_keys(&format!("ssh-rsa {BLOB} old\nssh-ed25519 {BLOB}\n")).unwrap();
        assert_eq!(parsed.keys.len(), 1);
        assert_eq!(parsed.skipped_unsupported, 1);
        assert!(parse_authorized_keys("ssh-rsa !!!\n").is_err());
    }

    #[test]
    fn expiry_time_parses_and_gates() {
        // 2027-01-01T00:00:00Z
        assert_eq!(parse_expiry("20270101").unwrap(), 1_798_761_600);
        assert_eq!(parse_expiry("20270101120000").unwrap(), 1_798_804_800);
        assert!(parse_expiry("20271301").is_err());
        assert!(parse_expiry("tomorrow").is_err());
        // Impossible calendar dates must not roll over into the next
        // month: that would keep the key alive past the written date.
        assert!(parse_expiry("20270230").is_err());
        assert!(parse_expiry("20270431").is_err());
        assert!(parse_expiry("20270229").is_err());
        assert!(parse_expiry("20280229").is_ok());
        let parsed =
            parse_authorized_keys(&format!("expiry-time=\"20270101\" ssh-ed25519 {BLOB}\n"))
                .unwrap();
        assert!(parsed.keys[0].restrictions.permits(None, 1_798_761_599));
        assert!(!parsed.keys[0].restrictions.permits(None, 1_798_761_600));
        // A second expiry-time must not silently overwrite the first:
        // last-wins would let a later option extend the key past the
        // expiry an earlier option (or tooling appending one) set.
        // Duplicate command=/from= are refused the same way.
        for line in [
            format!("expiry-time=\"20270101\",expiry-time=\"20990101\" ssh-ed25519 {BLOB}\n"),
            format!("expiry-time=\"20990101\",expiry-time=\"20270101\" ssh-ed25519 {BLOB}\n"),
            format!("expiry-time=\"20270101\",expiry-time=\"20270101\" ssh-ed25519 {BLOB}\n"),
        ] {
            assert!(parse_authorized_keys(&line).is_err(), "{line}");
        }
    }

    #[test]
    fn cidr_matching_is_exact() {
        let cidr = Cidr::parse("2001:db8::/32").unwrap();
        assert!(cidr.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!cidr.contains("2001:db9::1".parse().unwrap()));
        assert!(!cidr.contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("10.0.0.0/-1").is_err());
    }

    #[test]
    fn trusted_ca_is_bare_ed25519_only() {
        assert_eq!(
            parse_trusted_ca_keys(&format!("ssh-ed25519 {BLOB} ca\n"))
                .unwrap()
                .len(),
            1
        );
        assert!(parse_trusted_ca_keys(&format!("ssh-rsa {BLOB}\n")).is_err());
        assert!(parse_trusted_ca_keys(&format!("cert-authority ssh-ed25519 {BLOB}\n")).is_err());
    }

    /// Deterministic mutation fuzz: parsers must never panic and must
    /// keep rejecting structurally broken input (regression class for
    /// the Dec 2026 pre-auth parser advisories, at our layer).
    #[test]
    fn mutated_inputs_never_panic() {
        let seed = format!(
            "restrict,command=\"echo hi\",from=\"10.0.0.0/8\" ssh-ed25519 {BLOB} comment\nssh-rsa {BLOB}\n"
        );
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4000 {
            let mut bytes = seed.clone().into_bytes();
            for _ in 0..(next() % 8 + 1) {
                let index = (next() as usize) % bytes.len();
                bytes[index] = (next() % 128) as u8;
            }
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = parse_authorized_keys(&text);
                let _ = parse_trusted_ca_keys(&text);
            }
        }
        // Truncations at every byte boundary.
        for end in 0..seed.len() {
            if let Some(prefix) = seed.get(..end) {
                let _ = parse_authorized_keys(prefix);
            }
        }
    }
}
