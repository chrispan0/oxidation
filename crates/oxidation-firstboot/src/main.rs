use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod staging;

const HELP: &str =
    "Usage: oxidation-firstboot [--dry-run | --apply --root DIR [--force] [--allow-system-root]]
                           | --status --root DIR [--json]
                           [--interactive] [--hostname NAME] [--timezone ZONE] [--locale LOCALE]
                           [--keymap KEYMAP]
                           [--user NAME] [--ssh-key KEY]... [--firewall-service NAME]...
                           [--no-auto-updates] [--help]

Default: print a plan. --apply stages files under DIR without running commands.
--apply refuses to restage when the stamp file exists unless --force is given.
--status is read-only: exit 0 if staged, 3 if not staged, 2 usage error, 1 I/O error.
--status --json prints the same allowlisted fields as one JSON object.
Locale defaults to en_US.UTF-8.
--keymap stages a console keymap in etc/vconsole.conf.
Firewall services default to ssh,cockpit. Repeated --firewall-service replaces that list.
The update timer checks for bootc upgrades. --no-auto-updates omits the timer from staging.";

const TIMER: &str = "[Unit]
Description=Periodically check for bootc upgrades

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
";

const SERVICE: &str = "[Unit]
Description=Check for bootc upgrades
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/bootc upgrade --check
";

const STAMP: &str = "var/lib/oxidation/firstboot.done";
const FIREWALL_PLAN: &str = "etc/firewalld/oxidation-firstboot.plan";
const LOCALE_CONF: &str = "etc/locale.conf";
const VCONSOLE_CONF: &str = "etc/vconsole.conf";

struct Config {
    hostname: String,
    timezone: String,
    locale: String,
    keymap: Option<String>,
    username: String,
    keys: BTreeMap<(String, String), String>,
    services: Vec<String>,
    auto_updates: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostname: "oxidation".into(),
            timezone: "UTC".into(),
            locale: "en_US.UTF-8".into(),
            keymap: None,
            username: "admin".into(),
            keys: BTreeMap::new(),
            services: vec!["ssh".into(), "cockpit".into()],
            auto_updates: true,
        }
    }
}

fn valid_hostname(value: &str) -> bool {
    // Linux limits the full hostname to 64 bytes, including dots.
    value.len() <= 64
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn valid_username(value: &str) -> bool {
    valid_name(value)
        && value.len() <= 32
        && value != "root"
        && matches!(value.as_bytes()[0], b'a'..=b'z' | b'_')
}

fn valid_keymap(value: &str) -> bool {
    valid_name(value) && value.len() <= 32 && value.as_bytes()[0].is_ascii_alphanumeric()
}

fn valid_timezone(value: &str) -> bool {
    value == "UTC"
        || (value.contains('/')
            && value.split('/').all(|part| {
                part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+'))
            }))
}

fn valid_locale(value: &str) -> bool {
    matches!(value, "C.UTF-8" | "POSIX")
        || value.strip_suffix(".UTF-8").is_some_and(|name| {
            matches!(
                name.as_bytes(),
                [b'a'..=b'z', b'a'..=b'z', b'_', b'A'..=b'Z', b'A'..=b'Z']
            )
        })
}

fn key_identity(value: &str) -> Option<(&str, &str)> {
    let mut fields = value.split_ascii_whitespace();
    let kind = fields.next()?;
    let data = fields.next()?;
    let unpadded = data.trim_end_matches('=');
    (matches!(
        kind,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
    ) && !unpadded.is_empty()
        && data.len() - unpadded.len() <= 2
        && unpadded
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/')))
    .then_some((kind, unpadded))
}

fn valid_key(value: &str) -> bool {
    !value.chars().any(char::is_control)
        && key_identity(value).is_some_and(|(kind, _)| {
            // The identity strips padding; decode the field as written.
            let data = value.split_ascii_whitespace().nth(1);
            data.and_then(decode_base64)
                .is_some_and(|blob| valid_key_blob(kind, &blob))
        })
}

// Padded base64 as sshd requires it: whole quanta and zero trailing bits.
fn decode_base64(data: &str) -> Option<Vec<u8>> {
    if !data.len().is_multiple_of(4) {
        return None;
    }
    let body = data.trim_end_matches('=');
    let (mut out, mut buffer, mut bits) = (Vec::new(), 0u32, 0);
    for c in body.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (buffer == 0).then_some(out)
}

// The SSH wire format of each supported type: length-prefixed fields only.
fn valid_key_blob(kind: &str, mut blob: &[u8]) -> bool {
    let mut fields = Vec::new();
    while !blob.is_empty() {
        let Some((length, rest)) = blob.split_first_chunk::<4>() else {
            return false;
        };
        let length = u32::from_be_bytes(*length) as usize;
        if length > rest.len() {
            return false;
        }
        let (field, rest) = rest.split_at(length);
        fields.push(field);
        blob = rest;
    }
    let Some((&algorithm, fields)) = fields.split_first() else {
        return false;
    };
    if algorithm != kind.as_bytes() {
        return false;
    }
    match (kind, fields) {
        ("ssh-ed25519", [key]) => key.len() == 32,
        ("sk-ssh-ed25519@openssh.com", [key, application]) => {
            key.len() == 32 && !application.is_empty()
        }
        ("ssh-rsa", [exponent, modulus]) => {
            let positive = |n: &[u8]| n.first().is_some_and(|b| b & 0x80 == 0);
            let digits = &modulus[modulus.iter().take_while(|&&b| b == 0).count()..];
            // EL crypto policy makes sshd refuse shorter RSA keys (same floor as the installer).
            let bits = digits
                .first()
                .map_or(0, |b| digits.len() * 8 - b.leading_zeros() as usize);
            positive(exponent) && positive(modulus) && bits >= 2048
        }
        (_, [curve, point]) => {
            let size = match kind {
                "ecdsa-sha2-nistp256" => 32,
                "ecdsa-sha2-nistp384" => 48,
                "ecdsa-sha2-nistp521" => 66,
                _ => return false,
            };
            kind.as_bytes().ends_with(curve)
                && curve.starts_with(b"nistp")
                && point.len() == 1 + 2 * size
                && point[0] == 4
        }
        _ => false,
    }
}

const HOST_HINT: &str = "expected a valid hostname of at most 64 bytes";
const ZONE_HINT: &str = "expected UTC or an Area/City timezone";
const LOCALE_HINT: &str = "expected ll_CC.UTF-8, C.UTF-8 or POSIX";
const KEYMAP_HINT: &str = "expected 1-32 characters using a-z, 0-9, underscore or hyphen, starting with a letter or digit";
const USER_HINT: &str = "expected a lowercase login name other than root";
const KEY_HINT: &str = "expected a supported OpenSSH public key on one line";
const SERVICE_HINT: &str = "expected a firewall service using only a-z, 0-9, underscore or hyphen";

#[derive(Default)]
struct Options {
    config: Config,
    interactive: bool,
    apply: bool,
    root: Option<PathBuf>,
    allow_system_root: bool,
    status: bool,
    json: bool,
    force: bool,
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    let mut services = Vec::new();
    let mut dry_run = false;
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("{arg} requires a value"))
        };
        let mut checked = |validate: fn(&str) -> bool, hint: &str| {
            let value = value()?;
            validate(&value)
                .then_some(value)
                .ok_or_else(|| format!("{arg}: {hint}"))
        };
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            "--apply" => options.apply = true,
            "--interactive" => options.interactive = true,
            "--allow-system-root" => options.allow_system_root = true,
            "--status" => options.status = true,
            "--json" => options.json = true,
            "--force" => options.force = true,
            "--root" => options.root = Some(value()?.into()),
            "--hostname" => options.config.hostname = checked(valid_hostname, HOST_HINT)?,
            "--timezone" => options.config.timezone = checked(valid_timezone, ZONE_HINT)?,
            "--locale" => options.config.locale = checked(valid_locale, LOCALE_HINT)?,
            "--keymap" => options.config.keymap = Some(checked(valid_keymap, KEYMAP_HINT)?),
            "--user" => options.config.username = checked(valid_username, USER_HINT)?,
            "--ssh-key" => {
                options.config.add_key(&checked(valid_key, KEY_HINT)?);
            }
            "--firewall-service" => {
                let service = checked(valid_name, SERVICE_HINT)?;
                if !services.contains(&service) {
                    services.push(service);
                }
            }
            "--no-auto-updates" => options.config.auto_updates = false,
            _ => return Err(format!("unknown flag {arg}")),
        }
    }
    if options.status {
        if options.apply || dry_run || options.interactive {
            return Err("--status conflicts with --apply, --dry-run and --interactive".into());
        }
        if options.root.is_none() {
            return Err("--status requires --root DIR".into());
        }
        if options.allow_system_root {
            return Err("--allow-system-root requires --apply".into());
        }
    }
    if options.json && !options.status {
        return Err("--json requires --status".into());
    }
    if options.force && !options.apply {
        return Err("--force requires --apply".into());
    }
    if options.apply && dry_run {
        return Err("--apply conflicts with --dry-run".into());
    }
    if options.apply && options.root.is_none() {
        return Err("--apply requires --root DIR".into());
    }
    if !options.apply && !options.status && (options.root.is_some() || options.allow_system_root) {
        return Err("--root and --allow-system-root require --apply".into());
    }
    if !services.is_empty() {
        options.config.services = services;
    }
    Ok(options)
}

/// EOF is not an empty line: an empty line accepts the default (or
/// declines at Proceed), but input that simply ends -- closed
/// stdin, a script that ran out of answers, a dropped console --
/// must not silently accept every default and then fail with a
/// bare abort. Fail closed with the recovery step instead.
fn eof_error(label: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!(
            "input ended (EOF) at the {label} prompt before setup finished; \
             nothing staged. Re-run in a terminal, or pass the settings as \
             flags without --interactive (see --help)"
        ),
    )
}

fn prompt(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
    default: &str,
    normalize: fn(&str) -> &str,
    valid: impl Fn(&str) -> bool,
    hint: &str,
) -> io::Result<String> {
    loop {
        write!(output, "{label} [{default}]: ")?;
        output.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Err(eof_error(label));
        }
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(&line);
        let value = normalize(line);
        if value.is_empty() {
            return Ok(default.into());
        }
        if valid(value) {
            return Ok(value.into());
        }
        writeln!(output, "  invalid: {hint}")?;
    }
}

fn interactive(
    config: &mut Config,
    mut input: impl BufRead,
    mut out: impl Write,
    mode: &str,
) -> io::Result<bool> {
    let cli_keys = !config.keys.is_empty();
    config.hostname = prompt(
        &mut input,
        &mut out,
        "Hostname",
        &config.hostname,
        str::trim,
        valid_hostname,
        HOST_HINT,
    )?;
    config.timezone = prompt(
        &mut input,
        &mut out,
        "Timezone",
        &config.timezone,
        str::trim,
        valid_timezone,
        ZONE_HINT,
    )?;
    config.locale = prompt(
        &mut input,
        &mut out,
        "Locale",
        &config.locale,
        |line| line,
        valid_locale,
        LOCALE_HINT,
    )?;
    config.username = prompt(
        &mut input,
        &mut out,
        "Admin user",
        &config.username,
        str::trim,
        valid_username,
        USER_HINT,
    )?;
    if !cli_keys {
        loop {
            let key = prompt(
                &mut input,
                &mut out,
                "Add SSH public key (Enter to finish)",
                "",
                str::trim,
                valid_key,
                KEY_HINT,
            )?;
            if key.is_empty() {
                break;
            }
            config.add_key(&key);
        }
    }
    let services = prompt(
        &mut input,
        &mut out,
        "Firewall services (comma separated)",
        &config.services.join(","),
        str::trim,
        |value| value.split(',').all(|name| valid_name(name.trim())),
        SERVICE_HINT,
    )?;
    config.services.clear();
    for name in services.split(',').map(str::trim) {
        if !config.services.iter().any(|service| service == name) {
            config.services.push(name.into());
        }
    }
    config.auto_updates = prompt(
        &mut input,
        &mut out,
        "Schedule bootc update checks (yes/no)",
        if config.auto_updates { "yes" } else { "no" },
        str::trim,
        |value| matches!(value, "yes" | "no"),
        "expected yes or no",
    )? == "yes";
    let keys = if cli_keys {
        format!("{} (from command line, prompt skipped)", config.keys.len())
    } else {
        config.keys.len().to_string()
    };
    writeln!(
        out,
        "\nSummary\n  hostname: {}\n  timezone: {}\n  locale: {}\n  user: {}\n  SSH keys: {keys}\n  \
         firewall services: {}\n  auto-updates: {}\n  mode: {mode}",
        config.hostname,
        config.timezone,
        config.locale,
        config.username,
        config.services.join(","),
        if config.auto_updates { "on" } else { "off" },
    )?;
    write!(out, "Proceed? [y/N]: ")?;
    out.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(eof_error("Proceed?"));
    }
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

impl Config {
    fn add_key(&mut self, key: &str) {
        let (kind, data) = key_identity(key).expect("validated key");
        self.keys
            .entry((kind.into(), data.into()))
            .or_insert_with(|| key.trim().into());
    }

    fn sshd(&self) -> &'static str {
        if self.keys.is_empty() {
            "PermitRootLogin no\n"
        } else {
            "PermitRootLogin no\nPasswordAuthentication no\n"
        }
    }

    fn firewall(&self) -> String {
        let mut commands = String::new();
        for service in &self.services {
            commands += &format!("firewall-cmd --permanent --add-service={service}\n");
        }
        commands + "firewall-cmd --reload\n"
    }

    fn system_commands(&self) -> String {
        let user = &self.username;
        // Never lock the password unless a key gives another way to log in.
        let account = if self.keys.is_empty() {
            format!(
                "useradd -m -G wheel {user}  # if the account is absent\n\
                 passwd {user}  # no SSH key configured: set a password if the account has none\n"
            )
        } else {
            format!(
                "useradd -m -G wheel -p '!' {user}  # if the account is absent\n\
                 passwd --lock {user}  # if the account already exists\n"
            )
        };
        let mut commands = format!(
            "hostnamectl set-hostname {}\ntimedatectl set-timezone {}\n\
             {account}\
             chown {user}: /home/{user} /home/{user}/.ssh /home/{user}/.ssh/authorized_keys\n\
             restorecon -RF /home/{user}/.ssh /etc/ssh/sshd_config.d\n\
             sshd -t && systemctl reload sshd\n{}",
            self.hostname,
            self.timezone,
            self.firewall()
        );
        commands += if self.auto_updates {
            "systemctl daemon-reload\nsystemctl enable --now oxidation-bootc-check.timer\n"
        } else {
            "# If previously enabled: systemctl disable --now oxidation-bootc-check.timer\n"
        };
        commands
    }

    fn plan(&self) -> String {
        let mut plan = format!(
            "First-boot plan\n{}\nWrite /{LOCALE_CONF} with LANG={}\n",
            self.system_commands(),
            self.locale
        );
        if let Some(keymap) = &self.keymap {
            plan += &format!("Write /{VCONSOLE_CONF} with KEYMAP={keymap}\n");
        }
        plan += &format!(
            "Install {} SSH public key(s) in /home/{}/.ssh/authorized_keys (.ssh 0700, file 0600)\n\
             /etc/ssh/sshd_config.d/60-oxidation-firstboot.conf\n{}",
            self.keys.len(),
            self.username,
            self.sshd()
        );
        if self.auto_updates {
            plan += &format!(
                "\noxidation-bootc-check.timer\n{TIMER}\noxidation-bootc-check.service\n{SERVICE}"
            );
        }
        plan + &format!("\nWrite /{STAMP} after staging the files.\n")
    }
}

fn staging_root(path: &Path, allow_system_root: bool) -> Result<PathBuf, String> {
    let root = path
        .canonicalize()
        .map_err(|error| format!("cannot open root {}: {error}", path.display()))?;
    if !root.is_dir() {
        return Err("--root must be a directory".into());
    }
    if root == Path::new("/") && !allow_system_root {
        return Err("--root / requires --allow-system-root".into());
    }
    Ok(root)
}

fn stamp_exists(root: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(root.join(STAMP)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Read-only report: (staged, text). Only allowlisted non-secret keys are echoed.
fn status_report(root: &Path) -> io::Result<(bool, String)> {
    const SHOWN: [&str; 8] = [
        "hostname",
        "timezone",
        "locale",
        "keymap",
        "username",
        "ssh_key_count",
        "firewall_services",
        "auto_updates",
    ];
    let staged = stamp_exists(root)?;
    let mut text = format!(
        "stamp /{STAMP}: {}\n",
        if staged { "present" } else { "absent" }
    );
    match std::fs::read_to_string(root.join("etc/oxidation/firstboot.toml")) {
        Ok(summary) => {
            text += "etc/oxidation/firstboot.toml:\n";
            for line in summary.lines() {
                if line
                    .split_once('=')
                    .is_some_and(|(key, _)| SHOWN.contains(&key.trim()))
                {
                    text += &format!("  {line}\n");
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            text += "etc/oxidation/firstboot.toml: absent\n";
        }
        Err(error) => return Err(error),
    }
    Ok((staged, text))
}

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

/// Convert one summary TOML value (string, integer, boolean, or string array,
/// as written by staging) to JSON. Anything else becomes null.
fn summary_value_json(value: &str) -> String {
    let value = value.trim();
    if value == "true" || value == "false" || value.parse::<i64>().is_ok() {
        return value.to_owned();
    }
    if let Some(items) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        let items: Vec<String> = items
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(summary_value_json)
            .collect();
        return format!("[{}]", items.join(","));
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        // Undo the escapes Rust's Debug formatting can produce in the summary.
        let mut plain = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => plain.push('\n'),
                    Some('r') => plain.push('\r'),
                    Some('t') => plain.push('\t'),
                    Some(other) => plain.push(other),
                    None => plain.push('\\'),
                }
            } else {
                plain.push(ch);
            }
        }
        return json_escape(&plain);
    }
    "null".to_owned()
}

/// JSON form of status_report: same allowlisted keys, null when absent.
fn status_json(root: &Path) -> io::Result<(bool, String)> {
    const SHOWN: [&str; 8] = [
        "hostname",
        "timezone",
        "locale",
        "keymap",
        "username",
        "ssh_key_count",
        "firewall_services",
        "auto_updates",
    ];
    let staged = stamp_exists(root)?;
    let mut fields: Vec<String> = vec![
        format!("\"staged\":{staged}"),
        format!("\"root\":{}", json_escape(&root.display().to_string())),
        format!("\"stamp_present\":{staged}"),
    ];
    let summary = match std::fs::read_to_string(root.join("etc/oxidation/firstboot.toml")) {
        Ok(summary) => summary,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    for key in SHOWN {
        let value = summary
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.trim() == key)
            .map(|(_, value)| summary_value_json(value))
            .unwrap_or_else(|| "null".to_owned());
        fields.push(format!("\"{key}\":{value}"));
    }
    Ok((staged, format!("{{{}}}\n", fields.join(","))))
}

fn run(args: Vec<String>) -> Result<u8, (String, u8)> {
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{HELP}");
        return Ok(0);
    }
    let mut options = parse(args).map_err(|error| (error, 2))?;
    // Status only reads, so root=/ needs no --allow-system-root.
    let root = options
        .root
        .as_deref()
        .map(|path| staging_root(path, options.allow_system_root || options.status))
        .transpose()
        .map_err(|error| (error, 2))?;
    if options.status {
        let root = root.expect("parse requires --root with --status");
        let (staged, text) = if options.json {
            status_json(&root)
        } else {
            status_report(&root)
        }
        .map_err(|error| (format!("status: {error}"), 1))?;
        print!("{text}");
        return Ok(if staged { 0 } else { 3 });
    }
    if let (Some(root), false) = (&root, options.force) {
        if stamp_exists(root).map_err(|error| (format!("stamp check: {error}"), 1))? {
            return Err((
                format!(
                    "/{STAMP} exists under {}; use --force to restage",
                    root.display()
                ),
                2,
            ));
        }
    }
    if options.interactive {
        let mode = match &root {
            Some(root) => format!("apply, root {}", root.display()),
            None => "dry-run".into(),
        };
        let proceed = interactive(
            &mut options.config,
            io::stdin().lock(),
            io::stderr().lock(),
            &mode,
        )
        .map_err(|error| (format!("interactive input: {error}"), 1))?;
        if !proceed {
            return Err((
                "aborted at the Proceed prompt; nothing staged. \
                 Re-run --interactive when ready, or pass the settings \
                 as flags without --interactive (see --help)"
                    .into(),
                1,
            ));
        }
    }
    if let Some(root) = root {
        let written = staging::apply(&root, &options.config).map_err(|error| (error, 1))?;
        println!("Staged files under {}", root.display());
        for path in written {
            println!("  {path}");
        }
        println!(
            "Commands to review and run on the target system\n{}",
            options.config.system_commands()
        );
    } else {
        print!("{}", options.config.plan());
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err((error, code)) => {
            eprintln!("error: {error}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests;
