//! oxidation-guard: the Pure userspace firewall.
//!
//! One job: own the host packet-filter policy with no resident daemon.
//! The guard is a oneshot. It reads a small config, renders a complete
//! nftables ruleset in pure Rust, validates it, and hands it to the
//! kernel. After that the process exits; idle RSS is zero. Policy is
//! default-deny inbound and forwarded, loopback and established flows
//! pass, ICMP/ICMPv6 pass (PMTU and IPv6 neighbour discovery need it),
//! and only the configured TCP/UDP ports accept new connections.
//!
//! Staged backend, stated plainly: this version applies the rendered
//! ruleset through the `nft` command when one is present. Rendering,
//! validation and policy are already pure Rust; the remaining C in the
//! path is the `nft` parser binary, run for milliseconds at boot. The
//! Pure-final step is a direct nfnetlink backend (hand-encoded
//! NFT_MSG_* batches over a netlink socket, no unsafe in this crate),
//! tracked in docs/pure-guard.md. Until then the guard still removes
//! the resident firewalld daemon, which is where the RAM was.
//!
//! This is the one Pure guard. PR #27 (`oxidation-fw nft-*`) and
//! PR #28 (this crate) both rendered a default-deny nftables
//! policy; the reconciliation kept this crate's config, unit and
//! table and ported the fw module's DHCP-reply, SSH source/rate,
//! essential-ICMP, drop-logging and check-then-apply rules into
//! it. Decision record: docs/pure-guard.md.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};

pub const DEFAULT_CONFIG: &str = "/etc/oxidation/guard.conf";
pub const TABLE: &str = "oxidation_guard";

const USAGE: &str = "\
Usage:
  oxidation-guard render [--config <path>]
  oxidation-guard check  [--config <path>]
  oxidation-guard apply  [--config <path>]
  oxidation-guard status
  oxidation-guard remove
  oxidation-guard --help | -h | help
  oxidation-guard --version

render  Print the nftables ruleset for the config. No system change.
check   Validate config and ruleset (nft --check). No system change.
apply   Replace table inet oxidation_guard with the rendered ruleset.
status  Print the live guard table (nft list table).
remove  Delete the guard table. Host policy falls back to whatever
        else is loaded; pair with the legacy firewalld rollback in
        docs/pure-guard.md before removing on a remote host.

Config (default /etc/oxidation/guard.conf), key=value lines:
  allow_tcp=22,9091     new-connection TCP ports (default 22)
  allow_udp=            new-connection UDP ports (default none)
  icmp=on               ICMP/ICMPv6 accept (default on)
  forward=drop          forwarded traffic: drop or accept (default drop)
  allow_no_ssh=no       set yes to apply a config with no port 22
  ssh_sources=          CIDRs allowed to reach SSH (default anywhere)
  ssh_rate=10           new SSH conns/min/source before drop (0=off)
  dhcp_client=on        accept DHCPv4 replies udp 67->68 (default on)
  log_drops=on          rate-limited kernel log of dropped input
";

/// Validated guard policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub allow_tcp: BTreeSet<u16>,
    pub allow_udp: BTreeSet<u16>,
    pub icmp: bool,
    pub forward_drop: bool,
    pub allow_no_ssh: bool,
    /// Source networks allowed to reach SSH; empty = anywhere.
    pub ssh_sources: Vec<String>,
    /// New SSH connections per minute per source before drop; 0 = off.
    pub ssh_rate_per_minute: u32,
    pub dhcp_client: bool,
    pub log_drops: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_tcp: BTreeSet::from([22]),
            allow_udp: BTreeSet::new(),
            icmp: true,
            forward_drop: true,
            allow_no_ssh: false,
            ssh_sources: Vec::new(),
            ssh_rate_per_minute: 10,
            dhcp_client: true,
            log_drops: true,
        }
    }
}

fn parse_ports(key: &str, value: &str) -> Result<BTreeSet<u16>, String> {
    let mut ports = BTreeSet::new();
    if value.trim().is_empty() {
        return Ok(ports);
    }
    for item in value.split(',') {
        let item = item.trim();
        // Ranges are refused on purpose: the guard opens named ports,
        // not spans. A span is how a firewall quietly stops meaning
        // anything; open the ports the service actually listens on.
        if item.contains('-') {
            return Err(format!(
                "{key}: port range \"{item}\" refused; list individual ports"
            ));
        }
        let port: u16 = item
            .parse()
            .map_err(|_| format!("{key}: invalid port \"{item}\""))?;
        if port == 0 {
            return Err(format!("{key}: port 0 is not a listen port"));
        }
        if !ports.insert(port) {
            return Err(format!("{key}: duplicate port {port}"));
        }
    }
    if ports.len() > 64 {
        return Err(format!(
            "{key}: {} ports is not a guard policy; cap is 64",
            ports.len()
        ));
    }
    Ok(ports)
}

fn valid_cidr(text: &str) -> bool {
    let Some((addr, prefix)) = text.split_once('/') else {
        return text.parse::<IpAddr>().is_ok();
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match addr {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

fn parse_sources(value: &str) -> Result<Vec<String>, String> {
    let mut sources = Vec::new();
    if value.trim().is_empty() {
        return Ok(sources);
    }
    for item in value.split(',') {
        let item = item.trim();
        // Parsed as an address, never interpolated raw: a config
        // value must not be able to inject ruleset syntax.
        if !valid_cidr(item) {
            return Err(format!("ssh_sources: invalid CIDR \"{item}\""));
        }
        if sources.iter().any(|seen: &String| seen == item) {
            return Err(format!("ssh_sources: duplicate \"{item}\""));
        }
        sources.push(item.to_owned());
    }
    if sources.len() > 64 {
        return Err(format!(
            "ssh_sources: {} networks is not a guard policy; cap is 64",
            sources.len()
        ));
    }
    Ok(sources)
}

fn parse_bool(key: &str, value: &str) -> Result<bool, String> {
    match value.trim() {
        "on" | "yes" | "true" => Ok(true),
        "off" | "no" | "false" => Ok(false),
        other => Err(format!("{key}: expected on/off, got \"{other}\"")),
    }
}

/// Parse guard config text. Unknown keys are an error: a typo in a
/// firewall config must fail loudly, never silently widen or narrow
/// policy.
pub fn parse_config(text: &str) -> Result<Config, String> {
    let mut config = Config::default();
    let mut seen = BTreeSet::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected key=value", index + 1))?;
        let key = key.trim();
        if !seen.insert(key.to_owned()) {
            return Err(format!("line {}: duplicate key \"{key}\"", index + 1));
        }
        match key {
            "allow_tcp" => config.allow_tcp = parse_ports(key, value)?,
            "allow_udp" => config.allow_udp = parse_ports(key, value)?,
            "icmp" => config.icmp = parse_bool(key, value)?,
            "forward" => {
                config.forward_drop = match value.trim() {
                    "drop" => true,
                    "accept" => false,
                    other => {
                        return Err(format!("forward: expected drop or accept, got \"{other}\""))
                    }
                }
            }
            "allow_no_ssh" => config.allow_no_ssh = parse_bool(key, value)?,
            "ssh_sources" => config.ssh_sources = parse_sources(value)?,
            "ssh_rate" => {
                config.ssh_rate_per_minute = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("ssh_rate: invalid rate \"{}\"", value.trim()))?
            }
            "dhcp_client" => config.dhcp_client = parse_bool(key, value)?,
            "log_drops" => config.log_drops = parse_bool(key, value)?,
            other => return Err(format!("line {}: unknown key \"{other}\"", index + 1)),
        }
    }
    Ok(config)
}

impl Config {
    /// Refuse to lock the operator out of a remote host by accident.
    pub fn validate(&self) -> Result<(), String> {
        if !self.allow_tcp.contains(&22) && !self.allow_no_ssh {
            return Err("allow_tcp has no port 22 and allow_no_ssh is not yes; \
                 refusing a policy that locks out SSH"
                .to_owned());
        }
        if self.ssh_rate_per_minute > 600 {
            return Err("ssh_rate must be in 0..=600 (0 disables the meter)".to_owned());
        }
        for source in &self.ssh_sources {
            if !valid_cidr(source) {
                return Err(format!("ssh_sources: invalid CIDR \"{source}\""));
            }
        }
        if !self.ssh_sources.is_empty() && !self.allow_tcp.contains(&22) {
            return Err("ssh_sources is set but allow_tcp has no port 22; \
                 refusing a restriction on a port that is not open"
                .to_owned());
        }
        Ok(())
    }
}

fn port_set(ports: &BTreeSet<u16>) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Render the complete ruleset. The leading delete makes apply an
/// atomic replace of our own table only; other tables (podman/netavark,
/// a legacy firewalld during rollback) are never touched.
pub fn render(config: &Config) -> String {
    let mut out = String::new();
    out.push_str("# Generated by oxidation-guard. Do not edit; edit the guard config.\n");
    out.push_str(&format!("table inet {TABLE} {{\n}}\n"));
    out.push_str(&format!("delete table inet {TABLE}\n"));
    out.push_str(&format!("table inet {TABLE} {{\n"));
    out.push_str("  chain input {\n");
    out.push_str("    type filter hook input priority filter; policy drop;\n");
    out.push_str("    iifname \"lo\" accept\n");
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    if config.dhcp_client {
        // DHCPv4 replies (broadcast/unicast to UDP 68) are not
        // established flows; oxidation-net cannot get a lease
        // through a default-deny input chain without this.
        out.push_str("    udp sport 67 udp dport 68 accept\n");
    }
    if config.icmp {
        // Essential ICMP only, echo rate-limited: PMTU and IPv6
        // neighbour discovery must work, the rest is not owed.
        out.push_str(
            "    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n",
        );
        out.push_str("    icmp type echo-request limit rate 10/second accept\n");
        out.push_str("    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept\n");
        out.push_str("    icmpv6 type echo-request limit rate 10/second accept\n");
    }
    // SSH gets its own rules: optional source restriction plus a
    // per-source new-connection meter in front of the daemon's own
    // auth penalties. Meters are per-family: an `ip saddr` meter
    // key never matches IPv6 packets in an inet table.
    if config.allow_tcp.contains(&22) {
        let v4: Vec<&String> = config
            .ssh_sources
            .iter()
            .filter(|source| !source.contains(':'))
            .collect();
        let v6: Vec<&String> = config
            .ssh_sources
            .iter()
            .filter(|source| source.contains(':'))
            .collect();
        let mut meter_rules: Vec<(String, &str, &str)> = Vec::new();
        let mut accept_rules: Vec<String> = Vec::new();
        if config.ssh_sources.is_empty() {
            meter_rules.push(("tcp dport 22".to_owned(), "ssh_rate4", "ip saddr"));
            meter_rules.push(("tcp dport 22".to_owned(), "ssh_rate6", "ip6 saddr"));
            accept_rules.push("tcp dport 22".to_owned());
        } else {
            if !v4.is_empty() {
                let rule = format!(
                    "ip saddr {{ {} }} tcp dport 22",
                    v4.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                );
                meter_rules.push((rule.clone(), "ssh_rate4", "ip saddr"));
                accept_rules.push(rule);
            }
            if !v6.is_empty() {
                let rule = format!(
                    "ip6 saddr {{ {} }} tcp dport 22",
                    v6.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                );
                meter_rules.push((rule.clone(), "ssh_rate6", "ip6 saddr"));
                accept_rules.push(rule);
            }
        }
        if config.ssh_rate_per_minute > 0 {
            for (rule, meter, key) in &meter_rules {
                out.push_str(&format!(
                    "    {rule} ct state new meter {meter} {{ {key} limit rate over {}/minute }} drop\n",
                    config.ssh_rate_per_minute
                ));
            }
        }
        for rule in &accept_rules {
            out.push_str(&format!("    {rule} accept\n"));
        }
    }
    let other_tcp: BTreeSet<u16> = config
        .allow_tcp
        .iter()
        .copied()
        .filter(|port| *port != 22)
        .collect();
    if !other_tcp.is_empty() {
        out.push_str(&format!(
            "    tcp dport {{ {} }} accept\n",
            port_set(&other_tcp)
        ));
    }
    if !config.allow_udp.is_empty() {
        out.push_str(&format!(
            "    udp dport {{ {} }} accept\n",
            port_set(&config.allow_udp)
        ));
    }
    if config.log_drops {
        out.push_str("    limit rate 5/minute log prefix \"oxidation-guard drop: \" flags all\n");
    }
    out.push_str("    reject with icmpx admin-prohibited\n");
    out.push_str("  }\n");
    out.push_str("  chain forward {\n");
    if config.forward_drop {
        out.push_str("    type filter hook forward priority filter; policy drop;\n");
        out.push_str("    ct state established,related accept\n");
        out.push_str("    reject with icmpx admin-prohibited\n");
    } else {
        out.push_str("    type filter hook forward priority filter; policy accept;\n");
    }
    out.push_str("  }\n");
    out.push_str("  chain output {\n");
    out.push_str("    type filter hook output priority filter; policy accept;\n");
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

pub struct RunOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// How the guard reaches the kernel. Tests substitute a fake; the
/// system implementation runs `nft` (OX_GUARD_NFT overrides the path,
/// same pattern as oxidation-fw's OX_FW_FIREWALL_CMD).
pub trait Runner {
    /// Feed a ruleset to nft. `check_only` maps to `nft --check`.
    fn nft_file(&self, ruleset: &str, check_only: bool) -> Result<RunOutput, String>;
    fn nft_args(&self, args: &[&str]) -> Result<RunOutput, String>;
}

pub struct SystemRunner;

impl SystemRunner {
    fn program() -> OsString {
        std::env::var_os("OX_GUARD_NFT").unwrap_or_else(|| "nft".into())
    }
    fn finish(output: std::process::Output) -> RunOutput {
        RunOutput {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }
    fn spawn_err(err: &std::io::Error) -> String {
        if err.kind() == ErrorKind::NotFound {
            "nft not found in PATH (install nftables, or set OX_GUARD_NFT)".to_owned()
        } else {
            format!("could not run nft: {err}")
        }
    }
}

impl Runner for SystemRunner {
    fn nft_file(&self, ruleset: &str, check_only: bool) -> Result<RunOutput, String> {
        let mut command = Command::new(Self::program());
        if check_only {
            command.arg("--check");
        }
        let mut child = command
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| Self::spawn_err(&err))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(ruleset.as_bytes())
                .map_err(|err| format!("could not feed ruleset to nft: {err}"))?;
        }
        child
            .wait_with_output()
            .map(Self::finish)
            .map_err(|err| format!("could not wait for nft: {err}"))
    }

    fn nft_args(&self, args: &[&str]) -> Result<RunOutput, String> {
        Command::new(Self::program())
            .args(args)
            .output()
            .map(Self::finish)
            .map_err(|err| Self::spawn_err(&err))
    }
}

#[derive(Default)]
pub struct CliOutput {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn fail(message: &str) -> CliOutput {
    CliOutput {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: format!("oxidation-guard: {message}\n").into_bytes(),
    }
}

fn usage_fail(message: &str) -> CliOutput {
    CliOutput {
        exit_code: 2,
        stdout: Vec::new(),
        stderr: format!("oxidation-guard: {message}\n\n{USAGE}").into_bytes(),
    }
}

fn load_config(path: &str) -> Result<Config, String> {
    // A missing config is the default policy (ssh only), not an error:
    // a Pure image with no config file must still come up guarded.
    // A present but unreadable or invalid config is an error.
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Config::default()),
        Err(err) => return Err(format!("could not read {path}: {err}")),
    };
    let config = parse_config(&text).map_err(|err| format!("{path}: {err}"))?;
    config.validate().map_err(|err| format!("{path}: {err}"))?;
    Ok(config)
}

pub fn run_cli(args: &[OsString], runner: &dyn Runner) -> CliOutput {
    let args: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let Some(command) = args.first().map(String::as_str) else {
        return usage_fail("no command given");
    };
    match command {
        "--help" | "-h" | "help" => CliOutput {
            exit_code: 0,
            stdout: USAGE.as_bytes().to_vec(),
            stderr: Vec::new(),
        },
        "--version" => CliOutput {
            exit_code: 0,
            stdout: format!("oxidation-guard {}\n", env!("CARGO_PKG_VERSION")).into_bytes(),
            stderr: Vec::new(),
        },
        "render" | "check" | "apply" => {
            let mut config_path = DEFAULT_CONFIG.to_owned();
            let mut rest = args[1..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--config" => match rest.next() {
                        Some(path) => config_path = path.clone(),
                        None => return usage_fail("--config needs a path"),
                    },
                    other => {
                        if let Some(path) = other.strip_prefix("--config=") {
                            config_path = path.to_owned();
                        } else {
                            return usage_fail(&format!("unknown argument \"{other}\""));
                        }
                    }
                }
            }
            let config = match load_config(&config_path) {
                Ok(config) => config,
                Err(message) => return fail(&message),
            };
            let ruleset = render(&config);
            match command {
                "render" => CliOutput {
                    exit_code: 0,
                    stdout: ruleset.into_bytes(),
                    stderr: Vec::new(),
                },
                "check" => match runner.nft_file(&ruleset, true) {
                    Ok(output) if output.success => CliOutput {
                        exit_code: 0,
                        stdout: b"guard config and ruleset valid\n".to_vec(),
                        stderr: Vec::new(),
                    },
                    Ok(output) => CliOutput {
                        exit_code: 1,
                        stdout: output.stdout,
                        stderr: output.stderr,
                    },
                    Err(message) => fail(&message),
                },
                _ => {
                    // Check-then-apply: never hand the kernel a
                    // ruleset its own parser rejected. The atomic
                    // apply would refuse it anyway; this keeps the
                    // failure message about the check, not the commit.
                    match runner.nft_file(&ruleset, true) {
                        Ok(output) if output.success => {}
                        Ok(output) => {
                            return CliOutput {
                                exit_code: 1,
                                stdout: output.stdout,
                                stderr: output.stderr,
                            }
                        }
                        Err(message) => return fail(&message),
                    }
                    match runner.nft_file(&ruleset, false) {
                    Ok(output) if output.success => CliOutput {
                        exit_code: 0,
                        stdout: format!(
                            "guard applied: table inet {TABLE}, tcp {{{}}}, udp {{{}}}, forward {}\n",
                            port_set(&config.allow_tcp),
                            port_set(&config.allow_udp),
                            if config.forward_drop { "drop" } else { "accept" }
                        )
                        .into_bytes(),
                        stderr: Vec::new(),
                    },
                    Ok(output) => CliOutput {
                        exit_code: 1,
                        stdout: output.stdout,
                        stderr: output.stderr,
                    },
                    Err(message) => fail(&message),
                    }
                }
            }
        }
        "status" | "remove" => {
            if args.len() > 1 {
                return usage_fail(&format!("{command} takes no arguments"));
            }
            let nft_args: &[&str] = if command == "status" {
                &["list", "table", "inet", TABLE]
            } else {
                &["delete", "table", "inet", TABLE]
            };
            match runner.nft_args(nft_args) {
                Ok(output) => CliOutput {
                    exit_code: u8::from(!output.success),
                    stdout: output.stdout,
                    stderr: output.stderr,
                },
                Err(message) => fail(&message),
            }
        }
        other => usage_fail(&format!("unknown command \"{other}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_ssh_only_default_deny() {
        let ruleset = render(&Config::default());
        assert!(ruleset.contains("policy drop;"));
        assert!(ruleset.contains("tcp dport 22 accept"));
        assert!(!ruleset.contains("udp dport {"));
        assert!(ruleset.contains("ct state established,related accept"));
        assert!(ruleset.contains("iifname \"lo\" accept"));
    }

    #[test]
    fn render_is_deterministic_and_sorted() {
        let config = parse_config("allow_tcp=9091,22\nallow_udp=53\n").unwrap();
        let ruleset = render(&config);
        assert!(ruleset.contains("tcp dport 22 accept"));
        assert!(ruleset.contains("tcp dport { 9091 } accept"));
        assert!(ruleset.contains("udp dport { 53 } accept"));
        assert_eq!(ruleset, render(&config));
    }

    #[test]
    fn apply_replaces_only_own_table() {
        let ruleset = render(&Config::default());
        assert!(ruleset.contains("delete table inet oxidation_guard"));
        assert!(!ruleset.contains("flush ruleset"));
    }

    #[test]
    fn ranges_duplicates_and_zero_refused() {
        assert!(parse_config("allow_tcp=8000-8010\n").is_err());
        assert!(parse_config("allow_tcp=22,22\n").is_err());
        assert!(parse_config("allow_tcp=0\n").is_err());
        assert!(parse_config("allow_tcp=70000\n").is_err());
    }

    #[test]
    fn unknown_and_duplicate_keys_refused() {
        assert!(parse_config("allow_tpc=22\n").is_err());
        assert!(parse_config("icmp=on\nicmp=off\n").is_err());
        assert!(parse_config("not-a-pair\n").is_err());
    }

    #[test]
    fn ssh_lockout_refused_without_explicit_opt_in() {
        let config = parse_config("allow_tcp=9091\n").unwrap();
        assert!(config.validate().is_err());
        let config = parse_config("allow_tcp=9091\nallow_no_ssh=yes\n").unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn forward_accept_and_icmp_off_render() {
        let config = parse_config("forward=accept\nicmp=off\n").unwrap();
        let ruleset = render(&config);
        assert!(ruleset.contains("hook forward priority filter; policy accept;"));
        assert!(!ruleset.contains("icmpv6 type"));
        assert!(!ruleset.contains("icmp type"));
    }

    struct FakeRunner;
    impl Runner for FakeRunner {
        fn nft_file(&self, ruleset: &str, _check_only: bool) -> Result<RunOutput, String> {
            Ok(RunOutput {
                success: ruleset.contains("oxidation_guard"),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
        fn nft_args(&self, _args: &[&str]) -> Result<RunOutput, String> {
            Ok(RunOutput {
                success: true,
                stdout: b"table inet oxidation_guard {}\n".to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn ssh_sources_restrict_and_validate() {
        let config = parse_config("ssh_sources=192.0.2.0/24,2001:db8::/32\n").unwrap();
        assert!(config.validate().is_ok());
        let ruleset = render(&config);
        assert!(ruleset.contains("ip saddr { 192.0.2.0/24 } tcp dport 22 accept"));
        assert!(ruleset.contains("ip6 saddr { 2001:db8::/32 } tcp dport 22 accept"));
        assert!(parse_config("ssh_sources=192.0.2.0/33\n").is_err());
        assert!(parse_config("ssh_sources=0.0.0.0/0 } accept; chain evil {\n").is_err());
        assert!(parse_config("ssh_sources=192.0.2.0/24,192.0.2.0/24\n").is_err());
        let orphaned =
            parse_config("allow_tcp=9091\nallow_no_ssh=yes\nssh_sources=192.0.2.0/24\n").unwrap();
        assert!(orphaned.validate().is_err());
    }

    #[test]
    fn dhcp_icmp_meter_and_logging_render() {
        let ruleset = render(&Config::default());
        assert!(ruleset.contains("udp sport 67 udp dport 68 accept"));
        assert!(ruleset.contains("nd-neighbor-solicit"));
        assert!(ruleset.contains("meter ssh_rate4 { ip saddr limit rate over 10/minute }"));
        assert!(ruleset.contains("meter ssh_rate6 { ip6 saddr limit rate over 10/minute }"));
        assert!(ruleset.contains("log prefix \"oxidation-guard drop: \""));
        let quiet = parse_config("dhcp_client=off\nlog_drops=off\nssh_rate=0\n").unwrap();
        let ruleset = render(&quiet);
        assert!(!ruleset.contains("udp sport 67"));
        assert!(!ruleset.contains("log prefix"));
        assert!(!ruleset.contains("meter ssh_rate"));
        let bad_rate = parse_config("ssh_rate=601\n").unwrap();
        assert!(bad_rate.validate().is_err());
    }

    struct CheckFailRunner {
        calls: std::cell::RefCell<Vec<bool>>,
    }
    impl Runner for CheckFailRunner {
        fn nft_file(&self, _ruleset: &str, check_only: bool) -> Result<RunOutput, String> {
            self.calls.borrow_mut().push(check_only);
            Ok(RunOutput {
                success: !check_only,
                stdout: Vec::new(),
                stderr: b"check failed\n".to_vec(),
            })
        }
        fn nft_args(&self, _args: &[&str]) -> Result<RunOutput, String> {
            Ok(RunOutput {
                success: true,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn apply_checks_before_applying() {
        let runner = CheckFailRunner {
            calls: std::cell::RefCell::new(Vec::new()),
        };
        let out = run_cli(&[OsString::from("apply")], &runner);
        assert_eq!(out.exit_code, 1);
        assert_eq!(*runner.calls.borrow(), vec![true]);
    }

    #[test]
    fn cli_render_check_apply_status() {
        let fake = FakeRunner;
        for command in ["render", "check", "apply", "status"] {
            let out = run_cli(&[OsString::from(command)], &fake);
            assert_eq!(out.exit_code, 0, "{command}");
        }
        let out = run_cli(&[OsString::from("bogus")], &fake);
        assert_eq!(out.exit_code, 2);
    }
}
