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
//! Backend: direct nfnetlink (src/nfnetlink.rs). The policy is
//! hand-encoded as one atomic NFT_MSG_* batch and committed by the
//! kernel; no `nft` C parser binary runs at boot or anywhere else,
//! and no resident daemon remains afterwards. `render` prints the
//! same policy in nftables syntax for humans and audits; the netns
//! proof diffs the kernel state from this backend against the
//! rendered ruleset so the two views cannot drift.
//!
//! This is the one Pure guard. PR #27 (`oxidation-fw nft-*`) and
//! PR #28 (this crate) both rendered a default-deny nftables
//! policy; the reconciliation kept this crate's config, unit and
//! table and ported the fw module's DHCP-reply, SSH source/rate,
//! essential-ICMP, drop-logging and check-then-apply rules into
//! it. Decision record: docs/pure-guard.md.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::net::IpAddr;

pub mod nfnetlink;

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
check   Validate config and encode the nfnetlink batch. No system change.
apply   Replace table inet oxidation_guard with the rendered ruleset.
status  Print live guard state read back over nfnetlink.
remove  Delete the guard table. Host policy falls back to whatever
        else is loaded; pair with the legacy firewalld rollback in
        docs/pure-guard.md before removing on a remote host.

Config (default /etc/oxidation/guard.conf), key=value lines:
  allow_tcp=22          new-connection TCP ports (default 22;
                        9091 = web UI, needs web_sources)
  allow_udp=            new-connection UDP ports (default none)
  icmp=on               ICMP/ICMPv6 accept (default on)
  forward=drop          forwarded traffic: drop or accept (default drop)
  allow_no_ssh=no       set yes to apply a config with no port 22
  ssh_sources=          CIDRs allowed to reach SSH (default anywhere)
  ssh_rate=60           new SSH conns/min/source before drop (0=off)
  ssh_rate_exempt_sources=
                        CIDRs exempt from ssh_rate only (automation/
                        monitoring); still bound by ssh_sources
  web_sources=          LAN CIDRs allowed to reach the web UI
                        (tcp 9091); required when 9091 is in
                        allow_tcp, and every CIDR must be private/
                        link-local/ULA (never the public internet)
  web_rate=120          new web conns/min/source before drop (0=off)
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
    /// Default 60 (burst 60, see `meter_burst`): a legitimate admin
    /// looping ssh/scp opens a short session every second or so, and
    /// the old 10/min burst-5 meter dropped their SYNs after ~5
    /// rapid connections, which clients see as a banner-exchange
    /// timeout (2026-12-25 QEMU churn finding). Auth brute force is
    /// bounded by the daemon's per-source penalties and the
    /// concurrent-connection cap, not by this meter; this meter is
    /// the new-connection flood ceiling (1/s sustained per source).
    pub ssh_rate_per_minute: u32,
    /// Sources exempt from the ssh_rate meter only (automation /
    /// monitoring that legitimately opens many short SSH sessions).
    /// Empty = nobody exempt (the default; policy unchanged). An
    /// exempt source is accepted before the meter rules but gains
    /// nothing else: when `ssh_sources` restricts who may reach
    /// SSH at all, every exempt network must be contained in it
    /// (validated), so exemption can never widen reachability.
    pub ssh_rate_exempt_sources: Vec<String>,
    pub dhcp_client: bool,
    pub log_drops: bool,
    /// LAN source networks allowed to reach the web UI (tcp 9091).
    /// Empty is only valid while 9091 is not in `allow_tcp`: opening
    /// the dashboard port without a source restriction would expose
    /// a plain-HTTP token login to every reachable network, so
    /// validate() refuses it. Every entry must lie inside a
    /// private/link-local/ULA range (see `is_lan_cidr`).
    pub web_sources: Vec<String>,
    /// New web connections per minute per source before drop; 0 = off.
    /// In front of oxidation-web's own failed-token lockout.
    pub web_rate_per_minute: u32,
}

/// The web UI port. Named because the guard treats it specially:
/// unlike a generic allow_tcp port it may only open to LAN sources.
pub const WEB_PORT: u16 = 9091;

/// Token-bucket burst for a per-source new-connection meter, shared
/// by the rendered ruleset and the nfnetlink encoder so the two
/// cannot diverge (the encoder used to hardcode burst 5 while the
/// render omitted burst entirely). Burst equals the per-minute
/// rate: a full minute of legitimate rapid connections (an admin
/// ssh/scp loop, a browser opening web-UI sockets) passes at once,
/// then the sustained rate applies. A small burst is what turned
/// rapid sequential SSH into silent SYN drops / banner timeouts.
pub fn meter_burst(rate_per_minute: u32) -> u32 {
    rate_per_minute
}

/// Lifetime of one per-source meter element, shared by the rendered
/// ruleset and the nfnetlink encoder. Without an element timeout a
/// meter set accumulates one entry per source address that has ever
/// connected (spoofed SYNs included) until the set is full, and a
/// full set can no longer meter -- or admit -- new sources. Two
/// minutes is twice the one-minute meter window: a drained bucket
/// has fully refilled long before its element expires, so expiry
/// never grants a source a faster rate than the meter allows, and
/// idle sources are forgotten instead of being remembered forever.
/// Meter state is kernel-only and is rebuilt empty on every boot and
/// every `apply`; nothing about it is persisted to disk, so no
/// amount of polling can ban a source across a reboot.
pub const METER_ELEMENT_TIMEOUT_SECS: u64 = 120;

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_tcp: BTreeSet::from([22]),
            allow_udp: BTreeSet::new(),
            icmp: true,
            forward_drop: true,
            allow_no_ssh: false,
            ssh_sources: Vec::new(),
            ssh_rate_per_minute: 60,
            ssh_rate_exempt_sources: Vec::new(),
            dhcp_client: true,
            log_drops: true,
            web_sources: Vec::new(),
            web_rate_per_minute: 120,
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
        // Cap inside the scan, not after it: a hostile value
        // must not dictate how many items are parsed/stored
        // before the refusal.
        if ports.len() > 64 {
            return Err(format!(
                "{key}: more than 64 ports is not a guard policy; cap is 64"
            ));
        }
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

fn parse_sources(key: &str, value: &str) -> Result<Vec<String>, String> {
    let mut sources = Vec::new();
    if value.trim().is_empty() {
        return Ok(sources);
    }
    for item in value.split(',') {
        let item = item.trim();
        // Parsed as an address, never interpolated raw: a config
        // value must not be able to inject ruleset syntax.
        if !valid_cidr(item) {
            return Err(format!("{key}: invalid CIDR \"{item}\""));
        }
        if sources.iter().any(|seen: &String| seen == item) {
            return Err(format!("{key}: duplicate \"{item}\""));
        }
        sources.push(item.to_owned());
        // Cap inside the scan: the duplicate check above is
        // linear per item, so checking the cap only at the end
        // made a long source list quadratic work.
        if sources.len() > 64 {
            return Err(format!(
                "{key}: more than 64 networks is not a guard policy; cap is 64"
            ));
        }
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
            "ssh_sources" => config.ssh_sources = parse_sources(key, value)?,
            "ssh_rate_exempt_sources" => {
                config.ssh_rate_exempt_sources = parse_sources(key, value)?
            }
            "ssh_rate" => {
                config.ssh_rate_per_minute = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("ssh_rate: invalid rate \"{}\"", value.trim()))?
            }
            "web_sources" => config.web_sources = parse_sources(key, value)?,
            "web_rate" => {
                config.web_rate_per_minute = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("web_rate: invalid rate \"{}\"", value.trim()))?
            }
            "dhcp_client" => config.dhcp_client = parse_bool(key, value)?,
            "log_drops" => config.log_drops = parse_bool(key, value)?,
            other => return Err(format!("line {}: unknown key \"{other}\"", index + 1)),
        }
    }
    Ok(config)
}

/// (is_v6, network address as u128, prefix length) for a valid CIDR.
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
            let bits = u128::from(u32::from(v4));
            let mask = if prefix == 0 {
                0
            } else {
                u128::from(u32::MAX << (32 - prefix))
            };
            Some((false, bits & mask, prefix))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Some((true, bits & mask, prefix))
        }
    }
}

/// True when `inner` is the same family as `outer` and fully
/// contained in it.
fn cidr_contains(outer: &str, inner: &str) -> bool {
    let (Some((outer_v6, outer_net, outer_prefix)), Some((inner_v6, inner_net, inner_prefix))) =
        (cidr_parts(outer), cidr_parts(inner))
    else {
        return false;
    };
    if outer_v6 != inner_v6 || outer_prefix > inner_prefix {
        return false;
    }
    let mask = if outer_prefix == 0 {
        0
    } else if outer_v6 {
        u128::MAX << (128 - outer_prefix)
    } else {
        u128::from(u32::MAX << (32 - outer_prefix))
    };
    inner_net & mask == outer_net
}

/// True when the whole CIDR lies inside a LAN range: RFC1918,
/// CGNAT 100.64/10 (Tailscale), IPv4 link-local, IPv6 ULA or
/// link-local. Containment in one range, not just a private first
/// address, so 10.0.0.0/7 (which spills into public 11.0.0.0/8)
/// is refused. The web UI is plain HTTP with a bearer <redacted>
/// alpha LAN opt-in must never become an internet exposure by typo.
fn is_lan_cidr(text: &str) -> bool {
    const LAN_RANGES: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ];
    LAN_RANGES.iter().any(|range| cidr_contains(range, text))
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
        for source in &self.ssh_rate_exempt_sources {
            if !valid_cidr(source) {
                return Err(format!(
                    "ssh_rate_exempt_sources: invalid CIDR \"{source}\""
                ));
            }
            // A /0 exemption silently disables the meter for the
            // world; that decision is spelled ssh_rate=0.
            if cidr_parts(source).is_some_and(|(_, _, prefix)| prefix == 0) {
                return Err(format!(
                    "ssh_rate_exempt_sources: \"{source}\" exempts everyone; \
                     use ssh_rate=0 to disable the meter explicitly"
                ));
            }
        }
        if !self.ssh_rate_exempt_sources.is_empty() {
            if !self.allow_tcp.contains(&22) {
                return Err("ssh_rate_exempt_sources is set but allow_tcp has no \
                     port 22; refusing an exemption on a port that is not open"
                    .to_owned());
            }
            if self.ssh_rate_per_minute == 0 {
                return Err("ssh_rate_exempt_sources is set but ssh_rate=0; \
                     refusing a dead exemption (the meter is already off)"
                    .to_owned());
            }
            // Exemption must never widen who can reach SSH: with a
            // source restriction in force, every exempt network
            // must already be inside it.
            if !self.ssh_sources.is_empty() {
                for exempt in &self.ssh_rate_exempt_sources {
                    if !self
                        .ssh_sources
                        .iter()
                        .any(|source| cidr_contains(source, exempt))
                    {
                        return Err(format!(
                            "ssh_rate_exempt_sources: \"{exempt}\" is not contained \
                             in ssh_sources; exemption must not widen SSH reachability"
                        ));
                    }
                }
            }
        }
        if self.web_rate_per_minute > 600 {
            return Err("web_rate must be in 0..=600 (0 disables the meter)".to_owned());
        }
        if self.allow_tcp.contains(&WEB_PORT) && self.web_sources.is_empty() {
            return Err(
                "allow_tcp opens the web UI port 9091 but web_sources is empty; \
                 refusing to expose the plain-HTTP dashboard to every source. \
                 Set web_sources to your LAN CIDR (e.g. web_sources=192.168.1.0/24), \
                 or drop 9091 and reach the UI over SSH/TLS proxy"
                    .to_owned(),
            );
        }
        if !self.web_sources.is_empty() && !self.allow_tcp.contains(&WEB_PORT) {
            return Err("web_sources is set but allow_tcp has no port 9091; \
                 refusing a restriction on a port that is not open"
                .to_owned());
        }
        for source in &self.web_sources {
            if !valid_cidr(source) {
                return Err(format!("web_sources: invalid CIDR \"{source}\""));
            }
            if !is_lan_cidr(source) {
                return Err(format!(
                    "web_sources: \"{source}\" is not a LAN range; the web UI \
                     (plain HTTP, bearer <redacted> may only open to private/\
                     link-local/ULA sources, never the public internet"
                ));
            }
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

/// Source-restricted, per-source-metered accept rules for one TCP
/// port (SSH, and the LAN web UI). `sources` empty means anywhere
/// (SSH only; validate() forbids that for the web port). Meters
/// are per-family: an `ip saddr` meter key never matches IPv6
/// packets in an inet table. `rate_exempt_sources` are accepted
/// before the meter (SSH automation exemption; empty for web).
#[allow(clippy::too_many_arguments)]
fn render_port_rules(
    out: &mut String,
    port: u16,
    sources: &[String],
    rate_per_minute: u32,
    meter4: &str,
    meter6: &str,
    rate_exempt_sources: &[String],
) {
    {
        let v4: Vec<&String> = sources
            .iter()
            .filter(|source| !source.contains(':'))
            .collect();
        let v6: Vec<&String> = sources
            .iter()
            .filter(|source| source.contains(':'))
            .collect();
        let mut meter_rules: Vec<(String, &str, &str)> = Vec::new();
        let mut accept_rules: Vec<String> = Vec::new();
        if sources.is_empty() {
            meter_rules.push((format!("tcp dport {port}"), meter4, "ip saddr"));
            meter_rules.push((format!("tcp dport {port}"), meter6, "ip6 saddr"));
            accept_rules.push(format!("tcp dport {port}"));
        } else {
            if !v4.is_empty() {
                let rule = format!(
                    "ip saddr {{ {} }} tcp dport {port}",
                    v4.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                );
                meter_rules.push((rule.clone(), meter4, "ip saddr"));
                accept_rules.push(rule);
            }
            if !v6.is_empty() {
                let rule = format!(
                    "ip6 saddr {{ {} }} tcp dport {port}",
                    v6.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                );
                meter_rules.push((rule.clone(), meter6, "ip6 saddr"));
                accept_rules.push(rule);
            }
        }
        if rate_per_minute > 0 {
            // Automation/monitoring exemption: accepted before the
            // meter, bound by ssh_sources containment (validated).
            for (family, exempt) in [
                (
                    "ip",
                    rate_exempt_sources
                        .iter()
                        .filter(|source| !source.contains(':'))
                        .collect::<Vec<_>>(),
                ),
                (
                    "ip6",
                    rate_exempt_sources
                        .iter()
                        .filter(|source| source.contains(':'))
                        .collect::<Vec<_>>(),
                ),
            ] {
                if !exempt.is_empty() {
                    out.push_str(&format!(
                        "    {family} saddr {{ {} }} tcp dport {port} accept\n",
                        exempt
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            for (rule, meter, key) in &meter_rules {
                out.push_str(&format!(
                "    {rule} ct state new meter {meter} {{ {key} timeout {}s limit rate over {}/minute burst {} packets }} drop\n",
                METER_ELEMENT_TIMEOUT_SECS,
                rate_per_minute,
                meter_burst(rate_per_minute)
            ));
            }
        }
        for rule in &accept_rules {
            out.push_str(&format!("    {rule} accept\n"));
        }
    }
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
    // auth penalties.
    if config.allow_tcp.contains(&22) {
        render_port_rules(
            &mut out,
            22,
            &config.ssh_sources,
            config.ssh_rate_per_minute,
            "ssh_rate4",
            "ssh_rate6",
            &config.ssh_rate_exempt_sources,
        );
    }
    // Web UI (alpha LAN opt-in): source restriction is mandatory
    // and LAN-only (validate), metered in front of oxidation-web's
    // failed-token lockout. Never a generic world-open port.
    if config.allow_tcp.contains(&WEB_PORT) {
        render_port_rules(
            &mut out,
            WEB_PORT,
            &config.web_sources,
            config.web_rate_per_minute,
            "web_rate4",
            "web_rate6",
            &[],
        );
    }
    let other_tcp: BTreeSet<u16> = config
        .allow_tcp
        .iter()
        .copied()
        .filter(|port| *port != 22 && *port != WEB_PORT)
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

/// How the guard reaches the kernel. Tests substitute a fake; the
/// system implementation is the direct nfnetlink backend — no `nft`
/// binary is executed on any path.
pub trait Backend {
    /// Encode the policy batch without sending it (check).
    fn check(&self, config: &Config) -> Result<(), String>;
    /// Atomically replace the guard table with the policy.
    fn apply(&self, config: &Config) -> Result<(), String>;
    /// Live table/chains/rules read back from the kernel.
    fn status(&self) -> Result<String, String>;
    /// Delete the guard table (idempotent).
    fn remove(&self) -> Result<(), String>;
}

pub struct SystemBackend;

impl Backend for SystemBackend {
    fn check(&self, config: &Config) -> Result<(), String> {
        nfnetlink::encode_apply_batch(config).map(|_| ())
    }
    fn apply(&self, config: &Config) -> Result<(), String> {
        nfnetlink::apply(config)
    }
    fn status(&self) -> Result<String, String> {
        nfnetlink::status()
    }
    fn remove(&self) -> Result<(), String> {
        nfnetlink::remove()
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

pub fn run_cli(args: &[OsString], backend: &dyn Backend) -> CliOutput {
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
            match command {
                "render" => CliOutput {
                    exit_code: 0,
                    stdout: render(&config).into_bytes(),
                    stderr: Vec::new(),
                },
                "check" => match backend.check(&config) {
                    Ok(()) => CliOutput {
                        exit_code: 0,
                        stdout: b"guard config valid; nfnetlink batch encodes cleanly\n".to_vec(),
                        stderr: Vec::new(),
                    },
                    Err(message) => fail(&message),
                },
                _ => match backend.apply(&config) {
                    Ok(()) => CliOutput {
                        exit_code: 0,
                        stdout: format!(
                            "guard applied via nfnetlink: table inet {TABLE}, tcp {{{}}}, udp {{{}}}, forward {}\n",
                            port_set(&config.allow_tcp),
                            port_set(&config.allow_udp),
                            if config.forward_drop { "drop" } else { "accept" }
                        )
                        .into_bytes(),
                        stderr: Vec::new(),
                    },
                    Err(message) => fail(&message),
                },
            }
        }
        "status" | "remove" => {
            if args.len() > 1 {
                return usage_fail(&format!("{command} takes no arguments"));
            }
            let result = if command == "status" {
                backend.status()
            } else {
                backend
                    .remove()
                    .map(|()| format!("guard removed: table inet {TABLE} deleted\n"))
            };
            match result {
                Ok(text) => CliOutput {
                    exit_code: 0,
                    stdout: text.into_bytes(),
                    stderr: Vec::new(),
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
    fn shipped_guard_conf_parses() {
        // Canonical policy both rootfs builders install verbatim.
        let text = include_str!("../../../packaging/pure/guard.conf");
        let config = parse_config(text).expect("shipped guard.conf parses");
        assert!(config.allow_tcp.contains(&22));
    }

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
        let config = parse_config("allow_tcp=9092,22\nallow_udp=53\n").unwrap();
        let ruleset = render(&config);
        assert!(ruleset.contains("tcp dport 22 accept"));
        assert!(ruleset.contains("tcp dport { 9092 } accept"));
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
    fn port_and_source_caps_refuse_overlong_lists() {
        // 65 distinct ports / sources refuse; exactly 64 parse.
        // The cap is checked inside the scan, so a far longer
        // list refuses at the 65th entry instead of after a
        // quadratic duplicate scan over all of it.
        let ports = |n: usize| {
            (0..n)
                .map(|i| (10000 + i).to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(parse_config(&format!("allow_tcp={}\n", ports(64))).is_ok());
        let err = parse_config(&format!("allow_tcp={}\n", ports(5000))).unwrap_err();
        assert!(err.contains("cap is 64"), "{err}");
        let sources = |n: usize| {
            (0..n)
                .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(parse_config(&format!("ssh_sources={}\n", sources(64))).is_ok());
        let err = parse_config(&format!("ssh_sources={}\n", sources(5000))).unwrap_err();
        assert!(err.contains("cap is 64"), "{err}");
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
        let config = parse_config("allow_tcp=9092\nallow_no_ssh=yes\n").unwrap();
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

    struct FakeBackend;
    impl Backend for FakeBackend {
        fn check(&self, config: &Config) -> Result<(), String> {
            nfnetlink::encode_apply_batch(config).map(|_| ())
        }
        fn apply(&self, config: &Config) -> Result<(), String> {
            nfnetlink::encode_apply_batch(config).map(|_| ())
        }
        fn status(&self) -> Result<String, String> {
            Ok("table inet oxidation_guard loaded (nfnetlink)\n".into())
        }
        fn remove(&self) -> Result<(), String> {
            Ok(())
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
        assert!(ruleset.contains(
            "meter ssh_rate4 { ip saddr timeout 120s limit rate over 60/minute burst 60 packets }"
        ));
        assert!(ruleset.contains(
            "meter ssh_rate6 { ip6 saddr timeout 120s limit rate over 60/minute burst 60 packets }"
        ));
        // Meter elements expire: a source is forgotten after the
        // timeout instead of occupying the set (and its drained
        // bucket) forever, so polling or spoofed SYNs cannot fill
        // the set and lock out new sources.
        assert!(!ruleset.contains("set ssh_rate"));
        assert_eq!(METER_ELEMENT_TIMEOUT_SECS, 120);
        assert!(ruleset.contains("log prefix \"oxidation-guard drop: \""));
        let quiet = parse_config("dhcp_client=off\nlog_drops=off\nssh_rate=0\n").unwrap();
        let ruleset = render(&quiet);
        assert!(!ruleset.contains("udp sport 67"));
        assert!(!ruleset.contains("log prefix"));
        assert!(!ruleset.contains("meter ssh_rate"));
        let bad_rate = parse_config("ssh_rate=601\n").unwrap();
        assert!(bad_rate.validate().is_err());
    }

    #[test]
    fn default_ssh_meter_allows_rapid_sequential_admin() {
        // Regression (2026-12-25 QEMU churn): 10/min burst-5
        // SYN-dropped the 5th rapid sequential SSH connection;
        // clients saw a banner-exchange timeout and the daemon
        // logged nothing. The default must let a full minute of
        // rapid short sessions through at once, in both the
        // rendered ruleset and the nfnetlink encoding.
        let config = Config::default();
        assert_eq!(config.ssh_rate_per_minute, 60);
        assert_eq!(meter_burst(config.ssh_rate_per_minute), 60);
        assert_eq!(meter_burst(10), 10);
        let ruleset = render(&config);
        assert!(ruleset.contains("limit rate over 60/minute burst 60 packets"));
        // A stricter operator rate keeps burst == rate, not 5.
        let strict = parse_config("ssh_rate=10\n").unwrap();
        assert!(render(&strict).contains("limit rate over 10/minute burst 10 packets"));
    }

    #[test]
    fn ssh_rate_exemption_is_meter_only_and_default_off() {
        // Default unchanged: no exemption, meter present.
        let ruleset = render(&Config::default());
        assert!(ruleset.contains("meter ssh_rate4"));
        assert!(!ruleset.contains("198.51.100.10"));

        let config =
            parse_config("ssh_rate_exempt_sources=198.51.100.10/32,2001:db8:1::/48\n").unwrap();
        assert!(config.validate().is_ok());
        let ruleset = render(&config);
        let exempt_at = ruleset.find("198.51.100.10/32").unwrap();
        let meter_at = ruleset.find("meter ssh_rate4").unwrap();
        assert!(exempt_at < meter_at, "exempt accept must precede meter");
        assert!(ruleset.contains("ip6 saddr { 2001:db8:1::/48 } tcp dport 22 accept"));
        // nfnetlink encoding agrees (check path encodes cleanly).
        assert!(nfnetlink::encode_apply_batch(&config).is_ok());

        // /0 exemption, dead exemption, and widening past
        // ssh_sources are all refused.
        for text in [
            "ssh_rate_exempt_sources=0.0.0.0/0\n",
            "ssh_rate_exempt_sources=::/0\n",
            "ssh_rate=0\nssh_rate_exempt_sources=198.51.100.10/32\n",
            "allow_tcp=9091\nallow_no_ssh=yes\nssh_rate_exempt_sources=198.51.100.10/32\n",
            "ssh_sources=192.0.2.0/24\nssh_rate_exempt_sources=198.51.100.10/32\n",
            "ssh_sources=192.0.2.0/24\nssh_rate_exempt_sources=192.0.2.0/23\n",
            "ssh_rate_exempt_sources=198.51.100.10/32,198.51.100.10/32\n",
            "ssh_rate_exempt_sources=not-a-cidr\n",
        ] {
            let config = parse_config(text);
            assert!(
                config.is_err() || config.unwrap().validate().is_err(),
                "must refuse: {text:?}"
            );
        }
        // Contained exemption under a source restriction is fine.
        let config = parse_config(
            "ssh_sources=192.0.2.0/24,2001:db8::/32\n\
             ssh_rate_exempt_sources=192.0.2.10/32,2001:db8:1::/48\n",
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert!(nfnetlink::encode_apply_batch(&config).is_ok());
    }

    struct ApplyFailBackend;
    impl Backend for ApplyFailBackend {
        fn check(&self, _config: &Config) -> Result<(), String> {
            Ok(())
        }
        fn apply(&self, _config: &Config) -> Result<(), String> {
            Err("nfnetlink batch rejected by kernel: Operation not permitted (errno 1)".into())
        }
        fn status(&self) -> Result<String, String> {
            Err("table inet oxidation_guard is not loaded (apply it first)".into())
        }
        fn remove(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn apply_failure_is_reported_not_swallowed() {
        let out = run_cli(&[OsString::from("apply")], &ApplyFailBackend);
        assert_eq!(out.exit_code, 1);
        assert!(String::from_utf8_lossy(&out.stderr).contains("nfnetlink"));
        let out = run_cli(&[OsString::from("status")], &ApplyFailBackend);
        assert_eq!(out.exit_code, 1);
    }

    #[test]
    fn web_port_requires_lan_sources_and_renders_metered() {
        // Default: web port closed, no web rules at all.
        let ruleset = render(&Config::default());
        assert!(!ruleset.contains("9091"), "{ruleset}");
        // Opening 9091 without sources is refused (world-open
        // plain-HTTP dashboard), as is a dead web_sources rule.
        for text in [
            "allow_tcp=22,9091\n",
            "web_sources=192.168.1.0/24\n",
            // Public, /0, and spill-over ranges are not LAN.
            "allow_tcp=22,9091\nweb_sources=203.0.113.0/24\n",
            "allow_tcp=22,9091\nweb_sources=0.0.0.0/0\n",
            "allow_tcp=22,9091\nweb_sources=::/0\n",
            "allow_tcp=22,9091\nweb_sources=10.0.0.0/7\n",
            "allow_tcp=22,9091\nweb_sources=192.168.0.0/15\n",
            "allow_tcp=22,9091\nweb_sources=2001:db8::/32\n",
            "allow_tcp=22,9091\nweb_sources=192.168.1.0/24\nweb_rate=601\n",
        ] {
            let config = parse_config(text).unwrap();
            assert!(config.validate().is_err(), "must refuse: {text:?}");
            assert!(nfnetlink::encode_apply_batch(&config).is_err());
        }
        // LAN opt-in: RFC1918 + ULA sources, metered, source-bound.
        let config =
            parse_config("allow_tcp=22,9091\nweb_sources=192.168.1.0/24,fd00::/8\n").unwrap();
        assert!(config.validate().is_ok());
        let ruleset = render(&config);
        assert!(
            ruleset.contains(
                "ip saddr { 192.168.1.0/24 } tcp dport 9091 ct state new \
             meter web_rate4 { ip saddr timeout 120s limit rate over 120/minute burst 120 packets } drop"
            ),
            "{ruleset}"
        );
        assert!(ruleset.contains("ip saddr { 192.168.1.0/24 } tcp dport 9091 accept"));
        assert!(ruleset.contains("ip6 saddr { fd00::/8 } tcp dport 9091 accept"));
        assert!(
            !ruleset.contains("tcp dport { 9091 }"),
            "never generic: {ruleset}"
        );
        assert!(nfnetlink::encode_apply_batch(&config).is_ok());
        // Tailscale CGNAT and link-local are LAN; web_rate=0 is explicit.
        let config = parse_config(
            "allow_tcp=22,9091\nweb_sources=100.64.0.0/10,169.254.0.0/16,fe80::/10\nweb_rate=0\n",
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert!(!render(&config).contains("meter web_rate"));
    }

    #[test]
    fn cli_render_check_apply_status() {
        let fake = FakeBackend;
        for command in ["render", "check", "apply", "status", "remove"] {
            let out = run_cli(&[OsString::from(command)], &fake);
            assert_eq!(out.exit_code, 0, "{command}");
        }
        let out = run_cli(&[OsString::from("bogus")], &fake);
        assert_eq!(out.exit_code, 2);
    }
}
