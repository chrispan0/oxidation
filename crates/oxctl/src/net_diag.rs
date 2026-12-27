//! `oxctl net`: one plain-English network diagnosis.
//!
//! The old output listed interfaces and whether an IPv4 default
//! route existed, then always exited 0 — so "Wi-Fi never joined",
//! "cable unplugged", "DHCP gave no lease" and "DNS is empty" all
//! looked the same, and scripts polling it saw success on a dead
//! network. This module reads the state Pure already records
//! (bounded, read-only, fixture-rooted like `doctor_pure`) and
//! names the first broken link in the chain, with one next step:
//!
//!   no interface -> no link / Wi-Fi not joined -> no address
//!   (DHCP/static) -> no default route -> no DNS -> configured
//!
//! Sources: `/sys/class/net/*/{operstate,carrier,address,
//! phy80211}`, `/proc/net/fib_trie` + `/proc/net/if_inet6` (real
//! local addresses, so this also works off Pure),
//! `/run/oxidation/address`, `/proc/net/route{,6}`,
//! `/etc/resolv.conf`, `/run/oxidation/wifi-ready`, and the mere
//! *existence* of `/var/lib/oxidation/wifi.conf` — its contents
//! (SSID + PMK) are never read, so no secret can be printed.
//! "Configured" is as far as the verdict goes: nothing here
//! probes the gateway or a nameserver, so it never claims the
//! internet works. Zero `unsafe`.

use std::net::IpAddr;
use std::path::Path;

use crate::doctor_pure::{self, join_capped, sanitize_display, Capped};
use crate::json_escape;

/// Cap for /proc/net tables, same as doctor's.
const PROC_NET_CAP: u64 = 1024 * 1024;
/// Interface/address listing caps: a host with more than this is
/// a container farm, and the diagnosis does not need all of them.
const MAX_INTERFACES: usize = 512;
const MAX_ADDRESSES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    pub state: String,
    pub mac: String,
    /// `None` when sysfs has no carrier file/value (virtio can
    /// lag); unknown carrier never counts as "link down" alone.
    pub carrier: Option<bool>,
    pub wireless: bool,
}

impl Iface {
    fn usable_link(&self) -> bool {
        self.name != "lo" && self.state == "up" && self.carrier != Some(false)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub interfaces: Vec<Iface>,
    /// Real local addresses (fib_trie LOCAL + global IPv6).
    pub addresses: Vec<IpAddr>,
    /// Validated `/run/oxidation/address`, when present.
    pub primary: Option<String>,
    /// The address marker exists but is not a valid IP/prefix.
    pub primary_invalid: bool,
    pub route_v4: Option<(String, IpAddr)>,
    pub route_v6: bool,
    pub nameservers: Vec<IpAddr>,
    pub bad_nameservers: usize,
    /// `(iface, sanitized ssid)` from wifi-ready: joined.
    pub wifi_ready: Option<(String, String)>,
    /// wifi.conf exists (contents never read).
    pub wifi_configured: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Diagnosis {
    pub code: &'static str,
    pub ok: bool,
    pub summary: String,
    pub next: String,
}

fn read_small(root: &Path, rel: &str) -> Option<String> {
    match doctor_pure::read_capped_path(&root.join(rel), 16 * 1024) {
        Capped::Text(text) => Some(text),
        _ => None,
    }
}

fn read_proc_net(root: &Path, rel: &str) -> String {
    match doctor_pure::read_capped_path(&root.join(rel), PROC_NET_CAP) {
        Capped::Text(text) => text,
        _ => String::new(),
    }
}

/// Local IPv4 addresses from /proc/net/fib_trie: a `|-- A.B.C.D`
/// leaf whose following line is `/32 host LOCAL`. Route/network
/// entries (`/24 link UNICAST`, other tables' UNICAST leaves) do
/// not count — only addresses actually assigned to this host.
pub(crate) fn parse_fib_trie(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut candidate: Option<IpAddr> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("|-- ") {
            candidate = rest
                .split_whitespace()
                .next()
                .filter(|addr| !addr.contains('/'))
                .and_then(|addr| addr.parse::<IpAddr>().ok());
        } else if trimmed == "/32 host LOCAL" {
            if let Some(addr) = candidate.take() {
                if !out.contains(&addr) && out.len() < MAX_ADDRESSES {
                    out.push(addr);
                }
            }
        } else if !trimmed.starts_with('/') {
            candidate = None;
        }
    }
    out
}

/// Global-scope IPv6 addresses from /proc/net/if_inet6
/// (`<32 hex> <ifindex> <prefixlen> <scope> <flags> <iface>`;
/// scope 00 = global). Link-local (fe80::/10, scope 20) proves
/// nothing about reachability and is skipped.
pub(crate) fn parse_if_inet6(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        // nth() instead of collecting every field: one hostile
        // megabyte line must not become a huge Vec.
        let mut fields = line.split_whitespace();
        let hex = fields.next().unwrap_or_default();
        let scope = fields.nth(2).unwrap_or_default();
        let iface = fields.nth(1).unwrap_or_default();
        if scope != "00" || iface == "lo" || iface.is_empty() {
            continue;
        }
        if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let mut bytes = [0u8; 16];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        let addr = IpAddr::V6(std::net::Ipv6Addr::from(bytes));
        if !addr.is_loopback() && !out.contains(&addr) && out.len() < MAX_ADDRESSES {
            out.push(addr);
        }
    }
    out
}

/// SSID for display: printable ASCII only, capped. The ready
/// file is written by the supplicant, but a hostile AP name must
/// not smuggle terminal escapes into the operator's console.
fn sanitize_ssid(ssid: &str) -> String {
    ssid.chars()
        .take(32)
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

/// Parse wifi-ready (`iface=` / `ssid=` lines, no credentials).
pub(crate) fn parse_wifi_ready(text: &str) -> Option<(String, String)> {
    let mut iface = None;
    let mut ssid = String::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("iface=") {
            let value = value.trim();
            // Kernel interface-name charset only; anything else
            // (escapes, spaces) means the marker is not trusted
            // as "joined" (fail closed, never echoed raw).
            if !value.is_empty()
                && value.len() <= 64
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                iface = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("ssid=") {
            ssid = sanitize_ssid(value.trim());
        }
    }
    iface.map(|iface| (iface, ssid))
}

pub(crate) fn collect(root: &Path) -> Facts {
    let mut facts = Facts {
        wifi_configured: root.join("var/lib/oxidation/wifi.conf").is_file(),
        ..Facts::default()
    };

    if let Ok(entries) = std::fs::read_dir(root.join("sys/class/net")) {
        let mut names: Vec<String> = entries
            .take(4096)
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names.truncate(MAX_INTERFACES);
        for name in names {
            let base = format!("sys/class/net/{name}");
            // State/MAC are display-only: sanitize and cap at
            // collect time so no later join/format can flood
            // or smuggle escapes (healthy values are short).
            let state = read_small(root, &format!("{base}/operstate"))
                .map(|s| sanitize_display(s.trim(), 32))
                .unwrap_or_default();
            let mac = read_small(root, &format!("{base}/address"))
                .map(|s| sanitize_display(s.trim(), 64))
                .unwrap_or_default();
            let carrier =
                read_small(root, &format!("{base}/carrier")).and_then(|s| match s.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });
            let wireless = root.join(&base).join("phy80211").exists();
            facts.interfaces.push(Iface {
                name,
                state,
                mac,
                carrier,
                wireless,
            });
        }
    }

    facts.addresses = parse_fib_trie(&read_proc_net(root, "proc/net/fib_trie"))
        .into_iter()
        .filter(|addr| !addr.is_loopback() && !addr.is_unspecified())
        .collect();
    for addr in parse_if_inet6(&read_proc_net(root, "proc/net/if_inet6")) {
        if !facts.addresses.contains(&addr) && facts.addresses.len() < MAX_ADDRESSES {
            facts.addresses.push(addr);
        }
    }

    if let Some(text) = read_small(root, "run/oxidation/address") {
        let addr = text.trim();
        let (ip, prefix_ok) = match addr.split_once('/') {
            Some((ip, prefix)) => (
                ip,
                prefix.len() <= 3
                    && prefix.parse::<u8>().is_ok_and(|p| {
                        if ip.contains(':') {
                            p <= 128
                        } else {
                            p <= 32
                        }
                    }),
            ),
            None => (addr, true),
        };
        // A loopback/link-local/unspecified marker is not a
        // usable primary address; trusting it would pass the
        // address stage on a dead network.
        let usable = addr.len() <= 64
            && prefix_ok
            && ip
                .parse::<IpAddr>()
                .is_ok_and(|parsed| usable_address(&parsed));
        if usable {
            facts.primary = Some(addr.to_string());
        } else if !addr.is_empty() {
            facts.primary_invalid = true;
        }
    }

    facts.route_v4 = doctor_pure::parse_default_route_v4(&read_proc_net(root, "proc/net/route"));
    facts.route_v6 = doctor_pure::has_default_route_v6(&read_proc_net(root, "proc/net/ipv6_route"));

    let resolv = read_small(root, "etc/resolv.conf").unwrap_or_default();
    let (nameservers, bad) = doctor_pure::parse_resolv(&resolv);
    facts.nameservers = nameservers;
    facts.bad_nameservers = bad;

    facts.wifi_ready = read_small(root, "run/oxidation/wifi-ready")
        .and_then(|text| parse_wifi_ready(&text))
        // A marker naming an interface that is not a present
        // wireless device proves nothing; do not let it demote
        // the wifi-not-joined verdict.
        .filter(|(iface, _)| {
            facts
                .interfaces
                .iter()
                .any(|i| i.wireless && &i.name == iface)
        });
    facts
}

fn usable_address(addr: &IpAddr) -> bool {
    // Loopback/unspecified/link-local (169.254/16, fe80::/10)
    // cannot be reached from the LAN and usually mean DHCP
    // failed and something self-assigned.
    !addr.is_loopback()
        && !addr.is_unspecified()
        && !matches!(addr, IpAddr::V4(v4) if v4.is_link_local())
        && !matches!(addr, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
}

const LOG_HINT: &str = "`tail -n 50 /var/log/oxidation-init.log`";

pub(crate) fn diagnose(facts: &Facts) -> Diagnosis {
    let real: Vec<&Iface> = facts
        .interfaces
        .iter()
        .filter(|iface| iface.name != "lo")
        .collect();
    let wireless: Vec<&Iface> = real.iter().copied().filter(|i| i.wireless).collect();
    let wired: Vec<&Iface> = real.iter().copied().filter(|i| !i.wireless).collect();
    let link_up: Vec<&Iface> = real.iter().copied().filter(|i| i.usable_link()).collect();
    let wifi_joined = facts.wifi_ready.is_some();
    // Wi-Fi was asked for, has a radio, and has not joined. Only
    // the verdict when nothing else carries traffic; a working
    // wired link demotes it to a note in the listing.
    let wifi_pending = facts.wifi_configured && !wireless.is_empty() && !wifi_joined;

    if real.is_empty() {
        return Diagnosis {
            code: "no-interface",
            ok: false,
            summary: "no network interface found: no NIC driver loaded, or the VM/container has no network adapter".into(),
            next: "check the cable/VM network adapter and that the NIC is enabled, then reboot; `oxctl doctor` shows the rest of the host state".into(),
        };
    }

    if link_up.is_empty() {
        if wifi_pending && wired.iter().all(|i| !i.usable_link()) {
            let names = join_capped(
                &wireless.iter().map(|i| i.name.clone()).collect::<Vec<_>>(),
                8,
            );
            return Diagnosis {
                code: "wifi-not-joined",
                ok: false,
                summary: format!(
                    "Wi-Fi is configured but {names} has not joined a network: the access point is off or out of range, or the SSID/passphrase from install time is wrong (a wrong passphrase looks exactly like this)"
                ),
                next: format!(
                    "give it a minute after boot (the supplicant retries), then {LOG_HINT} and look for wifi:/wpa: lines; fix the SSID/passphrase or move the AP closer, then reboot"
                ),
            };
        }
        let states = join_capped(
            &real
                .iter()
                .map(|i| {
                    format!(
                        "{} {}",
                        sanitize_display(&i.name, 64),
                        if i.state.is_empty() {
                            "unknown"
                        } else {
                            &i.state
                        }
                    )
                })
                .collect::<Vec<_>>(),
            8,
        );
        return Diagnosis {
            code: "no-link",
            ok: false,
            summary: format!(
                "no interface has a link ({states}): cable unplugged, switch/AP port down, or the VM adapter is disconnected"
            ),
            next: "check the cable, switch port and VM adapter, then reboot (DHCP runs at boot and on Wi-Fi join, not continuously)".into(),
        };
    }

    let addresses: Vec<&IpAddr> = facts
        .addresses
        .iter()
        .filter(|addr| usable_address(addr))
        .collect();
    if addresses.is_empty() && facts.primary.is_none() {
        if wifi_pending && link_up.iter().all(|i| i.wireless) {
            return Diagnosis {
                code: "wifi-not-joined",
                ok: false,
                summary: "the wireless interface is up but Wi-Fi has not joined, so DHCP cannot start: the access point is off or out of range, or the SSID/passphrase from install time is wrong".into(),
                next: format!(
                    "{LOG_HINT} and look for wifi:/wpa: lines; fix the SSID/passphrase or move the AP closer, then reboot"
                ),
            };
        }
        let names = join_capped(
            &link_up.iter().map(|i| i.name.clone()).collect::<Vec<_>>(),
            8,
        );
        return Diagnosis {
            code: "no-address",
            ok: false,
            summary: format!(
                "link is up on {names} but this host has no IP address: DHCP got no lease, or the static address in /etc/oxidation/pure.conf is missing/wrong{}",
                if wifi_joined {
                    " (Wi-Fi did join, so this is the router/DHCP side, not the passphrase)"
                } else {
                    ""
                }
            ),
            next: format!(
                "check the router/DHCP server is handing out leases, then {LOG_HINT} for the network: lines and reboot to retry DHCP"
            ),
        };
    }

    if facts.route_v4.is_none() && !facts.route_v6 {
        return Diagnosis {
            code: "no-default-route",
            ok: false,
            summary: "this host has an address but no default route, so it can only talk to its own subnet: the DHCP lease carried no gateway, or the static gateway in /etc/oxidation/pure.conf is missing/wrong".into(),
            next: format!(
                "check the gateway setting on the router/DHCP server (or gateway= in pure.conf), then {LOG_HINT} and reboot"
            ),
        };
    }

    if facts.nameservers.is_empty() {
        return Diagnosis {
            code: "no-dns",
            ok: false,
            summary: "address and route look fine, but no DNS nameserver is configured, so names will not resolve (reaching hosts by IP should still work): DHCP gave no DNS server, or dns= is missing from /etc/oxidation/pure.conf".into(),
            next: "check `cat /etc/resolv.conf`, fix the DNS setting on the router/DHCP server (or dns= in pure.conf), then reboot".into(),
        };
    }

    let addr = addresses
        .first()
        .map(|addr| addr.to_string())
        .or_else(|| facts.primary.clone())
        .unwrap_or_default();
    let route = match &facts.route_v4 {
        Some((iface, gateway)) => format!("default route via {gateway} dev {iface}"),
        None => "IPv6 default route".to_string(),
    };
    let dns = facts
        .nameservers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Diagnosis {
        code: "ok",
        ok: true,
        summary: format!(
            "network is configured: address {addr}, {route}, DNS {dns} (configuration only; gateway and nameserver were not probed)"
        ),
        next: format!(
            "if names still fail, test one directly: `oxidation-netd dns example.com --server {}`; otherwise `oxctl doctor`",
            facts.nameservers[0]
        ),
    }
}

fn join_ips(addrs: &[IpAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn format(facts: &Facts, json: bool) -> (String, u8) {
    let diagnosis = diagnose(facts);
    let code = u8::from(!diagnosis.ok);
    if json {
        let items: Vec<String> = facts
            .interfaces
            .iter()
            .map(|iface| {
                format!(
                    "{{\"name\":\"{}\",\"state\":\"{}\",\"mac\":\"{}\",\"carrier\":{},\"wireless\":{}}}",
                    json_escape(&sanitize_display(&iface.name, 64)),
                    json_escape(&sanitize_display(&iface.state, 32)),
                    json_escape(&sanitize_display(&iface.mac, 64)),
                    match iface.carrier {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "null",
                    },
                    iface.wireless,
                )
            })
            .collect();
        let quoted = |values: &[String]| {
            values
                .iter()
                .map(|v| format!("\"{}\"", json_escape(v)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let addresses: Vec<String> = facts.addresses.iter().map(ToString::to_string).collect();
        let nameservers: Vec<String> = facts.nameservers.iter().map(ToString::to_string).collect();
        let route = match &facts.route_v4 {
            Some((iface, gateway)) => format!(
                "{{\"gateway\":\"{}\",\"interface\":\"{}\"}}",
                json_escape(&gateway.to_string()),
                json_escape(iface)
            ),
            None => "null".to_string(),
        };
        let (wifi_iface, wifi_ssid) = match &facts.wifi_ready {
            Some((iface, ssid)) => (
                format!("\"{}\"", json_escape(iface)),
                format!("\"{}\"", json_escape(ssid)),
            ),
            None => ("null".to_string(), "null".to_string()),
        };
        return (
            format!(
                "{{\"schema_version\":1,\"interfaces\":[{}],\"has_default_route\":{},\"addresses\":[{}],\"primary_address\":{},\"default_route\":{route},\"nameservers\":[{}],\"wifi\":{{\"configured\":{},\"joined\":{},\"interface\":{wifi_iface},\"ssid\":{wifi_ssid}}},\"diagnosis\":{{\"code\":\"{}\",\"ok\":{},\"summary\":\"{}\",\"next\":\"{}\"}}}}",
                items.join(","),
                facts.route_v4.is_some() || facts.route_v6,
                quoted(&addresses),
                match &facts.primary {
                    Some(primary) => format!("\"{}\"", json_escape(primary)),
                    None => "null".to_string(),
                },
                quoted(&nameservers),
                facts.wifi_configured,
                facts.wifi_ready.is_some(),
                diagnosis.code,
                diagnosis.ok,
                json_escape(&diagnosis.summary),
                json_escape(&diagnosis.next),
            ),
            code,
        );
    }

    let mut out = String::new();
    for iface in facts.interfaces.iter().take(64) {
        out += &format!(
            "{:<12} {:<8} {}{}{}\n",
            sanitize_display(&iface.name, 64),
            if iface.state.is_empty() {
                "unknown"
            } else {
                &iface.state
            },
            iface.mac,
            match iface.carrier {
                Some(true) => " carrier=yes",
                Some(false) => " carrier=no",
                None => "",
            },
            if iface.wireless { " wireless" } else { "" },
        );
    }
    if facts.interfaces.len() > 64 {
        out += &format!(
            "... and {} more interface(s) not shown\n",
            facts.interfaces.len() - 64
        );
    }
    if facts.interfaces.is_empty() {
        out += "no network interfaces found in /sys/class/net\n";
    }
    out += &format!(
        "address: {}\n",
        if facts.addresses.is_empty() {
            match &facts.primary {
                Some(primary) => format!("{primary} (recorded primary)"),
                None => "none".to_string(),
            }
        } else {
            join_ips(&facts.addresses)
        }
    );
    if facts.primary_invalid {
        out += "note: /run/oxidation/address is not a valid IP; ignoring it\n";
    }
    out += &format!(
        "default route: {}\n",
        match &facts.route_v4 {
            Some((iface, gateway)) => format!("via {gateway} dev {iface}"),
            None if facts.route_v6 => "IPv6 only".to_string(),
            None => "none".to_string(),
        }
    );
    out += &format!(
        "dns: {}\n",
        if facts.nameservers.is_empty() {
            "none configured".to_string()
        } else {
            join_ips(&facts.nameservers)
        }
    );
    if facts.bad_nameservers > 0 {
        out += &format!(
            "note: {} malformed nameserver line(s) in /etc/resolv.conf will be ignored\n",
            facts.bad_nameservers
        );
    }
    let has_wireless = facts.interfaces.iter().any(|i| i.wireless);
    out += &format!(
        "wifi: {}\n",
        match &facts.wifi_ready {
            Some((iface, ssid)) if !ssid.is_empty() => {
                format!("joined \"{ssid}\" on {iface}")
            }
            Some((iface, _)) => format!("joined on {iface}"),
            None if facts.wifi_configured && has_wireless => {
                "configured but not joined".to_string()
            }
            None if has_wireless => "not configured (wired-only)".to_string(),
            None => "no wireless interface".to_string(),
        }
    );
    out += &format!("diagnosis: {}\nnext: {}", diagnosis.summary, diagnosis.next);
    (out, code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("oxctl-net-diag-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn iface(root: &Path, name: &str, state: &str, carrier: &str, wireless: bool) {
        write(root, &format!("sys/class/net/{name}/operstate"), state);
        write(root, &format!("sys/class/net/{name}/carrier"), carrier);
        write(
            root,
            &format!("sys/class/net/{name}/address"),
            "02:00:00:00:00:01",
        );
        if wireless {
            std::fs::create_dir_all(root.join(format!("sys/class/net/{name}/phy80211"))).unwrap();
        }
    }

    fn healthy_wired(root: &Path) {
        iface(root, "lo", "unknown", "1", false);
        iface(root, "eth0", "up", "1", false);
        write(
            root,
            "proc/net/fib_trie",
            "Main:\n  +-- 0.0.0.0/0 2 0 2\n     |-- 192.168.1.50\n        /32 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n",
        );
        // Gateway 192.168.1.1 little-endian hex, dest 00000000.
        write(
            root,
            "proc/net/route",
            "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0101A8C0\t0003\n",
        );
        write(root, "etc/resolv.conf", "nameserver 192.168.1.1\n");
        write(root, "run/oxidation/address", "192.168.1.50\n");
        write(root, "etc/oxidation/pure.conf", "hostname=test\n");
    }

    #[test]
    fn healthy_wired_is_ok_with_address_route_dns() {
        let root = fixture("healthy");
        healthy_wired(&root);
        let facts = collect(&root);
        let (out, code) = format(&facts, false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("address: 192.168.1.50"), "{out}");
        assert!(
            out.contains("default route: via 192.168.1.1 dev eth0"),
            "{out}"
        );
        assert!(out.contains("dns: 192.168.1.1"), "{out}");
        assert!(out.contains("not probed"), "no fake PASS: {out}");
        let (json, code) = format(&facts, true);
        assert_eq!(code, 0);
        assert!(json.contains("\"code\":\"ok\""), "{json}");
        assert!(json.contains("\"has_default_route\":true"), "{json}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cable_down_and_no_interface_are_distinct() {
        let root = fixture("down");
        iface(&root, "lo", "unknown", "1", false);
        iface(&root, "eth0", "down", "0", false);
        let (out, code) = format(&collect(&root), false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("no interface has a link (eth0 down)"), "{out}");
        assert!(out.contains("reboot"), "{out}");
        std::fs::remove_dir_all(&root).unwrap();

        let root = fixture("none");
        iface(&root, "lo", "unknown", "1", false);
        let facts = collect(&root);
        assert_eq!(diagnose(&facts).code, "no-interface");
        assert_eq!(format(&facts, true).1, 1);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wifi_configured_not_joined_names_passphrase_and_leaks_no_secret() {
        let root = fixture("wifi-pending");
        iface(&root, "wlan0", "down", "0", true);
        // The config contents must never be read or printed.
        write(
            &root,
            "var/lib/oxidation/wifi.conf",
            "ssid=HomeNet\npmk_hex=deadbeefsecretpmk\n",
        );
        let facts = collect(&root);
        let (out, code) = format(&facts, false);
        assert_eq!(code, 1, "{out}");
        assert_eq!(diagnose(&facts).code, "wifi-not-joined");
        assert!(out.contains("wrong"), "{out}");
        assert!(out.contains("oxidation-init.log"), "{out}");
        assert!(!out.contains("deadbeef"), "secret leaked: {out}");
        assert!(!format(&facts, true).0.contains("deadbeef"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wifi_joined_but_no_lease_points_at_dhcp_not_passphrase() {
        let root = fixture("wifi-no-lease");
        iface(&root, "wlan0", "up", "1", true);
        write(&root, "var/lib/oxidation/wifi.conf", "ssid=HomeNet\n");
        write(
            &root,
            "run/oxidation/wifi-ready",
            "iface=wlan0\nssid=HomeNet\n",
        );
        let facts = collect(&root);
        let (out, code) = format(&facts, false);
        assert_eq!(code, 1, "{out}");
        assert_eq!(diagnose(&facts).code, "no-address");
        assert!(out.contains("wifi: joined \"HomeNet\" on wlan0"), "{out}");
        assert!(out.contains("not the passphrase"), "{out}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn link_up_no_address_route_and_dns_failures_are_distinct() {
        // DHCP no lease.
        let root = fixture("no-addr");
        iface(&root, "eth0", "up", "1", false);
        assert_eq!(diagnose(&collect(&root)).code, "no-address");
        std::fs::remove_dir_all(&root).unwrap();

        // Address but no gateway.
        let root = fixture("no-route");
        healthy_wired(&root);
        write(&root, "proc/net/route", "Iface\tDestination\tGateway\n");
        let facts = collect(&root);
        assert_eq!(diagnose(&facts).code, "no-default-route");
        assert_eq!(format(&facts, false).1, 1);
        std::fs::remove_dir_all(&root).unwrap();

        // Route but no DNS: names fail, IPs work.
        let root = fixture("no-dns");
        healthy_wired(&root);
        write(&root, "etc/resolv.conf", "# empty\nnameserver bogus\n");
        let facts = collect(&root);
        let (out, code) = format(&facts, false);
        assert_eq!(diagnose(&facts).code, "no-dns");
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("by IP should still work"), "{out}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wired_ok_demotes_pending_wifi_to_a_note() {
        let root = fixture("wired-ok-wifi-pending");
        healthy_wired(&root);
        iface(&root, "wlan0", "down", "0", true);
        write(&root, "var/lib/oxidation/wifi.conf", "ssid=HomeNet\n");
        let facts = collect(&root);
        let (out, code) = format(&facts, false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("wifi: configured but not joined"), "{out}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parsers_reject_routes_link_local_and_hostile_ssid() {
        // UNICAST route leaves and link entries are not addresses.
        let addrs = parse_fib_trie(
            "     |-- 10.0.0.0\n        /24 link UNICAST\n     |-- 100.70.0.1\n        /32 universe UNICAST\n     |-- 192.168.1.50\n        /32 host LOCAL\n",
        );
        assert_eq!(addrs, vec!["192.168.1.50".parse::<IpAddr>().unwrap()]);
        // Global IPv6 counts; link-local scope does not.
        let addrs = parse_if_inet6(
            "fe80000000000000020000fffe000001 02 40 20 80 wlan0\n20010db8000000000000000000000050 02 40 00 80 eth0\n",
        );
        assert_eq!(addrs.len(), 1);
        assert!(addrs[0].to_string().starts_with("2001:db8"));
        // Terminal escapes in an SSID are neutralized, capped.
        let ready = parse_wifi_ready("iface=wlan0\nssid=Ev\u{1b}[31mil\n").unwrap();
        assert_eq!(ready.1, "Ev?[31mil");
        assert!(parse_wifi_ready("ssid=NoIface\n").is_none());
    }

    #[test]
    fn invalid_primary_marker_is_noted_not_trusted() {
        let root = fixture("bad-primary");
        healthy_wired(&root);
        write(&root, "run/oxidation/address", "not-an-ip\n");
        let facts = collect(&root);
        assert!(facts.primary.is_none() && facts.primary_invalid);
        let (out, code) = format(&facts, false);
        assert_eq!(code, 0, "real address still counts: {out}");
        assert!(out.contains("not a valid IP"), "{out}");
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn hostile_wifi_marker_is_not_trusted() {
        // Escape-bearing iface name: marker rejected outright.
        assert!(parse_wifi_ready("iface=wlan\u{1b}[31m0\nssid=Net\n").is_none());
        // Marker naming an absent interface does not count as
        // joined, so the wifi verdict stays fail-closed.
        let root = fixture("wifi-absent-iface");
        iface(&root, "wlan0", "down", "0", true);
        write(&root, "var/lib/oxidation/wifi.conf", "ssid=HomeNet\n");
        write(
            &root,
            "run/oxidation/wifi-ready",
            "iface=wlan9\nssid=HomeNet\n",
        );
        let facts = collect(&root);
        assert!(facts.wifi_ready.is_none());
        assert_eq!(diagnose(&facts).code, "wifi-not-joined");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hostile_primary_and_resolv_are_bounded() {
        let root = fixture("hostile-primary");
        healthy_wired(&root);
        write(&root, "run/oxidation/address", "169.254.1.2\n");
        let facts = collect(&root);
        assert!(facts.primary.is_none() && facts.primary_invalid);
        write(&root, "run/oxidation/address", "192.168.1.50/\u{1b}[31m\n");
        let facts = collect(&root);
        assert!(facts.primary.is_none() && facts.primary_invalid);
        // 100 nameservers: capped list, excess counted malformed.
        let mut resolv = String::new();
        for i in 0..100 {
            resolv.push_str(&format!("nameserver 10.0.0.{}\n", i % 250 + 1));
        }
        resolv.push_str("nameserver evil\u{1b}[31m\n");
        write(&root, "etc/resolv.conf", &resolv);
        let facts = collect(&root);
        assert_eq!(facts.nameservers.len(), 16);
        assert!(facts.bad_nameservers >= 85);
        let (out, _) = format(&facts, false);
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(out.len() < 2000, "{}", out.len());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hostile_interface_fields_are_capped_and_sanitized() {
        let root = fixture("hostile-iface");
        iface(&root, "eth0", "down", "0", false);
        write(
            &root,
            "sys/class/net/eth0/operstate",
            &format!("down\u{1b}[31m{}\n", "x".repeat(5000)),
        );
        write(
            &root,
            "sys/class/net/eth0/address",
            &format!("aa\u{1b}[2J{}\n", "b".repeat(5000)),
        );
        // Many interfaces: text listing and diagnosis are capped.
        for i in 0..100 {
            iface(&root, &format!("veth{i}"), "down", "0", false);
        }
        let facts = collect(&root);
        let eth0 = facts.interfaces.iter().find(|i| i.name == "eth0").unwrap();
        assert!(eth0.state.len() <= 40 && !eth0.state.contains('\u{1b}'));
        assert!(eth0.mac.len() <= 72 && !eth0.mac.contains('\u{1b}'));
        let (out, code) = format(&facts, false);
        assert_eq!(code, 1);
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(out.contains("more interface(s) not shown"), "{out}");
        assert!(out.contains("+93 more"), "diagnosis capped: {out}");
        // One hostile megabyte if_inet6 line parses to nothing.
        assert!(parse_if_inet6(&"a ".repeat(500_000)).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
