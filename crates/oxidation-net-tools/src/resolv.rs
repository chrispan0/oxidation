//! `/etc/resolv.conf` and `/etc/hosts` reading for the operator
//! tools. The guest's resolv.conf is rendered by oxidation-netd
//! from the DHCP lease (`oxidation_net::dns::render_resolv_conf`);
//! these parsers accept that shape plus the usual hand-written
//! variants, bounded and total (bad lines are skipped, never
//! fatal), mirroring `oxctl net`'s read-only stance.

use std::fs::File;
use std::io::Read as _;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Config files are small; anything past this is not a config.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// glibc caps nameservers at 3 (MAXNS); a longer list is noise.
const MAX_NAMESERVERS: usize = 3;
/// Search domains past this are ignored (resolver also caps at 6).
const MAX_SEARCH_DOMAINS: usize = 6;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResolvConf {
    pub nameservers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
}

fn read_capped(path: &str) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(MAX_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

pub fn parse_resolv_conf(text: &str) -> ResolvConf {
    let mut conf = ResolvConf::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("nameserver") => {
                if conf.nameservers.len() < MAX_NAMESERVERS {
                    if let Some(ip) = fields.next().and_then(|v| v.parse::<IpAddr>().ok()) {
                        conf.nameservers.push(ip);
                    }
                }
            }
            Some("search") | Some("domain") => {
                for domain in fields {
                    if conf.search_domains.len() < MAX_SEARCH_DOMAINS {
                        conf.search_domains.push(domain.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    conf
}

pub fn load_resolv_conf() -> ResolvConf {
    read_capped("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

/// First `/etc/hosts` address for `name` (case-insensitive), if
/// any. `family` restricts to IPv4 (`Some(true)`) or IPv6
/// (`Some(false)`); `None` takes the first match of either.
pub fn hosts_lookup(text: &str, name: &str, family: Option<bool>) -> Option<IpAddr> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(ip) = fields.next().and_then(|v| v.parse::<IpAddr>().ok()) else {
            continue;
        };
        if family.is_some_and(|want_v4| ip.is_ipv4() != want_v4) {
            continue;
        }
        if fields.any(|alias| alias.eq_ignore_ascii_case(name)) {
            return Some(ip);
        }
    }
    None
}

pub fn load_hosts_lookup(name: &str, family: Option<bool>) -> Option<IpAddr> {
    read_capped("/etc/hosts").and_then(|text| hosts_lookup(&text, name, family))
}

/// Entropy for DNS query ids, same route as oxidation-netd:
/// `/dev/urandom` via std, time+pid mixing as the fallback.
pub fn entropy() -> u64 {
    let mut bytes = [0u8; 8];
    if let Ok(mut file) = File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            return u64::from_le_bytes(bytes);
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ u64::from(std::process::id()).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_nameservers_and_search() {
        let conf = parse_resolv_conf(
            "# rendered by oxidation-netd\nnameserver 192.168.1.1\nnameserver 1.1.1.1 # fallback\nsearch home.lan example.org\n",
        );
        assert_eq!(conf.nameservers.len(), 2);
        assert_eq!(conf.nameservers[0].to_string(), "192.168.1.1");
        assert_eq!(conf.search_domains, ["home.lan", "example.org"]);
    }

    #[test]
    fn resolv_conf_skips_garbage_and_caps() {
        let conf = parse_resolv_conf(
            "nameserver not-an-ip\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 9.9.9.9\nnameserver 4.4.4.4\noptions ndots:2\n",
        );
        assert_eq!(conf.nameservers.len(), MAX_NAMESERVERS);
        assert!(conf.search_domains.is_empty());
    }

    #[test]
    fn hosts_lookup_matches_alias_and_family() {
        let text = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n192.168.1.5 NAS nas.lan\n";
        assert_eq!(
            hosts_lookup(text, "nas", None).map(|ip| ip.to_string()),
            Some("192.168.1.5".to_string())
        );
        assert_eq!(
            hosts_lookup(text, "localhost", Some(false)).map(|ip| ip.to_string()),
            Some("::1".to_string())
        );
        assert_eq!(hosts_lookup(text, "absent", None), None);
    }
}
