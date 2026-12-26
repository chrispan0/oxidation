//! Link manager for Oxidation Pure: interface discovery and
//! rtnetlink configuration (link up, address, default route).
//!
//! Evaluated `rtnetlink`/`netlink-packet-route`: async-first
//! (tokio/netlink-proto), broad protocol coverage, several crates.
//! Pure's network daemon is a small synchronous supervisor; it needs
//! exactly three request types and ACK parsing. Those are implemented
//! here as a pure codec (unit-tested byte-for-byte) over a netlink
//! socket opened through `nix`'s safe wrappers. `nix` is already in
//! the workspace dependency tree (via portable-pty); it contains
//! `unsafe` internally, like every syscall layer — Oxidation code
//! itself stays zero-`unsafe`, and the exception is flagged in
//! docs/pure-network-ssh.md. Revisit rtnetlink if Pure grows
//! neighbour/bridge/VLAN management.
//!
//! Discovery reads /sys/class/net (no netlink dump needed for the
//! boot path): name, MAC, operstate, carrier, MTU, and whether the
//! interface is wireless (phy80211 present) so the daemon can report
//! the Wi-Fi gap honestly instead of pretending DHCP will work.

use std::net::Ipv4Addr;
use std::path::Path;

use crate::dhcp::Lease;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub mac: [u8; 6],
    pub operstate: String,
    pub carrier: bool,
    pub mtu: u32,
    pub wireless: bool,
    pub loopback: bool,
}

impl Interface {
    pub fn is_up(&self) -> bool {
        self.operstate == "up"
    }

    /// Candidate for DHCP: real, wired, has carrier (or unknown
    /// carrier on virtio, where operstate may lag).
    pub fn dhcp_candidate(&self) -> bool {
        !self.loopback && !self.wireless && self.mac != [0; 6]
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
}

pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (slot, part) in mac.iter_mut().zip(parts) {
        // Exactly two hex digits: from_str_radix alone would also
        // accept a leading '+' or a single digit, neither of which
        // sysfs emits.
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

pub fn discover_interfaces(sysfs_net: &Path) -> Vec<Interface> {
    let mut interfaces = Vec::new();
    let Ok(entries) = std::fs::read_dir(sysfs_net) else {
        return interfaces;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let dir = entry.path();
        let Some(mac) = read_trimmed(&dir.join("address")).and_then(|text| parse_mac(&text)) else {
            continue;
        };
        interfaces.push(Interface {
            index: read_trimmed(&dir.join("ifindex"))
                .and_then(|text| text.parse().ok())
                .unwrap_or(0),
            operstate: read_trimmed(&dir.join("operstate")).unwrap_or_else(|| "unknown".into()),
            carrier: read_trimmed(&dir.join("carrier")).is_some_and(|text| text == "1"),
            mtu: read_trimmed(&dir.join("mtu"))
                .and_then(|text| text.parse().ok())
                .unwrap_or(1500),
            wireless: dir.join("phy80211").exists() || dir.join("wireless").exists(),
            loopback: name == "lo",
            name,
            mac,
        });
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces
}

// ---- rtnetlink codec (linux/rtnetlink.h, linux/netlink.h) ----

pub const NLMSG_ERROR: u16 = 2;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_DELROUTE: u16 = 25;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;

const IFF_UP: u32 = 0x1;
const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_LABEL: u16 = 3;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;

const AF_INET: u8 = 2;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTPROT_DHCP: u8 = 16;
const RT_TABLE_MAIN: u8 = 254;
const RTN_UNICAST: u8 = 1;
const IFA_F_PERMANENT: u8 = 0x80;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Append one rtnetlink attribute. Fallible: the attribute
/// length field is u16, so a payload that does not fit (an
/// unbounded interface label) is refused instead of
/// truncating the length, which would make the kernel parse
/// the payload tail as attributes.
fn push_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), String> {
    let len = value
        .len()
        .checked_add(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| {
            format!(
                "netlink: attribute kind {kind} payload {} bytes exceeds u16 length field",
                value.len()
            )
        })?;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    Ok(())
}

fn nlmsg(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let total = 16 + body.len();
    let mut out = Vec::with_capacity(align4(total));
    out.extend_from_slice(&(total as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // pid: kernel assigns
    out.extend_from_slice(body);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// RTM_NEWLINK: set IFF_UP (change mask limits the write to flags).
pub fn encode_link_up(index: u32, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.push(0); // ifi_family AF_UNSPEC
    body.push(0); // pad
    body.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    body.extend_from_slice(&(index as i32).to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    body.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

/// RTM_NEWADDR: add/replace address/prefix on an interface.
/// Refuses a label too long for the u16 attribute length field.
pub fn encode_add_address(
    index: u32,
    address: Ipv4Addr,
    prefix_len: u8,
    broadcast: Option<Ipv4Addr>,
    label: Option<&str>,
    seq: u32,
) -> Result<Vec<u8>, String> {
    let mut body = vec![AF_INET, prefix_len, IFA_F_PERMANENT, RT_SCOPE_UNIVERSE];
    body.extend_from_slice(&index.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &address.octets())?;
    push_attr(&mut body, IFA_ADDRESS, &address.octets())?;
    if let Some(broadcast) = broadcast {
        push_attr(&mut body, IFA_BROADCAST, &broadcast.octets())?;
    }
    if let Some(label) = label {
        let mut value = label.as_bytes().to_vec();
        value.push(0);
        push_attr(&mut body, IFA_LABEL, &value)?;
    }
    Ok(nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        &body,
    ))
}

/// RTM_NEWROUTE: default route via gateway (or connected route when
/// `destination` is a prefix and gateway is None).
pub fn encode_add_route(
    index: u32,
    destination: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    seq: u32,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    body.push(AF_INET); // rtm_family
    body.push(prefix_len); // rtm_dst_len
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_DHCP);
    body.push(if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    });
    body.push(RTN_UNICAST);
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    if prefix_len > 0 {
        push_attr(&mut body, RTA_DST, &destination.octets())?;
    }
    if let Some(gateway) = gateway {
        push_attr(&mut body, RTA_GATEWAY, &gateway.octets())?;
    }
    push_attr(&mut body, RTA_OIF, &index.to_ne_bytes())?;
    let _ = IFLA_IFNAME; // (name attrs are for dumps; index is authoritative)
    Ok(nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        &body,
    ))
}

/// RTM_DELADDR: remove an address (lease expired or changed).
pub fn encode_remove_address(
    index: u32,
    address: Ipv4Addr,
    prefix_len: u8,
    seq: u32,
) -> Result<Vec<u8>, String> {
    let mut body = vec![AF_INET, prefix_len, 0, RT_SCOPE_UNIVERSE];
    body.extend_from_slice(&index.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &address.octets())?;
    push_attr(&mut body, IFA_ADDRESS, &address.octets())?;
    Ok(nlmsg(RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, seq, &body))
}

/// RTM_DELROUTE: remove the DHCP default route via `gateway`.
pub fn encode_remove_default_route(
    index: u32,
    gateway: Ipv4Addr,
    seq: u32,
) -> Result<Vec<u8>, String> {
    let mut body = vec![
        AF_INET,
        0, // dst_len: default
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_DHCP,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut body, RTA_GATEWAY, &gateway.octets())?;
    push_attr(&mut body, RTA_OIF, &index.to_ne_bytes())?;
    Ok(nlmsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq, &body))
}

/// Parse a netlink ACK: Ok(()) on success (error field 0),
/// Err(errno) on NLMSG_ERROR with a negative errno.
pub fn parse_ack(bytes: &[u8], expected_seq: u32) -> Result<(), String> {
    if bytes.len() < 16 {
        return Err("short netlink reply".into());
    }
    let len = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let kind = u16::from_ne_bytes([bytes[4], bytes[5]]);
    let seq = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    // An NLMSG_ERROR ack carries a 4-byte error field after the
    // 16-byte header; a shorter message must be refused here, not
    // read past its end below.
    if len < 20 || len > bytes.len() {
        return Err("bad netlink length".into());
    }
    if seq != expected_seq {
        return Err(format!(
            "netlink seq mismatch: got {seq}, want {expected_seq}"
        ));
    }
    if kind != NLMSG_ERROR {
        return Err(format!("unexpected netlink type {kind}, want ACK"));
    }
    let error = i32::from_ne_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    if error == 0 {
        Ok(())
    } else {
        // unsigned_abs: -error overflows for i32::MIN.
        Err(format!("netlink error {}", error.unsigned_abs()))
    }
}

/// One ordered configuration step. The plan is data so it can be
/// printed (dry-run), tested, and replayed after a lease renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    LinkUp {
        index: u32,
        name: String,
    },
    AddAddress {
        index: u32,
        name: String,
        address: Ipv4Addr,
        prefix_len: u8,
        broadcast: Option<Ipv4Addr>,
    },
    AddDefaultRoute {
        index: u32,
        name: String,
        gateway: Ipv4Addr,
    },
    RemoveAddress {
        index: u32,
        name: String,
        address: Ipv4Addr,
        prefix_len: u8,
    },
    RemoveDefaultRoute {
        index: u32,
        name: String,
        gateway: Ipv4Addr,
    },
}

impl Step {
    pub fn describe(&self) -> String {
        match self {
            Self::LinkUp { name, .. } => format!("link set {name} up"),
            Self::AddAddress {
                name,
                address,
                prefix_len,
                ..
            } => format!("addr add {address}/{prefix_len} dev {name}"),
            Self::AddDefaultRoute { name, gateway, .. } => {
                format!("route add default via {gateway} dev {name}")
            }
            Self::RemoveAddress {
                name,
                address,
                prefix_len,
                ..
            } => format!("addr del {address}/{prefix_len} dev {name}"),
            Self::RemoveDefaultRoute { name, gateway, .. } => {
                format!("route del default via {gateway} dev {name}")
            }
        }
    }

    fn encode(&self, seq: u32) -> Result<Vec<u8>, String> {
        match self {
            Self::LinkUp { index, .. } => Ok(encode_link_up(*index, seq)),
            Self::AddAddress {
                index,
                name,
                address,
                prefix_len,
                broadcast,
            } => encode_add_address(*index, *address, *prefix_len, *broadcast, Some(name), seq),
            Self::AddDefaultRoute { index, gateway, .. } => {
                encode_add_route(*index, Ipv4Addr::UNSPECIFIED, 0, Some(*gateway), seq)
            }
            Self::RemoveAddress {
                index,
                address,
                prefix_len,
                ..
            } => encode_remove_address(*index, *address, *prefix_len, seq),
            Self::RemoveDefaultRoute { index, gateway, .. } => {
                encode_remove_default_route(*index, *gateway, seq)
            }
        }
    }
}

pub fn plan_from_lease(interface: &Interface, lease: &Lease) -> Vec<Step> {
    let mut steps = vec![
        Step::LinkUp {
            index: interface.index,
            name: interface.name.clone(),
        },
        Step::AddAddress {
            index: interface.index,
            name: interface.name.clone(),
            address: lease.address,
            prefix_len: lease.prefix_len,
            broadcast: lease.broadcast,
        },
    ];
    if let Some(gateway) = lease.routers.first() {
        steps.push(Step::AddDefaultRoute {
            index: interface.index,
            name: interface.name.clone(),
            gateway: *gateway,
        });
    }
    steps
}

/// Plan to tear a lease down (expiry, NAK, shutdown): route first,
/// then address, so no packet leaves via a gateway we no longer own.
pub fn plan_remove_lease(interface: &Interface, lease: &Lease) -> Vec<Step> {
    let mut steps = Vec::new();
    if let Some(gateway) = lease.routers.first() {
        steps.push(Step::RemoveDefaultRoute {
            index: interface.index,
            name: interface.name.clone(),
            gateway: *gateway,
        });
    }
    steps.push(Step::RemoveAddress {
        index: interface.index,
        name: interface.name.clone(),
        address: lease.address,
        prefix_len: lease.prefix_len,
    });
    steps
}

/// Plan for a renewed/rebound/re-acquired lease replacing `old`:
/// remove only what changed, then apply the new lease. A renewal
/// that returns the same address/route is a no-op re-apply (the
/// add encodings use CREATE|REPLACE, so replaying them is safe).
pub fn plan_transition(interface: &Interface, old: Option<&Lease>, new: &Lease) -> Vec<Step> {
    let mut steps = Vec::new();
    if let Some(old) = old {
        if old.routers.first() != new.routers.first() {
            if let Some(gateway) = old.routers.first() {
                steps.push(Step::RemoveDefaultRoute {
                    index: interface.index,
                    name: interface.name.clone(),
                    gateway: *gateway,
                });
            }
        }
        if old.address != new.address || old.prefix_len != new.prefix_len {
            steps.push(Step::RemoveAddress {
                index: interface.index,
                name: interface.name.clone(),
                address: old.address,
                prefix_len: old.prefix_len,
            });
        }
    }
    steps.extend(plan_from_lease(interface, new));
    steps
}

/// Executes steps over a real rtnetlink socket. Needs CAP_NET_ADMIN
/// (root in Pure's init context; a user+net namespace in tests).
pub struct NetlinkExecutor {
    fd: std::os::fd::OwnedFd,
    seq: u32,
}

impl NetlinkExecutor {
    pub fn new() -> Result<Self, String> {
        use nix::sys::socket::{socket, AddressFamily, SockFlag, SockProtocol, SockType};
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::empty(),
            Some(SockProtocol::NetlinkRoute),
        )
        .map_err(|error| format!("netlink socket: {error}"))?;
        Ok(Self { fd, seq: 0 })
    }

    pub fn apply(&mut self, step: &Step) -> Result<(), String> {
        use nix::sys::socket::{recv, send, MsgFlags};
        use std::os::fd::AsRawFd;
        self.seq += 1;
        let seq = self.seq;
        let message = step
            .encode(seq)
            .map_err(|error| format!("{}: {error}", step.describe()))?;
        send(self.fd.as_raw_fd(), &message, MsgFlags::empty())
            .map_err(|error| format!("{}: send: {error}", step.describe()))?;
        let mut buffer = [0u8; 4096];
        let len = recv(self.fd.as_raw_fd(), &mut buffer, MsgFlags::empty())
            .map_err(|error| format!("{}: recv: {error}", step.describe()))?;
        parse_ack(&buffer[..len], seq).map_err(|error| format!("{}: {error}", step.describe()))
    }

    pub fn apply_plan(&mut self, steps: &[Step]) -> Result<(), String> {
        for step in steps {
            self.apply(step)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_and_discovery_parsing() {
        assert_eq!(
            parse_mac("52:54:00:12:34:56"),
            Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
        );
        assert_eq!(parse_mac("not-a-mac"), None);
        // Live sysfs on the test host: lo must always be there.
        let interfaces = discover_interfaces(Path::new("/sys/class/net"));
        assert!(interfaces.iter().any(|iface| iface.name == "lo"));
    }

    #[test]
    fn netlink_encodings_are_well_formed() {
        let up = encode_link_up(2, 7);
        assert_eq!(up.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes([up[4], up[5]]), RTM_NEWLINK);
        assert_eq!(u32::from_ne_bytes([up[8], up[9], up[10], up[11]]), 7);

        let addr = encode_add_address(
            2,
            Ipv4Addr::new(192, 168, 7, 42),
            24,
            Some(Ipv4Addr::new(192, 168, 7, 255)),
            Some("eth0"),
            8,
        )
        .unwrap();
        assert_eq!(addr.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes([addr[4], addr[5]]), RTM_NEWADDR);
        // ifaddrmsg: family, prefixlen
        assert_eq!(addr[16], AF_INET);
        assert_eq!(addr[17], 24);

        let route = encode_add_route(
            2,
            Ipv4Addr::UNSPECIFIED,
            0,
            Some(Ipv4Addr::new(192, 168, 7, 1)),
            9,
        )
        .unwrap();
        assert_eq!(u16::from_ne_bytes([route[4], route[5]]), RTM_NEWROUTE);
        assert_eq!(route[17], 0, "default route dst_len");
    }

    #[test]
    fn ack_parsing() {
        let mut ack = vec![0u8; 36];
        ack[0..4].copy_from_slice(&36u32.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack[8..12].copy_from_slice(&7u32.to_ne_bytes());
        // error = 0 -> success
        assert!(parse_ack(&ack, 7).is_ok());
        assert!(parse_ack(&ack, 8).is_err());
        ack[16..20].copy_from_slice(&(-1i32).to_ne_bytes()); // -EPERM
        let error = parse_ack(&ack, 7).unwrap_err();
        assert!(error.contains("netlink error 1"), "{error}");
        assert!(parse_ack(&[0u8; 4], 7).is_err());
        // Regression: a 16-19 byte NLMSG_ERROR with a self-consistent
        // length used to read the error field past the end (panic).
        for short_len in [16usize, 17, 19] {
            let mut short = vec![0u8; short_len];
            short[0..4].copy_from_slice(&(short_len as u32).to_ne_bytes());
            short[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
            short[8..12].copy_from_slice(&7u32.to_ne_bytes());
            assert!(parse_ack(&short, 7).is_err(), "len {short_len}");
        }
        // i32::MIN error must format, not overflow on negation.
        ack[16..20].copy_from_slice(&i32::MIN.to_ne_bytes());
        let error = parse_ack(&ack, 7).unwrap_err();
        assert!(error.contains("2147483648"), "{error}");
        // MACs are exactly two hex digits per octet.
        assert_eq!(parse_mac("5:54:00:12:34:56"), None);
        assert_eq!(parse_mac("+5:54:00:12:34:56"), None);
    }

    #[test]
    fn plan_from_lease_orders_steps() {
        let interface = Interface {
            name: "eth0".into(),
            index: 2,
            mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
            operstate: "down".into(),
            carrier: true,
            mtu: 1500,
            wireless: false,
            loopback: false,
        };
        let lease = Lease {
            address: Ipv4Addr::new(192, 168, 7, 42),
            prefix_len: 24,
            routers: vec![Ipv4Addr::new(192, 168, 7, 1)],
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
            ntp_servers: Vec::new(),
            domain: None,
            broadcast: None,
            server: Ipv4Addr::new(192, 168, 7, 1),
            lease_secs: 3600,
            t1_secs: 1800,
            t2_secs: 3150,
            acquired_unix: 0,
        };
        let plan = plan_from_lease(&interface, &lease);
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].describe(), "link set eth0 up");
        assert_eq!(plan[1].describe(), "addr add 192.168.7.42/24 dev eth0");
        assert_eq!(
            plan[2].describe(),
            "route add default via 192.168.7.1 dev eth0"
        );
        assert!(interface.dhcp_candidate());
    }
    fn fnv1a(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash
    }

    #[test]
    fn oversized_label_is_refused_not_truncated() {
        // 65530-byte label + NUL is the exact u16 attr
        // boundary; longer must refuse, including through a
        // lease Step carrying an unbounded interface name.
        let boundary = "a".repeat(65_530);
        assert!(encode_add_address(
            2,
            Ipv4Addr::new(192, 168, 7, 42),
            24,
            None,
            Some(&boundary),
            8,
        )
        .is_ok());
        let oversized = "a".repeat(65_531);
        assert!(encode_add_address(
            2,
            Ipv4Addr::new(192, 168, 7, 42),
            24,
            None,
            Some(&oversized),
            8,
        )
        .is_err());
        let step = Step::AddAddress {
            index: 2,
            name: oversized,
            address: Ipv4Addr::new(192, 168, 7, 42),
            prefix_len: 24,
            broadcast: None,
        };
        assert!(step.encode(8).is_err());
    }

    #[test]
    fn valid_encodings_are_byte_identical() {
        // Golden FNV-1a hashes captured from the pre-fallible
        // encoders at the base commit.
        let addr = encode_add_address(
            2,
            Ipv4Addr::new(192, 168, 7, 42),
            24,
            Some(Ipv4Addr::new(192, 168, 7, 255)),
            Some("eth0"),
            8,
        )
        .unwrap();
        assert_eq!((addr.len(), fnv1a(&addr)), (60, 0xb3aa_0db3_86fd_fd5d));
        let route = encode_add_route(
            2,
            Ipv4Addr::UNSPECIFIED,
            0,
            Some(Ipv4Addr::new(192, 168, 7, 1)),
            9,
        )
        .unwrap();
        assert_eq!((route.len(), fnv1a(&route)), (44, 0x2aa8_8eb2_a70d_b8d6));
        let remove = encode_remove_address(2, Ipv4Addr::new(192, 168, 7, 42), 24, 10).unwrap();
        assert_eq!((remove.len(), fnv1a(&remove)), (40, 0x8ed0_098e_f289_fbac));
    }
}
