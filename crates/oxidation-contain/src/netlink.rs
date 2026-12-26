//! rtnetlink codec for compose project networking: bridge, veth
//! pairs into per-service network namespaces, addresses, and the
//! default route via the gateway.
//!
//! Pure byte encoding + ACK parsing, unit-tested. Opening the
//! NETLINK_ROUTE socket and sending is oxctl's job (nix safe
//! wrappers there; zero `unsafe` in Oxidation code). Pure ships
//! no `ip` binary, so this codec is the shipped path, not a
//! fallback: the same messages configure the holder bridge on a
//! Fedora host and in the Pure guest.
//!
//! Only the request types compose needs are encoded. Anything
//! else (VLANs, bonds, neighbour tuning) stays out until a
//! measured need exists, mirroring oxidation-net's link codec.

use std::net::{Ipv4Addr, Ipv6Addr};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const NLMSG_ERROR: u16 = 2;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;

const IFF_UP: u32 = 0x1;

const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn push_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn push_attr_str(out: &mut Vec<u8>, kind: u16, value: &str) {
    let mut payload = value.as_bytes().to_vec();
    payload.push(0);
    push_attr(out, kind, &payload);
}

fn push_attr_u32(out: &mut Vec<u8>, kind: u16, value: u32) {
    push_attr(out, kind, &value.to_ne_bytes());
}

/// Nested attribute: header with placeholder length, patched once
/// the children are written. Kernel expects NLA_F_NESTED on some
/// attributes; rtnetlink linkinfo accepts the plain form (iproute2
/// sets the flag, the kernel masks it), and the proof harness
/// exercises exactly these bytes against a live kernel.
fn push_nested(out: &mut Vec<u8>, kind: u16, children: &[u8]) {
    push_attr(out, kind | 0x8000, children);
}

fn ifinfomsg(index: i32, flags: u32, change: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16);
    msg.push(0); // ifi_family AF_UNSPEC
    msg.push(0); // pad
    msg.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    msg.extend_from_slice(&index.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&change.to_ne_bytes());
    msg
}

fn nlmsg(msg_type: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = 16 + body.len();
    let mut out = Vec::with_capacity(align4(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // pid: kernel assigns
    out.extend_from_slice(body);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

const CREATE_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
const MODIFY_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;

/// Create a bridge interface and bring it up.
pub fn new_bridge(seq: u32, name: &str) -> Vec<u8> {
    let mut body = ifinfomsg(0, IFF_UP, IFF_UP);
    push_attr_str(&mut body, IFLA_IFNAME, name);
    let mut linkinfo = Vec::new();
    push_attr_str(&mut linkinfo, IFLA_INFO_KIND, "bridge");
    push_nested(&mut body, IFLA_LINKINFO, &linkinfo);
    nlmsg(RTM_NEWLINK, CREATE_FLAGS, seq, &body)
}

/// Create a veth pair: `host_name` stays in the caller's netns,
/// the peer `peer_name` is created directly inside the netns of
/// `peer_netns_pid` (the per-service holder child).
pub fn new_veth(seq: u32, host_name: &str, peer_name: &str, peer_netns_pid: u32) -> Vec<u8> {
    let mut peer = ifinfomsg(0, 0, 0);
    push_attr_str(&mut peer, IFLA_IFNAME, peer_name);
    push_attr_u32(&mut peer, IFLA_NET_NS_PID, peer_netns_pid);
    let mut data = Vec::new();
    push_nested(&mut data, VETH_INFO_PEER, &peer);
    let mut linkinfo = Vec::new();
    push_attr_str(&mut linkinfo, IFLA_INFO_KIND, "veth");
    push_nested(&mut linkinfo, IFLA_INFO_DATA, &data);
    let mut body = ifinfomsg(0, 0, 0);
    push_attr_str(&mut body, IFLA_IFNAME, host_name);
    push_nested(&mut body, IFLA_LINKINFO, &linkinfo);
    nlmsg(RTM_NEWLINK, CREATE_FLAGS, seq, &body)
}

/// Attach an interface to a bridge (master) and bring it up.
pub fn set_master_up(seq: u32, ifindex: u32, master_ifindex: u32) -> Vec<u8> {
    let mut body = ifinfomsg(ifindex as i32, IFF_UP, IFF_UP);
    push_attr_u32(&mut body, IFLA_MASTER, master_ifindex);
    nlmsg(RTM_NEWLINK, MODIFY_FLAGS, seq, &body)
}

/// Bring an interface up (loopback, eth0, bridge).
pub fn link_up(seq: u32, ifindex: u32) -> Vec<u8> {
    let body = ifinfomsg(ifindex as i32, IFF_UP, IFF_UP);
    nlmsg(RTM_NEWLINK, MODIFY_FLAGS, seq, &body)
}

/// Add an IPv4 address with prefix length to an interface.
pub fn add_addr(seq: u32, ifindex: u32, addr: Ipv4Addr, prefix_len: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    body.push(2); // AF_INET
    body.push(prefix_len);
    body.push(0); // ifa_flags
    body.push(0); // ifa_scope RT_SCOPE_UNIVERSE
    body.extend_from_slice(&ifindex.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &addr.octets());
    push_attr(&mut body, IFA_ADDRESS, &addr.octets());
    nlmsg(RTM_NEWADDR, CREATE_FLAGS, seq, &body)
}

/// Add an IPv6 address with prefix length to an interface.
/// IFA_F_NODAD: the project ULA addresses are assigned by
/// construction inside an isolated holder netns (no other
/// claimant can exist), and duplicate-address detection would
/// leave the gateway/service address tentative for ~1s after
/// `up` reports ready, racing the first DNS/publish traffic.
pub fn add_addr6(seq: u32, ifindex: u32, addr: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    const IFA_F_NODAD: u8 = 0x02;
    let mut body = Vec::with_capacity(8);
    body.push(10); // AF_INET6
    body.push(prefix_len);
    body.push(IFA_F_NODAD);
    body.push(0); // ifa_scope RT_SCOPE_UNIVERSE
    body.extend_from_slice(&ifindex.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &addr.octets());
    push_attr(&mut body, IFA_ADDRESS, &addr.octets());
    nlmsg(RTM_NEWADDR, CREATE_FLAGS, seq, &body)
}

/// Add the IPv6 default route via `gateway` on `ifindex`. The
/// bridge has no external interface, so this route only ever
/// delivers to the holder gateway; off-bridge IPv6 dies there
/// exactly like IPv4 egress (guard forward/input drop on top).
pub fn add_default_route6(seq: u32, ifindex: u32, gateway: Ipv6Addr) -> Vec<u8> {
    let mut body = Vec::with_capacity(12);
    body.push(10); // AF_INET6
    body.push(0); // dst_len: default
    body.push(0); // src_len
    body.push(0); // tos
    body.push(254); // RT_TABLE_MAIN
    body.push(4); // RTPROT_STATIC
    body.push(0); // RT_SCOPE_UNIVERSE
    body.push(1); // RTN_UNICAST
    body.extend_from_slice(&0u32.to_ne_bytes()); // flags
    push_attr(&mut body, RTA_GATEWAY, &gateway.octets());
    push_attr_u32(&mut body, RTA_OIF, ifindex);
    nlmsg(RTM_NEWROUTE, CREATE_FLAGS, seq, &body)
}

/// Add the default route via `gateway` on `ifindex`.
pub fn add_default_route(seq: u32, ifindex: u32, gateway: Ipv4Addr) -> Vec<u8> {
    let mut body = Vec::with_capacity(12);
    body.push(2); // AF_INET
    body.push(0); // dst_len: default
    body.push(0); // src_len
    body.push(0); // tos
    body.push(254); // RT_TABLE_MAIN
    body.push(4); // RTPROT_STATIC
    body.push(0); // RT_SCOPE_UNIVERSE
    body.push(1); // RTN_UNICAST
    body.extend_from_slice(&0u32.to_ne_bytes()); // flags
    push_attr(&mut body, RTA_GATEWAY, &gateway.octets());
    push_attr_u32(&mut body, RTA_OIF, ifindex);
    nlmsg(RTM_NEWROUTE, CREATE_FLAGS, seq, &body)
}

/// Parse the kernel ACK for `seq`. `Ok` on error==0, otherwise the
/// errno is named so a failed bridge/veth step says why instead
/// of a bare "netlink failed".
pub fn parse_ack(bytes: &[u8], seq: u32) -> Result<(), String> {
    let mut pos = 0usize;
    while pos + 16 <= bytes.len() {
        let len = u32::from_ne_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let msg_type = u16::from_ne_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let msg_seq = u32::from_ne_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]);
        // len > remaining, not pos + len: the sum can overflow
        // usize on a 32-bit host for a hostile near-u32::MAX len.
        if len < 16 || len > bytes.len() - pos {
            return Err("netlink: truncated message from kernel".into());
        }
        if msg_seq == seq && msg_type == NLMSG_ERROR {
            if len < 20 {
                return Err("netlink: truncated ACK from kernel".into());
            }
            let error = i32::from_ne_bytes([
                bytes[pos + 16],
                bytes[pos + 17],
                bytes[pos + 18],
                bytes[pos + 19],
            ]);
            if error == 0 {
                return Ok(());
            }
            // unsigned_abs: -error overflows for i32::MIN (a
            // hostile/corrupt kernel reply must error, not panic
            // in debug or wrap to a negative errno in release).
            let errno = error.unsigned_abs();
            return Err(format!(
                "netlink: kernel refused request: {} (errno {})",
                errno_name(errno),
                errno
            ));
        }
        pos += align4(len);
    }
    Err("netlink: no ACK for request sequence".into())
}

fn errno_name(errno: u32) -> &'static str {
    match errno {
        1 => "EPERM (operation not permitted)",
        2 => "ENOENT (no such device or namespace)",
        13 => "EACCES (permission denied)",
        17 => "EEXIST (already exists)",
        22 => "EINVAL (invalid argument)",
        95 => "EOPNOTSUPP (operation not supported; bridge/veth kernel support missing?)",
        _ => "unknown error",
    }
}

/// Query one interface by name. Needed because /sys/class/net
/// reflects the netns of the sysfs mount, not the reader: a
/// holder in its own netns sees the host's interfaces there,
/// never its bridge. Netlink answers for the caller's netns.
pub fn get_link(seq: u32, name: &str) -> Vec<u8> {
    let mut body = ifinfomsg(0, 0, 0);
    push_attr_str(&mut body, IFLA_IFNAME, name);
    nlmsg(RTM_GETLINK, NLM_F_REQUEST, seq, &body)
}

/// Extract the interface index from a GETLINK response
/// (RTM_NEWLINK message). None if absent/error.
pub fn parse_link_index(bytes: &[u8], seq: u32) -> Option<u32> {
    let mut pos = 0usize;
    while pos + 16 <= bytes.len() {
        let len = u32::from_ne_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let msg_type = u16::from_ne_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let msg_seq = u32::from_ne_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]);
        if len < 16 || len > bytes.len() - pos {
            return None;
        }
        if msg_seq == seq && msg_type == RTM_NEWLINK && len >= 32 {
            // ifinfomsg index at body offset 4.
            let index = i32::from_ne_bytes([
                bytes[pos + 20],
                bytes[pos + 21],
                bytes[pos + 22],
                bytes[pos + 23],
            ]);
            return u32::try_from(index).ok();
        }
        pos += align4(len);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn bridge_and_veth_encode_kinds_and_peer() {
        let bridge = new_bridge(7, "oxbr0");
        assert!(contains(&bridge, b"bridge\0"));
        assert!(contains(&bridge, b"oxbr0\0"));
        assert_eq!(bridge.len() % 4, 0);
        // nlmsg_len covers header+body without trailing pad.
        let len = u32::from_ne_bytes([bridge[0], bridge[1], bridge[2], bridge[3]]) as usize;
        assert!(len <= bridge.len() && len > 16);

        let veth = new_veth(8, "veth0", "eth0", 4242);
        assert!(contains(&veth, b"veth\0"));
        assert!(contains(&veth, b"veth0\0"));
        assert!(contains(&veth, b"eth0\0"));
        assert!(contains(&veth, &4242u32.to_ne_bytes()));
    }

    #[test]
    fn addr_and_route_encode_addresses() {
        let addr = add_addr(1, 3, Ipv4Addr::new(10, 99, 77, 2), 24);
        assert!(contains(&addr, &[10, 99, 77, 2]));
        let route = add_default_route(2, 3, Ipv4Addr::new(10, 99, 77, 1));
        assert!(contains(&route, &[10, 99, 77, 1]));
        let gw6: Ipv6Addr = "fd10:9977::1".parse().unwrap();
        let addr6 = add_addr6(3, 3, "fd10:9977::2".parse().unwrap(), 64);
        assert!(contains(
            &addr6,
            &"fd10:9977::2".parse::<Ipv6Addr>().unwrap().octets()
        ));
        // AF_INET6 + /64 + IFA_F_NODAD in the ifaddrmsg head.
        assert!(contains(&addr6, &[10, 64, 0x02, 0]));
        let route6 = add_default_route6(4, 3, gw6);
        assert!(contains(&route6, &gw6.octets()));
    }

    fn ack(seq: u32, error: i32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&error.to_ne_bytes());
        body.extend_from_slice(&[0u8; 16]); // original nlmsghdr
        nlmsg(NLMSG_ERROR, 0, seq, &body)
    }

    #[test]
    fn get_link_and_parse_index() {
        let query = get_link(9, "oxbr0");
        assert!(contains(&query, b"oxbr0\0"));
        let body = ifinfomsg(7, IFF_UP, 0);
        let response = nlmsg(RTM_NEWLINK, 0, 9, &body);
        assert_eq!(parse_link_index(&response, 9), Some(7));
        assert_eq!(parse_link_index(&response, 8), None);
    }

    #[test]
    fn ack_success_and_named_errors() {
        assert!(parse_ack(&ack(5, 0), 5).is_ok());
        let err = parse_ack(&ack(5, -1), 5).unwrap_err();
        assert!(err.contains("EPERM"), "{err}");
        assert!(parse_ack(&ack(5, 0), 6).is_err());
        assert!(parse_ack(&[0u8; 8], 5).is_err());
        // Regression: -error overflowed for i32::MIN.
        let err = parse_ack(&ack(5, i32::MIN), 5).unwrap_err();
        assert!(err.contains("2147483648"), "{err}");
        // A hostile near-u32::MAX length is a truncation error,
        // never an overflow/panic, in both ACK and link parsing.
        let mut hostile = ack(5, 0);
        hostile[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_ack(&hostile, 5).is_err());
        assert_eq!(parse_link_index(&hostile, 5), None);
    }
}
