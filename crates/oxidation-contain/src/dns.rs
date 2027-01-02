//! Service-name DNS for `oxctl compose` projects.
//!
//! One tiny authoritative-only resolver zone per project: service
//! names answer with their project-subnet address, everything else
//! is NXDOMAIN. There is no upstream forwarding and recursion is
//! never offered (RA=0), so a container cannot use the gateway
//! resolver to reach the host LAN, the internet, or rebind a public
//! name onto a private address: the only answers that exist are
//! the project's own service addresses. That is the guard; the
//! bridge has no egress interface at all (see docs/pure-containers.md).
//!
//! Pure packet logic, zero dependencies, unit-tested including
//! malformed packets. The UDP/TCP socket loop lives in oxctl.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The zone one project resolver serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsZone {
    pub project: String,
    pub gateway: Ipv4Addr,
    /// Dual-stack gateway on the project ULA /64.
    pub gateway6: Ipv6Addr,
    /// (service name, IPv4, IPv6) in declaration order.
    pub services: Vec<(String, Ipv4Addr, Ipv6Addr)>,
}

impl DnsZone {
    /// Search domain written into resolv.conf.
    pub fn search_domain(&self) -> String {
        format!("{}.internal", self.project)
    }

    fn known(&self, qname: &str) -> bool {
        self.lookup(qname).is_some() || self.lookup6(qname).is_some()
    }

    fn lookup(&self, qname: &str) -> Option<Ipv4Addr> {
        let name = qname.trim_end_matches('.').to_ascii_lowercase();
        for (service, ip, _ip6) in &self.services {
            let service = service.to_ascii_lowercase();
            if name == service
                || name == format!("{service}.{}", self.project)
                || name == format!("{service}.{}", self.search_domain())
            {
                return Some(*ip);
            }
        }
        if name == "host.containers.internal" || name == "gateway" {
            return Some(self.gateway);
        }
        None
    }

    fn lookup6(&self, qname: &str) -> Option<Ipv6Addr> {
        let name = qname.trim_end_matches('.').to_ascii_lowercase();
        for (service, _ip, ip6) in &self.services {
            let service = service.to_ascii_lowercase();
            if name == service
                || name == format!("{service}.{}", self.project)
                || name == format!("{service}.{}", self.search_domain())
            {
                return Some(*ip6);
            }
        }
        if name == "host.containers.internal" || name == "gateway" {
            return Some(self.gateway6);
        }
        None
    }
}

/// `/etc/hosts` content for one service: localhost, the gateway,
/// and every service by name. Belt to the resolver's braces for
/// images whose libc reads hosts before DNS.
pub fn render_hosts(zone: &DnsZone) -> String {
    let mut out = String::from("127.0.0.1 localhost\n::1 localhost ip6-localhost\n");
    out.push_str(&format!(
        "{} host.containers.internal gateway\n",
        zone.gateway
    ));
    out.push_str(&format!(
        "{} host.containers.internal gateway\n",
        zone.gateway6
    ));
    for (service, ip, ip6) in &zone.services {
        out.push_str(&format!(
            "{ip} {service} {service}.{}\n",
            zone.search_domain()
        ));
        out.push_str(&format!(
            "{ip6} {service} {service}.{}\n",
            zone.search_domain()
        ));
    }
    out
}

/// `/etc/resolv.conf` content: gateway resolver only, project
/// search domain, short timeout so a dead resolver fails fast
/// instead of hanging service startup.
pub fn render_resolv_conf(zone: &DnsZone) -> String {
    format!(
        "nameserver {}\nnameserver {}\nsearch {}\noptions ndots:1 timeout:2 attempts:2\n",
        zone.gateway,
        zone.gateway6,
        zone.search_domain()
    )
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const TTL: u32 = 10;
const MAX_PACKET: usize = 1232;

/// Answer one DNS query packet, or `None` to drop it silently
/// (malformed, truncated, a response, or oversized). Dropping
/// rather than erroring on garbage keeps the resolver from being
/// a reflection amplifier for junk traffic on the bridge.
pub fn answer_query(zone: &DnsZone, packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet.len() > MAX_PACKET {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return None; // QR set: this is a response, not a query.
    }
    let opcode = (flags >> 11) & 0x0f;
    let rd = flags & 0x0100;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);

    // Header template: QR=1, AA=1, RA=0 (never recursive), RD copied.
    let mut response = Vec::with_capacity(64);
    response.extend_from_slice(&id.to_be_bytes());
    let mut rcode: u16 = 0;
    if opcode != 0 {
        rcode = 4; // NOTIMP
    } else if qdcount != 1 {
        rcode = 1; // FORMERR
    }
    let question = if rcode == 0 {
        parse_question(packet)
    } else {
        None
    };
    if rcode == 0 && question.is_none() {
        return None; // Unparseable question: drop, do not amplify.
    }

    let (qname, qtype, qclass, question_end) = match &question {
        Some(q) => (q.0.clone(), q.1, q.2, q.3),
        None => (String::new(), 0, 0, 12),
    };
    let answer_ip = if rcode == 0 && qclass == CLASS_IN {
        zone.lookup(&qname)
    } else {
        None
    };
    let answer_ip6 = if rcode == 0 && qclass == CLASS_IN {
        zone.lookup6(&qname)
    } else {
        None
    };
    if rcode == 0 && (qclass != CLASS_IN || !zone.known(&qname)) {
        // Unknown name (or non-IN class): NXDOMAIN. A known name
        // with an unsupported qtype is NODATA (NOERROR, no
        // answers), so e.g. MX lookups for a service do not look
        // like a missing service to dual-stack clients.
        rcode = 3; // NXDOMAIN
    }
    let answers: u16 = if rcode == 0
        && ((qtype == TYPE_A && answer_ip.is_some())
            || (qtype == TYPE_AAAA && answer_ip6.is_some()))
    {
        1
    } else {
        0
    };

    let resp_flags: u16 = 0x8000 | 0x0400 | rd | rcode;
    response.extend_from_slice(&resp_flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&answers.to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if question.is_some() {
        response.extend_from_slice(&packet[12..question_end]);
    } else {
        // FORMERR/NOTIMP without a usable question: echo nothing.
        response[4] = 0;
        response[5] = 0;
    }
    if answers == 1 {
        response.extend_from_slice(&[0xc0, 0x0c]); // name = pointer to question
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&TTL.to_be_bytes());
        if qtype == TYPE_AAAA {
            let ip = answer_ip6.expect("AAAA answer implies an IPv6 address");
            response.extend_from_slice(&16u16.to_be_bytes());
            response.extend_from_slice(&ip.octets());
        } else {
            let ip = answer_ip.expect("A answer implies an IPv4 address");
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&ip.octets());
        }
    }
    Some(response)
}

/// Parse the single question at offset 12. Returns
/// (qname, qtype, qclass, end_offset). Compression pointers in a
/// question are refused: they are never legitimate there and
/// following them is where parser bugs live.
fn parse_question(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = 12usize;
    // Wire form (label lengths + labels + root zero) is capped at
    // 255 bytes; a longer name is protocol-invalid and echoing it
    // in an NXDOMAIN reply would hand back an oversized packet.
    let mut wire_len = 1usize; // root zero
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        wire_len += 1 + len;
        if len > 63 || wire_len > 255 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        labels.push(label.to_string());
        pos += len;
        if labels.len() > 16 {
            return None;
        }
    }
    if labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(pos + 2)?, *packet.get(pos + 3)?]);
    Some((labels.join("."), qtype, qclass, pos + 4))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> DnsZone {
        DnsZone {
            project: "demo".into(),
            gateway: Ipv4Addr::new(10, 99, 77, 1),
            gateway6: "fd10:9977::1".parse().unwrap(),
            services: vec![
                (
                    "web".into(),
                    Ipv4Addr::new(10, 99, 77, 2),
                    "fd10:9977::2".parse().unwrap(),
                ),
                (
                    "cache".into(),
                    Ipv4Addr::new(10, 99, 77, 3),
                    "fd10:9977::3".parse().unwrap(),
                ),
            ],
        }
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet
    }

    #[test]
    fn service_names_answer_with_project_addresses() {
        for name in ["cache", "cache.demo", "cache.demo.internal", "CACHE"] {
            let response = answer_query(&zone(), &query(name, TYPE_A)).unwrap();
            assert_eq!(&response[0..2], &[0x12, 0x34], "{name}");
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1, "{name}");
            assert_eq!(&response[response.len() - 4..], &[10, 99, 77, 3], "{name}");
            // RA must stay clear: this resolver never recurses.
            assert_eq!(response[3] & 0x80, 0, "{name}");
        }
    }

    #[test]
    fn unknown_and_external_names_are_nxdomain_never_forwarded() {
        for name in [
            "example.com",
            "host.lan",
            "web.evil.internal",
            "metadata.google.internal",
        ] {
            let response = answer_query(&zone(), &query(name, TYPE_A)).unwrap();
            assert_eq!(response[3] & 0x0f, 3, "{name} must be NXDOMAIN");
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0, "{name}");
        }
    }

    #[test]
    fn aaaa_for_known_service_answers_ula() {
        let response = answer_query(&zone(), &query("web", TYPE_AAAA)).unwrap();
        assert_eq!(response[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        let expected: Ipv6Addr = "fd10:9977::2".parse().unwrap();
        assert_eq!(&response[response.len() - 16..], &expected.octets());
        // Gateway AAAA, and external AAAA stays NXDOMAIN.
        let gw = answer_query(&zone(), &query("gateway", TYPE_AAAA)).unwrap();
        let gw_expected: Ipv6Addr = "fd10:9977::1".parse().unwrap();
        assert_eq!(&gw[gw.len() - 16..], &gw_expected.octets());
        let ext = answer_query(&zone(), &query("example.com", TYPE_AAAA)).unwrap();
        assert_eq!(ext[3] & 0x0f, 3);
        // Known name, unsupported qtype: NODATA, not NXDOMAIN.
        let mx = answer_query(&zone(), &query("web", 15)).unwrap();
        assert_eq!(mx[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([mx[6], mx[7]]), 0);
    }

    #[test]
    fn malformed_packets_are_dropped() {
        assert!(answer_query(&zone(), &[]).is_none());
        assert!(answer_query(&zone(), &[0u8; 11]).is_none());
        // QR set (a response).
        let mut response = query("web", TYPE_A);
        response[2] |= 0x80;
        assert!(answer_query(&zone(), &response).is_none());
        // Compression pointer in the question.
        let mut pointer = query("web", TYPE_A);
        pointer[12] = 0xc0;
        pointer[13] = 0x0c;
        assert!(answer_query(&zone(), &pointer).is_none());
        // Truncated label.
        let mut truncated = query("web", TYPE_A);
        truncated.truncate(15);
        assert!(answer_query(&zone(), &truncated).is_none());
        // Oversized.
        assert!(answer_query(&zone(), &vec![0u8; MAX_PACKET + 1]).is_none());
    }

    #[test]
    fn qname_wire_length_capped_at_255() {
        // Wire form is label lengths + labels + root zero, capped
        // at 255 bytes: 63+63+63+61 labels encode to exactly 255
        // and parse (unknown name, so NXDOMAIN); one byte more is
        // protocol-invalid and must be dropped, not echoed back in
        // an oversized NXDOMAIN reply.
        let at_cap = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let response = answer_query(&zone(), &query(&at_cap, TYPE_A)).unwrap();
        assert_eq!(response[3] & 0x0f, 3, "at-cap name is NXDOMAIN");
        let over_cap = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        assert!(answer_query(&zone(), &query(&over_cap, TYPE_A)).is_none());
    }

    #[test]
    fn hosts_and_resolv_render_project_only() {
        let hosts = render_hosts(&zone());
        assert!(hosts.contains("10.99.77.3 cache cache.demo.internal"));
        assert!(hosts.contains("fd10:9977::3 cache cache.demo.internal"));
        assert!(hosts.contains("10.99.77.1 host.containers.internal"));
        assert!(hosts.contains("fd10:9977::1 host.containers.internal"));
        let resolv = render_resolv_conf(&zone());
        assert!(resolv.contains("nameserver 10.99.77.1"));
        assert!(resolv.contains("nameserver fd10:9977::1"));
        assert!(resolv.contains("search demo.internal"));
    }
}
