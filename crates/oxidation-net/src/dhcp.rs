//! DHCPv4 client (RFC 2131/2132) for Oxidation Pure.
//!
//! Written in-house instead of taking a DHCP crate: the evaluated
//! options (`dhcproto`, `dhcp4r`) are codec libraries, not clients —
//! the state machine, timers, lease handling and validation that
//! decide reliability would still be ours, while the dependency would
//! add supply-chain surface to the most privileged network daemon.
//! This module is the whole client: packet codec, DISCOVER/OFFER/
//! REQUEST/ACK/NAK state machine, T1/T2 renewal timing, exponential
//! backoff with jitter, and strict server-response validation
//! (xid, chaddr, magic cookie, message type, option bounds).
//!
//! Transport is a trait so the state machine is testable without
//! sockets and so Pure's init can hand it a raw packet socket later.
//! The shipped transport (`UdpTransport`) binds UDP/68 and broadcasts
//! to 255.255.255.255:67; on an unconfigured interface that needs
//! SO_BINDTODEVICE + broadcast, which safe std cannot set — the
//! socket-option gap is a documented production gate
//! (docs/pure-network-ssh.md), with the same safe-fd workaround class
//! the SSH daemon already uses for socket activation. Unicast mode
//! (renewal, and the proof harness) works today with plain std UDP.
//!
//! Applying a lease (address/route/resolv.conf) is the link
//! manager's job; this module returns a validated `Lease` and never
//! touches the system itself. The renewal supervisor loop lives in
//! the `oxidation-netd dhcp --supervise` CLI on top of
//! [`renewal_action`]: wait to T1, unicast renew, retry to T2,
//! broadcast rebind, retry to expiry, then drop and re-acquire.
//! A NAK at any point voids the lease immediately (RFC 2131 §3.2).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BOOTP_LEN: usize = 236;
pub const MAX_PACKET_BYTES: usize = 1500;

pub mod opt {
    pub const SUBNET_MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS: u8 = 6;
    pub const HOSTNAME: u8 = 12;
    pub const DOMAIN: u8 = 15;
    pub const BROADCAST: u8 = 28;
    pub const NTP: u8 = 42;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAM_REQUEST_LIST: u8 = 55;
    pub const T1: u8 = 58;
    pub const T2: u8 = 59;
    pub const VENDOR_CLASS: u8 = 60;
    pub const CLIENT_ID: u8 = 61;
    pub const END: u8 = 255;
    pub const PAD: u8 = 0;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl MessageType {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub op: u8,
    pub xid: u32,
    pub secs: u16,
    pub broadcast: bool,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub options: BTreeMap<u8, Vec<u8>>,
}

impl Packet {
    pub fn message_type(&self) -> Option<MessageType> {
        // Exact lengths only (RFC 2132): a 2-byte message type or a
        // 5-byte subnet mask is malformed, not a value with trailing
        // junk another parser might read differently.
        let value = self.options.get(&opt::MESSAGE_TYPE)?;
        let byte: [u8; 1] = value.as_slice().try_into().ok()?;
        MessageType::from_byte(byte[0])
    }

    pub fn option_ipv4(&self, code: u8) -> Option<Ipv4Addr> {
        let value = self.options.get(&code)?;
        let bytes: [u8; 4] = value.as_slice().try_into().ok()?;
        Some(Ipv4Addr::from(bytes))
    }

    pub fn option_ipv4_list(&self, code: u8) -> Vec<Ipv4Addr> {
        let Some(value) = self.options.get(&code) else {
            return Vec::new();
        };
        if value.is_empty() || !value.len().is_multiple_of(4) {
            return Vec::new();
        }
        value
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| Ipv4Addr::from(*chunk))
            .collect()
    }

    pub fn option_u32(&self, code: u8) -> Option<u32> {
        let value = self.options.get(&code)?;
        let bytes: [u8; 4] = value.as_slice().try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    pub fn option_string(&self, code: u8) -> Option<String> {
        let value = self.options.get(&code)?;
        let text = String::from_utf8(value.clone()).ok()?;
        let text = text.trim_end_matches('\0').trim().to_string();
        // Hostname/domain go into config files; refuse anything that
        // could break out of a resolv.conf line.
        if text.is_empty()
            || text.len() > 253
            || !text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        {
            return None;
        }
        Some(text)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; BOOTP_LEN];
        out[0] = self.op;
        out[1] = 1; // htype: Ethernet
        out[2] = 6; // hlen
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out[8..10].copy_from_slice(&self.secs.to_be_bytes());
        if self.broadcast {
            out[10] = 0x80;
        }
        out[12..16].copy_from_slice(&self.ciaddr.octets());
        out[16..20].copy_from_slice(&self.yiaddr.octets());
        out[20..24].copy_from_slice(&self.siaddr.octets());
        out[24..28].copy_from_slice(&self.giaddr.octets());
        out[28..34].copy_from_slice(&self.chaddr);
        out.extend_from_slice(&MAGIC_COOKIE);
        for (code, value) in &self.options {
            out.push(*code);
            out.push(value.len().min(255) as u8);
            out.extend_from_slice(&value[..value.len().min(255)]);
        }
        out.push(opt::END);
        // Pad to the BOOTP minimum so strict relays accept it.
        while out.len() < 300 {
            out.push(opt::PAD);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < BOOTP_LEN + 4 || bytes.len() > MAX_PACKET_BYTES {
            return Err(format!("packet length {} out of range", bytes.len()));
        }
        if bytes[236..240] != MAGIC_COOKIE {
            return Err("bad magic cookie".into());
        }
        let hlen = bytes[2];
        if bytes[1] != 1 || hlen != 6 {
            return Err("only Ethernet chaddr supported".into());
        }
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&bytes[28..34]);
        let mut options = BTreeMap::new();
        let mut pos = BOOTP_LEN + 4;
        while pos < bytes.len() {
            let code = bytes[pos];
            pos += 1;
            match code {
                opt::PAD => continue,
                opt::END => break,
                _ => {
                    let Some(&len) = bytes.get(pos) else {
                        return Err("truncated option".into());
                    };
                    pos += 1;
                    let len = len as usize;
                    let Some(value) = bytes.get(pos..pos + len) else {
                        return Err("option overruns packet".into());
                    };
                    pos += len;
                    // First occurrence wins; a duplicate option is a
                    // classic smuggling vector between parsers.
                    options.entry(code).or_insert_with(|| value.to_vec());
                }
            }
        }
        let ipv4 = |offset: usize| {
            Ipv4Addr::new(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            )
        };
        Ok(Self {
            op: bytes[0],
            xid: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            secs: u16::from_be_bytes([bytes[8], bytes[9]]),
            broadcast: bytes[10] & 0x80 != 0,
            ciaddr: ipv4(12),
            yiaddr: ipv4(16),
            siaddr: ipv4(20),
            giaddr: ipv4(24),
            chaddr,
            options,
        })
    }
}

/// A validated lease, ready for the link manager to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub ntp_servers: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub broadcast: Option<Ipv4Addr>,
    pub server: Ipv4Addr,
    pub lease_secs: u32,
    /// Renewal (T1) and rebinding (T2) offsets from acquisition.
    pub t1_secs: u32,
    pub t2_secs: u32,
    pub acquired_unix: u64,
}

/// An address a DHCP server may legitimately hand out or point at
/// as host/router/broadcast/server: not unspecified, loopback,
/// link-local, multicast, or broadcast. Mirrors the init client's
/// strict reply check (queued patch 16); a hostile/buggy server
/// offering one of those must not become the host address or the
/// default route the link manager applies.
fn usable_host_ipv4(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_link_local()
        && !addr.is_multicast()
        && !addr.is_broadcast()
}

/// DNS/NTP servers may legitimately be loopback (local resolver)
/// or link-local, but never unspecified, multicast, or broadcast.
fn usable_server_ipv4(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

/// The leasing server: SERVER_ID if usable, else siaddr if usable,
/// else unspecified (renewal then stays broadcast/rebind only).
fn usable_server_id(packet: &Packet) -> Ipv4Addr {
    packet
        .option_ipv4(opt::SERVER_ID)
        .filter(|addr| usable_host_ipv4(*addr))
        .or_else(|| Some(packet.siaddr).filter(|addr| usable_host_ipv4(*addr)))
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

impl Lease {
    fn from_ack(packet: &Packet, acquired_unix: u64) -> Result<Self, String> {
        if !usable_host_ipv4(packet.yiaddr) {
            return Err("ACK with unusable yiaddr".into());
        }
        let mask = packet
            .option_ipv4(opt::SUBNET_MASK)
            .ok_or("ACK without subnet mask")?;
        let prefix_len = mask_to_prefix(mask).ok_or("non-contiguous subnet mask")?;
        let lease_secs = packet.option_u32(opt::LEASE_TIME).unwrap_or(3600);
        if lease_secs == 0 {
            return Err("zero lease time".into());
        }
        // RFC 2131 defaults, clamped so a hostile/buggy server cannot
        // make us renew in a hot loop or never renew.
        // The 30s floor stops a hostile server hot-looping us on a
        // normal lease; on a short lease (proof harness, some ISPs)
        // the floor scales down to lease/2 so T1 still lands before
        // expiry instead of at it.
        let t1_floor = (lease_secs / 4).clamp(1, 30);
        let t1 = packet
            .option_u32(opt::T1)
            .unwrap_or(lease_secs / 2)
            .clamp(t1_floor, lease_secs);
        // u64 math: lease_secs * 7 overflows u32 for a hostile
        // near-max lease time (panic in debug, wrap in release).
        let t2_default = u32::try_from(u64::from(lease_secs) * 7 / 8).unwrap_or(lease_secs);
        let t2 = packet
            .option_u32(opt::T2)
            .unwrap_or(t2_default)
            .clamp(t1, lease_secs);
        Ok(Self {
            address: packet.yiaddr,
            prefix_len,
            routers: packet
                .option_ipv4_list(opt::ROUTER)
                .into_iter()
                .filter(|addr| usable_host_ipv4(*addr))
                .collect(),
            dns_servers: packet
                .option_ipv4_list(opt::DNS)
                .into_iter()
                .filter(|addr| usable_server_ipv4(*addr))
                .collect(),
            ntp_servers: packet
                .option_ipv4_list(opt::NTP)
                .into_iter()
                .filter(|addr| usable_server_ipv4(*addr))
                .collect(),
            domain: packet.option_string(opt::DOMAIN),
            broadcast: packet
                .option_ipv4(opt::BROADCAST)
                .filter(|addr| usable_host_ipv4(*addr)),
            server: usable_server_id(packet),
            lease_secs,
            t1_secs: t1,
            t2_secs: t2,
            acquired_unix,
        })
    }

    pub fn renew_at_unix(&self) -> u64 {
        self.acquired_unix.saturating_add(u64::from(self.t1_secs))
    }

    pub fn rebind_at_unix(&self) -> u64 {
        self.acquired_unix.saturating_add(u64::from(self.t2_secs))
    }

    pub fn expires_unix(&self) -> u64 {
        self.acquired_unix
            .saturating_add(u64::from(self.lease_secs))
    }
}

pub fn mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones();
    // Contiguous ones then zeros only.
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    if bits == expected {
        u8::try_from(prefix).ok()
    } else {
        None
    }
}

/// Byte transport: send one packet, receive one packet with timeout.
pub trait Transport {
    fn send(&mut self, packet: &[u8]) -> Result<(), String>;
    /// `Ok(None)` on timeout.
    fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
    /// Point subsequent sends at a new destination: broadcast for
    /// DISCOVER/rebind, the leasing server for unicast renewal.
    /// In-memory test transports ignore it.
    fn set_destination(&mut self, _destination: SocketAddr) {}
}

/// Why a renew/rebind did not produce a fresh lease. The supervisor
/// treats these differently: NAK voids the lease now, timeout
/// retries until the next deadline (T2, then expiry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    Nak,
    Timeout,
    Other(String),
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nak => write!(f, "server NAKed: lease is void, re-acquire"),
            Self::Timeout => write!(f, "no reply before timeout"),
            Self::Other(message) => write!(f, "{message}"),
        }
    }
}

/// What the supervisor should do with a held lease right now.
/// Pure function of (lease, now) so the timing policy is unit-tested
/// without sockets or sleeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalAction {
    /// Lease is healthy; sleep this many seconds, then re-evaluate.
    Wait(u64),
    /// T1 reached: unicast REQUEST to the leasing server.
    Renew,
    /// T2 reached without a renewal ACK: broadcast REQUEST.
    Rebind,
    /// Lease expired: drop address/route and re-acquire from DORA.
    Expired,
}

pub fn renewal_action(lease: &Lease, now_unix: u64) -> RenewalAction {
    if now_unix >= lease.expires_unix() {
        RenewalAction::Expired
    } else if now_unix >= lease.rebind_at_unix() {
        RenewalAction::Rebind
    } else if now_unix >= lease.renew_at_unix() {
        RenewalAction::Renew
    } else {
        RenewalAction::Wait(lease.renew_at_unix() - now_unix)
    }
}

/// Retry delay after a renew/rebind timeout: half the time left to
/// the next deadline, clamped to [1s, 60s] (RFC 2131 §4.4.5 asks
/// for randomised retries at T1/T2; the deadline-halving keeps a
/// rack of machines from retrying in lockstep after an outage when
/// combined with the per-client xid jitter).
pub fn renewal_retry_secs(lease: &Lease, now_unix: u64) -> u64 {
    let deadline = if now_unix < lease.rebind_at_unix() {
        lease.rebind_at_unix()
    } else {
        lease.expires_unix()
    };
    ((deadline.saturating_sub(now_unix)) / 2).clamp(1, 60)
}

/// UDP transport. `server` is the destination for DISCOVER/REQUEST:
/// 255.255.255.255:67 in production broadcast mode, the leasing
/// server for unicast renewal, or a test server in the proof harness.
pub struct UdpTransport {
    socket: UdpSocket,
    server: std::net::SocketAddr,
}

impl UdpTransport {
    pub fn new(bind: std::net::SocketAddr, server: std::net::SocketAddr) -> Result<Self, String> {
        let socket = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
        socket
            .set_broadcast(true)
            .map_err(|e| format!("set_broadcast: {e}"))?;
        Ok(Self { socket, server })
    }
}

impl Transport for UdpTransport {
    fn set_destination(&mut self, destination: SocketAddr) {
        self.server = destination;
    }

    fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        self.socket
            .send_to(packet, self.server)
            .map(|_| ())
            .map_err(|e| format!("send: {e}"))
    }

    fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        let mut buffer = [0u8; MAX_PACKET_BYTES];
        match self.socket.recv_from(&mut buffer) {
            Ok((len, _from)) => Ok(Some(buffer[..len].to_vec())),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(format!("recv: {error}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub mac: [u8; 6],
    pub hostname: Option<String>,
    /// DISCOVER attempts before giving up (backoff between them).
    pub max_attempts: u32,
    pub initial_timeout: Duration,
    pub max_timeout: Duration,
    /// Destination for DISCOVER and broadcast rebind. Production:
    /// 255.255.255.255:67. The proof harness points this at its
    /// unicast test server.
    pub broadcast: SocketAddr,
    /// Port for unicast renewal to the leasing server (67 in
    /// production; the proof harness uses its test-server port).
    pub server_port: u16,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            mac: [0; 6],
            hostname: None,
            max_attempts: 6,
            initial_timeout: Duration::from_secs(2),
            max_timeout: Duration::from_secs(32),
            broadcast: SocketAddr::from((Ipv4Addr::BROADCAST, 67)),
            server_port: 67,
        }
    }
}

pub struct Client<T: Transport> {
    transport: T,
    config: ClientConfig,
    /// Jitter source state (xorshift); seeded from MAC + caller entropy
    /// so a rack of machines does not retry in lockstep after an
    /// outage. Not cryptographic; xid unpredictability comes from the
    /// seed the caller passes (init reads /dev/urandom).
    rng: u64,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T, config: ClientConfig, entropy: u64) -> Self {
        let mac_seed = config
            .mac
            .iter()
            .fold(0x2545_f491_4f6c_dd1d_u64, |acc, byte| {
                acc.rotate_left(8) ^ u64::from(*byte)
            });
        Self {
            transport,
            config,
            rng: entropy ^ mac_seed | 1,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    fn backoff(&mut self, attempt: u32) -> Duration {
        let base = self
            .config
            .initial_timeout
            .saturating_mul(1u32 << attempt.min(10))
            .min(self.config.max_timeout);
        // +/- 25% jitter.
        let jitter_ms = (self.next_u64() % 500) as i64 - 250;
        let millis =
            (base.as_millis() as i64).saturating_add(base.as_millis() as i64 * jitter_ms / 1000);
        Duration::from_millis(millis.max(100) as u64)
    }

    fn base_packet(&self, xid: u32, kind: MessageType) -> Packet {
        let mut options = BTreeMap::new();
        options.insert(opt::MESSAGE_TYPE, vec![kind as u8]);
        let mut client_id = vec![1u8];
        client_id.extend_from_slice(&self.config.mac);
        options.insert(opt::CLIENT_ID, client_id);
        options.insert(
            opt::PARAM_REQUEST_LIST,
            vec![
                opt::SUBNET_MASK,
                opt::ROUTER,
                opt::DNS,
                opt::DOMAIN,
                opt::BROADCAST,
                opt::NTP,
                opt::LEASE_TIME,
                opt::T1,
                opt::T2,
            ],
        );
        options.insert(opt::VENDOR_CLASS, b"OxidationPure".to_vec());
        if let Some(hostname) = &self.config.hostname {
            options.insert(opt::HOSTNAME, hostname.as_bytes().to_vec());
        }
        Packet {
            op: 1,
            xid,
            secs: 0,
            broadcast: true,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: self.config.mac,
            options,
        }
    }

    /// Wait for a valid server reply of an expected type. Invalid or
    /// unrelated packets (wrong xid/chaddr, other clients' traffic on
    /// a broadcast segment) are ignored until the deadline, not
    /// treated as failures.
    fn wait_reply(
        &mut self,
        xid: u32,
        timeout: Duration,
        expected: &[MessageType],
    ) -> Result<Option<Packet>, String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let Some(bytes) = self.transport.recv(remaining)? else {
                return Ok(None);
            };
            let Ok(packet) = Packet::decode(&bytes) else {
                continue;
            };
            if packet.op != 2 || packet.xid != xid || packet.chaddr != self.config.mac {
                continue;
            }
            match packet.message_type() {
                Some(kind) if expected.contains(&kind) => return Ok(Some(packet)),
                _ => continue,
            }
        }
    }

    /// Full DORA. `now_unix` is injected for testability.
    pub fn acquire(&mut self, now_unix: u64) -> Result<Lease, String> {
        self.transport.set_destination(self.config.broadcast);
        let mut last_error = String::from("no DHCP server answered");
        for attempt in 0..self.config.max_attempts {
            let xid = self.next_u64() as u32;
            let discover = self.base_packet(xid, MessageType::Discover);
            self.transport.send(&discover.encode())?;
            let timeout = self.backoff(attempt);
            let Some(offer) = self.wait_reply(xid, timeout, &[MessageType::Offer])? else {
                continue;
            };
            if !usable_host_ipv4(offer.yiaddr) {
                last_error = "OFFER with unusable yiaddr".into();
                continue;
            }
            let server = usable_server_id(&offer);
            let mut request = self.base_packet(xid, MessageType::Request);
            request
                .options
                .insert(opt::REQUESTED_IP, offer.yiaddr.octets().to_vec());
            if !server.is_unspecified() {
                request
                    .options
                    .insert(opt::SERVER_ID, server.octets().to_vec());
            }
            self.transport.send(&request.encode())?;
            let timeout = self.backoff(attempt);
            match self.wait_reply(xid, timeout, &[MessageType::Ack, MessageType::Nak])? {
                Some(reply) if reply.message_type() == Some(MessageType::Ack) => {
                    return Lease::from_ack(&reply, now_unix);
                }
                Some(_) => {
                    last_error = "server NAKed the request".into();
                    // RFC 2131: restart from DISCOVER after a NAK,
                    // with backoff so a NAK loop cannot spin.
                    std::thread::sleep(self.backoff(attempt).min(Duration::from_secs(4)));
                }
                None => last_error = "no ACK after REQUEST".into(),
            }
        }
        Err(last_error)
    }

    /// Unicast renewal at T1 (REQUEST with ciaddr, no requested-IP,
    /// sent to the leasing server). On NAK the lease is void and the
    /// caller must re-acquire; on timeout it retries until T2.
    pub fn renew(&mut self, lease: &Lease, now_unix: u64) -> Result<Lease, LeaseError> {
        if !lease.server.is_unspecified() {
            self.transport
                .set_destination(SocketAddr::from((lease.server, self.config.server_port)));
        }
        self.request_lease(lease, now_unix, false)
    }

    /// Broadcast rebinding at T2: same REQUEST, but broadcast so any
    /// server can extend the lease when the leasing server is gone.
    pub fn rebind(&mut self, lease: &Lease, now_unix: u64) -> Result<Lease, LeaseError> {
        self.transport.set_destination(self.config.broadcast);
        self.request_lease(lease, now_unix, true)
    }

    fn request_lease(
        &mut self,
        lease: &Lease,
        now_unix: u64,
        broadcast: bool,
    ) -> Result<Lease, LeaseError> {
        let xid = self.next_u64() as u32;
        let mut request = self.base_packet(xid, MessageType::Request);
        request.broadcast = broadcast;
        request.ciaddr = lease.address;
        self.transport
            .send(&request.encode())
            .map_err(LeaseError::Other)?;
        // Never wait past the next deadline: a renew attempt that
        // blocks through T2 (or a rebind through expiry) would skip
        // the escalation it exists to trigger. On a normal lease
        // this is just initial_timeout*2; on a 6-second lease the
        // T1 attempt gets the 2 seconds until T2, no more.
        let deadline = if broadcast {
            lease.expires_unix()
        } else {
            lease.rebind_at_unix()
        };
        let budget = Duration::from_secs(deadline.saturating_sub(now_unix));
        let timeout = (self.config.initial_timeout * 2)
            .min(budget)
            .max(Duration::from_millis(100));
        match self.wait_reply(xid, timeout, &[MessageType::Ack, MessageType::Nak]) {
            Ok(Some(reply)) if reply.message_type() == Some(MessageType::Ack) => {
                Lease::from_ack(&reply, now_unix).map_err(LeaseError::Other)
            }
            Ok(Some(_)) => Err(LeaseError::Nak),
            Ok(None) => Err(LeaseError::Timeout),
            Err(message) => Err(LeaseError::Other(message)),
        }
    }

    pub fn release(&mut self, lease: &Lease) -> Result<(), String> {
        if !lease.server.is_unspecified() {
            self.transport
                .set_destination(SocketAddr::from((lease.server, self.config.server_port)));
        }
        let xid = self.next_u64() as u32;
        let mut packet = self.base_packet(xid, MessageType::Release);
        packet.broadcast = false;
        packet.ciaddr = lease.address;
        packet
            .options
            .insert(opt::SERVER_ID, lease.server.octets().to_vec());
        self.transport.send(&packet.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Scripted in-memory server: answers DISCOVER with OFFER and
    /// REQUEST with ACK (or NAK when `nak` is set), echoing xid/chaddr
    /// like a real server.
    struct FakeServer {
        inbox: VecDeque<Vec<u8>>,
        nak: bool,
        garbage_first: bool,
        sent: Vec<Packet>,
    }

    impl FakeServer {
        fn new(nak: bool) -> Self {
            Self {
                inbox: VecDeque::new(),
                nak,
                garbage_first: true,
                sent: Vec::new(),
            }
        }

        fn reply(&self, request: &Packet, kind: MessageType) -> Packet {
            let mut options = BTreeMap::new();
            options.insert(opt::MESSAGE_TYPE, vec![kind as u8]);
            options.insert(opt::SERVER_ID, vec![192, 168, 7, 1]);
            options.insert(opt::SUBNET_MASK, vec![255, 255, 255, 0]);
            options.insert(opt::ROUTER, vec![192, 168, 7, 1]);
            options.insert(opt::DNS, vec![192, 168, 7, 1, 1, 1, 1, 1]);
            options.insert(opt::DOMAIN, b"lan.example".to_vec());
            options.insert(opt::LEASE_TIME, 7200u32.to_be_bytes().to_vec());
            Packet {
                op: 2,
                xid: request.xid,
                secs: 0,
                broadcast: false,
                ciaddr: Ipv4Addr::UNSPECIFIED,
                yiaddr: Ipv4Addr::new(192, 168, 7, 42),
                siaddr: Ipv4Addr::new(192, 168, 7, 1),
                giaddr: Ipv4Addr::UNSPECIFIED,
                chaddr: request.chaddr,
                options,
            }
        }
    }

    impl Transport for FakeServer {
        fn send(&mut self, packet: &[u8]) -> Result<(), String> {
            let request = Packet::decode(packet)?;
            if self.garbage_first {
                self.garbage_first = false;
                // Another client's offer + raw garbage must be ignored.
                let mut other = self.reply(&request, MessageType::Offer);
                other.chaddr = [0xaa; 6];
                self.inbox.push_back(other.encode());
                self.inbox.push_back(vec![0xff; 64]);
            }
            match request.message_type() {
                Some(MessageType::Discover) => {
                    let offer = self.reply(&request, MessageType::Offer);
                    self.inbox.push_back(offer.encode());
                }
                Some(MessageType::Request) => {
                    let kind = if self.nak {
                        MessageType::Nak
                    } else {
                        MessageType::Ack
                    };
                    let reply = self.reply(&request, kind);
                    self.inbox.push_back(reply.encode());
                }
                _ => {}
            }
            self.sent.push(request);
            Ok(())
        }

        fn recv(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            Ok(self.inbox.pop_front())
        }
    }

    fn client(nak: bool) -> Client<FakeServer> {
        Client::new(
            FakeServer::new(nak),
            ClientConfig {
                mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                hostname: Some("pure-test".into()),
                max_attempts: 2,
                initial_timeout: Duration::from_millis(50),
                max_timeout: Duration::from_millis(200),
                ..ClientConfig::default()
            },
            0x1234_5678,
        )
    }

    #[test]
    fn dora_acquires_validated_lease() {
        let mut client = client(false);
        let lease = client.acquire(1_700_000_000).unwrap();
        assert_eq!(lease.address, Ipv4Addr::new(192, 168, 7, 42));
        assert_eq!(lease.prefix_len, 24);
        assert_eq!(lease.routers, vec![Ipv4Addr::new(192, 168, 7, 1)]);
        assert_eq!(lease.dns_servers.len(), 2);
        assert_eq!(lease.domain.as_deref(), Some("lan.example"));
        assert_eq!(lease.lease_secs, 7200);
        assert_eq!(lease.t1_secs, 3600);
        assert_eq!(lease.t2_secs, 6300);
        assert_eq!(lease.renew_at_unix(), 1_700_000_000 + 3600);
    }

    #[test]
    fn nak_restarts_then_fails_cleanly() {
        let mut client = client(true);
        let error = client.acquire(1_700_000_000).unwrap_err();
        assert!(error.contains("NAK"), "{error}");
    }

    #[test]
    fn codec_roundtrip_and_rejects_garbage() {
        let client = client(false);
        let packet = client.base_packet(0xdead_beef, MessageType::Discover);
        let decoded = Packet::decode(&packet.encode()).unwrap();
        assert_eq!(decoded.xid, 0xdead_beef);
        assert_eq!(decoded.message_type(), Some(MessageType::Discover));
        assert!(Packet::decode(&[0u8; 100]).is_err());
        let mut bad_cookie = packet.encode();
        bad_cookie[236] = 0;
        assert!(Packet::decode(&bad_cookie).is_err());
        // Mutations never panic.
        let seed = packet.encode();
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bytes = seed.clone();
            let index = (state as usize) % bytes.len();
            bytes[index] = state as u8;
            let _ = Packet::decode(&bytes);
        }
    }

    #[test]
    fn renew_and_rebind_extend_lease_and_nak_voids_it() {
        let mut client = client(false);
        let lease = client.acquire(1_700_000_000).unwrap();
        let renewed = client.renew(&lease, 1_700_003_600).unwrap();
        assert_eq!(renewed.address, lease.address);
        assert_eq!(renewed.acquired_unix, 1_700_003_600);
        // Renewal REQUEST carries ciaddr and no requested-IP.
        let request = client
            .transport
            .sent
            .iter()
            .rev()
            .find(|p| p.message_type() == Some(MessageType::Request))
            .unwrap();
        assert_eq!(request.ciaddr, lease.address);
        assert!(!request.broadcast);
        assert!(!request.options.contains_key(&opt::REQUESTED_IP));
        let rebound = client.rebind(&renewed, 1_700_006_300).unwrap();
        assert_eq!(rebound.acquired_unix, 1_700_006_300);
        let request = client.transport.sent.last().unwrap();
        assert!(request.broadcast, "rebind must broadcast");

        let mut nak_client = self::client(true);
        // Acquire would NAK too; hand it the lease directly.
        assert_eq!(
            nak_client.renew(&lease, 1_700_003_600),
            Err(LeaseError::Nak)
        );
    }

    #[test]
    fn renewal_action_walks_t1_t2_expiry() {
        let mut client = client(false);
        let lease = client.acquire(1_000).unwrap(); // 7200s, T1 3600, T2 6300
        assert_eq!(renewal_action(&lease, 1_000), RenewalAction::Wait(3600));
        assert_eq!(renewal_action(&lease, 4_599), RenewalAction::Wait(1));
        assert_eq!(renewal_action(&lease, 4_600), RenewalAction::Renew);
        assert_eq!(renewal_action(&lease, 7_299), RenewalAction::Renew);
        assert_eq!(renewal_action(&lease, 7_300), RenewalAction::Rebind);
        assert_eq!(renewal_action(&lease, 8_199), RenewalAction::Rebind);
        assert_eq!(renewal_action(&lease, 8_200), RenewalAction::Expired);
        // Retry delay halves the time to the next deadline, clamped.
        assert_eq!(renewal_retry_secs(&lease, 4_600), 60);
        assert_eq!(renewal_retry_secs(&lease, 7_200), 50);
        assert_eq!(renewal_retry_secs(&lease, 8_199), 1);
    }

    #[test]
    fn short_lease_t1_scales_below_thirty_second_floor() {
        // A 6-second lease with T1=2 must renew at 2s, not at expiry.
        let mut options = BTreeMap::new();
        options.insert(opt::MESSAGE_TYPE, vec![MessageType::Ack as u8]);
        options.insert(opt::SERVER_ID, vec![192, 168, 7, 1]);
        options.insert(opt::SUBNET_MASK, vec![255, 255, 255, 0]);
        options.insert(opt::LEASE_TIME, 6u32.to_be_bytes().to_vec());
        options.insert(opt::T1, 2u32.to_be_bytes().to_vec());
        options.insert(opt::T2, 4u32.to_be_bytes().to_vec());
        let packet = Packet {
            op: 2,
            xid: 1,
            secs: 0,
            broadcast: false,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(192, 168, 7, 42),
            siaddr: Ipv4Addr::new(192, 168, 7, 1),
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            options,
        };
        let lease = Lease::from_ack(&packet, 100).unwrap();
        assert_eq!(lease.t1_secs, 2);
        assert_eq!(lease.t2_secs, 4);
        assert_eq!(renewal_action(&lease, 102), RenewalAction::Renew);
    }

    #[test]
    fn malformed_option_lengths_are_not_values() {
        let mut packet = client(false).base_packet(1, MessageType::Ack);
        packet.options.insert(opt::MESSAGE_TYPE, vec![5, 5]);
        assert_eq!(packet.message_type(), None);
        packet
            .options
            .insert(opt::SUBNET_MASK, vec![255, 255, 255, 0, 0]);
        assert_eq!(packet.option_ipv4(opt::SUBNET_MASK), None);
        packet
            .options
            .insert(opt::LEASE_TIME, vec![0, 0, 0x1c, 0x20, 0]);
        assert_eq!(packet.option_u32(opt::LEASE_TIME), None);
        // A router list with a trailing partial address is refused
        // whole, not silently truncated to the complete entries.
        packet
            .options
            .insert(opt::ROUTER, vec![192, 168, 7, 1, 10, 0]);
        assert!(packet.option_ipv4_list(opt::ROUTER).is_empty());
        packet.options.insert(opt::ROUTER, Vec::new());
        assert!(packet.option_ipv4_list(opt::ROUTER).is_empty());
    }

    #[test]
    fn max_lease_time_does_not_overflow_t2_default() {
        let mut options = BTreeMap::new();
        options.insert(opt::MESSAGE_TYPE, vec![MessageType::Ack as u8]);
        options.insert(opt::SERVER_ID, vec![192, 168, 7, 1]);
        options.insert(opt::SUBNET_MASK, vec![255, 255, 255, 0]);
        options.insert(opt::LEASE_TIME, u32::MAX.to_be_bytes().to_vec());
        let packet = Packet {
            op: 2,
            xid: 1,
            secs: 0,
            broadcast: false,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(192, 168, 7, 42),
            siaddr: Ipv4Addr::new(192, 168, 7, 1),
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            options,
        };
        let lease = Lease::from_ack(&packet, u64::MAX - 10).unwrap();
        assert_eq!(lease.t1_secs, u32::MAX / 2);
        assert_eq!(
            lease.t2_secs,
            u32::try_from(u64::from(u32::MAX) * 7 / 8).unwrap()
        );
        assert_eq!(lease.expires_unix(), u64::MAX);
    }

    #[test]
    fn ack_rejects_unusable_addresses_and_filters_bad_servers() {
        // A hostile/buggy server must not hand us a loopback,
        // link-local, multicast or broadcast host address, and
        // unusable router/DNS/NTP/broadcast/server entries must
        // never reach the validated Lease the link manager applies.
        let mut options = BTreeMap::new();
        options.insert(opt::MESSAGE_TYPE, vec![MessageType::Ack as u8]);
        options.insert(opt::SERVER_ID, vec![224, 0, 0, 1]);
        options.insert(opt::SUBNET_MASK, vec![255, 255, 255, 0]);
        options.insert(opt::LEASE_TIME, 3600u32.to_be_bytes().to_vec());
        options.insert(opt::ROUTER, vec![0, 0, 0, 0, 192, 168, 7, 1]);
        options.insert(opt::DNS, vec![0, 0, 0, 0, 1, 1, 1, 1, 224, 0, 0, 1]);
        options.insert(opt::NTP, vec![255, 255, 255, 255, 192, 168, 7, 2]);
        options.insert(opt::BROADCAST, vec![127, 0, 0, 1]);
        let packet = |yiaddr| Packet {
            op: 2,
            xid: 1,
            secs: 0,
            broadcast: false,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            options: options.clone(),
        };
        for yiaddr in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 9),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(Lease::from_ack(&packet(yiaddr), 100).is_err(), "{yiaddr}");
        }
        let lease = Lease::from_ack(&packet(Ipv4Addr::new(192, 168, 7, 42)), 100).unwrap();
        assert_eq!(lease.routers, vec![Ipv4Addr::new(192, 168, 7, 1)]);
        assert_eq!(lease.dns_servers, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(lease.ntp_servers, vec![Ipv4Addr::new(192, 168, 7, 2)]);
        assert_eq!(lease.broadcast, None);
        assert_eq!(lease.server, Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn mask_validation() {
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 0, 0)), Some(16));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(mask_to_prefix(Ipv4Addr::UNSPECIFIED), Some(0));
    }
}
