//! DNS stub resolver (RFC 1035) for Oxidation Pure.
//!
//! Evaluated `hickory-dns`/`hickory-resolver`: a full recursive/
//! authoritative stack with DoH/DoT/DoQ, DNSSEC validation and a
//! large dependency tree (tokio, rustls, ring, idna, ...). Pure needs
//! a *stub* resolver only — query the DHCP-provided servers, cache
//! with TTLs, render resolv.conf for anything that still reads it —
//! and every dependency in the network path is supply-chain surface
//! the Pure threat model counts. This module is that stub, zero-dep
//! and zero-unsafe, with the parser hardened the way a resolver
//! facing hostile answers must be:
//!
//! * compression pointers: bounded jumps, must point backwards,
//!   loop-proof, label/name length caps;
//! * response validation: id, QR, question echo (name + type),
//!   source server is the one queried (transport-level);
//! * truncation bit triggers TCP retry (RFC 1035 4.2);
//! * cache honours TTL, caps entries, never caches failures beyond
//!   a short negative TTL from SOA when present;
//! * 0x20 case randomization is *not* used (breaks some servers);
//!   query id comes from caller entropy instead.
//!
//! Gaps, honestly: no DNSSEC validation (rely on the upstream
//! resolver, as every stub does without a validator), no DoT/DoH
//! yet, A/AAAA/CNAME/PTR/MX/TXT/SRV parsing only. DoT is the first
//! upgrade candidate and needs the TLS stack decision from the web
//! track; recorded in docs/pure-network-ssh.md.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const MAX_UDP_BYTES: usize = 1232; // EDNS0-free safe size (DNS flag day)
const MAX_NAME_BYTES: usize = 255;
const MAX_LABEL_BYTES: usize = 63;
const MAX_POINTER_JUMPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    A = 1,
    Ns = 2,
    Cname = 5,
    Soa = 6,
    Ptr = 12,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
    Srv = 33,
}

impl RecordType {
    fn from_u16(value: u16) -> Option<Self> {
        Some(match value {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Name(String), // CNAME / NS / PTR target
    Mx {
        preference: u16,
        exchange: String,
    },
    Txt(Vec<String>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Soa {
        minimum_ttl: u32,
    },
    Unknown(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub record_type: RecordType,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u16,
    pub truncated: bool,
    pub rcode: u8,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
}

pub fn valid_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    // Text form caps at 253: wire form adds one length byte per
    // label plus the root zero, and must stay within 255 bytes.
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES - 2
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_BYTES
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!("invalid DNS name {name:?}"));
    }
    for label in name.strip_suffix('.').unwrap_or(name).split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

pub fn build_query(id: u16, name: &str, record_type: RecordType) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    encode_name(&mut out, name)?;
    out.extend_from_slice(&(record_type as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

/// Decode a possibly-compressed name at `offset`. Returns the name
/// and the offset just past it *in the original stream* (past the
/// first pointer, if any).
fn decode_name(bytes: &[u8], offset: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total = 0usize;
    loop {
        let Some(&len) = bytes.get(pos) else {
            return Err("name overruns packet".into());
        };
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let Some(&low) = bytes.get(pos + 1) else {
                return Err("truncated compression pointer".into());
            };
            let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
            // Pointers must go backwards: kills loops structurally,
            // not just by jump budget.
            if target >= pos {
                return Err("compression pointer does not point backwards".into());
            }
            if next.is_none() {
                next = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err("too many compression jumps".into());
            }
            pos = target;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err("reserved label type".into());
        }
        let len = len as usize;
        if len > MAX_LABEL_BYTES {
            return Err("label too long".into());
        }
        let start = pos + 1;
        let Some(label) = bytes.get(start..start + len) else {
            return Err("label overruns packet".into());
        };
        total += len + 1;
        // total excludes the root zero, so it must stay under the
        // 255-byte wire cap, not merely at it.
        if total >= MAX_NAME_BYTES {
            return Err("name too long".into());
        }
        // Strict UTF-8, not lossy: from_utf8_lossy expands each
        // invalid byte to the 3-byte U+FFFD, so a name inside the
        // 255-byte wire cap could decode to a String far past it
        // (fuzz crash-e7dc405f: 247 wire bytes, 262-byte name).
        // Legitimate names are ASCII on the wire (IDNA is
        // punycode), so rejecting non-UTF-8 labels loses nothing
        // and keeps the decoded length within the wire cap.
        let label = std::str::from_utf8(label).map_err(|_| "label is not valid UTF-8")?;
        // A '.' inside one label is not a label separator, but
        // joining labels with '.' would decode it as one: a single
        // "example.com" label would pass the question-echo check
        // for the two-label name. Reject rather than escape, as
        // legitimate names never carry a dot inside a label.
        if label.contains('.') {
            return Err("dot inside label".into());
        }
        labels.push(label.to_string());
        pos = start + len;
    }
    Ok((labels.join("."), next.unwrap_or(pos)))
}

/// Decode a name that lives inside one record's rdata. The
/// uncompressed stream portion (labels, or the 2-byte compression
/// pointer) must end exactly at the end of the rdata: a name
/// spilling past `rdlen` into the next record is malformed even
/// when the bytes happen to be present in the packet, and so is
/// garbage trailing the name inside `rdlen`. The pointer *target*
/// may of course point elsewhere in the packet.
fn decode_rdata_name(bytes: &[u8], offset: usize, rdata_end: usize) -> Result<String, String> {
    let (name, next) = decode_name(bytes, offset)?;
    if next != rdata_end {
        return Err("rdata name does not consume rdlen exactly".into());
    }
    Ok(name)
}

fn parse_records(
    bytes: &[u8],
    mut pos: usize,
    count: usize,
) -> Result<(Vec<Record>, usize), String> {
    let mut records = Vec::new();
    for _ in 0..count {
        let (name, next) = decode_name(bytes, pos)?;
        pos = next;
        let header = bytes
            .get(pos..pos + 10)
            .ok_or("record header overruns packet")?;
        let type_value = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));
        pos += 10;
        let rdata = bytes.get(pos..pos + rdlen).ok_or("rdata overruns packet")?;
        let rdata_offset = pos;
        pos += rdlen;
        if class != 1 {
            continue; // IN only
        }
        let Some(record_type) = RecordType::from_u16(type_value) else {
            continue; // unknown types are skipped, not fatal
        };
        let rdata_end = rdata_offset + rdlen;
        let data = match record_type {
            RecordType::A if rdlen == 4 => {
                RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
            }
            RecordType::Aaaa if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                RData::Aaaa(Ipv6Addr::from(octets))
            }
            RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
                RData::Name(decode_rdata_name(bytes, rdata_offset, rdata_end)?)
            }
            RecordType::Mx if rdlen >= 3 => RData::Mx {
                preference: u16::from_be_bytes([rdata[0], rdata[1]]),
                exchange: decode_rdata_name(bytes, rdata_offset + 2, rdata_end)?,
            },
            RecordType::Srv if rdlen >= 7 => RData::Srv {
                priority: u16::from_be_bytes([rdata[0], rdata[1]]),
                weight: u16::from_be_bytes([rdata[2], rdata[3]]),
                port: u16::from_be_bytes([rdata[4], rdata[5]]),
                target: decode_rdata_name(bytes, rdata_offset + 6, rdata_end)?,
            },
            RecordType::Txt => {
                let mut strings = Vec::new();
                let mut offset = 0usize;
                while offset < rdata.len() {
                    let len = rdata[offset] as usize;
                    offset += 1;
                    let Some(chunk) = rdata.get(offset..offset + len) else {
                        return Err("TXT string overruns rdata".into());
                    };
                    strings.push(String::from_utf8_lossy(chunk).to_string());
                    offset += len;
                }
                RData::Txt(strings)
            }
            RecordType::Soa => {
                // MNAME, RNAME, then 5 u32s; MINIMUM is the last.
                // All of it must fit inside rdlen, not just the packet.
                let (_, after_mname) = decode_name(bytes, rdata_offset)?;
                if after_mname > rdata_end {
                    return Err("SOA mname overruns rdlen".into());
                }
                let (_, after_rname) = decode_name(bytes, after_mname)?;
                if after_rname > rdata_end {
                    return Err("SOA rname overruns rdlen".into());
                }
                let tail = bytes
                    .get(after_rname..after_rname + 20)
                    .filter(|_| after_rname + 20 == rdata_end)
                    .ok_or("SOA tail does not consume rdlen exactly")?;
                RData::Soa {
                    minimum_ttl: u32::from_be_bytes([tail[16], tail[17], tail[18], tail[19]]),
                }
            }
            // Every known type is handled above, so reaching here
            // means a malformed rdlen for a typed record (A != 4,
            // AAAA != 16, MX < 3, SRV < 7). Reject the response
            // rather than surface an Unknown payload under a typed
            // record_type, which follow_cnames would return as a
            // valid answer and cache_positive would cache.
            _ => {
                return Err(format!("malformed {record_type:?} rdata length {rdlen}"));
            }
        };
        records.push(Record {
            name,
            record_type,
            ttl,
            data,
        });
    }
    Ok((records, pos))
}

pub fn parse_response(
    bytes: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_type: RecordType,
) -> Result<Response, String> {
    if bytes.len() < 12 {
        return Err("response too short".into());
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    if id != expected_id {
        return Err("response id mismatch".into());
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return Err("not a response (QR clear)".into());
    }
    if flags & 0x7800 != 0 {
        return Err("non-standard opcode".into());
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = (flags & 0x000f) as u8;
    let qd = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    let an = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    let ns = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
    if qd != 1 {
        return Err("question count is not 1".into());
    }
    let (qname, after_name) = decode_name(bytes, 12)?;
    let qtail = bytes
        .get(after_name..after_name + 4)
        .ok_or("question tail overruns packet")?;
    let qtype = u16::from_be_bytes([qtail[0], qtail[1]]);
    let qclass = u16::from_be_bytes([qtail[2], qtail[3]]);
    let expected = expected_name.strip_suffix('.').unwrap_or(expected_name);
    if !qname.eq_ignore_ascii_case(expected) || qtype != expected_type as u16 || qclass != 1 {
        return Err("question echo mismatch".into());
    }
    let mut pos = after_name + 4;
    let (answers, next) = parse_records(bytes, pos, an)?;
    pos = next;
    let (authorities, _) = parse_records(bytes, pos, ns)?;
    Ok(Response {
        id,
        truncated,
        rcode,
        answers,
        authorities,
    })
}

#[derive(Debug, Clone)]
struct CacheEntry {
    records: Vec<Record>,
    expires: Instant,
}

pub struct Resolver {
    servers: Vec<SocketAddr>,
    search_domains: Vec<String>,
    timeout: Duration,
    cache: HashMap<(String, RecordType), CacheEntry>,
    max_cache_entries: usize,
    rng: u64,
}

impl Resolver {
    pub fn new(servers: Vec<IpAddr>, entropy: u64) -> Self {
        Self {
            servers: servers
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 53))
                .collect(),
            search_domains: Vec::new(),
            timeout: Duration::from_secs(3),
            cache: HashMap::new(),
            max_cache_entries: 1024,
            rng: entropy | 1,
        }
    }

    /// Servers with explicit ports (proof harness / local resolver).
    pub fn with_socket_addrs(servers: Vec<SocketAddr>, entropy: u64) -> Self {
        Self {
            servers,
            search_domains: Vec::new(),
            timeout: Duration::from_secs(3),
            cache: HashMap::new(),
            max_cache_entries: 1024,
            rng: entropy | 1,
        }
    }

    pub fn with_search_domains(mut self, domains: Vec<String>) -> Self {
        self.search_domains = domains
            .into_iter()
            .filter(|domain| valid_name(domain))
            .take(6)
            .collect();
        self
    }

    fn next_id(&mut self) -> u16 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x as u16
    }

    fn query_server(
        &mut self,
        server: SocketAddr,
        name: &str,
        record_type: RecordType,
    ) -> Result<Response, String> {
        let id = self.next_id();
        let query = build_query(id, name, record_type)?;
        let socket = UdpSocket::bind(if server.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .map_err(|e| e.to_string())?;
        socket
            .connect(server)
            .map_err(|e| format!("connect {server}: {e}"))?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        socket.send(&query).map_err(|e| e.to_string())?;
        // Connected UDP: only the queried server's replies arrive.
        // Mismatched ids (spoof attempts that guessed the port) are
        // dropped and we keep waiting until the timeout.
        let deadline = Instant::now() + self.timeout;
        let mut buffer = [0u8; MAX_UDP_BYTES];
        let response = loop {
            let len = socket
                .recv(&mut buffer)
                .map_err(|e| format!("recv from {server}: {e}"))?;
            match parse_response(&buffer[..len], id, name, record_type) {
                Ok(response) => break response,
                Err(_) if Instant::now() < deadline => continue,
                Err(error) => return Err(error),
            }
        };
        if response.truncated {
            return self.query_tcp(server, &query, id, name, record_type);
        }
        Ok(response)
    }

    fn query_tcp(
        &self,
        server: SocketAddr,
        query: &[u8],
        id: u16,
        name: &str,
        record_type: RecordType,
    ) -> Result<Response, String> {
        let mut stream = TcpStream::connect_timeout(&server, self.timeout)
            .map_err(|e| format!("tcp connect {server}: {e}"))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .and_then(|_| stream.write_all(query))
            .map_err(|e| e.to_string())?;
        let mut len_bytes = [0u8; 2];
        stream
            .read_exact(&mut len_bytes)
            .map_err(|e| e.to_string())?;
        let len = usize::from(u16::from_be_bytes(len_bytes));
        if len > 65535 {
            return Err("TCP response too large".into());
        }
        let mut buffer = vec![0u8; len];
        stream.read_exact(&mut buffer).map_err(|e| e.to_string())?;
        parse_response(&buffer, id, name, record_type)
    }

    /// Resolve with cache, server failover and search domains.
    /// Follows CNAME chains inside the answer (max 8 hops).
    pub fn resolve(&mut self, name: &str, record_type: RecordType) -> Result<Vec<Record>, String> {
        let mut candidates = vec![name.to_string()];
        if !name.contains('.') {
            for domain in &self.search_domains {
                candidates.push(format!("{name}.{domain}"));
            }
        }
        let mut last_error = String::from("no DNS servers configured");
        for candidate in candidates {
            match self.resolve_exact(&candidate, record_type) {
                Ok(records) if !records.is_empty() => return Ok(records),
                Ok(_) => last_error = format!("no {record_type:?} records for {candidate}"),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn resolve_exact(
        &mut self,
        name: &str,
        record_type: RecordType,
    ) -> Result<Vec<Record>, String> {
        let key = (name.to_ascii_lowercase(), record_type);
        if let Some(entry) = self.cache.get(&key) {
            if entry.expires > Instant::now() {
                return Ok(entry.records.clone());
            }
        }
        if self.servers.is_empty() {
            return Err("no DNS servers configured".into());
        }
        let mut last_error = String::new();
        for index in 0..self.servers.len() {
            let server = self.servers[index];
            match self.query_server(server, name, record_type) {
                Ok(response) => {
                    if response.rcode == 3 {
                        // NXDOMAIN is authoritative; do not fail over.
                        self.cache_negative(&key, &response);
                        return Err(format!("NXDOMAIN for {name}"));
                    }
                    if response.rcode != 0 {
                        last_error = format!("server {server} rcode {}", response.rcode);
                        continue;
                    }
                    let records = follow_cnames(&response.answers, name, record_type);
                    self.cache_positive(&key, &records);
                    return Ok(records);
                }
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn cache_positive(&mut self, key: &(String, RecordType), records: &[Record]) {
        if records.is_empty() {
            return;
        }
        let ttl = records.iter().map(|record| record.ttl).min().unwrap_or(0);
        if ttl == 0 {
            return;
        }
        self.insert_cache(
            key.clone(),
            records.to_vec(),
            Duration::from_secs(u64::from(ttl.min(86_400))),
        );
    }

    fn cache_negative(&mut self, key: &(String, RecordType), response: &Response) {
        let ttl = response
            .authorities
            .iter()
            .find_map(|record| match record.data {
                RData::Soa { minimum_ttl } => Some(minimum_ttl.min(record.ttl)),
                _ => None,
            })
            .unwrap_or(60)
            .min(3600);
        self.insert_cache(key.clone(), Vec::new(), Duration::from_secs(u64::from(ttl)));
    }

    fn insert_cache(&mut self, key: (String, RecordType), records: Vec<Record>, ttl: Duration) {
        if self.cache.len() >= self.max_cache_entries {
            let now = Instant::now();
            self.cache.retain(|_, entry| entry.expires > now);
            if self.cache.len() >= self.max_cache_entries {
                // Still full of live entries: drop an arbitrary one.
                if let Some(victim) = self.cache.keys().next().cloned() {
                    self.cache.remove(&victim);
                }
            }
        }
        self.cache.insert(
            key,
            CacheEntry {
                records,
                expires: Instant::now() + ttl,
            },
        );
    }

    pub fn resolve_ips(&mut self, name: &str) -> Result<Vec<IpAddr>, String> {
        let mut ips = Vec::new();
        if let Ok(records) = self.resolve(name, RecordType::A) {
            ips.extend(records.iter().filter_map(|record| match record.data {
                RData::A(ip) => Some(IpAddr::V4(ip)),
                _ => None,
            }));
        }
        if let Ok(records) = self.resolve(name, RecordType::Aaaa) {
            ips.extend(records.iter().filter_map(|record| match record.data {
                RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            }));
        }
        if ips.is_empty() {
            Err(format!("no addresses for {name}"))
        } else {
            Ok(ips)
        }
    }
}

fn follow_cnames(answers: &[Record], name: &str, record_type: RecordType) -> Vec<Record> {
    let mut current = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    // Effective TTL of the chain: a short-lived CNAME must cap how
    // long the final records are cached, or the answer outlives
    // the alias that led to it.
    let mut chain_ttl = u32::MAX;
    for _ in 0..8 {
        let mut direct: Vec<Record> = answers
            .iter()
            .filter(|record| {
                record.record_type == record_type && record.name.eq_ignore_ascii_case(&current)
            })
            .cloned()
            .collect();
        if !direct.is_empty() {
            for record in &mut direct {
                record.ttl = record.ttl.min(chain_ttl);
            }
            return direct;
        }
        let Some((target, ttl)) = answers.iter().find_map(|record| match &record.data {
            RData::Name(target)
                if record.record_type == RecordType::Cname
                    && record.name.eq_ignore_ascii_case(&current) =>
            {
                Some((target.clone(), record.ttl))
            }
            _ => None,
        }) else {
            return Vec::new();
        };
        chain_ttl = chain_ttl.min(ttl);
        current = target.to_ascii_lowercase();
    }
    Vec::new()
}

/// Render /etc/resolv.conf content from a lease. Only validated
/// servers/domains reach this (DHCP option parsing already filtered
/// the domain; servers are typed IPs).
pub fn render_resolv_conf(servers: &[IpAddr], search_domains: &[String]) -> String {
    let mut out = String::from("# Generated by oxidation-netd (Oxidation Pure). Do not edit.\n");
    let domains: Vec<&String> = search_domains
        .iter()
        .filter(|domain| valid_name(domain))
        .take(6)
        .collect();
    if !domains.is_empty() {
        out.push_str("search");
        for domain in domains {
            out.push(' ');
            out.push_str(domain);
        }
        out.push('\n');
    }
    for server in servers.iter().take(3) {
        out.push_str(&format!("nameserver {server}\n"));
    }
    out.push_str("options timeout:3 attempts:2\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_response() -> Vec<u8> {
        // example.com A -> 192.0.2.1 (ttl 300), with compression.
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        encode_name(&mut out, "example.com").unwrap();
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[192, 0, 2, 1]);
        out
    }

    #[test]
    fn parses_compressed_answer() {
        let response =
            parse_response(&sample_response(), 0x1234, "example.com", RecordType::A).unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(response.answers[0].ttl, 300);
    }

    #[test]
    fn rejects_spoofed_and_looping_responses() {
        let good = sample_response();
        assert!(parse_response(&good, 0x9999, "example.com", RecordType::A).is_err());
        assert!(parse_response(&good, 0x1234, "other.example", RecordType::A).is_err());
        // Self-referential compression pointer in the answer name.
        let mut evil = good.clone();
        let answer_name_offset = evil.len() - 16;
        evil[answer_name_offset] = 0xc0;
        evil[answer_name_offset + 1] = answer_name_offset as u8;
        assert!(parse_response(&evil, 0x1234, "example.com", RecordType::A).is_err());
        // Mutations never panic.
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bytes = good.clone();
            let index = (state as usize) % bytes.len();
            bytes[index] = state as u8;
            let _ = parse_response(&bytes, 0x1234, "example.com", RecordType::A);
        }
    }

    #[test]
    fn name_validation_and_resolv_render() {
        assert!(valid_name("oxidation.me"));
        assert!(!valid_name("-bad.example"));
        assert!(!valid_name("bad..example"));
        assert!(!valid_name("evil.example\nnameserver 6.6.6.6"));
        // Wire form is label lengths + labels + root zero, capped at
        // 255 bytes: 63+63+63+61 text (253 chars) fits exactly,
        // one more char (254) encodes to 256 wire bytes.
        let max_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_name.len(), 253);
        assert!(valid_name(&max_name));
        assert!(valid_name(&format!("{max_name}.")));
        let over_name = format!("{max_name}e");
        assert_eq!(over_name.len(), 254);
        assert!(!valid_name(&over_name));
        assert!(build_query(1, &over_name, RecordType::A).is_err());
        let rendered = render_resolv_conf(
            &[IpAddr::from([1, 1, 1, 1])],
            &["lan.example".into(), "bad domain".into()],
        );
        assert!(rendered.contains("search lan.example\n"));
        assert!(rendered.contains("nameserver 1.1.1.1\n"));
        assert!(!rendered.contains("bad domain"));
    }

    #[test]
    fn rejects_decoded_name_over_wire_cap() {
        // Answer owner labels 63+63+63+62: label lengths + labels
        // total 255, plus the root zero the wire name is 256 bytes,
        // one over the 255-byte cap. Must reject, not decode a
        // 254-char name valid_name would refuse to encode.
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        encode_name(&mut out, "example.com").unwrap();
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        for (label, len) in [(b'a', 63usize), (b'b', 63), (b'c', 63), (b'd', 62)] {
            out.push(len as u8);
            out.extend(std::iter::repeat_n(label, len));
        }
        out.push(0);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[192, 0, 2, 1]);
        assert!(parse_response(&out, 0x1234, "example.com", RecordType::A).is_err());
    }

    #[test]
    fn rejects_dot_inside_single_label() {
        // One 11-byte label "example.com" is not the two-label name
        // example.com, but joining labels with '.' decodes both to
        // the same text, defeating the question-echo check (and
        // owner-name matching in follow_cnames). Must reject.
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.push(11);
        out.extend_from_slice(b"example.com");
        out.push(0);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[192, 0, 2, 1]);
        assert!(parse_response(&out, 0x1234, "example.com", RecordType::A).is_err());
    }

    #[test]
    fn rejects_opcode_qclass_and_rdata_overrun() {
        let good = sample_response();
        // Non-standard opcode (flags bits 11-14).
        let mut opcode = good.clone();
        opcode[2] |= 0x08;
        assert!(parse_response(&opcode, 0x1234, "example.com", RecordType::A).is_err());
        // Question class other than IN.
        let mut qclass = good.clone();
        let qclass_offset = 12 + 13 + 2; // header + name wire + qtype
        qclass[qclass_offset + 1] = 3; // CH
        assert!(parse_response(&qclass, 0x1234, "example.com", RecordType::A).is_err());

        // CNAME whose rdata name spills past rdlen into trailing
        // bytes that are present in the packet.
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        encode_name(&mut out, "example.com").unwrap();
        out.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&5u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // rdlen = 1
        out.push(3); // label length 3, but rdata ends here
        out.extend_from_slice(b"www");
        out.push(0);
        assert!(parse_response(&out, 0x1234, "example.com", RecordType::Cname).is_err());
        // Same packet with an honest rdlen parses.
        let rdlen_offset = out.len() - 7;
        out[rdlen_offset] = 0;
        out[rdlen_offset + 1] = 5;
        let parsed = parse_response(&out, 0x1234, "example.com", RecordType::Cname).unwrap();
        assert_eq!(parsed.answers[0].data, RData::Name("www".into()));
    }

    #[test]
    fn rejects_non_utf8_labels_that_lossy_decode_would_expand() {
        // Fuzz crash-e7dc405f shape: labels of invalid-UTF-8 bytes
        // whose wire total is inside the 255-byte cap but whose
        // lossy decode (3-byte U+FFFD per invalid byte) blew past
        // it. The parser must reject, never return a >255 name.
        let build = |owner_labels: &[&[u8]]| {
            let mut out = Vec::new();
            out.extend_from_slice(&0x1234u16.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            encode_name(&mut out, "example.com").unwrap();
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            for label in owner_labels {
                out.push(label.len() as u8);
                out.extend_from_slice(label);
            }
            out.push(0);
            out.extend_from_slice(&1u16.to_be_bytes()); // A
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[192, 0, 2, 1]);
            out
        };
        let invalid = [0xffu8; 63];
        let packet = build(&[&invalid, &invalid, &invalid, &[0xff; 50]]);
        let error = parse_response(&packet, 0x1234, "example.com", RecordType::A).unwrap_err();
        assert!(error.contains("UTF-8"), "unexpected error: {error}");
        // A near-cap valid name still parses and stays within 255.
        let valid = [b'a'; 63];
        let packet = build(&[&valid, &valid, &valid, &[b'a'; 61]]);
        let parsed = parse_response(&packet, 0x1234, "example.com", RecordType::A).unwrap();
        assert_eq!(parsed.answers[0].name.len(), 253);
    }

    #[test]
    fn cname_chain_follows() {
        let answers = vec![
            Record {
                name: "www.example.com".into(),
                record_type: RecordType::Cname,
                ttl: 60,
                data: RData::Name("example.com".into()),
            },
            Record {
                name: "example.com".into(),
                record_type: RecordType::A,
                ttl: 60,
                data: RData::A(Ipv4Addr::new(192, 0, 2, 9)),
            },
        ];
        let resolved = follow_cnames(&answers, "www.example.com", RecordType::A);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].data, RData::A(Ipv4Addr::new(192, 0, 2, 9)));
    }

    #[test]
    fn cname_chain_ttl_caps_cached_answer() {
        // The A record may live an hour, but the CNAME pointing at
        // it expires in 5s: caching the answer for the A TTL would
        // keep resolving through a target the zone has withdrawn.
        // Effective TTL of a chain is the minimum along it.
        let answers = vec![
            Record {
                name: "www.example.com".into(),
                record_type: RecordType::Cname,
                ttl: 5,
                data: RData::Name("example.com".into()),
            },
            Record {
                name: "example.com".into(),
                record_type: RecordType::A,
                ttl: 3600,
                data: RData::A(Ipv4Addr::new(192, 0, 2, 9)),
            },
        ];
        let resolved = follow_cnames(&answers, "www.example.com", RecordType::A);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].ttl, 5);
    }

    #[test]
    fn rejects_malformed_typed_rdata_lengths() {
        // A known type with the wrong rdlen (A != 4, AAAA != 16,
        // MX < 3, SRV < 7) is malformed, not an Unknown record:
        // keeping the typed record_type would let follow_cnames
        // return it as a valid answer and cache_positive cache it,
        // so resolve() reports success with no usable address.
        let build = |qtype: u16, rdata: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&0x1234u16.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            encode_name(&mut out, "example.com").unwrap();
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
            out
        };
        // A with 5 rdata bytes, AAAA with 4, MX with 2, SRV with 6.
        assert!(parse_response(
            &build(1, &[192, 0, 2, 1, 99]),
            0x1234,
            "example.com",
            RecordType::A
        )
        .is_err());
        assert!(parse_response(
            &build(28, &[192, 0, 2, 1]),
            0x1234,
            "example.com",
            RecordType::Aaaa
        )
        .is_err());
        assert!(
            parse_response(&build(15, &[0, 10]), 0x1234, "example.com", RecordType::Mx).is_err()
        );
        assert!(parse_response(
            &build(33, &[0, 1, 0, 1, 0, 80]),
            0x1234,
            "example.com",
            RecordType::Srv
        )
        .is_err());
        // Honest lengths still parse.
        assert!(parse_response(
            &build(1, &[192, 0, 2, 1]),
            0x1234,
            "example.com",
            RecordType::A
        )
        .is_ok());
    }

    #[test]
    fn rejects_trailing_bytes_in_name_rdata() {
        // The name in CNAME/MX/SRV rdata must consume rdlen exactly:
        // garbage after the terminating root zero (or pointer) is a
        // malformed record, not a valid answer to cache.
        let build = |qtype: u16, rdata: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&0x1234u16.to_be_bytes());
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            encode_name(&mut out, "example.com").unwrap();
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
            out
        };
        let mut target = Vec::new();
        encode_name(&mut target, "target.example.com").unwrap();
        let mut cname = target.clone();
        cname.push(0xee);
        assert!(
            parse_response(&build(5, &cname), 0x1234, "example.com", RecordType::Cname).is_err()
        );
        let mut mx = vec![0, 10];
        mx.extend_from_slice(&target);
        mx.push(0xee);
        assert!(parse_response(&build(15, &mx), 0x1234, "example.com", RecordType::Mx).is_err());
        let mut srv = vec![0, 1, 0, 1, 0, 80];
        srv.extend_from_slice(&target);
        srv.push(0xee);
        assert!(parse_response(&build(33, &srv), 0x1234, "example.com", RecordType::Srv).is_err());
        // Exact-length rdata still parses.
        assert!(
            parse_response(&build(5, &target), 0x1234, "example.com", RecordType::Cname).is_ok()
        );
    }
}
