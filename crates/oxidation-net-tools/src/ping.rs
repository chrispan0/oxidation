//! `ping`: ICMP echo, iputils-compatible surface.
//!
//! Privilege model, stated plainly: this uses the kernel's
//! unprivileged ICMP *datagram* (ping) socket —
//! `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` — never a raw
//! socket, never setuid, never file capabilities. The kernel
//! allows that socket only to groups listed in
//! `net.ipv4.ping_group_range` (kernel default `1 0`, nobody);
//! PID 1 writes the admin group into that sysctl at boot
//! (`crates/oxidation-init/src/pure.rs`), and the SELinux policy
//! already grants `admin_t` the `icmp_socket` class. The kernel
//! owns the ICMP identifier and checksum on a datagram ping
//! socket; this code owns sequence numbers, timing and output.
//!
//! Name resolution: IP literal, then `/etc/hosts`, then the
//! in-tree DNS stub resolver (A, then AAAA; `-6` reverses the
//! preference). Reply lines print the address, not a reverse
//! name (iputils `-n` behaviour). ICMP error messages
//! (destination unreachable and friends) arrive on the socket
//! error queue, which this alpha does not read: an unreachable
//! host shows as packet loss, not a per-packet error line.
//!
//! Reply wait: `poll(2)` against a deadline, then a
//! non-blocking `recvmsg` — never `SO_RCVTIMEO`. Measured
//! 2026-12-29 in-guest under SELinux enforcing: when the
//! policy denied `setopt` on the icmp socket, the ignored
//! `SO_RCVTIMEO` failure left a blocking `recvmsg` waiting
//! forever after the first reply. The policy grant was fixed
//! separately; the poll wait removes the fragility class, so
//! no setsockopt failure can hang ping. The TTL/hop-limit
//! setsockopt stays best-effort: failure only loses `ttl=`.

use std::collections::HashMap;
use std::io::IoSliceMut;
use std::net::{IpAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{
    recvmsg, sendto, setsockopt, socket, sockopt, AddressFamily, ControlMessageOwned, MsgFlags,
    SockFlag, SockProtocol, SockType, SockaddrIn, SockaddrIn6, SockaddrStorage,
};
use oxidation_net::dns::{RData, RecordType, Resolver};

use crate::resolv::{entropy, load_hosts_lookup, load_resolv_conf};

const USAGE: &str = "Usage: ping [options] destination\n\nOptions:\n  -c <count>     stop after <count> echo requests\n  -i <interval>  seconds between requests (default 1)\n  -W <timeout>   seconds to wait for each reply (default: max(interval, 1))\n  -s <size>      payload bytes per request (default 56)\n  -4             use IPv4\n  -6             use IPv6\n  -n             numeric output only (always on; accepted for compat)\n  -q             quiet: summary only\n  -h, --help     display this help\n";

#[derive(Debug)]
struct Options {
    count: Option<u64>,
    interval: Duration,
    timeout: Option<Duration>,
    size: usize,
    family: Option<bool>, // Some(true) = IPv4, Some(false) = IPv6
    quiet: bool,
    destination: String,
}

fn parse_args(args: &[String]) -> Result<Options, i32> {
    let mut opts = Options {
        count: None,
        interval: Duration::from_secs(1),
        timeout: None,
        size: 56,
        family: None,
        quiet: false,
        destination: String::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| -> Result<&String, i32> {
            iter.next().ok_or_else(|| {
                eprintln!("ping: option requires an argument -- '{name}'");
                2
            })
        };
        match arg.as_str() {
            "-c" => {
                let raw = value("c")?;
                opts.count = Some(raw.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                    eprintln!("ping: bad number of packets to transmit: '{raw}'");
                    2
                })?);
            }
            "-i" => {
                let raw = value("i")?;
                let secs = raw
                    .parse::<f64>()
                    .ok()
                    .filter(|s| *s > 0.0)
                    .ok_or_else(|| {
                        eprintln!("ping: bad timing interval: '{raw}'");
                        2
                    })?;
                opts.interval = Duration::from_secs_f64(secs);
            }
            "-W" => {
                let raw = value("W")?;
                let secs = raw
                    .parse::<f64>()
                    .ok()
                    .filter(|s| *s > 0.0)
                    .ok_or_else(|| {
                        eprintln!("ping: bad linger time: '{raw}'");
                        2
                    })?;
                opts.timeout = Some(Duration::from_secs_f64(secs));
            }
            "-s" => {
                let raw = value("s")?;
                opts.size = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n <= 65507)
                    .ok_or_else(|| {
                        eprintln!("ping: bad packet size: '{raw}'");
                        2
                    })?;
            }
            "-4" => opts.family = Some(true),
            "-6" => opts.family = Some(false),
            "-n" => {}
            "-q" => opts.quiet = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return Err(0);
            }
            other if other.starts_with('-') && other.len() > 1 => {
                eprintln!("ping: unrecognized option '{other}'");
                eprint!("{USAGE}");
                return Err(2);
            }
            other => {
                if !opts.destination.is_empty() {
                    eprintln!("ping: only one destination is supported");
                    return Err(2);
                }
                opts.destination = other.to_string();
            }
        }
    }
    if opts.destination.is_empty() {
        eprint!("{USAGE}");
        return Err(2);
    }
    Ok(opts)
}

/// Resolve the destination: literal, /etc/hosts, then DNS.
fn resolve(destination: &str, family: Option<bool>) -> Result<IpAddr, String> {
    if let Ok(ip) = destination.parse::<IpAddr>() {
        if family.is_some_and(|want_v4| ip.is_ipv4() != want_v4) {
            return Err(format!(
                "{destination} is not an IPv{} address",
                if family == Some(true) { 4 } else { 6 }
            ));
        }
        return Ok(ip);
    }
    if let Some(ip) = load_hosts_lookup(destination, family) {
        return Ok(ip);
    }
    let conf = load_resolv_conf();
    if conf.nameservers.is_empty() {
        return Err(format!(
            "{destination}: no DNS servers configured in /etc/resolv.conf"
        ));
    }
    let mut resolver =
        Resolver::new(conf.nameservers, entropy()).with_search_domains(conf.search_domains);
    let order: &[RecordType] = match family {
        Some(true) => &[RecordType::A],
        Some(false) => &[RecordType::Aaaa],
        None => &[RecordType::A, RecordType::Aaaa],
    };
    let mut last_error = String::new();
    for record_type in order {
        match resolver.resolve(destination, *record_type) {
            Ok(records) => {
                for record in records {
                    match record.data {
                        RData::A(ip) => return Ok(IpAddr::V4(ip)),
                        RData::Aaaa(ip) => return Ok(IpAddr::V6(ip)),
                        _ => {}
                    }
                }
            }
            Err(error) => last_error = error,
        }
    }
    Err(format!("{destination}: {last_error}"))
}

fn echo_packet(ipv4: bool, seq: u16, size: usize) -> Vec<u8> {
    let mut packet = vec![0u8; 8 + size];
    packet[0] = if ipv4 { 8 } else { 128 }; // echo request
                                            // Code 0, checksum 0 and identifier 0: on a datagram ping
                                            // socket the kernel fills identifier and checksum itself.
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    for (index, byte) in packet[8..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    packet
}

/// Parse an ICMP echo reply: (sequence, payload length) when the
/// packet is an echo reply for our family.
fn parse_reply(ipv4: bool, packet: &[u8]) -> Option<(u16, usize)> {
    if packet.len() < 8 {
        return None;
    }
    let expected_type = if ipv4 { 0 } else { 129 };
    if packet[0] != expected_type || packet[1] != 0 {
        return None;
    }
    let seq = u16::from_be_bytes([packet[6], packet[7]]);
    Some((seq, packet.len() - 8))
}

struct Stats {
    transmitted: u64,
    received: u64,
    duplicates: u64,
    rtts_ms: Vec<f64>,
}

impl Stats {
    fn summary(&self, destination: &str, elapsed: Duration) {
        println!("\n--- {destination} ping statistics ---");
        let loss = (self.transmitted - self.received.min(self.transmitted))
            .checked_mul(100)
            .and_then(|lost| lost.checked_div(self.transmitted))
            .unwrap_or(0);
        let dup = if self.duplicates > 0 {
            format!("+{} duplicates, ", self.duplicates)
        } else {
            String::new()
        };
        println!(
            "{} packets transmitted, {} received, {}{}% packet loss, time {}ms",
            self.transmitted,
            self.received,
            dup,
            loss,
            elapsed.as_millis()
        );
        if !self.rtts_ms.is_empty() {
            let min = self.rtts_ms.iter().copied().fold(f64::INFINITY, f64::min);
            let max = self.rtts_ms.iter().copied().fold(0.0, f64::max);
            let avg = self.rtts_ms.iter().sum::<f64>() / self.rtts_ms.len() as f64;
            let variance = self
                .rtts_ms
                .iter()
                .map(|rtt| (rtt - avg).powi(2))
                .sum::<f64>()
                / self.rtts_ms.len() as f64;
            println!(
                "rtt min/avg/max/mdev = {min:.3}/{avg:.3}/{max:.3}/{:.3} ms",
                variance.sqrt()
            );
        }
    }
}

/// Wait up to `wait` for `fd` to become readable.
/// `Ok(false)` is the deadline expiring (or Ctrl-C); POLLERR /
/// POLLHUP count as readable so the following `recvmsg`
/// reports the real error instead of the wait masking it as a
/// timeout. The remaining time is recomputed after every
/// wakeup, so EINTR and spurious wakeups can never extend
/// the deadline — and no setsockopt is involved, so a denied
/// `SO_RCVTIMEO` cannot hang the wait (see module docs).
fn wait_readable(
    fd: BorrowedFd<'_>,
    wait: Duration,
    interrupted: &AtomicBool,
) -> Result<bool, Errno> {
    let deadline = Instant::now() + wait;
    loop {
        if interrupted.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        // PollTimeout is whole milliseconds; round up so a
        // sub-millisecond remainder still waits, cap at the
        // largest timeout poll(2) accepts.
        let millis = remaining.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32;
        let timeout = PollTimeout::try_from(millis).unwrap_or(PollTimeout::ZERO);
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
        match poll(&mut fds, timeout) {
            Ok(0) => continue,
            Ok(_) => {
                let revents = fds[0].revents().unwrap_or(PollFlags::empty());
                if revents.intersects(PollFlags::POLLIN | PollFlags::POLLERR | PollFlags::POLLHUP) {
                    return Ok(true);
                }
                if revents.contains(PollFlags::POLLNVAL) {
                    return Err(Errno::EBADF);
                }
                continue;
            }
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error),
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let opts = match parse_args(args) {
        Ok(opts) => opts,
        Err(code) => return code,
    };
    let ip = match resolve(&opts.destination, opts.family) {
        Ok(ip) => ip,
        Err(error) => {
            eprintln!("ping: {error}");
            return 2;
        }
    };
    let ipv4 = ip.is_ipv4();
    let (family, protocol) = if ipv4 {
        (AddressFamily::Inet, SockProtocol::Icmp)
    } else {
        (AddressFamily::Inet6, SockProtocol::IcmpV6)
    };
    let fd = match socket(family, SockType::Datagram, SockFlag::empty(), protocol) {
        Ok(fd) => fd,
        Err(Errno::EPERM) | Err(Errno::EACCES) => {
            eprintln!(
                "ping: socket: Operation not permitted\n\
                 Unprivileged ping needs net.ipv4.ping_group_range to include\n\
                 your group; PID 1 sets it to the admin group at boot. Check\n\
                 /proc/sys/net/ipv4/ping_group_range and your groups (id)."
            );
            return 2;
        }
        Err(error) => {
            eprintln!("ping: socket: {error}");
            return 2;
        }
    };
    // Ask for the reply TTL/hop-limit ancillary data iputils
    // prints; failure only loses the ttl= field.
    if ipv4 {
        let _ = setsockopt(&fd, sockopt::Ipv4RecvTtl, &true);
    } else {
        let _ = setsockopt(&fd, sockopt::Ipv6RecvHopLimit, &true);
    }

    let interrupted = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&interrupted));

    let timeout = opts
        .timeout
        .unwrap_or_else(|| opts.interval.max(Duration::from_secs(1)));
    println!(
        "PING {} ({}) {}({}) bytes of data.",
        opts.destination,
        ip,
        opts.size,
        opts.size + if ipv4 { 28 } else { 48 }
    );

    let start = Instant::now();
    let mut stats = Stats {
        transmitted: 0,
        received: 0,
        duplicates: 0,
        rtts_ms: Vec::new(),
    };
    let mut outstanding: HashMap<u16, Instant> = HashMap::new();
    let mut answered: HashMap<u16, ()> = HashMap::new();
    let mut seq: u16 = 0;
    let mut next_send = Instant::now();

    loop {
        if interrupted.load(Ordering::Relaxed) {
            break;
        }
        let sending_done = opts.count.is_some_and(|count| stats.transmitted >= count);
        if sending_done && outstanding.is_empty() {
            break;
        }
        let now = Instant::now();
        if !sending_done && now >= next_send {
            seq = seq.wrapping_add(1);
            let packet = echo_packet(ipv4, seq, opts.size);
            let sent = match ip {
                IpAddr::V4(v4) => sendto(
                    fd.as_raw_fd(),
                    &packet,
                    &SockaddrIn::from(SocketAddrV4::new(v4, 0)),
                    MsgFlags::empty(),
                ),
                IpAddr::V6(v6) => sendto(
                    fd.as_raw_fd(),
                    &packet,
                    &SockaddrIn6::from(SocketAddrV6::new(v6, 0, 0, 0)),
                    MsgFlags::empty(),
                ),
            };
            match sent {
                Ok(_) => {
                    stats.transmitted += 1;
                    outstanding.insert(seq, Instant::now());
                }
                Err(error) => {
                    eprintln!("ping: send: {error}");
                    stats.transmitted += 1;
                }
            }
            next_send = Instant::now() + opts.interval;
            continue;
        }

        // Wait for a reply until the next send or the oldest
        // outstanding deadline, whichever comes first.
        let mut wait = timeout;
        if !sending_done {
            wait = wait.min(next_send.saturating_duration_since(now));
        }
        if let Some(oldest) = outstanding.values().min() {
            wait = wait.min((*oldest + timeout).saturating_duration_since(now));
        }
        if wait.is_zero() {
            // Expire overdue sequences and loop to send/expire.
            outstanding.retain(|_, sent_at| sent_at.elapsed() < timeout);
            if sending_done && outstanding.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        match wait_readable(fd.as_fd(), wait, &interrupted) {
            Ok(true) => {}
            Ok(false) => {
                outstanding.retain(|_, sent_at| sent_at.elapsed() < timeout);
                continue;
            }
            Err(error) => {
                eprintln!("ping: poll: {error}");
                break;
            }
        }

        let mut buffer = vec![0u8; 8 + opts.size.max(64) + 1024];
        let mut iov = [IoSliceMut::new(&mut buffer)];
        let mut cmsg = nix::cmsg_space!(i32);
        // MSG_DONTWAIT: poll said readable, but the receive
        // must never block even if that readiness was spurious
        // or an error-queue wakeup with nothing to read.
        match recvmsg::<SockaddrStorage>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(message) => {
                let bytes = message.bytes;
                let ttl = message.cmsgs().ok().and_then(|mut cmsgs| {
                    cmsgs.find_map(|cmsg| match cmsg {
                        ControlMessageOwned::Ipv4Ttl(ttl) => Some(ttl),
                        ControlMessageOwned::Ipv6HopLimit(ttl) => Some(ttl),
                        _ => None,
                    })
                });
                let Some((reply_seq, _payload)) = parse_reply(ipv4, &buffer[..bytes]) else {
                    continue;
                };
                if let Some(sent_at) = outstanding.remove(&reply_seq) {
                    let rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                    stats.received += 1;
                    stats.rtts_ms.push(rtt_ms);
                    answered.insert(reply_seq, ());
                    if !opts.quiet {
                        let ttl_field = ttl.map(|t| format!(" ttl={t}")).unwrap_or_default();
                        println!(
                            "{bytes} bytes from {ip}: icmp_seq={reply_seq}{ttl_field} time={rtt_ms:.3} ms"
                        );
                    }
                } else if answered.contains_key(&reply_seq) {
                    stats.duplicates += 1;
                    if !opts.quiet {
                        println!("{bytes} bytes from {ip}: icmp_seq={reply_seq} (DUP!)");
                    }
                }
            }
            Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                outstanding.retain(|_, sent_at| sent_at.elapsed() < timeout);
            }
            Err(error) => {
                eprintln!("ping: recv: {error}");
                break;
            }
        }
    }

    stats.summary(&opts.destination, start.elapsed());
    if stats.received > 0 {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_packet_shape() {
        let packet = echo_packet(true, 7, 56);
        assert_eq!(packet.len(), 64);
        assert_eq!(packet[0], 8);
        assert_eq!(&packet[6..8], &7u16.to_be_bytes());
        let packet6 = echo_packet(false, 1, 0);
        assert_eq!(packet6[0], 128);
        assert_eq!(packet6.len(), 8);
    }

    #[test]
    fn reply_parsing() {
        let mut reply = echo_packet(true, 42, 56);
        reply[0] = 0;
        assert_eq!(parse_reply(true, &reply), Some((42, 56)));
        // A request is not a reply; truncated packets are ignored.
        assert_eq!(parse_reply(true, &echo_packet(true, 1, 56)), None);
        assert_eq!(parse_reply(true, &[0, 0, 0]), None);
    }

    #[test]
    fn wait_readable_times_out_and_wakes() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;
        let (mut writer, reader) = UnixStream::pair().expect("socketpair");
        let interrupted = AtomicBool::new(false);
        // Nothing to read: the deadline expires, no hang.
        let started = Instant::now();
        assert_eq!(
            wait_readable(reader.as_fd(), Duration::from_millis(30), &interrupted),
            Ok(false)
        );
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(started.elapsed() < Duration::from_secs(2));
        // Data ready: readable at once.
        writer.write_all(b"x").expect("write");
        assert_eq!(
            wait_readable(reader.as_fd(), Duration::from_secs(5), &interrupted),
            Ok(true)
        );
        // Ctrl-C flag set: returns at once instead of waiting
        // out the deadline.
        let interrupted = AtomicBool::new(true);
        let started = Instant::now();
        assert_eq!(
            wait_readable(reader.as_fd(), Duration::from_secs(5), &interrupted),
            Ok(false)
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn arg_parsing() {
        let args: Vec<String> = ["-c", "3", "-i", "0.5", "127.0.0.1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts = parse_args(&args).expect("valid args");
        assert_eq!(opts.count, Some(3));
        assert_eq!(opts.destination, "127.0.0.1");
        assert!(parse_args(&["-c".to_string()]).is_err());
        assert!(parse_args(&[]).is_err());
    }
}
