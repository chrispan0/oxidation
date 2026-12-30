//! `ss`: socket listing from `/proc/net/{tcp,tcp6,udp,udp6,unix}`,
//! iproute2-shaped for the forms an operator reaches for first
//! (`ss -tlnp`, `ss -tuln`, `ss -x`, `ss -s`). No netlink and no
//! privilege: the kernel's proc tables are the source, so the
//! listing is exactly what the kernel reports, and `-p` process
//! names appear only for sockets this user may inspect (the same
//! limit iproute2 has without CAP_NET_ADMIN). Names are never
//! resolved: output is numeric, like `ss -n` (stated divergence;
//! there is no service-name database in the guest to resolve
//! against). Filter expressions (`ss state established`) are
//! refused by name.

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

const USAGE: &str = "Usage: ss [-t] [-u] [-x] [-l] [-a] [-n] [-p] [-4] [-6] [-s]\n\nList sockets from /proc/net. -t TCP, -u UDP, -x Unix,\n-l listening only, -a all (listening and connected),\n-n numeric (always; no name database in the guest),\n-p show owning process where visible, -4/-6 one family,\n-s summary counts. Default: connected TCP and UDP.\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub netid: &'static str,
    pub state: String,
    pub recv_q: u64,
    pub send_q: u64,
    pub local: String,
    pub peer: String,
    pub inode: u64,
}

fn tcp_state(code: u8) -> &'static str {
    match code {
        1 => "ESTAB",
        2 => "SYN-SENT",
        3 => "SYN-RECV",
        4 => "FIN-WAIT-1",
        5 => "FIN-WAIT-2",
        6 => "TIME-WAIT",
        7 => "CLOSE",
        8 => "CLOSE-WAIT",
        9 => "LAST-ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW-SYN-RECV",
        _ => "UNKNOWN",
    }
}

fn parse_v4(hex: &str) -> Option<Ipv4Addr> {
    let value = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(value.to_le_bytes()))
}

fn parse_v6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let value = u32::from_str_radix(&hex[word * 8..word * 8 + 8], 16).ok()?;
        bytes[word * 4..word * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

fn format_endpoint(addr_hex: &str, port_hex: &str, v6: bool) -> Option<String> {
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let port_text = if port == 0 {
        "*".to_string()
    } else {
        port.to_string()
    };
    if v6 {
        let ip = parse_v6(addr_hex)?;
        Some(format!("[{ip}]:{port_text}"))
    } else {
        let ip = parse_v4(addr_hex)?;
        Some(format!("{ip}:{port_text}"))
    }
}

/// Parse one `/proc/net/{tcp,udp}{,6}` table. Columns used:
/// local_address rem_address st tx_queue:rx_queue ... inode
/// (field 10). Malformed lines are skipped, never fatal.
pub fn parse_inet_table(text: &str, netid: &'static str, v6: bool) -> Vec<Socket> {
    let mut sockets = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let (Some((local_addr, local_port)), Some((peer_addr, peer_port))) =
            (fields[1].split_once(':'), fields[2].split_once(':'))
        else {
            continue;
        };
        let (Some(local), Some(peer)) = (
            format_endpoint(local_addr, local_port, v6),
            format_endpoint(peer_addr, peer_port, v6),
        ) else {
            continue;
        };
        let code = u8::from_str_radix(fields[3], 16).unwrap_or(0);
        let state = if netid == "udp" {
            match code {
                1 => "ESTAB".to_string(),
                7 => "UNCONN".to_string(),
                _ => tcp_state(code).to_string(),
            }
        } else {
            tcp_state(code).to_string()
        };
        let (send_q, recv_q) = match fields[4].split_once(':') {
            Some((tx, rx)) => (
                u64::from_str_radix(tx, 16).unwrap_or(0),
                u64::from_str_radix(rx, 16).unwrap_or(0),
            ),
            None => (0, 0),
        };
        sockets.push(Socket {
            netid,
            state,
            recv_q,
            send_q,
            local,
            peer,
            inode: fields[9].parse().unwrap_or(0),
        });
    }
    sockets
}

/// Parse `/proc/net/unix`: Num RefCount Protocol Flags Type St
/// Inode [Path]. Flags bit 16 is SO_ACCEPTCON (listening).
pub fn parse_unix_table(text: &str) -> Vec<Socket> {
    let mut sockets = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 {
            continue;
        }
        let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
        let kind = match fields[4] {
            "0001" => "u_str",
            "0002" => "u_dgr",
            "0005" => "u_seq",
            _ => "u_unk",
        };
        let state = if flags & 0x0001_0000 != 0 {
            "LISTEN"
        } else {
            match fields[5] {
                "01" => "UNCONN",
                "03" => "ESTAB",
                _ => "UNCONN",
            }
        };
        sockets.push(Socket {
            netid: kind,
            state: state.to_string(),
            recv_q: 0,
            send_q: 0,
            local: fields.get(7).unwrap_or(&"*").to_string(),
            peer: "*".to_string(),
            inode: fields[6].parse().unwrap_or(0),
        });
    }
    sockets
}

/// Map socket inode -> `users:(("name",pid=N,fd=M))` by walking
/// `/proc/<pid>/fd`. Unreadable processes are skipped silently,
/// which is the same visibility iproute2 has unprivileged.
fn process_map() -> HashMap<u64, String> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let pid = entry.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let name = fs::read_to_string(entry.path().join("comm"))
            .map(|text| text.trim().to_string())
            .unwrap_or_default();
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|value| value.parse::<u64>().ok())
            {
                let fd_number = fd.file_name().to_string_lossy().into_owned();
                map.entry(inode)
                    .or_insert_with(|| format!("users:((\"{name}\",pid={pid},fd={fd_number}))"));
            }
        }
    }
    map
}

#[derive(Default)]
struct Options {
    tcp: bool,
    udp: bool,
    unix: bool,
    listening: bool,
    all: bool,
    processes: bool,
    v4_only: bool,
    v6_only: bool,
    summary: bool,
}

fn is_listening(socket: &Socket) -> bool {
    socket.state == "LISTEN" || socket.state == "UNCONN"
}

pub fn run(args: &[String]) -> i32 {
    let mut opts = Options::default();
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print!("{USAGE}");
            return 0;
        }
        if let Some(flags) = arg.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            for flag in flags.chars() {
                match flag {
                    't' => opts.tcp = true,
                    'u' => opts.udp = true,
                    'x' => opts.unix = true,
                    'l' => opts.listening = true,
                    'a' => opts.all = true,
                    'n' => {}
                    'p' => opts.processes = true,
                    '4' => opts.v4_only = true,
                    '6' => opts.v6_only = true,
                    's' => opts.summary = true,
                    other => {
                        eprintln!("ss: unsupported option '-{other}'");
                        eprint!("{USAGE}");
                        return 2;
                    }
                }
            }
        } else {
            eprintln!(
                "ss: filter expressions ('{arg}') are not supported; use -t/-u/-x with -l/-a"
            );
            return 2;
        }
    }
    if !opts.tcp && !opts.udp && !opts.unix {
        opts.tcp = true;
        opts.udp = true;
        if opts.all || opts.listening {
            opts.unix = true;
        }
    }

    let mut sockets: Vec<Socket> = Vec::new();
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    if opts.tcp {
        if !opts.v6_only {
            sockets.extend(parse_inet_table(&read("/proc/net/tcp"), "tcp", false));
        }
        if !opts.v4_only {
            sockets.extend(parse_inet_table(&read("/proc/net/tcp6"), "tcp", true));
        }
    }
    if opts.udp {
        if !opts.v6_only {
            sockets.extend(parse_inet_table(&read("/proc/net/udp"), "udp", false));
        }
        if !opts.v4_only {
            sockets.extend(parse_inet_table(&read("/proc/net/udp6"), "udp", true));
        }
    }
    if opts.unix {
        sockets.extend(parse_unix_table(&read("/proc/net/unix")));
    }

    if opts.summary {
        let tcp: Vec<&Socket> = sockets.iter().filter(|s| s.netid == "tcp").collect();
        let udp: Vec<&Socket> = sockets.iter().filter(|s| s.netid == "udp").collect();
        println!("Total: {}", sockets.len());
        println!(
            "TCP:   {} (estab {}, closed {}, listen {})",
            tcp.len(),
            tcp.iter().filter(|s| s.state == "ESTAB").count(),
            tcp.iter().filter(|s| s.state == "TIME-WAIT").count(),
            tcp.iter().filter(|s| s.state == "LISTEN").count()
        );
        println!("UDP:   {}", udp.len());
        return 0;
    }

    let shown: Vec<&Socket> = sockets
        .iter()
        .filter(|socket| {
            if opts.all {
                true
            } else if opts.listening {
                is_listening(socket)
            } else {
                !is_listening(socket)
            }
        })
        .collect();

    let processes = if opts.processes {
        process_map()
    } else {
        HashMap::new()
    };
    if opts.processes {
        println!("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process");
    } else {
        println!("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port");
    }
    for socket in shown {
        let base = format!(
            "{:<5} {:<10} {:<6} {:<6} {:<21} {:<21}",
            socket.netid, socket.state, socket.recv_q, socket.send_q, socket.local, socket.peer
        );
        if opts.processes {
            match processes.get(&socket.inode) {
                Some(process) => println!("{base} {process}"),
                None => println!("{base}"),
            }
        } else {
            println!("{base}");
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0200A8C0:C350 0100A8C0:01BB 01 00000000:00000002 00:00000000 00000000  1000        0 67890 2 0000000000000000 20 4 30 10 -1\n";

    #[test]
    fn parses_tcp_table() {
        let sockets = parse_inet_table(TCP, "tcp", false);
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].local, "127.0.0.1:22");
        assert_eq!(sockets[0].peer, "0.0.0.0:*");
        assert_eq!(sockets[0].state, "LISTEN");
        assert_eq!(sockets[0].inode, 12345);
        assert_eq!(sockets[1].local, "192.168.0.2:50000");
        assert_eq!(sockets[1].peer, "192.168.0.1:443");
        assert_eq!(sockets[1].state, "ESTAB");
        assert_eq!(sockets[1].recv_q, 2);
        assert_eq!(sockets[1].send_q, 0);
    }

    #[test]
    fn parses_udp_and_v6() {
        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 2 0000000000000000 0\n";
        let sockets = parse_inet_table(udp, "udp", true);
        assert_eq!(sockets[0].local, "[::]:5353");
        assert_eq!(sockets[0].state, "UNCONN");
        assert!(is_listening(&sockets[0]));
    }

    #[test]
    fn parses_unix_table() {
        let unix = "Num       RefCount Protocol Flags    Type St Inode Path\nffff8880: 00000002 00000000 00010000 0001 01 4242 /run/example.sock\nffff8881: 00000003 00000000 00000000 0002 01 4343\n";
        let sockets = parse_unix_table(unix);
        assert_eq!(sockets[0].netid, "u_str");
        assert_eq!(sockets[0].state, "LISTEN");
        assert_eq!(sockets[0].local, "/run/example.sock");
        assert_eq!(sockets[1].netid, "u_dgr");
        assert_eq!(sockets[1].state, "UNCONN");
        assert_eq!(sockets[1].local, "*");
    }
}
