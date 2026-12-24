//! `oxidation-netd`: Pure network daemon CLI.
//!
//! Subcommands are deliberately small and scriptable; the long-running
//! supervisor loop (carrier watch -> DHCP -> apply -> renew) is the
//! init track's integration point and reuses these exact code paths.
//!
//!   oxidation-netd interfaces
//!   oxidation-netd dhcp --iface eth0 [--server IP:PORT] [--bind IP:PORT]
//!                        [--apply] [--resolv-conf PATH]
//!   oxidation-netd dns NAME [--server IP] [--type A|AAAA|...]
//!   oxidation-netd link-apply --iface NAME --address IP/PREFIX
//!                        [--gateway IP]   (netns proof / static config)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use oxidation_net::dhcp::{Client, ClientConfig, UdpTransport};
use oxidation_net::dns::{render_resolv_conf, RecordType, Resolver};
use oxidation_net::link::{discover_interfaces, plan_from_lease, Interface, NetlinkExecutor, Step};

const USAGE: &str = "\
oxidation-netd — Oxidation Pure network stack (DHCP + DNS + link)

USAGE:
  oxidation-netd interfaces
  oxidation-netd dhcp --iface NAME [--server IP:PORT] [--bind IP:PORT]
                      [--hostname NAME] [--apply] [--resolv-conf PATH]
  oxidation-netd dns NAME [--server IP] [--type A|AAAA|CNAME|MX|TXT|SRV|PTR]
  oxidation-netd link-apply --iface NAME --address IP/PREFIX [--gateway IP]
  oxidation-netd --version

dhcp without --apply is a dry run: it acquires and prints the lease
and the link plan, changing nothing. --server defaults to broadcast
255.255.255.255:67 with bind 0.0.0.0:68 (needs privilege); the proof
harness passes a unicast test server instead.
";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn entropy() -> u64 {
    // /dev/urandom via std; fall back to time+pid mixing. Used for
    // DHCP xid / DNS id unpredictability, not for keys.
    let mut bytes = [0u8; 8];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if file.read_exact(&mut bytes).is_ok() {
            return u64::from_ne_bytes(bytes);
        }
    }
    now_unix() ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

fn find_interface(name: &str) -> Result<Interface, String> {
    discover_interfaces(Path::new("/sys/class/net"))
        .into_iter()
        .find(|iface| iface.name == name)
        .ok_or_else(|| format!("interface {name} not found"))
}

fn cmd_interfaces() -> Result<(), String> {
    for iface in discover_interfaces(Path::new("/sys/class/net")) {
        let mac = iface
            .mac
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        println!(
            "{} index={} mac={} state={} carrier={} mtu={} wireless={} dhcp_candidate={}",
            iface.name,
            iface.index,
            mac,
            iface.operstate,
            iface.carrier,
            iface.mtu,
            iface.wireless,
            iface.dhcp_candidate()
        );
    }
    Ok(())
}

fn cmd_dhcp(args: &[String]) -> Result<(), String> {
    let iface_name = flag_value(args, "--iface").ok_or("--iface NAME is required")?;
    let iface = find_interface(&iface_name)?;
    if iface.wireless {
        return Err(format!(
            "{iface_name} is wireless: Pure has no Rust WPA supplicant yet \
             (see docs/pure-network-ssh.md Wi-Fi gap); DHCP cannot start \
             until association exists"
        ));
    }
    let server: SocketAddr = flag_value(args, "--server")
        .unwrap_or_else(|| "255.255.255.255:67".into())
        .parse()
        .map_err(|_| "bad --server IP:PORT")?;
    let bind: SocketAddr = flag_value(args, "--bind")
        .unwrap_or_else(|| "0.0.0.0:68".into())
        .parse()
        .map_err(|_| "bad --bind IP:PORT")?;
    let transport = UdpTransport::new(bind, server)?;
    let mut client = Client::new(
        transport,
        ClientConfig {
            mac: iface.mac,
            hostname: flag_value(args, "--hostname"),
            ..ClientConfig::default()
        },
        entropy(),
    );
    let lease = client.acquire(now_unix())?;
    println!("address={}/{}", lease.address, lease.prefix_len);
    println!(
        "routers={}",
        lease
            .routers
            .iter()
            .map(Ipv4Addr::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!(
        "dns={}",
        lease
            .dns_servers
            .iter()
            .map(Ipv4Addr::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    if let Some(domain) = &lease.domain {
        println!("domain={domain}");
    }
    println!("server={}", lease.server);
    println!(
        "lease_secs={} t1_secs={} t2_secs={} renew_at={} expires={}",
        lease.lease_secs,
        lease.t1_secs,
        lease.t2_secs,
        lease.renew_at_unix(),
        lease.expires_unix()
    );
    let plan = plan_from_lease(&iface, &lease);
    for step in &plan {
        println!("plan: {}", step.describe());
    }
    if args.iter().any(|arg| arg == "--apply") {
        let mut executor = NetlinkExecutor::new()?;
        executor.apply_plan(&plan)?;
        println!("applied=yes");
    } else {
        println!("applied=no (dry run; pass --apply)");
    }
    if let Some(path) = flag_value(args, "--resolv-conf") {
        let servers: Vec<IpAddr> = lease.dns_servers.iter().copied().map(IpAddr::V4).collect();
        let domains: Vec<String> = lease.domain.iter().cloned().collect();
        std::fs::write(&path, render_resolv_conf(&servers, &domains))
            .map_err(|e| format!("write {path}: {e}"))?;
        println!("resolv_conf={path}");
    }
    Ok(())
}

fn cmd_dns(args: &[String]) -> Result<(), String> {
    let name = args
        .iter()
        .find(|arg| !arg.starts_with("--"))
        .ok_or("dns NAME is required")?
        .clone();
    let server_text = flag_value(args, "--server").unwrap_or_else(|| "1.1.1.1".into());
    let server: SocketAddr = match server_text.parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(_) => server_text
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, 53))
            .map_err(|_| "bad --server IP[:PORT]")?,
    };
    let record_type = match flag_value(args, "--type").as_deref() {
        None | Some("A") => RecordType::A,
        Some("AAAA") => RecordType::Aaaa,
        Some("CNAME") => RecordType::Cname,
        Some("MX") => RecordType::Mx,
        Some("TXT") => RecordType::Txt,
        Some("SRV") => RecordType::Srv,
        Some("PTR") => RecordType::Ptr,
        Some(other) => return Err(format!("unsupported --type {other}")),
    };
    let mut resolver = Resolver::with_socket_addrs(vec![server], entropy());
    for record in resolver.resolve(&name, record_type)? {
        println!(
            "{} {:?} ttl={} {:?}",
            record.name, record.record_type, record.ttl, record.data
        );
    }
    Ok(())
}

fn cmd_link_apply(args: &[String]) -> Result<(), String> {
    let iface_name = flag_value(args, "--iface").ok_or("--iface NAME is required")?;
    let iface = find_interface(&iface_name)?;
    let address_text = flag_value(args, "--address").ok_or("--address IP/PREFIX is required")?;
    let (address, prefix) = address_text
        .split_once('/')
        .ok_or("--address must be IP/PREFIX")?;
    let address: Ipv4Addr = address.parse().map_err(|_| "bad --address IP")?;
    let prefix_len: u8 = prefix.parse().map_err(|_| "bad --address PREFIX")?;
    if prefix_len > 32 {
        return Err("prefix must be <= 32".into());
    }
    let mut steps = vec![
        Step::LinkUp {
            index: iface.index,
            name: iface.name.clone(),
        },
        Step::AddAddress {
            index: iface.index,
            name: iface.name.clone(),
            address,
            prefix_len,
            broadcast: None,
        },
    ];
    if let Some(gateway) = flag_value(args, "--gateway") {
        steps.push(Step::AddDefaultRoute {
            index: iface.index,
            name: iface.name.clone(),
            gateway: gateway.parse().map_err(|_| "bad --gateway IP")?,
        });
    }
    let mut executor = NetlinkExecutor::new()?;
    for step in &steps {
        executor.apply(step)?;
        println!("applied: {}", step.describe());
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") || args.is_empty() {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" {
        println!("oxidation-netd {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let result = match args[0].as_str() {
        "interfaces" => cmd_interfaces(),
        "dhcp" => cmd_dhcp(&args[1..]),
        "dns" => cmd_dns(&args[1..]),
        "link-apply" => cmd_link_apply(&args[1..]),
        other => Err(format!("unknown subcommand {other}\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oxidation-netd: {error}");
            ExitCode::FAILURE
        }
    }
}
