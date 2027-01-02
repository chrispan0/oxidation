//! `oxidation-netd`: Pure network daemon CLI.
//!
//! Subcommands are deliberately small and scriptable. `dhcp
//! --supervise` is the long-running lease supervisor (acquire ->
//! apply -> T1 renew -> T2 rebind -> expiry re-acquire) that init
//! runs as a service; carrier watch stays with init, which restarts
//! netd on link changes.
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

use oxidation_net::dhcp::{
    renewal_action, renewal_retry_secs, Client, ClientConfig, Lease, LeaseError, RenewalAction,
    UdpTransport,
};
use oxidation_net::dns::{render_resolv_conf, RecordType, Resolver};
use oxidation_net::link::{
    discover_interfaces, plan_remove_lease, plan_transition, Interface, NetlinkExecutor, Step,
};

const USAGE: &str = "\
oxidation-netd — Oxidation Pure network stack (DHCP + DNS + link)

USAGE:
  oxidation-netd interfaces
  oxidation-netd dhcp --iface NAME [--server IP:PORT] [--bind IP:PORT]
                      [--hostname NAME] [--apply] [--resolv-conf PATH]
                      [--supervise [--max-renewals N]]
  oxidation-netd dns NAME [--server IP] [--type A|AAAA|CNAME|MX|TXT|SRV|PTR]
  oxidation-netd link-apply --iface NAME --address IP/PREFIX [--gateway IP]
  oxidation-netd --version

dhcp without --apply is a dry run: it acquires and prints the lease
and the link plan, changing nothing. --server defaults to broadcast
255.255.255.255:67 with bind 0.0.0.0:68 (needs privilege); the proof
harness passes a unicast test server instead. --supervise keeps the
lease alive: unicast renew at T1, broadcast rebind at T2, drop and
re-acquire on NAK or expiry, re-applying address/route/resolv.conf
on every lease. --max-renewals N exits after N successful
renew/rebind cycles (proof harness; default: run forever).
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

fn print_lease(event: &str, lease: &Lease) {
    println!(
        "event={event} address={}/{} server={} lease_secs={} t1_secs={} t2_secs={} renew_at={} expires={}",
        lease.address,
        lease.prefix_len,
        lease.server,
        lease.lease_secs,
        lease.t1_secs,
        lease.t2_secs,
        lease.renew_at_unix(),
        lease.expires_unix()
    );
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
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

fn apply_lease(
    iface: &Interface,
    old: Option<&Lease>,
    lease: &Lease,
    apply: bool,
    resolv_conf: Option<&str>,
) -> Result<(), String> {
    let plan = plan_transition(iface, old, lease);
    for step in &plan {
        println!("plan: {}", step.describe());
    }
    if apply {
        let mut executor = NetlinkExecutor::new()?;
        executor.apply_plan(&plan)?;
        println!("applied=yes");
    } else {
        println!("applied=no (dry run; pass --apply)");
    }
    if let Some(path) = resolv_conf {
        let servers: Vec<IpAddr> = lease.dns_servers.iter().copied().map(IpAddr::V4).collect();
        let domains: Vec<String> = lease.domain.iter().cloned().collect();
        std::fs::write(path, render_resolv_conf(&servers, &domains))
            .map_err(|e| format!("write {path}: {e}"))?;
        println!("resolv_conf={path}");
    }
    use std::io::Write;
    let _ = std::io::stdout().flush();
    Ok(())
}

/// DHCP gate for one interface. Wired interfaces always pass.
/// Wireless passes only with carrier, which on mac80211 means the
/// Rust WPA2 supplicant (oxidation-wpa, docs/pure-wifi-wpa2.md) has
/// associated and authorized the port; without carrier there is no
/// association and DHCP would only time out. The previous blanket
/// wireless refusal predated the supplicant and blocked the
/// hardware-proof harness (scripts/intel-wifi-hardware-proof.sh)
/// from leasing on an associated Intel card.
fn dhcp_gate(iface: &Interface) -> Result<(), String> {
    // Loopback, an unreadable ifindex (discovery falls back to 0),
    // and zero/multicast MACs can never hold a lease: DHCP would
    // go out with an unusable chaddr and --apply would encode
    // address/default-route steps for lo or interface 0.
    // dhcp_candidate() cannot be reused directly here because it
    // also excludes wireless, which associated cards must pass.
    if iface.loopback || iface.index == 0 || iface.mac == [0; 6] || iface.mac[0] & 1 == 1 {
        return Err(format!(
            "{} is not a DHCP-capable interface (loopback, missing ifindex, or unusable MAC)",
            iface.name
        ));
    }
    if iface.wireless && !iface.carrier {
        return Err(format!(
            "{} is wireless with no carrier: not associated yet — \
             start oxidation-wpa first (docs/pure-wifi-wpa2.md); \
             DHCP cannot start until association exists",
            iface.name
        ));
    }
    Ok(())
}

fn cmd_dhcp(args: &[String]) -> Result<(), String> {
    let iface_name = flag_value(args, "--iface").ok_or("--iface NAME is required")?;
    let iface = find_interface(&iface_name)?;
    dhcp_gate(&iface)?;
    let server: SocketAddr = flag_value(args, "--server")
        .unwrap_or_else(|| "255.255.255.255:67".into())
        .parse()
        .map_err(|_| "bad --server IP:PORT")?;
    let bind: SocketAddr = flag_value(args, "--bind")
        .unwrap_or_else(|| "0.0.0.0:68".into())
        .parse()
        .map_err(|_| "bad --bind IP:PORT")?;
    let apply = args.iter().any(|arg| arg == "--apply");
    let supervise = args.iter().any(|arg| arg == "--supervise");
    let max_renewals: Option<u64> = flag_value(args, "--max-renewals")
        .map(|value| value.parse().map_err(|_| "bad --max-renewals N"))
        .transpose()?;
    let resolv_conf = flag_value(args, "--resolv-conf");
    let transport = UdpTransport::new(bind, server)?;
    let mut client = Client::new(
        transport,
        ClientConfig {
            mac: iface.mac,
            hostname: flag_value(args, "--hostname"),
            // --server is the broadcast destination in production and
            // the unicast test server in the proof harness; renewal
            // goes to the leasing server on the same port either way.
            broadcast: server,
            server_port: server.port(),
            ..ClientConfig::default()
        },
        entropy(),
    );

    let mut lease = client.acquire(now_unix())?;
    print_lease("acquired", &lease);
    apply_lease(&iface, None, &lease, apply, resolv_conf.as_deref())?;
    if !supervise {
        return Ok(());
    }

    // Lease supervisor: T1 unicast renew, retry to T2, broadcast
    // rebind, retry to expiry, then drop + re-acquire. NAK voids
    // the lease immediately. Every fresh lease re-applies the
    // transition plan and resolv.conf, so an address/route/DNS
    // change mid-lease-life is picked up without a restart.
    let mut renewals: u64 = 0;
    loop {
        if max_renewals.is_some_and(|max| renewals >= max) {
            println!("event=supervise_done renewals={renewals}");
            return Ok(());
        }
        match renewal_action(&lease, now_unix()) {
            RenewalAction::Wait(secs) => {
                std::thread::sleep(std::time::Duration::from_secs(secs));
            }
            RenewalAction::Renew | RenewalAction::Rebind => {
                let rebind = renewal_action(&lease, now_unix()) == RenewalAction::Rebind;
                let result = if rebind {
                    client.rebind(&lease, now_unix())
                } else {
                    client.renew(&lease, now_unix())
                };
                match result {
                    Ok(fresh) => {
                        renewals += 1;
                        print_lease(if rebind { "rebound" } else { "renewed" }, &fresh);
                        apply_lease(&iface, Some(&lease), &fresh, apply, resolv_conf.as_deref())?;
                        lease = fresh;
                    }
                    Err(LeaseError::Nak) => {
                        println!("event=naked address={} action=reacquire", lease.address);
                        if apply {
                            let mut executor = NetlinkExecutor::new()?;
                            executor.apply_plan(&plan_remove_lease(&iface, &lease))?;
                        }
                        lease = client.acquire(now_unix())?;
                        print_lease("reacquired", &lease);
                        apply_lease(&iface, None, &lease, apply, resolv_conf.as_deref())?;
                    }
                    Err(error) => {
                        let retry = renewal_retry_secs(&lease, now_unix());
                        println!(
                            "event={} error=\"{error}\" retry_in_secs={retry}",
                            if rebind {
                                "rebind_failed"
                            } else {
                                "renew_failed"
                            }
                        );
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                        std::thread::sleep(std::time::Duration::from_secs(retry));
                    }
                }
            }
            RenewalAction::Expired => {
                println!("event=expired address={} action=reacquire", lease.address);
                if apply {
                    let mut executor = NetlinkExecutor::new()?;
                    executor.apply_plan(&plan_remove_lease(&iface, &lease))?;
                }
                lease = client.acquire(now_unix())?;
                print_lease("reacquired", &lease);
                apply_lease(&iface, None, &lease, apply, resolv_conf.as_deref())?;
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(wireless: bool, carrier: bool) -> Interface {
        Interface {
            name: "wlan0".to_string(),
            index: 3,
            mac: [2, 0, 0, 0, 0, 1],
            operstate: "up".to_string(),
            carrier,
            mtu: 1500,
            wireless,
            loopback: false,
        }
    }

    #[test]
    fn dhcp_gate_allows_wired_and_associated_wireless() {
        assert!(dhcp_gate(&iface(false, false)).is_ok());
        assert!(dhcp_gate(&iface(false, true)).is_ok());
        // Associated Intel card: carrier up, DHCP must lease.
        assert!(dhcp_gate(&iface(true, true)).is_ok());
    }

    #[test]
    fn dhcp_gate_refuses_loopback_and_unusable_mac() {
        // Loopback: DHCP there leases with an all-zero chaddr and
        // --apply would put the address/default route on lo.
        let mut lo = iface(false, true);
        lo.name = "lo".to_string();
        lo.mac = [0; 6];
        lo.loopback = true;
        assert!(dhcp_gate(&lo).is_err());
        // Zero and multicast/broadcast MACs are not station
        // addresses a lease can be bound to.
        let mut zero = iface(false, true);
        zero.mac = [0; 6];
        assert!(dhcp_gate(&zero).is_err());
        let mut bcast = iface(false, true);
        bcast.mac = [0xff; 6];
        assert!(dhcp_gate(&bcast).is_err());
        // Index 0 means ifindex was unreadable at discovery; the
        // link plan would encode netlink steps for interface 0.
        let mut no_index = iface(false, true);
        no_index.index = 0;
        assert!(dhcp_gate(&no_index).is_err());
    }

    #[test]
    fn dhcp_gate_refuses_unassociated_wireless() {
        let err = dhcp_gate(&iface(true, false)).unwrap_err();
        assert!(err.contains("not associated"), "{err}");
    }
}
