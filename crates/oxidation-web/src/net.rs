use crate::Probe;
use std::collections::BTreeMap;
use std::fs;

#[derive(Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub operstate: Option<String>,
    pub mac_address: Option<String>,
    pub mtu: Option<u32>,
    pub speed_mbps: Option<u32>,
    pub loopback: bool,
    pub counters: Option<InterfaceCounters>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

fn parse_net_dev(text: &str) -> BTreeMap<&str, InterfaceCounters> {
    text.lines()
        .filter_map(|line| {
            let (name, fields) = line.rsplit_once(':')?;
            let name = name.trim_ascii();
            if name.is_empty() {
                return None;
            }
            let mut fields = fields.split_ascii_whitespace();
            let rx_bytes = fields.next()?.parse().ok()?;
            let rx_packets = fields.next()?.parse().ok()?;
            // Six more receive fields precede the transmit bytes and packets.
            let tx_bytes = fields.nth(6)?.parse().ok()?;
            let tx_packets = fields.next()?.parse().ok()?;
            fields.nth(5)?;
            Some((
                name,
                InterfaceCounters {
                    rx_bytes,
                    rx_packets,
                    tx_bytes,
                    tx_packets,
                },
            ))
        })
        .collect()
}

fn parse_interface(
    name: String,
    read_attr: impl Fn(&str) -> Option<String>,
    counters: Option<InterfaceCounters>,
) -> Interface {
    let attr = |key| {
        read_attr(key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    Interface {
        name,
        operstate: attr("operstate"),
        mac_address: attr("address"),
        mtu: attr("mtu").and_then(|value| value.parse().ok()),
        // sysfs reports unknown speed as -1 on some devices.
        speed_mbps: attr("speed").and_then(|value| value.parse().ok()),
        loopback: attr("type").as_deref() == Some("772"), // ARPHRD_LOOPBACK
        counters,
    }
}

pub(crate) fn collect_interfaces() -> Probe<Vec<Interface>> {
    const SYS_NET: &str = "/sys/class/net";
    let entries = fs::read_dir(SYS_NET).map_err(|error| format!("{SYS_NET}: {error}"))?;
    let text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let mut counters = parse_net_dev(&text);
    let mut interfaces = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let stats = counters.remove(name.as_str());
        let path = entry.path();
        interfaces.push(parse_interface(
            name,
            |attr| fs::read_to_string(path.join(attr)).ok(),
            stats,
        ));
    }
    interfaces.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_receive_and_transmit_counters_by_interface() {
        let counters = parse_net_dev(concat!(
            "Inter-|   Receive                                                |  Transmit\n",
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n",
            "    lo: 101 2 3 4 5 6 7 8 109 10 11 12 13 14 15 16\n",
            "  eth0: 18446744073709551615 0 0 0 0 0 0 0 42 6 0 0 0 0 0 0\n",
            "  junk: x 2 0 0 0 0 0 0 9 10 0 0 0 0 0 0\n",
            " short: 1 2 0 0 0 0 0 0 9 10\n",
        ));
        assert_eq!(counters.len(), 2);
        assert_eq!(
            counters["lo"],
            InterfaceCounters {
                rx_bytes: 101,
                rx_packets: 2,
                tx_bytes: 109,
                tx_packets: 10,
            }
        );
        assert_eq!(counters["eth0"].rx_bytes, u64::MAX);
        assert_eq!(counters["eth0"].rx_packets, 0);
    }

    #[test]
    fn parses_attributes_and_preserves_missing_values() {
        let attrs = BTreeMap::from([
            ("operstate", "up\n"),
            ("address", "02:00:00:00:00:01\n"),
            ("mtu", "1500\n"),
            ("speed", "1000\n"),
            ("type", "1\n"),
        ]);
        let eth = parse_interface(
            "eth0".into(),
            |key| attrs.get(key).map(|v| v.to_string()),
            None,
        );
        assert_eq!(eth.operstate.as_deref(), Some("up"));
        assert_eq!(eth.mac_address.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!(eth.mtu, Some(1500));
        assert_eq!(eth.speed_mbps, Some(1000));
        assert!(!eth.loopback);
        assert!(eth.counters.is_none());

        for speed in [Some("-1\n"), None] {
            let attrs = BTreeMap::from([("type", Some("772\n")), ("speed", speed)]);
            let mut counters = parse_net_dev("lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0");
            let lo = parse_interface(
                "lo".into(),
                |key| attrs.get(key).copied().flatten().map(str::to_owned),
                counters.remove("lo"),
            );
            assert!(lo.loopback);
            assert_eq!(lo.speed_mbps, None);
            assert_eq!(lo.mtu, None);
            assert_eq!(lo.counters.unwrap().rx_bytes, 0);
        }
    }
}
