use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;

use super::listing::{parse_listing, query, resolve_zone, Listing};
use super::{parse_port_number, CliOutput, Runner};

struct Diff<'a> {
    only_runtime: Vec<&'a str>,
    only_permanent: Vec<&'a str>,
    in_both: Vec<&'a str>,
}

impl Diff<'_> {
    fn has_drift(&self) -> bool {
        !self.only_runtime.is_empty() || !self.only_permanent.is_empty()
    }

    fn write(&self, report: &mut String, label: &str) {
        writeln!(report, "{label}:").unwrap();
        for (label, entries) in [
            ("only-runtime", &self.only_runtime),
            ("only-permanent", &self.only_permanent),
            ("in-both", &self.in_both),
        ] {
            write!(report, "  {label} ({}):", entries.len()).unwrap();
            if !entries.is_empty() {
                write!(report, " {}", entries.join(" ")).unwrap();
            }
            report.push('\n');
        }
    }
}

fn diff<'a>(runtime: &BTreeSet<&'a str>, permanent: &BTreeSet<&'a str>) -> Diff<'a> {
    Diff {
        only_runtime: runtime.difference(permanent).copied().collect(),
        only_permanent: permanent.difference(runtime).copied().collect(),
        in_both: runtime.intersection(permanent).copied().collect(),
    }
}

fn risky_port(spec: &str) -> bool {
    let Some((ports, _)) = spec.split_once('/') else {
        return false;
    };
    let (low, high) = ports.split_once('-').unwrap_or((ports, ports));
    let (Some(low), Some(high)) = (parse_port_number(low), parse_port_number(high)) else {
        return false;
    };
    [21, 23, 69]
        .into_iter()
        .any(|port| (low..=high).contains(&port))
}

fn risky_rich_rule(rule: &str) -> bool {
    // Keep quoted values together so words in log prefixes are not read as rule keywords.
    let mut quoted = false;
    let tokens: Vec<_> = rule
        .split(|ch: char| {
            if ch == '"' {
                quoted = !quoted;
            }
            !quoted && ch.is_ascii_whitespace()
        })
        .filter(|token| !token.is_empty())
        .collect();
    let wildcard = |address: &str| {
        matches!(
            address.trim_matches('"'),
            "0.0.0.0" | "0.0.0.0/0" | "::" | "::/0"
        )
    };
    tokens
        .iter()
        .any(|token| matches!(*token, "accept" | "forward-port"))
        && (tokens.windows(2).any(|pair| {
            matches!(pair[0], "source" | "destination")
                && pair[1].strip_prefix("address=").is_some_and(wildcard)
        }) || tokens.windows(3).any(|triple| {
            // A negated non-wildcard source still permits nearly every
            // sender; only NOT wildcard (permits nobody) is narrow.
            triple[0] == "source"
                && triple[1] == "NOT"
                && triple[2]
                    .strip_prefix("address=")
                    .is_some_and(|address| !wildcard(address))
        }))
}

fn risks(listing: &Listing<'_>) -> Vec<String> {
    let mut risks = Vec::new();
    for service in &listing.services {
        if matches!(*service, "telnet" | "ftp" | "tftp") {
            risks.push(format!("service {service}"));
        }
    }
    for port in &listing.ports {
        if risky_port(port) {
            risks.push(format!("port {port}"));
        }
    }
    for rule in &listing.rich_rules {
        if risky_rich_rule(rule) {
            risks.push(format!("rich {rule}"));
        }
    }
    risks
}

fn report(
    zone: Option<String>,
    runner: &impl Runner,
    warnings: &mut Vec<u8>,
) -> Result<(String, bool), String> {
    let zone = resolve_zone(zone, runner, warnings)?;
    let zone_arg = format!("--zone={zone}");
    let runtime = query(runner, &[zone_arg.clone(), "--list-all".into()], warnings)
        .map_err(|err| format!("runtime zone {zone}: {err}"))?;
    let runtime = parse_listing(&runtime).map_err(|err| format!("runtime zone {zone}: {err}"))?;
    let permanent = query(
        runner,
        &["--permanent".into(), zone_arg, "--list-all".into()],
        warnings,
    )
    .map_err(|err| format!("permanent zone {zone}: {err}"))?;
    let permanent =
        parse_listing(&permanent).map_err(|err| format!("permanent zone {zone}: {err}"))?;

    let services = diff(&runtime.services, &permanent.services);
    let ports = diff(&runtime.ports, &permanent.ports);
    let mut report = format!("Zone: {zone}\n");
    services.write(&mut report, "Services");
    ports.write(&mut report, "Ports");
    for (label, listing) in [("runtime", &runtime), ("permanent", &permanent)] {
        let risks = risks(listing);
        writeln!(report, "Risky openings ({label}, {}):", risks.len()).unwrap();
        for risk in risks {
            writeln!(report, "  {risk}").unwrap();
        }
    }
    Ok((report, services.has_drift() || ports.has_drift()))
}

pub(super) fn run(zone: Option<String>, runner: &impl Runner) -> CliOutput {
    let mut result = CliOutput::default();
    match report(zone, runner, &mut result.stderr) {
        Ok((report, drift)) => {
            result.stdout = report.into_bytes();
            result.exit_code = u8::from(drift);
        }
        Err(err) => {
            result.exit_code = 2;
            writeln!(result.stderr, "error: {err}").unwrap();
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_sorted_unique_entries_from_listings() {
        let runtime = parse_listing(
            "public (active)\n  services: ssh telnet ssh dhcpv6-client\n  ports: 443/tcp 21/tcp\n",
        )
        .unwrap();
        let permanent =
            parse_listing("public\n  services: ssh https\n  ports: 443/tcp 80/tcp\n").unwrap();
        let services = diff(&runtime.services, &permanent.services);
        assert_eq!(services.only_runtime, ["dhcpv6-client", "telnet"]);
        assert_eq!(services.only_permanent, ["https"]);
        assert_eq!(services.in_both, ["ssh"]);
        let ports = diff(&runtime.ports, &permanent.ports);
        assert_eq!(ports.only_runtime, ["21/tcp"]);
        assert_eq!(ports.only_permanent, ["80/tcp"]);
        assert_eq!(ports.in_both, ["443/tcp"]);
        assert!(!diff(&permanent.ports, &permanent.ports).has_drift());
    }

    #[test]
    fn risks_use_listed_services_ports_and_permitting_rich_rules() {
        let listing = parse_listing(
            r#"public
  sources: 0.0.0.0/0
  services: telnet tftp ftps ftp ssh
  ports: 69/udp 21/tcp 23/tcp 19-24/sctp 68-70/udp 123/tcp 6900/udp
  source-ports: 23/tcp
  rich rules:
    rule family="ipv4" source address="0.0.0.0/0" service name="ssh" accept
    rule family="ipv4" destination address="0.0.0.0" port port="443" protocol="tcp" accept
    rule family="ipv4" source address="0.0.0.0/0" forward-port to-port="8080" protocol="tcp" port="80"
    rule family="ipv4" source address="0.0.0.0/0" drop
    rule family="ipv4" source NOT address="0.0.0.0/0" accept
    rule family="ipv4" source address="10.0.0.0/8" accept
    rule family="ipv4" source address="0.0.0.0/0" log prefix="please accept this" drop
    rule family="ipv6" source address="::/0" service name="ssh" accept
    rule family="ipv6" destination address="::" port port="443" protocol="tcp" accept
    rule family="ipv6" source address="::/0" forward-port to-port="8080" protocol="tcp" port="80"
    rule family="ipv6" source NOT address="::/0" accept
    rule family="ipv6" source address="::1/128" accept
    rule family="ipv6" source address="::/0" drop
    rule family="ipv4" source NOT address="10.0.0.0/8" service name="ssh" accept
    rule family="ipv6" source NOT address="::1/128" forward-port to-port="8080" protocol="tcp" port="80"
"#,
        )
        .unwrap();
        assert_eq!(
            risks(&listing),
            [
                "service ftp",
                "service telnet",
                "service tftp",
                "port 19-24/sctp",
                "port 21/tcp",
                "port 23/tcp",
                "port 68-70/udp",
                "port 69/udp",
                r#"rich rule family="ipv4" source address="0.0.0.0/0" service name="ssh" accept"#,
                r#"rich rule family="ipv4" destination address="0.0.0.0" port port="443" protocol="tcp" accept"#,
                r#"rich rule family="ipv4" source address="0.0.0.0/0" forward-port to-port="8080" protocol="tcp" port="80""#,
                r#"rich rule family="ipv6" source address="::/0" service name="ssh" accept"#,
                r#"rich rule family="ipv6" destination address="::" port port="443" protocol="tcp" accept"#,
                r#"rich rule family="ipv6" source address="::/0" forward-port to-port="8080" protocol="tcp" port="80""#,
                r#"rich rule family="ipv4" source NOT address="10.0.0.0/8" service name="ssh" accept"#,
                r#"rich rule family="ipv6" source NOT address="::1/128" forward-port to-port="8080" protocol="tcp" port="80""#,
            ]
        );
    }
}
