use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;

use super::{parse_port_number, validate_name, CliOutput, Runner};

struct Listing<'a> {
    services: BTreeSet<&'a str>,
    ports: BTreeSet<&'a str>,
    rich_rules: Vec<&'a str>,
}

fn parse_listing(output: &str) -> Result<Listing<'_>, String> {
    let mut services = None;
    let mut ports = None;
    let mut rich_rules = Vec::new();
    let mut in_rich_rules = false;
    for line in output.lines().map(str::trim) {
        if in_rich_rules && line.starts_with("rule ") {
            rich_rules.push(line);
            continue;
        }
        if let Some((field, value)) = line.split_once(':') {
            in_rich_rules = field == "rich rules";
            match field {
                "services" => services = Some(value.split_whitespace().collect()),
                "ports" => ports = Some(value.split_whitespace().collect()),
                _ => {}
            }
        }
    }
    Ok(Listing {
        services: services.ok_or("missing services field in --list-all output")?,
        ports: ports.ok_or("missing ports field in --list-all output")?,
        rich_rules,
    })
}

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
    tokens
        .iter()
        .any(|token| matches!(*token, "accept" | "forward-port"))
        && tokens.windows(2).any(|pair| {
            matches!(pair[0], "source" | "destination")
                && pair[1].strip_prefix("address=").is_some_and(|address| {
                    matches!(address.trim_matches('"'), "0.0.0.0" | "0.0.0.0/0")
                })
        })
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

fn query(runner: &impl Runner, args: &[String], warnings: &mut Vec<u8>) -> Result<String, String> {
    let output = runner.run(args)?;
    if !output.success {
        let status = match output.code {
            Some(code) => format!("exited with code {code}"),
            None => "terminated without an exit code".to_owned(),
        };
        let mut error = format!("firewall-cmd {status}");
        for bytes in [&output.stderr, &output.stdout] {
            let text = String::from_utf8_lossy(bytes);
            if !text.trim().is_empty() {
                write!(error, ": {}", text.trim()).unwrap();
            }
        }
        return Err(error);
    }
    warnings.extend(output.stderr);
    String::from_utf8(output.stdout)
        .map_err(|err| format!("firewall-cmd returned invalid UTF-8: {err}"))
}

fn report(
    zone: Option<String>,
    runner: &impl Runner,
    warnings: &mut Vec<u8>,
) -> Result<(String, bool), String> {
    let zone = match zone {
        Some(zone) => zone,
        None => query(runner, &["--get-default-zone".into()], warnings)
            .and_then(|output| validate_name("zone", output.trim()))
            .map_err(|err| format!("default zone: {err}"))?,
    };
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
            ]
        );
    }
}
