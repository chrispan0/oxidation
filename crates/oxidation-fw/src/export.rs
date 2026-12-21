use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;

use super::listing::{parse_listing, query, resolve_zone};
use super::{validate_name, validate_port, CliOutput, Runner};

/// The services and ports exported from one zone configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct ZoneExport {
    pub zone: String,
    pub permanent: bool,
    pub services: BTreeSet<String>,
    pub ports: BTreeSet<String>,
}

impl ZoneExport {
    fn render(&self) -> String {
        let scope = if self.permanent {
            "permanent"
        } else {
            "runtime"
        };
        let mut output = format!("# zone: {}\n# scope: {scope}\n", self.zone);
        for service in &self.services {
            writeln!(output, "service {service}").unwrap();
        }
        for port in &self.ports {
            writeln!(output, "port {port}").unwrap();
        }
        output
    }
}

/// Parse an export, reporting malformed lines by their 1-based line numbers.
pub fn parse_export(input: &str) -> Result<ZoneExport, String> {
    let mut lines = input.lines();
    let zone = lines
        .next()
        .and_then(|line| line.strip_prefix("# zone: "))
        .ok_or("line 1: expected '# zone: <zone>'")?;
    let zone = validate_name("zone", zone).map_err(|err| format!("line 1: {err}"))?;
    let permanent = match lines.next() {
        Some("# scope: runtime") => false,
        Some("# scope: permanent") => true,
        _ => return Err("line 2: expected '# scope: runtime' or '# scope: permanent'".into()),
    };
    let mut export = ZoneExport {
        zone,
        permanent,
        services: BTreeSet::new(),
        ports: BTreeSet::new(),
    };
    for (index, line) in lines.enumerate() {
        let mut fields = line.split_ascii_whitespace();
        let parsed = match (fields.next(), fields.next(), fields.next()) {
            (Some("service"), Some(name), None) => {
                validate_name("service", name).map(|name| export.services.insert(name))
            }
            (Some("port"), Some(port), None) => {
                validate_port(port).map(|port| export.ports.insert(port))
            }
            _ => Err("expected 'service <name>' or 'port <port>/<proto>'".into()),
        };
        parsed.map_err(|err| format!("line {}: {err}", index + 3))?;
    }
    Ok(export)
}

fn read_zone(
    zone: Option<String>,
    permanent: bool,
    runner: &impl Runner,
    warnings: &mut Vec<u8>,
) -> Result<ZoneExport, String> {
    let zone = resolve_zone(zone, runner, warnings)?;
    let mut args = Vec::new();
    if permanent {
        args.push("--permanent".to_owned());
    }
    args.extend([format!("--zone={zone}"), "--list-all".to_owned()]);
    let output = query(runner, &args, warnings)?;
    let listing = parse_listing(&output)?;
    let services = listing
        .services
        .into_iter()
        .map(|name| validate_name("service", name))
        .collect::<Result<_, _>>()?;
    let ports = listing
        .ports
        .into_iter()
        .map(validate_port)
        .collect::<Result<_, _>>()?;
    Ok(ZoneExport {
        zone,
        permanent,
        services,
        ports,
    })
}

pub(super) fn run(zone: Option<String>, permanent: bool, runner: &impl Runner) -> CliOutput {
    let mut result = CliOutput::default();
    match read_zone(zone, permanent, runner, &mut result.stderr) {
        Ok(export) => result.stdout = export.render().into_bytes(),
        Err(err) => {
            result.exit_code = 1;
            writeln!(result.stderr, "error: {err}").unwrap();
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_render_round_trip() {
        let input = "# zone: home\r\n# scope: runtime\r\nport 080/TCP\r\nservice ssh\r\n\
                     port 80/tcp\r\nservice http\r\nport 8000-8010/udp\r\nservice ssh";
        let export = parse_export(input).unwrap();
        let rendered = export.render();
        assert_eq!(
            rendered,
            "# zone: home\n# scope: runtime\nservice http\nservice ssh\nport 80/tcp\nport 8000-8010/udp\n"
        );
        assert_eq!(parse_export(&rendered).unwrap(), export);
    }

    #[test]
    fn malformed_exports_report_line_numbers() {
        for (input, expected) in [
            ("", "line 1: expected"),
            ("# zone: -bad\n", "line 1: invalid zone"),
            ("# zone: home\n", "line 2: expected"),
            ("# zone: home\n# scope: saved\n", "line 2: expected"),
        ] {
            assert!(parse_export(input).unwrap_err().starts_with(expected));
        }
        for (line, expected) in [
            ("allow ssh", "expected"),
            ("service", "expected"),
            ("service ssh extra", "expected"),
            ("service -ssh", "invalid service"),
            ("port 65536/tcp", "invalid port"),
            ("port 80", "invalid port"),
            ("# scope: permanent", "expected"),
        ] {
            let input = format!("# zone: home\n# scope: runtime\nservice ssh\n{line}\n");
            assert!(parse_export(&input)
                .unwrap_err()
                .starts_with(&format!("line 4: {expected}")));
        }
    }
}
