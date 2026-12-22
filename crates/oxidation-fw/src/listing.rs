use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{validate_name, Runner};

pub(super) struct Listing<'a> {
    pub(super) services: BTreeSet<&'a str>,
    pub(super) ports: BTreeSet<&'a str>,
    pub(super) rich_rules: Vec<&'a str>,
}

pub(super) fn parse_listing(output: &str) -> Result<Listing<'_>, String> {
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

pub(super) fn query(
    runner: &impl Runner,
    args: &[String],
    warnings: &mut Vec<u8>,
) -> Result<String, String> {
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

pub(super) fn resolve_zone(
    zone: Option<String>,
    runner: &impl Runner,
    warnings: &mut Vec<u8>,
) -> Result<String, String> {
    match zone {
        Some(zone) => Ok(zone),
        None => query(runner, &["--get-default-zone".into()], warnings)
            .and_then(|output| validate_name("zone", output.trim()))
            .map_err(|err| format!("default zone: {err}")),
    }
}
