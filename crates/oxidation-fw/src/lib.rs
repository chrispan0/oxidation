use std::ffi::OsString;
use std::io::ErrorKind;
use std::process::Command;

mod check;
mod export;
mod listing;
pub mod nft;

pub use export::{parse_export, ZoneExport};

const USAGE: &str = "\
Usage:
  oxidation-fw status [--zone <zone>]
  oxidation-fw list [--zone <zone>] [--permanent]
  oxidation-fw export [--zone <zone>] [--permanent]
  oxidation-fw check [--zone <zone>]
  oxidation-fw add-port <port>/<proto> [--zone <zone>] [--permanent] [--allow-wide-range] [--apply]
  oxidation-fw remove-port <port>/<proto> [--zone <zone>] [--permanent] [--apply]
  oxidation-fw add-service <service> [--zone <zone>] [--permanent] [--apply]
  oxidation-fw remove-service <service> [--zone <zone>] [--permanent] [--apply]
  oxidation-fw nft-render [--ssh-port N] [--ssh-source CIDR]... [--open-tcp PORT]...
  oxidation-fw nft-check  [same flags]   (kernel dry-run, no commit)
  oxidation-fw nft-apply  [same flags]   (dry-run unless --apply)
  oxidation-fw --help | -h | help
  oxidation-fw --version

The nft-* commands are the Oxidation Pure firewall: default-deny
nftables, SSH + web only. The firewalld commands above are the
appliance donor path.

Port ranges use <low>-<high>/<proto>. Protocols: tcp, udp, sctp, dccp.
add-port refuses ranges wider than 1024 ports unless --allow-wide-range is given,
and always refuses a range covering all ports (1-65535).
Mutations are dry-run by default. Pass --apply to make a change.
Permanent changes require a manual firewall-cmd --reload.
";

const RELOAD_REMINDER: &[u8] =
    b"Permanent changes require a manual reload: firewall-cmd --reload\n";

#[derive(Debug)]
enum Operation {
    Help,
    Version,
    Status,
    List,
    Export,
    Check,
    Change { option: &'static str, value: String },
}

/// A command validated by the CLI parser.
#[derive(Debug)]
pub struct Action {
    operation: Operation,
    zone: Option<String>,
    permanent: bool,
    apply: bool,
    allow_wide: bool,
}

pub struct RunOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait Runner {
    fn run(&self, args: &[String]) -> Result<RunOutput, String>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, args: &[String]) -> Result<RunOutput, String> {
        let override_path = std::env::var_os("OX_FW_FIREWALL_CMD");
        let program = override_path.as_deref().unwrap_or("firewall-cmd".as_ref());
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|err| match err.kind() {
                ErrorKind::NotFound => match override_path {
                    Some(path) => {
                        format!("firewall-cmd not found at {path:?} (OX_FW_FIREWALL_CMD)")
                    }
                    None => "firewall-cmd not found in PATH".to_owned(),
                },
                _ => format!("could not run firewall-cmd: {err}"),
            })?;
        Ok(RunOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Default)]
pub struct CliOutput {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn validate_name(kind: &str, name: &str) -> Result<String, String> {
    let mut bytes = name.bytes();
    if name.len() <= 64
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(name.to_owned())
    } else {
        Err(format!(
            "invalid {kind} \"{}\": expected 1-64 ASCII letters or digits, with '-' and '_' allowed after the first character",
            name.escape_default()
        ))
    }
}

fn parse_port_number(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u16>().ok().filter(|&port| port != 0)
}

fn normalize_port(spec: &str) -> Option<String> {
    let (ports, proto) = spec.split_once('/')?;
    let proto = proto.to_ascii_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp" | "sctp" | "dccp") {
        return None;
    }

    if let Some((low, high)) = ports.split_once('-') {
        let low = parse_port_number(low)?;
        let high = parse_port_number(high)?;
        (low <= high).then(|| format!("{low}-{high}/{proto}"))
    } else {
        let port = parse_port_number(ports)?;
        Some(format!("{port}/{proto}"))
    }
}

/// Widest add-port range accepted without --allow-wide-range.
const MAX_PLAIN_RANGE: u32 = 1024;

/// Number of ports in a normalized `<low>[-<high>]/<proto>` spec.
fn port_width(spec: &str) -> u32 {
    let ports = spec.split_once('/').map_or(spec, |(ports, _)| ports);
    ports.split_once('-').map_or(1, |(low, high)| {
        let (low, high) = (low.parse::<u32>(), high.parse::<u32>());
        match (low, high) {
            (Ok(low), Ok(high)) => high.saturating_sub(low).saturating_add(1),
            _ => u32::MAX,
        }
    })
}

fn validate_port(spec: &str) -> Result<String, String> {
    normalize_port(spec).ok_or_else(|| {
        format!(
            "invalid port specification \"{}\": expected <port>/<proto> or <low>-<high>/<proto> with decimal ports 1-65535, low <= high, and protocol tcp, udp, sctp, or dccp",
            spec.escape_default()
        )
    })
}

pub fn parse(args: &[OsString]) -> Result<Action, String> {
    let args = args
        .iter()
        .map(|arg| {
            arg.to_str()
                .ok_or_else(|| format!("invalid argument {arg:?}: expected valid UTF-8"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut args = args.into_iter();
    let command = args.next().ok_or("missing command")?;
    let operation = match command {
        "--help" | "-h" | "help" => Operation::Help,
        "--version" => Operation::Version,
        "status" => Operation::Status,
        "list" => Operation::List,
        "export" => Operation::Export,
        "check" => Operation::Check,
        "add-port" | "remove-port" => {
            let spec = args.next().ok_or("missing port specification")?;
            Operation::Change {
                option: if command == "add-port" {
                    "--add-port"
                } else {
                    "--remove-port"
                },
                value: validate_port(spec)?,
            }
        }
        "add-service" | "remove-service" => {
            let service = args.next().ok_or("missing service name")?;
            Operation::Change {
                option: if command == "add-service" {
                    "--add-service"
                } else {
                    "--remove-service"
                },
                value: validate_name("service", service)?,
            }
        }
        _ => return Err(format!("unknown command \"{}\"", command.escape_default())),
    };
    let mut action = Action {
        operation,
        zone: None,
        permanent: false,
        apply: false,
        allow_wide: false,
    };
    while let Some(arg) = args.next() {
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        match flag {
            "--zone"
                if matches!(
                    action.operation,
                    Operation::Status
                        | Operation::List
                        | Operation::Export
                        | Operation::Check
                        | Operation::Change { .. }
                ) =>
            {
                if action.zone.is_some() {
                    return Err("--zone may only be specified once".to_owned());
                }
                let name = value
                    .or_else(|| args.next())
                    .ok_or("missing zone name after --zone")?;
                action.zone = Some(validate_name("zone", name)?);
            }
            "--permanent"
                if value.is_none()
                    && matches!(
                        action.operation,
                        Operation::List | Operation::Export | Operation::Change { .. }
                    ) =>
            {
                if action.permanent {
                    return Err("--permanent may only be specified once".to_owned());
                }
                action.permanent = true;
            }
            "--allow-wide-range" if value.is_none() && command == "add-port" => {
                if action.allow_wide {
                    return Err("--allow-wide-range may only be specified once".to_owned());
                }
                action.allow_wide = true;
            }
            "--apply"
                if value.is_none() && matches!(action.operation, Operation::Change { .. }) =>
            {
                if action.apply {
                    return Err("--apply may only be specified once".to_owned());
                }
                action.apply = true;
            }
            _ => {
                return Err(format!(
                    "unexpected argument \"{}\" for {command}",
                    arg.escape_default()
                ))
            }
        }
    }
    if let Operation::Change {
        option: "--add-port",
        value,
    } = &action.operation
    {
        let width = port_width(value);
        if width >= 65535 {
            return Err(format!("refusing to open every port with add-port {value}"));
        }
        if width > MAX_PLAIN_RANGE && !action.allow_wide {
            return Err(format!(
                "add-port {value} opens {width} ports (limit {MAX_PLAIN_RANGE}); pass --allow-wide-range to confirm"
            ));
        }
    }
    Ok(action)
}

fn nft_policy(args: &[String]) -> Result<nft::NftPolicy, String> {
    let mut policy = nft::NftPolicy::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let value = |index: &mut usize| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--ssh-port" => {
                policy.ssh_port = value(&mut index)?
                    .parse()
                    .map_err(|_| "--ssh-port must be a port number".to_string())?;
            }
            "--ssh-source" => policy.ssh_sources.push(value(&mut index)?),
            "--open-tcp" => {
                let port: u16 = value(&mut index)?
                    .parse()
                    .map_err(|_| "--open-tcp must be a port number".to_string())?;
                policy.extra_tcp_ports.push(port);
            }
            "--no-web" => policy.web_ports.clear(),
            "--apply" => {}
            other => return Err(format!("unexpected argument {other:?} for nft command")),
        }
        index += 1;
    }
    policy.validate()?;
    Ok(policy)
}

fn run_nft_cli(command: &str, args: &[String]) -> CliOutput {
    let mut result = CliOutput::default();
    let policy = match nft_policy(args) {
        Ok(policy) => policy,
        Err(error) => {
            result.exit_code = 2;
            result.stderr = format!("error: {error}\n\n{USAGE}").into_bytes();
            return result;
        }
    };
    let rendered = policy.render();
    match command {
        "nft-render" => result.stdout = rendered.into_bytes(),
        "nft-check" => match nft::run_nft(&rendered, true) {
            Ok(_) => result.stdout = b"nft check: ruleset accepted by kernel dry-run\n".to_vec(),
            Err(error) => {
                result.exit_code = 1;
                result.stderr = format!("error: {error}\n").into_bytes();
            }
        },
        "nft-apply" => {
            if args.iter().any(|arg| arg == "--apply") {
                match nft::check_and_apply(&policy) {
                    Ok(_) => {
                        result.stdout = b"nft apply: default-deny ruleset committed\n".to_vec()
                    }
                    Err(error) => {
                        result.exit_code = 1;
                        result.stderr = format!("error: {error}\n").into_bytes();
                    }
                }
            } else {
                result.stdout = format!("dry-run: would apply:\n{rendered}").into_bytes();
            }
        }
        _ => unreachable!(),
    }
    result
}

pub fn run_cli(args: &[OsString], runner: &impl Runner) -> CliOutput {
    if let Some(command) = args.first().and_then(|arg| arg.to_str()) {
        if matches!(command, "nft-render" | "nft-check" | "nft-apply") {
            let rest: Vec<String> = args[1..]
                .iter()
                .map(|arg| arg.to_string_lossy().to_string())
                .collect();
            return run_nft_cli(command, &rest);
        }
    }
    match parse(args) {
        Ok(action) => execute(action, runner),
        Err(err) => CliOutput {
            exit_code: 2,
            stderr: format!("error: {err}\n\n{USAGE}").into_bytes(),
            ..CliOutput::default()
        },
    }
}

fn capture(runner: &impl Runner, args: &[String], result: &mut CliOutput) {
    match runner.run(args) {
        Ok(output) => {
            if !output.success {
                result.exit_code = 1;
                if output.stdout.is_empty() && output.stderr.is_empty() {
                    let reason = match output.code {
                        Some(code) => format!("exited with code {code}"),
                        None => "terminated without an exit code".to_owned(),
                    };
                    result
                        .stderr
                        .extend_from_slice(format!("firewall-cmd {reason}\n").as_bytes());
                }
            }
            result.stdout.extend(output.stdout);
            result.stderr.extend(output.stderr);
        }
        Err(err) => {
            result.exit_code = 1;
            result
                .stderr
                .extend_from_slice(format!("error: {err}\n").as_bytes());
        }
    }
}

pub fn execute(action: Action, runner: &impl Runner) -> CliOutput {
    let mut result = CliOutput::default();
    let mut args = Vec::new();
    if action.permanent {
        args.push("--permanent".to_owned());
    }
    if let Some(zone) = &action.zone {
        args.push(format!("--zone={zone}"));
    }

    match action.operation {
        Operation::Help => result.stdout.extend_from_slice(USAGE.as_bytes()),
        Operation::Version => result.stdout.extend_from_slice(
            concat!("oxidation-fw ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
        ),
        Operation::Status => {
            for flag in ["--state", "--get-default-zone"] {
                capture(runner, &[flag.to_owned()], &mut result);
                if result.exit_code != 0 {
                    return result;
                }
            }
            let flag = if args.is_empty() {
                "--get-active-zones"
            } else {
                "--list-all"
            };
            args.push(flag.to_owned());
            capture(runner, &args, &mut result);
        }
        Operation::List => {
            args.push("--list-all".to_owned());
            capture(runner, &args, &mut result);
        }
        Operation::Export => return export::run(action.zone, action.permanent, runner),
        Operation::Check => return check::run(action.zone, runner),
        Operation::Change { option, value } => {
            args.push(format!("{option}={value}"));
            if action.apply {
                capture(runner, &args, &mut result);
            } else {
                result.stdout =
                    format!("dry-run: would run: firewall-cmd {}\n", args.join(" ")).into_bytes();
            }
            if action.permanent && result.exit_code == 0 {
                if !result.stdout.is_empty() && !result.stdout.ends_with(b"\n") {
                    result.stdout.push(b'\n');
                }
                result.stdout.extend_from_slice(RELOAD_REMINDER);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests;
