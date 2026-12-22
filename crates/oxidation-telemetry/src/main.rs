use std::path::PathBuf;
use std::process::ExitCode;

use oxidation_telemetry::tls::{select_transport, PinSet, TlsPolicy, TlsTransport, TransportKind};
use oxidation_telemetry::{
    clear_state, delete_payload_json, detect_arch, detect_os_version, ensure_state, send_delete,
    send_payload, today, Config, HttpTransport, Payload, SendOutcome, State, Transport,
    UpdateSuccess, DEFAULT_CONFIG_PATH, DEFAULT_STATE_PATH, PREVIEW_INSTALL_ID, SCHEMA,
};

const USAGE: &str = "\
Usage: oxidation-telemetry <status|preview|opt-in|opt-out|rotate|send|delete> [options]
Telemetry is disabled by default. There is no default endpoint and no timer.
  status [--json]                 show config/state (never sends)
  preview                         print the exact payload JSON (never sends, creates no state)
  opt-in --endpoint URL           explicitly enable with your endpoint (https, or http loopback)
  opt-out [--send-delete]         disable, clear install id; --send-delete also sends deletion
  rotate                          replace the install id now (enabled only)
  send [--apply]                  dry-run by default; --apply actually sends (enabled only)
  delete [--apply]                dry-run by default; --apply sends deletion, then rotates id
Options: --config PATH --state PATH --os-version V --arch A
         --update-success true|false|unknown --hardware-class CLASS";

struct Args {
    command: String,
    config: PathBuf,
    state: PathBuf,
    json: bool,
    endpoint: Option<String>,
    apply: bool,
    send_delete: bool,
    os_version: Option<String>,
    arch: Option<String>,
    update_success: UpdateSuccess,
    hardware_class: String,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let command = it.next().ok_or_else(|| USAGE.to_owned())?;
    if matches!(command.as_str(), "--help" | "-h" | "help") {
        return Err(USAGE.to_owned());
    }
    if !matches!(
        command.as_str(),
        "status" | "preview" | "opt-in" | "opt-out" | "rotate" | "send" | "delete"
    ) {
        return Err(format!("unknown command {command:?}\n{USAGE}"));
    }
    let mut args = Args {
        command,
        config: PathBuf::from(DEFAULT_CONFIG_PATH),
        state: PathBuf::from(DEFAULT_STATE_PATH),
        json: false,
        endpoint: None,
        apply: false,
        send_delete: false,
        os_version: None,
        arch: None,
        update_success: UpdateSuccess::Unknown,
        hardware_class: "unknown".into(),
    };
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "--config" => args.config = PathBuf::from(value("--config")?),
            "--state" => args.state = PathBuf::from(value("--state")?),
            "--endpoint" => args.endpoint = Some(value("--endpoint")?),
            "--os-version" => args.os_version = Some(value("--os-version")?),
            "--arch" => args.arch = Some(value("--arch")?),
            "--hardware-class" => args.hardware_class = value("--hardware-class")?,
            "--update-success" => {
                args.update_success =
                    UpdateSuccess::parse(&value("--update-success")?).map_err(|e| e.to_string())?
            }
            "--apply" => args.apply = true,
            "--send-delete" => args.send_delete = true,
            "--dry-run" => args.apply = false,
            "--json" if args.command == "status" => args.json = true,
            other => return Err(format!("unknown option {other:?}\n{USAGE}")),
        }
    }
    Ok(args)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn status_json(cfg: &Config, args: &Args) -> String {
    format!(
        "{{\"enabled\":{},\"endpoint_configured\":{},\"config_path\":\"{}\",\
         \"state_path\":\"{}\",\"schema\":{SCHEMA}}}",
        cfg.enabled,
        cfg.endpoint.is_some(),
        json_escape(&args.config.to_string_lossy()),
        json_escape(&args.state.to_string_lossy())
    )
}

fn build_payload(args: &Args, install_id: &str) -> Result<Payload, String> {
    Payload::new(
        install_id,
        args.os_version.as_deref().unwrap_or(&detect_os_version()),
        args.arch.as_deref().unwrap_or_else(|| detect_arch()),
        args.update_success,
        &args.hardware_class,
    )
    .map_err(|e| e.to_string())
}

// Dispatch only after the library send gates have accepted the request.
struct ConfiguredTransport<'a>(&'a PinSet);

impl Transport for ConfiguredTransport<'_> {
    fn post(&self, endpoint: &str, path: &str, body: &str) -> oxidation_telemetry::Result<u16> {
        match select_transport(endpoint)? {
            TransportKind::Tls => TlsTransport::new(TlsPolicy {
                pins: (*self.0).clone(),
                allow_single_pin: false,
            })
            .post(endpoint, path, body),
            TransportKind::LoopbackHttp => HttpTransport.post(endpoint, path, body),
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    // Set only when opt-out cannot read the config at all: rewriting it
    // blind could erase a policy lock, so the file is left alone and reported.
    let mut config_unreadable = false;
    let mut cfg = match Config::load(&args.config) {
        Ok(cfg) => cfg,
        // A broken config must never block revoking consent.
        Err(e) if args.command == "opt-out" => {
            let mut reset = Config::default();
            match std::fs::read_to_string(&args.config) {
                Ok(text) => {
                    reset.policy_locked_off = Config::salvage_policy_lock(&text);
                    eprintln!("warning: config was invalid ({e}); resetting it to disabled");
                }
                Err(_) => config_unreadable = true,
            }
            reset
        }
        Err(e) => return Err(e.to_string()),
    };
    match args.command.as_str() {
        "status" if args.json => println!("{}", status_json(&cfg, args)),
        "status" => {
            let state = State::load(&args.state).map_err(|e| e.to_string())?;
            println!("enabled: {}", cfg.enabled);
            println!(
                "endpoint: {}",
                cfg.endpoint.as_deref().unwrap_or("(none; no default)")
            );
            println!(
                "policy: {}",
                if cfg.policy_locked_off {
                    "disabled (locked off)"
                } else {
                    "opt-in"
                }
            );
            println!("rotation_days: {}", cfg.rotation_days);
            println!("tls_pins: {} configured", cfg.tls_pins.len());
            println!(
                "install_id: {}",
                state
                    .as_ref()
                    .map(|s| s.install_id.as_str())
                    .unwrap_or("(none)")
            );
        }
        "preview" => {
            // Exact payload shape. Before opt-in the id is a placeholder and
            // no state file is created.
            let id = State::load(&args.state)
                .map_err(|e| e.to_string())?
                .map(|s| s.install_id)
                .unwrap_or_else(|| PREVIEW_INSTALL_ID.to_owned());
            println!("{}", build_payload(args, &id)?.to_json());
            if !cfg.enabled {
                eprintln!("note: telemetry is disabled; this preview sent nothing.");
            }
        }
        "opt-in" => {
            let endpoint = args
                .endpoint
                .as_deref()
                .ok_or("opt-in requires --endpoint URL (there is no default endpoint)")?;
            // Show exactly what will be sent before recording consent.
            println!(
                "payload preview: {}",
                build_payload(args, PREVIEW_INSTALL_ID)?.to_json()
            );
            cfg.opt_in(endpoint).map_err(|e| e.to_string())?;
            cfg.save(&args.config).map_err(|e| e.to_string())?;
            let state = ensure_state(&cfg, &args.state, today())
                .map_err(|e| e.to_string())?
                .ok_or("opt-in did not create state")?;
            println!(
                "telemetry enabled for {endpoint}; install_id {} (rotates every {} days)",
                state.install_id, cfg.rotation_days
            );
            println!("opt out any time: oxidation-telemetry opt-out --send-delete");
        }
        "opt-out" => {
            // Revoke consent first-class: a failed deletion request (offline,
            // bad endpoint, corrupt state) is reported but never blocks opt-out.
            let state = State::load(&args.state);
            let mut delete_err = None;
            if args.send_delete {
                match (&state, &cfg.endpoint) {
                    (Ok(Some(state)), Some(_)) => {
                        match send_delete(
                            &cfg,
                            &state.install_id,
                            false,
                            &ConfiguredTransport(&cfg.tls_pins),
                        ) {
                            Ok(SendOutcome::Sent(code)) => println!("deletion sent (HTTP {code})"),
                            Ok(SendOutcome::DryRun) => unreachable!(),
                            Err(e) => delete_err = Some(e.to_string()),
                        }
                    }
                    (Err(e), _) => delete_err = Some(e.to_string()),
                    _ => println!("nothing to delete (no install id or endpoint)"),
                }
            }
            cfg.opt_out();
            // Attempt both steps; report every failure instead of stopping at the first.
            let mut failures = Vec::new();
            if config_unreadable {
                failures.push("config unreadable, left unchanged".to_owned());
            } else if let Err(e) = cfg.save(&args.config) {
                failures.push(format!("config not saved: {e}"));
            }
            if let Err(e) = clear_state(&args.state) {
                failures.push(format!("install id not cleared: {e}"));
            }
            if !failures.is_empty() {
                return Err(format!("opt-out incomplete: {}", failures.join("; ")));
            }
            println!("telemetry disabled; install id cleared. Nothing will be sent.");
            if let Some(e) = delete_err {
                return Err(format!("deletion request failed (opt-out completed): {e}"));
            }
        }
        "rotate" => {
            if !cfg.enabled {
                return Err("telemetry is disabled; nothing to rotate".into());
            }
            clear_state(&args.state).map_err(|e| e.to_string())?;
            let state = ensure_state(&cfg, &args.state, today())
                .map_err(|e| e.to_string())?
                .ok_or("rotation did not create state")?;
            println!("new install_id: {}", state.install_id);
        }
        "send" => {
            if !args.apply {
                let id = State::load(&args.state)
                    .map_err(|e| e.to_string())?
                    .map(|s| s.install_id)
                    .unwrap_or_else(|| PREVIEW_INSTALL_ID.to_owned());
                let payload = build_payload(args, &id)?;
                let outcome = send_payload(&cfg, &payload, true, &HttpTransport)
                    .map_err(|e| e.to_string())?;
                debug_assert_eq!(outcome, SendOutcome::DryRun);
                println!("dry-run, would send: {}", payload.to_json());
                println!("dry-run: nothing was sent. Use --apply to send (opt-in required).");
                return Ok(());
            }
            let state = ensure_state(&cfg, &args.state, today())
                .map_err(|e| e.to_string())?
                .ok_or("telemetry is disabled (opt-in required); nothing sent")?;
            let payload = build_payload(args, &state.install_id)?;
            match send_payload(&cfg, &payload, false, &ConfiguredTransport(&cfg.tls_pins))
                .map_err(|e| e.to_string())?
            {
                SendOutcome::Sent(code) => println!("sent (HTTP {code}): {}", payload.to_json()),
                SendOutcome::DryRun => unreachable!(),
            }
        }
        "delete" => {
            let state = State::load(&args.state)
                .map_err(|e| e.to_string())?
                .ok_or("no install id; nothing to delete")?;
            if !args.apply {
                println!(
                    "dry-run, would send: {}",
                    delete_payload_json(&state.install_id).map_err(|e| e.to_string())?
                );
                println!("dry-run: nothing was sent. Use --apply to send deletion.");
                return Ok(());
            }
            match send_delete(
                &cfg,
                &state.install_id,
                false,
                &ConfiguredTransport(&cfg.tls_pins),
            )
            .map_err(|e| e.to_string())?
            {
                SendOutcome::Sent(code) => println!("deletion sent (HTTP {code})"),
                SendOutcome::DryRun => unreachable!(),
            }
            // Rotate so future payloads cannot be linked to deleted records.
            clear_state(&args.state).map_err(|e| e.to_string())?;
            if cfg.enabled {
                let _ = ensure_state(&cfg, &args.state, today()).map_err(|e| e.to_string())?;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)).and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_a_status_only_option() {
        assert!(
            !parse_args(["status"].map(str::to_owned).into_iter())
                .unwrap()
                .json
        );
        assert!(
            parse_args(["status", "--json"].map(str::to_owned).into_iter())
                .unwrap()
                .json
        );
        assert!(matches!(
            parse_args(["preview", "--json"].map(str::to_owned).into_iter()),
            Err(err) if err.starts_with("unknown option \"--json\"")
        ));
    }

    #[test]
    fn status_json_escapes_paths() {
        let args = parse_args(
            [
                "status",
                "--config",
                "cfg\"\\\n\r\t\u{001f}",
                "--state",
                "état",
            ]
            .map(str::to_owned)
            .into_iter(),
        )
        .unwrap();
        assert_eq!(
            status_json(&Config::default(), &args),
            r#"{"enabled":false,"endpoint_configured":false,"config_path":"cfg\"\\\n\r\t\u001f","state_path":"état","schema":1}"#
        );
    }
}
