use std::path::PathBuf;
use std::process::ExitCode;

use oxidation_telemetry::tls::{select_transport, PinSet, TlsPolicy, TlsTransport, TransportKind};
use oxidation_telemetry::{
    clear_pending_delete, clear_state, delete_payload_json, detect_arch, detect_codename,
    detect_os_version, ensure_state, rotate_state, send_delete, send_payload, today, Config,
    HttpTransport, Payload, PendingDelete, SendOutcome, State, Transport, UpdateSuccess,
    DEFAULT_CONFIG_PATH, DEFAULT_STATE_PATH, PREVIEW_INSTALL_ID, SCHEMA,
};

const USAGE: &str = "\
Usage: oxidation-telemetry <status|preview|opt-in|opt-out|rotate|send|delete> [options]
Telemetry is disabled by default. The weekly timer sends nothing unless you opted in.
  status [--json]                 show config/state (never sends)
  preview                         print the exact payload JSON (never sends, creates no state)
  opt-in --endpoint URL           explicitly enable with your endpoint (https, or http loopback)
  opt-out [--send-delete]         disable, clear install id; --send-delete also sends deletion
                                  (a failed deletion is kept for retry: delete --apply)
  rotate                          replace the install id now (enabled only)
  send [--apply] [--if-enabled]   dry-run by default; --apply actually sends (enabled only);
                                  --if-enabled makes disabled a quiet no-op (timer use)
  delete [--apply]                dry-run by default; --apply sends deletion, then rotates id
Options: --config PATH --state PATH --os-version V --arch A
         --update-success true|false|unknown --hardware-class CLASS
         --codename NAME --update-channel beta|stable|lts|rolling
         --boot-success true|false|unknown
         --failure-reason none|bootloader|kernel-panic|init-failed|disk-full|
           network|update-rollback|secure-boot|installer|driver|unknown";

struct Args {
    command: String,
    config: PathBuf,
    state: PathBuf,
    json: bool,
    endpoint: Option<String>,
    apply: bool,
    dry_run: bool,
    send_delete: bool,
    if_enabled: bool,
    os_version: Option<String>,
    arch: Option<String>,
    update_success: UpdateSuccess,
    hardware_class: String,
    codename: Option<String>,
    update_channel: String,
    boot_success: UpdateSuccess,
    failure_reason: String,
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
        dry_run: false,
        send_delete: false,
        if_enabled: false,
        os_version: None,
        arch: None,
        update_success: UpdateSuccess::Unknown,
        hardware_class: "unknown".into(),
        codename: None,
        update_channel: oxidation_telemetry::DEFAULT_UPDATE_CHANNEL.into(),
        boot_success: UpdateSuccess::Unknown,
        failure_reason: "none".into(),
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
            "--codename" => args.codename = Some(value("--codename")?),
            "--update-channel" => args.update_channel = value("--update-channel")?,
            "--failure-reason" => args.failure_reason = value("--failure-reason")?,
            "--boot-success" => {
                args.boot_success =
                    UpdateSuccess::parse_field(&value("--boot-success")?, "boot_success")
                        .map_err(|e| e.to_string())?
            }
            "--apply" => {
                args.apply = true;
                args.dry_run = false;
            }
            "--send-delete" => args.send_delete = true,
            "--if-enabled" => args.if_enabled = true,
            "--dry-run" => {
                args.dry_run = true;
                args.apply = false;
            }
            "--json" if args.command == "status" => args.json = true,
            other => return Err(format!("unknown option {other:?}\n{USAGE}")),
        }
    }
    // Never accept a flag the command would silently ignore: in
    // particular `opt-out --dry-run --send-delete` must not perform a
    // real deletion and clear local state. Dry-run is implemented by
    // send/delete and is a no-op for the read-only status/preview.
    if args.dry_run && matches!(args.command.as_str(), "opt-in" | "opt-out" | "rotate") {
        return Err(format!(
            "--dry-run is not supported for {}; nothing was done\n{USAGE}",
            args.command
        ));
    }
    if args.apply && !matches!(args.command.as_str(), "send" | "delete") {
        return Err(format!(
            "--apply is only supported for send and delete; nothing was done\n{USAGE}"
        ));
    }
    if args.send_delete && args.command != "opt-out" {
        return Err(format!(
            "--send-delete is only supported for opt-out; nothing was done\n{USAGE}"
        ));
    }
    if args.if_enabled && args.command != "send" {
        return Err(format!(
            "--if-enabled is only supported for send; nothing was done\n{USAGE}"
        ));
    }
    if args.endpoint.is_some() && args.command != "opt-in" {
        return Err(format!(
            "--endpoint is only supported for opt-in; nothing was done\n{USAGE}"
        ));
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

fn status_json(cfg: &Config, args: &Args, pending_delete: bool) -> String {
    format!(
        "{{\"enabled\":{},\"endpoint_configured\":{},\"pending_delete\":{},\"config_path\":\"{}\",\
         \"state_path\":\"{}\",\"schema\":{SCHEMA}}}",
        cfg.enabled,
        cfg.endpoint.is_some(),
        pending_delete,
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
    .and_then(|p| {
        p.with_v2(
            args.codename.as_deref().unwrap_or(&detect_codename()),
            &args.update_channel,
            args.boot_success,
            &args.failure_reason,
        )
    })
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

/// Send one deletion per id (current + rotated-away). Returns the ids
/// whose deletion failed, so the caller can keep exactly those for
/// retry; successes are not re-owed.
fn send_deletions(snapshot: &PendingDelete) -> Vec<String> {
    let delete_cfg = snapshot.delete_config();
    snapshot
        .all_ids()
        .into_iter()
        .filter(|id| {
            send_delete(
                &delete_cfg,
                id,
                false,
                &ConfiguredTransport(&snapshot.tls_pins),
            )
            .is_err()
        })
        .collect()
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
        "status" if args.json => {
            let pending = PendingDelete::load(&args.state)
                .map_err(|e| e.to_string())?
                .is_some();
            println!("{}", status_json(&cfg, args, pending))
        }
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
            if PendingDelete::load(&args.state)
                .map_err(|e| e.to_string())?
                .is_some()
            {
                println!("pending_delete: yes (retry with: oxidation-telemetry delete --apply)");
            }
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
            // Revoke local consent FIRST, before any network request: a
            // slow or hung receiver must never leave enabled consent on
            // disk. Snapshot what the optional deletion needs, save the
            // disabled config and clear the install id, and only then
            // send the deletion from the snapshot.
            let state = State::load(&args.state);
            let pending = PendingDelete::load(&args.state);
            let snapshot: Option<PendingDelete> = match (&state, &cfg.endpoint) {
                (Ok(Some(state)), Some(endpoint)) => Some(PendingDelete {
                    install_id: state.install_id.clone(),
                    // Rotated-away ids too: their records must be
                    // erased on opt-out, not only the current id's.
                    extra_ids: state.all_ids(today()).into_iter().skip(1).collect(),
                    endpoint: endpoint.clone(),
                    tls_pins: cfg.tls_pins.clone(),
                }),
                // No live id/endpoint: a kept retry record is the snapshot.
                _ => pending.as_ref().ok().cloned().flatten(),
            };
            let mut snapshot_err = None;
            if args.send_delete && snapshot.is_none() {
                snapshot_err = match (&state, &pending) {
                    (Err(e), _) => Some(e.to_string()),
                    (_, Err(e)) => Some(e.to_string()),
                    _ => None,
                };
            }
            cfg.opt_out();
            // Attempt both local steps; report every failure.
            let mut failures = Vec::new();
            if config_unreadable {
                failures.push("config unreadable, left unchanged".to_owned());
            } else if let Err(e) = cfg.save(&args.config) {
                failures.push(format!("config not saved: {e}"));
            }
            if let Err(e) = clear_state(&args.state) {
                failures.push(format!("install id not cleared: {e}"));
            }
            if failures.is_empty() {
                println!("telemetry disabled; install id cleared. Nothing will be sent.");
            }
            let mut delete_err = snapshot_err;
            if args.send_delete {
                match &snapshot {
                    Some(snapshot) => {
                        let failed = send_deletions(snapshot);
                        if failed.is_empty() {
                            println!(
                                "deletion sent for {} install id(s)",
                                snapshot.all_ids().len()
                            );
                            if let Err(e) = clear_pending_delete(&args.state) {
                                delete_err = Some(format!(
                                    "deletion sent but retry record not cleared: {e}"
                                ));
                            }
                        } else {
                            // Keep a deletion-only retry record (no send
                            // permission) holding exactly the ids whose
                            // deletion failed, so it can still be
                            // completed later.
                            let retry = PendingDelete {
                                install_id: failed[0].clone(),
                                extra_ids: failed[1..].to_vec(),
                                endpoint: snapshot.endpoint.clone(),
                                tls_pins: snapshot.tls_pins.clone(),
                            };
                            delete_err = Some(match retry.save(&args.state) {
                                Ok(()) => format!(
                                    "deletion failed for {} install id(s); kept for retry (oxidation-telemetry delete --apply)",
                                    failed.len()
                                ),
                                Err(save_err) => format!(
                                    "deletion failed for {} install id(s); retry record could not be saved: {save_err}",
                                    failed.len()
                                ),
                            });
                        }
                    }
                    None if delete_err.is_none() => {
                        println!("nothing to delete (no install id or endpoint)")
                    }
                    None => {}
                }
            }
            if !failures.is_empty() {
                let mut message = format!("opt-out incomplete: {}", failures.join("; "));
                if let Some(e) = delete_err {
                    message.push_str(&format!("; deletion request failed: {e}"));
                }
                return Err(message);
            }
            if let Some(e) = delete_err {
                return Err(format!("deletion request failed (opt-out completed): {e}"));
            }
        }
        "rotate" => {
            if !cfg.enabled {
                return Err("telemetry is disabled; nothing to rotate".into());
            }
            // rotate_state keeps the outgoing id in local history so
            // opt-out can still delete its records; a bare clear would
            // orphan them server-side until retention expiry.
            let state = rotate_state(&cfg, &args.state, today())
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
            let Some(state) =
                ensure_state(&cfg, &args.state, today()).map_err(|e| e.to_string())?
            else {
                // Timer path: opted-out installs must not fail a unit
                // weekly or create state; they simply send nothing.
                if args.if_enabled {
                    println!("telemetry is disabled; nothing sent.");
                    return Ok(());
                }
                return Err("telemetry is disabled (opt-in required); nothing sent".into());
            };
            let payload = build_payload(args, &state.install_id)?;
            match send_payload(&cfg, &payload, false, &ConfiguredTransport(&cfg.tls_pins))
                .map_err(|e| e.to_string())?
            {
                SendOutcome::Sent(code) => println!("sent (HTTP {code}): {}", payload.to_json()),
                SendOutcome::DryRun => unreachable!(),
            }
        }
        "delete" => {
            // Deletion set: the live id, rotated-away ids still inside
            // retention, and any ids a kept retry record still owes.
            // The retry record grants no send permission; consent stays
            // whatever the config says.
            let state = State::load(&args.state).map_err(|e| e.to_string())?;
            let pending = PendingDelete::load(&args.state).map_err(|e| e.to_string())?;
            let mut ids: Vec<String> = Vec::new();
            if let Some(state) = &state {
                ids.extend(state.all_ids(today()));
            }
            if let Some(pending) = &pending {
                for id in pending.all_ids() {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
            if ids.is_empty() {
                return Err("no install id; nothing to delete".into());
            }
            let snapshot = if cfg.endpoint.is_some() {
                PendingDelete {
                    install_id: ids[0].clone(),
                    extra_ids: ids[1..].to_vec(),
                    endpoint: cfg.endpoint.clone().unwrap_or_default(),
                    tls_pins: cfg.tls_pins.clone(),
                }
            } else if let Some(pending) = &pending {
                PendingDelete {
                    install_id: ids[0].clone(),
                    extra_ids: ids[1..].to_vec(),
                    endpoint: pending.endpoint.clone(),
                    tls_pins: pending.tls_pins.clone(),
                }
            } else {
                return Err("no endpoint configured for delete".into());
            };
            if !args.apply {
                for id in &ids {
                    println!(
                        "dry-run, would send: {}",
                        delete_payload_json(id).map_err(|e| e.to_string())?
                    );
                }
                println!("dry-run: nothing was sent. Use --apply to send deletion.");
                return Ok(());
            }
            let failed = send_deletions(&snapshot);
            if !failed.is_empty() {
                // Preserve the retry record with exactly the failed
                // ids; do not rotate/clear, the ids are the deletion
                // credential.
                let retry = PendingDelete {
                    install_id: failed[0].clone(),
                    extra_ids: failed[1..].to_vec(),
                    endpoint: snapshot.endpoint.clone(),
                    tls_pins: snapshot.tls_pins.clone(),
                };
                return Err(match retry.save(&args.state) {
                    Ok(()) => format!(
                        "deletion request failed for {} install id(s); kept for retry (oxidation-telemetry delete --apply)",
                        failed.len()
                    ),
                    Err(save_err) => format!(
                        "deletion request failed for {} install id(s); retry record could not be saved: {save_err}",
                        failed.len()
                    ),
                });
            }
            println!("deletion sent for {} install id(s)", ids.len());
            clear_pending_delete(&args.state).map_err(|e| e.to_string())?;
            // Rotate so future payloads cannot be linked to deleted
            // records. Only when a live id was among those deleted;
            // history is cleared with the state because every known
            // id has now been erased server-side.
            if state.is_some() {
                clear_state(&args.state).map_err(|e| e.to_string())?;
                if cfg.enabled {
                    let _ = ensure_state(&cfg, &args.state, today()).map_err(|e| e.to_string())?;
                }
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
    fn dry_run_rejected_for_mutating_commands_without_it() {
        for command in ["opt-in", "opt-out", "rotate"] {
            let err = match parse_args([command, "--dry-run"].map(str::to_owned).into_iter()) {
                Ok(_) => panic!("{command} --dry-run must be rejected"),
                Err(err) => err,
            };
            assert!(
                err.contains("--dry-run is not supported"),
                "{command}: {err}"
            );
        }
        // The dangerous combination in particular must not parse.
        assert!(parse_args(
            ["opt-out", "--dry-run", "--send-delete"]
                .map(str::to_owned)
                .into_iter()
        )
        .is_err());
        for command in ["send", "delete"] {
            let args = parse_args([command, "--dry-run"].map(str::to_owned).into_iter()).unwrap();
            assert!(args.dry_run && !args.apply, "{command}");
        }
        // Last flag wins between --apply and --dry-run.
        let args = parse_args(
            ["send", "--apply", "--dry-run"]
                .map(str::to_owned)
                .into_iter(),
        )
        .unwrap();
        assert!(args.dry_run && !args.apply);
        // Other ignored flags are rejected too.
        assert!(parse_args(["status", "--apply"].map(str::to_owned).into_iter()).is_err());
        assert!(parse_args(["send", "--send-delete"].map(str::to_owned).into_iter()).is_err());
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
            status_json(&Config::default(), &args, false),
            r#"{"enabled":false,"endpoint_configured":false,"pending_delete":false,"config_path":"cfg\"\\\n\r\t\u001f","state_path":"état","schema":2}"#
        );
    }
}
