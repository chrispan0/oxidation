//! oxidation-web binary: `oxidation-web [--bind ADDR] [--token-file PATH]`
//! Default 127.0.0.1:9091 (9090 is Cockpit, kept as backup). Under
//! systemd socket activation (oxidation-web.socket, the shipped
//! default) the listener arrives on fd 3 and the process exits after
//! an idle period so idle RAM is zero. Override with --bind or
//! OXIDATION_WEB_ADDR. Read-only by default. With a token configured
//! every route except /healthz requires it; without one the server
//! refuses non-loopback binds and mutations can never run. A LAN
//! bind is an explicit alpha opt-in: --allow-lan plus a token plus
//! an oxidation-guard web_sources rule (docs/web-ui-auth-tls.md).
//! TLS is
//! terminated by a reverse proxy; see docs/web-ui-auth-tls.md.
//! Mutations are a separate explicit opt-in; see
//! docs/web-ui-mutations.md.

use oxidation_web::mutations::{parse_allowlist, unit_allowlistable};
use oxidation_web::privsep;
use oxidation_web::{auth, serve_with_listener, ServeConfig};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
oxidation-web: host dashboard (std-only, read-only by default)

USAGE:
  oxidation-web [--bind ADDR] [--token-file PATH] [MUTATION OPTIONS]
                                serve (default 127.0.0.1:9091,
                                or $OXIDATION_WEB_ADDR; under systemd
                                socket activation the fd-3 listener
                                wins and --bind is ignored)
  --drop-to-user NAME           after reading the token and binding
                                the listener, drop to NAME (setgroups/
                                setgid/setuid + no_new_privs, verified)
                                before serving; requires root or
                                already running as NAME. The token
                                file must then be 0600 and not owned
                                by NAME (or $OXIDATION_WEB_DROP_USER)
  --idle-exit-secs N            exit after N idle seconds (socket
                                activation default 600, direct bind
                                default never; 0 = never;
                                or $OXIDATION_WEB_IDLE_EXIT_SECS)
  oxidation-web --generate-token
                                print a fresh random access token
  oxidation-web --help

AUTH:
  --token-file PATH             read the access token from PATH
                                (or $OXIDATION_WEB_TOKEN_FILE,
                                $OXIDATION_WEB_TOKEN, or the systemd
                                credential oxidation-web-token)
  --cookie-secure               set Secure on the login cookie
                                (TLS reverse-proxy deployments;
                                or $OXIDATION_WEB_COOKIE_SECURE=1)
  --allow-lan                   permit a non-loopback (LAN) bind.
                                Requires a token and an oxidation-guard
                                web_sources rule restricting sources
                                to the LAN; plain HTTP, so the token
                                crosses the LAN in cleartext (alpha;
                                prefer a TLS proxy / SSH tunnel)
                                (or $OXIDATION_WEB_ALLOW_LAN=1)
  --allow-unauthenticated-nonloopback
                                permit a non-loopback bind with no
                                token; only behind an authenticating
                                reverse proxy that is the sole client

MUTATIONS (disabled by default; see docs/web-ui-mutations.md):
  --enable-mutations            enable authenticated mutations
                                (or $OXIDATION_WEB_ENABLE_MUTATIONS=1).
                                Requires a token and an allowlist
                                and/or --allow-update-check.
  --mutation-allowlist PATH     file of allowlisted .service units,
                                one per line (or
                                $OXIDATION_WEB_MUTATION_ALLOWLIST_FILE)
  --allow-unit UNIT             allowlist one unit (repeatable)
  --allow-update-check          also permit POST /api/update/check
                                (or $OXIDATION_WEB_ALLOW_UPDATE_CHECK=1)
  --mutations-dry-run-only      previews only; refuse execution
                                (or $OXIDATION_WEB_MUTATIONS_DRY_RUN_ONLY=1)
  --audit-log PATH              append audit records to PATH (0600,
                                no symlinks; always also stderr)
                                (or $OXIDATION_WEB_AUDIT_LOG)

  With a token, clients send Authorization: Bearer <token> (or
  X-Oxidation-Token); browsers get a login page that sets an HttpOnly
  session cookie with a server-enforced 24-hour expiry. /healthz
  stays open. Without a token, non-loopback binds
  are refused; with one they still need --allow-lan. Failed bearer
  attempts are rate-limited per source (lockout after repeated
  failures). The token is never logged.

ROUTES:
  GET  /                        host dashboard (login page when unauthenticated)
  GET  /api/status              host status in JSON
  GET  /api/health              host health checks
  GET  /api/services            service units and state counts
  GET  /api/services/UNIT       properties for one .service unit
  GET  /api/logs                recent journal entries
  GET  /api/update              bootc deployment status
  GET  /api/deployments         on-demand bootc image references
  GET  /api/storage             on-demand mounts and available disk usage
  GET  /api/net                 on-demand interfaces and counters
  GET  /api/update/check        cached registry check (stages nothing)
  GET  /api/mutations           mutation policy state and allowlist
  POST /api/login               with the token as bearer: sets a signed
                                24-hour session cookie (never the token)
  POST /api/logout              with the token: clears the login cookie
  POST /api/services/UNIT/ACTION
                                ACTION=start|stop|restart; mutations
                                only, dry run unless confirmed
  POST /api/update/check        trigger a fresh registry check;
                                mutations + --allow-update-check only
  GET  /healthz                 HTTP liveness (no auth)

This server does not terminate TLS. Default is loopback: put a TLS
reverse proxy (or SSH tunnel) in front for remote access. Direct
LAN serving (--allow-lan + token + guard web_sources) is an alpha
opt-in for trusted LANs only; see docs/web-ui-auth-tls.md.
";

fn env_flag(name: &str) -> Result<bool, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" | "" => Ok(false),
            _ => Err(format!("{name} must be 1/true/yes or 0/false/no")),
        },
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut addr =
        std::env::var("OXIDATION_WEB_ADDR").unwrap_or_else(|_| "127.0.0.1:9091".to_string());
    let mut token_file: Option<PathBuf> = None;
    let mut drop_user: Option<String> = std::env::var("OXIDATION_WEB_DROP_USER")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let mut idle_exit_secs: Option<u64> = match std::env::var("OXIDATION_WEB_IDLE_EXIT_SECS") {
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            eprintln!("oxidation-web: OXIDATION_WEB_IDLE_EXIT_SECS is not valid UTF-8");
            return ExitCode::from(2);
        }
        Ok(value) => {
            match value.trim().parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    eprintln!("oxidation-web: OXIDATION_WEB_IDLE_EXIT_SECS must be a non-negative integer");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let mut config = match (
        env_flag("OXIDATION_WEB_COOKIE_SECURE"),
        env_flag("OXIDATION_WEB_ALLOW_LAN"),
    ) {
        (Ok(cookie_secure), Ok(allow_lan)) => ServeConfig {
            cookie_secure,
            allow_lan,
            ..ServeConfig::default()
        },
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("oxidation-web: {error}");
            return ExitCode::from(2);
        }
    };
    // Mutation options from the environment first; flags add to them.
    let mut mutation_scope_used = false;
    for (name, slot) in [
        (
            "OXIDATION_WEB_ENABLE_MUTATIONS",
            &mut config.mutations.enabled,
        ),
        (
            "OXIDATION_WEB_ALLOW_UPDATE_CHECK",
            &mut config.mutations.allow_update_check,
        ),
        (
            "OXIDATION_WEB_MUTATIONS_DRY_RUN_ONLY",
            &mut config.mutations.dry_run_only,
        ),
    ] {
        match env_flag(name) {
            Ok(value) => {
                if value && name != "OXIDATION_WEB_ENABLE_MUTATIONS" {
                    mutation_scope_used = true;
                }
                *slot = value;
            }
            Err(error) => {
                eprintln!("oxidation-web: {error}");
                return ExitCode::from(2);
            }
        }
    }
    let mut allowlist_file: Option<PathBuf> =
        std::env::var_os("OXIDATION_WEB_MUTATION_ALLOWLIST_FILE").map(PathBuf::from);
    if allowlist_file.is_some() {
        mutation_scope_used = true;
    }
    if let Some(path) = std::env::var_os("OXIDATION_WEB_AUDIT_LOG") {
        config.mutations.audit_path = Some(PathBuf::from(path));
        mutation_scope_used = true;
    }
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].clone();
        let mut value = |flag: &str| -> Result<String, ExitCode> {
            match args.get(i + 1) {
                Some(v) => {
                    i += 1;
                    Ok(v.clone())
                }
                None => {
                    eprintln!("oxidation-web: {flag} needs a value\n\n{USAGE}");
                    Err(ExitCode::from(2))
                }
            }
        };
        match arg.as_str() {
            "--help" | "-h" | "help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--generate-token" => match auth::generate() {
                Ok(token) => {
                    println!("{token}");
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("oxidation-web: cannot generate token: {e}");
                    return ExitCode::FAILURE;
                }
            },
            "--bind" => match value("--bind") {
                Ok(v) => addr = v,
                Err(code) => return code,
            },
            "--token-file" => match value("--token-file") {
                Ok(v) => token_file = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--idle-exit-secs" => match value("--idle-exit-secs") {
                Ok(v) => match v.trim().parse::<u64>() {
                    Ok(n) => idle_exit_secs = Some(n),
                    Err(_) => {
                        eprintln!("oxidation-web: --idle-exit-secs must be a non-negative integer\n\n{USAGE}");
                        return ExitCode::from(2);
                    }
                },
                Err(code) => return code,
            },
            "--drop-to-user" => match value("--drop-to-user") {
                Ok(v) => drop_user = Some(v),
                Err(code) => return code,
            },
            "--cookie-secure" => config.cookie_secure = true,
            "--allow-lan" => config.allow_lan = true,
            "--allow-unauthenticated-nonloopback" => {
                config.allow_unauthenticated_nonloopback = true;
            }
            "--enable-mutations" => config.mutations.enabled = true,
            "--allow-update-check" => {
                config.mutations.allow_update_check = true;
                mutation_scope_used = true;
            }
            "--mutations-dry-run-only" => {
                config.mutations.dry_run_only = true;
                mutation_scope_used = true;
            }
            "--mutation-allowlist" => match value("--mutation-allowlist") {
                Ok(v) => {
                    allowlist_file = Some(PathBuf::from(v));
                    mutation_scope_used = true;
                }
                Err(code) => return code,
            },
            "--allow-unit" => match value("--allow-unit") {
                Ok(unit) => {
                    if let Err(error) = unit_allowlistable(&unit) {
                        eprintln!("oxidation-web: --allow-unit: {error}");
                        return ExitCode::from(2);
                    }
                    config.mutations.allowlist.insert(unit);
                    mutation_scope_used = true;
                }
                Err(code) => return code,
            },
            "--audit-log" => match value("--audit-log") {
                Ok(v) => {
                    config.mutations.audit_path = Some(PathBuf::from(v));
                    mutation_scope_used = true;
                }
                Err(code) => return code,
            },
            other => {
                eprintln!("oxidation-web: unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if mutation_scope_used && !config.mutations.enabled {
        eprintln!(
            "oxidation-web: mutation options require --enable-mutations \
             (or OXIDATION_WEB_ENABLE_MUTATIONS=1); refusing to guess intent"
        );
        return ExitCode::from(2);
    }
    if let Some(path) = &allowlist_file {
        match std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read mutation allowlist {}: {e}", path.display()))
            .and_then(|text| parse_allowlist(&text))
        {
            Ok(units) => config.mutations.allowlist.extend(units),
            Err(error) => {
                eprintln!("oxidation-web: {error}");
                return ExitCode::from(2);
            }
        }
    }
    match auth::load(token_file.as_deref(), |k| std::env::var(k).ok()) {
        Ok(loaded) => {
            for warning in &loaded.warnings {
                eprintln!("oxidation-web: WARNING: {warning}");
            }
            config.token = loaded.token;
        }
        Err(e) => {
            eprintln!("oxidation-web: {e}");
            return ExitCode::from(2);
        }
    }
    if let Err(error) = config.mutations.validate(config.token.is_some()) {
        eprintln!("oxidation-web: {error}");
        return ExitCode::from(2);
    }
    // Privilege drop staging: resolve the target and enforce the
    // strict token-file rule while still privileged. The drop
    // itself happens after the listener is bound, below.
    let drop_target = match &drop_user {
        Some(user) => match privsep::load_drop_target(user) {
            Ok(target) => {
                if let Some(path) =
                    privsep::token_file_path(token_file.as_deref(), |k| std::env::var(k).ok())
                {
                    if let Err(error) = privsep::check_token_file(&path, target.uid) {
                        eprintln!("oxidation-web: {error}");
                        return ExitCode::from(2);
                    }
                }
                Some(target)
            }
            Err(error) => {
                eprintln!("oxidation-web: {error}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    // systemd socket activation: LISTEN_FDS set means fd 3 is our
    // listener. listenfd's safe API keeps this crate free of unsafe
    // (workspace deny). A set-but-unusable activation env fails closed
    // instead of silently binding a second socket.
    let activated = std::env::var_os("LISTEN_FDS").is_some();
    // Bind (or take the socket-activation listener) while still
    // privileged, then drop, then serve. Without --drop-to-user
    // this is exactly the historical behaviour.
    let (listener, idle) = if activated {
        match listenfd::ListenFd::from_env().take_tcp_listener(0) {
            Ok(Some(listener)) => {
                let idle = match idle_exit_secs {
                    Some(0) => None,
                    Some(n) => Some(Duration::from_secs(n)),
                    None => Some(Duration::from_secs(600)),
                };
                (listener, idle)
            }
            Ok(None) => {
                eprintln!("oxidation-web: LISTEN_FDS set but no TCP listener on fd 3");
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("oxidation-web: cannot take socket-activation listener: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match std::net::TcpListener::bind(&addr) {
            Ok(listener) => (listener, None),
            Err(e) => {
                eprintln!("oxidation-web: cannot serve on {addr}: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    if let Some(target) = &drop_target {
        match privsep::drop_privileges(target) {
            Ok(()) => eprintln!(
                "oxidation-web: dropped privileges to {} (uid {}), no_new_privs set",
                target.user, target.uid
            ),
            Err(error) => {
                eprintln!("oxidation-web: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    let result = serve_with_listener(listener, config, idle);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxidation-web: cannot serve on {addr}: {e}");
            ExitCode::FAILURE
        }
    }
}
