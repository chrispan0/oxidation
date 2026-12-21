//! oxidation-web binary: `oxidation-web [--bind ADDR] [--token-file PATH]`
//! Default 127.0.0.1:9091 (9090 is Cockpit). Override with --bind or
//! OXIDATION_WEB_ADDR. Read-only. With a token configured every route
//! except /healthz requires it; without one the server refuses
//! non-loopback binds. TLS is terminated by a reverse proxy; see
//! docs/web-ui-auth-tls.md.

use oxidation_web::{auth, serve_with, ServeConfig};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
oxidation-web: read-only host dashboard (std-only)

USAGE:
  oxidation-web [--bind ADDR] [--token-file PATH]
                                serve (default 127.0.0.1:9091,
                                or $OXIDATION_WEB_ADDR)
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
  --allow-unauthenticated-nonloopback
                                permit a non-loopback bind with no
                                token; only behind an authenticating
                                reverse proxy that is the sole client

  With a token, clients send Authorization: Bearer <token> (or
  X-Oxidation-Token); browsers get a login page that sets an HttpOnly
  cookie. /healthz stays open. Without a token, non-loopback binds
  are refused. The token is never logged.

ROUTES (GET and HEAD):
  /                   host dashboard (login page when unauthenticated)
  /api/status         host status in JSON
  /api/health         host health checks
  /api/services       service units and state counts
  /api/services/UNIT  properties for one .service unit
  /api/logs           recent journal entries
  /api/update         bootc deployment status
  /api/update/check   explicit GET checks the registry when needed
  /api/login          POST with the token: sets the login cookie
  /api/logout         POST with the token: clears the login cookie
  /healthz            HTTP liveness (no auth)

The web UI is read-only. Mutations are disabled and gated to the oxctl CLI.
This server does not terminate TLS. Keep it on loopback and put a TLS
reverse proxy (or SSH tunnel) in front for remote access; see
docs/web-ui-auth-tls.md.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut addr =
        std::env::var("OXIDATION_WEB_ADDR").unwrap_or_else(|_| "127.0.0.1:9091".to_string());
    let mut token_file: Option<PathBuf> = None;
    let mut config = ServeConfig {
        cookie_secure: std::env::var("OXIDATION_WEB_COOKIE_SECURE")
            .is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "yes")),
        ..ServeConfig::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
            "--bind" => match args.get(i + 1) {
                Some(v) => {
                    addr = v.clone();
                    i += 1;
                }
                None => {
                    eprintln!("oxidation-web: --bind needs an address\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "--token-file" => match args.get(i + 1) {
                Some(v) => {
                    token_file = Some(PathBuf::from(v));
                    i += 1;
                }
                None => {
                    eprintln!("oxidation-web: --token-file needs a path\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "--cookie-secure" => config.cookie_secure = true,
            "--allow-unauthenticated-nonloopback" => {
                config.allow_unauthenticated_nonloopback = true;
            }
            other => {
                eprintln!("oxidation-web: unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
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
    match serve_with(&addr, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxidation-web: cannot serve on {addr}: {e}");
            ExitCode::FAILURE
        }
    }
}
