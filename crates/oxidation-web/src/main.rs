//! oxidation-web binary: `oxidation-web [--bind ADDR]`
//! Default 127.0.0.1:9091 (9090 is Cockpit). Override with --bind or
//! OXIDATION_WEB_ADDR. Read-only and unauthenticated: keep it on
//! loopback, behind Cockpit/a proxy, or forwarded over SSH.

use std::process::ExitCode;

const USAGE: &str = "\
oxidation-web: read-only host dashboard (std-only)

USAGE:
  oxidation-web [--bind ADDR]   serve (default 127.0.0.1:9091,
                                or $OXIDATION_WEB_ADDR)
  oxidation-web --help

ROUTES (GET and HEAD):
  /                   host dashboard
  /api/status         host status in JSON
  /api/health         host health checks
  /api/services       service units and state counts
  /api/services/UNIT  properties for one .service unit
  /api/logs           recent journal entries
  /api/update         bootc deployment status
  /api/update/check   explicit GET checks the registry when needed
  /healthz            HTTP liveness

The web UI is read-only. Mutations are disabled and gated to the oxctl CLI.
This server has no authentication or TLS. Keep it bound to localhost and
use an SSH tunnel or an authenticating reverse proxy for remote access.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut addr =
        std::env::var("OXIDATION_WEB_ADDR").unwrap_or_else(|_| "127.0.0.1:9091".to_string());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" | "help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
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
            other => {
                eprintln!("oxidation-web: unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match oxidation_web::serve(&addr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxidation-web: cannot serve on {addr}: {e}");
            ExitCode::FAILURE
        }
    }
}
