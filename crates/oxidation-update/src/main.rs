//! `oxidation-update`: read-only operator CLI for the staged-reboot policy.
//!
//! * `check-config [--config PATH] [--json]`: parse + validate, print effective settings.
//! * `status [--config PATH] [--json]`: evaluate the decision exactly as
//!   the agent does. It never calls `act`, so it can never reboot.
//!
//! Exit codes: 0 ok, 2 usage error or invalid/unreadable config.

use oxidation_update::{
    evaluate_deferral, BootcProbe, Config, SystemClock, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: oxidation-update <command> [options]\n\
\n\
commands:\n  \
check-config [--config PATH] [--json]  validate config, print effective settings\n  \
status [--config PATH] [--json]        show the current reboot decision (never reboots)\n\
\n\
options:\n  \
--config PATH   config file (default /etc/oxidation/update.conf)\n  \
--json          machine-readable output\n  \
-h, --help      show this help\n  \
-V, --version   show version\n";

/// Directories a root run may take `bootc`/`systemctl` from, in
/// order — the same fixed list oxidation-fw uses.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Effective uid is root, from `/proc/self/status`; unreadable or
/// unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve a helper name for the status probes. Root never
/// resolves through the inherited `PATH` — a spoofed `PATH`
/// could redirect a root `oxidation-update status` to an
/// attacker binary — and takes the first existing candidate in
/// [`TRUSTED_DIRS`]. When no trusted candidate exists the bare
/// name is kept only unprivileged; as root a deliberately
/// nonexistent absolute path is returned so the probe fails
/// closed instead of falling back to `PATH`. Unprivileged runs
/// keep the plain name (PATH lookup), as before. `exists` is
/// the filesystem seam for tests.
fn helper_program(name: &str, root: bool, exists: impl Fn(&Path) -> bool) -> PathBuf {
    if !root {
        return PathBuf::from(name);
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|candidate| exists(candidate))
        .unwrap_or_else(|| PathBuf::from(format!("/nonexistent/{name}")))
}

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Help,
    Version,
    CheckConfig { config: PathBuf, json: bool },
    Status { config: PathBuf, json: bool },
}

fn parse_args(args: &[String]) -> Result<Cmd, String> {
    let mut iter = args.iter();
    let Some(first) = iter.next() else {
        return Err("missing command".into());
    };
    let status = match first.as_str() {
        "-h" | "--help" | "help" => return Ok(Cmd::Help),
        "-V" | "--version" => return Ok(Cmd::Version),
        "check-config" => false,
        "status" => true,
        other => return Err(format!("unknown command {other:?}")),
    };
    let mut config = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut json = false;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Cmd::Help),
            "--config" => config = iter.next().ok_or("--config requires a path")?.into(),
            "--json" => json = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(if status {
        Cmd::Status { config, json }
    } else {
        Cmd::CheckConfig { config, json }
    })
}

/// Minimal JSON string escaping (std-only crate, no serde).
fn json_str(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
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
    out.push('"');
    out
}

/// Mirrors `Config::load`: only NotFound means "defaults".
fn config_source(path: &Path) -> &'static str {
    match std::fs::metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => "missing (defaults)",
        _ => "file",
    }
}

fn summary(config: &Config) -> String {
    format!(
        "auto_update: {}\nauto_reboot: {}\nwindow: {}\ndefer_until_file: {}\nmax_defer_hours: {}\nrequire_healthy: {}\n",
        config.auto_update,
        config.auto_reboot,
        config.window.describe(),
        config
            .defer_until_file
            .as_ref()
            .map_or("none".to_string(), |p| p.display().to_string()),
        config.max_defer_hours,
        config.require_healthy,
    )
}

fn config_json(path: &Path, config: &Config) -> String {
    let source = config_source(path);
    let defer_until_file = config
        .defer_until_file
        .as_deref()
        .map_or_else(|| "null".to_string(), |p| json_str(&p.to_string_lossy()));
    format!(
        "{{\"config\":{},\"config_source\":{},\"valid\":true,\
         \"auto_update\":{},\"auto_reboot\":{},\"window\":{},\
         \"defer_until_file\":{},\"max_defer_hours\":{},\
         \"require_healthy\":{}}}\n",
        json_str(&path.to_string_lossy()),
        json_str(source),
        config.auto_update,
        config.auto_reboot,
        json_str(&config.window.describe()),
        defer_until_file,
        config.max_defer_hours,
        config.require_healthy,
    )
}

/// Returns (exit code, stdout text, stderr text).
fn run(args: &[String]) -> (u8, String, String) {
    let cmd = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(err) => {
            return (
                2,
                String::new(),
                format!("oxidation-update: {err}\n{USAGE}"),
            )
        }
    };
    match cmd {
        Cmd::Help => (0, USAGE.to_string(), String::new()),
        Cmd::Version => (
            0,
            format!("oxidation-update {}\n", env!("CARGO_PKG_VERSION")),
            String::new(),
        ),
        Cmd::CheckConfig { config, json } => match Config::load(&config) {
            Ok(cfg) if json => (0, config_json(&config, &cfg), String::new()),
            Ok(cfg) => (
                0,
                format!(
                    "config: {} [{}]\nvalid\n{}",
                    config.display(),
                    config_source(&config),
                    summary(&cfg)
                ),
                String::new(),
            ),
            Err(err) => (2, String::new(), format!("invalid config: {err}\n")),
        },
        Cmd::Status { config, json } => {
            let cfg = match Config::load(&config) {
                Ok(cfg) => cfg,
                Err(err) => return (2, String::new(), format!("invalid config: {err}\n")),
            };
            // Same probes as oxidation-agent. `act` is deliberately not
            // imported: status is evaluate-only.
            let decision = evaluate_deferral(
                &cfg,
                &SystemClock,
                &BootcProbe {
                    program: helper_program("bootc", euid_is_root(), |candidate| {
                        candidate.is_file()
                    }),
                },
                &SystemdHealth {
                    program: Some(helper_program("systemctl", euid_is_root(), |candidate| {
                        candidate.is_file()
                    })),
                },
                cfg.deferral(),
            );
            let out = if json {
                format!(
                    "{{\"decision\":{},\"description\":{},\"auto_update\":{},\"auto_reboot\":{},\"config\":{},\"config_source\":{}}}\n",
                    json_str(decision.token()),
                    json_str(&decision.describe()),
                    cfg.auto_update,
                    cfg.auto_reboot,
                    json_str(&config.display().to_string()),
                    json_str(config_source(&config)),
                )
            } else {
                format!("{}\n{}\n", decision.token(), decision.describe())
            };
            (0, out, String::new())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, out, err) = run(&args);
    print!("{out}");
    eprint!("{err}");
    ExitCode::from(code)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn a(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn tmp(name: &str, body: Option<&str>) -> PathBuf {
        let path = std::env::temp_dir().join(format!("oxupd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        if let Some(body) = body {
            std::fs::write(&path, body).unwrap();
        }
        path
    }

    #[test]
    fn root_resolves_helpers_from_trusted_dirs_only() {
        assert_eq!(
            helper_program("bootc", true, |candidate| {
                candidate == Path::new("/usr/bin/bootc")
            }),
            PathBuf::from("/usr/bin/bootc")
        );
        // No trusted candidate as root: a nonexistent absolute
        // path, so the probe fails closed instead of using PATH.
        assert_eq!(
            helper_program("bootc", true, |_| false),
            PathBuf::from("/nonexistent/bootc")
        );
        // Unprivileged: plain name, PATH lookup as before.
        assert_eq!(
            helper_program("bootc", false, |_| false),
            PathBuf::from("bootc")
        );
    }

    #[test]
    fn parses_args() {
        assert_eq!(
            parse_args(&a(&["check-config"])),
            Ok(Cmd::CheckConfig {
                config: DEFAULT_CONFIG_PATH.into(),
                json: false
            })
        );
        assert_eq!(
            parse_args(&a(&["check-config", "--config", "/x", "--json"])),
            Ok(Cmd::CheckConfig {
                config: "/x".into(),
                json: true
            })
        );
        assert_eq!(
            parse_args(&a(&["status", "--json", "--config", "/x"])),
            Ok(Cmd::Status {
                config: "/x".into(),
                json: true
            })
        );
        assert_eq!(parse_args(&a(&["--help"])), Ok(Cmd::Help));
        assert_eq!(parse_args(&a(&["--version"])), Ok(Cmd::Version));
        assert!(parse_args(&a(&[])).is_err());
        assert!(parse_args(&a(&["bogus"])).is_err());
        assert!(parse_args(&a(&["status", "--nope"])).is_err());
        assert!(parse_args(&a(&["status", "--config"])).is_err());
    }

    #[test]
    fn check_config_json_renders_effective_settings() {
        let file = tmp(
            "json",
            Some(concat!(
                "auto_reboot=true\nwindow_start=01:00\nwindow_end=03:00\n",
                "defer_until_file=/run/a\"b\\c\td\u{001f}é\n",
                "max_defer_hours=48\nrequire_healthy=false\n",
            )),
        );
        let (code, out, err) = run(&a(&[
            "check-config",
            "--json",
            "--config",
            file.to_str().unwrap(),
        ]));
        let _ = std::fs::remove_file(&file);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(
            out,
            format!(
                "{{\"config\":{},\"config_source\":\"file\",\"valid\":true,\
                 \"auto_update\":false,\"auto_reboot\":true,\"window\":\"01:00-03:00 on every day\",\
                 \"defer_until_file\":\"/run/a\\\"b\\\\c\\td\\u001fé\",\
                 \"max_defer_hours\":48,\"require_healthy\":false}}\n",
                json_str(file.to_str().unwrap())
            )
        );
    }

    #[test]
    fn check_config_json_renders_missing_defaults() {
        let missing = tmp("json-missing", None);
        let (code, out, err) = run(&a(&[
            "check-config",
            "--json",
            "--config",
            missing.to_str().unwrap(),
        ]));
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(
            out,
            format!(
                "{{\"config\":{},\"config_source\":\"missing (defaults)\",\"valid\":true,\
                 \"auto_update\":false,\"auto_reboot\":false,\"window\":\"02:00-04:00 on every day\",\
                 \"defer_until_file\":null,\"max_defer_hours\":168,\"require_healthy\":true}}\n",
                json_str(missing.to_str().unwrap())
            )
        );
    }

    #[test]
    fn check_config_json_reports_invalid_config_on_stderr() {
        let bad = tmp("json-bad", Some("auto_rebot=true\n"));
        let path = bad.to_str().unwrap();
        let result = run(&a(&["check-config", "--json", "--config", path]));
        assert_eq!(result, run(&a(&["status", "--json", "--config", path])));
        let _ = std::fs::remove_file(&bad);
        let (code, out, err) = result;
        assert_eq!((code, out.as_str()), (2, ""));
        assert_eq!(
            err,
            format!("invalid config: {path}: line 1: unknown key \"auto_rebot\"\n")
        );
    }

    #[test]
    fn unknown_flag_exits_2() {
        assert_eq!(run(&a(&["status", "--nope"])).0, 2);
        assert_eq!(run(&a(&["--help"])).0, 0);
        assert!(run(&a(&["--version"])).1.starts_with("oxidation-update "));
    }

    #[test]
    fn check_config_valid_invalid_missing() {
        let ok = tmp(
            "ok",
            Some("auto_reboot=true\nwindow_start=01:00\nwindow_end=03:00\n"),
        );
        let (code, out, _) = run(&a(&["check-config", "--config", ok.to_str().unwrap()]));
        assert_eq!(code, 0);
        assert!(
            out.contains("auto_reboot: true") && out.contains("01:00-03:00"),
            "{out}"
        );

        let bad = tmp("bad", Some("auto_rebot=true\n"));
        let (code, _, err) = run(&a(&["check-config", "--config", bad.to_str().unwrap()]));
        assert_eq!(code, 2);
        assert!(err.contains("unknown key"), "{err}");

        // Config::load treats a missing file as defaults, so this is valid.
        let missing = tmp("missing", None);
        let (code, out, _) = run(&a(&["check-config", "--config", missing.to_str().unwrap()]));
        assert_eq!(code, 0);
        assert!(
            out.contains("missing (defaults)")
                && out.contains("auto_update: false")
                && out.contains("auto_reboot: false"),
            "{out}"
        );
        let _ = std::fs::remove_file(ok);
        let _ = std::fs::remove_file(bad);
    }

    #[test]
    fn status_json_disabled_and_invalid() {
        let off = tmp("off", Some("auto_reboot=false\n"));
        let (code, out, _) = run(&a(&["status", "--json", "--config", off.to_str().unwrap()]));
        assert_eq!(code, 0);
        assert!(
            out.starts_with("{\"decision\":\"disabled\",\"description\":\"disabled: "),
            "{out}"
        );
        assert!(
            out.contains("\"auto_update\":false")
                && out.contains("\"auto_reboot\":false")
                && out.contains("\"config_source\":\"file\"}"),
            "{out}"
        );
        let (_, text, _) = run(&a(&["status", "--config", off.to_str().unwrap()]));
        assert!(text.starts_with("disabled\ndisabled: "), "{text}");

        let bad = tmp("sbad", Some("window_days=funday\n"));
        assert_eq!(run(&a(&["status", "--config", bad.to_str().unwrap()])).0, 2);
        let _ = std::fs::remove_file(off);
        let _ = std::fs::remove_file(bad);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }
}
