//! oxidation-agent: Rust health/metrics/update service (std-only).
//! Serves Prometheus-style metrics + JSON health on 127.0.0.1:9109 (override OX_AGENT_ADDR).
//!
//! Staged-reboot policy (oxidation-update crate): the agent *evaluates
//! and reports* the decision (/healthz field, --reboot-check, journal
//! log on change) but never reboots. Its unit runs DynamicUser +
//! NoNewPrivileges, so it could not reboot even if it tried; actuation
//! is `oxpkg reboot-window --apply` as root (timer shipped disabled),
//! and only when auto_reboot=true is set in the update config.
use oxidation_update::{
    evaluate, BootcProbe, Config, Decision, SystemClock, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}
fn cmd(c: &str, a: &[&str]) -> String {
    Command::new(c)
        .args(a)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}
fn meminfo(k: &str) -> u64 {
    read("/proc/meminfo")
        .lines()
        .find(|l| l.starts_with(k))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        * 1024
}
fn update_config_path() -> PathBuf {
    std::env::var_os("OX_UPDATE_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// Current staged-reboot decision. Config errors defer (fail closed).
/// When auto_reboot is false (default) this is a config read only:
/// evaluate() returns Disabled before probing clock/bootc/health.
fn reboot_decision() -> Decision {
    let config = match Config::load(&update_config_path()) {
        Ok(config) => config,
        Err(err) => {
            return Decision::Defer {
                reason: format!("update config invalid ({err}); failing closed"),
            }
        }
    };
    evaluate(
        &config,
        &SystemClock,
        &BootcProbe {
            program: PathBuf::from("bootc"),
        },
        &SystemdHealth {
            program: Some(PathBuf::from("systemctl")),
        },
        config.defer_until(),
    )
}

fn metrics() -> String {
    let up: f64 = read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    let load: f64 = read("/proc/loadavg")
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    let selinux = if read("/sys/fs/selinux/enforce").trim() == "1" {
        1
    } else {
        0
    };
    format!(
        "# Oxidation agent metrics\n\
oxidation_uptime_seconds {up}\n\
oxidation_load1 {load}\n\
oxidation_memory_total_bytes {}\n\
oxidation_memory_available_bytes {}\n\
oxidation_selinux_enforcing {selinux}\n\
oxidation_staged_reboot_decision{{state=\"{}\"}} 1\n",
        meminfo("MemTotal:"),
        meminfo("MemAvailable:"),
        reboot_decision().token()
    )
}
fn health() -> String {
    let failed = cmd("systemctl", &["--failed", "--no-legend"]);
    let bootc = cmd("bootc", &["status", "--json"]);
    format!(
        "{{\"host\":\"{}\",\"selinux_enforcing\":{},\"failed_units\":{},\"staged_reboot\":\"{}\",\"bootc\":{}}}",
        read("/proc/sys/kernel/hostname").trim(),
        read("/sys/fs/selinux/enforce").trim() == "1",
        failed.lines().filter(|l| !l.trim().is_empty()).count(),
        reboot_decision().token(),
        if bootc.is_empty() {
            "null".into()
        } else {
            bootc
        }
    )
}
fn main() {
    let addr = std::env::var("OX_AGENT_ADDR").unwrap_or_else(|_| "127.0.0.1:9109".into());
    if std::env::args().any(|a| a == "--reboot-check") {
        // One-shot policy evaluation for operators/scripts. Report
        // only: this binary never reboots (see module docs).
        let decision = reboot_decision();
        println!("{}", decision.describe());
        std::process::exit(if matches!(decision, Decision::Unhealthy { .. }) {
            1
        } else {
            0
        });
    }
    if std::env::args().any(|a| a == "--once") {
        print!("{}", metrics());
        println!("{}", health());
        return;
    }
    spawn_reboot_reporter();
    let listener = TcpListener::bind(&addr).expect("bind agent");
    eprintln!("oxidation-agent listening on {addr} (/healthz /metrics)");
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let mut s = stream;
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (ct, body) = if req.contains("/metrics") {
                ("text/plain", metrics())
            } else if req.contains("/healthz") {
                ("application/json", health())
            } else {
                ("text/plain", "oxidation-agent: /healthz /metrics\n".into())
            };
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        });
    }
}

/// Periodically evaluate the staged-reboot policy and log decision
/// *changes* to the journal. Reporting only, never actuation.
/// OX_AGENT_REBOOT_CHECK_SECS overrides the 60s interval; 0 disables.
fn spawn_reboot_reporter() {
    let secs: u64 = std::env::var("OX_AGENT_REBOOT_CHECK_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(60);
    if secs == 0 {
        return;
    }
    std::thread::spawn(move || {
        let mut last = String::new();
        loop {
            let report = reboot_decision().describe();
            if report != last {
                eprintln!("oxidation-agent staged-reboot: {report}");
                last = report;
            }
            std::thread::sleep(std::time::Duration::from_secs(secs));
        }
    });
}
