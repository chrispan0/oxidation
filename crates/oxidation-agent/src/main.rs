//! oxidation-agent: Rust health/metrics/update service (std-only).
//! Serves Prometheus-style metrics + JSON health on 127.0.0.1:9109 (override OX_AGENT_ADDR).
use std::io::{Read, Write};
use std::net::TcpListener;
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
oxidation_selinux_enforcing {selinux}\n",
        meminfo("MemTotal:"),
        meminfo("MemAvailable:")
    )
}
fn health() -> String {
    let failed = cmd("systemctl", &["--failed", "--no-legend"]);
    let bootc = cmd("bootc", &["status", "--json"]);
    format!(
        "{{\"host\":\"{}\",\"selinux_enforcing\":{},\"failed_units\":{},\"bootc\":{}}}",
        read("/proc/sys/kernel/hostname").trim(),
        read("/sys/fs/selinux/enforce").trim() == "1",
        failed.lines().filter(|l| !l.trim().is_empty()).count(),
        if bootc.is_empty() {
            "null".into()
        } else {
            bootc
        }
    )
}
fn main() {
    let addr = std::env::var("OX_AGENT_ADDR").unwrap_or_else(|_| "127.0.0.1:9109".into());
    if std::env::args().any(|a| a == "--once") {
        print!("{}", metrics());
        println!("{}", health());
        return;
    }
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
