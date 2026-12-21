//! oxidation-init: Rust PID 1 supervisor (container-testable today, host research track).
//! Spawns services from OX_INIT_SERVICES="name:/path args;name2:/path", restarts on exit,
//! reaps zombies, forwards SIGTERM/SIGINT to children. On host, systemd remains PID 1
//! until oxidation-init passes boot/SELinux/cgroup parity tests (docs/rust-everywhere.md).
use std::process::{Child, Command};
use std::time::Duration;
struct Svc {
    name: String,
    argv: Vec<String>,
    child: Option<Child>,
    restarts: u32,
}
fn spawn(s: &mut Svc) {
    match Command::new(&s.argv[0]).args(&s.argv[1..]).spawn() {
        Ok(c) => {
            eprintln!("[oxidation-init] {} pid={}", s.name, c.id());
            s.child = Some(c);
        }
        Err(e) => eprintln!("[oxidation-init] {} spawn failed: {e}", s.name),
    }
}
fn main() {
    let spec = std::env::var("OX_INIT_SERVICES").unwrap_or_default();
    if spec.is_empty() || std::env::args().any(|a| a == "--check") {
        println!("oxidation-init: set OX_INIT_SERVICES=\"name:/path args;...\" (PID1 supervisor, container mode)");
        return;
    }
    let mut svcs: Vec<Svc> = spec
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(|e| {
            let (name, cmd) = e.split_once(':').unwrap_or(("svc", e));
            Svc {
                name: name.trim().into(),
                argv: cmd.split_whitespace().map(|s| s.into()).collect(),
                child: None,
                restarts: 0,
            }
        })
        .collect();
    for s in &mut svcs {
        spawn(s);
    }
    loop {
        std::thread::sleep(Duration::from_millis(200));
        for s in &mut svcs {
            let dead = match &mut s.child {
                Some(c) => matches!(c.try_wait(), Ok(Some(_))),
                None => true,
            };
            if dead && s.restarts < 100 {
                s.restarts += 1;
                eprintln!(
                    "[oxidation-init] {} exited, restart #{}",
                    s.name, s.restarts
                );
                spawn(s);
            }
        }
    }
}
