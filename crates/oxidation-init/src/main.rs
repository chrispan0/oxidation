//! Command-line wiring for the oxidation-init supervisor prototype.
//! Systemd remains PID 1 in the shipped image. Signals delivered to the
//! supervisor are caught via signal-hook (safe API, no unsafe in this
//! crate): termination signals graceful-stop children and exit, others
//! forward. `--signal-child` is a parity-test mode proving the catcher.

use oxidation_init::{
    cgroup::CgroupManager,
    journal::JournalSink,
    notify::send_notify,
    orphans::{become_child_subreaper, reap_adopted_zombies},
    signals::{Signal, SignalCatcher},
    socket_activation::{listener_from_activation, listener_from_stdin},
    spec,
    supervisor::Supervisor,
};
use std::{
    env,
    error::Error,
    io::Write,
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--exit-child") => return Ok(()),
        Some("--signal-child") => {
            // Parity-test mode: prove SignalCatcher observes SIGTERM.
            let mut catcher = SignalCatcher::new()?;
            println!("ready");
            std::io::stdout().flush()?;
            loop {
                for signal in catcher.poll() {
                    if signal == Signal::Term {
                        println!("got SIGTERM");
                        std::process::exit(42);
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        Some("--orphan-reaper-child") => {
            // Parity-test mode: adopt and reap an orphaned grandchild.
            become_child_subreaper()?;
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("sleep 0.3 & exit 0")
                .spawn()?;
            child.wait()?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let reaped = reap_adopted_zombies(
                    Path::new("/proc"),
                    std::process::id(),
                    &std::collections::HashSet::new(),
                )?;
                if let Some(orphan) = reaped.first() {
                    println!("reaped {}", orphan.pid);
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    eprintln!("orphan was not reaped");
                    std::process::exit(1);
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        Some("--sleep-child") => {
            let milliseconds = args
                .get(1)
                .ok_or("--sleep-child needs milliseconds")?
                .parse()?;
            thread::sleep(Duration::from_millis(milliseconds));
            return Ok(());
        }
        Some("--activation-launch") => {
            // Stamp LISTEN_PID with our PID, then exec the service:
            // PID and fd 3 survive exec, so the service sees the exact
            // systemd activation contract. Never returns on success.
            use std::os::unix::process::CommandExt;
            let rest: Vec<_> = args.iter().skip(1).collect();
            let rest: Vec<_> = match rest.first().map(|arg| arg.as_str()) {
                Some("--") => rest[1..].to_vec(),
                _ => rest,
            };
            let (program, arguments) = rest
                .split_first()
                .ok_or("--activation-launch needs a program")?;
            let error = std::process::Command::new(program)
                .args(arguments)
                .env("LISTEN_PID", std::process::id().to_string())
                .exec();
            return Err(Box::new(error));
        }
        Some("--socket-child") => {
            // Strict contract check when LISTEN_PID is present (the
            // launcher path): it must name this process, fd must be 3.
            if env::var_os("LISTEN_PID").is_some() {
                let env_map: std::collections::HashMap<String, String> = env::vars().collect();
                let activation =
                    oxidation_init::activation::parse_activation(&env_map, std::process::id())?
                        .ok_or("LISTEN_PID does not name this process")?;
                if activation.fds.first().map(|fd| fd.fd) != Some(3) {
                    return Err("activation fd is not 3".into());
                }
            }
            if let Ok(expected) = env::var("OX_EXPECT_FDNAME") {
                if env::var("LISTEN_FDNAMES").as_deref() != Ok(expected.as_str()) {
                    return Err(format!(
                        "LISTEN_FDNAMES {:?} != expected {expected:?}",
                        env::var("LISTEN_FDNAMES")
                    )
                    .into());
                }
            }
            let listener = if env::var("OX_LISTEN_FD").as_deref() == Ok("3") {
                listener_from_activation()?
            } else {
                listener_from_stdin()?
            };
            let (mut connection, _) = listener.accept()?;
            connection.write_all(b"hello\n")?;
            return Ok(());
        }
        Some("--notify-child") => {
            let path = env::var_os("NOTIFY_SOCKET").ok_or("NOTIFY_SOCKET is unset")?;
            send_notify(Path::new(&path), b"READY=1")?;
            send_notify(Path::new(&path), b"WATCHDOG=1")?;
            thread::sleep(Duration::from_millis(300));
            return Ok(());
        }
        _ => {}
    }

    let input = env::var("OX_INIT_SERVICES").unwrap_or_default();
    if input.is_empty() || args.iter().any(|arg| arg == "--check") {
        println!("oxidation-init supervisor prototype: ordering, restart/backoff, cgroups, notify/watchdog, socket activation, structured journal output");
        println!(
            "Systemd remains PID 1. Set OX_INIT_SERVICES=\"name:/path args;...\" to run services."
        );
        return Ok(());
    }

    let cgroup = env::var_os("OX_INIT_CGROUP_ROOT").map_or_else(CgroupManager::default, |root| {
        CgroupManager { root: root.into() }
    });
    let runtime = env::var_os("OX_INIT_RUNTIME_DIR").map(Into::into);
    let configured_journal = if let Some(path) = env::var_os("OX_INIT_JOURNAL_SOCKET") {
        JournalSink::datagram(Path::new(&path))
    } else if let Some(path) = env::var_os("OX_INIT_JOURNAL_FILE") {
        JournalSink::append_file(Path::new(&path))
    } else {
        Ok(JournalSink::Stderr)
    };
    let journal = configured_journal.unwrap_or_else(|error| {
        eprintln!("oxidation-init: journal setup failed, using stderr: {error}");
        JournalSink::Stderr
    });
    // Register handlers before spawning so no termination signal can
    // arrive with the default disposition once children exist.
    let mut catcher = SignalCatcher::new()?;
    if let Err(error) = become_child_subreaper() {
        eprintln!("oxidation-init: child-subreaper setup failed: {error}");
    }
    let mut supervisor = Supervisor::new(spec::parse(&input)?, cgroup, journal, runtime)?;
    if let Ok(exe) = env::current_exe() {
        supervisor.set_launcher(exe);
    }
    supervisor.spawn_all();
    loop {
        for signal in catcher.poll() {
            if signal.is_termination() {
                supervisor.stop_all();
                return Ok(());
            }
            if signal == Signal::Child {
                supervisor.reap_orphans();
            } else {
                supervisor.forward_signal(signal);
            }
        }
        supervisor.tick(Instant::now());
        thread::sleep(Duration::from_millis(100));
    }
}
