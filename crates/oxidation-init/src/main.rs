//! Command-line wiring for the oxidation-init supervisor prototype.
//! Systemd remains PID 1 in the shipped image. Graceful stop forwards SIGTERM
//! to direct children; catching signals delivered to the supervisor itself
//! is unimplemented (std has no signal API; libc/unsafe decision pending).

use oxidation_init::{
    cgroup::CgroupManager, journal::JournalSink, notify::send_notify,
    socket_activation::listener_from_stdin, spec, supervisor::Supervisor,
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
        Some("--sleep-child") => {
            let milliseconds = args
                .get(1)
                .ok_or("--sleep-child needs milliseconds")?
                .parse()?;
            thread::sleep(Duration::from_millis(milliseconds));
            return Ok(());
        }
        Some("--socket-child") => {
            let (mut connection, _) = listener_from_stdin()?.accept()?;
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
    let mut supervisor = Supervisor::new(spec::parse(&input)?, cgroup, journal, runtime)?;
    supervisor.spawn_all();
    loop {
        thread::sleep(Duration::from_millis(100));
        supervisor.tick(Instant::now());
    }
}
