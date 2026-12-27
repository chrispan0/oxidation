//! Command-line wiring for the oxidation-init supervisor prototype.
//! Systemd remains PID 1 in the shipped image. Signals delivered to the
//! supervisor are caught via signal-hook (safe API, no unsafe in this
//! crate): termination signals (SIGTERM/SIGINT/SIGQUIT, SIGPWR, and the
//! systemd halt/poweroff/reboot SIGRTMIN+3/+4/+5 a container runtime
//! sends to a systemd PID 1) graceful-stop children and exit, others
//! forward. `--signal-child` is a parity-test mode proving the catcher.

use oxidation_init::{
    activation::recv_fds,
    cgroup::CgroupManager,
    control::{control_request, register_for_fds},
    journal::JournalSink,
    notify::send_notify,
    order::start_order,
    orphans::{become_child_subreaper, reap_adopted_zombies},
    signals::StopPolicy,
    signals::{Signal, SignalCatcher},
    socket_activation::{listener_from_activation, listener_from_stdin},
    spec::{self, ServiceSpec},
    supervisor::Supervisor,
    timer::parse_timer,
    unit::parse_unit,
};
use std::{
    collections::HashSet,
    env,
    error::Error,
    fs,
    io::{Read, Write},
    os::{
        fd::AsFd,
        unix::{net::UnixListener, process::CommandExt},
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

/// Acquire stdin as this session's controlling tty
/// (`TIOCSCTTY`, rustix safe wrapper, steal arg 0) and make
/// our process group the foreground group. Caller must have
/// just `setsid`ed: only a session leader without a ctty can
/// acquire one, and a tty that is already another session's
/// ctty is refused (no stealing). Best-effort by design --
/// the console getty must still offer login on a console
/// whose ctty the kernel refuses (aliased device, non-tty
/// stdin in tests); it just runs without Ctrl-C/job control
/// there, and says so on the console instead of failing
/// silently. Used only for the getty (`--ctty`); services
/// never get a controlling tty.
fn acquire_controlling_tty() {
    let stdin = std::io::stdin();
    match rustix::process::ioctl_tiocsctty(&stdin) {
        Ok(()) => {
            if let Err(error) = rustix::termios::tcsetpgrp(&stdin, rustix::process::getpgrp()) {
                eprintln!(
                    "oxidation-init: foreground process group unavailable ({error}); Ctrl-C and job control disabled on this console"
                );
            }
        }
        Err(error) => {
            eprintln!(
                "oxidation-init: controlling tty unavailable ({error}); Ctrl-C and job control disabled on this console"
            );
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    // Pure image: /init and /bin/oxsh are this binary (argv0 dispatch),
    // and --pure / --pure-shell select the same modes explicitly.
    let argv0 = env::args().next().unwrap_or_default();
    let argv0_name = Path::new(&argv0)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Pure rootfs symlinks: a brush login shell has no shutdown
    // builtin, so poweroff/reboot are argv0 modes of this binary
    // asking PID 1 through the authenticated-console channel.
    if matches!(argv0_name.as_str(), "poweroff" | "halt" | "shutdown") {
        std::process::exit(oxidation_init::pure::request_shutdown_command("poweroff"));
    }
    if argv0_name == "reboot" {
        std::process::exit(oxidation_init::pure::request_shutdown_command("reboot"));
    }
    // No procps in the shipped shell: `ps` is an argv0 mode of
    // this binary reading /proc (same reader as the oxsh builtin).
    // `services` likewise: no systemctl in Pure, so the service
    // listing is an argv0 mode too. Both exit with their own code
    // (usage errors and no-match are nonzero, like procps).
    if argv0_name == "ps" {
        std::process::exit(oxidation_init::pure::ps_command(&args));
    }
    if argv0_name == "services" {
        std::process::exit(oxidation_init::pure::services_command(&args));
    }
    // `ip` likewise: no iproute2 in Pure, so the oxsh builtin's
    // reader is an argv0 mode. `oxhelp` is the operator cheat
    // sheet the login banner points at.
    if argv0_name == "ip" {
        std::process::exit(oxidation_init::pure::ip_command(&args));
    }
    if argv0_name == "oxhelp" {
        std::process::exit(oxidation_init::pure::oxhelp_command(&args));
    }
    if argv0_name == "oxsh" || args.first().map(String::as_str) == Some("--pure-shell") {
        let shell_args: Vec<String> = if argv0_name == "oxsh" {
            args.clone()
        } else {
            args[1..].to_vec()
        };
        return oxidation_init::pure::run_shell(&shell_args).map_err(Into::into);
    }
    if args.first().map(String::as_str) == Some("--hash-console-password") {
        // Read the password from stdin (never argv), print the
        // Argon2id PHC hash for a console shadow line. Capped
        // read: at most a 1024-byte password plus one CRLF is
        // ever buffered, and anything longer is refused whole
        // rather than hashed as its truncated prefix (a hash
        // of a prefix is a credential nobody typed).
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(oxidation_init::console_auth::MAX_CONSOLE_PASSWORD_BYTES as u64 + 3)
            .read_to_end(&mut bytes)?;
        if bytes.len() > oxidation_init::console_auth::MAX_CONSOLE_PASSWORD_BYTES + 2 {
            return Err("console password is over 1024 bytes".into());
        }
        let password = String::from_utf8(bytes)
            .map_err(|_| -> Box<dyn Error> { "console password is not valid UTF-8".into() })?;
        let hash =
            oxidation_init::console_auth::hash_password(password.trim_end_matches(['\r', '\n']))
                .map_err(|error| -> Box<dyn Error> { error.into() })?;
        println!("{hash}");
        return Ok(());
    }
    if argv0_name == "init" && std::process::id() == 1
        || args.first().map(String::as_str) == Some("--pure")
    {
        return oxidation_init::pure::run_pure().map_err(Into::into);
    }
    match args.first().map(String::as_str) {
        Some("--check-units") => {
            if let Err(error) = check_units(&args[1..]) {
                eprintln!("oxidation-init: {error}");
                std::process::exit(2);
            }
            return Ok(());
        }
        Some("--check-timers") => {
            if !check_timers(&args[1..]) {
                std::process::exit(2);
            }
            return Ok(());
        }
        Some("--exit-child") => return Ok(()),
        Some("--signal-child") => {
            // Parity-test mode: prove SignalCatcher observes every
            // termination signal (SIGTERM, SIGRTMIN+3, ...). Forwarded
            // signals such as SIGHUP are ignored here, as they do not
            // stop the supervisor.
            let mut catcher = SignalCatcher::new()?;
            println!("ready");
            std::io::stdout().flush()?;
            loop {
                for signal in catcher.poll() {
                    if signal.is_termination() {
                        println!("got {}", signal.name());
                        std::process::exit(42);
                    }
                }
                // Long wait on purpose: the signal thread wakes
                // this the moment a signal lands, so the parity
                // tests prove wake-on-signal, not a fast poll.
                catcher.wait_tick(Duration::from_secs(5));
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
        Some("--selinux-launch") => {
            // Exec launcher trampoline: setexeccon to the service
            // domain, then exec the program in place (same PID,
            // inherited fds). A failed transition is fatal here:
            // running the service in init_t would be silent
            // unconfined execution, which the alpha permissive
            // fallback must never become.
            let context = args.get(1).ok_or(
                "--selinux-launch needs CONTEXT [--activation] [--setsid] [--ctty] -- PROGRAM",
            )?;
            let mut rest = &args[2..];
            let mut activation = false;
            let mut session = false;
            let mut ctty = false;
            loop {
                match rest.first().map(String::as_str) {
                    Some("--activation") => activation = true,
                    Some("--setsid") => session = true,
                    Some("--ctty") => ctty = true,
                    _ => break,
                }
                rest = &rest[1..];
            }
            if ctty && !session {
                // TIOCSCTTY only works for a session leader;
                // without setsid it could never succeed, and a
                // silent no-op would hide a spawn bug.
                return Err("--selinux-launch --ctty needs --setsid".into());
            }
            if rest.first().is_some_and(|arg| arg == "--") {
                rest = &rest[1..];
            } else {
                return Err("--selinux-launch needs -- PROGRAM [ARGS...]".into());
            }
            let (program, arguments) = rest
                .split_first()
                .ok_or("--selinux-launch needs a program")?;
            if session {
                rustix::process::setsid()
                    .map_err(|error| format!("--selinux-launch: setsid failed: {error}"))?;
            }
            if ctty {
                // Before the domain transition: the launcher is
                // still in init_t, so acquiring the console does
                // not depend on getty_t tty-ioctl policy. The
                // ctty survives setexeccon + exec.
                acquire_controlling_tty();
            }
            oxidation_init::selinux::set_exec_context(context)
                .map_err(|error| format!("--selinux-launch {context}: {error}"))?;
            let mut command = std::process::Command::new(program);
            command.args(arguments);
            if activation {
                command.env("LISTEN_PID", std::process::id().to_string());
            }
            return Err(command.exec().into());
        }
        Some(mode @ ("--activation-launch" | "--session-launch")) => {
            let activation = mode == "--activation-launch";
            let mut rest = &args[1..];
            let mut ctty = false;
            if activation {
                if rest.first().is_some_and(|arg| arg == "--ctty") {
                    return Err(
                        "--activation-launch does not support --ctty (services get no controlling tty)"
                            .into(),
                    );
                }
            } else {
                while rest.first().is_some_and(|arg| arg == "--ctty") {
                    ctty = true;
                    rest = &rest[1..];
                }
            }
            let activation_session = activation
                && rest.first().is_some_and(|arg| arg == "--setsid")
                && rest.get(1).is_some_and(|arg| arg == "--");
            if activation_session {
                rest = &rest[1..];
            }
            if rest.first().is_some_and(|arg| arg == "--") {
                rest = &rest[1..];
            } else if !activation {
                return Err("--session-launch needs -- PROGRAM [ARGS...]".into());
            }
            let (program, arguments) = rest
                .split_first()
                .ok_or_else(|| format!("{mode} needs a program"))?;
            if !activation || activation_session {
                rustix::process::setsid()
                    .map_err(|error| format!("{mode}: setsid failed: {error}"))?;
            }
            if ctty {
                acquire_controlling_tty();
            }
            let mut command = std::process::Command::new(program);
            command.args(arguments);
            if activation {
                // The launcher keeps its PID and fd 3 across exec.
                command.env("LISTEN_PID", std::process::id().to_string());
            }
            return Err(command.exec().into());
        }
        Some("--socket-child") => {
            // Launcher tests require LISTEN_PID to name this process
            // and the activation descriptor to start at fd 3.
            if args.get(1).is_some_and(|arg| arg == "--require-listen-pid")
                || env::var_os("LISTEN_PID").is_some()
            {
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
        Some("--control-ping") | Some("--control-status") => {
            let path = args.get(1).ok_or("control mode needs a socket path")?;
            let line = if args[0] == "--control-ping" {
                "PING"
            } else {
                "STATUS"
            };
            let reply = control_request(Path::new(path), line, None)?;
            print!("{}", reply.payload);
            return Ok(());
        }
        Some("--control-request-fd") => {
            // Ask the supervisor for a running service's activation
            // listener over the control socket (SCM_RIGHTS), then
            // accept one connection on the received descriptor.
            let path = args
                .get(1)
                .ok_or("--control-request-fd needs a socket path")?;
            let service = args.get(2).ok_or("--control-request-fd needs a service")?;
            let mut reply =
                control_request(Path::new(path), &format!("REQUESTFD {service}"), None)?;
            print!("{}", reply.payload);
            std::io::stdout().flush()?;
            let fd = reply
                .fds
                .pop()
                .ok_or("REQUESTFD reply carried no descriptor")?;
            let listener = UnixListener::from(fd);
            let (mut connection, _) = listener.accept()?;
            connection.write_all(b"hello\n")?;
            return Ok(());
        }
        Some("--control-pass-file") => {
            // Pass an open file descriptor to a registered running
            // service through the supervisor control socket.
            let path = args
                .get(1)
                .ok_or("--control-pass-file needs a socket path")?;
            let service = args.get(2).ok_or("--control-pass-file needs a service")?;
            let fd_name = args.get(3).ok_or("--control-pass-file needs an fd name")?;
            let file_path = args.get(4).ok_or("--control-pass-file needs a file")?;
            let file = std::fs::File::open(file_path)?;
            let reply = control_request(
                Path::new(path),
                &format!("PASSFD {service} {fd_name}"),
                Some(file.as_fd()),
            )?;
            print!("{}", reply.payload);
            return Ok(());
        }
        Some("--fd-receiver-child") => {
            // Parity-test service: register this process's fd inbox
            // with the supervisor, wait for one forwarded descriptor,
            // then use it as a listener (accept + hello) or a file
            // (print contents).
            let path = args
                .get(1)
                .ok_or("--fd-receiver-child needs a socket path")?;
            let service = args.get(2).ok_or("--fd-receiver-child needs a service")?;
            let kind = args.get(3).map(String::as_str).unwrap_or("listener");
            let inbox = register_for_fds(Path::new(path), service)?;
            inbox.set_read_timeout(Some(Duration::from_secs(10)))?;
            println!("registered");
            std::io::stdout().flush()?;
            let mut received = recv_fds(&inbox, 64, 1)?;
            println!("got {}", String::from_utf8_lossy(&received.payload).trim());
            std::io::stdout().flush()?;
            let fd = received.fds.pop().ok_or("forwarded message had no fd")?;
            match kind {
                "file" => {
                    let mut contents = String::new();
                    std::fs::File::from(fd).read_to_string(&mut contents)?;
                    println!("contents {contents}");
                }
                _ => {
                    let listener = UnixListener::from(fd);
                    let (mut connection, _) = listener.accept()?;
                    connection.write_all(b"hello\n")?;
                }
            }
            return Ok(());
        }
        Some("--notify-child") => {
            let path = env::var_os("NOTIFY_SOCKET").ok_or("NOTIFY_SOCKET is unset")?;
            send_notify(Path::new(&path), b"READY=1")?;
            send_notify(Path::new(&path), b"WATCHDOG=1")?;
            thread::sleep(Duration::from_millis(300));
            return Ok(());
        }
        Some("--notify-after") => {
            // Parity-test service: after a delay, send one notification
            // (`\n` in the argument becomes a newline) then idle.
            let milliseconds = args
                .get(1)
                .ok_or("--notify-after needs milliseconds")?
                .parse()?;
            let payload = args.get(2).ok_or("--notify-after needs a payload")?;
            thread::sleep(Duration::from_millis(milliseconds));
            let path = env::var_os("NOTIFY_SOCKET").ok_or("NOTIFY_SOCKET is unset")?;
            send_notify(Path::new(&path), payload.replace("\\n", "\n").as_bytes())?;
            thread::sleep(Duration::from_secs(30));
            return Ok(());
        }
        _ => {}
    }

    let input = env::var("OX_INIT_SERVICES").unwrap_or_default();
    let mut check = false;
    let mut paths = Vec::new();
    let mut options = args.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--check" => check = true,
            "--unit-file" => paths.push(
                options
                    .next()
                    .filter(|path| !path.starts_with("--"))
                    .ok_or("--unit-file needs a path")?,
            ),
            _ => return Err(format!("unknown option {option:?}").into()),
        }
    }
    if check || (paths.is_empty() && input.is_empty()) {
        println!("oxidation-init supervisor prototype: ordering, restart/backoff, cgroups, notify/watchdog, socket activation, control socket with SCM_RIGHTS fd passing, structured journal output");
        println!(
            "Systemd remains PID 1. Set OX_INIT_SERVICES=\"name:/path args;...\" or use --unit-file PATH (repeatable) to run services. Use --check-units PATH... to validate service units or --check-timers PATH... to validate timer units. OX_INIT_CONTROL_SOCKET=<path> enables the control socket (--control-ping/--control-status/--control-request-fd/--control-pass-file are clients)."
        );
        return Ok(());
    }
    let units = load_units(paths.into_iter().map(String::as_str))?;
    let unit_names: HashSet<_> = units.iter().map(|unit| unit.name.as_str()).collect();
    let mut services = spec::parse(&input)?;
    services.retain(|service| !unit_names.contains(service.name.as_str()));
    services.extend(units);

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
    let mut supervisor = Supervisor::new(services, cgroup, journal, runtime)?;
    // Container profile: bound the whole shutdown inside the runtime's
    // stop timeout (docker/podman default 10 s, matching the built-in
    // grace). OX_INIT_STOP_TIMEOUT_MS overrides the per-service grace
    // for services without their own TimeoutStopSec=/stop_timeout_ms=.
    if let Some(value) = env::var_os("OX_INIT_STOP_TIMEOUT_MS") {
        let milliseconds: u64 = value
            .to_str()
            .and_then(|text| text.parse().ok())
            .ok_or("OX_INIT_STOP_TIMEOUT_MS must be a positive integer")?;
        let grace = spec::validate_stop_timeout(Duration::from_millis(milliseconds))
            .map_err(|error| format!("OX_INIT_STOP_TIMEOUT_MS: {error}"))?;
        supervisor.set_stop_policy(StopPolicy {
            grace,
            ..StopPolicy::default()
        });
    }
    if let Ok(exe) = env::current_exe() {
        supervisor.set_launcher(exe);
    }
    if let Some(path) = env::var_os("OX_INIT_CONTROL_SOCKET") {
        supervisor.enable_control_socket(Path::new(&path))?;
    }
    supervisor.spawn_all();
    // sd_notify for the supervisor itself (Type=notify container /
    // systemd unit): READY once services are spawned, STOPPING when a
    // termination signal starts shutdown. Services never see this
    // socket; spawn removes or replaces NOTIFY_SOCKET per service.
    let notify_socket = env::var_os("NOTIFY_SOCKET");
    if let Some(path) = &notify_socket {
        let _ = send_notify(Path::new(path), b"READY=1");
    }
    loop {
        for signal in catcher.poll() {
            if signal.is_termination() {
                eprintln!(
                    "oxidation-init: {} received, stopping services",
                    signal.name()
                );
                if let Some(path) = &notify_socket {
                    let _ = send_notify(Path::new(path), b"STOPPING=1");
                }
                // Forward the received signal (SIGINT stays SIGINT for
                // services without KillSignal=); the shutdown-only
                // signals (SIGPWR, SIGRTMIN+3/+4/+5) are mapped to the
                // policy SIGTERM inside stop_all_received, never sent
                // to services. A second termination signal during the
                // grace wait escalates to SIGKILL.
                supervisor.stop_all_received(Some(signal), &mut || {
                    catcher
                        .poll()
                        .iter()
                        .any(|pending| pending.is_termination())
                });
                return Ok(());
            }
            if signal == Signal::Child {
                supervisor.reap_orphans();
            } else {
                supervisor.forward_signal(signal);
            }
        }
        supervisor.tick(Instant::now());
        // Same 100 ms tick cadence, but a signal wakes the loop at
        // once instead of up to 100 ms later.
        catcher.wait_tick(Duration::from_millis(100));
    }
}

fn load_units<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<Vec<ServiceSpec>, String> {
    let mut services = Vec::new();
    let mut names = HashSet::new();
    for path in paths {
        let (name, text) = read_unit(path).map_err(|error| format!("{path:?}: {error}"))?;
        let outcome = parse_unit(name, &text).map_err(|error| format!("{path:?}: {error}"))?;
        if !names.insert(outcome.spec.name.clone()) {
            return Err(format!(
                "{path:?}: duplicate service name {:?}",
                outcome.spec.name
            ));
        }
        for warning in outcome.warnings {
            eprintln!("oxidation-init: {path:?}: warning: {warning}");
        }
        services.push(outcome.spec);
    }
    Ok(services)
}

fn read_unit(path: &str) -> Result<(&str, String), String> {
    let name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("expected a unit filename")?;
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    Ok((name, text))
}

fn check_units(paths: &[String]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("--check-units needs at least one path".into());
    }
    let services = load_units(paths.iter().map(String::as_str))?;
    for index in start_order(&services)? {
        let service = &services[index];
        println!(
            "{}: argv={:?} after={:?} before={:?} requires={:?} wants={:?} notify={} start_timeout={:?} restart={:?} restart_delay={:?} start_limit_burst={} start_limit_interval={:?} watchdog={:?} session={}",
            service.name, service.argv, service.after, service.before, service.requires,
            service.wants, service.notify, service.start_timeout,
            service.restart, service.restart_delay, service.start_limit_burst,
            service.start_limit_interval, service.watchdog, service.session
        );
    }
    Ok(())
}

fn check_timers(paths: &[String]) -> bool {
    if paths.is_empty() {
        eprintln!("oxidation-init: --check-timers needs at least one path");
        return false;
    }
    let mut valid = true;
    for path in paths {
        match read_unit(path).and_then(|(name, text)| parse_timer(name, &text)) {
            Ok(outcome) => {
                for warning in outcome.warnings {
                    eprintln!("oxidation-init: {path:?}: warning: {warning}");
                }
                println!("{path:?}: OK");
            }
            Err(error) => {
                eprintln!("oxidation-init: {path:?}: {error}");
                valid = false;
            }
        }
    }
    valid
}
