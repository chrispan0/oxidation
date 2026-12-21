use oxidation_init::{
    cgroup::CgroupManager,
    journal::JournalSink,
    signals::{RustixSender, Signal, SignalSender, StopPolicy},
    socket_activation::{
        bind_listener, configure_child, configure_child_fd3, configure_child_fd3_named,
    },
    spec,
    supervisor::{Supervisor, SupervisorEvent},
};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_oxidation-init");

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "ox-init-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn supervisor(input: &str, temp: &TempDir, runtime_dir: bool) -> Supervisor {
    let mut supervisor = Supervisor::new(
        spec::parse(input).unwrap(),
        CgroupManager {
            root: temp.0.clone(),
        },
        JournalSink::append_file(&temp.0.join("journal")).unwrap(),
        runtime_dir.then(|| temp.0.join("run")),
    )
    .unwrap();
    supervisor.set_launcher(PathBuf::from(BIN));
    supervisor
}

fn poll_until(
    supervisor: &mut Supervisor,
    mut now: Instant,
    condition: impl Fn(&SupervisorEvent) -> bool,
) -> Instant {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if supervisor.tick(now).iter().any(&condition) {
            return now;
        }
        assert!(Instant::now() < deadline, "expected supervisor event");
        thread::sleep(Duration::from_millis(5));
        now += Duration::from_millis(5);
    }
}

#[test]
fn check_does_not_launch_services() {
    let output = Command::new(BIN)
        .arg("--check")
        .env("OX_INIT_SERVICES", "invalid:")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("Systemd remains PID 1"));
}

#[test]
fn child_accepts_activation_socket_on_fd3() {
    let temp = TempDir::new();
    let path = temp.0.join("activation.sock");
    drop(bind_listener(&path).unwrap()); // Leave a stale socket for bind to replace.
    let listener = bind_listener(&path).unwrap();
    let mut command = Command::new(BIN);
    command.arg("--socket-child");
    configure_child_fd3(&mut command, listener).unwrap();
    let mut child = command.spawn().unwrap();
    let exchange = (|| {
        let mut client = UnixStream::connect(path)?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut reply = String::new();
        client.read_to_string(&mut reply)?;
        Ok::<_, std::io::Error>(reply)
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    assert!(child.wait().unwrap().success());
    assert_eq!(exchange.unwrap(), "hello\n");
}

#[test]
fn reaps_and_restarts_exited_child_after_backoff() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(&format!("worker:{BIN} --exit-child"), &temp, false);
    supervisor.spawn_all();
    assert!(supervisor.is_running("worker"));
    let exit = poll_until(
        &mut supervisor,
        Instant::now(),
        |event| matches!(event, SupervisorEvent::Exited { status, .. } if status.success()),
    );
    assert!(!supervisor.is_running("worker"));
    assert!(supervisor.tick(exit + Duration::from_millis(99)).is_empty());
    assert_eq!(supervisor.restart_count("worker"), Some(0));
    assert_eq!(
        supervisor.tick(exit + Duration::from_millis(100)),
        [SupervisorEvent::Restarted {
            name: "worker".into(),
            count: 1
        }]
    );
    let last_pid = supervisor.child_pid("worker").unwrap();
    assert_eq!(supervisor.restart_count("worker"), Some(1));
    // The restarted --exit-child may or may not have exited before stop;
    // either it is already reaped (Stopped only) or it gets SIGTERM first.
    let stop_events = supervisor.stop_all();
    assert!(matches!(
        stop_events.last(),
        Some(SupervisorEvent::Stopped { name }) if name == "worker"
    ));
    assert!(
        stop_events.len() == 1
            || matches!(
                &stop_events[0],
                SupervisorEvent::SignalForwarded { name, signal: Signal::Term } if name == "worker"
            )
    );
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/proc/self").exists() {
        assert!(!std::path::Path::new("/proc")
            .join(last_pid.to_string())
            .exists());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = last_pid;
}

#[test]
fn starts_and_stops_in_dependency_order() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!("b[after=a]:{BIN} --sleep-child 5000;a:{BIN} --sleep-child 5000"),
        &temp,
        false,
    );
    let start = supervisor.spawn_all();
    assert!(matches!(&start[..], [
        SupervisorEvent::Spawned { name: a, .. },
        SupervisorEvent::Spawned { name: b, .. },
    ] if a == "a" && b == "b"));
    assert_eq!(
        supervisor.stop_all(),
        [
            SupervisorEvent::SignalForwarded {
                name: "b".into(),
                signal: Signal::Term
            },
            SupervisorEvent::Stopped { name: "b".into() },
            SupervisorEvent::SignalForwarded {
                name: "a".into(),
                signal: Signal::Term
            },
            SupervisorEvent::Stopped { name: "a".into() },
        ]
    );
    assert!(supervisor
        .tick(Instant::now() + Duration::from_secs(10))
        .is_empty());
}

#[test]
fn watchdog_kills_and_restarts_silent_child() {
    assert_silent_watchdog(true);
}

#[test]
fn watchdog_also_works_without_notify_socket() {
    assert_silent_watchdog(false);
}

fn assert_silent_watchdog(runtime_dir: bool) {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!("worker[watchdog_ms=150]:{BIN} --sleep-child 5000"),
        &temp,
        runtime_dir,
    );
    let before_spawn = Instant::now();
    assert!(
        matches!(
            supervisor.spawn_all().as_slice(),
            [SupervisorEvent::Spawned { .. }]
        ),
        "child spawn failed: {}",
        fs::read_to_string(temp.0.join("journal")).unwrap()
    );
    assert!(supervisor
        .tick(before_spawn + Duration::from_millis(149))
        .is_empty());
    let expired = Instant::now() + Duration::from_millis(150);
    assert_eq!(
        supervisor.tick(expired),
        [SupervisorEvent::WatchdogExpired {
            name: "worker".into()
        }]
    );
    poll_until(&mut supervisor, expired, |event| {
        matches!(event, SupervisorEvent::Restarted { count: 1, .. })
    });
}

#[test]
fn supervisor_receives_ready_and_watchdog() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(&format!("worker:{BIN} --notify-child"), &temp, true);
    assert!(
        matches!(
            supervisor.spawn_all().as_slice(),
            [SupervisorEvent::Spawned { .. }]
        ),
        "child spawn failed: {}",
        fs::read_to_string(temp.0.join("journal")).unwrap()
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut ready, mut watchdog) = (false, false);
    while !ready || !watchdog {
        for event in supervisor.tick(Instant::now()) {
            ready |= matches!(&event, SupervisorEvent::NotifyReady { name } if name == "worker");
            watchdog |=
                matches!(&event, SupervisorEvent::NotifyWatchdog { name } if name == "worker");
        }
        assert!(Instant::now() < deadline, "expected READY and WATCHDOG");
        if !ready || !watchdog {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn supervisor_places_pid_in_mock_cgroup() {
    let temp = TempDir::new();
    fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
    let mut supervisor = supervisor(&format!("worker:{BIN} --sleep-child 5000"), &temp, false);
    supervisor.spawn_all();
    let pid = supervisor.child_pid("worker").unwrap();
    let procs = temp.0.join("oxidation.slice/worker.service/cgroup.procs");
    assert_eq!(fs::read_to_string(procs).unwrap(), format!("{pid}\n"));
    let journal = fs::read_to_string(temp.0.join("journal")).unwrap();
    assert!(journal.contains(&format!("MESSAGE=placed pid={pid}")));
}

#[test]
fn supervisor_wires_activation_socket() {
    let temp = TempDir::new();
    let path = temp.0.join("worker.sock");
    let mut supervisor = supervisor(
        &format!(
            "worker[socket={},fdname=http]:{BIN} --socket-child",
            path.display()
        ),
        &temp,
        false,
    );
    supervisor.spawn_all();
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "hello\n");
    poll_until(
        &mut supervisor,
        Instant::now(),
        |event| matches!(event, SupervisorEvent::Exited { status, .. } if status.success()),
    );
    supervisor.stop_all();
    assert!(!path.exists());
}

#[test]
fn supervisor_catches_sigterm_delivered_to_itself() {
    // Subprocess so registering a SIGTERM handler cannot disturb other
    // tests in this process. Proves signal-hook catching + rustix sending.
    let mut child = Command::new(BIN)
        .arg("--signal-child")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    RustixSender.send(child.id(), Signal::Term).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(42));
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("got SIGTERM"), "{rest}");
}

#[test]
fn forward_signal_reaches_running_child_and_never_forwards_kill() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(&format!("worker:{BIN} --sleep-child 5000"), &temp, false);
    supervisor.spawn_all();
    assert!(supervisor.forward_signal(Signal::Kill).is_empty());
    assert!(supervisor.forward_signal(Signal::Child).is_empty());
    assert_eq!(
        supervisor.forward_signal(Signal::Usr1),
        [SupervisorEvent::SignalForwarded {
            name: "worker".into(),
            signal: Signal::Usr1
        }]
    );
    supervisor.stop_all();
}

#[test]
fn orphaned_grandchild_is_adopted_and_reaped() {
    // Subprocess: child-subreaper status is process-wide and must not
    // leak into other tests. The mode spawns a shell whose background
    // grandchild is orphaned, adopted, and must be reaped (not zombied).
    let output = Command::new(BIN)
        .arg("--orphan-reaper-child")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("reaped "), "{stdout}");
}

#[test]
fn child_accepts_legacy_activation_socket_on_stdin() {
    let temp = TempDir::new();
    let path = temp.0.join("legacy.sock");
    let listener = bind_listener(&path).unwrap();
    let mut command = Command::new(BIN);
    command.arg("--socket-child");
    configure_child(&mut command, listener);
    let mut child = command.spawn().unwrap();
    let mut client = UnixStream::connect(path).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(reply, "hello\n");
}

#[test]
fn stop_kills_group_members_left_after_leader_exits() {
    // Grandchild ignores SIGTERM and outlives the leader; stop_all must
    // escalate against the remaining process group, not just the leader.
    let temp = TempDir::new();
    let pidfile = temp.0.join("grandchild.pid");
    let script = temp.0.join("service.sh");
    fs::write(
        &script,
        format!(
            "(trap '' TERM; sleep 30) & echo $! > {}; wait\n",
            pidfile.display()
        ),
    )
    .unwrap();
    let mut supervisor = supervisor(
        &format!("worker:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    supervisor.set_stop_policy(StopPolicy {
        signal: Signal::Term,
        grace: Duration::from_millis(200),
    });
    supervisor.spawn_all();
    let deadline = Instant::now() + Duration::from_secs(3);
    let grandchild: u32 = loop {
        if let Ok(text) = fs::read_to_string(&pidfile) {
            if let Ok(pid) = text.trim().parse() {
                break pid;
            }
        }
        assert!(Instant::now() < deadline, "grandchild never started");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(PathBuf::from(format!("/proc/{grandchild}")).exists());
    let events = supervisor.stop_all();
    assert!(
        events.iter().any(
            |event| matches!(event, SupervisorEvent::StopEscalated { name } if name == "worker")
        ),
        "{events:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    while PathBuf::from(format!("/proc/{grandchild}")).exists() {
        assert!(Instant::now() < deadline, "grandchild survived stop_all");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn named_activation_fd3_carries_listen_fdnames() {
    let temp = TempDir::new();
    let path = temp.0.join("named.sock");
    let listener = bind_listener(&path).unwrap();
    let mut command = Command::new(BIN);
    command
        .arg("--socket-child")
        .env("OX_EXPECT_FDNAME", "http");
    configure_child_fd3_named(&mut command, listener, Some("http")).unwrap();
    let mut child = command.spawn().unwrap();
    let exchange = (|| {
        let mut client = UnixStream::connect(&path)?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut reply = String::new();
        client.read_to_string(&mut reply)?;
        Ok::<_, std::io::Error>(reply)
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    assert!(child.wait().unwrap().success());
    assert_eq!(exchange.unwrap(), "hello\n");
    // Invalid names are rejected before spawn, not passed through.
    let listener = bind_listener(&temp.0.join("bad.sock")).unwrap();
    let mut command = Command::new(BIN);
    assert!(configure_child_fd3_named(&mut command, listener, Some("a:b")).is_err());
}
