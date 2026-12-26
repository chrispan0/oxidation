use oxidation_init::{
    cgroup::CgroupManager,
    control::{control_request, ControlReply},
    journal::JournalSink,
    signals::{process_group_of, session_id_of, RustixSender, Signal, SignalSender, StopPolicy},
    socket_activation::{
        bind_listener, configure_child, configure_child_fd3, configure_child_fd3_named,
    },
    spec,
    supervisor::{Supervisor, SupervisorEvent},
    unit::parse_unit,
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            net::{UnixListener, UnixStream},
            process::{CommandExt, ExitStatusExt},
        },
    },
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

fn wait_for_file(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !path.exists() {
        assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
        thread::sleep(Duration::from_millis(5));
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
fn check_units_validates_and_reports_without_launching() {
    let temp = TempDir::new();
    let marker = temp.0.join("launched");
    let unit = temp.0.join("worker.service");
    fs::write(
        &unit,
        format!(
            "[Service]\nExecStart=/bin/touch \"{}\"\nRestart=no\nUser=1000\nGroup=1000\n",
            marker.display()
        ),
    )
    .unwrap();
    let setup = temp.0.join("setup.service");
    fs::write(&setup, "[Service]\nExecStart=/bin/true").unwrap();
    let output = Command::new(BIN)
        .arg("--check-units")
        .args([&unit, &setup])
        .env("OX_INIT_SERVICES", "invalid:")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("worker: argv=") && stdout.contains("restart=No"));
    assert!(stdout.contains("setup: argv="));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("ignored [Service] directive User"));
    assert!(!marker.exists());

    let other = temp.0.join("other");
    fs::create_dir(&other).unwrap();
    let duplicate = other.join("worker.service");
    fs::copy(&unit, &duplicate).unwrap();
    let missing_exec = temp.0.join("missing.service");
    fs::write(&missing_exec, "[Service]\nType=simple").unwrap();
    for (paths, error) in [
        (vec![], "at least one path"),
        (vec![&unit, &duplicate], "duplicate service name"),
        (vec![&missing_exec], "missing [Service] ExecStart"),
    ] {
        let output = Command::new(BIN)
            .arg("--check-units")
            .args(paths)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }
}

#[test]
fn check_timers_reports_each_path_without_launching() {
    let temp = TempDir::new();
    let invalid = temp.0.join("invalid.timer");
    let missing = temp.0.join("missing.timer");
    let valid = temp.0.join("backup.timer");
    fs::write(&invalid, "[Timer]\nOnCalendar=25:00\n").unwrap();
    fs::write(
        &valid,
        "[Timer]\nOnBootSec=3min\nUnit=backup.service\nAccuracySec=1s\n",
    )
    .unwrap();

    let command = || {
        let mut command = Command::new(BIN);
        command
            .arg("--check-timers")
            .env("OX_INIT_SERVICES", "invalid:");
        command
    };
    let output = command().arg(&valid).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{valid:?}: OK\n")
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ignored [Timer] directive AccuracySec")
    );

    let output = command()
        .args([&invalid, &missing, &valid])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{valid:?}: OK\n")
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!(
        "{invalid:?}: invalid:2: invalid OnCalendar=\"25:00\""
    )));
    assert!(stderr.contains(&format!("oxidation-init: {missing:?}:")));

    let output = command().output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--check-timers needs at least one path")
    );
}

#[test]
fn unit_files_override_environment_and_keep_other_services() {
    let temp = TempDir::new();
    let worker = temp.0.join("worker.service");
    let setup = temp.0.join("setup.service");
    let worker_marker = temp.0.join("worker-ran");
    let setup_marker = temp.0.join("setup-ran");
    let env_marker = temp.0.join("env-ran");
    fs::write(
        &worker,
        format!(
            "[Unit]\nRequires=setup.service support.service\n[Service]\nExecStart=/bin/touch \"{}\"\nRestart=no",
            worker_marker.display()
        ),
    )
    .unwrap();
    fs::write(
        &setup,
        format!(
            "[Service]\nExecStart=/bin/touch \"{}\"",
            setup_marker.display()
        ),
    )
    .unwrap();
    let mut child = Command::new(BIN)
        .arg("--unit-file")
        .arg(&worker)
        .arg("--unit-file")
        .arg(&setup)
        .env(
            "OX_INIT_SERVICES",
            format!(
                "worker:/bin/false;support:/bin/touch {}",
                env_marker.display()
            ),
        )
        .env("OX_INIT_CGROUP_ROOT", &temp.0)
        .env_remove("OX_INIT_CONTROL_SOCKET")
        .env_remove("OX_INIT_RUNTIME_DIR")
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let all_started = || worker_marker.exists() && setup_marker.exists() && env_marker.exists();
    while !all_started() && Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            panic!("supervisor exited before starting all services");
        }
        thread::sleep(Duration::from_millis(10));
    }
    RustixSender.send(child.id(), Signal::Term).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(all_started());
}

#[test]
fn child_accepts_activation_socket_on_fd3() {
    let temp = TempDir::new();
    let path = temp.0.join("activation.sock");
    // Stale-inode recovery is covered by the socket_activation unit test.
    // Keep this descriptor-passing test independent of concurrent fork/exec.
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
fn start_limit_counts_initial_spawn_and_stops_automatic_restarts() {
    let temp = TempDir::new();
    let mut supervisor = supervisor("worker[start_limit_burst=1]:/bin/true", &temp, false);
    assert!(matches!(
        supervisor.spawn_all().as_slice(),
        [SupervisorEvent::Spawned { name, .. }] if name == "worker"
    ));
    let exited = poll_until(
        &mut supervisor,
        Instant::now(),
        |event| matches!(event, SupervisorEvent::Exited { name, .. } if name == "worker"),
    );
    assert_eq!(
        supervisor.tick(exited + Duration::from_millis(100)),
        [SupervisorEvent::StartLimitHit {
            name: "worker".into()
        }]
    );
    assert!(supervisor.tick(exited + Duration::from_secs(11)).is_empty());
    assert_eq!(supervisor.restart_count("worker"), Some(0));
    let journal = fs::read_to_string(temp.0.join("journal")).unwrap();
    assert!(journal.contains("MESSAGE=start limit hit (burst=1, interval=10s)\nPRIORITY=3\nSYSLOG_IDENTIFIER=oxidation-init\nOX_UNIT=worker\n"));
}

#[test]
fn start_limit_uses_a_sliding_window_for_failed_spawns() {
    let temp = TempDir::new();
    let input = format!(
        "worker[restart_ms=1,start_limit_burst=2,start_limit_interval_ms=10000]:{}",
        temp.0.join("missing").display()
    );
    let mut supervisor = supervisor(&input, &temp, false);
    assert!(supervisor.spawn_all().is_empty());
    let now = Instant::now();
    for offset in [5, 11] {
        assert!(supervisor
            .tick(now + Duration::from_secs(offset))
            .is_empty());
    }
    assert_eq!(
        supervisor.tick(now + Duration::from_secs(14)),
        [SupervisorEvent::StartLimitHit {
            name: "worker".into()
        }]
    );
    assert_eq!(supervisor.restart_count("worker"), Some(2));
}

#[test]
fn zero_start_limit_interval_allows_retries_past_burst() {
    let temp = TempDir::new();
    let input = format!(
        "worker[restart_ms=1,start_limit_burst=1,start_limit_interval_ms=0]:{}",
        temp.0.join("missing").display()
    );
    let mut supervisor = supervisor(&input, &temp, false);
    assert!(supervisor.spawn_all().is_empty());
    let now = Instant::now();
    for offset in [5, 10, 15] {
        assert!(supervisor
            .tick(now + Duration::from_millis(offset))
            .is_empty());
    }
    assert_eq!(supervisor.restart_count("worker"), Some(3));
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
fn unit_restart_policy_controls_clean_and_failed_exits() {
    let temp = TempDir::new();
    for (restart, program, expect_restart) in [
        ("Restart=no", "/bin/false", false),
        ("", "/bin/true", false),
        ("Restart=on-failure", "/bin/false", true),
        ("Restart=always", "/bin/true", true),
    ] {
        let spec = parse_unit(
            "worker",
            &format!("[Service]\nExecStart={program}\n{restart}"),
        )
        .unwrap()
        .spec;
        let mut supervisor = Supervisor::new(
            vec![spec],
            CgroupManager {
                root: temp.0.clone(),
            },
            JournalSink::append_file(&temp.0.join("journal")).unwrap(),
            None,
        )
        .unwrap();
        supervisor.spawn_all();
        let exit = poll_until(&mut supervisor, Instant::now(), |event| {
            matches!(event, SupervisorEvent::Exited { .. })
        });
        supervisor.tick(exit + Duration::from_millis(100));
        let count = supervisor.restart_count("worker");
        supervisor.stop_all();
        assert_eq!(
            count,
            Some(u32::from(expect_restart)),
            "{restart} {program}"
        );
    }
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
    // Stop signals go out in reverse dependency order, but shutdown is
    // parallel: both services are signalled before either is awaited,
    // so total stop time is bounded by the longest grace period.
    assert_eq!(
        supervisor.stop_all(),
        [
            SupervisorEvent::SignalForwarded {
                name: "b".into(),
                signal: Signal::Term
            },
            SupervisorEvent::SignalForwarded {
                name: "a".into(),
                signal: Signal::Term
            },
            SupervisorEvent::Stopped { name: "b".into() },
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

#[test]
fn watchdog_sends_configured_signal_and_restarts_after_reaping() {
    let temp = TempDir::new();
    let mut supervisor =
        watchdog_signal_supervisor(&temp, &format!("{BIN} --sleep-child 5000"), "on-failure");
    assert!(matches!(
        supervisor.spawn_all().as_slice(),
        [SupervisorEvent::Spawned { .. }]
    ));
    let expired = Instant::now() + Duration::from_millis(100);
    assert!(matches!(
        supervisor.tick(expired).as_slice(),
        [SupervisorEvent::WatchdogExpired { .. }]
    ));
    let reaped = poll_until(
        &mut supervisor,
        expired,
        |event| matches!(event, SupervisorEvent::Exited { status, .. } if status.signal() == Some(Signal::Term.number())),
    );
    poll_until(&mut supervisor, reaped, |event| {
        matches!(event, SupervisorEvent::Restarted { count: 1, .. })
    });
}

#[test]
fn watchdog_escalates_when_configured_signal_is_ignored() {
    let temp = TempDir::new();
    fs::write(temp.0.join("cgroup.controllers"), "cpu").unwrap();
    let service_dir = temp.0.join("oxidation.slice/worker.service");
    fs::create_dir_all(&service_dir).unwrap();
    let kill_file = service_dir.join("cgroup.kill");
    fs::write(&kill_file, "").unwrap();
    let marker = temp.0.join("trapped");
    let script = temp.0.join("ignore-term.sh");
    fs::write(
        &script,
        format!("trap '' TERM\ntouch '{}'\nexec sleep 5\n", marker.display()),
    )
    .unwrap();
    let mut supervisor =
        watchdog_signal_supervisor(&temp, &format!("/bin/sh {}", script.display()), "no");
    assert!(matches!(
        supervisor.spawn_all().as_slice(),
        [SupervisorEvent::Spawned { .. }]
    ));
    wait_for_file(&marker);
    let expired = Instant::now() + Duration::from_millis(100);
    assert!(matches!(
        supervisor.tick(expired).as_slice(),
        [SupervisorEvent::WatchdogExpired { .. }]
    ));
    assert!(supervisor
        .tick(expired + Duration::from_millis(499))
        .is_empty());
    assert!(supervisor.is_running("worker"));
    assert_eq!(fs::read_to_string(&kill_file).unwrap(), "");
    let escalation = expired + Duration::from_millis(500);
    assert!(matches!(
        supervisor.tick(escalation).as_slice(),
        [SupervisorEvent::CgroupKilled { .. }]
    ));
    assert_eq!(fs::read_to_string(&kill_file).unwrap(), "1\n");
    poll_until(
        &mut supervisor,
        escalation,
        |event| matches!(event, SupervisorEvent::Exited { status, .. } if status.signal() == Some(Signal::Kill.number())),
    );
    assert!(!supervisor.is_running("worker"));
}

fn watchdog_signal_supervisor(temp: &TempDir, command: &str, restart: &str) -> Supervisor {
    let parsed = parse_unit(
        "worker",
        &format!("[Service]\nExecStart={command}\nWatchdogSec=100ms\nWatchdogSignal=SIGTERM\nTimeoutStopSec=500ms\nRestart={restart}"),
    ).unwrap();
    Supervisor::new(
        vec![parsed.spec],
        CgroupManager {
            root: temp.0.clone(),
        },
        JournalSink::append_file(&temp.0.join("journal")).unwrap(),
        None,
    )
    .unwrap()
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
fn stop_escalation_writes_cgroup_kill_for_placed_service() {
    let temp = TempDir::new();
    fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
    let service_dir = temp.0.join("oxidation.slice/worker.service");
    fs::create_dir_all(&service_dir).unwrap();
    fs::write(service_dir.join("cgroup.kill"), "").unwrap();
    fs::write(service_dir.join("cgroup.events"), "populated 1\n").unwrap();
    let script = temp.0.join("ignore-term.sh");
    let ready = temp.0.join("ready");
    fs::write(
        &script,
        format!("trap '' TERM\n: > {}\nsleep 30\n", ready.display()),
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
    assert!(supervisor.child_pid("worker").is_some());
    wait_for_file(&ready);
    let events = supervisor.stop_all();
    assert!(
        events.iter().any(
            |event| matches!(event, SupervisorEvent::StopEscalated { name } if name == "worker")
        ),
        "{events:?}"
    );
    assert!(
        events.iter().any(
            |event| matches!(event, SupervisorEvent::CgroupKilled { name } if name == "worker")
        ),
        "{events:?}"
    );
    assert_eq!(
        fs::read_to_string(service_dir.join("cgroup.kill")).unwrap(),
        "1\n"
    );
    assert!(!supervisor.is_running("worker"));
}

#[test]
fn stop_escalation_never_kills_a_cgroup_it_did_not_place_into() {
    // No cgroup.controllers marker: placement is skipped, so the
    // pre-existing service cgroup may belong to someone else and
    // escalation must rely on process-group kill alone.
    let temp = TempDir::new();
    let service_dir = temp.0.join("oxidation.slice/worker.service");
    fs::create_dir_all(&service_dir).unwrap();
    fs::write(service_dir.join("cgroup.kill"), "").unwrap();
    fs::write(service_dir.join("cgroup.events"), "populated 1\n").unwrap();
    let script = temp.0.join("ignore-term.sh");
    let ready = temp.0.join("ready");
    fs::write(
        &script,
        format!("trap '' TERM\n: > {}\nsleep 30\n", ready.display()),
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
    wait_for_file(&ready);
    let events = supervisor.stop_all();
    assert!(
        events.iter().any(
            |event| matches!(event, SupervisorEvent::StopEscalated { name } if name == "worker")
        ),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::CgroupKilled { .. })),
        "{events:?}"
    );
    assert_eq!(
        fs::read_to_string(service_dir.join("cgroup.kill")).unwrap(),
        ""
    );
    assert!(!supervisor.is_running("worker"));
}

#[test]
fn supervisor_wires_activation_socket() {
    check_supervisor_activation(false);
}

#[test]
fn supervisor_wires_activation_socket_in_new_session() {
    check_supervisor_activation(true);
}

fn check_supervisor_activation(session: bool) {
    // Other parallel tests fork subprocesses. A transient inherited listener
    // legitimately prevents safe unlink on shutdown. Re-exec just this fixture
    // so its cleanup assertion observes only descriptors owned by its service.
    let test_name = if session {
        "supervisor_wires_activation_socket_in_new_session"
    } else {
        "supervisor_wires_activation_socket"
    };
    if std::env::var("OX_INIT_ACTIVATION_TEST_CHILD").as_deref() != Ok(test_name) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env("OX_INIT_ACTIVATION_TEST_CHILD", test_name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated activation fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let temp = TempDir::new();
    let path = temp.0.join("worker.sock");
    let mut supervisor = supervisor(
        &format!(
            "worker[socket={},fdname=http,session={session}]:{BIN} --socket-child --require-listen-pid",
            path.display()
        ),
        &temp,
        false,
    );
    let events = supervisor.spawn_all();
    if session {
        let [SupervisorEvent::Spawned { pid, .. }] = events.as_slice() else {
            panic!("expected one child, got {events:?}");
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while session_id_of(*pid) != Some(*pid) {
            if Instant::now() >= deadline {
                supervisor.stop_all();
                panic!("activated service did not enter its own session");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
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
fn session_group_sigterm_reaches_grandchild() {
    let temp = TempDir::new();
    let script = temp.0.join("session.sh");
    let ready = temp.0.join("ready");
    let received = temp.0.join("received");
    fs::write(
        &script,
        format!(
            "trap 'while [ ! -s {0} ]; do sleep 0.01; done; exit 0' TERM\n(trap 'echo TERM > {0}; exit 0' TERM; : > {1}; sleep 10) &\nwait\n",
            received.display(),
            ready.display(),
        ),
    )
    .unwrap();
    let mut supervisor = supervisor(
        &format!("worker[session=true]:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    supervisor.set_stop_policy(StopPolicy {
        signal: Signal::Term,
        // Generous grace: the leader waits for the grandchild's trap to
        // write its marker, which can lag under parallel test load; a
        // 1 s grace flaked by escalating to SIGKILL first.
        grace: Duration::from_secs(5),
    });
    let events = supervisor.spawn_all();
    let [SupervisorEvent::Spawned { pid, .. }] = events.as_slice() else {
        panic!("expected one child, got {events:?}");
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    while !ready.exists() {
        if Instant::now() >= deadline {
            supervisor.stop_all();
            panic!("grandchild did not install its signal handler");
        }
        thread::sleep(Duration::from_millis(5));
    }
    let sid = session_id_of(*pid);
    let pgid = process_group_of(*pid);
    let own_sid = session_id_of(std::process::id()).unwrap();
    supervisor.stop_all();
    assert_eq!(sid, Some(*pid));
    assert_eq!(pgid, Some(*pid));
    assert_ne!(sid, Some(own_sid));
    assert_eq!(fs::read_to_string(received).unwrap(), "TERM\n");
}

#[test]
fn launcher_does_not_exec_when_setsid_fails() {
    for launcher in [
        &["--session-launch", "--"][..],
        &["--activation-launch", "--setsid", "--"][..],
    ] {
        let output = Command::new(BIN)
            .args(launcher)
            .args(["/bin/echo", "unexpected exec"])
            .process_group(0)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("setsid failed"));
    }
}

#[test]
fn launcher_ctty_is_best_effort_and_needs_a_session() {
    // --ctty on a non-tty stdin (the test harness pipe) warns
    // and still execs: a console whose ctty the kernel
    // refuses must still offer login, just without job
    // control. The real-tty path is PTY-proven manually
    // (run-2055 track B report); there is no PTY helper in
    // this crate's dev-dependencies.
    let output = Command::new(BIN)
        .args(["--session-launch", "--ctty", "--", "/bin/echo", "ctty-ok"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ctty-ok");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("controlling tty unavailable"),
        "{output:?}"
    );
    // --ctty without --setsid can never acquire a ctty (only a
    // session leader can); refuse loudly instead of silently
    // running without one. The check fires before any SELinux
    // transition is attempted.
    let output = Command::new(BIN)
        .args([
            "--selinux-launch",
            "system_u:system_r:getty_t",
            "--ctty",
            "--",
            "/bin/echo",
            "unexpected exec",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--ctty needs --setsid"),
        "{output:?}"
    );
    // Services never get a controlling tty.
    let output = Command::new(BIN)
        .args(["--activation-launch", "--ctty", "--", "/bin/echo", "nope"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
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

/// Send a raw signal number with /bin/kill. Needed for the realtime
/// shutdown signals: the rustix sender is receive-only for those by
/// design (no safe constructor, zero unsafe), exactly like a container
/// runtime signalling PID 1 from outside.
fn kill_number(pid: u32, number: i32) {
    let status = Command::new("/bin/kill")
        .arg(format!("-{number}"))
        .arg(pid.to_string())
        .status()
        .unwrap();
    assert!(status.success(), "kill -{number} {pid} failed");
}

#[test]
fn catcher_observes_every_termination_signal() {
    // Regression: SIGRTMIN+3 (37) is what `podman stop` sends to a
    // systemd PID 1. Uncaught, a PID 1 supervisor ignores it (the
    // kernel only delivers handled signals to PID 1) and the runtime
    // resorts to SIGKILL after its stop timeout.
    for signal in [
        Signal::Term,
        Signal::Int,
        Signal::Pwr,
        Signal::Halt,
        Signal::Poweroff,
        Signal::Reboot,
    ] {
        let mut child = Command::new(BIN)
            .arg("--signal-child")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        kill_number(child.id(), signal.number());
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "catcher ignored {} ({})",
                signal.name(),
                signal.number()
            );
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(42), "{}", signal.name());
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        assert!(
            rest.contains(&format!("got {}", signal.name())),
            "{}: {rest}",
            signal.name()
        );
    }
}

#[test]
fn sighup_does_not_stop_the_catcher() {
    // SIGHUP forwards to services; it must not terminate the
    // supervisor. Prove the catcher survives it, then stops on
    // SIGRTMIN+3.
    let mut child = Command::new(BIN)
        .arg("--signal-child")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    kill_number(child.id(), Signal::Hup.number());
    thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().unwrap().is_none(),
        "SIGHUP stopped the supervisor"
    );
    kill_number(child.id(), Signal::Halt.number());
    assert_eq!(child.wait().unwrap().code(), Some(42));
}

#[test]
fn supervisor_graceful_stops_on_sigrtmin_plus_3() {
    // End to end through the real CLI loop: a running service, then
    // the container-runtime stop signal. The supervisor must stop the
    // service and exit 0 promptly, not wait for SIGKILL.
    let temp = TempDir::new();
    let mut child = Command::new(BIN)
        .env(
            "OX_INIT_SERVICES",
            format!("worker:{BIN} --sleep-child 30000"),
        )
        .env("OX_INIT_CGROUP_ROOT", &temp.0)
        .env("OX_INIT_JOURNAL_FILE", temp.0.join("journal"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    kill_number(child.id(), Signal::Halt.number());
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "supervisor ignored SIGRTMIN+3");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "{status}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "stop took {:?}",
        started.elapsed()
    );
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains("SIGRTMIN+3 received"), "{stderr}");
}

#[test]
fn forward_signal_reaches_running_child_and_never_forwards_kill() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(&format!("worker:{BIN} --sleep-child 5000"), &temp, false);
    supervisor.spawn_all();
    assert!(supervisor.forward_signal(Signal::Kill).is_empty());
    assert!(supervisor.forward_signal(Signal::Child).is_empty());
    assert!(supervisor.forward_signal(Signal::Halt).is_empty());
    assert!(supervisor.forward_signal(Signal::Pwr).is_empty());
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

/// Run one control-socket client request on a thread while ticking the
/// supervisor (which only serves control requests from `tick`).
fn control_call(
    supervisor: &mut Supervisor,
    path: PathBuf,
    line: &str,
    fd: Option<OwnedFd>,
) -> (io::Result<ControlReply>, Vec<SupervisorEvent>) {
    let line = line.to_owned();
    let client =
        thread::spawn(move || control_request(&path, &line, fd.as_ref().map(|fd| fd.as_fd())));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut events = Vec::new();
    while !client.is_finished() {
        events.extend(supervisor.tick(Instant::now()));
        assert!(Instant::now() < deadline, "control request never answered");
        thread::sleep(Duration::from_millis(5));
    }
    events.extend(supervisor.tick(Instant::now()));
    (client.join().unwrap(), events)
}

#[test]
fn control_socket_status_and_requestfd_to_running_process() {
    let temp = TempDir::new();
    let activation = temp.0.join("worker.sock");
    let control = temp.0.join("run/control.sock");
    let mut supervisor = supervisor(
        &format!(
            "worker[socket={},fdname=http]:{BIN} --sleep-child 30000",
            activation.display()
        ),
        &temp,
        false,
    );
    // Parent dir is created mode 0700 by enable_control_socket.
    supervisor.enable_control_socket(&control).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(control.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
    assert_eq!(supervisor.control_socket_path(), Some(control.as_path()));
    assert!(supervisor.enable_control_socket(&control).is_err());
    supervisor.spawn_all();
    let pid = supervisor.child_pid("worker").unwrap();

    let (reply, _) = control_call(&mut supervisor, control.clone(), "PING", None);
    assert_eq!(reply.unwrap().payload, "OK pong\n");
    let (reply, _) = control_call(&mut supervisor, control.clone(), "STATUS", None);
    let status = reply.unwrap().payload;
    assert!(
        status.contains(&format!("worker running pid={pid}")),
        "{status}"
    );
    assert!(status.contains("fd_inbox=false"), "{status}");

    // Only the service process itself may register its inbox.
    let (reply, _) = control_call(&mut supervisor, control.clone(), "REGISTER worker", None);
    assert!(reply.unwrap_err().to_string().contains("REGISTER"));
    assert!(!supervisor.control_registered("worker"));

    // PASSFD without a registered inbox is refused, fd not stored.
    let file = fs::File::open("/dev/null").unwrap();
    let (reply, _) = control_call(
        &mut supervisor,
        control.clone(),
        "PASSFD worker extra",
        Some(OwnedFd::from(file)),
    );
    assert!(reply
        .unwrap_err()
        .to_string()
        .contains("no registered fd inbox"));

    let (reply, _) = control_call(&mut supervisor, control.clone(), "REQUESTFD nope", None);
    assert!(reply.unwrap_err().to_string().contains("unknown service"));

    // REQUESTFD: this (running) test process receives a duplicate of
    // the supervisor's activation listener and accepts on it while the
    // service keeps sleeping with its own fd 3 copy.
    let (reply, events) = control_call(&mut supervisor, control.clone(), "REQUESTFD worker", None);
    let mut reply = reply.unwrap();
    assert_eq!(reply.payload, "OK fd http service worker\n");
    assert!(events.iter().any(|event| matches!(
        event,
        SupervisorEvent::ControlFdRequested { name, fd_name }
            if name == "worker" && fd_name == "http"
    )));
    let listener = UnixListener::from(reply.fds.pop().unwrap());
    let mut client = UnixStream::connect(&activation).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    accepted.write_all(b"hello\n").unwrap();
    // read_exact, not read_to_string: the accepted connection stays
    // open in this process, so there is no EOF to wait for.
    let mut text = [0_u8; 6];
    client.read_exact(&mut text).unwrap();
    assert_eq!(&text, b"hello\n");
    assert!(supervisor.is_running("worker"));
    supervisor.stop_all();
    drop(supervisor);
    assert!(!control.exists(), "control socket removed on drop");
}

#[test]
fn control_passfd_forwards_to_registered_running_service() {
    let temp = TempDir::new();
    let control = temp.0.join("control.sock");
    let passed = temp.0.join("passed.sock");
    let mut supervisor = supervisor(
        &format!(
            "receiver:{BIN} --fd-receiver-child {} receiver listener",
            control.display()
        ),
        &temp,
        false,
    );
    supervisor.enable_control_socket(&control).unwrap();
    supervisor.spawn_all();
    // The receiver registers itself; peer pid must equal its child pid.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut registered = false;
    while !supervisor.control_registered("receiver") {
        registered |= supervisor
            .tick(Instant::now())
            .iter()
            .any(|event| matches!(event, SupervisorEvent::ControlRegistered { name } if name == "receiver"));
        assert!(Instant::now() < deadline, "receiver never registered");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(registered);

    let listener = UnixListener::bind(&passed).unwrap();
    let (reply, events) = control_call(
        &mut supervisor,
        control.clone(),
        "PASSFD receiver http",
        Some(OwnedFd::from(listener.try_clone().unwrap())),
    );
    assert_eq!(reply.unwrap().payload, "OK passed http to receiver\n");
    assert!(events.iter().any(|event| matches!(
        event,
        SupervisorEvent::ControlFdPassed { name, fd_name }
            if name == "receiver" && fd_name == "http"
    )));
    // The running receiver accepts on the descriptor it was passed.
    let mut client = UnixStream::connect(&passed).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut text = String::new();
    client.read_to_string(&mut text).unwrap();
    assert_eq!(text, "hello\n");
    poll_until(
        &mut supervisor,
        Instant::now(),
        |event| matches!(event, SupervisorEvent::Exited { status, .. } if status.success()),
    );
    // Exit drops the inbox registration.
    assert!(!supervisor.control_registered("receiver"));
    supervisor.stop_all();
}

#[test]
fn cli_control_socket_wiring_and_clients() {
    let temp = TempDir::new();
    let control = temp.0.join("control.sock");
    let check = Command::new(BIN).arg("--check").output().unwrap();
    assert!(String::from_utf8(check.stdout)
        .unwrap()
        .contains("OX_INIT_CONTROL_SOCKET"));
    let mut child = Command::new(BIN)
        .env(
            "OX_INIT_SERVICES",
            format!("worker:{BIN} --sleep-child 30000"),
        )
        .env("OX_INIT_CONTROL_SOCKET", &control)
        .env("OX_INIT_CGROUP_ROOT", &temp.0)
        .env("OX_INIT_JOURNAL_FILE", temp.0.join("journal"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !control.exists() {
        assert!(Instant::now() < deadline, "control socket never appeared");
        thread::sleep(Duration::from_millis(10));
    }
    let ping = Command::new(BIN)
        .args(["--control-ping", control.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        ping.status.success(),
        "{}",
        String::from_utf8_lossy(&ping.stderr)
    );
    assert_eq!(String::from_utf8(ping.stdout).unwrap(), "OK pong\n");
    let status = Command::new(BIN)
        .args(["--control-status", control.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(String::from_utf8(status.stdout)
        .unwrap()
        .contains("worker running pid="));
    // Worker has no activation socket, so REQUESTFD is a clean error.
    let request = Command::new(BIN)
        .args(["--control-request-fd", control.to_str().unwrap(), "worker"])
        .output()
        .unwrap();
    assert!(!request.status.success());
    assert!(String::from_utf8_lossy(&request.stderr).contains("no activation listener"));

    RustixSender.send(child.id(), Signal::Term).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "supervisor ignored SIGTERM");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success());
    assert!(!control.exists(), "control socket removed at exit");
}

// --- Type=notify readiness gating, sender attribution, start timeout ---

fn collect(
    supervisor: &mut Supervisor,
    mut now: impl FnMut() -> Instant,
    done: impl Fn(&[SupervisorEvent]) -> bool,
) -> Vec<SupervisorEvent> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut all = Vec::new();
    loop {
        all.extend(supervisor.tick(now()));
        if done(&all) {
            return all;
        }
        assert!(Instant::now() < deadline, "expected events, got {all:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn spawned(events: &[SupervisorEvent], service: &str) -> bool {
    events
        .iter()
        .any(|event| matches!(event, SupervisorEvent::Spawned { name, .. } if name == service))
}

fn index_of(events: &[SupervisorEvent], wanted: impl Fn(&SupervisorEvent) -> bool) -> usize {
    events
        .iter()
        .position(wanted)
        .unwrap_or_else(|| panic!("event missing in {events:?}"))
}

fn notify_socket(temp: &TempDir, service: &str) -> PathBuf {
    temp.0.join("run").join(format!("{service}.notify.sock"))
}

#[test]
fn notify_ready_gates_dependent_start() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify]:{BIN} --notify-after 300 READY=1;\
             web[requires=api,after=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    let start = supervisor.spawn_all();
    assert!(
        spawned(&start, "api") && !spawned(&start, "web"),
        "{start:?}"
    );
    assert!(supervisor.child_pid("web").is_none());
    // Not ready yet: ticking alone must not release the dependent.
    assert!(!spawned(&supervisor.tick(Instant::now()), "web"));
    let events = collect(&mut supervisor, Instant::now, |events| {
        spawned(events, "web")
    });
    let ready = index_of(
        &events,
        |event| matches!(event, SupervisorEvent::NotifyReady { name } if name == "api"),
    );
    let web = index_of(
        &events,
        |event| matches!(event, SupervisorEvent::Spawned { name, .. } if name == "web"),
    );
    assert!(ready < web, "web spawned before api READY: {events:?}");
}

#[test]
fn notify_gate_does_not_hold_simple_dependencies_or_unrelated_services() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify]:{BIN} --sleep-child 5000;\
             other:{BIN} --sleep-child 5000;\
             dep[after=other]:{BIN} --sleep-child 5000;\
             web[after=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    let start = supervisor.spawn_all();
    assert!(spawned(&start, "api") && spawned(&start, "other") && spawned(&start, "dep"));
    assert!(!spawned(&start, "web"), "{start:?}");
}

#[test]
fn before_orders_startup_and_gates_on_the_earlier_service() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "web:{BIN} --sleep-child 5000;\
             db[type=notify,before=web]:{BIN} --notify-after 200 READY=1"
        ),
        &temp,
        true,
    );
    let start = supervisor.spawn_all();
    assert!(
        spawned(&start, "db") && !spawned(&start, "web"),
        "{start:?}"
    );
    collect(&mut supervisor, Instant::now, |events| {
        spawned(events, "web")
    });
}

#[test]
fn forged_ready_from_another_process_is_rejected() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify,start_timeout_ms=60000]:{BIN} --sleep-child 5000;\
             web[requires=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    supervisor.spawn_all();
    // This test process is not the service's main PID, so even a perfectly
    // formed datagram to the right socket must not release web.
    oxidation_init::notify::send_notify(&notify_socket(&temp, "api"), b"READY=1\nWATCHDOG=1")
        .unwrap();
    let events = collect(&mut supervisor, Instant::now, |events| {
        events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::NotifyRejected { .. }))
    });
    assert!(events.contains(&SupervisorEvent::NotifyRejected {
        name: "api".into(),
        sender_pid: Some(std::process::id()),
    }));
    assert!(!events.iter().any(|event| matches!(
        event,
        SupervisorEvent::NotifyReady { .. } | SupervisorEvent::NotifyWatchdog { .. }
    )));
    assert!(supervisor.child_pid("web").is_none());
    assert!(fs::read_to_string(temp.0.join("journal"))
        .unwrap()
        .contains("rejected notify datagram"));
}

#[test]
fn forged_extend_timeout_cannot_defer_the_start_timeout() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!("api[type=notify,start_timeout_ms=200]:{BIN} --sleep-child 5000"),
        &temp,
        true,
    );
    supervisor.spawn_all();
    oxidation_init::notify::send_notify(
        &notify_socket(&temp, "api"),
        b"EXTEND_TIMEOUT_USEC=3600000000",
    )
    .unwrap();
    let later = Instant::now() + Duration::from_secs(10);
    let events = collect(
        &mut supervisor,
        || later,
        |events| {
            events
                .iter()
                .any(|event| matches!(event, SupervisorEvent::StartTimeout { .. }))
        },
    );
    assert!(events
        .iter()
        .any(|event| matches!(event, SupervisorEvent::NotifyRejected { .. })));
    assert!(!events
        .iter()
        .any(|event| matches!(event, SupervisorEvent::NotifyExtendTimeout { .. })));
}

#[test]
fn start_timeout_kills_notify_service_and_fails_required_dependents_only() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify,start_timeout_ms=200]:{BIN} --sleep-child 5000;\
             strict[requires=api]:{BIN} --sleep-child 5000;\
             chained[requires=strict]:{BIN} --sleep-child 5000;\
             loose[after=api,wants=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    supervisor.spawn_all();
    let events = supervisor.tick(Instant::now() + Duration::from_secs(10));
    assert!(events.contains(&SupervisorEvent::StartTimeout { name: "api".into() }));
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "strict".into(),
        dependency: "api".into(),
    }));
    // Failure propagates through a chain of Requires.
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "chained".into(),
        dependency: "strict".into(),
    }));
    // After=/Wants= only order; they do not fail the dependent.
    assert!(spawned(&events, "loose"), "{events:?}");
    assert!(supervisor.child_pid("strict").is_none());
    assert!(supervisor.child_pid("chained").is_none());
    // The unready service was killed, not left running: the next real
    // poll reaps it.
    let reaped = collect(&mut supervisor, Instant::now, |events| {
        events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::Exited { name, .. } if name == "api"))
    });
    assert!(reaped.iter().any(|event| matches!(
        event,
        SupervisorEvent::Exited { status, .. } if !status.success()
    )));
    assert!(fs::read_to_string(temp.0.join("journal"))
        .unwrap()
        .contains("start timeout expired before READY=1"));
}

#[test]
fn notify_service_exiting_before_ready_fails_required_dependents() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify,restart_ms=60000]:{BIN} --exit-child;\
             web[requires=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    supervisor.spawn_all();
    let events = collect(&mut supervisor, Instant::now, |events| {
        events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::DependencyFailed { .. }))
    });
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "web".into(),
        dependency: "api".into(),
    }));
    assert!(supervisor.child_pid("web").is_none());
}

#[test]
fn extend_timeout_from_the_service_defers_the_start_timeout() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "api[type=notify,start_timeout_ms=200]:{BIN} --notify-after 0 EXTEND_TIMEOUT_USEC=60000000;\
             web[requires=api]:{BIN} --sleep-child 5000"
        ),
        &temp,
        true,
    );
    supervisor.spawn_all();
    collect(&mut supervisor, Instant::now, |events| {
        events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::NotifyExtendTimeout { .. }))
    });
    // Far beyond the 200 ms base timeout, but inside the 60 s extension.
    let inside = supervisor.tick(Instant::now() + Duration::from_secs(10));
    assert!(
        !inside
            .iter()
            .any(|event| matches!(event, SupervisorEvent::StartTimeout { .. })),
        "{inside:?}"
    );
    assert!(supervisor.child_pid("web").is_none());
    let after = supervisor.tick(Instant::now() + Duration::from_secs(120));
    assert!(after.contains(&SupervisorEvent::StartTimeout { name: "api".into() }));
}

#[test]
fn failed_spawn_fails_required_dependents_transitively_but_not_wants() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!(
            "a:/nonexistent/oxidation-init-test-binary;\
             b[requires=a]:{BIN} --sleep-child 5000;\
             c[requires=b]:{BIN} --sleep-child 5000;\
             d[wants=a,after=a]:{BIN} --sleep-child 5000"
        ),
        &temp,
        false,
    );
    let events = supervisor.spawn_all();
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "b".into(),
        dependency: "a".into(),
    }));
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "c".into(),
        dependency: "b".into(),
    }));
    assert!(spawned(&events, "d") && !spawned(&events, "b") && !spawned(&events, "c"));
}

#[test]
fn notify_service_without_runtime_dir_is_refused() {
    let temp = TempDir::new();
    let error = Supervisor::new(
        spec::parse(&format!("api[type=notify]:{BIN} --sleep-child 1")).unwrap(),
        CgroupManager {
            root: temp.0.clone(),
        },
        JournalSink::Stderr,
        None,
    )
    .err()
    .expect("Type=notify without a notify socket must be refused");
    assert!(error.contains("Type=notify") && error.contains("runtime directory"));
}

#[test]
fn watchdog_usec_is_exported_to_the_service_environment() {
    let temp = TempDir::new();
    let script = temp.0.join("env.sh");
    let out = temp.0.join("env.out");
    fs::write(
        &script,
        format!(
            "printf '%s|%s' \"$WATCHDOG_USEC\" \"${{WATCHDOG_PID-unset}}\" > {}\nsleep 5\n",
            out.display()
        ),
    )
    .unwrap();
    let mut first = supervisor(
        &format!("worker[watchdog_ms=60000]:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    first.spawn_all();
    wait_for_file(&out);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(fs::read_to_string(&out).unwrap(), "60000000|unset");

    let plain = temp.0.join("plain.out");
    let script = temp.0.join("plain.sh");
    fs::write(
        &script,
        format!(
            "printf '%s' \"${{WATCHDOG_USEC-unset}}\" > {}\nsleep 5\n",
            plain.display()
        ),
    )
    .unwrap();
    let mut no_watchdog =
        self::supervisor(&format!("plain:/bin/sh {}", script.display()), &temp, false);
    no_watchdog.spawn_all();
    wait_for_file(&plain);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(fs::read_to_string(&plain).unwrap(), "unset");
}

#[test]
fn unit_file_notify_directives_drive_the_supervisor() {
    let temp = TempDir::new();
    let api = parse_unit(
        "api.service",
        &format!(
            "[Unit]\nBefore=web.service\n[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=250ms\nExecStart={BIN} --sleep-child 5000\n"
        ),
    )
    .unwrap();
    assert!(api.warnings.is_empty(), "{:?}", api.warnings);
    let web = parse_unit(
        "web.service",
        &format!("[Unit]\nRequires=api.service\nAfter=api.service\n[Service]\nExecStart={BIN} --sleep-child 5000\n"),
    )
    .unwrap();
    let mut supervisor = Supervisor::new(
        vec![web.spec, api.spec],
        CgroupManager {
            root: temp.0.clone(),
        },
        JournalSink::append_file(&temp.0.join("journal")).unwrap(),
        Some(temp.0.join("run")),
    )
    .unwrap();
    supervisor.set_launcher(PathBuf::from(BIN));
    let start = supervisor.spawn_all();
    assert!(
        spawned(&start, "api") && !spawned(&start, "web"),
        "{start:?}"
    );
    let events = supervisor.tick(Instant::now() + Duration::from_secs(5));
    assert!(events.contains(&SupervisorEvent::StartTimeout { name: "api".into() }));
    assert!(events.contains(&SupervisorEvent::DependencyFailed {
        name: "web".into(),
        dependency: "api".into(),
    }));
}

#[test]
fn check_units_reports_notify_gating_and_rejects_wider_notify_access() {
    let temp = TempDir::new();
    let api = temp.0.join("api.service");
    fs::write(
        &api,
        "[Unit]\nBefore=web.service\n[Service]\nType=notify\nTimeoutStartSec=5s\nExecStart=/bin/true\n",
    )
    .unwrap();
    let web = temp.0.join("web.service");
    fs::write(&web, "[Service]\nExecStart=/bin/true\n").unwrap();
    let output = Command::new(BIN)
        .arg("--check-units")
        .args([&web, &api])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let api_line = stdout
        .lines()
        .position(|line| line.starts_with("api:"))
        .unwrap();
    let web_line = stdout
        .lines()
        .position(|line| line.starts_with("web:"))
        .unwrap();
    assert!(
        api_line < web_line,
        "Before= must order api first: {stdout}"
    );
    assert!(stdout.contains("before=[\"web\"]") && stdout.contains("notify=true"));
    assert!(stdout.contains("start_timeout=5s"));

    fs::write(
        &api,
        "[Service]\nType=notify\nNotifyAccess=all\nExecStart=/bin/true\n",
    )
    .unwrap();
    let output = Command::new(BIN)
        .arg("--check-units")
        .arg(&api)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported NotifyAccess=all"));
}

#[test]
fn cli_gates_dependents_on_notify_ready_end_to_end() {
    let temp = TempDir::new();
    let control = temp.0.join("ctl/control.sock");
    let journal = temp.0.join("journal");
    let mut child = Command::new(BIN)
        .env(
            "OX_INIT_SERVICES",
            format!(
                "api[type=notify]:{BIN} --notify-after 1500 READY=1;\
                 web[requires=api,after=api]:{BIN} --sleep-child 20000"
            ),
        )
        .env("OX_INIT_RUNTIME_DIR", temp.0.join("run"))
        .env("OX_INIT_CONTROL_SOCKET", &control)
        .env("OX_INIT_CGROUP_ROOT", &temp.0)
        .env("OX_INIT_JOURNAL_FILE", &journal)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_file(&control);
    let status = || {
        let output = Command::new(BIN)
            .args(["--control-status", control.to_str().unwrap()])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let early = status();
    assert!(
        early.contains("api running pid=") && early.contains("starting"),
        "{early}"
    );
    assert!(early.contains("web pending"), "{early}");
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let now = status();
        if now.contains("web running pid=") {
            assert!(
                !now.contains("api running pid=") || !now.contains("starting"),
                "{now}"
            );
            break;
        }
        assert!(Instant::now() < deadline, "web never started: {now}");
        thread::sleep(Duration::from_millis(50));
    }
    RustixSender.send(child.id(), Signal::Term).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "supervisor ignored SIGTERM");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn received_sigint_is_forwarded_not_rewritten_to_sigterm() {
    // Container stop with SIGINT (docker stop --signal=SIGINT, Ctrl-C)
    // must reach the service as SIGINT when no KillSignal= is set.
    let temp = TempDir::new();
    let marker = temp.0.join("got");
    let script = temp.0.join("service.sh");
    fs::write(
        &script,
        format!(
            "trap 'echo int > {}; exit 0' INT\ntrap 'echo term > {}; exit 0' TERM\nwhile true; do sleep 1; done\n",
            marker.display(),
            marker.display()
        ),
    )
    .unwrap();
    let mut supervisor = supervisor(
        &format!("worker:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(300));
    let events = supervisor.stop_all_received(Some(Signal::Int), &mut || false);
    assert!(
        events.iter().any(|event| matches!(
            event,
            SupervisorEvent::SignalForwarded { name, signal: Signal::Int } if name == "worker"
        )),
        "{events:?}"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "int");
}

#[test]
fn explicit_kill_signal_wins_over_received_signal() {
    let temp = TempDir::new();
    let marker = temp.0.join("got");
    let script = temp.0.join("service.sh");
    fs::write(
        &script,
        format!(
            "trap 'echo usr1 > {}; exit 0' USR1\ntrap 'echo int > {}; exit 0' INT\nwhile true; do sleep 1; done\n",
            marker.display(),
            marker.display()
        ),
    )
    .unwrap();
    let mut supervisor = supervisor(
        &format!("worker[stop_signal=SIGUSR1]:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(300));
    supervisor.stop_all_received(Some(Signal::Int), &mut || false);
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "usr1");
}

#[test]
fn received_sigrtmin_stop_maps_to_sigterm_with_grace() {
    // Reconciling PR #21 (SIGRTMIN+3 stop) with PR #22 (forward the
    // received signal): the realtime shutdown signal must not be sent
    // to services. It maps to the policy SIGTERM, the service exits
    // on its TERM trap, and no SIGKILL escalation happens.
    let temp = TempDir::new();
    let marker = temp.0.join("got");
    let script = temp.0.join("service.sh");
    fs::write(
        &script,
        format!(
            "trap 'echo term > {}; exit 0' TERM\nwhile true; do sleep 1; done\n",
            marker.display()
        ),
    )
    .unwrap();
    let mut supervisor = supervisor(
        &format!("worker:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(300));
    let events = supervisor.stop_all_received(Some(Signal::Halt), &mut || false);
    assert!(
        events.iter().any(|event| matches!(
            event,
            SupervisorEvent::SignalForwarded { name, signal: Signal::Term } if name == "worker"
        )),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, SupervisorEvent::StopEscalated { .. })),
        "{events:?}"
    );
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "term");
}

#[test]
fn parallel_stop_bounds_shutdown_by_longest_grace_not_sum() {
    // Three services ignore SIGTERM with a 600 ms grace each.
    // Sequential stop would take >= 1.8 s; parallel stop must finish
    // in roughly one grace period, inside a container stop timeout.
    let temp = TempDir::new();
    let script = temp.0.join("stubborn.sh");
    fs::write(&script, "trap '' TERM\nwhile true; do sleep 1; done\n").unwrap();
    let input = format!(
        "a[stop_timeout_ms=600]:/bin/sh {0};b[stop_timeout_ms=600]:/bin/sh {0};c[stop_timeout_ms=600]:/bin/sh {0}",
        script.display()
    );
    let mut supervisor = supervisor(&input, &temp, false);
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    let events = supervisor.stop_all();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(600),
        "escalated before grace expired: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1400),
        "stop was not parallel: {elapsed:?}"
    );
    for name in ["a", "b", "c"] {
        assert!(
            events.iter().any(|event| matches!(
                event,
                SupervisorEvent::StopEscalated { name: escalated } if escalated == name
            )),
            "no escalation for {name}: {events:?}"
        );
    }
}

#[test]
fn second_termination_signal_escalates_without_waiting_out_grace() {
    let temp = TempDir::new();
    let script = temp.0.join("stubborn.sh");
    fs::write(&script, "trap '' TERM\nwhile true; do sleep 1; done\n").unwrap();
    let mut supervisor = supervisor(
        &format!("worker:/bin/sh {}", script.display()),
        &temp,
        false,
    );
    // 30 s grace: only the interrupt can end this quickly.
    supervisor.set_stop_policy(StopPolicy {
        signal: Signal::Term,
        grace: Duration::from_secs(30),
    });
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    let events = supervisor.stop_all_received(Some(Signal::Term), &mut || {
        started.elapsed() >= Duration::from_millis(200)
    });
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "second signal did not escalate: {:?}",
        started.elapsed()
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            SupervisorEvent::StopEscalated { name } if name == "worker"
        )),
        "{events:?}"
    );
}

#[test]
fn kill_signal_sigkill_skips_grace_period() {
    let temp = TempDir::new();
    let mut supervisor = supervisor(
        &format!("worker[stop_signal=SIGKILL]:{BIN} --sleep-child 30000"),
        &temp,
        false,
    );
    supervisor.spawn_all();
    thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    supervisor.stop_all();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "SIGKILL stop waited out a grace period: {:?}",
        started.elapsed()
    );
}

#[test]
fn cli_sigint_stops_service_with_sigint_and_exits_clean() {
    // End to end through the real binary: SIGINT to the supervisor is
    // forwarded as SIGINT and the supervisor exits 0 (container PID 1
    // stop path).
    let temp = TempDir::new();
    let marker = temp.0.join("got");
    let ready = temp.0.join("ready");
    let script = temp.0.join("service.sh");
    fs::write(
        &script,
        format!(
            "trap 'echo int > {}; exit 0' INT\ntrap 'echo term > {}; exit 0' TERM\ntouch {}\nwhile true; do sleep 1; done\n",
            marker.display(),
            marker.display(),
            ready.display()
        ),
    )
    .unwrap();
    let mut child = Command::new(BIN)
        .env(
            "OX_INIT_SERVICES",
            format!("worker:/bin/sh {}", script.display()),
        )
        .env("OX_INIT_CGROUP_ROOT", &temp.0)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_file(&ready);
    thread::sleep(Duration::from_millis(200));
    RustixSender.send(child.id(), Signal::Int).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "supervisor did not exit on SIGINT"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "{status}");
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "int");
}
