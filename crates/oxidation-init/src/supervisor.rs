//! Dependency-ordered spawning, polling, and reaping for direct children.
//! Events are returned from each operation and are never buffered internally.

use crate::{
    cgroup::{valid_service_name, CgroupManager, CgroupOutcome},
    journal::JournalSink,
    notify::{NotifyEvent, NotifyServer, NotifyState},
    order::start_order,
    orphans::{reap_adopted_zombies, scan_adopted_zombies, OrphanEvent, OrphanRegistry},
    signals::{
        forwarded_signal, process_group_exists, signal_child_group, signal_process_group,
        RustixSender, Signal, StopAction, StopPhase, StopPolicy,
    },
    socket_activation::{
        bind_listener, configure_child, configure_child_fd3_named, unlink_stale_socket,
    },
    spec::ServiceSpec,
};
use std::{
    collections::HashSet,
    fs, io,
    os::unix::{net::UnixListener, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

const MAX_RESTARTS: u32 = 100;

#[derive(Debug, PartialEq, Eq)]
pub enum SupervisorEvent {
    Spawned {
        name: String,
        pid: u32,
    },
    Exited {
        name: String,
        status: ExitStatus,
    },
    Restarted {
        name: String,
        count: u32,
    },
    WatchdogExpired {
        name: String,
    },
    NotifyReady {
        name: String,
    },
    NotifyWatchdog {
        name: String,
    },
    /// Graceful-stop signal sent to a direct child (see `signals`).
    SignalForwarded {
        name: String,
        signal: Signal,
    },
    /// Grace period expired; escalating to SIGKILL.
    StopEscalated {
        name: String,
    },
    Stopped {
        name: String,
    },
    /// Adopted orphan descendant reaped (not a tracked direct child).
    OrphanReaped {
        pid: u32,
    },
}

struct Service {
    spec: ServiceSpec,
    child: Option<Child>,
    listener: Option<UnixListener>,
    notify: Option<NotifyServer>,
    state: NotifyState,
    restarts: u32,
    next_restart: Option<Instant>,
    stop_phase: StopPhase,
}

impl Service {
    fn log(&self, journal: &JournalSink, priority: u8, message: &str) {
        let _ = journal.log(priority, "oxidation-init", Some(&self.spec.name), message);
    }

    fn spawn(
        &mut self,
        runtime_dir: Option<&Path>,
        launcher: Option<&Path>,
        now: Instant,
    ) -> io::Result<u32> {
        let (program, arguments) = self
            .spec
            .argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
        // With an activation socket and a launcher, spawn the launcher
        // (fd 3 mapped); it stamps LISTEN_PID and execs the service,
        // preserving PID and fd. Without a launcher, legacy fd 0.
        let use_launcher = self.spec.socket.is_some() && launcher.is_some();
        let mut command = if use_launcher {
            let mut command = Command::new(launcher.unwrap());
            command.arg("--activation-launch").arg("--").arg(program);
            command.args(arguments);
            command
        } else {
            let mut command = Command::new(program);
            command.args(arguments);
            command
        };
        if let Some(path) = &self.spec.socket {
            if self.listener.is_none() {
                self.listener = Some(bind_listener(path)?);
            }
            if let Some(listener) = &self.listener {
                if use_launcher {
                    configure_child_fd3_named(
                        &mut command,
                        listener.try_clone()?,
                        self.spec.socket_name.as_deref(),
                    )?;
                } else {
                    configure_child(&mut command, listener.try_clone()?);
                }
            }
        }

        // Each service leads its own process group (pgid == pid, also
        // across the activation launcher's exec), so forwarding, stop,
        // and watchdog signals reach descendants that stay in the group.
        command.process_group(0);
        let notify = if let Some(directory) = runtime_dir {
            fs::create_dir_all(directory)?;
            let path = directory.join(format!("{}.notify.sock", self.spec.name));
            let server = NotifyServer::bind(&path)?;
            server.set_nonblocking(true)?;
            command.env("NOTIFY_SOCKET", path);
            Some(server)
        } else {
            command.env_remove("NOTIFY_SOCKET");
            None
        };
        let child = command.spawn()?;
        let pid = child.id();
        self.child = Some(child);
        self.notify = notify;
        self.state = NotifyState::spawned(now);
        self.stop_phase = StopPhase::Running;
        Ok(pid)
    }

    fn schedule_restart(&mut self, now: Instant) {
        if self.restarts < MAX_RESTARTS {
            let delay_ms = (100_u64 << self.restarts.min(6)).min(5_000);
            self.next_restart = now.checked_add(Duration::from_millis(delay_ms));
        }
    }

    fn release_sockets(&mut self) {
        self.notify = None;
        if self.listener.take().is_some() {
            if let Some(path) = &self.spec.socket {
                let _ = unlink_stale_socket(path);
            }
        }
    }

    fn poll_notify(
        &mut self,
        journal: &JournalSink,
        now: Instant,
        events: &mut Vec<SupervisorEvent>,
    ) {
        let Some(server) = &self.notify else { return };
        // Bound work per tick so a prolific sender cannot starve child reaping.
        for _ in 0..32 {
            let notifications = match server.poll() {
                Ok(notifications) if notifications.is_empty() => break,
                Ok(notifications) => notifications,
                Err(error) => {
                    self.log(journal, 4, &format!("notify receive failed: {error}"));
                    break;
                }
            };
            for notification in notifications {
                match notification {
                    NotifyEvent::Ready => events.push(SupervisorEvent::NotifyReady {
                        name: self.spec.name.clone(),
                    }),
                    NotifyEvent::Watchdog => events.push(SupervisorEvent::NotifyWatchdog {
                        name: self.spec.name.clone(),
                    }),
                    _ => {}
                }
                self.state.apply(notification, now);
            }
        }
    }
}

pub struct Supervisor {
    services: Vec<Service>,
    cgroup: CgroupManager,
    journal: JournalSink,
    runtime_dir: Option<PathBuf>,
    started: bool,
    stop_policy: StopPolicy,
    sender: RustixSender,
    launcher: Option<PathBuf>,
    orphans: OrphanRegistry,
    ticks: u64,
}

/// Adopted-zombie reap scans run periodically;
/// run one every this many ticks (~5 s at the CLI's 100 ms poll).
const ORPHAN_SCAN_EVERY_TICKS: u64 = 50;

impl Supervisor {
    pub fn new(
        specs: Vec<ServiceSpec>,
        cgroup: CgroupManager,
        journal: JournalSink,
        runtime_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        let order = start_order(&specs)?;
        let mut socket_paths = HashSet::new();
        for spec in &specs {
            if runtime_dir.is_some() && !valid_service_name(&spec.name) {
                return Err(format!(
                    "invalid service name {:?} for notify socket",
                    spec.name
                ));
            }
            if let Some(path) = &spec.socket {
                if !socket_paths.insert(path) {
                    return Err(format!("shared activation socket path {}", path.display()));
                }
            }
        }
        if let Some(directory) = &runtime_dir {
            for spec in &specs {
                let notify_path = directory.join(format!("{}.notify.sock", spec.name));
                if socket_paths.contains(&notify_path) {
                    return Err(format!(
                        "activation and notify share socket path {}",
                        notify_path.display()
                    ));
                }
            }
        }

        let mut specs: Vec<_> = specs.into_iter().map(Some).collect();
        let services = order
            .into_iter()
            .map(|index| Service {
                spec: specs[index].take().unwrap(),
                child: None,
                listener: None,
                notify: None,
                state: NotifyState::default(),
                restarts: 0,
                next_restart: None,
                stop_phase: StopPhase::Running,
            })
            .collect();
        Ok(Self {
            services,
            cgroup,
            journal,
            runtime_dir,
            started: false,
            stop_policy: StopPolicy::default(),
            sender: RustixSender,
            launcher: std::env::var_os("OX_INIT_LAUNCHER").map(PathBuf::from),
            orphans: OrphanRegistry::new(),
            ticks: 0,
        })
    }

    pub fn spawn_all(&mut self) -> Vec<SupervisorEvent> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        let mut events = Vec::new();
        for service in &mut self.services {
            if service.child.is_some() {
                continue;
            }
            service.restarts = 0;
            if let Some(pid) = spawn(
                service,
                &self.cgroup,
                &self.journal,
                self.runtime_dir.as_deref(),
                self.launcher.as_deref(),
                Instant::now(),
            ) {
                events.push(SupervisorEvent::Spawned {
                    name: service.spec.name.clone(),
                    pid,
                });
            }
        }
        events
    }

    pub fn tick(&mut self, now: Instant) -> Vec<SupervisorEvent> {
        let mut events = Vec::new();
        if !self.started {
            return events;
        }
        for service in &mut self.services {
            service.poll_notify(&self.journal, now, &mut events);
            if let Some(child) = &mut service.child {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        service.child = None;
                        service.notify = None;
                        service.log(&self.journal, 6, &format!("exited: {status}"));
                        events.push(SupervisorEvent::Exited {
                            name: service.spec.name.clone(),
                            status,
                        });
                        if service.next_restart.is_none() {
                            service.schedule_restart(now);
                        }
                    }
                    Ok(None) => {
                        if service
                            .spec
                            .watchdog
                            .is_some_and(|timeout| service.state.watchdog_expired(now, timeout))
                        {
                            match signal_child_group(child, &self.sender, Signal::Kill) {
                                Ok(()) => {
                                    service.notify = None;
                                    service.state = NotifyState::default();
                                    service.schedule_restart(now);
                                    service.log(&self.journal, 4, "watchdog expired");
                                    events.push(SupervisorEvent::WatchdogExpired {
                                        name: service.spec.name.clone(),
                                    });
                                }
                                Err(error) => service.log(
                                    &self.journal,
                                    4,
                                    &format!("watchdog kill failed: {error}"),
                                ),
                            }
                        }
                    }
                    Err(error) => {
                        service.log(&self.journal, 4, &format!("child wait failed: {error}"))
                    }
                }
            }
            if service.child.is_none()
                && service.next_restart.is_some_and(|deadline| now >= deadline)
            {
                service.next_restart = None;
                service.restarts += 1;
                if spawn(
                    service,
                    &self.cgroup,
                    &self.journal,
                    self.runtime_dir.as_deref(),
                    self.launcher.as_deref(),
                    now,
                )
                .is_some()
                {
                    events.push(SupervisorEvent::Restarted {
                        name: service.spec.name.clone(),
                        count: service.restarts,
                    });
                }
            }
        }
        self.ticks += 1;
        if self.ticks.is_multiple_of(ORPHAN_SCAN_EVERY_TICKS) {
            events.extend(self.reap_orphans());
        }
        events
    }

    /// Reap adopted orphan zombies, excluding tracked direct children
    /// (see `orphans` for why reaping is targeted, never any-child).
    /// Called periodically from `tick` and by the CLI on SIGCHLD.
    /// Requires PID 1 or child-subreaper status to see adoptees at all;
    /// without it this is a no-op scan.
    pub fn reap_orphans(&mut self) -> Vec<SupervisorEvent> {
        let tracked: HashSet<u32> = self
            .services
            .iter()
            .filter_map(|service| service.child.as_ref().map(Child::id))
            .collect();
        let proc_root = Path::new("/proc");
        if let Ok(zombies) = scan_adopted_zombies(proc_root, std::process::id()) {
            for event in self.orphans.observe(&zombies) {
                if let OrphanEvent::AdoptedZombieSeen { pid, comm } = event {
                    let _ = self.journal.log(
                        6,
                        "oxidation-init",
                        None,
                        &format!("adopted zombie pid={pid} comm={comm}"),
                    );
                }
            }
        }
        let mut events = Vec::new();
        if let Ok(reaped) = reap_adopted_zombies(proc_root, std::process::id(), &tracked) {
            for orphan in reaped {
                let _ = self.journal.log(
                    6,
                    "oxidation-init",
                    None,
                    &format!(
                        "reaped orphan pid={} comm={} exit={:?} signal={:?}",
                        orphan.pid, orphan.comm, orphan.exit_status, orphan.terminating_signal
                    ),
                );
                events.push(SupervisorEvent::OrphanReaped { pid: orphan.pid });
            }
        }
        events
    }

    /// Forward a signal caught by the supervisor to every running
    /// service's process group, per `signals::forwarded_signal`
    /// (SIGKILL/SIGCHLD never
    /// forward). Termination signals are the caller's cue to then run
    /// `stop_all`; forwarding alone does not change restart policy.
    pub fn forward_signal(&mut self, received: Signal) -> Vec<SupervisorEvent> {
        let mut events = Vec::new();
        let Some(signal) = forwarded_signal(received) else {
            return events;
        };
        for service in &mut self.services {
            if let Some(child) = &mut service.child {
                match signal_child_group(child, &self.sender, signal) {
                    Ok(()) => events.push(SupervisorEvent::SignalForwarded {
                        name: service.spec.name.clone(),
                        signal,
                    }),
                    Err(error) => service.log(
                        &self.journal,
                        4,
                        &format!("forward {signal:?} failed: {error}"),
                    ),
                }
            }
        }
        events
    }

    /// Set the exec launcher used for fd>=3 socket activation (the
    /// oxidation-init binary itself). Without one, activation falls
    /// back to the legacy stdin (fd 0) prototype.
    pub fn set_launcher(&mut self, launcher: PathBuf) {
        self.launcher = Some(launcher);
    }

    /// Override the graceful-stop policy (default SIGTERM, 10 s, SIGKILL).
    pub fn set_stop_policy(&mut self, policy: StopPolicy) {
        self.stop_policy = policy;
    }

    /// Graceful stop, reverse order: send the stop signal (SIGTERM by
    /// default, to the service's process group via rustix; see
    /// `signals`), poll through the grace period, then escalate to
    /// SIGKILL for the group, including members left after the leader
    /// exits. A failed signal
    /// send (e.g. no `kill` command) escalates immediately rather than
    /// waiting out the grace period. Signals delivered to the supervisor
    /// itself are caught via `signals::SignalCatcher` and forwarded with
    /// `forward_signal`; systemd remains PID 1 in the shipped image.
    pub fn stop_all(&mut self) -> Vec<SupervisorEvent> {
        self.started = false;
        let mut events = Vec::new();
        for service in self.services.iter_mut().rev() {
            service.next_restart = None;
            if let Some(child) = &mut service.child {
                let pid = child.id();
                let mut escalated = false;
                let alive = matches!(child.try_wait(), Ok(None) | Err(_));
                if alive {
                    let (phase, action) =
                        service.stop_phase.begin(self.stop_policy, Instant::now());
                    service.stop_phase = phase;
                    if let StopAction::SendSignal(signal) = action {
                        match signal_child_group(child, &self.sender, signal) {
                            Ok(()) => events.push(SupervisorEvent::SignalForwarded {
                                name: service.spec.name.clone(),
                                signal,
                            }),
                            Err(error) => {
                                let _ = self.journal.log(
                                    4,
                                    "oxidation-init",
                                    Some(&service.spec.name),
                                    &format!("stop signal failed, escalating: {error}"),
                                );
                                service.stop_phase = StopPhase::Escalated;
                                events.push(SupervisorEvent::StopEscalated {
                                    name: service.spec.name.clone(),
                                });
                                let _ = child.kill();
                            }
                        }
                    }
                    // Bounded wait: grace period, then SIGKILL + reap.
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => break,
                            Ok(None) => {
                                let (phase, action) = service.stop_phase.tick(Instant::now(), true);
                                service.stop_phase = phase;
                                if action == StopAction::SendKill {
                                    escalated = true;
                                    events.push(SupervisorEvent::StopEscalated {
                                        name: service.spec.name.clone(),
                                    });
                                    if let Err(error) =
                                        signal_child_group(child, &self.sender, Signal::Kill)
                                    {
                                        let _ = self.journal.log(
                                            4,
                                            "oxidation-init",
                                            Some(&service.spec.name),
                                            &format!("child kill failed: {error}"),
                                        );
                                    }
                                    let _ = child.wait();
                                    break;
                                }
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(error) => {
                                service.log(
                                    &self.journal,
                                    4,
                                    &format!("child stop failed: {error}"),
                                );
                                break;
                            }
                        }
                    }
                }
                // Leader reaped; descendants that ignored the stop
                // signal may still hold the group. Kill the remainder
                // so stop means the whole group, not just the leader.
                if process_group_exists(pid) {
                    if !escalated {
                        events.push(SupervisorEvent::StopEscalated {
                            name: service.spec.name.clone(),
                        });
                    }
                    if let Err(error) = signal_process_group(pid, Signal::Kill) {
                        service.log(
                            &self.journal,
                            4,
                            &format!("process-group cleanup kill failed: {error}"),
                        );
                    }
                }
                service.stop_phase = StopPhase::Stopped;
                service.child = None;
                events.push(SupervisorEvent::Stopped {
                    name: service.spec.name.clone(),
                });
            }
            service.release_sockets();
        }
        events
    }

    pub fn child_pid(&self, name: &str) -> Option<u32> {
        self.services
            .iter()
            .find(|service| service.spec.name == name)?
            .child
            .as_ref()
            .map(Child::id)
    }

    /// Count restart attempts, including failed spawns.
    pub fn restart_count(&self, name: &str) -> Option<u32> {
        self.services
            .iter()
            .find(|service| service.spec.name == name)
            .map(|service| service.restarts)
    }

    /// Whether a child is still tracked. The next poll observes any pending exit.
    pub fn is_running(&self, name: &str) -> bool {
        self.child_pid(name).is_some()
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn spawn(
    service: &mut Service,
    cgroup: &CgroupManager,
    journal: &JournalSink,
    runtime_dir: Option<&Path>,
    launcher: Option<&Path>,
    now: Instant,
) -> Option<u32> {
    match service.spawn(runtime_dir, launcher, now) {
        Ok(pid) => {
            match cgroup.place(&service.spec.name, pid) {
                CgroupOutcome::Placed { path } => service.log(
                    journal,
                    6,
                    &format!("placed pid={pid} in {}", path.display()),
                ),
                CgroupOutcome::Skipped { reason } => {
                    service.log(journal, 5, &format!("cgroup placement skipped: {reason}"))
                }
            }
            service.log(
                journal,
                6,
                &format!("spawned pid={pid} restart={}", service.restarts),
            );
            Some(pid)
        }
        Err(error) => {
            service.log(journal, 3, &format!("spawn failed: {error}"));
            service.schedule_restart(now);
            None
        }
    }
}
