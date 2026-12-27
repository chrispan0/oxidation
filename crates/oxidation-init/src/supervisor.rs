//! Dependency-ordered spawning, polling, and reaping for direct children.
//! Events are returned from each operation and are never buffered internally.

use crate::{
    cgroup::{valid_service_name, CgroupKillOutcome, CgroupKillVia, CgroupManager, CgroupOutcome},
    condition::{evaluate, Verdict},
    control::{ControlCommand, ControlServer},
    journal::JournalSink,
    notify::{NotifyEvent, NotifyServer, NotifyState},
    order::{dependency_edges, start_order},
    orphans::{
        is_orphan_adopter, reap_adopted_zombies, reap_specific_zombies, scan_adopted_zombies,
        scan_process_group_members, OrphanEvent, OrphanRegistry,
    },
    signals::{
        forwarded_signal, process_group_exists, signal_child_group, signal_process_group,
        RustixSender, Signal, StopAction, StopPhase, StopPolicy,
    },
    socket_activation::{
        bind_listener, configure_child, configure_child_fd3_named, unlink_stale_socket,
    },
    spec::{RestartPolicy, ServiceSpec},
};
use std::{
    collections::{HashSet, VecDeque},
    fs, io,
    os::{
        fd::AsFd,
        unix::{fs::PermissionsExt, net::UnixListener, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

const MAX_RESTARTS: u32 = 100;
/// Exponential backoff cap for the default 100 ms base delay.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Delay before restart attempt `restarts` (0-based): the configured base
/// (`RestartSec=` / `restart_ms=`) doubling per attempt, capped at
/// `max(MAX_BACKOFF, base)` so an explicitly long base delay is honoured
/// rather than silently shortened to 5 s. With the default 100 ms base this
/// is the previous 100 ms, 200 ms, ..., 5 s sequence.
fn restart_backoff(base: Duration, restarts: u32) -> Duration {
    let cap = backoff_cap(base);
    // 2^31 overshoots the cap for any nonzero base; overflow saturates to it.
    base.checked_mul(1_u32 << restarts.min(31))
        .unwrap_or(cap)
        .min(cap)
}

/// Longest backoff delay for a base. An incarnation that stays up at least
/// this long has left the crash loop, so the next failure starts over from
/// the base delay and a fresh retry budget.
fn backoff_cap(base: Duration) -> Duration {
    MAX_BACKOFF.max(base)
}

/// Sleep between `stop_all` polls on attempt `attempt` (0-based):
/// 100us doubling to the previous flat 10 ms poll, clamped to the
/// nearest grace/abandon deadline so escalation fires at (never
/// before, and no longer up to 10 ms after) its deadline. A leader
/// that exits promptly on the stop signal is reaped promptly
/// instead of at the next 10 ms tick; a long grace wait wakes no
/// more often than before once the ramp settles. The interrupt
/// (second termination signal) check runs every iteration, so it
/// is polled at least as often as with the flat sleep. Measured
/// 2026-12-27 on BITSoc, interleaved loop-shape harness, n=51: a
/// child exiting 1 ms after the stop signal was seen at 10.19 ms
/// median (flat) vs 1.87 ms; exiting at 5 ms, 10.18 vs 6.86 ms;
/// a 37 ms grace deadline escalated at 40.52 vs 37.11 ms.
fn stop_poll_delay(attempt: u32, until_deadline: Option<Duration>) -> Duration {
    let delay = Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(10));
    match until_deadline {
        Some(until) => delay.min(until),
        None => delay,
    }
}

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
    StartLimitHit {
        name: String,
    },
    /// A `Type=notify` service did not send READY=1 within its start
    /// timeout (including any `EXTEND_TIMEOUT_USEC` extension) and was killed.
    StartTimeout {
        name: String,
    },
    /// A service was not started because a `Requires=` dependency failed
    /// (spawn failure, start-limit hit, or notify start failure).
    DependencyFailed {
        name: String,
        dependency: String,
    },
    /// A notification datagram was dropped because the kernel-reported
    /// sender was not the service's main process (`None`: no credentials).
    NotifyRejected {
        name: String,
        sender_pid: Option<u32>,
    },
    /// An authenticated `EXTEND_TIMEOUT_USEC=` pushed the start deadline out.
    NotifyExtendTimeout {
        name: String,
    },
    WatchdogExpired {
        name: String,
    },
    NotifyReady {
        name: String,
    },
    /// A `Condition*=` check failed: the start was skipped. This is not a
    /// failure, so `Requires=` dependents still start, and nothing restarts.
    ConditionFailed {
        name: String,
    },
    /// An `Assert*=` check failed: the start failed (dependents that
    /// require it fail) and is not retried automatically.
    AssertFailed {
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
    /// SIGKILL delivered through the service cgroup (`cgroup.kill`, or
    /// the `cgroup.procs` fallback), reaching descendants that left
    /// the process group. Only emitted when this supervisor placed
    /// the service in that cgroup and the kill actually signalled.
    CgroupKilled {
        name: String,
    },
    Stopped {
        name: String,
    },
    /// Adopted orphan descendant reaped (not a tracked direct child).
    OrphanReaped {
        pid: u32,
    },
    /// Running service registered its control-socket fd inbox.
    ControlRegistered {
        name: String,
    },
    /// Descriptor forwarded over the control socket to a registered
    /// running service via SCM_RIGHTS.
    ControlFdPassed {
        name: String,
        fd_name: String,
    },
    /// Activation listener descriptor sent over the control socket to
    /// a requesting running process via SCM_RIGHTS.
    ControlFdRequested {
        name: String,
        fd_name: String,
    },
}

/// Where a service stands for the purpose of releasing its dependents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Not yet started this run; waiting on dependencies.
    Pending,
    /// `Type=notify` spawned, READY=1 not seen yet.
    Starting,
    /// Spawned (simple) or READY (notify): dependents may start.
    Satisfied,
    /// Never became usable: spawn failed, start limit, notify start failed,
    /// or a required dependency failed.
    Failed,
}

enum Expiry {
    Watchdog,
    Start,
}

impl Expiry {
    fn label(&self) -> &'static str {
        match self {
            Self::Watchdog => "watchdog expired",
            Self::Start => "start timeout expired before READY=1",
        }
    }

    fn event(&self, name: String) -> SupervisorEvent {
        match self {
            Self::Watchdog => SupervisorEvent::WatchdogExpired { name },
            Self::Start => SupervisorEvent::StartTimeout { name },
        }
    }
}

struct Service {
    spec: ServiceSpec,
    gate: Gate,
    /// Indices (into the start-ordered service list) this service waits for.
    deps: Vec<usize>,
    /// Subset of `deps` named in `Requires=`: their failure fails this service.
    required: Vec<usize>,
    /// This incarnation is a notify service that has not sent READY=1 yet,
    /// so the start timeout applies.
    awaiting_ready: bool,
    child: Option<Child>,
    listener: Option<UnixListener>,
    notify: Option<NotifyServer>,
    state: NotifyState,
    /// Total automatic restart attempts (reported; never reset).
    restarts: u32,
    /// Consecutive restarts driving the backoff delay and the
    /// `MAX_RESTARTS` budget; reset after a stable run (`backoff_cap`).
    backoff_step: u32,
    /// When this incarnation became usable: spawn for a plain service,
    /// first READY=1 for a notify service (`None` until then).
    up_since: Option<Instant>,
    next_restart: Option<Instant>,
    start_attempts: VecDeque<Instant>,
    /// During tick, a non-running phase means watchdog shutdown is in progress.
    stop_phase: StopPhase,
    /// An operator restart (see `Supervisor::restart_service`) is in
    /// flight: when this incarnation exits, respawn immediately,
    /// bypassing the restart policy and the crash-loop backoff. The
    /// operator asked explicitly; a service that exhausted its
    /// automatic budget must still come back on request.
    restart_requested: bool,
    /// This supervisor successfully placed a spawn of this service in
    /// `oxidation.slice/<name>.service`, so cgroup kill/populated
    /// checks target a cgroup we own. Sticky across restarts: the
    /// path is per-service, and descendants of an earlier incarnation
    /// are still this service's to clean up.
    cgroup_placed: bool,
}

impl Service {
    fn log(&self, journal: &JournalSink, priority: u8, message: &str) {
        let _ = journal.log(priority, "oxidation-init", Some(&self.spec.name), message);
    }

    /// This incarnation never reached READY (timeout or early exit).
    fn fail_start(&mut self) {
        if self.awaiting_ready {
            self.awaiting_ready = false;
            if self.gate == Gate::Starting {
                self.gate = Gate::Failed;
            }
        }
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
        if self.spec.session && launcher.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session=true requires an exec launcher",
            ));
        }
        if self.spec.selinux_context.is_some() && launcher.is_none() {
            // Never run a confined service unconfined because the
            // launcher is missing; fail the spawn loudly.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "selinux_context requires an exec launcher",
            ));
        }
        // Read before any side effect so a bad EnvironmentFile= fails cleanly.
        let environment = self.spec.exec_environment()?;
        let activation = self.spec.socket.is_some();
        let mut command = if let Some(launcher) = launcher
            .filter(|_| activation || self.spec.session || self.spec.selinux_context.is_some())
        {
            let mut command = Command::new(launcher);
            if let Some(context) = &self.spec.selinux_context {
                command.arg("--selinux-launch").arg(context);
                if activation {
                    command.arg("--activation");
                }
                if self.spec.session {
                    command.arg("--setsid");
                }
            } else if activation {
                command.arg("--activation-launch");
                if self.spec.session {
                    command.arg("--setsid");
                }
            } else {
                command.arg("--session-launch");
            }
            command.arg("--").arg(program);
            command
        } else {
            Command::new(program)
        };
        command.args(arguments);
        if self.spec.clear_environment {
            // Nothing inherited: Pure PID 1's environment carries
            // kernel-cmdline-fed variables, and a service knob
            // (OXIDATION_WEB_ALLOW_LAN, OX_AGENT_ADDR, ...) must
            // come from the configured environment or an env_file,
            // never from whoever controlled the cmdline.
            command.env_clear();
        }
        // Unit environment first so the protocol variables set below win
        // (reserved names are refused at parse and read time anyway).
        command.envs(environment);
        if let Some((directory, optional)) = &self.spec.working_directory {
            // `-` prefix: a missing directory keeps the inherited one.
            if !optional || directory.is_dir() {
                command.current_dir(directory);
            }
        }
        // std applies these before exec (setgroups(0) when dropping from
        // root); if the supervisor may not switch, the spawn fails rather
        // than running with the supervisor's credentials.
        if let Some(gid) = self.spec.group {
            command.gid(gid);
        }
        if let Some(uid) = self.spec.user {
            command.uid(uid);
        }
        if let Some(path) = &self.spec.socket {
            if self.listener.is_none() {
                self.listener = Some(bind_listener(path)?);
            }
            if let Some(listener) = &self.listener {
                if launcher.is_some() {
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

        // setsid creates the service's process group and requires that
        // the launcher is not already a group leader.
        if !self.spec.session {
            command.process_group(0);
        }
        let notify = if let Some(directory) = runtime_dir {
            fs::create_dir_all(directory)?;
            let path = directory.join(format!("{}.notify.sock", self.spec.name));
            let server = NotifyServer::bind(&path)?;
            server.set_nonblocking(true)?;
            if self.spec.user.is_some() || self.spec.group.is_some() {
                // Sending needs write permission on the socket inode; the
                // sender-PID check in poll_notify still authenticates.
                std::os::unix::fs::chown(&path, self.spec.user, self.spec.group)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
            }
            command.env("NOTIFY_SOCKET", path);
            Some(server)
        } else {
            command.env_remove("NOTIFY_SOCKET");
            None
        };
        match self.spec.watchdog {
            Some(timeout) => command.env("WATCHDOG_USEC", timeout.as_micros().to_string()),
            None => command.env_remove("WATCHDOG_USEC"),
        };
        // WATCHDOG_PID stays unset: the child PID is unknown before spawn and
        // an inherited value would name the wrong process (sd_watchdog_enabled
        // treats an absent WATCHDOG_PID as applying to the caller).
        command.env_remove("WATCHDOG_PID");
        let child = command.spawn()?;
        let pid = child.id();
        self.awaiting_ready = self.spec.notify && notify.is_some();
        self.up_since = (!self.awaiting_ready).then_some(now);
        self.child = Some(child);
        self.notify = notify;
        self.state = NotifyState::spawned(now);
        self.stop_phase = StopPhase::Running;
        Ok(pid)
    }

    fn schedule_restart(&mut self, now: Instant) {
        let base = self.spec.restart_delay;
        if self
            .up_since
            .take()
            .is_some_and(|since| now.saturating_duration_since(since) >= backoff_cap(base))
        {
            self.backoff_step = 0;
        }
        if self.spec.restart != RestartPolicy::No && self.backoff_step < MAX_RESTARTS {
            self.next_restart = now.checked_add(restart_backoff(base, self.backoff_step));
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
        let child_pid = self.child.as_ref().map(Child::id);
        // Bound work per tick so a prolific sender cannot starve child reaping.
        for _ in 0..32 {
            let datagram = match server.recv() {
                Ok(None) => break,
                Ok(Some(datagram)) => datagram,
                Err(error) => {
                    self.log(journal, 4, &format!("notify receive failed: {error}"));
                    break;
                }
            };
            // NotifyAccess=main: only the service's own process may drive its
            // readiness, watchdog and timeouts. The socket lives in a shared
            // runtime directory, so the path alone proves nothing.
            if datagram.sender_pid.is_none() || datagram.sender_pid != child_pid {
                self.log(
                    journal,
                    4,
                    &format!(
                        "rejected notify datagram from pid {:?} (main pid {:?})",
                        datagram.sender_pid, child_pid
                    ),
                );
                events.push(SupervisorEvent::NotifyRejected {
                    name: self.spec.name.clone(),
                    sender_pid: datagram.sender_pid,
                });
                continue;
            }
            for notification in datagram.events {
                match notification {
                    NotifyEvent::Ready => {
                        self.awaiting_ready = false;
                        self.up_since.get_or_insert(now);
                        if self.gate == Gate::Starting {
                            self.gate = Gate::Satisfied;
                        }
                        events.push(SupervisorEvent::NotifyReady {
                            name: self.spec.name.clone(),
                        });
                    }
                    NotifyEvent::Watchdog => events.push(SupervisorEvent::NotifyWatchdog {
                        name: self.spec.name.clone(),
                    }),
                    NotifyEvent::ExtendTimeout(_) if self.awaiting_ready => {
                        events.push(SupervisorEvent::NotifyExtendTimeout {
                            name: self.spec.name.clone(),
                        })
                    }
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
    control: Option<ControlServer>,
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
            if spec.start_limit_burst == 0 {
                return Err(format!(
                    "service {:?} has zero start_limit_burst",
                    spec.name
                ));
            }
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

        // Type=notify readiness is only learnable through the notify socket;
        // without it dependents would wait out the start timeout every time.
        if runtime_dir.is_none() {
            if let Some(spec) = specs.iter().find(|spec| spec.notify) {
                return Err(format!(
                    "service {:?} is Type=notify and needs a runtime directory for its notify socket",
                    spec.name
                ));
            }
        }

        let edges = dependency_edges(&specs)?;
        let mut position = vec![0; specs.len()];
        for (new, &original) in order.iter().enumerate() {
            position[original] = new;
        }
        let by_name: std::collections::HashMap<_, _> = specs
            .iter()
            .enumerate()
            .map(|(index, spec)| (spec.name.clone(), index))
            .collect();
        let mut staged: Vec<_> = specs.into_iter().map(Some).collect();
        let services = order
            .into_iter()
            .map(|index| {
                let spec = staged[index].take().unwrap();
                Service {
                    deps: edges[index].iter().map(|&dep| position[dep]).collect(),
                    required: spec
                        .requires
                        .iter()
                        .filter_map(|name| by_name.get(name))
                        .map(|&dep| position[dep])
                        .collect(),
                    spec,
                    gate: Gate::Pending,
                    awaiting_ready: false,
                    child: None,
                    listener: None,
                    notify: None,
                    state: NotifyState::default(),
                    restarts: 0,
                    backoff_step: 0,
                    up_since: None,
                    next_restart: None,
                    start_attempts: VecDeque::new(),
                    stop_phase: StopPhase::Running,
                    restart_requested: false,
                    cgroup_placed: false,
                }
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
            // No environment override for the exec launcher: it is
            // exec'd (as root, in the Pure/container profiles) for
            // every session/activation service, so an inherited-env
            // path would be an exec redirect. Callers set it
            // explicitly via `set_launcher(current_exe)`; without
            // one, session/SELinux services fail loudly at spawn.
            launcher: None,
            control: None,
            orphans: OrphanRegistry::new(),
            ticks: 0,
        })
    }

    pub fn spawn_all(&mut self) -> Vec<SupervisorEvent> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        for service in &mut self.services {
            service.restarts = 0;
            service.gate = Gate::Pending;
        }
        self.resolve_pending(Instant::now())
    }

    /// Start every pending service whose dependencies have settled, in
    /// start order. A dependency settles when it was spawned (simple),
    /// reached READY=1 (notify), or failed. A failed `Requires=` dependency
    /// fails the dependent without starting it; failed `After=`/`Wants=`
    /// dependencies only stop gating it. Dependencies precede dependents in
    /// `services`, so one pass releases whole chains.
    fn resolve_pending(&mut self, now: Instant) -> Vec<SupervisorEvent> {
        let mut events = Vec::new();
        for index in 0..self.services.len() {
            let service = &self.services[index];
            if service.gate != Gate::Pending || service.child.is_some() {
                continue;
            }
            let unsettled =
                |&dep: &usize| matches!(self.services[dep].gate, Gate::Pending | Gate::Starting);
            if service.deps.iter().any(unsettled) {
                continue;
            }
            let failed_dependency = service
                .required
                .iter()
                .find(|&&dep| self.services[dep].gate == Gate::Failed)
                .map(|&dep| self.services[dep].spec.name.clone());
            let service = &mut self.services[index];
            if let Some(dependency) = failed_dependency {
                service.gate = Gate::Failed;
                service.log(
                    &self.journal,
                    3,
                    &format!("not started: required service {dependency} failed"),
                );
                events.push(SupervisorEvent::DependencyFailed {
                    name: service.spec.name.clone(),
                    dependency,
                });
                continue;
            }
            let event = spawn(
                service,
                &self.cgroup,
                &self.journal,
                self.runtime_dir.as_deref(),
                self.launcher.as_deref(),
                now,
            );
            // A skipped start (unmet condition) settles without failing.
            let skipped = matches!(event, Some(SupervisorEvent::ConditionFailed { .. }));
            events.extend(event);
            service.gate = match (service.child.is_some(), service.awaiting_ready) {
                (false, _) if skipped => Gate::Satisfied,
                (false, _) => Gate::Failed,
                (true, true) => Gate::Starting,
                (true, false) => Gate::Satisfied,
            };
        }
        events
    }

    pub fn tick(&mut self, now: Instant) -> Vec<SupervisorEvent> {
        // Control requests are served even before spawn_all / after
        // stop_all so STATUS works across the supervisor lifecycle;
        // fd commands still require a running service (see poll_control).
        let mut events = self.poll_control();
        if !self.started {
            return events;
        }
        let mut exited: Vec<String> = Vec::new();
        for service in &mut self.services {
            service.poll_notify(&self.journal, now, &mut events);
            if let Some(child) = &mut service.child {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let pid = child.id();
                        let watchdog_stopping = service.stop_phase != StopPhase::Running;
                        service.child = None;
                        service.notify = None;
                        service.fail_start();
                        exited.push(service.spec.name.clone());
                        service.log(&self.journal, 6, &format!("exited: {status}"));
                        events.push(SupervisorEvent::Exited {
                            name: service.spec.name.clone(),
                            status,
                        });
                        // Descendants can outlive the leader on any exit (a
                        // watchdog signal may also have stopped only the
                        // leader); kill them before the identity is dropped
                        // so a restart never runs beside the old workers.
                        if service.stop_phase != StopPhase::Escalated {
                            if watchdog_stopping
                                || (service.cgroup_placed
                                    && self.cgroup.populated_in(
                                        service.spec.cgroup_parent.as_deref(),
                                        &service.spec.name,
                                    ) == Some(true))
                            {
                                events.extend(kill_service_cgroup(
                                    &service.spec.name,
                                    service.spec.cgroup_parent.as_deref(),
                                    service.cgroup_placed,
                                    &self.cgroup,
                                    &self.journal,
                                ));
                            }
                            if process_group_exists(pid) {
                                if let Err(error) = signal_process_group(pid, Signal::Kill) {
                                    service.log(
                                        &self.journal,
                                        4,
                                        &format!("leftover group cleanup failed: {error}"),
                                    );
                                }
                            }
                        }
                        if service.restart_requested {
                            service.restart_requested = false;
                            service.backoff_step = 0;
                            service.up_since = None;
                            service.next_restart = Some(now);
                        } else if watchdog_stopping {
                            if !service.spec.restart_prevent_exit_status.matches(status) {
                                service.schedule_restart(now);
                            }
                        } else if service.next_restart.is_some() {
                            // A timeout kill scheduled the restart before the
                            // exit status was known; prevention still applies.
                            if service.spec.restart_prevent_exit_status.matches(status) {
                                service.next_restart = None;
                            }
                        } else if service.spec.restarts_after(status) {
                            service.schedule_restart(now);
                        }
                    }
                    Ok(None) => {
                        let (_, stop_action) = service.stop_phase.tick(now, true);
                        let escalating = stop_action == StopAction::SendKill;
                        let expiry = if escalating {
                            Some(Expiry::Watchdog)
                        } else if service.stop_phase != StopPhase::Running {
                            None
                        } else if service
                            .spec
                            .watchdog
                            .is_some_and(|timeout| service.state.watchdog_expired(now, timeout))
                        {
                            Some(Expiry::Watchdog)
                        } else if service.awaiting_ready
                            && !service.spec.start_timeout.is_zero()
                            && service.state.start_expired(now, service.spec.start_timeout)
                        {
                            Some(Expiry::Start)
                        } else {
                            None
                        };
                        if let Some(expiry) = expiry {
                            if !escalating
                                && matches!(expiry, Expiry::Watchdog)
                                && service.spec.watchdog_signal != Signal::Kill
                            {
                                let signal = service.spec.watchdog_signal;
                                let result = signal_child_group(child, &self.sender, signal);
                                let grace =
                                    service.spec.stop_timeout.unwrap_or(self.stop_policy.grace);
                                service.stop_phase = StopPhase::GracePeriod {
                                    deadline: result
                                        .as_ref()
                                        .ok()
                                        .and_then(|_| now.checked_add(grace))
                                        .unwrap_or(now),
                                };
                                service.notify = None;
                                service.fail_start();
                                let detail = match result {
                                    Ok(()) => format!("watchdog expired; sent {}", signal.name()),
                                    Err(error) => {
                                        format!("watchdog signal failed, escalating: {error}")
                                    }
                                };
                                service.log(&self.journal, 4, &detail);
                                events.push(expiry.event(service.spec.name.clone()));
                                if service.stop_phase.tick(now, true).1 != StopAction::SendKill {
                                    continue;
                                }
                            }
                            let escalating = service.stop_phase != StopPhase::Running;
                            // Cgroup kill first: it reaches
                            // descendants that escaped the group and
                            // would otherwise survive into the
                            // restart. Group kill remains the
                            // fallback when placement never happened.
                            let cgroup_killed = kill_service_cgroup(
                                &service.spec.name,
                                service.spec.cgroup_parent.as_deref(),
                                service.cgroup_placed,
                                &self.cgroup,
                                &self.journal,
                            );
                            let cgroup_killed = match cgroup_killed {
                                Some(event) => {
                                    events.push(event);
                                    true
                                }
                                None => false,
                            };
                            let child = service.child.as_mut().expect("child is still tracked");
                            let killed = signal_child_group(child, &self.sender, Signal::Kill);
                            // A group-kill error after a cgroup kill is most
                            // likely ESRCH racing the reap: the cgroup kill
                            // already SIGKILLed the leader.
                            if escalating {
                                if killed.is_ok() {
                                    service.stop_phase = StopPhase::Escalated;
                                    service.log(&self.journal, 4, "watchdog escalated to SIGKILL");
                                } else if let Err(error) = killed {
                                    service.log(
                                        &self.journal,
                                        4,
                                        &format!("watchdog escalation failed: {error}"),
                                    );
                                }
                            } else if killed.is_ok() || cgroup_killed {
                                service.notify = None;
                                service.state = NotifyState::default();
                                if matches!(expiry, Expiry::Start) {
                                    service.fail_start();
                                }
                                service.schedule_restart(now);
                                let detail = match killed {
                                    Ok(()) => expiry.label().to_owned(),
                                    Err(error) => format!(
                                        "{}; group kill after cgroup kill: {error}",
                                        expiry.label()
                                    ),
                                };
                                service.log(&self.journal, 4, &detail);
                                events.push(expiry.event(service.spec.name.clone()));
                            } else if let Err(error) = killed {
                                service.log(
                                    &self.journal,
                                    4,
                                    &format!("{} kill failed: {error}", expiry.label()),
                                );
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
                events.extend(spawn(
                    service,
                    &self.cgroup,
                    &self.journal,
                    self.runtime_dir.as_deref(),
                    self.launcher.as_deref(),
                    now,
                ));
            }
        }
        events.extend(self.resolve_pending(now));
        // A dead service's fd inbox must not receive descriptors meant
        // for its next incarnation; it re-registers after restart.
        if let Some(control) = &mut self.control {
            for name in &exited {
                control.unregister(name);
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
        if !is_orphan_adopter() {
            // Not PID 1 and not a child subreaper: orphans are adopted
            // elsewhere, and scanning would only risk reaping direct
            // children owned by other `Child` handles.
            return Vec::new();
        }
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

    /// Set the exec launcher (the oxidation-init binary itself) for
    /// session isolation and fd>=3 socket activation. Without one,
    /// activation uses stdin (fd 0) and session isolation fails to spawn.
    pub fn set_launcher(&mut self, launcher: PathBuf) {
        self.launcher = Some(launcher);
    }

    /// Override the graceful-stop policy (default SIGTERM, 10 s, SIGKILL).
    pub fn set_stop_policy(&mut self, policy: StopPolicy) {
        self.stop_policy = policy;
    }

    /// Graceful stop with no received signal: every service gets its
    /// `KillSignal=` or the supervisor policy signal (SIGTERM default).
    pub fn stop_all(&mut self) -> Vec<SupervisorEvent> {
        self.stop_all_received(None, &mut || false)
    }

    /// Graceful stop, reverse order, in parallel.
    ///
    /// The stop signal is sent to every running service first (reverse
    /// start order), then all grace periods run concurrently and each
    /// service escalates to SIGKILL (process group, plus `cgroup.kill`
    /// when placement succeeded) at its own deadline. The previous
    /// sequential stop waited out each grace period before signalling
    /// the next service, so N stubborn services took N grace periods
    /// and a container runtime's stop timeout (10 s by default) would
    /// SIGKILL the supervisor mid-shutdown. Parallel stop bounds the
    /// whole shutdown by the longest single grace period.
    ///
    /// `received` is the termination signal delivered to the supervisor
    /// itself: services without an explicit `KillSignal=` are stopped
    /// with that signal, so `docker stop --signal=SIGINT` (or Ctrl-C)
    /// reaches applications as SIGINT, not a rewritten SIGTERM. An
    /// explicit `KillSignal=` always wins, as in systemd. The
    /// shutdown-only signals (SIGPWR, SIGRTMIN+3/+4/+5, the systemd
    /// container stop signals) are never forwarded: services get the
    /// policy SIGTERM (or their KillSignal=) with full grace.
    ///
    /// `interrupt` is polled during the grace wait; returning true (a
    /// second termination signal) escalates every service still in its
    /// grace period to SIGKILL immediately instead of waiting it out.
    ///
    /// After leaders are reaped, descendants left in the process group
    /// or service cgroup are SIGKILLed, and adopted orphans are reaped
    /// before returning so shutdown leaves no zombies behind.
    /// Systemd remains PID 1 in the shipped image; this is the
    /// container/supervisor profile behaviour.
    pub fn stop_all_received(
        &mut self,
        received: Option<Signal>,
        interrupt: &mut dyn FnMut() -> bool,
    ) -> Vec<SupervisorEvent> {
        self.started = false;
        if let Some(control) = &mut self.control {
            let names: Vec<String> = self
                .services
                .iter()
                .map(|service| service.spec.name.clone())
                .collect();
            for name in &names {
                control.unregister(name);
            }
        }
        let policy = self.stop_policy;
        // Only forwardable termination signals (SIGTERM/SIGINT/SIGQUIT)
        // are passed to services. The shutdown-only requests (SIGPWR,
        // SIGRTMIN+3/+4/+5) mean "stop now" for the supervisor, not a
        // signal services should receive: they map to the policy
        // signal (SIGTERM default) or the unit KillSignal=, with the
        // full grace period. Sending a realtime signal would also
        // fail in the sender and escalate straight to SIGKILL.
        let received = received.filter(|signal| forwarded_signal(*signal).is_some());
        let mut events = Vec::new();

        struct Pending {
            index: usize,
            pid: u32,
            escalated: bool,
            cgroup_killed: bool,
            escalated_at: Option<Instant>,
            done: bool,
        }
        let mut pending: Vec<Pending> = Vec::new();

        // Phase 1: signal everyone, reverse order, before waiting on
        // anyone. A failed send escalates that service immediately
        // rather than waiting out its grace period.
        for index in (0..self.services.len()).rev() {
            let service = &mut self.services[index];
            service.next_restart = None;
            let Some(child) = &mut service.child else {
                continue;
            };
            let pid = child.id();
            let mut entry = Pending {
                index,
                pid,
                escalated: false,
                cgroup_killed: false,
                escalated_at: None,
                done: false,
            };
            let alive = matches!(child.try_wait(), Ok(None) | Err(_));
            if !alive {
                entry.done = true;
                pending.push(entry);
                continue;
            }
            let stop_policy = StopPolicy {
                signal: service
                    .spec
                    .stop_signal
                    .or(received)
                    .unwrap_or(policy.signal),
                grace: service.spec.stop_timeout.unwrap_or(policy.grace),
            };
            let (phase, action) = service.stop_phase.begin(stop_policy, Instant::now());
            service.stop_phase = phase;
            match action {
                StopAction::SendSignal(signal) => {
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
                            entry.escalated = true;
                            entry.escalated_at = Some(Instant::now());
                            events.push(SupervisorEvent::StopEscalated {
                                name: service.spec.name.clone(),
                            });
                            if let Some(event) = kill_service_cgroup(
                                &service.spec.name,
                                service.spec.cgroup_parent.as_deref(),
                                service.cgroup_placed,
                                &self.cgroup,
                                &self.journal,
                            ) {
                                entry.cgroup_killed = true;
                                events.push(event);
                            }
                            let _ = child.kill();
                        }
                    }
                }
                StopAction::SendKill => {
                    // KillSignal=SIGKILL: no grace period.
                    entry.escalated = true;
                    entry.escalated_at = Some(Instant::now());
                    events.push(SupervisorEvent::StopEscalated {
                        name: service.spec.name.clone(),
                    });
                    if let Some(event) = kill_service_cgroup(
                        &service.spec.name,
                        service.spec.cgroup_parent.as_deref(),
                        service.cgroup_placed,
                        &self.cgroup,
                        &self.journal,
                    ) {
                        entry.cgroup_killed = true;
                        events.push(event);
                    }
                    if let Err(error) = signal_child_group(child, &self.sender, Signal::Kill) {
                        let _ = self.journal.log(
                            4,
                            "oxidation-init",
                            Some(&service.spec.name),
                            &format!("child kill failed: {error}"),
                        );
                        let _ = child.kill();
                    }
                }
                StopAction::None => {}
            }
            pending.push(entry);
        }

        // Phase 2: wait concurrently. Each service escalates at its own
        // deadline, or immediately when a second termination signal
        // interrupts the shutdown. A leader still alive 5 s after
        // SIGKILL (uninterruptible sleep) is reported and abandoned
        // rather than hanging shutdown forever.
        let mut interrupted = false;
        let mut poll_attempt = 0u32;
        while pending.iter().any(|entry| !entry.done) {
            if !interrupted && interrupt() {
                interrupted = true;
                // SIGKILL lands below; deaths are expected promptly,
                // so restart the poll ramp instead of sitting out a
                // settled 10 ms interval.
                poll_attempt = 0;
                let _ = self.journal.log(
                    4,
                    "oxidation-init",
                    None,
                    "second termination signal during shutdown; escalating to SIGKILL now",
                );
            }
            let mut escalated_this_round = false;
            for entry in &mut pending {
                if entry.done {
                    continue;
                }
                let service = &mut self.services[entry.index];
                let Some(child) = &mut service.child else {
                    entry.done = true;
                    continue;
                };
                match child.try_wait() {
                    Ok(Some(_)) => entry.done = true,
                    Ok(None) => {
                        let (phase, action) = if interrupted {
                            service.stop_phase.escalate_now()
                        } else {
                            service.stop_phase.tick(Instant::now(), true)
                        };
                        service.stop_phase = phase;
                        if action == StopAction::SendKill {
                            escalated_this_round = true;
                            entry.escalated = true;
                            entry.escalated_at = Some(Instant::now());
                            events.push(SupervisorEvent::StopEscalated {
                                name: service.spec.name.clone(),
                            });
                            if let Some(event) = kill_service_cgroup(
                                &service.spec.name,
                                service.spec.cgroup_parent.as_deref(),
                                service.cgroup_placed,
                                &self.cgroup,
                                &self.journal,
                            ) {
                                entry.cgroup_killed = true;
                                events.push(event);
                            }
                            if let Err(error) =
                                signal_child_group(child, &self.sender, Signal::Kill)
                            {
                                let _ = self.journal.log(
                                    4,
                                    "oxidation-init",
                                    Some(&service.spec.name),
                                    &format!("child kill failed: {error}"),
                                );
                                let _ = child.kill();
                            }
                        } else if entry
                            .escalated_at
                            .is_some_and(|at| at.elapsed() >= Duration::from_secs(5))
                        {
                            let _ = self.journal.log(
                                3,
                                "oxidation-init",
                                Some(&service.spec.name),
                                "leader still alive 5s after SIGKILL; abandoning wait",
                            );
                            entry.done = true;
                        }
                    }
                    Err(error) => {
                        service.log(&self.journal, 4, &format!("child stop failed: {error}"));
                        entry.done = true;
                    }
                }
            }
            if pending.iter().any(|entry| !entry.done) {
                if escalated_this_round {
                    poll_attempt = 0;
                }
                // Wake at the nearest grace deadline (or the 5 s
                // post-SIGKILL abandon point) rather than up to a
                // full poll interval after it.
                let now = Instant::now();
                let until_deadline = pending
                    .iter()
                    .filter(|entry| !entry.done)
                    .filter_map(|entry| match self.services[entry.index].stop_phase {
                        StopPhase::GracePeriod { deadline } => Some(deadline),
                        _ => entry.escalated_at.map(|at| at + Duration::from_secs(5)),
                    })
                    .min()
                    .map(|deadline| deadline.saturating_duration_since(now));
                thread::sleep(stop_poll_delay(poll_attempt, until_deadline));
                poll_attempt = poll_attempt.saturating_add(1);
            }
        }

        // Phase 3: leftover descendants. The leader is reaped; group
        // members that ignored the stop signal and cgroup members that
        // escaped the group (setsid) are SIGKILLed both ways, cgroup
        // first (authoritative), group by the leader's PID.
        let mut leftover_pids: HashSet<u32> = HashSet::new();
        for entry in &pending {
            let service = &mut self.services[entry.index];
            let group_remains = process_group_exists(entry.pid);
            let cgroup_remains = service.cgroup_placed
                && self
                    .cgroup
                    .populated_in(service.spec.cgroup_parent.as_deref(), &service.spec.name)
                    == Some(true);
            if group_remains || cgroup_remains {
                // Name the leftovers before killing them so phase 4
                // reaps exactly these PIDs, never a general scan.
                if group_remains {
                    leftover_pids.extend(scan_process_group_members(Path::new("/proc"), entry.pid));
                }
                if cgroup_remains {
                    leftover_pids.extend(
                        self.cgroup
                            .procs_in(service.spec.cgroup_parent.as_deref(), &service.spec.name),
                    );
                }
                leftover_pids.remove(&entry.pid);
                leftover_pids.remove(&std::process::id());
                if !entry.escalated {
                    events.push(SupervisorEvent::StopEscalated {
                        name: service.spec.name.clone(),
                    });
                }
                if !entry.cgroup_killed {
                    if let Some(event) = kill_service_cgroup(
                        &service.spec.name,
                        service.spec.cgroup_parent.as_deref(),
                        service.cgroup_placed,
                        &self.cgroup,
                        &self.journal,
                    ) {
                        events.push(event);
                    }
                }
                if group_remains {
                    if let Err(error) = signal_process_group(entry.pid, Signal::Kill) {
                        service.log(
                            &self.journal,
                            4,
                            &format!("process-group cleanup kill failed: {error}"),
                        );
                    }
                }
            }
            service.stop_phase = StopPhase::Stopped;
            service.child = None;
            events.push(SupervisorEvent::Stopped {
                name: service.spec.name.clone(),
            });
        }
        // Services with no leader left but a populated owned cgroup
        // (e.g. an earlier exit-time kill failed) still get cleaned up,
        // and every service releases its sockets.
        let pending_indices: HashSet<usize> = pending.iter().map(|entry| entry.index).collect();
        for index in 0..self.services.len() {
            let service = &mut self.services[index];
            if service.child.is_none()
                && !pending_indices.contains(&index)
                && service.cgroup_placed
                && self
                    .cgroup
                    .populated_in(service.spec.cgroup_parent.as_deref(), &service.spec.name)
                    == Some(true)
            {
                leftover_pids.extend(
                    self.cgroup
                        .procs_in(service.spec.cgroup_parent.as_deref(), &service.spec.name),
                );
                leftover_pids.remove(&std::process::id());
                events.extend(kill_service_cgroup(
                    &service.spec.name,
                    service.spec.cgroup_parent.as_deref(),
                    service.cgroup_placed,
                    &self.cgroup,
                    &self.journal,
                ));
            }
            service.release_sockets();
        }

        // Phase 4: reap the leftover descendants SIGKILLed above so
        // shutdown leaves no zombies. They need a moment to die and be
        // reparented here (PID 1 / child subreaper), so poll briefly.
        // Targeted at the named PIDs only: a general adopted-zombie
        // scan here could reap unrelated direct children of the
        // embedding process and steal their exit status (this bit in
        // CI, where parallel tests share one process). Orphans from
        // earlier in the run are reaped by tick/SIGCHLD as before.
        if !leftover_pids.is_empty() && is_orphan_adopter() {
            let deadline = Instant::now() + Duration::from_millis(500);
            let mut poll_attempt = 0u32;
            loop {
                let reaped =
                    reap_specific_zombies(Path::new("/proc"), std::process::id(), &leftover_pids)
                        .unwrap_or_default();
                for orphan in &reaped {
                    leftover_pids.remove(&orphan.pid);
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
                if leftover_pids.is_empty() || Instant::now() >= deadline {
                    break;
                }
                // SIGKILLed leftovers usually die and reparent
                // within a few ms; ramp from 100us to the old flat
                // 10 ms, clamped so the 500 ms window ends on time.
                thread::sleep(stop_poll_delay(
                    poll_attempt,
                    Some(deadline.saturating_duration_since(Instant::now())),
                ));
                poll_attempt = poll_attempt.saturating_add(1);
            }
        }
        events
    }

    /// Bind the supervisor control socket (see `control` for the
    /// protocol). Opt-in: the CLI enables it from
    /// `OX_INIT_CONTROL_SOCKET`. The parent directory is created
    /// mode 0700 when missing (every created ancestor); existing
    /// directories are left as-is, so
    /// operators should point this at a supervisor-owned directory.
    /// Refuses a path already used by an activation or notify socket.
    pub fn enable_control_socket(&mut self, path: &Path) -> io::Result<()> {
        if self.control.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "control socket already enabled",
            ));
        }
        for service in &self.services {
            if service.spec.socket.as_deref() == Some(path) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("control socket shares activation path {}", path.display()),
                ));
            }
            if let Some(directory) = &self.runtime_dir {
                if directory.join(format!("{}.notify.sock", service.spec.name)) == path {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("control socket shares notify path {}", path.display()),
                    ));
                }
            }
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            // Create every missing ancestor mode 0700, not just the
            // leaf, so a fresh nested runtime path is private all the
            // way down. Existing directories are left untouched.
            let mut missing: Vec<&Path> = Vec::new();
            let mut cursor = Some(parent);
            while let Some(directory) = cursor {
                if directory.exists() {
                    break;
                }
                missing.push(directory);
                cursor = directory
                    .parent()
                    .filter(|next| !next.as_os_str().is_empty());
            }
            for directory in missing.into_iter().rev() {
                fs::create_dir(directory)?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
            }
        }
        self.control = Some(ControlServer::bind(path)?);
        let _ = self.journal.log(
            6,
            "oxidation-init",
            None,
            &format!("control socket listening at {}", path.display()),
        );
        Ok(())
    }

    pub fn control_socket_path(&self) -> Option<&Path> {
        self.control.as_ref().map(ControlServer::path)
    }

    /// Whether the named service currently has a registered fd inbox.
    pub fn control_registered(&self, name: &str) -> bool {
        self.control
            .as_ref()
            .is_some_and(|control| control.is_registered(name))
    }

    fn running_pid(&self, name: &str) -> Option<u32> {
        self.services
            .iter()
            .find(|service| service.spec.name == name)?
            .child
            .as_ref()
            .map(Child::id)
    }

    /// Serve pending control-socket requests. Called from `tick`;
    /// bounded by the transport (accepts and one recvmsg per pending
    /// connection per poll), so a slow client cannot stall reaping.
    fn poll_control(&mut self) -> Vec<SupervisorEvent> {
        let Some(control) = &mut self.control else {
            return Vec::new();
        };
        let requests = control.poll();
        let mut events = Vec::new();
        for mut request in requests {
            match request.command.clone() {
                ControlCommand::Ping => {
                    let _ = request.reply_ok("pong");
                }
                ControlCommand::Status => {
                    let mut status = format!("services={}", self.services.len());
                    for service in &self.services {
                        let state = match &service.child {
                            Some(child) if service.awaiting_ready => {
                                format!("running pid={} starting", child.id())
                            }
                            Some(child) => format!("running pid={}", child.id()),
                            None if service.gate == Gate::Pending => "pending".to_owned(),
                            None => "stopped".to_owned(),
                        };
                        status.push_str(&format!(
                            "; {} {} restarts={} fd_inbox={}",
                            service.spec.name,
                            state,
                            service.restarts,
                            self.control_registered(&service.spec.name)
                        ));
                    }
                    let _ = request.reply_ok(&status);
                }
                ControlCommand::Register { service } => {
                    // Only the service process itself may claim its
                    // inbox: peer credentials must name the tracked
                    // child PID (the activation launcher exec preserves
                    // PID, so this also holds for socket services).
                    if self.running_pid(&service) != Some(request.peer_pid) {
                        let _ =
                            request.reply_err("REGISTER peer pid does not match a running service");
                        continue;
                    }
                    match request.reply_ok(&format!("registered {service}")) {
                        Ok(()) => {
                            if let Some(control) = &mut self.control {
                                control.register(&service, request.stream);
                            }
                            let _ = self.journal.log(
                                6,
                                "oxidation-init",
                                Some(&service),
                                "control fd inbox registered",
                            );
                            events.push(SupervisorEvent::ControlRegistered { name: service });
                        }
                        Err(error) => {
                            let _ = self.journal.log(
                                4,
                                "oxidation-init",
                                Some(&service),
                                &format!("control register reply failed: {error}"),
                            );
                        }
                    }
                }
                ControlCommand::RequestFd { service } => {
                    let found = self
                        .services
                        .iter()
                        .find(|candidate| candidate.spec.name == service);
                    let Some(found) = found else {
                        let _ = request.reply_err("unknown service");
                        continue;
                    };
                    if found.child.is_none() {
                        let _ = request.reply_err("service is not running");
                        continue;
                    }
                    let Some(listener) = &found.listener else {
                        let _ = request.reply_err("service has no activation listener");
                        continue;
                    };
                    let fd_name = found
                        .spec
                        .socket_name
                        .clone()
                        .unwrap_or_else(|| service.clone());
                    // The requester gets a duplicate of the supervisor's
                    // listener description and can accept on it while
                    // the service keeps running; the supervisor keeps
                    // its own copy for restarts.
                    match request.reply_ok_with_fd(
                        &format!("fd {fd_name} service {service}"),
                        listener.as_fd(),
                    ) {
                        Ok(()) => {
                            let _ = self.journal.log(
                                6,
                                "oxidation-init",
                                Some(&service),
                                &format!(
                                    "control sent activation fd {fd_name} to pid={}",
                                    request.peer_pid
                                ),
                            );
                            events.push(SupervisorEvent::ControlFdRequested {
                                name: service,
                                fd_name,
                            });
                        }
                        Err(error) => {
                            let _ = self.journal.log(
                                4,
                                "oxidation-init",
                                Some(&service),
                                &format!("control REQUESTFD reply failed: {error}"),
                            );
                        }
                    }
                }
                ControlCommand::PassFd { service, fd_name } => {
                    if self.running_pid(&service).is_none() {
                        let _ = request.reply_err("service is not running");
                        continue;
                    }
                    let Some(fd) = request.fds.pop() else {
                        let _ = request.reply_err("PASSFD carried no descriptor");
                        continue;
                    };
                    let forwarded = self
                        .control
                        .as_mut()
                        .expect("control socket polled this request")
                        .forward_fd(&service, &fd_name, fd.as_fd());
                    match forwarded {
                        Ok(()) => {
                            let _ = request.reply_ok(&format!("passed {fd_name} to {service}"));
                            let _ = self.journal.log(
                                6,
                                "oxidation-init",
                                Some(&service),
                                &format!(
                                    "control passed fd {fd_name} from pid={}",
                                    request.peer_pid
                                ),
                            );
                            events.push(SupervisorEvent::ControlFdPassed {
                                name: service,
                                fd_name,
                            });
                        }
                        Err(error) => {
                            let _ = request.reply_err(&error.to_string());
                        }
                    }
                }
            }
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

    /// Operator-requested restart of one service, by name. Returns
    /// false when no such service is configured. A running service
    /// gets its stop signal (unit `stop_signal=` or the supervisor
    /// policy signal) and the usual grace-then-SIGKILL escalation
    /// from `tick`; on exit it respawns immediately, bypassing the
    /// restart policy and crash-loop backoff (an explicit request
    /// also resets the backoff budget). A service that is not
    /// running is scheduled to respawn on the next tick. This is
    /// deliberately not a general start/stop verb: the only caller
    /// is PID 1 acting on an authenticated admin request channel
    /// (web-token rotation), never the control socket or a shell.
    pub fn restart_service(&mut self, name: &str, now: Instant) -> bool {
        let policy = self.stop_policy;
        let Some(service) = self
            .services
            .iter_mut()
            .find(|service| service.spec.name == name)
        else {
            return false;
        };
        service.backoff_step = 0;
        match &mut service.child {
            Some(child) => {
                service.restart_requested = true;
                if service.stop_phase == StopPhase::Running {
                    let signal = service.spec.stop_signal.unwrap_or(policy.signal);
                    let grace = service.spec.stop_timeout.unwrap_or(policy.grace);
                    let result = signal_child_group(child, &self.sender, signal);
                    service.stop_phase = StopPhase::GracePeriod {
                        deadline: result
                            .as_ref()
                            .ok()
                            .and_then(|_| now.checked_add(grace))
                            .unwrap_or(now),
                    };
                    service.notify = None;
                    let detail = match result {
                        Ok(()) => {
                            format!("operator restart requested; sent {}", signal.name())
                        }
                        Err(error) => {
                            format!("operator restart signal failed, escalating: {error}")
                        }
                    };
                    service.log(&self.journal, 6, &detail);
                }
            }
            None => {
                service.next_restart = Some(now);
                service.log(
                    &self.journal,
                    6,
                    "operator restart requested; service not running, respawning",
                );
            }
        }
        true
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// SIGKILL the service's whole cgroup, but only when this supervisor
/// placed the service there (`cgroup_placed`): a cgroup we never
/// placed into may hold another supervisor's processes. Returns the
/// event to emit when the kill actually signalled something; a
/// process-list snapshot with no signallable PID is not an event.
/// Takes name/placed rather than `&Service` so callers holding
/// `&mut service.child` can still call it (disjoint field borrows).
fn kill_service_cgroup(
    name: &str,
    cgroup_parent: Option<&str>,
    cgroup_placed: bool,
    cgroup: &CgroupManager,
    journal: &JournalSink,
) -> Option<SupervisorEvent> {
    if !cgroup_placed {
        return None;
    }
    let log = |message: &str| {
        let _ = journal.log(4, "oxidation-init", Some(name), message);
    };
    match cgroup.kill_in(cgroup_parent, name) {
        CgroupKillOutcome::Killed {
            path,
            via: CgroupKillVia::KillFile,
        } => {
            log(&format!("cgroup.kill written for {}", path.display()));
            Some(SupervisorEvent::CgroupKilled {
                name: name.to_owned(),
            })
        }
        CgroupKillOutcome::Killed {
            via: CgroupKillVia::ProcessList { signalled },
            ..
        } if signalled > 0 => {
            log(&format!(
                "cgroup.procs fallback SIGKILLed {signalled} pid(s)"
            ));
            Some(SupervisorEvent::CgroupKilled {
                name: name.to_owned(),
            })
        }
        CgroupKillOutcome::Killed { .. } => None,
        CgroupKillOutcome::Unavailable { reason } => {
            log(&format!("cgroup kill unavailable: {reason}"));
            None
        }
    }
}

fn spawn(
    service: &mut Service,
    cgroup: &CgroupManager,
    journal: &JournalSink,
    runtime_dir: Option<&Path>,
    launcher: Option<&Path>,
    now: Instant,
) -> Option<SupervisorEvent> {
    let restarting = service.next_restart.take().is_some();
    // Checked before the start limit, as systemd does: a skipped or
    // asserted start is not an attempt and is never retried.
    match evaluate(&service.spec.conditions) {
        Verdict::Pass => {}
        Verdict::ConditionFailed => {
            service.log(journal, 5, "start skipped: condition not met");
            return Some(SupervisorEvent::ConditionFailed {
                name: service.spec.name.clone(),
            });
        }
        Verdict::AssertFailed => {
            service.log(journal, 3, "start failed: assertion not met");
            return Some(SupervisorEvent::AssertFailed {
                name: service.spec.name.clone(),
            });
        }
    }
    let interval = service.spec.start_limit_interval;
    let burst = service.spec.start_limit_burst;
    if !interval.is_zero() {
        while service
            .start_attempts
            .front()
            .is_some_and(|&attempt| now.saturating_duration_since(attempt) >= interval)
        {
            service.start_attempts.pop_front();
        }
        if service.start_attempts.len() >= burst as usize {
            service.log(
                journal,
                3,
                &format!("start limit hit (burst={burst}, interval={interval:?})"),
            );
            return Some(SupervisorEvent::StartLimitHit {
                name: service.spec.name.clone(),
            });
        }
        service.start_attempts.push_back(now);
    }
    if restarting {
        service.restarts += 1;
        service.backoff_step += 1;
    }
    match service.spawn(runtime_dir, launcher, now) {
        Ok(pid) => {
            match cgroup.place_in(
                service.spec.cgroup_parent.as_deref(),
                &service.spec.name,
                pid,
            ) {
                CgroupOutcome::Placed { path } => {
                    service.cgroup_placed = true;
                    service.log(
                        journal,
                        6,
                        &format!("placed pid={pid} in {}", path.display()),
                    )
                }
                CgroupOutcome::Skipped { reason } => {
                    service.log(journal, 5, &format!("cgroup placement skipped: {reason}"))
                }
            }
            service.log(
                journal,
                6,
                &format!("spawned pid={pid} restart={}", service.restarts),
            );
            let name = service.spec.name.clone();
            Some(if restarting {
                SupervisorEvent::Restarted {
                    name,
                    count: service.restarts,
                }
            } else {
                SupervisorEvent::Spawned { name, pid }
            })
        }
        Err(error) => {
            service.log(journal, 3, &format!("spawn failed: {error}"));
            service.schedule_restart(now);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_backoff_doubles_from_base_and_caps() {
        let ms = Duration::from_millis;
        // Default base: unchanged historical sequence.
        assert_eq!(restart_backoff(ms(100), 0), ms(100));
        assert_eq!(restart_backoff(ms(100), 1), ms(200));
        assert_eq!(restart_backoff(ms(100), 5), ms(3200));
        assert_eq!(restart_backoff(ms(100), 6), Duration::from_secs(5));
        assert_eq!(restart_backoff(ms(100), 99), Duration::from_secs(5));
        // Configured base doubles, then caps at 5 s.
        assert_eq!(
            restart_backoff(Duration::from_secs(2), 0),
            Duration::from_secs(2)
        );
        assert_eq!(
            restart_backoff(Duration::from_secs(2), 1),
            Duration::from_secs(4)
        );
        assert_eq!(
            restart_backoff(Duration::from_secs(2), 2),
            Duration::from_secs(5)
        );
        // A base above the cap is honoured, not shortened.
        assert_eq!(
            restart_backoff(Duration::from_secs(30), 0),
            Duration::from_secs(30)
        );
        assert_eq!(
            restart_backoff(Duration::from_secs(30), 3),
            Duration::from_secs(30)
        );
        // A tiny base keeps doubling to the cap instead of stalling at 2^6.
        assert_eq!(restart_backoff(ms(1), 6), ms(64));
        assert_eq!(restart_backoff(ms(1), 12), ms(4096));
        assert_eq!(restart_backoff(ms(1), 13), Duration::from_secs(5));
        assert_eq!(restart_backoff(ms(1), u32::MAX), Duration::from_secs(5));
        let max = crate::spec::MAX_RESTART_DELAY;
        assert_eq!(restart_backoff(max, 31), max);
    }

    #[test]
    fn stop_poll_delay_ramps_to_old_flat_poll_and_clamps_to_deadline() {
        assert_eq!(stop_poll_delay(0, None), Duration::from_micros(100));
        assert!(stop_poll_delay(3, None) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(stop_poll_delay(attempt, None) <= stop_poll_delay(attempt + 1, None));
            assert!(stop_poll_delay(attempt, None) <= Duration::from_millis(10));
        }
        assert_eq!(stop_poll_delay(7, None), Duration::from_millis(10));
        assert_eq!(stop_poll_delay(u32::MAX, None), Duration::from_millis(10));
        // Deadline clamp: never sleep past the grace deadline, and
        // a reached deadline sleeps zero so escalation fires now.
        assert_eq!(
            stop_poll_delay(7, Some(Duration::from_millis(3))),
            Duration::from_millis(3)
        );
        assert_eq!(stop_poll_delay(7, Some(Duration::ZERO)), Duration::ZERO);
        assert_eq!(
            stop_poll_delay(0, Some(Duration::from_secs(5))),
            Duration::from_micros(100)
        );
    }

    #[test]
    fn new_supervisor_has_no_launcher_until_set_explicitly() {
        let mut supervisor = Supervisor::new(
            crate::spec::parse("worker:/bin/true").unwrap(),
            CgroupManager::default(),
            JournalSink::Stderr,
            None,
        )
        .unwrap();
        assert!(supervisor.launcher.is_none());
        supervisor.set_launcher(PathBuf::from("/bin/oxidation-init"));
        assert_eq!(
            supervisor.launcher.as_deref(),
            Some(std::path::Path::new("/bin/oxidation-init"))
        );
    }

    #[test]
    fn session_service_requires_launcher() {
        let mut supervisor = Supervisor::new(
            crate::spec::parse("worker[session=true]:/bin/true").unwrap(),
            CgroupManager::default(),
            JournalSink::Stderr,
            None,
        )
        .unwrap();
        let service = &mut supervisor.services[0];
        let error = service.spawn(None, None, Instant::now()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "session=true requires an exec launcher");
        assert!(service.child.is_none());
    }

    fn wait_until_exited(supervisor: &mut Supervisor, now: impl Fn() -> Instant) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while supervisor.is_running("worker") {
            assert!(Instant::now() < deadline, "worker never exited");
            thread::sleep(Duration::from_millis(5));
            supervisor.tick(now());
        }
    }

    #[test]
    fn restart_prevention_applies_after_a_watchdog_kill_is_reaped() {
        for (prevent, restarts) in [("SIGKILL", false), ("", true)] {
            let temp = crate::test_support::TempDir::new();
            let mut specs = crate::spec::parse("worker[watchdog_ms=20]:/bin/sleep 30").unwrap();
            specs[0]
                .restart_prevent_exit_status
                .extend_from(prevent)
                .unwrap();
            let mut supervisor = Supervisor::new(
                specs,
                CgroupManager {
                    root: temp.0.clone(),
                },
                JournalSink::Stderr,
                None,
            )
            .unwrap();
            supervisor.spawn_all();
            // Fixed tick time: the restart deadline (now + backoff) never
            // arrives, so only the scheduling decision is observed.
            let later = Instant::now() + Duration::from_millis(50);
            let events = supervisor.tick(later);
            assert!(
                events.contains(&SupervisorEvent::WatchdogExpired {
                    name: "worker".into()
                }),
                "{events:?}"
            );
            wait_until_exited(&mut supervisor, || later);
            assert_eq!(
                supervisor.services[0].next_restart.is_some(),
                restarts,
                "{prevent:?}"
            );
        }
    }

    #[test]
    fn operator_restart_respawns_running_service_immediately() {
        let temp = crate::test_support::TempDir::new();
        // restart=No via a hand-built spec: automatic policy would
        // never respawn this service, the operator request must.
        let mut spec = ServiceSpec::new("worker");
        spec.argv = vec!["/bin/sleep".into(), "30".into()];
        spec.restart = crate::spec::RestartPolicy::No;
        let mut supervisor = Supervisor::new(
            vec![spec],
            CgroupManager {
                root: temp.0.clone(),
            },
            JournalSink::Stderr,
            None,
        )
        .unwrap();
        supervisor.spawn_all();
        let first_pid = supervisor.child_pid("worker").expect("worker running");
        assert!(!supervisor.restart_service("mystery", Instant::now()));
        assert!(supervisor.restart_service("worker", Instant::now()));
        // Tick with real time until the replacement incarnation is up.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            supervisor.tick(Instant::now());
            if let Some(pid) = supervisor.child_pid("worker") {
                if pid != first_pid {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "worker never respawned");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(supervisor.is_running("worker"));
    }

    #[test]
    fn operator_restart_revives_stopped_service() {
        let temp = crate::test_support::TempDir::new();
        let mut spec = ServiceSpec::new("worker");
        spec.argv = vec!["/bin/sleep".into(), "30".into()];
        spec.restart = crate::spec::RestartPolicy::No;
        let mut supervisor = Supervisor::new(
            vec![spec],
            CgroupManager {
                root: temp.0.clone(),
            },
            JournalSink::Stderr,
            None,
        )
        .unwrap();
        supervisor.spawn_all();
        assert!(supervisor.is_running("worker"));
        // Kill it out from under the supervisor; restart=No keeps
        // it down until the operator request revives it.
        supervisor.services[0]
            .child
            .as_mut()
            .unwrap()
            .kill()
            .unwrap();
        wait_until_exited(&mut supervisor, Instant::now);
        assert!(!supervisor.is_running("worker"));
        assert!(supervisor.restart_service("worker", Instant::now()));
        supervisor.tick(Instant::now());
        assert!(supervisor.is_running("worker"));
    }

    #[test]
    fn ordinary_exit_kills_leftover_descendants() {
        let temp = crate::test_support::TempDir::new();
        let pid_file = temp.0.join("worker.pid");
        let mut spec = ServiceSpec::new("worker");
        spec.argv = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("/bin/sleep 30 & echo $! > {}", pid_file.display()),
        ];
        let mut supervisor = Supervisor::new(
            vec![spec],
            CgroupManager {
                root: temp.0.clone(),
            },
            JournalSink::Stderr,
            None,
        )
        .unwrap();
        supervisor.spawn_all();
        wait_until_exited(&mut supervisor, Instant::now);
        let worker = fs::read_to_string(&pid_file).unwrap();
        let stat = format!("/proc/{}/stat", worker.trim());
        // Killed: gone, or a zombie waiting for its adoptive reaper.
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_to_string(&stat).is_ok_and(|stat| !stat.contains(") Z ")) {
            assert!(Instant::now() < deadline, "background worker survived");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn cleared_environment_service_inherits_nothing() {
        // A marker only the supervisor process carries: a cleared
        // spawn must not see it, an ordinary spawn still does
        // (container-profile inheritance is unchanged), and an
        // env_file assignment reaches the cleared spawn, which is
        // the operator-config route for service knobs.
        std::env::set_var("OX_TEST_PID1_MARKER", "cmdline-fed");
        let temp = crate::test_support::TempDir::new();
        let env_file = temp.0.join("web.env");
        fs::write(&env_file, "OXIDATION_WEB_ALLOW_LAN=1\n").unwrap();
        let run = |clear: bool, out_name: &str| -> String {
            let out = temp.0.join(out_name);
            let script = temp.0.join(format!("{out_name}.sh"));
            fs::write(
                &script,
                format!(
                    "printf '%s|%s|%s|%s' \"${{OX_TEST_PID1_MARKER-unset}}\" \
                     \"${{OXIDATION_WEB_ALLOW_LAN-unset}}\" \"$HOME\" \"$PATH\" > {}\n",
                    out.display()
                ),
            )
            .unwrap();
            let mut specs =
                crate::spec::parse(&format!("worker:/bin/sh {}", script.display())).unwrap();
            specs[0].clear_environment = clear;
            specs[0].environment.set("HOME".into(), "/root".into());
            specs[0]
                .environment
                .set("PATH".into(), "/bin:/usr/bin".into());
            specs[0].environment_files.push((env_file.clone(), false));
            let mut supervisor = Supervisor::new(
                specs,
                CgroupManager {
                    root: temp.0.clone(),
                },
                JournalSink::Stderr,
                None,
            )
            .unwrap();
            supervisor.spawn_all();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !out.exists() {
                assert!(Instant::now() < deadline, "worker never wrote {out_name}");
                thread::sleep(Duration::from_millis(5));
            }
            fs::read_to_string(&out).unwrap()
        };
        let cleared = run(true, "cleared.out");
        let inherited = run(false, "inherited.out");
        std::env::remove_var("OX_TEST_PID1_MARKER");
        assert_eq!(cleared, "unset|1|/root|/bin:/usr/bin");
        assert_eq!(inherited, "cmdline-fed|1|/root|/bin:/usr/bin");
    }

    #[test]
    fn notify_socket_is_writable_by_the_service_identity() {
        use std::os::unix::fs::MetadataExt;
        let temp = crate::test_support::TempDir::new();
        let run = temp.0.join("run");
        let mut specs = crate::spec::parse("worker:/bin/sleep 30").unwrap();
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        specs[0].user = Some(uid);
        specs[0].group = Some(gid);
        let mut supervisor = Supervisor::new(
            specs,
            CgroupManager {
                root: temp.0.clone(),
            },
            JournalSink::Stderr,
            Some(run.clone()),
        )
        .unwrap();
        let service = &mut supervisor.services[0];
        service.spawn(Some(&run), None, Instant::now()).unwrap();
        let mut child = service.child.take().unwrap();
        let metadata = fs::metadata(run.join("worker.notify.sock")).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(metadata.mode() & 0o777, 0o660);
        assert_eq!((metadata.uid(), metadata.gid()), (uid, gid));
    }
}
