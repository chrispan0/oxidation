//! Dependency-ordered spawning, polling, and reaping for direct children.
//! Events are returned from each operation and are never buffered internally.

use crate::{
    cgroup::{valid_service_name, CgroupManager, CgroupOutcome},
    journal::JournalSink,
    notify::{NotifyEvent, NotifyServer, NotifyState},
    order::start_order,
    socket_activation::{bind_listener, configure_child, unlink_stale_socket},
    spec::ServiceSpec,
};
use std::{
    collections::HashSet,
    fs, io,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

const MAX_RESTARTS: u32 = 100;

#[derive(Debug, PartialEq, Eq)]
pub enum SupervisorEvent {
    Spawned { name: String, pid: u32 },
    Exited { name: String, status: ExitStatus },
    Restarted { name: String, count: u32 },
    WatchdogExpired { name: String },
    NotifyReady { name: String },
    NotifyWatchdog { name: String },
    Stopped { name: String },
}

struct Service {
    spec: ServiceSpec,
    child: Option<Child>,
    listener: Option<UnixListener>,
    notify: Option<NotifyServer>,
    state: NotifyState,
    restarts: u32,
    next_restart: Option<Instant>,
}

impl Service {
    fn log(&self, journal: &JournalSink, priority: u8, message: &str) {
        let _ = journal.log(priority, "oxidation-init", Some(&self.spec.name), message);
    }

    fn spawn(&mut self, runtime_dir: Option<&Path>, now: Instant) -> io::Result<u32> {
        let (program, arguments) = self
            .spec
            .argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
        let mut command = Command::new(program);
        command.args(arguments);
        if let Some(path) = &self.spec.socket {
            if self.listener.is_none() {
                self.listener = Some(bind_listener(path)?);
            }
            if let Some(listener) = &self.listener {
                configure_child(&mut command, listener.try_clone()?);
            }
        }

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
}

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
            })
            .collect();
        Ok(Self {
            services,
            cgroup,
            journal,
            runtime_dir,
            started: false,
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
                            match child.kill() {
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
        events
    }

    pub fn stop_all(&mut self) -> Vec<SupervisorEvent> {
        self.started = false;
        let mut events = Vec::new();
        for service in self.services.iter_mut().rev() {
            service.next_restart = None;
            if let Some(child) = &mut service.child {
                let result = match child.try_wait() {
                    Ok(Some(_)) => Ok(()),
                    Ok(None) | Err(_) => child.kill().and_then(|()| child.wait()).map(|_| ()),
                };
                if let Err(error) = result {
                    service.log(&self.journal, 4, &format!("child stop failed: {error}"));
                    continue;
                }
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
    now: Instant,
) -> Option<u32> {
    match service.spawn(runtime_dir, now) {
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
