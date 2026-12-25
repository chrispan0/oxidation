//! Best-effort cgroup v2 operations, including the one delegation
//! rootless containers need: `delegate_user_slice` hands the admin
//! user a writable subtree (`oxidation.slice/user-<uid>.slice`,
//! controllers enabled) so `oxctl compose up` / youki can create
//! container cgroups under it without systemd. The admin's session
//! services (ssh, console) live inside that subtree as siblings of
//! the container cgroups: cgroup v2 migration requires write access
//! to the common ancestor of source and destination, so a session
//! outside the delegated subtree could not move a container into
//! it. System services stay root-owned siblings under
//! `oxidation.slice`, outside the admin's reach.
//!
//! `kill` is the containment backstop process-group signalling cannot
//! provide: descendants that call `setsid` or otherwise leave the
//! service's process group stay in its cgroup, so writing `cgroup.kill`
//! (kernel >= 5.14) SIGKILLs the whole service, matching systemd's
//! `KillMode=control-group` escalation. Kernels without `cgroup.kill`
//! fall back to SIGKILLing each PID listed in `cgroup.procs` via
//! rustix's safe API; that list is a snapshot, so a PID that exits and
//! is reused between the read and the signal could be mis-targeted
//! (the same race group signalling documents, bounded by the tiny
//! window and by refusing PID 0/1 and the supervisor itself).

use std::{fs, io, path::PathBuf};

#[derive(Debug, Clone)]
pub struct CgroupManager {
    pub root: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CgroupOutcome {
    Placed { path: PathBuf },
    Skipped { reason: String },
}

/// Result of `delegate_user_slice`: the delegated subtree root,
/// the controllers actually enabled in it, and any failures along
/// the way (empty on a clean cgroup v2 host). A slice with no
/// controllers still lets containers run, just unlimited, so
/// failures are reported rather than treated as fatal here; the
/// caller logs what was really delegated.
#[derive(Debug, PartialEq, Eq)]
pub struct Delegation {
    pub path: PathBuf,
    pub controllers: Vec<String>,
    pub failures: Vec<String>,
}

/// How a cgroup kill reached the service's processes.
#[derive(Debug, PartialEq, Eq)]
pub enum CgroupKillVia {
    /// Wrote `1` to `cgroup.kill`; the kernel SIGKILLs every member,
    /// including descendants that escaped the process group.
    KillFile,
    /// No usable `cgroup.kill`; SIGKILLed this many PIDs from the
    /// `cgroup.procs` snapshot individually. Zero means the snapshot
    /// held no signallable PID (empty, or only guarded PIDs).
    ProcessList { signalled: usize },
}

#[derive(Debug, PartialEq, Eq)]
pub enum CgroupKillOutcome {
    Killed { path: PathBuf, via: CgroupKillVia },
    Unavailable { reason: String },
}

impl Default for CgroupManager {
    fn default() -> Self {
        Self {
            root: "/sys/fs/cgroup".into(),
        }
    }
}

/// systemd unit-name characters without `\` escapes, at most 255 bytes with
/// the `.service` suffix, and no `..`, so the name is always one safe path
/// component in cgroup and notify-socket paths.
pub(crate) fn valid_service_name(service: &str) -> bool {
    !service.is_empty()
        && service.len() <= 255 - ".service".len()
        && !service.contains("..")
        && service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.@-".contains(&byte))
}

/// A service cgroup parent below `oxidation.slice`, e.g.
/// `user-1000.slice`: slash-separated components with the same
/// character rules as service names, no `.`/`..`, never absolute,
/// so it can only ever name a subtree of `oxidation.slice`.
pub(crate) fn valid_cgroup_parent(parent: &str) -> bool {
    !parent.is_empty()
        && parent.len() <= 512
        && parent.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && !component.contains("..")
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":_.@-".contains(&byte))
        })
}

/// `cpu.max` accepts `max` or a quota, optionally followed by one space and
/// a period; anything else (extra fields, newlines) is refused.
fn valid_cpu_max(value: &str) -> bool {
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let (quota, period) = value
        .split_once(' ')
        .map_or((value, None), |(quota, period)| (quota, Some(period)));
    (quota == "max" || numeric(quota)) && period.is_none_or(numeric)
}

impl CgroupManager {
    pub fn probe(&self) -> bool {
        self.root.join("cgroup.controllers").exists()
    }

    pub fn place(&self, service: &str, pid: u32) -> CgroupOutcome {
        self.place_in(None, service, pid)
    }

    /// Place under `oxidation.slice/<parent>/<service>.service`
    /// (the admin session services live in the delegated user
    /// slice; see the module docs for why).
    pub fn place_in(&self, parent: Option<&str>, service: &str, pid: u32) -> CgroupOutcome {
        self.with_service_dir(parent, service, |path| {
            fs::create_dir_all(path)?;
            fs::write(path.join("cgroup.procs"), format!("{pid}\n"))
        })
    }

    /// Write requested limits only to existing controller files.
    pub fn set_limits(
        &self,
        service: &str,
        memory_max: Option<u64>,
        cpu_max: Option<&str>,
    ) -> CgroupOutcome {
        self.set_limits_in(None, service, memory_max, cpu_max)
    }

    pub fn set_limits_in(
        &self,
        parent: Option<&str>,
        service: &str,
        memory_max: Option<u64>,
        cpu_max: Option<&str>,
    ) -> CgroupOutcome {
        self.with_service_dir(parent, service, |path| {
            if cpu_max.is_some_and(|value| !valid_cpu_max(value)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "malformed cpu.max value",
                ));
            }
            let memory_file = path.join("memory.max");
            let cpu_file = path.join("cpu.max");
            for (requested, file) in [
                (memory_max.is_some(), &memory_file),
                (cpu_max.is_some(), &cpu_file),
            ] {
                if requested && !file.try_exists()? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{} is absent", file.display()),
                    ));
                }
            }
            if let Some(limit) = memory_max {
                fs::write(memory_file, format!("{limit}\n"))?;
            }
            if let Some(limit) = cpu_max {
                fs::write(cpu_file, limit)?;
            }
            Ok(())
        })
    }

    /// SIGKILL every process in the service's cgroup. Never creates
    /// the service directory: killing a cgroup this supervisor did not
    /// place a service into would be killing someone else's processes,
    /// so callers must only call this after a successful `place`.
    pub fn kill(&self, service: &str) -> CgroupKillOutcome {
        self.kill_in(None, service)
    }

    pub fn kill_in(&self, parent: Option<&str>, service: &str) -> CgroupKillOutcome {
        let mut via = None;
        let outcome = self.with_service_dir(parent, service, |path| {
            let kill_file = path.join("cgroup.kill");
            let kill_error = if kill_file.try_exists()? {
                match fs::write(&kill_file, "1\n") {
                    Ok(()) => {
                        via = Some(CgroupKillVia::KillFile);
                        return Ok(());
                    }
                    Err(error) => Some(error),
                }
            } else {
                None
            };
            // Fallback for kernels without cgroup.kill (or an
            // unwritable one): signal the cgroup.procs snapshot.
            match signal_cgroup_procs(path) {
                Ok(signalled) => {
                    via = Some(CgroupKillVia::ProcessList { signalled });
                    Ok(())
                }
                Err(error) => Err(match kill_error {
                    Some(kill_error) => io::Error::new(
                        error.kind(),
                        format!("cgroup.kill write failed ({kill_error}); procs fallback: {error}"),
                    ),
                    None => error,
                }),
            }
        });
        match outcome {
            CgroupOutcome::Placed { path } => CgroupKillOutcome::Killed {
                path,
                via: via.expect("successful kill records how it signalled"),
            },
            CgroupOutcome::Skipped { reason } => CgroupKillOutcome::Unavailable { reason },
        }
    }

    /// Whether any process remains in the service's cgroup, from
    /// `cgroup.events` (`populated 0|1`), falling back to a non-empty
    /// `cgroup.procs` when the events file is absent. `None` when the
    /// cgroup is inaccessible or its state is malformed: unknown is
    /// not empty, so callers must not treat `None` as "all gone".
    pub fn populated(&self, service: &str) -> Option<bool> {
        self.populated_in(None, service)
    }

    pub fn populated_in(&self, parent: Option<&str>, service: &str) -> Option<bool> {
        let path = self.service_path(parent, service)?;
        if let Ok(events) = fs::read_to_string(path.join("cgroup.events")) {
            for line in events.lines() {
                if let Some(value) = line.strip_prefix("populated ") {
                    return match value.trim() {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    };
                }
            }
            return None;
        }
        let procs = fs::read_to_string(path.join("cgroup.procs")).ok()?;
        Some(procs.split_whitespace().next().is_some())
    }

    /// PIDs currently in the service's cgroup (`cgroup.procs`).
    /// Empty when inaccessible. Callers must only use this for a
    /// cgroup they placed the service into.
    pub fn procs(&self, service: &str) -> Vec<u32> {
        self.procs_in(None, service)
    }

    pub fn procs_in(&self, parent: Option<&str>, service: &str) -> Vec<u32> {
        let Some(path) = self.service_path(parent, service) else {
            return Vec::new();
        };
        let path = path.join("cgroup.procs");
        fs::read_to_string(path)
            .map(|text| {
                text.split_whitespace()
                    .filter_map(|pid| pid.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Delegate `oxidation.slice/user-<uid>.slice` to the admin
    /// user for rootless containers: the directory plus
    /// `cgroup.procs` / `cgroup.subtree_control` / `cgroup.threads`
    /// are chowned to uid:gid (the set systemd delegates; controller
    /// limit files in the slice root stay root-owned, so the admin
    /// cannot raise limits imposed from above), and the controllers
    /// the root offers (cpu/memory/pids/io) are enabled top-down at
    /// the root, in `oxidation.slice`, in the user slice, and in
    /// its `app.slice` child where `oxctl compose` puts container
    /// cgroups. No process is placed directly in any slice (the
    /// no-internal-process rule): session services and containers
    /// are children. Idempotent; safe to run on every boot stage.
    pub fn delegate_user_slice(&self, uid: u32, gid: u32) -> Result<Delegation, String> {
        if uid == 0 {
            return Err("refusing to delegate a user slice to uid 0".into());
        }
        if !self.probe() {
            return Err(format!(
                "{} lacks an accessible cgroup.controllers marker",
                self.root.display()
            ));
        }
        let offered = fs::read_to_string(self.root.join("cgroup.controllers"))
            .map_err(|e| format!("read cgroup.controllers: {e}"))?;
        let wanted: Vec<&str> = ["cpu", "memory", "pids", "io"]
            .into_iter()
            .filter(|c| offered.split_whitespace().any(|o| o == *c))
            .collect();
        let slice = self.root.join("oxidation.slice");
        let user_slice = slice.join(format!("user-{uid}.slice"));
        let app_slice = user_slice.join("app.slice");
        fs::create_dir_all(&app_slice)
            .map_err(|e| format!("create {}: {e}", app_slice.display()))?;
        let mut failures = Vec::new();
        let mut enabled = Vec::new();
        for dir in [&self.root, &slice, &user_slice, &app_slice] {
            for controller in &wanted {
                let file = dir.join("cgroup.subtree_control");
                match fs::write(&file, format!("+{controller}\n")) {
                    Ok(()) => {
                        if dir == &user_slice {
                            enabled.push(controller.to_string());
                        }
                    }
                    Err(error) => {
                        failures.push(format!("enable {controller} in {}: {error}", dir.display()))
                    }
                }
            }
        }
        for dir in [&user_slice, &app_slice] {
            for name in [
                "",
                "cgroup.procs",
                "cgroup.subtree_control",
                "cgroup.threads",
            ] {
                let path = if name.is_empty() {
                    dir.to_path_buf()
                } else {
                    dir.join(name)
                };
                // cgroup.threads exists only on threaded-capable
                // kernels; its absence is not a delegation failure.
                if name == "cgroup.threads" && !path.exists() {
                    continue;
                }
                if let Err(error) = std::os::unix::fs::chown(&path, Some(uid), Some(gid)) {
                    failures.push(format!("chown {} to {uid}:{gid}: {error}", path.display()));
                }
            }
        }
        Ok(Delegation {
            path: user_slice,
            controllers: enabled,
            failures,
        })
    }

    fn service_path(&self, parent: Option<&str>, service: &str) -> Option<PathBuf> {
        if !valid_service_name(service) || !self.probe() {
            return None;
        }
        if let Some(parent) = parent {
            if !valid_cgroup_parent(parent) {
                return None;
            }
        }
        let mut path = self.root.join("oxidation.slice");
        if let Some(parent) = parent {
            path = path.join(parent);
        }
        Some(path.join(format!("{service}.service")))
    }

    fn with_service_dir(
        &self,
        parent: Option<&str>,
        service: &str,
        operation: impl FnOnce(&PathBuf) -> io::Result<()>,
    ) -> CgroupOutcome {
        if !valid_service_name(service) {
            return CgroupOutcome::Skipped {
                reason: format!("invalid service name {service:?}"),
            };
        }
        if let Some(parent) = parent {
            if !valid_cgroup_parent(parent) {
                return CgroupOutcome::Skipped {
                    reason: format!("invalid cgroup parent {parent:?}"),
                };
            }
        }
        if !self.probe() {
            return CgroupOutcome::Skipped {
                reason: format!(
                    "{} lacks an accessible cgroup.controllers marker",
                    self.root.display()
                ),
            };
        }
        let path = self.service_path(parent, service).expect("validated above");
        match operation(&path) {
            Ok(()) => CgroupOutcome::Placed { path },
            Err(error) => CgroupOutcome::Skipped {
                reason: format!("{}: {error}", path.display()),
            },
        }
    }
}

/// SIGKILL each PID in `cgroup.procs`, refusing PID 0/1 and the
/// supervisor itself. Already-exited PIDs (ESRCH) are not failures;
/// any other error is reported after trying the rest, so one
/// unsignallable member cannot shield the others.
fn signal_cgroup_procs(path: &std::path::Path) -> io::Result<usize> {
    let procs = fs::read_to_string(path.join("cgroup.procs"))?;
    let mut signalled = 0;
    let mut failure = None;
    for token in procs.split_whitespace() {
        let Ok(pid) = token.parse::<u32>() else {
            failure = Some(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed cgroup.procs entry {token:?}"),
            ));
            continue;
        };
        if pid <= 1 || pid == std::process::id() {
            continue;
        }
        let Some(rustix_pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            failure = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cgroup.procs pid {pid} out of range"),
            ));
            continue;
        };
        match rustix::process::kill_process(rustix_pid, rustix::process::Signal::KILL) {
            Ok(()) => signalled += 1,
            // ESRCH: exited between the snapshot and the signal.
            Err(error) if error.raw_os_error() == 3 => {}
            Err(error) => failure = Some(io::Error::from(error)),
        }
    }
    // A partial kill is still a failure: callers must not treat the
    // cgroup as contained while an unsignalled member survives.
    failure.map_or(Ok(signalled), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn mock_placement_and_limits() {
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        let CgroupOutcome::Placed { path } = manager.place("worker", 42) else {
            panic!("mock placement failed");
        };
        assert_eq!(path, temp.0.join("oxidation.slice/worker.service"));
        assert_eq!(
            fs::read_to_string(path.join("cgroup.procs")).unwrap(),
            "42\n"
        );
        assert!(matches!(
            manager.set_limits("worker", Some(512), None),
            CgroupOutcome::Skipped { .. }
        ));
        fs::write(path.join("memory.max"), "").unwrap();
        fs::write(path.join("cpu.max"), "").unwrap();
        assert!(matches!(
            manager.set_limits("worker", Some(512), Some("1000 10000")),
            CgroupOutcome::Placed { .. }
        ));
        assert_eq!(
            fs::read_to_string(path.join("memory.max")).unwrap(),
            "512\n"
        );
        assert_eq!(
            fs::read_to_string(path.join("cpu.max")).unwrap(),
            "1000 10000"
        );
        for cpu_max in ["", "max 1 2", "1000\n2000", "-1", "1000  10000", "max max"] {
            assert!(
                matches!(manager.set_limits("worker", None, Some(cpu_max)), CgroupOutcome::Skipped { reason } if reason.contains("malformed cpu.max")),
                "{cpu_max:?}"
            );
        }
        assert!(matches!(
            manager.set_limits("worker", None, Some("max 100000")),
            CgroupOutcome::Placed { .. }
        ));
        assert!(valid_service_name(&"a".repeat(247)) && valid_service_name("getty@tty1:x_y-z.v"));
        let long = "a".repeat(248);
        for name in [
            "",
            "bad/name",
            "bad..name",
            "two words",
            "nul\0",
            "x\n",
            &long,
        ] {
            assert!(
                matches!(manager.place(name, 42), CgroupOutcome::Skipped { reason } if reason.contains("invalid service name"))
            );
        }
    }

    #[test]
    fn skips_non_cgroup_roots() {
        let temp = TempDir::new();
        let file = temp.0.join("file");
        fs::write(&file, "").unwrap();
        for root in [temp.0.clone(), file] {
            assert!(matches!(
                (CgroupManager { root }).place("worker", 42),
                CgroupOutcome::Skipped { .. }
            ));
        }
    }

    #[test]
    fn kill_writes_cgroup_kill_and_reads_populated() {
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        let CgroupOutcome::Placed { path } = manager.place("worker", 42) else {
            panic!("mock placement failed");
        };
        // No events/procs state beyond the placed pid yet.
        assert_eq!(manager.populated("worker"), Some(true));
        fs::write(path.join("cgroup.kill"), "").unwrap();
        fs::write(path.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert_eq!(manager.populated("worker"), Some(true));
        assert_eq!(
            manager.kill("worker"),
            CgroupKillOutcome::Killed {
                path: path.clone(),
                via: CgroupKillVia::KillFile,
            }
        );
        assert_eq!(fs::read_to_string(path.join("cgroup.kill")).unwrap(), "1\n");
        fs::write(path.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(manager.populated("worker"), Some(false));
        fs::write(path.join("cgroup.events"), "populated maybe\n").unwrap();
        assert_eq!(manager.populated("worker"), None);
        fs::write(path.join("cgroup.events"), "frozen 0\n").unwrap();
        assert_eq!(manager.populated("worker"), None);
    }

    #[test]
    fn kill_falls_back_to_signalling_cgroup_procs() {
        use std::os::unix::process::ExitStatusExt;
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // No cgroup.kill file: the procs snapshot is signalled instead.
        assert!(matches!(
            manager.place("worker", child.id()),
            CgroupOutcome::Placed { .. }
        ));
        let CgroupKillOutcome::Killed {
            via: CgroupKillVia::ProcessList { signalled },
            ..
        } = manager.kill("worker")
        else {
            panic!("expected process-list kill");
        };
        assert_eq!(signalled, 1);
        assert_eq!(child.wait().unwrap().signal(), Some(9));
    }

    #[test]
    fn partial_procs_kill_still_reports_failure() {
        use std::os::unix::process::ExitStatusExt;
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let path = temp.0.join("oxidation.slice/worker.service");
        fs::create_dir_all(&path).unwrap();
        fs::write(
            path.join("cgroup.procs"),
            format!("{}\nbogus\n", child.id()),
        )
        .unwrap();
        // The live member is still killed, but the failure is not hidden.
        assert!(matches!(
            manager.kill("worker"),
            CgroupKillOutcome::Unavailable { reason } if reason.contains("malformed")
        ));
        assert_eq!(child.wait().unwrap().signal(), Some(9));
    }

    #[test]
    fn kill_refuses_guarded_pids_and_never_creates_the_cgroup() {
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        // Unknown service: unavailable, and no directory is created.
        assert!(matches!(
            manager.kill("ghost"),
            CgroupKillOutcome::Unavailable { .. }
        ));
        assert!(!temp.0.join("oxidation.slice/ghost.service").exists());
        assert_eq!(manager.populated("ghost"), None);
        // PID 1 and ourselves are never signalled from a procs snapshot.
        let path = temp.0.join("oxidation.slice/worker.service");
        fs::create_dir_all(&path).unwrap();
        fs::write(
            path.join("cgroup.procs"),
            format!("1\n{}\n", std::process::id()),
        )
        .unwrap();
        assert_eq!(
            manager.kill("worker"),
            CgroupKillOutcome::Killed {
                path,
                via: CgroupKillVia::ProcessList { signalled: 0 },
            }
        );
        for name in ["", "bad/name", "bad..name"] {
            assert!(matches!(
                manager.kill(name),
                CgroupKillOutcome::Unavailable { .. }
            ));
            assert_eq!(manager.populated(name), None);
        }
    }
    #[test]
    fn parent_placement_for_session_services() {
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory pids").unwrap();
        let CgroupOutcome::Placed { path } = manager.place_in(Some("user-1000.slice"), "ssh", 42)
        else {
            panic!("mock parent placement failed");
        };
        assert_eq!(
            path,
            temp.0.join("oxidation.slice/user-1000.slice/ssh.service")
        );
        assert_eq!(
            manager.populated_in(Some("user-1000.slice"), "ssh"),
            Some(true)
        );
        assert_eq!(manager.procs_in(Some("user-1000.slice"), "ssh"), [42]);
        // The default-parent view must not see the session service.
        assert_eq!(manager.populated("ssh"), None);
        for parent in ["", "/etc", "../escape", "a//b", "a/./b", "bad name"] {
            assert!(
                matches!(
                    manager.place_in(Some(parent), "ssh", 42),
                    CgroupOutcome::Skipped { reason } if reason.contains("invalid cgroup parent")
                ),
                "{parent:?}"
            );
            assert_eq!(manager.populated_in(Some(parent), "ssh"), None);
        }
    }

    #[test]
    fn delegation_enables_controllers_and_chowns_the_slice() {
        use std::os::unix::fs::MetadataExt;
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(
            temp.0.join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids rdma misc",
        )
        .unwrap();
        // Delegate to ourselves so chown succeeds unprivileged.
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let id = |name: &str| -> u32 {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|value| value.parse().ok())
                .unwrap()
        };
        let (uid, gid) = (id("Uid:"), id("Gid:"));
        if uid == 0 {
            // Root delegation is refused by design; covered below.
            assert!(manager.delegate_user_slice(0, 0).is_err());
            return;
        }
        // Mock cgroupfs: the interface files delegation chowns must
        // exist before it runs, as the kernel creates them on mkdir.
        // delegate creates the dirs; pre-create the files it cannot
        // create itself in a mock (cgroup.procs). subtree_control is
        // written by delegation, which creates it in the mock.
        let user_slice = temp.0.join(format!("oxidation.slice/user-{uid}.slice"));
        fs::create_dir_all(user_slice.join("app.slice")).unwrap();
        for dir in [&user_slice, &user_slice.join("app.slice")] {
            fs::write(dir.join("cgroup.procs"), "").unwrap();
        }
        let delegation = manager.delegate_user_slice(uid, gid).unwrap();
        assert_eq!(delegation.path, user_slice);
        assert_eq!(delegation.controllers, ["cpu", "memory", "pids", "io"]);
        assert_eq!(delegation.failures, Vec::<String>::new());
        for dir in [
            temp.0.clone(),
            temp.0.join("oxidation.slice"),
            user_slice.clone(),
            user_slice.join("app.slice"),
        ] {
            let control = fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap();
            assert!(control.contains("+io"), "{}: {control:?}", dir.display());
        }
        assert_eq!(fs::metadata(&user_slice).unwrap().uid(), uid);
        assert_eq!(
            fs::metadata(user_slice.join("cgroup.procs")).unwrap().uid(),
            uid
        );
        // Idempotent: a second boot stage re-delegates cleanly.
        assert!(manager
            .delegate_user_slice(uid, gid)
            .unwrap()
            .failures
            .is_empty());
        assert!(manager.delegate_user_slice(0, gid).is_err());
    }
}
