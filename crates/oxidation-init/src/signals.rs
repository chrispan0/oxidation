//! Signal catching and forwarding, safe crates only.
//!
//! No `unsafe` in this crate (workspace `unsafe_code = "deny"`, no
//! exceptions): catching uses `signal-hook`'s iterator API (self-pipe
//! internally) and sending uses `rustix::process::kill_process` /
//! `kill_process_group`. The external-`kill`-command sender remains as
//! a fallback. Systemd remains PID 1 in the shipped image until parity
//! gates pass; this is the supervisor-side implementation those gates
//! test.
//!
//! Services lead their process group via `CommandExt::process_group` or
//! the session launcher's `setsid`. Supervisor signals target the group, so
//! descendants that stay in the group get TERM/KILL with their leader.
//! Descendants that create their own group/session escape group
//! signalling; the supervisor's SIGKILL escalation therefore also goes
//! through the service cgroup (`cgroup.kill`, see `cgroup`) when
//! placement succeeded, since cgroup membership survives `setsid`. SIGCHLD is a coalesced wakeup hint only -
//! reaping still polls, so a lost/coalesced SIGCHLD cannot lose an exit.

use std::{
    io,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Signals the supervisor forwards or escalates with. Numbers are the Linux
/// values shared by x86_64 and aarch64 for these signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    Hup,
    Int,
    Quit,
    Abrt,
    Usr1,
    Usr2,
    Term,
    Kill,
    Child,
}

impl Signal {
    pub const fn number(self) -> i32 {
        match self {
            Self::Hup => 1,
            Self::Int => 2,
            Self::Quit => 3,
            Self::Abrt => 6,
            Self::Usr1 => 10,
            Self::Usr2 => 12,
            Self::Term => 15,
            Self::Kill => 9,
            Self::Child => 17,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Hup => "SIGHUP",
            Self::Int => "SIGINT",
            Self::Quit => "SIGQUIT",
            Self::Abrt => "SIGABRT",
            Self::Usr1 => "SIGUSR1",
            Self::Usr2 => "SIGUSR2",
            Self::Term => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Child => "SIGCHLD",
        }
    }

    pub fn from_number(number: i32) -> Option<Self> {
        match number {
            1 => Some(Self::Hup),
            2 => Some(Self::Int),
            3 => Some(Self::Quit),
            6 => Some(Self::Abrt),
            9 => Some(Self::Kill),
            10 => Some(Self::Usr1),
            12 => Some(Self::Usr2),
            15 => Some(Self::Term),
            17 => Some(Self::Child),
            _ => None,
        }
    }

    /// Parse a signal name as written in `KillSignal=` / `stop_signal=`:
    /// `SIGTERM` or bare `TERM`, case-sensitive like systemd unit files.
    /// Only signals this supervisor can send are accepted; anything else
    /// is a configuration error, never a silent fallback.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.strip_prefix("SIG").unwrap_or(name) {
            "HUP" => Some(Self::Hup),
            "INT" => Some(Self::Int),
            "QUIT" => Some(Self::Quit),
            "ABRT" => Some(Self::Abrt),
            "USR1" => Some(Self::Usr1),
            "USR2" => Some(Self::Usr2),
            "TERM" => Some(Self::Term),
            "KILL" => Some(Self::Kill),
            "CHLD" => Some(Self::Child),
            _ => None,
        }
    }

    /// Whether this signal may be configured as a service stop signal
    /// (`KillSignal=`). SIGCHLD/SIGABRT are not stop requests; SIGKILL is
    /// allowed and means "no grace period" (see `StopPhase::begin`).
    pub const fn is_stop_signal(self) -> bool {
        matches!(
            self,
            Self::Hup | Self::Int | Self::Quit | Self::Usr1 | Self::Usr2 | Self::Term | Self::Kill
        )
    }

    /// Whether a well-behaved service is expected to exit on this signal,
    /// i.e. whether a grace period before SIGKILL makes sense.
    pub const fn is_termination(self) -> bool {
        matches!(self, Self::Int | Self::Quit | Self::Term)
    }
}

/// Forwarding policy: what a signal received by the supervisor (once a real
/// handler exists) or requested through the control path means for children.
/// SIGKILL is never forwarded as-is; it is the escalation step, so a stray
/// request cannot skip the grace period.
pub const fn forwarded_signal(received: Signal) -> Option<Signal> {
    match received {
        Signal::Term | Signal::Int | Signal::Quit | Signal::Hup | Signal::Usr1 | Signal::Usr2 => {
            Some(received)
        }
        Signal::Abrt | Signal::Kill | Signal::Child => None,
    }
}

/// Sends one signal to one direct-child PID, or to a process group.
pub trait SignalSender {
    fn send(&self, pid: u32, signal: Signal) -> io::Result<()>;
    /// Sends `signal` to every process in group `pgid`.
    fn send_group(&self, pgid: u32, signal: Signal) -> io::Result<()>;
}

/// Guard shared by every sender: refuse PID 0 (process group broadcast),
/// PID 1 (the real init; systemd in the shipped image), and ourselves.
fn check_target(pid: u32) -> io::Result<()> {
    if pid <= 1 || pid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal pid {pid}"),
        ));
    }
    Ok(())
}

/// Guard shared by every group sender: refuse group 0/1, our own PID
/// (we would be signalling our own group as its leader), and our own
/// process group however it is named. A service group is always led by
/// the tracked child, never by the supervisor.
fn check_group_target(pgid: u32) -> io::Result<()> {
    let own_pgid = u32::try_from(rustix::process::getpgrp().as_raw_pid()).unwrap_or(0);
    if pgid <= 1 || pgid == std::process::id() || pgid == own_pgid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to signal process group {pgid}"),
        ));
    }
    Ok(())
}

fn rustix_pid(pid: u32) -> io::Result<rustix::process::Pid> {
    i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))
}

/// Std-only sender backed by the external `kill` command. SIGKILL still goes
/// through the command here; callers holding a `Child` should prefer
/// [`kill_child`], which uses `Child::kill` and cannot hit a reused PID.
#[derive(Clone, Debug)]
pub struct KillCommandSender {
    pub program: PathBuf,
}

impl Default for KillCommandSender {
    fn default() -> Self {
        Self {
            program: PathBuf::from("/bin/kill"),
        }
    }
}

impl KillCommandSender {
    fn run_kill(&self, target: &str, signal: Signal) -> io::Result<()> {
        let status = Command::new(&self.program)
            .arg(format!("-{}", signal.number()))
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "kill -{} {target} exited with {status}",
                signal.number()
            )))
        }
    }
}

impl SignalSender for KillCommandSender {
    fn send(&self, pid: u32, signal: Signal) -> io::Result<()> {
        check_target(pid)?;
        self.run_kill(&pid.to_string(), signal)
    }

    fn send_group(&self, pgid: u32, signal: Signal) -> io::Result<()> {
        check_group_target(pgid)?;
        self.run_kill(&format!("-{pgid}"), signal)
    }
}

impl Signal {
    fn to_rustix(self) -> rustix::process::Signal {
        match self {
            Self::Hup => rustix::process::Signal::HUP,
            Self::Int => rustix::process::Signal::INT,
            Self::Quit => rustix::process::Signal::QUIT,
            Self::Abrt => rustix::process::Signal::ABORT,
            Self::Usr1 => rustix::process::Signal::USR1,
            Self::Usr2 => rustix::process::Signal::USR2,
            Self::Term => rustix::process::Signal::TERM,
            Self::Kill => rustix::process::Signal::KILL,
            Self::Child => rustix::process::Signal::CHILD,
        }
    }
}

/// Sender backed by `kill(2)` through rustix's safe API. No fork/exec.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustixSender;

impl SignalSender for RustixSender {
    fn send(&self, pid: u32, signal: Signal) -> io::Result<()> {
        check_target(pid)?;
        rustix::process::kill_process(rustix_pid(pid)?, signal.to_rustix()).map_err(io::Error::from)
    }

    fn send_group(&self, pgid: u32, signal: Signal) -> io::Result<()> {
        check_group_target(pgid)?;
        rustix::process::kill_process_group(rustix_pid(pgid)?, signal.to_rustix())
            .map_err(io::Error::from)
    }
}

/// Process group of `pid`, via rustix `getpgid`. `None` when the process
/// is already gone or the id is out of range.
pub fn process_group_of(pid: u32) -> Option<u32> {
    let pgid = rustix::process::getpgid(Some(rustix_pid(pid).ok()?)).ok()?;
    u32::try_from(pgid.as_raw_pid()).ok()
}

/// Session ID of `pid`, from field 6 of `/proc/<pid>/stat`.
pub fn session_id_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, mut fields) = crate::orphans::split_stat(&stat)?;
    // The fields after comm start with state, ppid, and pgrp.
    fields.nth(3)?.parse().ok()
}

/// Whether any process remains in group `pgid` (`kill(-pgid, 0)` via
/// rustix). Guarded groups (ours, 0, 1) report `false`: the supervisor
/// never treats its own group as a service group. Note the inherent
/// race: a group that empties and whose id is reused between this probe
/// and a following signal could be mis-targeted; while members remain
/// the id cannot be reused, and cgroup containment is the long-term fix.
pub fn process_group_exists(pgid: u32) -> bool {
    if check_group_target(pgid).is_err() {
        return false;
    }
    match rustix_pid(pgid) {
        Ok(pid) => rustix::process::test_kill_process_group(pid).is_ok(),
        Err(_) => false,
    }
}

/// Sends `signal` to process group `pgid` via rustix, with the shared
/// group guard. Used to clean up group members after the leader exited.
pub fn signal_process_group(pgid: u32, signal: Signal) -> io::Result<()> {
    RustixSender.send_group(pgid, signal)
}

/// Catches signals delivered to the supervisor itself via signal-hook's
/// self-pipe iterator. Register before spawning children; drain with
/// [`SignalCatcher::poll`] each tick. Registration replaces the default
/// disposition, so a caught SIGTERM no longer kills the supervisor - the
/// caller must act on it (forward + graceful stop) or it is swallowed.
pub struct SignalCatcher {
    signals: signal_hook::iterator::Signals,
}

impl SignalCatcher {
    pub fn new() -> io::Result<Self> {
        let numbers = [
            Signal::Hup,
            Signal::Int,
            Signal::Quit,
            Signal::Abrt,
            Signal::Usr1,
            Signal::Usr2,
            Signal::Term,
            Signal::Child,
        ]
        .map(Signal::number);
        Ok(Self {
            signals: signal_hook::iterator::Signals::new(numbers)?,
        })
    }

    /// Non-blocking drain of signals received since the last poll.
    pub fn poll(&mut self) -> Vec<Signal> {
        self.signals
            .pending()
            .filter_map(Signal::from_number)
            .collect()
    }
}

/// Sends `signal` to a tracked child. SIGKILL uses `Child::kill` directly.
/// Other signals go through `sender` by PID; the PID-reuse race is bounded by
/// the caller reaping through `Child::try_wait` in the same tick loop, and a
/// failed send (already exited) is reported, not hidden.
pub fn signal_child(
    child: &mut Child,
    sender: &dyn SignalSender,
    signal: Signal,
) -> io::Result<()> {
    if signal == Signal::Kill {
        return child.kill();
    }
    sender.send(child.id(), signal)
}

/// Sends `signal` to the child's whole process group when the child
/// leads (or belongs to) a group other than the supervisor's own, so
/// descendants that stayed in the group are signalled with their
/// leader. Falls back to direct-child signalling when the child shares
/// the supervisor's group (not spawned as a group leader) or the group
/// is already gone (`ESRCH`); other group errors are reported, not
/// masked by a direct retry. SIGKILL to a group is still SIGKILL: the
/// grace policy lives in the caller, exactly as for [`signal_child`].
pub fn signal_child_group(
    child: &mut Child,
    sender: &dyn SignalSender,
    signal: Signal,
) -> io::Result<()> {
    if let Some(pgid) = process_group_of(child.id()) {
        // Before setsid the launcher inherits our group. The guard
        // rejects that snapshot even if setsid completes before we
        // send, so this branch can only fall back to the child's PID.
        if check_group_target(pgid).is_ok() {
            match sender.send_group(pgid, signal) {
                Ok(()) => return Ok(()),
                Err(error) if error.raw_os_error() == Some(3) => {
                    // ESRCH: group emptied between getpgid and kill.
                }
                Err(error) => return Err(error),
            }
        }
    }
    signal_child(child, sender, signal)
}

/// Graceful-stop policy: send `signal`, wait `grace`, then SIGKILL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopPolicy {
    pub signal: Signal,
    pub grace: Duration,
}

impl Default for StopPolicy {
    fn default() -> Self {
        Self {
            signal: Signal::Term,
            grace: Duration::from_secs(10),
        }
    }
}

/// Per-service stop state machine driven by the supervisor tick loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPhase {
    Running,
    /// Termination signal sent; escalate at the deadline if still alive.
    GracePeriod {
        deadline: Instant,
    },
    /// SIGKILL sent; waiting for the reap.
    Escalated,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAction {
    None,
    SendSignal(Signal),
    SendKill,
}

impl StopPhase {
    /// Begin stopping. Returns the action the caller must perform.
    /// A SIGKILL stop signal (`KillSignal=SIGKILL`) skips the grace
    /// period entirely, matching systemd.
    pub fn begin(self, policy: StopPolicy, now: Instant) -> (Self, StopAction) {
        match self {
            Self::Running if policy.signal == Signal::Kill => {
                (Self::Escalated, StopAction::SendKill)
            }
            Self::Running => (
                Self::GracePeriod {
                    deadline: now + policy.grace,
                },
                StopAction::SendSignal(policy.signal),
            ),
            other => (other, StopAction::None),
        }
    }

    /// Escalate immediately, skipping any remaining grace. Used when a
    /// second termination signal reaches the supervisor during shutdown:
    /// the operator (or container runtime) has asked twice, so waiting
    /// out the full grace period would only risk the runtime's own
    /// SIGKILL landing mid-cleanup.
    pub fn escalate_now(self) -> (Self, StopAction) {
        match self {
            Self::GracePeriod { .. } => (Self::Escalated, StopAction::SendKill),
            other => (other, StopAction::None),
        }
    }

    /// Advance on each tick. `alive` is `Child::try_wait` reporting no exit.
    pub fn tick(self, now: Instant, alive: bool) -> (Self, StopAction) {
        match self {
            Self::GracePeriod { .. } if !alive => (Self::Stopped, StopAction::None),
            Self::GracePeriod { deadline } if now >= deadline => {
                (Self::Escalated, StopAction::SendKill)
            }
            Self::Escalated if !alive => (Self::Stopped, StopAction::None),
            other => (other, StopAction::None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as ProcCommand;

    #[test]
    fn signal_numbers_and_names_round_trip() {
        for signal in [
            Signal::Hup,
            Signal::Int,
            Signal::Quit,
            Signal::Usr1,
            Signal::Usr2,
            Signal::Term,
            Signal::Kill,
            Signal::Child,
        ] {
            assert_eq!(Signal::from_number(signal.number()), Some(signal));
            assert!(signal.name().starts_with("SIG"));
        }
        assert_eq!(Signal::from_number(0), None);
        assert_eq!(Signal::from_number(17), Some(Signal::Child));
        assert_eq!(Signal::from_number(99), None);
        assert!(Signal::Term.is_termination());
        assert!(!Signal::Kill.is_termination());
    }

    #[test]
    fn kill_is_never_forwarded_without_grace() {
        assert_eq!(forwarded_signal(Signal::Term), Some(Signal::Term));
        assert_eq!(forwarded_signal(Signal::Int), Some(Signal::Int));
        assert_eq!(forwarded_signal(Signal::Hup), Some(Signal::Hup));
        assert_eq!(forwarded_signal(Signal::Abrt), None);
        assert_eq!(forwarded_signal(Signal::Kill), None);
        assert_eq!(forwarded_signal(Signal::Child), None);
    }

    #[test]
    fn sender_refuses_pid_zero_one_and_self() {
        let sender = KillCommandSender::default();
        assert!(sender.send(0, Signal::Term).is_err());
        assert!(sender.send(1, Signal::Term).is_err());
        assert!(sender.send(std::process::id(), Signal::Term).is_err());
    }

    #[test]
    fn graceful_stop_escalates_only_after_grace() {
        let policy = StopPolicy {
            signal: Signal::Term,
            grace: Duration::from_secs(5),
        };
        let start = Instant::now();
        let (phase, action) = StopPhase::Running.begin(policy, start);
        assert_eq!(action, StopAction::SendSignal(Signal::Term));
        // Re-beginning is a no-op.
        assert_eq!(phase.begin(policy, start).1, StopAction::None);
        // Alive before the deadline: nothing.
        let (phase, action) = phase.tick(start + Duration::from_secs(4), true);
        assert_eq!(action, StopAction::None);
        // Alive at the deadline: SIGKILL exactly once.
        let (phase, action) = phase.tick(start + Duration::from_secs(5), true);
        assert_eq!(action, StopAction::SendKill);
        assert_eq!(
            phase.tick(start + Duration::from_secs(6), true).1,
            StopAction::None
        );
        assert_eq!(
            phase.tick(start + Duration::from_secs(6), false).0,
            StopPhase::Stopped
        );
    }

    #[test]
    fn child_exiting_during_grace_never_escalates() {
        let start = Instant::now();
        let (phase, _) = StopPhase::Running.begin(StopPolicy::default(), start);
        let (phase, action) = phase.tick(start + Duration::from_secs(60), false);
        assert_eq!(phase, StopPhase::Stopped);
        assert_eq!(action, StopAction::None);
    }

    #[test]
    fn sigterm_actually_reaches_a_real_child() {
        // Real end-to-end check of the kill-command sender: a shell child
        // that exits 42 on SIGTERM proves delivery, not just exit status.
        let mut child = ProcCommand::new("/bin/sh")
            .arg("-c")
            .arg("trap 'exit 42' TERM; while true; do sleep 1; done")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        signal_child(&mut child, &KillCommandSender::default(), Signal::Term).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(42));
    }
    #[test]
    fn rustix_sender_delivers_sigterm_to_real_child() {
        let mut child = ProcCommand::new("/bin/sh")
            .arg("-c")
            .arg("trap 'exit 43' TERM; while true; do sleep 1; done")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        signal_child(&mut child, &RustixSender, Signal::Term).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(43));
        assert!(RustixSender.send(1, Signal::Term).is_err());
    }
    #[test]
    fn group_sender_refuses_own_group_and_init() {
        let own_pgid = u32::try_from(rustix::process::getpgrp().as_raw_pid()).unwrap();
        assert!(RustixSender.send_group(0, Signal::Term).is_err());
        assert!(RustixSender.send_group(1, Signal::Term).is_err());
        assert!(RustixSender.send_group(own_pgid, Signal::Term).is_err());
        assert!(!process_group_exists(own_pgid));
        assert!(!process_group_exists(1));
    }

    #[test]
    fn group_sigterm_reaches_grandchild() {
        use std::os::unix::process::CommandExt;
        let dir = crate::test_support::TempDir::new();
        let hit = dir.0.join("hit");
        let script = format!(
            "(trap 'echo hit > {}; exit 0' TERM; while true; do sleep 1; done) & wait",
            hit.display()
        );
        let mut child = ProcCommand::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(process_group_of(child.id()), Some(child.id()));
        std::thread::sleep(Duration::from_millis(300));
        signal_child_group(&mut child, &RustixSender, Signal::Term).unwrap();
        let _ = child.wait();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !hit.exists() {
            assert!(Instant::now() < deadline, "grandchild never got SIGTERM");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn group_signal_falls_back_to_direct_child_in_own_group() {
        // Not spawned as a group leader: shares our group, so group
        // signalling must refuse and direct signalling must deliver.
        let mut child = ProcCommand::new("/bin/sh")
            .arg("-c")
            .arg("trap 'exit 44' TERM; while true; do sleep 1; done")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        signal_child_group(&mut child, &RustixSender, Signal::Term).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(44));
    }

    #[test]
    fn signal_names_parse_for_kill_signal() {
        assert_eq!(Signal::from_name("SIGTERM"), Some(Signal::Term));
        assert_eq!(Signal::from_name("INT"), Some(Signal::Int));
        assert_eq!(Signal::from_name("SIGKILL"), Some(Signal::Kill));
        assert_eq!(Signal::from_name("sigterm"), None);
        assert_eq!(Signal::from_name("SIGPIPE"), None);
        assert_eq!(Signal::from_name("15"), None);
        assert!(Signal::Int.is_stop_signal());
        assert!(Signal::Kill.is_stop_signal());
        assert!(!Signal::Child.is_stop_signal());
        assert!(!Signal::Abrt.is_stop_signal());
    }

    #[test]
    fn kill_stop_signal_and_second_signal_skip_grace() {
        let now = Instant::now();
        let kill_policy = StopPolicy {
            signal: Signal::Kill,
            grace: Duration::from_secs(10),
        };
        let (phase, action) = StopPhase::Running.begin(kill_policy, now);
        assert_eq!(phase, StopPhase::Escalated);
        assert_eq!(action, StopAction::SendKill);

        let (phase, _) = StopPhase::Running.begin(StopPolicy::default(), now);
        let (phase, action) = phase.escalate_now();
        assert_eq!(phase, StopPhase::Escalated);
        assert_eq!(action, StopAction::SendKill);
        // Escalating twice or while running is a no-op.
        assert_eq!(phase.escalate_now().1, StopAction::None);
        assert_eq!(StopPhase::Running.escalate_now().1, StopAction::None);
    }
}
