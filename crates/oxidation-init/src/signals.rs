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

/// Signals the supervisor catches, forwards, or escalates with. Numbers
/// are the Linux values shared by x86_64 and aarch64 for these signals.
/// The realtime variants use glibc numbering (`SIGRTMIN` = 34), which is
/// what systemd and container runtimes use on the wire: `podman stop`
/// with a systemd-style stop signal sends 37 (`SIGRTMIN+3`) regardless of
/// the libc inside the container.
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
    /// `SIGPWR`: systemd starts `sigpwr.target`; here it is a shutdown
    /// request (see `is_termination`).
    Pwr,
    /// `SIGRTMIN+3`: systemd halt. This is the stop signal container
    /// runtimes send to a systemd PID 1, so a container-profile init
    /// that does not catch it ignores `podman stop` until SIGKILL
    /// (as PID 1 the kernel only delivers signals with a handler).
    Halt,
    /// `SIGRTMIN+4`: systemd poweroff; shutdown request here.
    Poweroff,
    /// `SIGRTMIN+5`: systemd reboot; shutdown request here. Exiting is
    /// the whole effect in a container, and no reboot syscall is made
    /// on a host (that would need a safe API plus CAP_SYS_BOOT).
    Reboot,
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
            Self::Pwr => 30,
            Self::Halt => 37,
            Self::Poweroff => 38,
            Self::Reboot => 39,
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
            Self::Pwr => "SIGPWR",
            Self::Halt => "SIGRTMIN+3",
            Self::Poweroff => "SIGRTMIN+4",
            Self::Reboot => "SIGRTMIN+5",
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
            30 => Some(Self::Pwr),
            37 => Some(Self::Halt),
            38 => Some(Self::Poweroff),
            39 => Some(Self::Reboot),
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

    /// Whether receiving this signal means the supervisor itself should
    /// graceful-stop every service (SIGTERM to the groups, grace, then
    /// SIGKILL) and exit.
    ///
    /// Container/appliance profile, deliberately not host-systemd
    /// semantics: SIGTERM/SIGINT stop (the runtime default; host systemd
    /// reexecs on SIGTERM and starts ctrl-alt-del.target on SIGINT),
    /// SIGPWR stops (host systemd starts sigpwr.target), and
    /// SIGRTMIN+3/+4/+5 stop (host systemd halt/poweroff/reboot
    /// targets). SIGHUP is not termination: it forwards to services,
    /// like SIGUSR1/SIGUSR2 (host systemd reloads its config on SIGHUP;
    /// there is no config reload here yet, and forwarding matches
    /// tini/dumb-init container behaviour). SIGRTMIN+0/+1/+2 (default/
    /// rescue/emergency), +6/+7 (kexec/soft-reboot) and the immediate
    /// +13..+17 variants are not caught: as PID 1 the kernel drops
    /// them, which is documented rather than silently half-emulated.
    pub const fn is_termination(self) -> bool {
        matches!(
            self,
            Self::Int
                | Self::Quit
                | Self::Term
                | Self::Pwr
                | Self::Halt
                | Self::Poweroff
                | Self::Reboot
        )
    }
}

/// Forwarding policy: what a signal received by the supervisor means for
/// children when it is forwarded rather than acted on. SIGKILL is never
/// forwarded as-is; it is the escalation step, so a stray request cannot
/// skip the grace period. The shutdown requests (SIGPWR, SIGRTMIN+3/+4/+5)
/// are never forwarded either: services get the graceful-stop SIGTERM
/// from `stop_all`, not a realtime signal most daemons have no handler
/// for (and would ignore as a non-PID-1 default only by luck).
pub const fn forwarded_signal(received: Signal) -> Option<Signal> {
    match received {
        Signal::Term | Signal::Int | Signal::Quit | Signal::Hup | Signal::Usr1 | Signal::Usr2 => {
            Some(received)
        }
        Signal::Abrt
        | Signal::Kill
        | Signal::Child
        | Signal::Pwr
        | Signal::Halt
        | Signal::Poweroff
        | Signal::Reboot => None,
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
    /// The rustix equivalent, where rustix has a safe constructor.
    /// Realtime signals have none (`Signal::from_raw_unchecked` is
    /// `unsafe`, and this crate allows none), so they are receive-only
    /// here: caught and acted on, never sent. That matches the policy
    /// above (shutdown requests are not forwarded); the kill-command
    /// sender can still send them by number if ever needed.
    fn to_rustix(self) -> Option<rustix::process::Signal> {
        Some(match self {
            Self::Hup => rustix::process::Signal::HUP,
            Self::Int => rustix::process::Signal::INT,
            Self::Quit => rustix::process::Signal::QUIT,
            Self::Abrt => rustix::process::Signal::ABORT,
            Self::Usr1 => rustix::process::Signal::USR1,
            Self::Usr2 => rustix::process::Signal::USR2,
            Self::Term => rustix::process::Signal::TERM,
            Self::Kill => rustix::process::Signal::KILL,
            Self::Child => rustix::process::Signal::CHILD,
            Self::Pwr => rustix::process::Signal::POWER,
            Self::Halt | Self::Poweroff | Self::Reboot => return None,
        })
    }
}

fn rustix_signal(signal: Signal) -> io::Result<rustix::process::Signal> {
    signal.to_rustix().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is receive-only: rustix has no safe realtime-signal constructor",
                signal.name()
            ),
        )
    })
}

/// Sender backed by `kill(2)` through rustix's safe API. No fork/exec.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustixSender;

impl SignalSender for RustixSender {
    fn send(&self, pid: u32, signal: Signal) -> io::Result<()> {
        check_target(pid)?;
        rustix::process::kill_process(rustix_pid(pid)?, rustix_signal(signal)?)
            .map_err(io::Error::from)
    }

    fn send_group(&self, pgid: u32, signal: Signal) -> io::Result<()> {
        check_group_target(pgid)?;
        rustix::process::kill_process_group(rustix_pid(pgid)?, rustix_signal(signal)?)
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
            Signal::Pwr,
            Signal::Halt,
            Signal::Poweroff,
            Signal::Reboot,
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
            Signal::Pwr,
            Signal::Halt,
            Signal::Poweroff,
            Signal::Reboot,
        ] {
            assert_eq!(Signal::from_number(signal.number()), Some(signal));
            assert!(signal.name().starts_with("SIG"));
        }
        assert_eq!(Signal::from_number(0), None);
        assert_eq!(Signal::from_number(17), Some(Signal::Child));
        // Wire numbers a runtime/systemd actually sends (glibc RTMIN=34).
        assert_eq!(Signal::Pwr.number(), 30);
        assert_eq!(Signal::Halt.number(), 37);
        assert_eq!(Signal::Poweroff.number(), 38);
        assert_eq!(Signal::Reboot.number(), 39);
        assert_eq!(Signal::Halt.name(), "SIGRTMIN+3");
        assert_eq!(Signal::from_number(99), None);
        // Uncaught systemd RT signals stay uncaught, not half-emulated.
        assert_eq!(Signal::from_number(34), None);
        assert_eq!(Signal::from_number(40), None);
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
    fn shutdown_requests_terminate_supervisor_and_are_never_forwarded() {
        // SIGTERM/SIGINT (runtime stop), SIGPWR, and the systemd
        // halt/poweroff/reboot realtime signals all mean: graceful-stop
        // services with SIGTERM, then exit. None is forwarded as-is.
        for signal in [
            Signal::Term,
            Signal::Int,
            Signal::Quit,
            Signal::Pwr,
            Signal::Halt,
            Signal::Poweroff,
            Signal::Reboot,
        ] {
            assert!(signal.is_termination(), "{signal:?}");
        }
        for signal in [Signal::Pwr, Signal::Halt, Signal::Poweroff, Signal::Reboot] {
            assert_eq!(forwarded_signal(signal), None, "{signal:?}");
        }
        // SIGHUP forwards (container-init behaviour), it does not stop
        // the supervisor; USR1/USR2 likewise.
        for signal in [Signal::Hup, Signal::Usr1, Signal::Usr2] {
            assert!(!signal.is_termination(), "{signal:?}");
            assert_eq!(forwarded_signal(signal), Some(signal));
        }
        assert!(!Signal::Kill.is_termination());
        assert!(!Signal::Child.is_termination());
    }

    #[test]
    fn realtime_signals_are_receive_only_for_rustix_sender() {
        // Zero unsafe: rustix cannot construct a realtime Signal safely,
        // so sending one is a clean error, never a panic or a wrong
        // signal. (Target is a live child so the guard passes first.)
        let mut child = ProcCommand::new("/bin/sleep").arg("30").spawn().unwrap();
        for signal in [Signal::Halt, Signal::Poweroff, Signal::Reboot] {
            let error = RustixSender.send(child.id(), signal).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        child.kill().unwrap();
        child.wait().unwrap();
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
