//! Bounded subprocess execution (std-only): no shell, null stdin, capped
//! output, hard wall-clock timeout. A hung `bootc`/`systemctl` must not
//! wedge the caller (and the deployment lock it holds) forever.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// Per-stream capture cap. Exceeding it is an error, never truncation:
/// a truncated `bootc status` must not be parsed as if it were whole.
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;
/// After the child exits, how long to wait for its pipes to close (a
/// grandchild can inherit them). Bounded so the caller still returns.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

type Captured = Result<Vec<u8>, String>;

/// Directories a root helper's own subprocess lookups may use —
/// the same fixed list the helper resolvers use.
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Effective uid is root, from `/proc/self/status`; unreadable
/// or unparsable counts as root (fail closed), matching the
/// helper resolvers whose programs run through here.
fn root_for_exec() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Pin the child's `PATH` to [`TRUSTED_PATH`] for a root run so
/// bootc/systemctl's own helper lookups cannot resolve through
/// an inherited, possibly spoofed, search path. Unprivileged
/// runs (including the unprivileged test-hook binaries callers
/// pass in) inherit `PATH` unchanged.
fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Receiver<Captured> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = match pipe {
            None => Ok(Vec::new()),
            Some(pipe) => {
                let mut buf = Vec::new();
                match pipe.take(MAX_OUTPUT + 1).read_to_end(&mut buf) {
                    Err(err) => Err(format!("cannot read output: {err}")),
                    Ok(_) if buf.len() as u64 > MAX_OUTPUT => {
                        Err(format!("output exceeds {MAX_OUTPUT} bytes"))
                    }
                    Ok(_) => Ok(buf),
                }
            }
        };
        // Receiver gone means the caller already gave up (timeout path).
        let _ = tx.send(result);
    });
    rx
}

fn collect(rx: &Receiver<Captured>, what: &str) -> Captured {
    rx.recv_timeout(DRAIN_GRACE)
        .map_err(|_| format!("{what} pipe still open after exit"))?
}

/// Best-effort cleanup on a path that already returns an error.
fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn label(program: &Path, args: &[&str]) -> String {
    std::iter::once(program.to_string_lossy().into_owned())
        .chain(args.iter().map(|arg| (*arg).to_owned()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Run `program args...` (argv only, never a shell) and capture both
/// streams. Spawn failure, wait failure, timeout and over-large output
/// are all `Err`; a nonzero exit is *not* (check `output.status`).
///
/// Known limit: on timeout only the direct child is killed. Signalling a
/// whole process group needs `kill(2)` on a negative pid (libc/unsafe, which
/// the workspace denies) or an external `kill` binary, and `process_group`
/// would also detach the child from the terminal's Ctrl-C. A grandchild
/// that outlives the kill keeps running; callers must therefore re-read
/// state after a timeout before trusting it (deployment.rs does), and rely
/// on bootc/ostree's own sysroot lock to serialise a straggler against the
/// compensating rollback. Upgrade this to group-kill if unsafe is ever
/// permitted for this crate.
pub fn run_bounded(program: &Path, args: &[&str], timeout: Duration) -> Result<Output, String> {
    run_bounded_inner(program, args, timeout, root_for_exec())
}

fn run_bounded_inner(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    root: bool,
) -> Result<Output, String> {
    let text = label(program, args);
    let mut command = Command::new(program);
    pin_child_path(&mut command, root);
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("cannot run {text}: {err}"))?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + timeout;
    let mut poll_attempt = 0u32;
    let status: ExitStatus = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_and_reap(&mut child);
                return Err(format!("{text} timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => {
                // Never sleep past the deadline: a hung child is
                // killed at the deadline, not up to one poll after it.
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(probe_poll_delay(poll_attempt).min(remaining));
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(err) => {
                kill_and_reap(&mut child);
                return Err(format!("cannot wait for {text}: {err}"));
            }
        }
    };
    Ok(Output {
        status,
        stdout: collect(&stdout, "stdout").map_err(|err| format!("{text}: {err}"))?,
        stderr: collect(&stderr, "stderr").map_err(|err| format!("{text}: {err}"))?,
    })
}

/// How long the wait loop sleeps between `try_wait` polls on attempt
/// `attempt` (0-based). Fast commands (`date`, `systemctl --failed`)
/// finish in well under a millisecond of child time, so the previous
/// flat 10ms poll made ~10ms the floor for every call: measured
/// 2026-12-27 on BITSoc, median 10.35ms for `/bin/true` through this
/// loop shape vs 0.50ms for a blocking wait. Backing off from 100us
/// doubling to the same 10ms cap (the scheme oxctl's `run_probe`
/// already uses) detects fast exits promptly — 0.67ms median in the
/// same measurement — while a long `bootc` run wakes no more often
/// than it did under the flat poll, and the worst-case detection
/// delay stays bounded by that same 10ms cap.
fn probe_poll_delay(attempt: u32) -> Duration {
    const FIRST: Duration = Duration::from_micros(100);
    const CAP: Duration = Duration::from_millis(10);
    FIRST
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(CAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SH: &str = "/bin/sh";

    #[test]
    fn root_child_path_is_pinned_to_trusted_dirs() {
        assert_eq!(TRUSTED_PATH, "/usr/bin:/bin:/usr/sbin:/sbin");
        let out = run_bounded_inner(
            Path::new(SH),
            &["-c", "printf %s \"$PATH\""],
            Duration::from_secs(10),
            true,
        )
        .unwrap();
        assert_eq!(out.stdout, TRUSTED_PATH.as_bytes());
        // Unprivileged: PATH is inherited, not pinned.
        if let Ok(inherited) = std::env::var("PATH") {
            let out = run_bounded_inner(
                Path::new(SH),
                &["-c", "printf %s \"$PATH\""],
                Duration::from_secs(10),
                false,
            )
            .unwrap();
            assert_eq!(out.stdout, inherited.as_bytes());
        }
    }

    #[test]
    fn captures_stdout_stderr_and_status() {
        let out = run_bounded(
            Path::new(SH),
            &["-c", "echo out; echo err >&2; exit 3"],
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"err\n");
    }

    #[test]
    fn stdin_is_null_so_prompts_cannot_hang() {
        let out = run_bounded(Path::new(SH), &["-c", "cat"], Duration::from_secs(10)).unwrap();
        assert!(out.status.success() && out.stdout.is_empty());
    }

    #[test]
    fn hung_child_is_killed_at_the_deadline() {
        let started = Instant::now();
        let err = run_bounded(
            Path::new(SH),
            &["-c", "exec sleep 30"],
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        // Killed at the 300ms deadline: not before it, and not a
        // whole flat poll (or worse) after it.
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn probe_poll_delay_backs_off_to_the_old_flat_poll() {
        // Fast commands are re-checked sub-millisecond at first...
        assert_eq!(probe_poll_delay(0), Duration::from_micros(100));
        assert!(probe_poll_delay(3) < Duration::from_millis(1));
        // ...the delay only ever grows...
        for attempt in 0..16 {
            assert!(probe_poll_delay(attempt) <= probe_poll_delay(attempt + 1));
        }
        // ...and it caps at the previous flat 10ms poll, so long
        // runs wake no more often than they used to.
        assert_eq!(probe_poll_delay(7), Duration::from_millis(10));
        assert_eq!(probe_poll_delay(u32::MAX), Duration::from_millis(10));
    }

    #[test]
    fn fast_child_is_not_held_to_the_old_flat_poll() {
        // Median of 9 instant exits: the flat 10ms poll put every
        // one of these at ~10ms; the backoff returns in ~1ms.
        let mut elapsed: Vec<Duration> = (0..9)
            .map(|_| {
                let started = Instant::now();
                let out =
                    run_bounded(Path::new(SH), &["-c", "exit 0"], Duration::from_secs(10)).unwrap();
                assert!(out.status.success());
                started.elapsed()
            })
            .collect();
        elapsed.sort();
        assert!(
            elapsed[4] < Duration::from_millis(8),
            "median fast-child latency {:?}",
            elapsed[4]
        );
    }

    #[test]
    fn missing_program_and_arguments_are_not_shell_interpreted() {
        let err =
            run_bounded(Path::new("/nonexistent/prog"), &[], Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("cannot run"), "{err}");
        // `;` and `$(...)` are literal arguments, not shell syntax.
        let out = run_bounded(
            Path::new("/bin/echo"),
            &["a;touch /nonexistent-x", "$(id)"],
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(out.stdout, b"a;touch /nonexistent-x $(id)\n");
    }
}
