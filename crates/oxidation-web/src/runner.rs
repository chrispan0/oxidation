//! Bounded subprocess output, multiplexed without blocking reader threads.
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub(crate) struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

impl Captured {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }

    fn drain(&mut self, stream: &mut UnixStream, cap: usize) -> io::Result<Drain> {
        let mut buf = [0; 8192];
        match stream.read(&mut buf) {
            Ok(0) => Ok(Drain::Closed),
            Ok(n) => {
                let keep = n.min(cap.saturating_sub(self.bytes.len()));
                self.bytes.extend_from_slice(&buf[..keep]);
                self.truncated |= keep < n;
                Ok(Drain::Read)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Drain::Pending),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(Drain::Read),
            Err(e) => Err(e),
        }
    }
}

#[derive(PartialEq, Eq)]
enum Drain {
    Read,
    Pending,
    Closed,
}

/// Directories a root run may take bare-name helpers
/// (`systemctl`, `journalctl`, `bootc`, `df`) from, in order —
/// the same fixed list oxidation-fw and this crate's mutation
/// executor use. The shipped unit is DynamicUser, but a manual
/// root start must not resolve helpers through a spoofed
/// inherited `PATH` either.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Effective uid is root, from `/proc/self/status`; unreadable or
/// unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve `program` to the path that will be exec'd. A program
/// already carrying a path separator (the mutation executor's
/// trusted absolute paths) is used as given. A bare name as root
/// takes the first existing candidate in [`TRUSTED_DIRS`] only
/// and fails closed when none exists; unprivileged it stays a
/// plain `PATH` lookup, as before. `exists` is the test seam.
fn resolve_program(
    program: &str,
    root: bool,
    exists: impl Fn(&std::path::Path) -> bool,
) -> Result<String, String> {
    if program.contains('/') || !root {
        return Ok(program.to_owned());
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| std::path::Path::new(dir).join(program))
        .find(|candidate| exists(candidate))
        .map(|candidate| candidate.to_string_lossy().into_owned())
        .ok_or_else(|| {
            format!(
                "{program} not found in a trusted system directory; \
                 refusing to resolve it from PATH as root"
            )
        })
}

/// Whether `program` would resolve under the same rule [`run`]
/// execs with: root takes [`TRUSTED_DIRS`] only, unprivileged
/// takes the inherited `PATH`. Presence probes must use this,
/// not a raw `PATH` scan, or a root start would report a helper
/// present from a directory it then refuses to exec from (and
/// absent when only a trusted directory supplies it).
pub(crate) fn program_available(program: &str) -> bool {
    program_available_in(
        program,
        euid_is_root(),
        std::env::var_os("PATH").as_deref(),
        |candidate| {
            candidate
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        },
    )
}

fn program_available_in(
    program: &str,
    root: bool,
    path_var: Option<&OsStr>,
    is_executable: impl Fn(&std::path::Path) -> bool,
) -> bool {
    if program.contains('/') {
        return is_executable(std::path::Path::new(program));
    }
    if root {
        return TRUSTED_DIRS
            .iter()
            .any(|dir| is_executable(&std::path::Path::new(dir).join(program)));
    }
    let path_var = path_var.unwrap_or_else(|| OsStr::new("/bin:/usr/bin"));
    std::env::split_paths(path_var).any(|dir| is_executable(&dir.join(program)))
}

pub(crate) fn run(
    program: &str,
    args: &[&str],
    timeout: Duration,
    stdout_cap: usize,
) -> Result<Captured, String> {
    let root = euid_is_root();
    let resolved = resolve_program(program, root, |candidate| candidate.is_file())?;
    let program = resolved.as_str();
    let socket = || -> io::Result<_> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        Ok((reader, Stdio::from(OwnedFd::from(writer))))
    };
    let (mut stdout, out) = socket().map_err(|e| format!("{program}: {e}"))?;
    let (mut stderr, err) = socket().map_err(|e| format!("{program}: {e}"))?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("NO_COLOR", "1")
        .env("PAGER", "cat")
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err);
    if root {
        // Pin the child's PATH too: the helper's own lookups must
        // not inherit a spoofed search path.
        command.env("PATH", TRUSTED_DIRS.join(":"));
    } else if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    let start = Instant::now();
    let mut child = command.spawn().map_err(|e| format!("{program}: {e}"))?;
    drop(command);

    let mut output = Captured::default();
    let mut errors = Captured::default();
    let mut status = None;
    let mut poll_attempt = 0u32;
    let result = loop {
        if start.elapsed() >= timeout {
            break Err(format!("{program} timed out after {}s", timeout.as_secs()));
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(exit) => status = exit,
                Err(e) => break Err(format!("{program}: {e}")),
            }
        }
        let (out_state, err_state) = match (
            output.drain(&mut stdout, stdout_cap),
            errors.drain(&mut stderr, 4096),
        ) {
            (Ok(out), Ok(err)) => (out, err),
            (Err(e), _) | (_, Err(e)) => break Err(format!("{program}: {e}")),
        };
        // Once the child exits, consume buffered bytes without waiting for
        // any descendant that may still hold the output descriptors open.
        if let Some(exit) = status {
            if out_state != Drain::Read && err_state != Drain::Read {
                break if exit.success() {
                    Ok(output)
                } else {
                    let stderr = errors.text();
                    let detail = stderr.trim();
                    if detail.is_empty() {
                        Err(format!("{program}: {exit}"))
                    } else {
                        Err(format!("{program}: {exit}: {detail}"))
                    }
                };
            }
        }
        if out_state != Drain::Read && err_state != Drain::Read {
            std::thread::sleep(
                runner_poll_delay(poll_attempt).min(timeout.saturating_sub(start.elapsed())),
            );
            poll_attempt = poll_attempt.saturating_add(1);
        } else {
            // Output is flowing; the child is likely near exit, so
            // restart the backoff instead of sleeping a full cap
            // interval after the last bytes arrive.
            poll_attempt = 0;
        }
    };
    if status.is_none() {
        let _ = child.kill();
        reap_detached(child);
    }
    result
}

/// How long `run` sleeps between `try_wait`/drain polls on attempt
/// `attempt` (0-based). The helpers this runs (`systemctl`,
/// `journalctl`, `bootc`, `df`) often finish in a few milliseconds,
/// so the previous flat 5ms poll roughly doubled a fast helper's
/// cost on the request path: measured 2026-12-27 on BITSoc with an
/// interleaved loop-shape harness (median of 201), `/bin/true`
/// through a flat 5ms poll took 5.38ms vs 0.70ms backing off from
/// 100us doubling to the same 5ms cap (the scheme the agent/update
/// probe loops already use). A slow or hung helper still wakes no
/// more often than before, the sleep stays clamped to the remaining
/// timeout, and the timeout itself is unchanged.
fn runner_poll_delay(attempt: u32) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(5))
}

/// Cap on detached reaper threads, so a flood of timed-out children
/// cannot grow threads without bound either.
const MAX_REAPERS: usize = 32;
static PENDING_REAPERS: AtomicUsize = AtomicUsize::new(0);

/// Reap a killed child off the request path. `wait()` here could
/// block indefinitely when the child is in uninterruptible sleep
/// (D state, e.g. `df` on a hung hard-mounted NFS share): kill is
/// queued but not delivered until the kernel I/O finishes, and the
/// HTTP worker (one of a fixed pool) would stay held past the
/// timeout. A detached thread waits instead; past the cap the child
/// is dropped unreaped (a zombie until process exit, which is
/// cheaper than another blocked thread) rather than blocking here.
fn reap_detached(mut child: Child) {
    if PENDING_REAPERS.fetch_add(1, Ordering::SeqCst) >= MAX_REAPERS {
        PENDING_REAPERS.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("oxidation-web-reaper".into())
        .spawn(move || {
            let _ = child.wait();
            PENDING_REAPERS.fetch_sub(1, Ordering::SeqCst);
        });
    if spawned.is_err() {
        PENDING_REAPERS.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_resolves_bare_helpers_from_trusted_dirs_only() {
        assert_eq!(
            resolve_program("systemctl", true, |candidate| {
                candidate == std::path::Path::new("/usr/bin/systemctl")
            })
            .unwrap(),
            "/usr/bin/systemctl"
        );
        // No trusted candidate as root: fail closed, never PATH.
        assert!(resolve_program("systemctl", true, |_| false).is_err());
        // Absolute programs (mutation executor) pass through.
        assert_eq!(
            resolve_program("/usr/bin/systemctl", true, |_| false).unwrap(),
            "/usr/bin/systemctl"
        );
        // Unprivileged bare name: plain PATH lookup, unchanged.
        assert_eq!(
            resolve_program("systemctl", false, |_| false).unwrap(),
            "systemctl"
        );
    }

    #[test]
    fn program_available_matches_the_exec_resolution_rule() {
        let hostile = std::ffi::OsString::from("/tmp/evil:/usr/sbin");
        let exec = |candidate: &std::path::Path| {
            candidate == std::path::Path::new("/tmp/evil/bootc")
                || candidate == std::path::Path::new("/usr/sbin/bootc")
        };
        // Root: the trusted copy counts, the hostile PATH copy
        // alone would not.
        assert!(program_available_in("bootc", true, Some(&hostile), exec));
        assert!(!program_available_in("bootc", true, Some(&hostile), |c| {
            c == std::path::Path::new("/tmp/evil/bootc")
        }));
        // Unprivileged: plain PATH presence, as before.
        assert!(program_available_in("bootc", false, Some(&hostile), exec));
        assert!(!program_available_in("bootc", false, None, |_| false));
    }

    #[test]
    fn runner_poll_delay_backs_off_to_the_old_flat_poll() {
        assert_eq!(runner_poll_delay(0), Duration::from_micros(100));
        assert!(runner_poll_delay(3) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(runner_poll_delay(attempt) <= runner_poll_delay(attempt + 1));
            assert!(runner_poll_delay(attempt) <= Duration::from_millis(5));
        }
        assert_eq!(runner_poll_delay(6), Duration::from_millis(5));
        assert_eq!(runner_poll_delay(u32::MAX), Duration::from_millis(5));
    }

    #[test]
    fn fast_child_is_not_held_to_the_old_flat_poll() {
        // Median of 9 instant exits: the flat 5ms poll put every
        // one at ~5ms (5.38ms median measured 2026-12-27 on
        // BITSoc); the backoff detects exit in well under that.
        let mut samples: Vec<Duration> = (0..9)
            .map(|_| {
                let start = Instant::now();
                run("true", &[], Duration::from_secs(3), 16).unwrap();
                start.elapsed()
            })
            .collect();
        samples.sort();
        assert!(
            samples[4] < Duration::from_millis(4),
            "median fast-child run took {:?}",
            samples[4]
        );
    }

    #[test]
    fn command_limits_output_and_times_out() {
        let output = run("seq", &["1", "50000"], Duration::from_secs(3), 16).unwrap();
        assert_eq!(output.bytes.len(), 16);
        assert!(output.truncated);
        let error = run("sleep", &["10"], Duration::from_millis(50), 16).unwrap_err();
        assert!(error.contains("timed out"));
    }

    #[test]
    fn timeout_returns_without_waiting_for_cleanup() {
        // Regression: cleanup called child.wait() on the request
        // path, so a child that could not die promptly (D state on
        // hung NFS) held the HTTP worker past the timeout. The
        // timeout error must return promptly and the detached
        // reaper must drain once the killed child exits.
        let start = Instant::now();
        let error = run("sleep", &["30"], Duration::from_millis(50), 16).unwrap_err();
        assert!(error.contains("timed out"));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout path blocked for {:?}",
            start.elapsed()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while PENDING_REAPERS.load(Ordering::SeqCst) > 0 {
            assert!(Instant::now() < deadline, "reaper did not drain");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn command_reports_missing_and_nonzero() {
        let timeout = Duration::from_secs(1);
        assert!(run("/no/oxidation-test-command", &[], timeout, 16).is_err());
        assert!(run("false", &[], timeout, 16)
            .unwrap_err()
            .contains("exit status"));
    }
}
