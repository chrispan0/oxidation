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
    let status: ExitStatus = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_and_reap(&mut child);
                return Err(format!("{text} timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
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
        assert!(started.elapsed() < Duration::from_secs(10));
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
