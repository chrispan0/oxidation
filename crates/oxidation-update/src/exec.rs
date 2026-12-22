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
    let text = label(program, args);
    let mut child = Command::new(program)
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
