//! Bounded subprocess output, multiplexed without blocking reader threads.
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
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

pub(crate) fn run(
    program: &str,
    args: &[&str],
    timeout: Duration,
    stdout_cap: usize,
) -> Result<Captured, String> {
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
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    let start = Instant::now();
    let mut child = command.spawn().map_err(|e| format!("{program}: {e}"))?;
    drop(command);

    let mut output = Captured::default();
    let mut errors = Captured::default();
    let mut status = None;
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
                Duration::from_millis(5).min(timeout.saturating_sub(start.elapsed())),
            );
        }
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_limits_output_and_times_out() {
        let output = run("seq", &["1", "50000"], Duration::from_secs(3), 16).unwrap();
        assert_eq!(output.bytes.len(), 16);
        assert!(output.truncated);
        let error = run("sleep", &["10"], Duration::from_millis(50), 16).unwrap_err();
        assert!(error.contains("timed out"));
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
