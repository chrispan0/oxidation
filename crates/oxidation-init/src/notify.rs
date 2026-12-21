//! A subset of sd_notify with injected watchdog time.

use crate::socket_activation::unlink_stale_socket;
use std::{
    fs, io,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyEvent {
    Ready,
    Watchdog,
    Stopping,
    Status(String),
    MainPid(u32),
    Errno(i32),
    WatchdogUsec(u64),
}

pub fn parse_notify(payload: &[u8]) -> Vec<NotifyEvent> {
    payload
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let (key, value) = std::str::from_utf8(line).ok()?.split_once('=')?;
            match (key, value) {
                ("READY", "1") => Some(NotifyEvent::Ready),
                ("WATCHDOG", "1") => Some(NotifyEvent::Watchdog),
                ("STOPPING", "1") => Some(NotifyEvent::Stopping),
                ("STATUS", value) => Some(NotifyEvent::Status(value.into())),
                ("MAINPID", value) => value
                    .parse()
                    .ok()
                    .filter(|&pid| pid > 0)
                    .map(NotifyEvent::MainPid),
                ("ERRNO", value) => value
                    .parse()
                    .ok()
                    .filter(|&errno| errno >= 0)
                    .map(NotifyEvent::Errno),
                ("WATCHDOG_USEC", value) => value.parse().ok().map(NotifyEvent::WatchdogUsec),
                _ => None,
            }
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct NotifyState {
    pub ready: bool,
    pub stopping: bool,
    pub status: Option<String>,
    pub main_pid: Option<u32>,
    pub last_watchdog_ping: Option<Instant>,
    ready_at: Option<Instant>,
    spawned_at: Option<Instant>,
}

impl NotifyState {
    /// An explicitly armed state uses spawn time as the initial deadline base.
    /// A default state waits for READY or the first watchdog ping before arming.
    pub fn spawned(now: Instant) -> Self {
        Self {
            spawned_at: Some(now),
            ..Self::default()
        }
    }

    pub fn apply(&mut self, event: NotifyEvent, now: Instant) {
        match event {
            NotifyEvent::Ready => {
                self.ready = true;
                self.ready_at.get_or_insert(now);
            }
            NotifyEvent::Watchdog => self.last_watchdog_ping = Some(now),
            NotifyEvent::Stopping => self.stopping = true,
            NotifyEvent::Status(status) => self.status = Some(status),
            NotifyEvent::MainPid(pid) => self.main_pid = Some(pid),
            NotifyEvent::Errno(_) | NotifyEvent::WatchdogUsec(_) => {}
        }
    }

    /// First READY and subsequent pings extend the deadline. The configured
    /// timeout remains authoritative even when a child reports WATCHDOG_USEC.
    pub fn watchdog_expired(&self, now: Instant, timeout: Duration) -> bool {
        self.spawned_at
            .max(self.ready_at)
            .max(self.last_watchdog_ping)
            .is_some_and(|base| now.saturating_duration_since(base) >= timeout)
    }
}

pub struct NotifyServer {
    socket: UnixDatagram,
    path: PathBuf,
}

impl NotifyServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        unlink_stale_socket(path)?;
        Ok(Self {
            socket: UnixDatagram::bind(path)?,
            path: path.into(),
        })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.socket.set_nonblocking(nonblocking)
    }

    pub fn poll(&self) -> io::Result<Vec<NotifyEvent>> {
        let mut buffer = [0; 65536];
        match self.socket.recv(&mut buffer) {
            Ok(size) => Ok(parse_notify(&buffer[..size])),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for NotifyServer {
    fn drop(&mut self) {
        let _ = unlink_stale_socket(&self.path);
    }
}

/// Use a unique temporary filesystem address as a portable std-only autobind
/// substitute, then remove it when the send finishes.
pub fn send_notify(socket_path: &Path, payload: &[u8]) -> io::Result<()> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let directory = loop {
        let path = std::env::temp_dir().join(format!(
            "ox-notify-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&path) {
            Ok(()) => break path,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let path = directory.join("client");
    let result = (|| {
        let socket = UnixDatagram::bind(&path)?;
        socket.connect(socket_path)?;
        socket.send(payload)?;
        Ok(())
    })();
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(directory);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn parses_events_and_ignores_malformed_lines() {
        assert_eq!(
            parse_notify(b"READY=1\nWATCHDOG=1\nSTOPPING=1\nSTATUS=waiting=ok\nMAINPID=42\nERRNO=2\nWATCHDOG_USEC=5000\nREADY=0\nMAINPID=abc\nERRNO=-1\nUNKNOWN=1\nBAD\nSTATUS=\xff"),
            [NotifyEvent::Ready, NotifyEvent::Watchdog, NotifyEvent::Stopping, NotifyEvent::Status("waiting=ok".into()), NotifyEvent::MainPid(42), NotifyEvent::Errno(2), NotifyEvent::WatchdogUsec(5000)]
        );
    }

    #[test]
    fn state_and_watchdog_deadlines() {
        let now = Instant::now();
        let timeout = Duration::from_millis(100);
        let mut state = NotifyState::default();
        assert!(!state.watchdog_expired(now + timeout, timeout));
        assert!(NotifyState::spawned(now).watchdog_expired(now + timeout, timeout));
        state.apply(NotifyEvent::Ready, now);
        state.apply(NotifyEvent::Status("ready".into()), now);
        state.apply(NotifyEvent::MainPid(42), now);
        assert!(state.ready);
        assert_eq!(state.status.as_deref(), Some("ready"));
        assert_eq!(state.main_pid, Some(42));
        assert!(!state.watchdog_expired(now + Duration::from_millis(99), timeout));
        assert!(state.watchdog_expired(now + timeout, timeout));
        let ping = now + Duration::from_millis(80);
        state.apply(NotifyEvent::Watchdog, ping);
        assert!(!state.watchdog_expired(now + timeout, timeout));
        assert!(state.watchdog_expired(ping + timeout, timeout));
        state.apply(NotifyEvent::Stopping, ping);
        assert!(state.stopping);
    }

    #[test]
    fn datagram_roundtrip_and_timeout() {
        let temp = TempDir::new();
        let path = temp.0.join("notify");
        let server = NotifyServer::bind(&path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        send_notify(&path, b"READY=1").unwrap();
        assert_eq!(server.poll().unwrap(), [NotifyEvent::Ready]);
        assert!(server.poll().unwrap().is_empty());
    }
}
