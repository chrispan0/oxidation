//! A subset of sd_notify with injected watchdog time.

use crate::socket_activation::unlink_stale_socket;
use std::{
    fs,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    os::unix::{fs::MetadataExt, net::UnixDatagram},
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
    /// `EXTEND_TIMEOUT_USEC=`: push the start deadline out by this many
    /// microseconds from receipt.
    ExtendTimeout(u64),
}

/// Longest start-timeout extension honoured from one message (1 h).
/// Larger requests are clamped, not rejected.
pub const MAX_EXTEND_TIMEOUT: Duration = Duration::from_secs(60 * 60);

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
                ("EXTEND_TIMEOUT_USEC", value) => value
                    .parse()
                    .ok()
                    .filter(|&usec| usec > 0)
                    .map(NotifyEvent::ExtendTimeout),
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
    extended_until: Option<Instant>,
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
            NotifyEvent::ExtendTimeout(usec) => {
                let extension = Duration::from_micros(usec).min(MAX_EXTEND_TIMEOUT);
                // Only ever moves the deadline later.
                self.extended_until = self.extended_until.max(now.checked_add(extension));
            }
            NotifyEvent::Errno(_) | NotifyEvent::WatchdogUsec(_) => {}
        }
    }

    /// Start timeout: `timeout` from spawn, or later if `EXTEND_TIMEOUT_USEC`
    /// pushed it out. Never expires once READY was seen or when not spawned
    /// through [`NotifyState::spawned`].
    pub fn start_expired(&self, now: Instant, timeout: Duration) -> bool {
        if self.ready {
            return false;
        }
        let Some(deadline) = self.spawned_at.and_then(|at| at.checked_add(timeout)) else {
            return false;
        };
        now >= deadline.max(self.extended_until.unwrap_or(deadline))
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

/// One received notification datagram and its kernel-attested sender.
#[derive(Debug, PartialEq, Eq)]
pub struct NotifyDatagram {
    pub sender_pid: Option<u32>,
    pub events: Vec<NotifyEvent>,
}

pub struct NotifyServer {
    socket: UnixDatagram,
    path: PathBuf,
    /// (dev, inode) of the bound socket, so drop never removes a
    /// replacement bound at the same path.
    socket_identity: (u64, u64),
}

impl NotifyServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        unlink_stale_socket(path)?;
        let socket = UnixDatagram::bind(path)?;
        let metadata = fs::symlink_metadata(path)?;
        // Ask the kernel to attach sender credentials to every datagram so
        // the supervisor can attribute notifications to a process.
        rustix::net::sockopt::set_socket_passcred(&socket, true).map_err(io::Error::from)?;
        Ok(Self {
            socket,
            path: path.into(),
            socket_identity: (metadata.dev(), metadata.ino()),
        })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.socket.set_nonblocking(nonblocking)
    }

    /// Receive one datagram, ignoring who sent it. Prefer
    /// [`NotifyServer::recv`] wherever the sender matters.
    pub fn poll(&self) -> io::Result<Vec<NotifyEvent>> {
        Ok(self
            .recv()?
            .map(|datagram| datagram.events)
            .unwrap_or_default())
    }

    /// Receive one datagram with the kernel-reported sender PID
    /// (`SCM_CREDENTIALS`), translated into this PID namespace. `None`
    /// means nothing was pending. A truncated datagram yields no events.
    /// `sender_pid` is `None` when the kernel supplied no credentials, which
    /// callers must treat as unauthenticated.
    pub fn recv(&self) -> io::Result<Option<NotifyDatagram>> {
        let mut buffer = vec![0_u8; 65536];
        // One ucred cmsg is 32 bytes aligned; leave room for padding.
        let mut space = [MaybeUninit::<u8>::uninit(); 128];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
        let received = {
            let mut iov = [IoSliceMut::new(&mut buffer)];
            match rustix::net::recvmsg(
                &self.socket,
                &mut iov,
                &mut control,
                rustix::net::RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(received) => received,
                Err(error) => {
                    let error = io::Error::from(error);
                    return if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        Ok(None)
                    } else {
                        Err(error)
                    };
                }
            }
        };
        let mut sender_pid = None;
        for message in control.drain() {
            if let rustix::net::RecvAncillaryMessage::ScmCredentials(credentials) = message {
                sender_pid = u32::try_from(credentials.pid.as_raw_pid()).ok();
            }
        }
        let truncated = received
            .flags
            .intersects(rustix::net::ReturnFlags::TRUNC | rustix::net::ReturnFlags::CTRUNC);
        let events = if truncated {
            Vec::new()
        } else {
            parse_notify(&buffer[..received.bytes])
        };
        Ok(Some(NotifyDatagram { sender_pid, events }))
    }
}

impl Drop for NotifyServer {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            if (metadata.dev(), metadata.ino()) == self.socket_identity {
                let _ = fs::remove_file(&self.path);
            }
        }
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
    fn extend_timeout_parses_positive_values_only() {
        assert_eq!(
            parse_notify(b"EXTEND_TIMEOUT_USEC=2500000\nEXTEND_TIMEOUT_USEC=0\nEXTEND_TIMEOUT_USEC=-1\nEXTEND_TIMEOUT_USEC=x"),
            [NotifyEvent::ExtendTimeout(2_500_000)]
        );
    }

    #[test]
    fn start_deadline_extends_clamps_and_stops_at_ready() {
        let now = Instant::now();
        let timeout = Duration::from_millis(100);
        let mut state = NotifyState::spawned(now);
        assert!(!state.start_expired(now + Duration::from_millis(99), timeout));
        assert!(state.start_expired(now + timeout, timeout));
        // Extension is measured from receipt, not from spawn.
        let at = now + Duration::from_millis(50);
        state.apply(NotifyEvent::ExtendTimeout(1_000_000), at);
        assert!(!state.start_expired(at + Duration::from_millis(999), timeout));
        assert!(state.start_expired(at + Duration::from_secs(1), timeout));
        // A shorter later extension cannot pull the deadline back in.
        state.apply(NotifyEvent::ExtendTimeout(1), at);
        assert!(!state.start_expired(at + Duration::from_millis(999), timeout));
        // Absurd requests are clamped to MAX_EXTEND_TIMEOUT.
        state.apply(NotifyEvent::ExtendTimeout(u64::MAX), at);
        assert!(!state.start_expired(at + MAX_EXTEND_TIMEOUT - Duration::from_millis(1), timeout));
        assert!(state.start_expired(at + MAX_EXTEND_TIMEOUT, timeout));
        // READY ends the start phase for good; unarmed state never expires.
        state.apply(NotifyEvent::Ready, at);
        assert!(!state.start_expired(at + MAX_EXTEND_TIMEOUT * 2, timeout));
        assert!(!NotifyState::default().start_expired(now + MAX_EXTEND_TIMEOUT, timeout));
    }

    #[test]
    fn recv_reports_kernel_attested_sender_pid() {
        let temp = TempDir::new();
        let path = temp.0.join("notify");
        let server = NotifyServer::bind(&path).unwrap();
        server.set_nonblocking(true).unwrap();
        assert_eq!(server.recv().unwrap(), None);
        send_notify(&path, b"READY=1\nSTATUS=up").unwrap();
        let datagram = server.recv().unwrap().unwrap();
        assert_eq!(datagram.sender_pid, Some(std::process::id()));
        assert_eq!(
            datagram.events,
            [NotifyEvent::Ready, NotifyEvent::Status("up".into())]
        );
        assert_eq!(server.recv().unwrap(), None);
    }

    #[test]
    fn drop_removes_only_its_own_socket() {
        let temp = TempDir::new();
        let path = temp.0.join("notify");
        drop(NotifyServer::bind(&path).unwrap());
        assert!(!path.exists());
        // An old server dropped after its path was replaced leaves the
        // replacement in place.
        let old = NotifyServer::bind(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = NotifyServer::bind(&path).unwrap();
        drop(old);
        assert!(path.exists());
        drop(replacement);
        assert!(!path.exists());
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
