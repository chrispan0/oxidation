//! Supervisor control transport over a Unix stream socket. This protocol
//! provides local same-UID access (with a root exception). It has no
//! D-Bus, systemctl or polkit integration. The supervisor must check that
//! a REGISTER peer PID matches the service child PID before registering it.
//!
//! Each connection sends one ASCII request terminated by LF, at most 512
//! bytes including LF. Commands are PING, STATUS, REGISTER <service>,
//! REQUESTFD <service>, and PASSFD <service> <fdname>. PASSFD carries
//! one SCM_RIGHTS descriptor with its request bytes. Other commands
//! carry none.
//!
//! Replies are one line, "OK ...\n" or "ERR <msg>\n". A REQUESTFD success
//! can carry one descriptor. After "OK registered <service>\n", the
//! connection becomes the service's inbox. Each forwarded descriptor
//! arrives with "FD <fdname>\n" and one SCM_RIGHTS descriptor.
//! Bind the socket in a directory controlled by the supervisor.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, Write},
    os::{
        fd::{BorrowedFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    activation::{recv_message, send_fds, validate_fd_name, MAX_FD_PAYLOAD},
    socket_activation::unlink_stale_socket,
};

pub const MAX_CONTROL_LINE: usize = 512;
const MAX_ACCEPTS_PER_POLL: usize = 8;
const MAX_PENDING: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    Ping,
    Status,
    Register { service: String },
    RequestFd { service: String },
    PassFd { service: String, fd_name: String },
}

#[derive(Debug)]
pub struct ControlRequest {
    pub command: ControlCommand,
    pub fds: Vec<OwnedFd>,
    pub peer_pid: u32,
    pub peer_uid: u32,
    pub stream: UnixStream,
}

impl ControlRequest {
    pub fn reply_ok(&mut self, msg: &str) -> io::Result<()> {
        send_reply(&mut self.stream, "OK", msg, None)
    }

    pub fn reply_err(&mut self, msg: &str) -> io::Result<()> {
        send_reply(&mut self.stream, "ERR", msg, None)
    }

    pub fn reply_ok_with_fd(&mut self, msg: &str, fd: BorrowedFd<'_>) -> io::Result<()> {
        send_reply(&mut self.stream, "OK", msg, Some(fd))
    }
}

fn send_reply(
    stream: &mut UnixStream,
    status: &str,
    msg: &str,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    let mut line = format!("{status} ");
    for ch in msg.chars() {
        let ch = if ch == '\n' || ch == '\r' { ' ' } else { ch };
        if line.len() + ch.len_utf8() >= MAX_FD_PAYLOAD {
            break;
        }
        line.push(ch);
    }
    line.push('\n');
    match fd {
        Some(fd) => send_fds(stream, line.as_bytes(), &[fd]).map(|_| ()),
        None => stream.write_all(line.as_bytes()),
    }
}

struct PendingRequest {
    stream: UnixStream,
    peer: rustix::net::UCred,
    accepted_at: Instant,
    line: Vec<u8>,
    fds: Vec<OwnedFd>,
}

impl PendingRequest {
    fn read_command(&mut self) -> io::Result<Option<ControlCommand>> {
        let message = recv_message(
            &self.stream,
            MAX_CONTROL_LINE - self.line.len(),
            1 - self.fds.len(),
        );
        let message = match message {
            Ok(message) => message,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        self.line.extend(message.payload);
        self.fds.extend(message.fds);
        if !self.line.contains(&b'\n') && self.line.len() < MAX_CONTROL_LINE {
            return Ok(None);
        }
        let command = parse_control_line(&self.line)?;
        let expected_fds = usize::from(matches!(command, ControlCommand::PassFd { .. }));
        if self.fds.len() != expected_fds {
            return Err(invalid_data("wrong descriptor count for control command"));
        }
        Ok(Some(command))
    }
}

pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    socket_identity: (u64, u64),
    pending: VecDeque<PendingRequest>,
    registered: HashMap<String, UnixStream>,
}

impl ControlServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        unlink_stale_socket(path)?;
        let listener = UnixListener::bind(path)?;
        let metadata = fs::symlink_metadata(path)?;
        let server = Self {
            listener,
            path: path.to_owned(),
            socket_identity: (metadata.dev(), metadata.ino()),
            pending: VecDeque::new(),
            registered: HashMap::new(),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        server.listener.set_nonblocking(true)?;
        Ok(server)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn poll(&mut self) -> Vec<ControlRequest> {
        self.accept_pending();
        let mut requests = Vec::new();
        // Each pending connection gets one recvmsg attempt per tick.
        for _ in 0..self.pending.len() {
            let mut pending = self.pending.pop_front().expect("pending connection");
            if pending.accepted_at.elapsed() >= REQUEST_TIMEOUT {
                let _ = send_reply(&mut pending.stream, "ERR", "request timed out", None);
                continue;
            }
            match pending.read_command() {
                Ok(Some(command)) => requests.push(ControlRequest {
                    command,
                    fds: pending.fds,
                    peer_pid: pending.peer.pid.as_raw_pid() as u32,
                    peer_uid: pending.peer.uid.as_raw(),
                    stream: pending.stream,
                }),
                Ok(None) => self.pending.push_back(pending),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error) => {
                    let _ = send_reply(&mut pending.stream, "ERR", &error.to_string(), None);
                }
            }
        }
        requests
    }

    fn accept_pending(&mut self) {
        let uid = rustix::process::getuid();
        for _ in 0..MAX_ACCEPTS_PER_POLL {
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if stream.set_nonblocking(true).is_err() {
                continue;
            }
            let peer = match rustix::net::sockopt::socket_peercred(&stream) {
                Ok(peer) if peer.uid == uid || peer.uid.as_raw() == 0 => peer,
                _ => {
                    let _ = send_reply(&mut stream, "ERR", "unauthorized peer", None);
                    continue;
                }
            };
            if self.pending.len() >= MAX_PENDING {
                let _ = send_reply(&mut stream, "ERR", "too many pending requests", None);
                continue;
            }
            self.pending.push_back(PendingRequest {
                stream,
                peer,
                accepted_at: Instant::now(),
                line: Vec::new(),
                fds: Vec::new(),
            });
        }
    }

    pub fn register(&mut self, service: &str, stream: UnixStream) {
        self.registered.insert(service.to_owned(), stream);
    }

    pub fn unregister(&mut self, service: &str) {
        self.registered.remove(service);
    }

    pub fn is_registered(&self, service: &str) -> bool {
        self.registered.contains_key(service)
    }

    /// Forward one descriptor to a registered inbox. The inbox stream
    /// is non-blocking, so a service that stops reading eventually
    /// makes this fail with WouldBlock and drops its registration
    /// rather than stalling the supervisor. Note the first send after
    /// the peer has closed can succeed into the void; the registration
    /// is dropped on the first send that does fail.
    pub fn forward_fd(
        &mut self,
        service: &str,
        fd_name: &str,
        fd: BorrowedFd<'_>,
    ) -> io::Result<()> {
        validate_fd_name(fd_name)?;
        let stream = self.registered.get(service).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "service has no registered fd inbox",
            )
        })?;
        let result = send_fds(stream, format!("FD {fd_name}\n").as_bytes(), &[fd]).map(|_| ());
        if result.is_err() {
            self.unregister(service);
        }
        result
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            if (metadata.dev(), metadata.ino()) == self.socket_identity {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Parses a complete request, including its LF terminator.
pub fn parse_control_line(line: &[u8]) -> io::Result<ControlCommand> {
    if line.len() > MAX_CONTROL_LINE {
        return Err(invalid_data("control request exceeds line limit"));
    }
    let Some(line) = line.strip_suffix(b"\n") else {
        return Err(invalid_data("missing newline within control line limit"));
    };
    if !line.iter().all(|byte| matches!(byte, b' '..=b'~')) {
        return Err(invalid_data("control request must use printable ASCII"));
    }
    let line = std::str::from_utf8(line).map_err(|_| invalid_data("invalid control request"))?;
    let mut words = line.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("PING"), None, None, None) => Ok(ControlCommand::Ping),
        (Some("STATUS"), None, None, None) => Ok(ControlCommand::Status),
        (Some("REGISTER"), Some(service), None, None) => Ok(ControlCommand::Register {
            service: parse_service(service)?,
        }),
        (Some("REQUESTFD"), Some(service), None, None) => Ok(ControlCommand::RequestFd {
            service: parse_service(service)?,
        }),
        (Some("PASSFD"), Some(service), Some(fd_name), None) => {
            validate_fd_name(fd_name)?;
            Ok(ControlCommand::PassFd {
                service: parse_service(service)?,
                fd_name: fd_name.to_owned(),
            })
        }
        _ => Err(invalid_data("invalid control command or argument count")),
    }
}

fn parse_service(service: &str) -> io::Result<String> {
    // Same rule (and length limit) as the supervisor's service names, so
    // empty, traversal-shaped or unaddressable names are refused before
    // any lookup; a maximal name still fits MAX_CONTROL_LINE.
    if !crate::cgroup::valid_service_name(service) {
        return Err(invalid_data("invalid service name"));
    }
    Ok(service.to_owned())
}

#[derive(Debug)]
pub struct ControlReply {
    pub payload: String,
    pub fds: Vec<OwnedFd>,
}

pub fn control_request(
    path: &Path,
    line: &str,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<ControlReply> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    let line = format!("{}\n", line.strip_suffix('\n').unwrap_or(line));
    match fd {
        Some(fd) => {
            send_fds(&stream, line.as_bytes(), &[fd])?;
        }
        None => stream.write_all(line.as_bytes())?,
    }
    read_reply(&stream, MAX_FD_PAYLOAD, 1)
}

pub fn register_for_fds(path: &Path, service: &str) -> io::Result<UnixStream> {
    let line = format!("REGISTER {service}\n");
    parse_control_line(line.as_bytes())?;
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.write_all(line.as_bytes())?;
    // Read one byte per recvmsg so the first inbox descriptor stays queued.
    let reply = read_reply(&stream, 1, 0)?;
    if reply.payload != format!("OK registered {service}\n") {
        return Err(invalid_data("invalid registration reply"));
    }
    stream.set_read_timeout(None)?;
    Ok(stream)
}

fn read_reply(stream: &UnixStream, chunk_size: usize, max_fds: usize) -> io::Result<ControlReply> {
    let mut payload = Vec::new();
    let mut fds = Vec::new();
    while payload.len() < MAX_FD_PAYLOAD {
        let capacity = chunk_size.min(MAX_FD_PAYLOAD - payload.len());
        let received = recv_message(stream, capacity, max_fds - fds.len())?;
        if let Some(newline) = received.payload.iter().position(|&byte| byte == b'\n') {
            if newline + 1 != received.payload.len() {
                return Err(invalid_data("trailing bytes after control reply"));
            }
        }
        payload.extend(received.payload);
        fds.extend(received.fds);
        if payload.ends_with(b"\n") {
            let payload = String::from_utf8(payload)
                .map_err(|_| invalid_data("control reply is not UTF-8"))?;
            if let Some(msg) = payload.strip_prefix("ERR ") {
                return Err(io::Error::other(msg.trim_end_matches('\n')));
            }
            if !payload.starts_with("OK ") {
                return Err(invalid_data("invalid control reply status"));
            }
            return Ok(ControlReply { payload, fds });
        }
    }
    Err(invalid_data("control reply exceeds line limit"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activation::recv_fds, test_support::TempDir};
    use std::{fs::File, io::Read, os::fd::AsFd, thread};

    fn server() -> (TempDir, ControlServer) {
        let dir = TempDir::new();
        let server = ControlServer::bind(&dir.0.join("control.sock")).unwrap();
        (dir, server)
    }

    fn wait_for_request(server: &mut ControlServer) -> ControlRequest {
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        loop {
            if let Some(request) = server.poll().pop() {
                return request;
            }
            assert!(Instant::now() < deadline, "no request before deadline");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn test_file(dir: &TempDir) -> File {
        let path = dir.0.join("passed.txt");
        fs::write(&path, "descriptor contents").unwrap();
        File::open(path).unwrap()
    }

    fn assert_file_contents(fd: OwnedFd) {
        let mut contents = String::new();
        File::from(fd).read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "descriptor contents");
    }

    #[test]
    fn parses_all_commands_and_rejects_invalid_arguments() {
        for (line, expected) in [
            ("PING\n", ControlCommand::Ping),
            ("STATUS\n", ControlCommand::Status),
            (
                "REGISTER web.service\n",
                ControlCommand::Register {
                    service: "web.service".into(),
                },
            ),
            (
                "REQUESTFD web.service\n",
                ControlCommand::RequestFd {
                    service: "web.service".into(),
                },
            ),
            (
                "PASSFD web.service http\n",
                ControlCommand::PassFd {
                    service: "web.service".into(),
                    fd_name: "http".into(),
                },
            ),
        ] {
            assert_eq!(parse_control_line(line.as_bytes()).unwrap(), expected);
        }
        // The longest name the unit parsers accept reaches every command.
        let longest = "s".repeat(247);
        for line in [
            format!("REGISTER {longest}\n"),
            format!("REQUESTFD {longest}\n"),
            format!("PASSFD {longest} http\n"),
        ] {
            assert!(parse_control_line(line.as_bytes()).is_ok(), "{line:?}");
        }
        for line in [
            "PING extra\n",
            "PING",
            "PING\nSTATUS\n",
            "REQUESTFD\n",
            "REGISTER \n",
            "REGISTER web\tservice\n",
            "REGISTER café\n",
            "PASSFD web bad:name\n",
            "PASSFD web http extra\n",
            &format!("REGISTER {}\n", "s".repeat(248)),
            "REGISTER ../etc\n",
            "REQUESTFD ..\n",
            "REQUESTFD a/b\n",
            "PASSFD ../web http\n",
            "REGISTER web*\n",
        ] {
            assert!(parse_control_line(line.as_bytes()).is_err(), "{line:?}");
        }
    }

    #[test]
    fn ping_uses_client_helper_and_exposes_peer_credentials() {
        let (_dir, mut server) = server();
        let path = server.path().to_owned();
        let client = thread::spawn(move || control_request(&path, "PING", None));
        let mut request = wait_for_request(&mut server);
        assert_eq!(request.command, ControlCommand::Ping);
        assert_eq!(request.peer_pid, std::process::id());
        assert_eq!(request.peer_uid, rustix::process::getuid().as_raw());
        assert!(request.fds.is_empty());
        request.reply_ok("pong\r\nready").unwrap();
        let reply = client.join().unwrap().unwrap();
        assert_eq!(reply.payload, "OK pong  ready\n");
        assert!(reply.fds.is_empty());
    }

    #[test]
    fn passfd_survives_a_fragmented_request() {
        let (dir, mut server) = server();
        let file = test_file(&dir);
        let mut client = UnixStream::connect(server.path()).unwrap();
        client.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
        send_fds(&client, b"PASSFD web h", &[file.as_fd()]).unwrap();
        assert!(server.poll().is_empty());
        client.write_all(b"ttp\n").unwrap();

        let mut request = wait_for_request(&mut server);
        assert_eq!(
            request.command,
            ControlCommand::PassFd {
                service: "web".into(),
                fd_name: "http".into()
            }
        );
        assert_eq!(request.fds.len(), 1);
        assert_file_contents(request.fds.pop().unwrap());
        request.reply_ok("passed").unwrap();
        assert_eq!(
            read_reply(&client, MAX_FD_PAYLOAD, 0).unwrap().payload,
            "OK passed\n"
        );
    }

    #[test]
    fn register_reply_leaves_forwarded_descriptor_in_the_inbox() {
        let (dir, mut server) = server();
        let file = test_file(&dir);
        let path = server.path().to_owned();
        let client = thread::spawn(move || register_for_fds(&path, "web"));
        let mut request = wait_for_request(&mut server);
        assert_eq!(
            request.command,
            ControlCommand::Register {
                service: "web".into()
            }
        );
        request.reply_ok("registered web").unwrap();
        server.register("web", request.stream);
        assert!(server.is_registered("web"));
        server.forward_fd("web", "http", file.as_fd()).unwrap();

        let inbox = client.join().unwrap().unwrap();
        inbox.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
        let mut received = recv_fds(&inbox, 64, 1).unwrap();
        assert_eq!(received.payload, b"FD http\n");
        assert_file_contents(received.fds.pop().unwrap());
        drop(inbox);
        // The first send after the peer closes can still succeed into
        // the void; a later one must fail and drop the registration.
        let mut failed = false;
        for _ in 0..10 {
            if server.forward_fd("web", "http", file.as_fd()).is_err() {
                failed = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(failed, "forward to closed inbox never failed");
        assert!(!server.is_registered("web"));
    }

    #[test]
    fn rejects_oversize_malformed_and_bad_descriptor_counts() {
        let (dir, mut server) = server();
        let file = test_file(&dir);
        for (line, fds) in [
            (format!("{}\n", "x".repeat(MAX_CONTROL_LINE)), vec![]),
            ("STATUS extra\n".into(), vec![]),
            ("PASSFD web http\n".into(), vec![]),
            ("STATUS\n".into(), vec![file.as_fd()]),
            ("PASSFD web http\n".into(), vec![file.as_fd(), file.as_fd()]),
        ] {
            let mut client = UnixStream::connect(server.path()).unwrap();
            client.set_read_timeout(Some(REQUEST_TIMEOUT)).unwrap();
            if fds.is_empty() {
                client.write_all(line.as_bytes()).unwrap();
            } else {
                send_fds(&client, line.as_bytes(), &fds).unwrap();
            }
            assert!(server.poll().is_empty());
            let reply = recv_message(&client, MAX_FD_PAYLOAD, 0).unwrap();
            assert!(reply.payload.starts_with(b"ERR "));
            assert!(reply.payload.ends_with(b"\n"));
        }
    }

    #[test]
    fn socket_is_private_and_removed_on_drop() {
        let (_dir, server) = server();
        let path = server.path().to_owned();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        drop(server);
        assert!(!path.exists());
    }
}
