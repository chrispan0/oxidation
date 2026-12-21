//! Systemd socket-activation contract and SCM_RIGHTS wire format,
//! std-only subset.
//!
//! The existing prototype passes one listener as child stdin (fd 0) with
//! `LISTEN_FDS=1` and `OX_LISTEN_FD=0`. Systemd instead passes activation
//! descriptors starting at fd 3, sets `LISTEN_PID` to the service PID, and
//! optionally names them with `LISTEN_FDNAMES`. Two pieces of closing that
//! gap are honestly std-only and live here:
//!
//! 1. The environment contract: parsing and validating `LISTEN_PID`,
//!    `LISTEN_FDS`, and `LISTEN_FDNAMES` on the receiving side, including
//!    the fd >= 3 numbering, so a service can verify it was really activated
//!    by its supervisor before trusting the descriptors.
//! 2. The `SCM_RIGHTS` control-message byte layout (`cmsghdr` + fd array),
//!    encoded and decoded as pure data with full bounds validation.
//!
//! Descriptor placement at spawn is implemented in `socket_activation`
//! with safe crates (`command-fds` + exec launcher + `listenfd`), and
//! descriptor transfer to an already-running process is implemented
//! below with rustix's safe `sendmsg`/`recvmsg` ancillary-data API.
//! No `unsafe` in this crate. The pure wire-format codec remains for
//! validation and tests. Systemd remains PID 1 in the shipped image.

use std::{
    collections::HashMap,
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

/// First activation descriptor number in the systemd convention.
pub const LISTEN_FD_START: i32 = 3;

/// Upper bound on activation descriptors accepted from the environment.
/// Bounds allocation and fd-number arithmetic against a hostile or
/// corrupt `LISTEN_FDS`; far above any service this supervisor spawns.
pub const MAX_ACTIVATION_FDS: i32 = 1024;

/// Longest accepted `LISTEN_FDNAMES` entry, matching systemd's
/// file-descriptor name limit.
pub const MAX_FD_NAME_LEN: usize = 255;

/// Validates one `LISTEN_FDNAMES` entry: non-empty, at most
/// [`MAX_FD_NAME_LEN`] bytes, no `:` separator and no control
/// characters (names are colon-joined in the environment).
pub fn validate_fd_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > MAX_FD_NAME_LEN
        || name.contains(':')
        || name.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid activation fd name {name:?}"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationFd {
    pub fd: i32,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    pub listen_pid: u32,
    pub fds: Vec<ActivationFd>,
}

/// Parses the systemd activation environment. `env` is injected so this is
/// testable without mutating process environment; production callers pass
/// `std::env::vars().collect()`. `own_pid` is `std::process::id()`.
///
/// Returns `Ok(None)` when no activation was offered (`LISTEN_FDS` unset or
/// zero). A `LISTEN_PID` that does not match `own_pid` means the variables
/// were inherited from a parent service and must be ignored, exactly as
/// `sd_listen_fds` does, so that also yields `Ok(None)`. Malformed values
/// are errors, never silently trusted.
pub fn parse_activation(
    env: &HashMap<String, String>,
    own_pid: u32,
) -> io::Result<Option<Activation>> {
    let Some(raw_fds) = env.get("LISTEN_FDS") else {
        return Ok(None);
    };
    let count: i32 = raw_fds.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LISTEN_FDS is not a number: {raw_fds:?}"),
        )
    })?;
    if count < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LISTEN_FDS is negative: {count}"),
        ));
    }
    if count == 0 {
        return Ok(None);
    }
    if count > MAX_ACTIVATION_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LISTEN_FDS={count} exceeds limit {MAX_ACTIVATION_FDS}"),
        ));
    }
    let raw_pid = env.get("LISTEN_PID").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LISTEN_FDS is set but LISTEN_PID is missing",
        )
    })?;
    let listen_pid: u32 = raw_pid.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LISTEN_PID is not a number: {raw_pid:?}"),
        )
    })?;
    if listen_pid != own_pid {
        // Inherited from a parent; not our activation. sd_listen_fds
        // semantics: ignore rather than error.
        return Ok(None);
    }
    let names: Vec<Option<String>> = match env.get("LISTEN_FDNAMES") {
        Some(raw) if !raw.is_empty() => {
            let mut split: Vec<Option<String>> = Vec::new();
            for name in raw.split(':') {
                if name.is_empty() {
                    split.push(None);
                } else {
                    validate_fd_name(name)?;
                    split.push(Some(name.to_owned()));
                }
            }
            if split.len() != count as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("LISTEN_FDNAMES has {} names for {count} fds", split.len()),
                ));
            }
            split
        }
        _ => vec![None; count as usize],
    };
    let fds = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ActivationFd {
            fd: LISTEN_FD_START + index as i32,
            name,
        })
        .collect();
    Ok(Some(Activation { listen_pid, fds }))
}

/// Environment a supervisor sets when it places descriptors at fd 3+. Kept next to the parser so the two
/// sides of the contract cannot drift.
pub fn activation_env(child_pid: u32, names: &[Option<&str>]) -> Vec<(String, String)> {
    let mut env = vec![
        ("LISTEN_PID".to_owned(), child_pid.to_string()),
        ("LISTEN_FDS".to_owned(), names.len().to_string()),
    ];
    if names.iter().any(Option::is_some) {
        env.push((
            "LISTEN_FDNAMES".to_owned(),
            names
                .iter()
                .map(|name| name.unwrap_or(""))
                .collect::<Vec<_>>()
                .join(":"),
        ));
    }
    env
}

// --- SCM_RIGHTS transport to a running process (rustix safe API) ---

/// Linux `SCM_MAX_FD`: most descriptors one `SCM_RIGHTS` message carries.
pub const MAX_PASSED_FDS: usize = 253;

/// Largest payload [`send_fds`] / [`recv_fds`] move in one message. The
/// payload is a marker/framing byte string for the descriptor transfer,
/// not a data channel; callers needing bulk data use the passed fd.
pub const MAX_FD_PAYLOAD: usize = 4096;

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Sends `fds` to the process at the other end of a connected Unix
/// socket (stream or datagram) as one `SCM_RIGHTS` ancillary message
/// attached to `payload`, via rustix's safe `sendmsg` API. This is the
/// running-process counterpart of spawn-time fd placement: the receiver
/// gets new descriptors referring to the same open file descriptions.
///
/// `payload` must be non-empty (ancillary data rides on payload bytes)
/// and the whole payload must be accepted in one call; a partial stream
/// send is reported as an error rather than retried, because retrying
/// would deliver the descriptors twice. The sender keeps its own copies
/// of the descriptors.
pub fn send_fds(socket: impl AsFd, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
    if payload.is_empty() || payload.len() > MAX_FD_PAYLOAD {
        return Err(invalid(format!(
            "fd-passing payload must be 1..={MAX_FD_PAYLOAD} bytes, got {}",
            payload.len()
        )));
    }
    if fds.is_empty() || fds.len() > MAX_PASSED_FDS {
        return Err(invalid(format!(
            "SCM_RIGHTS carries 1..={MAX_PASSED_FDS} fds, got {}",
            fds.len()
        )));
    }
    let message = rustix::net::SendAncillaryMessage::ScmRights(fds);
    // Slack for cmsghdr alignment: rustix aligns the buffer start, which
    // can only shrink the usable space.
    let mut space = vec![MaybeUninit::uninit(); message.size() + std::mem::size_of::<usize>()];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
    if !control.push(message) {
        return Err(invalid("ancillary buffer too small for SCM_RIGHTS".into()));
    }
    let sent = rustix::net::sendmsg(
        socket,
        &[IoSlice::new(payload)],
        &mut control,
        rustix::net::SendFlags::empty(),
    )
    .map_err(io::Error::from)?;
    if sent != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!(
                "partial fd-passing send: {sent} of {} payload bytes",
                payload.len()
            ),
        ));
    }
    Ok(sent)
}

/// One received descriptor transfer: the payload bytes and the owned
/// descriptors delivered with them. Dropping the descriptors closes
/// them; they arrive close-on-exec (`MSG_CMSG_CLOEXEC`).
#[derive(Debug)]
pub struct ReceivedFds {
    pub payload: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

/// Payload and any close-on-exec descriptors from one receive.
#[derive(Debug)]
pub struct ReceivedMessage {
    pub payload: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

/// Receives one `SCM_RIGHTS` transfer sent by [`send_fds`], via rustix's
/// safe `recvmsg` API. At most `max_fds` descriptors and
/// `payload_capacity` payload bytes are accepted: kernel truncation
/// (`MSG_CTRUNC`/`MSG_TRUNC`) is an error, and any descriptors that did
/// arrive are closed rather than leaked or silently trusted. Unexpected
/// ancillary messages (e.g. credentials) are likewise rejected.
pub fn recv_fds(
    socket: impl AsFd,
    payload_capacity: usize,
    max_fds: usize,
) -> io::Result<ReceivedFds> {
    if max_fds == 0 || max_fds > MAX_PASSED_FDS {
        return Err(invalid(format!(
            "fd-passing receive bound must be 1..={MAX_PASSED_FDS}, got {max_fds}"
        )));
    }
    let ReceivedMessage { payload, fds } = recv_message(socket, payload_capacity, max_fds)?;
    if fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 1..={max_fds} passed fds, got 0"),
        ));
    }
    Ok(ReceivedFds { payload, fds })
}

/// Receives payload with optional descriptors, under the same bounds
/// and ancillary-data checks as [`recv_fds`]. A zero descriptor bound
/// accepts plain payload only. Stream callers handle their own framing.
/// Use sockets with only standard SCM_RIGHTS reception enabled. Rustix
/// filters unknown ancillary types before exposing them to this helper.
pub fn recv_message(
    socket: impl AsFd,
    payload_capacity: usize,
    max_fds: usize,
) -> io::Result<ReceivedMessage> {
    if payload_capacity == 0 || payload_capacity > MAX_FD_PAYLOAD {
        return Err(invalid(format!(
            "fd-passing payload capacity must be 1..={MAX_FD_PAYLOAD}, got {payload_capacity}"
        )));
    }
    if max_fds > MAX_PASSED_FDS {
        return Err(invalid(format!(
            "fd-passing receive bound must be 0..={MAX_PASSED_FDS}, got {max_fds}"
        )));
    }
    let mut payload = vec![0_u8; payload_capacity];
    let mut space = vec![
        MaybeUninit::uninit();
        rustix::net::SendAncillaryMessage::ScmRights(&[]).size()
            + max_fds * std::mem::size_of::<i32>()
            + std::mem::size_of::<usize>()
    ];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
    let received = {
        let mut iov = [IoSliceMut::new(&mut payload)];
        rustix::net::recvmsg(
            socket,
            &mut iov,
            &mut control,
            rustix::net::RecvFlags::CMSG_CLOEXEC,
        )
        .map_err(io::Error::from)?
    };
    // Drain first so every delivered descriptor is owned (and closed on
    // any rejection path below) before validating flags or counts.
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut unexpected = false;
    for message in control.drain() {
        match message {
            rustix::net::RecvAncillaryMessage::ScmRights(iter) => fds.extend(iter),
            _ => unexpected = true,
        }
    }
    if received
        .flags
        .intersects(rustix::net::ReturnFlags::CTRUNC | rustix::net::ReturnFlags::TRUNC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fd-passing message truncated by kernel (MSG_CTRUNC/MSG_TRUNC)",
        ));
    }
    if unexpected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ancillary message alongside SCM_RIGHTS",
        ));
    }
    if received.bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fd-passing socket closed without a transfer",
        ));
    }
    if fds.len() > max_fds {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected at most {max_fds} passed fds, got {}", fds.len()),
        ));
    }
    payload.truncate(received.bytes);
    Ok(ReceivedMessage { payload, fds })
}

// --- SCM_RIGHTS control-message layout (pure data codec) ---

/// `SOL_SOCKET` on Linux.
pub const SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS` on Linux.
pub const SCM_RIGHTS: i32 = 1;
/// `sizeof(struct cmsghdr)` on 64-bit Linux: `size_t cmsg_len`, then
/// `int cmsg_level`, `int cmsg_type`.
pub const CMSG_HEADER_LEN: usize = 16;

/// `CMSG_ALIGN`: round up to a `size_t` boundary.
pub const fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// `CMSG_LEN(data_len)`: header (aligned) + payload, no trailing padding.
pub const fn cmsg_len(data_len: usize) -> usize {
    cmsg_align(CMSG_HEADER_LEN) + data_len
}

/// `CMSG_SPACE(data_len)`: buffer size including trailing alignment padding.
/// This is the size `msg_controllen` must cover; it is larger than
/// `CMSG_LEN` whenever the payload is not already aligned.
pub const fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(CMSG_HEADER_LEN) + cmsg_align(data_len)
}

/// Encodes one `SCM_RIGHTS` control message carrying `fds`, sized to
/// `CMSG_SPACE`. Native byte order, as the kernel expects. Pure codec
/// kept for validation/tests; live transport is [`send_fds`], which
/// lets rustix build the control message from borrowed descriptors.
pub fn encode_scm_rights(fds: &[i32]) -> io::Result<Vec<u8>> {
    if fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS needs at least one fd",
        ));
    }
    if let Some(fd) = fds.iter().find(|fd| **fd < 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("negative fd in SCM_RIGHTS: {fd}"),
        ));
    }
    let data_len = std::mem::size_of_val(fds);
    let mut buffer = vec![0_u8; cmsg_space(data_len)];
    buffer[0..8].copy_from_slice(&(cmsg_len(data_len) as u64).to_ne_bytes());
    buffer[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
    buffer[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
    for (index, fd) in fds.iter().enumerate() {
        let offset = CMSG_HEADER_LEN + index * 4;
        buffer[offset..offset + 4].copy_from_slice(&fd.to_ne_bytes());
    }
    Ok(buffer)
}

/// Decodes and validates one `SCM_RIGHTS` control message. Rejects truncated
/// buffers, wrong level/type, lengths that overrun the buffer, payloads that
/// are not whole fds, and negative fds. Pure codec for validation/tests;
/// live transport is [`recv_fds`], which checks `MSG_CTRUNC` itself.
pub fn decode_scm_rights(buffer: &[u8]) -> io::Result<Vec<i32>> {
    if buffer.len() < CMSG_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control message shorter than cmsghdr",
        ));
    }
    let declared = u64::from_ne_bytes(buffer[0..8].try_into().unwrap()) as usize;
    let level = i32::from_ne_bytes(buffer[8..12].try_into().unwrap());
    let kind = i32::from_ne_bytes(buffer[12..16].try_into().unwrap());
    if level != SOL_SOCKET || kind != SCM_RIGHTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not SCM_RIGHTS: level={level} type={kind}"),
        ));
    }
    if declared < CMSG_HEADER_LEN || declared > buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cmsg_len {declared} overruns buffer of {}", buffer.len()),
        ));
    }
    let data_len = declared - CMSG_HEADER_LEN;
    if data_len == 0 || data_len & 3 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SCM_RIGHTS payload of {data_len} bytes is not whole fds"),
        ));
    }
    let mut fds = Vec::with_capacity(data_len / 4);
    for index in 0..data_len / 4 {
        let offset = CMSG_HEADER_LEN + index * 4;
        let fd = i32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap());
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("negative fd in SCM_RIGHTS: {fd}"),
            ));
        }
        fds.push(fd);
    }
    Ok(fds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn no_activation_when_unset_or_zero() {
        assert_eq!(parse_activation(&env(&[]), 100).unwrap(), None);
        assert_eq!(
            parse_activation(&env(&[("LISTEN_FDS", "0")]), 100).unwrap(),
            None
        );
    }

    #[test]
    fn inherited_activation_for_another_pid_is_ignored() {
        let inherited = env(&[("LISTEN_PID", "999"), ("LISTEN_FDS", "2")]);
        assert_eq!(parse_activation(&inherited, 100).unwrap(), None);
    }

    #[test]
    fn fds_start_at_three_with_names() {
        let offered = env(&[
            ("LISTEN_PID", "100"),
            ("LISTEN_FDS", "3"),
            ("LISTEN_FDNAMES", "http::metrics"),
        ]);
        let activation = parse_activation(&offered, 100).unwrap().unwrap();
        assert_eq!(activation.listen_pid, 100);
        assert_eq!(
            activation.fds,
            vec![
                ActivationFd {
                    fd: 3,
                    name: Some("http".to_owned())
                },
                ActivationFd { fd: 4, name: None },
                ActivationFd {
                    fd: 5,
                    name: Some("metrics".to_owned())
                },
            ]
        );
    }

    #[test]
    fn malformed_activation_is_an_error_not_trusted() {
        for bad in [
            env(&[("LISTEN_FDS", "two")]),
            env(&[("LISTEN_FDS", "-1")]),
            env(&[("LISTEN_FDS", "1")]),
            env(&[("LISTEN_PID", "x"), ("LISTEN_FDS", "1")]),
            env(&[
                ("LISTEN_PID", "100"),
                ("LISTEN_FDS", "2"),
                ("LISTEN_FDNAMES", "only-one"),
            ]),
        ] {
            assert!(parse_activation(&bad, 100).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn env_builder_round_trips_through_parser() {
        let built = activation_env(100, &[Some("http"), None]);
        let map: HashMap<String, String> = built.into_iter().collect();
        let activation = parse_activation(&map, 100).unwrap().unwrap();
        assert_eq!(activation.fds.len(), 2);
        assert_eq!(activation.fds[0].fd, 3);
        assert_eq!(activation.fds[0].name.as_deref(), Some("http"));
        assert_eq!(activation.fds[1].name, None);
    }

    #[test]
    fn cmsg_space_pads_where_cmsg_len_does_not() {
        // One fd: header 16 + 4 payload = CMSG_LEN 20, padded to 24.
        assert_eq!(cmsg_len(4), 20);
        assert_eq!(cmsg_space(4), 24);
        // Two fds fill the alignment exactly.
        assert_eq!(cmsg_len(8), 24);
        assert_eq!(cmsg_space(8), 24);
    }

    #[test]
    fn scm_rights_round_trips() {
        for fds in [&[3][..], &[3, 4][..], &[3, 4, 5, 6, 7][..]] {
            let encoded = encode_scm_rights(fds).unwrap();
            assert_eq!(encoded.len(), cmsg_space(fds.len() * 4));
            assert_eq!(decode_scm_rights(&encoded).unwrap(), fds);
        }
    }

    #[test]
    fn scm_rights_rejects_garbage() {
        assert!(encode_scm_rights(&[]).is_err());
        assert!(encode_scm_rights(&[-1]).is_err());
        assert!(decode_scm_rights(&[]).is_err());
        assert!(decode_scm_rights(&[0_u8; 16]).is_err());

        let mut wrong_type = encode_scm_rights(&[3]).unwrap();
        wrong_type[12..16].copy_from_slice(&2_i32.to_ne_bytes());
        assert!(decode_scm_rights(&wrong_type).is_err());

        let mut overrun = encode_scm_rights(&[3]).unwrap();
        overrun[0..8].copy_from_slice(&4096_u64.to_ne_bytes());
        assert!(decode_scm_rights(&overrun).is_err());

        let mut negative = encode_scm_rights(&[3]).unwrap();
        negative[16..20].copy_from_slice(&(-5_i32).to_ne_bytes());
        assert!(decode_scm_rights(&negative).is_err());

        let truncated = &encode_scm_rights(&[3, 4]).unwrap()[..18];
        assert!(decode_scm_rights(truncated).is_err());
    }
    #[test]
    fn activation_count_and_names_are_bounded() {
        let huge = env(&[
            ("LISTEN_PID", "100"),
            ("LISTEN_FDS", &(MAX_ACTIVATION_FDS + 1).to_string()),
        ]);
        assert!(parse_activation(&huge, 100).is_err());
        for bad_name in ["a:b", "a\nb", &"x".repeat(MAX_FD_NAME_LEN + 1)] {
            assert!(validate_fd_name(bad_name).is_err(), "{bad_name:?}");
        }
        assert!(validate_fd_name("http").is_ok());
        let bad = env(&[
            ("LISTEN_PID", "100"),
            ("LISTEN_FDS", "1"),
            ("LISTEN_FDNAMES", "bad\tname"),
        ]);
        assert!(parse_activation(&bad, 100).is_err());
    }

    #[test]
    fn scm_rights_transfers_usable_fds_to_running_process() {
        use std::{
            fs::File,
            io::{Read, Seek, SeekFrom, Write},
            os::unix::net::{UnixListener, UnixStream},
        };
        // In-process pair stands in for the two processes; the kernel
        // path (sendmsg/recvmsg ancillary data) is identical.
        let (sender, receiver) = UnixStream::pair().unwrap();
        let dir = crate::test_support::TempDir::new();
        let file_path = dir.0.join("passed.txt");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&file_path)
            .unwrap();
        file.write_all(b"via scm_rights").unwrap();
        let listener_path = dir.0.join("passed.sock");
        let listener = UnixListener::bind(&listener_path).unwrap();
        send_fds(&sender, b"FD", &[file.as_fd(), listener.as_fd()]).unwrap();
        let received = recv_fds(&receiver, 16, 4).unwrap();
        assert_eq!(received.payload, b"FD");
        assert_eq!(received.fds.len(), 2);
        let mut fds = received.fds.into_iter();
        let mut passed_file = File::from(fds.next().unwrap());
        passed_file.seek(SeekFrom::Start(0)).unwrap();
        let mut contents = String::new();
        passed_file.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "via scm_rights");
        let passed_listener = UnixListener::from(fds.next().unwrap());
        let mut client = UnixStream::connect(&listener_path).unwrap();
        let (mut accepted, _) = passed_listener.accept().unwrap();
        client.write_all(b"ping").unwrap();
        let mut buf = [0_u8; 4];
        accepted.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn recv_message_allows_plain_payload_and_rejects_unexpected_descriptors() {
        use rustix::net::{sendmsg, SendAncillaryBuffer, SendFlags};
        use std::{fs::File, os::unix::net::UnixStream};

        let (sender, receiver) = UnixStream::pair().unwrap();
        let send_plain = |socket: &UnixStream| {
            sendmsg(
                socket,
                &[IoSlice::new(b"PING\n")],
                &mut SendAncillaryBuffer::default(),
                SendFlags::empty(),
            )
            .unwrap();
        };
        send_plain(&sender);
        let received = recv_message(&receiver, 16, 0).unwrap();
        assert_eq!(received.payload, b"PING\n");
        assert!(received.fds.is_empty());

        let file = File::open("/dev/null").unwrap();
        send_fds(&sender, b"FD", &[file.as_fd()]).unwrap();
        assert_eq!(
            recv_message(&receiver, 16, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        send_plain(&sender);
        assert_eq!(
            recv_fds(&receiver, 16, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(sender);
        assert_eq!(
            recv_message(&receiver, 16, 0).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn scm_rights_rejects_truncation_and_bad_bounds() {
        use std::{
            fs::File,
            os::unix::net::{UnixDatagram, UnixStream},
        };
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = File::open("/dev/null").unwrap();
        assert!(send_fds(&sender, b"", &[file.as_fd()]).is_err());
        assert!(send_fds(&sender, b"x", &[]).is_err());
        assert!(recv_fds(&receiver, 0, 1).is_err());
        assert!(recv_fds(&receiver, 16, 0).is_err());
        assert!(recv_fds(&receiver, 16, MAX_PASSED_FDS + 1).is_err());
        // Ancillary truncation: two fds sent, room for one.
        send_fds(&sender, b"FD", &[file.as_fd(), file.as_fd()]).unwrap();
        assert!(recv_fds(&receiver, 16, 1).is_err());
        // Payload truncation on a datagram socket.
        let (dsender, dreceiver) = UnixDatagram::pair().unwrap();
        send_fds(&dsender, b"four", &[file.as_fd()]).unwrap();
        assert!(recv_fds(&dreceiver, 2, 1).is_err());
    }
}
