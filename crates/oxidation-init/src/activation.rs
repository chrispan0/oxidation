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
//! What std cannot do: actually moving descriptors. Placing a listener on
//! fd 3+ in a child needs `dup2(2)` between fork and exec
//! (`Command::pre_exec`, which is `unsafe`), clearing `FD_CLOEXEC` needs
//! `fcntl(2)`, sending descriptors to a running process needs `sendmsg(2)`
//! with ancillary data, receiving needs `recvmsg(2)`, and wrapping a raw
//! descriptor number needs `BorrowedFd::borrow_raw` (`unsafe`). All are FFI
//! under the workspace `unsafe_code = "deny"` lint, so descriptor transport
//! still needs the libc/unsafe decision. Systemd remains PID 1 and performs
//! real socket activation in the shipped image.

use std::{collections::HashMap, io};

/// First activation descriptor number in the systemd convention.
pub const LISTEN_FD_START: i32 = 3;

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
            let split: Vec<Option<String>> = raw
                .split(':')
                .map(|name| {
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_owned())
                    }
                })
                .collect();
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

/// Environment a supervisor sets when it can place descriptors at fd 3+
/// (after the transport decision lands). Kept next to the parser so the two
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

// --- SCM_RIGHTS control-message layout (pure data, no transport) ---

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
/// `CMSG_SPACE`. Native byte order, as the kernel expects. This produces the
/// exact bytes a future `sendmsg(2)` integration would attach; it does not
/// send anything.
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
/// are not whole fds, and negative fds. A future `recvmsg(2)` integration
/// feeds it the control buffer; truncated-message flags (`MSG_CTRUNC`) must
/// be checked there before trusting this output.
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
}
