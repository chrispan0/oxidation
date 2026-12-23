//! Socket activation at spawn, systemd convention: descriptor at fd 3,
//! `LISTEN_FDS`/`LISTEN_FDNAMES` set, `LISTEN_PID` equal to the service
//! PID. Safe crates only, no `unsafe` in this crate: placement uses
//! `command-fds` (its pre-exec dup2 is internal), receiving uses
//! `listenfd`, and `LISTEN_PID` correctness uses an exec launcher
//! (`--activation-launch` in the CLI): the supervisor spawns the launcher
//! with fd 3 mapped, the launcher stamps `LISTEN_PID` with its own PID
//! and `exec`s the service, preserving both PID and fd 3. Multiple
//! descriptors can be placed at fd 3.. with `LISTEN_FDNAMES` names
//! ([`configure_child_fds_named`]); the supervisor currently binds one
//! named listener per service. Without a launcher configured the
//! supervisor falls back to the legacy fd 0 (stdin) prototype. Passing
//! descriptors to an already-running process is `activation::send_fds`.

use std::{
    fs::{self, File},
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::FileTypeExt, net::UnixListener},
    },
    path::Path,
    process::{Command, Stdio},
};

pub fn bind_listener(path: &Path) -> io::Result<UnixListener> {
    unlink_stale_socket(path)?;
    UnixListener::bind(path)
}

/// Place `listener` at fd 3 in the child (systemd activation numbering)
/// and set the activation environment except `LISTEN_PID`, which only
/// the exec launcher can stamp correctly (the service PID is unknown
/// before spawn). Direct spawns without the launcher still work with
/// receivers that accept an unset `LISTEN_PID` (e.g. `listenfd`), but
/// strict `sd_listen_fds` receivers need the launcher path.
pub fn configure_child_fd3(command: &mut Command, listener: UnixListener) -> io::Result<()> {
    configure_child_fd3_named(command, listener, None)
}

/// [`configure_child_fd3`] with a `LISTEN_FDNAMES` name for fd 3.
pub fn configure_child_fd3_named(
    command: &mut Command,
    listener: UnixListener,
    name: Option<&str>,
) -> io::Result<()> {
    configure_child_fds_named(command, vec![(OwnedFd::from(listener), name)])
}

/// Place several descriptors at fd 3, 4, ... in the child with optional
/// `LISTEN_FDNAMES` names, systemd-style. Names are validated (see
/// `activation::validate_fd_name`); unnamed slots keep their position
/// as empty entries when any name is present, and `LISTEN_FDNAMES` is
/// removed entirely when none is. `LISTEN_PID` is removed here and
/// stamped by the exec launcher, as in [`configure_child_fd3`].
pub fn configure_child_fds_named(
    command: &mut Command,
    fds: Vec<(OwnedFd, Option<&str>)>,
) -> io::Result<()> {
    use command_fds::{CommandFdExt, FdMapping};
    if fds.is_empty() || fds.len() > crate::activation::MAX_ACTIVATION_FDS as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "activation places 1..={} fds, got {}",
                crate::activation::MAX_ACTIVATION_FDS,
                fds.len()
            ),
        ));
    }
    for (_, name) in &fds {
        if let Some(name) = name {
            crate::activation::validate_fd_name(name)?;
        }
    }
    let count = fds.len();
    let names: Vec<Option<String>> = fds
        .iter()
        .map(|(_, name)| name.map(str::to_owned))
        .collect();
    let mappings: Vec<FdMapping> = fds
        .into_iter()
        .enumerate()
        .map(|(index, (parent_fd, _))| FdMapping {
            parent_fd,
            child_fd: crate::activation::LISTEN_FD_START + index as i32,
        })
        .collect();
    command
        .fd_mappings(mappings)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    command
        .env("LISTEN_FDS", count.to_string())
        .env(
            "OX_LISTEN_FD",
            crate::activation::LISTEN_FD_START.to_string(),
        )
        .env_remove("LISTEN_PID");
    if names.iter().any(Option::is_some) {
        command.env(
            "LISTEN_FDNAMES",
            names
                .iter()
                .map(|name| name.as_deref().unwrap_or(""))
                .collect::<Vec<_>>()
                .join(":"),
        );
    } else {
        command.env_remove("LISTEN_FDNAMES");
    }
    Ok(())
}

/// Receiving side: take the first activation Unix listener (fd 3) via
/// `listenfd`'s safe API. Errors when no activation was offered.
pub fn listener_from_activation() -> io::Result<UnixListener> {
    listenfd::ListenFd::from_env()
        .take_unix_listener(0)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no activation listener on fd 3"))
}

/// Legacy prototype: listener as child stdin (fd 0). Kept for spawns
/// without a configured exec launcher.
pub fn configure_child(command: &mut Command, listener: UnixListener) {
    command
        .stdin(Stdio::from(File::from(OwnedFd::from(listener))))
        .env("LISTEN_FDS", "1")
        .env("OX_LISTEN_FD", "0")
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDNAMES");
}

pub fn listener_from_stdin() -> io::Result<UnixListener> {
    Ok(UnixListener::from(
        io::stdin().as_fd().try_clone_to_owned()?,
    ))
}

/// Remove a socket file left by an exited owner. A socket something still
/// listens on (another supervisor using the same path) is refused, not
/// removed.
pub(crate) fn unlink_stale_socket(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            // ECONNREFUSED means no socket is bound at that inode. A live
            // stream listener accepts (or reports a full backlog without
            // blocking), and a live datagram socket reports EPROTOTYPE;
            // any non-refusal is treated as in use.
            use rustix::net::{
                connect, socket_with, AddressFamily, SocketAddrUnix, SocketFlags, SocketType,
            };
            let probe = socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                None,
            )?;
            match connect(&probe, &SocketAddrUnix::new(path)?).map_err(io::Error::from) {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "{} is a live socket ({})",
                        path.display(),
                        result
                            .err()
                            .map_or_else(|| "accepting".to_owned(), |error| error.to_string())
                    ),
                )),
            }
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is not a socket", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::os::unix::net::UnixDatagram;

    // Concurrent test subprocesses can inherit descriptors between fork and
    // exec. CLOEXEC closes those copies at exec, so wait for that handoff only
    // after the test has explicitly dropped the owning listener.
    fn after_inherited_fds_close<T>(mut operation: impl FnMut() -> io::Result<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match operation() {
                Ok(value) => return value,
                Err(error)
                    if error.kind() == io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("stale socket was not recovered: {error}"),
            }
        }
    }

    #[test]
    fn unlink_refuses_live_sockets_and_removes_stale_ones() {
        let temp = TempDir::new();
        let stream = temp.0.join("stream.sock");
        let listener = bind_listener(&stream).unwrap();
        assert_eq!(
            bind_listener(&stream).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        // The owner exited: its leftover file is recovered.
        drop(listener);
        assert!(stream.exists());
        drop(after_inherited_fds_close(|| bind_listener(&stream)));

        let datagram = temp.0.join("dgram.sock");
        let socket = UnixDatagram::bind(&datagram).unwrap();
        assert_eq!(
            unlink_stale_socket(&datagram).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(socket);
        after_inherited_fds_close(|| unlink_stale_socket(&datagram));
        assert!(!datagram.exists());
    }
}
