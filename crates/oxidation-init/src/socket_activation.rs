//! Socket activation at spawn, systemd convention: descriptor at fd 3,
//! `LISTEN_FDS`/`LISTEN_FDNAMES` set, `LISTEN_PID` equal to the service
//! PID. Safe crates only, no `unsafe` in this crate: placement uses
//! `command-fds` (its pre-exec dup2 is internal), receiving uses
//! `listenfd`, and `LISTEN_PID` correctness uses an exec launcher
//! (`--activation-launch` in the CLI): the supervisor spawns the launcher
//! with fd 3 mapped, the launcher stamps `LISTEN_PID` with its own PID
//! and `exec`s the service, preserving both PID and fd 3. Without a
//! launcher configured the supervisor falls back to the legacy fd 0
//! (stdin) prototype. Passing descriptors to an already-running process
//! via SCM_RIGHTS remains unimplemented (see `activation`).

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
    use command_fds::{CommandFdExt, FdMapping};
    command
        .fd_mappings(vec![FdMapping {
            parent_fd: OwnedFd::from(listener),
            child_fd: crate::activation::LISTEN_FD_START,
        }])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    command
        .env("LISTEN_FDS", "1")
        .env(
            "OX_LISTEN_FD",
            crate::activation::LISTEN_FD_START.to_string(),
        )
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDNAMES");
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
        .env_remove("LISTEN_PID");
}

pub fn listener_from_stdin() -> io::Result<UnixListener> {
    Ok(UnixListener::from(
        io::stdin().as_fd().try_clone_to_owned()?,
    ))
}

pub(crate) fn unlink_stale_socket(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is not a socket", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
