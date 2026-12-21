//! Socket activation at spawn through fd 0. Systemd's activation convention
//! starts at fd 3 and sets LISTEN_PID to the service PID. Passing descriptors
//! to an already-running process via SCM_RIGHTS would require a libc/unsafe
//! integration decision for this prototype.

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
