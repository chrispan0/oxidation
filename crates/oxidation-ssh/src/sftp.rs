//! Native SFTP v3 server core for Oxidation Pure.
//!
//! Replaces the beta's dependency on OpenSSH's C `sftp-server` binary:
//! in Pure there is no OpenSSH, so file transfer is served by this
//! module in-process, confined to the admin's home directory.
//!
//! Scope (draft-ietf-secsh-filexfer-02, protocol version 3, the
//! version OpenSSH's client speaks): INIT/VERSION, OPEN, CLOSE, READ,
//! WRITE, LSTAT, FSTAT, SETSTAT (size + permissions), FSETSTAT,
//! OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME,
//! READLINK. Symlink *creation* is refused (OP_UNSUPPORTED): the v3
//! argument order was historically reversed by OpenSSH, and creating
//! links that point outside the confinement root is exactly what the
//! root exists to prevent. Existing symlinks are followed only when
//! their canonical target stays inside the root.
//!
//! Confinement: every client path is resolved against the root
//! (relative paths are root-relative, `..` cannot climb above the
//! root), then the canonical form of the target (or its parent,
//! for creation) must be inside the canonical root. Absolute paths
//! are accepted in both spellings clients actually send: the real
//! filesystem path under the root (`/var/home/<admin>/file`, which
//! is what REALPATH now answers for `.`, so OpenSSH's relative
//! `put file` canonicalizes into the home instead of `/file`), and
//! the legacy root-relative form (`/file`). The real-path spelling
//! wins when both could match. Before 2026-12-25 REALPATH answered
//! `/` for the home, so a relative put opened `/file` and an
//! absolute-home put resolved to `<home>/var/home/<admin>/file`
//! (ENOENT) in the alpha image. This is checked
//! on every operation, not just OPEN, so a symlink swapped in between
//! operations cannot redirect a later one. TOCTOU between the check
//! and the open remains possible for a local attacker who already has
//! write access to the admin's home; closing that needs openat2-style
//! resolution, which safe Rust cannot reach without a syscall crate —
//! recorded as a production gate in docs/pure-network-ssh.md.
//!
//! The core is transport-free: `feed` takes channel bytes and returns
//! response bytes, so it is unit-testable without russh and reusable
//! by the privsep worker later. Packet size, handle count and read
//! chunk are capped; malformed packets get BAD_MESSAGE or a dropped
//! stream, never a panic.

use std::collections::HashMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const MAX_PACKET_BYTES: usize = 256 * 1024;
pub const MAX_HANDLES: usize = 64;
pub const MAX_READ_BYTES: u32 = 64 * 1024;
const READDIR_BATCH: usize = 32;

const FXP_INIT: u8 = 1;
const FXP_VERSION: u8 = 2;
const FXP_OPEN: u8 = 3;
const FXP_CLOSE: u8 = 4;
const FXP_READ: u8 = 5;
const FXP_WRITE: u8 = 6;
const FXP_LSTAT: u8 = 7;
const FXP_FSTAT: u8 = 8;
const FXP_SETSTAT: u8 = 9;
const FXP_FSETSTAT: u8 = 10;
const FXP_OPENDIR: u8 = 11;
const FXP_READDIR: u8 = 12;
const FXP_REMOVE: u8 = 13;
const FXP_MKDIR: u8 = 14;
const FXP_RMDIR: u8 = 15;
const FXP_REALPATH: u8 = 16;
const FXP_STAT: u8 = 17;
const FXP_RENAME: u8 = 18;
const FXP_READLINK: u8 = 19;
const FXP_STATUS: u8 = 101;
const FXP_HANDLE: u8 = 102;
const FXP_DATA: u8 = 103;
const FXP_NAME: u8 = 104;
const FXP_ATTRS: u8 = 105;

const FX_OK: u32 = 0;
const FX_EOF: u32 = 1;
const FX_NO_SUCH_FILE: u32 = 2;
const FX_PERMISSION_DENIED: u32 = 3;
const FX_FAILURE: u32 = 4;
const FX_BAD_MESSAGE: u32 = 5;
const FX_OP_UNSUPPORTED: u32 = 8;

// OPEN pflags (v3).
const P_READ: u32 = 0x0000_0001;
const P_WRITE: u32 = 0x0000_0002;
const P_APPEND: u32 = 0x0000_0004;
const P_CREAT: u32 = 0x0000_0008;
const P_TRUNC: u32 = 0x0000_0010;
const P_EXCL: u32 = 0x0000_0020;

// ATTRS flags (v3).
const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let slice = self.bytes.get(self.pos..self.pos.checked_add(count)?)?;
        self.pos += count;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > MAX_PACKET_BYTES {
            return None;
        }
        self.take(len)
    }

    fn path(&mut self) -> Option<String> {
        let bytes = self.string()?;
        if bytes.contains(&0) || bytes.len() > 4096 {
            return None;
        }
        String::from_utf8(bytes.to_vec()).ok()
    }

    fn attrs(&mut self) -> Option<Attrs> {
        let flags = self.u32()?;
        let mut attrs = Attrs::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(self.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.uid = Some(self.u32()?);
            attrs.gid = Some(self.u32()?);
        }
        if flags & ATTR_PERMISSIONS != 0 {
            attrs.permissions = Some(self.u32()?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.atime = Some(self.u32()?);
            attrs.mtime = Some(self.u32()?);
        }
        Some(attrs)
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Attrs {
    size: Option<u64>,
    uid: Option<u32>,
    gid: Option<u32>,
    permissions: Option<u32>,
    atime: Option<u32>,
    mtime: Option<u32>,
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    put_u32(&mut out, (body.len() + 1) as u32);
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn status(id: u32, code: u32, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, id);
    put_u32(&mut body, code);
    put_string(&mut body, message.as_bytes());
    put_string(&mut body, b"");
    packet(FXP_STATUS, &body)
}

fn io_status(id: u32, error: &std::io::Error) -> Vec<u8> {
    use std::io::ErrorKind;
    let (code, message) = match error.kind() {
        ErrorKind::NotFound => (FX_NO_SUCH_FILE, "no such file"),
        ErrorKind::PermissionDenied => (FX_PERMISSION_DENIED, "permission denied"),
        ErrorKind::AlreadyExists => (FX_FAILURE, "already exists"),
        _ => (FX_FAILURE, "operation failed"),
    };
    status(id, code, message)
}

fn attrs_body(metadata: &Metadata) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(
        &mut body,
        ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME,
    );
    put_u64(&mut body, metadata.len());
    put_u32(&mut body, metadata.uid());
    put_u32(&mut body, metadata.gid());
    put_u32(&mut body, metadata.mode());
    put_u32(
        &mut body,
        metadata.atime().clamp(0, i64::from(u32::MAX)) as u32,
    );
    put_u32(
        &mut body,
        metadata.mtime().clamp(0, i64::from(u32::MAX)) as u32,
    );
    body
}

fn longname(name: &str, metadata: &Metadata) -> String {
    // ls -l style, close enough for clients that display it; the
    // structured ATTRS beside it are authoritative.
    let kind = if metadata.is_dir() {
        'd'
    } else if metadata.file_type().is_symlink() {
        'l'
    } else {
        '-'
    };
    let mode = metadata.mode() & 0o777;
    let mut perms = String::new();
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        perms.push(if bits & 4 != 0 { 'r' } else { '-' });
        perms.push(if bits & 2 != 0 { 'w' } else { '-' });
        perms.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    format!(
        "{kind}{perms} 1 {} {} {} {}",
        metadata.uid(),
        metadata.gid(),
        metadata.len(),
        name
    )
}

enum Handle {
    File(File),
    Dir {
        entries: Vec<(String, Metadata)>,
        next: usize,
    },
}

pub struct SftpServer {
    root: PathBuf,
    buffer: Vec<u8>,
    handles: HashMap<String, Handle>,
    next_handle: u64,
    initialized: bool,
    /// Set when the stream is unrecoverable (oversized/garbled
    /// framing); the caller closes the channel.
    pub broken: bool,
    pub ops_served: u64,
}

impl SftpServer {
    /// `root` must exist; it is canonicalized once here and every
    /// operation is confined beneath it.
    pub fn new(root: &Path) -> std::io::Result<Self> {
        Ok(Self {
            root: root.canonicalize()?,
            buffer: Vec::new(),
            handles: HashMap::new(),
            next_handle: 0,
            initialized: false,
            broken: false,
            ops_served: 0,
        })
    }

    /// The canonical confinement root, for the session helper's
    /// Landlock rule (same path the server confines to, never a
    /// symlink spelling of it).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a client path inside the root. Returns the
    /// filesystem path to operate on. For paths that do not exist
    /// yet, the parent must canonicalize inside the root.
    fn resolve(&self, client_path: &str) -> Result<PathBuf, u32> {
        // Absolute real-path spelling: strip the root prefix
        // component-wise (`/var/home/admin-evil` does not match a
        // `/var/home/admin` root) and resolve the remainder
        // root-relative, so `..` in the remainder still cannot
        // climb above the root.
        let client = Path::new(client_path);
        let relative = if client.is_absolute() {
            client.strip_prefix(&self.root).unwrap_or(client)
        } else {
            client
        };
        let mut resolved = self.root.clone();
        for component in relative.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if resolved != self.root {
                        resolved.pop();
                    }
                }
                Component::Normal(part) => resolved.push(part),
                Component::Prefix(_) => return Err(FX_PERMISSION_DENIED),
            }
        }
        // Canonical confinement: existing target, else existing parent.
        let probe = if resolved.exists() || resolved.symlink_metadata().is_ok() {
            resolved.clone()
        } else {
            resolved
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.root.clone())
        };
        match probe.canonicalize() {
            Ok(canonical) if canonical.starts_with(&self.root) => Ok(resolved),
            Ok(_) => Err(FX_PERMISSION_DENIED),
            Err(_) => Err(FX_NO_SUCH_FILE),
        }
    }

    /// Client-visible form of a resolved path: the real filesystem
    /// path. REALPATH must answer this, not `/` for the home:
    /// OpenSSH canonicalizes a relative `put` destination against
    /// the REALPATH of `.`, so answering `/` sent uploads to
    /// `/file` (denied in the alpha image) instead of the home.
    fn display(&self, resolved: &Path) -> String {
        if resolved.starts_with(&self.root) {
            resolved.display().to_string()
        } else {
            self.root.display().to_string()
        }
    }

    fn new_handle(&mut self, handle: Handle) -> Option<String> {
        if self.handles.len() >= MAX_HANDLES {
            return None;
        }
        self.next_handle += 1;
        let name = format!("ox{}", self.next_handle);
        self.handles.insert(name.clone(), handle);
        Some(name)
    }

    /// Feed channel bytes; returns response bytes (possibly empty
    /// while a packet is incomplete).
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        if self.broken {
            return Vec::new();
        }
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes([
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ]) as usize;
            if len == 0 || len > MAX_PACKET_BYTES {
                self.broken = true;
                self.buffer.clear();
                break;
            }
            if self.buffer.len() < 4 + len {
                break;
            }
            let frame: Vec<u8> = self.buffer.drain(..4 + len).collect();
            out.extend_from_slice(&self.dispatch(&frame[4..]));
            if self.broken {
                break;
            }
        }
        out
    }

    fn dispatch(&mut self, frame: &[u8]) -> Vec<u8> {
        let mut reader = Reader::new(frame);
        let Some(kind) = reader.u8() else {
            self.broken = true;
            return Vec::new();
        };
        if kind == FXP_INIT {
            // uint32 version, then optional extension pairs (ignored).
            let _version = reader.u32();
            self.initialized = true;
            let mut body = Vec::new();
            put_u32(&mut body, 3);
            return packet(FXP_VERSION, &body);
        }
        let Some(id) = reader.u32() else {
            self.broken = true;
            return Vec::new();
        };
        if !self.initialized {
            return status(id, FX_BAD_MESSAGE, "INIT required first");
        }
        self.ops_served += 1;
        match kind {
            FXP_OPEN => self.open(id, &mut reader),
            FXP_CLOSE => self.close(id, &mut reader),
            FXP_READ => self.read(id, &mut reader),
            FXP_WRITE => self.write(id, &mut reader),
            FXP_LSTAT => self.stat(id, &mut reader, false),
            FXP_STAT => self.stat(id, &mut reader, true),
            FXP_FSTAT => self.fstat(id, &mut reader),
            FXP_SETSTAT => self.setstat(id, &mut reader),
            FXP_FSETSTAT => self.fsetstat(id, &mut reader),
            FXP_OPENDIR => self.opendir(id, &mut reader),
            FXP_READDIR => self.readdir(id, &mut reader),
            FXP_REMOVE => self.remove(id, &mut reader, false),
            FXP_RMDIR => self.remove(id, &mut reader, true),
            FXP_MKDIR => self.mkdir(id, &mut reader),
            FXP_REALPATH => self.realpath(id, &mut reader),
            FXP_RENAME => self.rename(id, &mut reader),
            FXP_READLINK => self.readlink(id, &mut reader),
            _ => status(id, FX_OP_UNSUPPORTED, "operation not supported"),
        }
    }

    fn open(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(path), Some(pflags), Some(attrs)) = (reader.path(), reader.u32(), reader.attrs())
        else {
            return status(id, FX_BAD_MESSAGE, "malformed OPEN");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        if resolved.is_dir() {
            return status(id, FX_FAILURE, "is a directory");
        }
        let mut options = OpenOptions::new();
        options
            .read(pflags & P_READ != 0)
            .write(pflags & (P_WRITE | P_APPEND) != 0)
            .append(pflags & P_APPEND != 0)
            .truncate(pflags & P_TRUNC != 0 && pflags & P_WRITE != 0);
        if pflags & P_CREAT != 0 {
            if pflags & P_EXCL != 0 {
                options.create_new(true);
            } else {
                options.create(true);
            }
        }
        match options.open(&resolved) {
            Ok(file) => {
                if let Some(mode) = attrs.permissions {
                    let _ = file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777));
                }
                match self.new_handle(Handle::File(file)) {
                    Some(name) => {
                        let mut body = Vec::new();
                        put_u32(&mut body, id);
                        put_string(&mut body, name.as_bytes());
                        packet(FXP_HANDLE, &body)
                    }
                    None => status(id, FX_FAILURE, "too many open handles"),
                }
            }
            Err(error) => io_status(id, &error),
        }
    }

    fn close(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(handle) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed CLOSE");
        };
        if self.handles.remove(&handle).is_some() {
            status(id, FX_OK, "")
        } else {
            status(id, FX_FAILURE, "unknown handle")
        }
    }

    fn read(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(handle), Some(offset), Some(len)) = (reader.path(), reader.u64(), reader.u32())
        else {
            return status(id, FX_BAD_MESSAGE, "malformed READ");
        };
        let Some(Handle::File(file)) = self.handles.get_mut(&handle) else {
            return status(id, FX_FAILURE, "unknown handle");
        };
        let want = len.min(MAX_READ_BYTES) as usize;
        let mut buffer = vec![0u8; want];
        let result = file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| file.read(&mut buffer));
        match result {
            Ok(0) => status(id, FX_EOF, "end of file"),
            Ok(read) => {
                buffer.truncate(read);
                let mut body = Vec::new();
                put_u32(&mut body, id);
                put_string(&mut body, &buffer);
                packet(FXP_DATA, &body)
            }
            Err(error) => io_status(id, &error),
        }
    }

    fn write(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(handle), Some(offset), Some(data)) =
            (reader.path(), reader.u64(), reader.string())
        else {
            return status(id, FX_BAD_MESSAGE, "malformed WRITE");
        };
        let data = data.to_vec();
        let Some(Handle::File(file)) = self.handles.get_mut(&handle) else {
            return status(id, FX_FAILURE, "unknown handle");
        };
        // Cap file growth per write to the packet cap already enforced
        // by framing; offset sanity keeps sparse-file abuse bounded.
        if offset > 1 << 40 {
            return status(id, FX_FAILURE, "offset too large");
        }
        let result = file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(&data));
        match result {
            Ok(()) => status(id, FX_OK, ""),
            Err(error) => io_status(id, &error),
        }
    }

    fn stat(&mut self, id: u32, reader: &mut Reader<'_>, follow: bool) -> Vec<u8> {
        let Some(path) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed STAT");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        let metadata = if follow {
            std::fs::metadata(&resolved)
        } else {
            std::fs::symlink_metadata(&resolved)
        };
        match metadata {
            Ok(metadata) => {
                let mut body = Vec::new();
                put_u32(&mut body, id);
                body.extend_from_slice(&attrs_body(&metadata));
                packet(FXP_ATTRS, &body)
            }
            Err(error) => io_status(id, &error),
        }
    }

    fn fstat(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(handle) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed FSTAT");
        };
        match self.handles.get(&handle) {
            Some(Handle::File(file)) => match file.metadata() {
                Ok(metadata) => {
                    let mut body = Vec::new();
                    put_u32(&mut body, id);
                    body.extend_from_slice(&attrs_body(&metadata));
                    packet(FXP_ATTRS, &body)
                }
                Err(error) => io_status(id, &error),
            },
            _ => status(id, FX_FAILURE, "unknown handle"),
        }
    }

    fn apply_attrs(path: &Path, file: Option<&File>, attrs: Attrs) -> std::io::Result<()> {
        if let Some(size) = attrs.size {
            match file {
                Some(file) => file.set_len(size)?,
                None => OpenOptions::new().write(true).open(path)?.set_len(size)?,
            }
        }
        if let Some(mode) = attrs.permissions {
            // Never let a client set setuid/setgid/sticky via SFTP.
            let permissions = std::fs::Permissions::from_mode(mode & 0o777);
            match file {
                Some(file) => file.set_permissions(permissions)?,
                None => std::fs::set_permissions(path, permissions)?,
            }
        }
        // uid/gid/atime/mtime changes are accepted-and-ignored rather
        // than faked: clients (scp -p) send them routinely, and the
        // daemon has no privilege to chown anyway.
        Ok(())
    }

    fn setstat(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(path), Some(attrs)) = (reader.path(), reader.attrs()) else {
            return status(id, FX_BAD_MESSAGE, "malformed SETSTAT");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        match Self::apply_attrs(&resolved, None, attrs) {
            Ok(()) => status(id, FX_OK, ""),
            Err(error) => io_status(id, &error),
        }
    }

    fn fsetstat(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(handle), Some(attrs)) = (reader.path(), reader.attrs()) else {
            return status(id, FX_BAD_MESSAGE, "malformed FSETSTAT");
        };
        match self.handles.get(&handle) {
            Some(Handle::File(file)) => match Self::apply_attrs(Path::new(""), Some(file), attrs) {
                Ok(()) => status(id, FX_OK, ""),
                Err(error) => io_status(id, &error),
            },
            _ => status(id, FX_FAILURE, "unknown handle"),
        }
    }

    fn opendir(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(path) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed OPENDIR");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        let read_dir = match std::fs::read_dir(&resolved) {
            Ok(read_dir) => read_dir,
            Err(error) => return io_status(id, &error),
        };
        let mut entries = Vec::new();
        for entry in read_dir.flatten() {
            if let Ok(metadata) = entry.metadata() {
                entries.push((entry.file_name().to_string_lossy().to_string(), metadata));
            }
            if entries.len() >= 100_000 {
                break;
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        match self.new_handle(Handle::Dir { entries, next: 0 }) {
            Some(name) => {
                let mut body = Vec::new();
                put_u32(&mut body, id);
                put_string(&mut body, name.as_bytes());
                packet(FXP_HANDLE, &body)
            }
            None => status(id, FX_FAILURE, "too many open handles"),
        }
    }

    fn readdir(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(handle) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed READDIR");
        };
        let Some(Handle::Dir { entries, next }) = self.handles.get_mut(&handle) else {
            return status(id, FX_FAILURE, "unknown handle");
        };
        if *next >= entries.len() {
            return status(id, FX_EOF, "end of directory");
        }
        let end = (*next + READDIR_BATCH).min(entries.len());
        let batch: Vec<(String, Metadata)> = entries[*next..end].to_vec();
        *next = end;
        let mut body = Vec::new();
        put_u32(&mut body, id);
        put_u32(&mut body, batch.len() as u32);
        for (name, metadata) in &batch {
            put_string(&mut body, name.as_bytes());
            put_string(&mut body, longname(name, metadata).as_bytes());
            body.extend_from_slice(&attrs_body(metadata));
        }
        packet(FXP_NAME, &body)
    }

    fn remove(&mut self, id: u32, reader: &mut Reader<'_>, directory: bool) -> Vec<u8> {
        let Some(path) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed REMOVE");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        if resolved == self.root {
            return status(id, FX_PERMISSION_DENIED, "cannot remove the root");
        }
        let result = if directory {
            std::fs::remove_dir(&resolved)
        } else {
            std::fs::remove_file(&resolved)
        };
        match result {
            Ok(()) => status(id, FX_OK, ""),
            Err(error) => io_status(id, &error),
        }
    }

    fn mkdir(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(path), Some(_attrs)) = (reader.path(), reader.attrs()) else {
            return status(id, FX_BAD_MESSAGE, "malformed MKDIR");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        match std::fs::create_dir(&resolved) {
            Ok(()) => status(id, FX_OK, ""),
            Err(error) => io_status(id, &error),
        }
    }

    fn realpath(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(path) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed REALPATH");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        let shown = self.display(&resolved);
        let mut body = Vec::new();
        put_u32(&mut body, id);
        put_u32(&mut body, 1);
        put_string(&mut body, shown.as_bytes());
        put_string(&mut body, shown.as_bytes());
        put_u32(&mut body, 0); // no attrs
        packet(FXP_NAME, &body)
    }

    fn rename(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let (Some(from), Some(to)) = (reader.path(), reader.path()) else {
            return status(id, FX_BAD_MESSAGE, "malformed RENAME");
        };
        let from = match self.resolve(&from) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        let to = match self.resolve(&to) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        if from == self.root || to == self.root {
            return status(id, FX_PERMISSION_DENIED, "cannot rename the root");
        }
        // v3 RENAME must fail if the target exists (posix-rename@ is
        // the overwriting extension, not offered).
        if to.symlink_metadata().is_ok() {
            return status(id, FX_FAILURE, "target exists");
        }
        match std::fs::rename(&from, &to) {
            Ok(()) => status(id, FX_OK, ""),
            Err(error) => io_status(id, &error),
        }
    }

    fn readlink(&mut self, id: u32, reader: &mut Reader<'_>) -> Vec<u8> {
        let Some(path) = reader.path() else {
            return status(id, FX_BAD_MESSAGE, "malformed READLINK");
        };
        let resolved = match self.resolve(&path) {
            Ok(resolved) => resolved,
            Err(code) => return status(id, code, "path refused"),
        };
        match std::fs::read_link(&resolved) {
            Ok(target) => {
                let shown = target.to_string_lossy().to_string();
                let mut body = Vec::new();
                put_u32(&mut body, id);
                put_u32(&mut body, 1);
                put_string(&mut body, shown.as_bytes());
                put_string(&mut body, shown.as_bytes());
                put_u32(&mut body, 0);
                packet(FXP_NAME, &body)
            }
            Err(error) => io_status(id, &error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        packet(kind, body)
    }

    fn request(kind: u8, id: u32, fields: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        put_u32(&mut body, id);
        body.extend_from_slice(fields);
        frame(kind, &body)
    }

    fn parse(response: &[u8]) -> (u8, Reader<'_>) {
        let len = u32::from_be_bytes([response[0], response[1], response[2], response[3]]) as usize;
        assert_eq!(response.len(), 4 + len, "single packet expected");
        (response[4], Reader::new(&response[5..]))
    }

    fn status_code(response: &[u8]) -> u32 {
        let (kind, mut reader) = parse(response);
        assert_eq!(kind, FXP_STATUS);
        let _id = reader.u32().unwrap();
        reader.u32().unwrap()
    }

    fn temp_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("oxidation-sftp-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn init(server: &mut SftpServer) {
        let mut body = Vec::new();
        put_u32(&mut body, 3);
        let response = server.feed(&frame(FXP_INIT, &body));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_VERSION);
        assert_eq!(reader.u32(), Some(3));
    }

    #[test]
    fn write_read_roundtrip_and_confinement() {
        let root = temp_root("roundtrip");
        let mut server = SftpServer::new(&root).unwrap();
        init(&mut server);

        // OPEN for write+creat.
        let mut fields = Vec::new();
        put_string(&mut fields, b"hello.txt");
        put_u32(&mut fields, P_WRITE | P_CREAT | P_TRUNC);
        put_u32(&mut fields, 0);
        let response = server.feed(&request(FXP_OPEN, 1, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_HANDLE);
        let _id = reader.u32().unwrap();
        let handle = String::from_utf8(reader.string().unwrap().to_vec()).unwrap();

        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        put_u64(&mut fields, 0);
        put_string(&mut fields, b"oxidation pure");
        assert_eq!(
            status_code(&server.feed(&request(FXP_WRITE, 2, &fields))),
            FX_OK
        );

        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        assert_eq!(
            status_code(&server.feed(&request(FXP_CLOSE, 3, &fields))),
            FX_OK
        );
        assert_eq!(
            std::fs::read_to_string(root.join("hello.txt")).unwrap(),
            "oxidation pure"
        );

        // Read it back.
        let mut fields = Vec::new();
        put_string(&mut fields, b"/hello.txt");
        put_u32(&mut fields, P_READ);
        put_u32(&mut fields, 0);
        let response = server.feed(&request(FXP_OPEN, 4, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_HANDLE);
        let _id = reader.u32().unwrap();
        let handle = String::from_utf8(reader.string().unwrap().to_vec()).unwrap();
        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        put_u64(&mut fields, 0);
        put_u32(&mut fields, 4096);
        let response = server.feed(&request(FXP_READ, 5, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_DATA);
        let _id = reader.u32().unwrap();
        assert_eq!(reader.string().unwrap(), b"oxidation pure");

        // Confinement: .. and absolute paths stay in the root.
        let mut fields = Vec::new();
        put_string(&mut fields, b"../../etc/passwd");
        put_u32(&mut fields, P_READ);
        put_u32(&mut fields, 0);
        assert_eq!(
            status_code(&server.feed(&request(FXP_OPEN, 6, &fields))),
            FX_NO_SUCH_FILE
        );
        let mut fields = Vec::new();
        put_string(&mut fields, b"/etc/passwd");
        assert_eq!(
            status_code(&server.feed(&request(FXP_STAT, 7, &fields))),
            FX_NO_SUCH_FILE
        );

        // Symlink escape is refused.
        std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
        let mut fields = Vec::new();
        put_string(&mut fields, b"escape/passwd");
        put_u32(&mut fields, P_READ);
        put_u32(&mut fields, 0);
        assert_eq!(
            status_code(&server.feed(&request(FXP_OPEN, 8, &fields))),
            FX_PERMISSION_DENIED
        );

        // REALPATH of "." is the real root path (not "/": OpenSSH
        // canonicalizes relative puts against this answer).
        let mut fields = Vec::new();
        put_string(&mut fields, b".");
        let response = server.feed(&request(FXP_REALPATH, 9, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_NAME);
        let _id = reader.u32().unwrap();
        assert_eq!(reader.u32(), Some(1));
        assert_eq!(
            reader.string().unwrap(),
            root.canonicalize()
                .unwrap()
                .display()
                .to_string()
                .as_bytes()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn directory_listing_and_mutations() {
        let root = temp_root("dirs");
        std::fs::write(root.join("a.txt"), b"a").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        let mut server = SftpServer::new(&root).unwrap();
        init(&mut server);

        let mut fields = Vec::new();
        put_string(&mut fields, b".");
        let response = server.feed(&request(FXP_OPENDIR, 1, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_HANDLE);
        let _id = reader.u32().unwrap();
        let handle = String::from_utf8(reader.string().unwrap().to_vec()).unwrap();

        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        let response = server.feed(&request(FXP_READDIR, 2, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_NAME);
        let _id = reader.u32().unwrap();
        assert_eq!(reader.u32(), Some(2));
        assert_eq!(reader.string().unwrap(), b"a.txt");

        // MKDIR + RENAME + REMOVE + RMDIR.
        let mut fields = Vec::new();
        put_string(&mut fields, b"newdir");
        put_u32(&mut fields, 0);
        assert_eq!(
            status_code(&server.feed(&request(FXP_MKDIR, 3, &fields))),
            FX_OK
        );
        let mut fields = Vec::new();
        put_string(&mut fields, b"a.txt");
        put_string(&mut fields, b"newdir/b.txt");
        assert_eq!(
            status_code(&server.feed(&request(FXP_RENAME, 4, &fields))),
            FX_OK
        );
        let mut fields = Vec::new();
        put_string(&mut fields, b"newdir/b.txt");
        assert_eq!(
            status_code(&server.feed(&request(FXP_REMOVE, 5, &fields))),
            FX_OK
        );
        let mut fields = Vec::new();
        put_string(&mut fields, b"newdir");
        assert_eq!(
            status_code(&server.feed(&request(FXP_RMDIR, 6, &fields))),
            FX_OK
        );
        // Removing the root is refused.
        let mut fields = Vec::new();
        put_string(&mut fields, b".");
        assert_eq!(
            status_code(&server.feed(&request(FXP_RMDIR, 7, &fields))),
            FX_PERMISSION_DENIED
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_input_never_panics() {
        let root = temp_root("fuzz");
        let mut server = SftpServer::new(&root).unwrap();
        init(&mut server);
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state % 64) as usize;
            let mut bytes = vec![0u8; len];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                *byte = state as u8;
            }
            let _ = server.feed(&bytes);
            if server.broken {
                server = SftpServer::new(&root).unwrap();
                init(&mut server);
            }
        }
        // Oversized framing breaks the stream closed.
        let mut server = SftpServer::new(&root).unwrap();
        init(&mut server);
        let _ = server.feed(&u32::MAX.to_be_bytes());
        assert!(server.broken);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn realpath_answers_real_home_and_absolute_home_paths_resolve() {
        // Regression (alpha bench 2026-12-25): REALPATH "." answered
        // "/", so OpenSSH's relative `put oxbench` opened "/oxbench"
        // (permission denied in-guest) and `put ... /var/home/
        // <admin>/oxbench` resolved under the home twice (ENOENT).
        let root = temp_root("realpath");
        let root = root.canonicalize().unwrap();
        let mut server = SftpServer::new(&root).unwrap();
        init(&mut server);

        // REALPATH "." and "" answer the real home path.
        for (id, path) in [(1, "."), (2, "")] {
            let mut fields = Vec::new();
            put_string(&mut fields, path.as_bytes());
            let response = server.feed(&request(FXP_REALPATH, id, &fields));
            let (kind, mut reader) = parse(&response);
            assert_eq!(kind, FXP_NAME);
            let _id = reader.u32().unwrap();
            assert_eq!(reader.u32(), Some(1));
            assert_eq!(
                reader.string().unwrap(),
                root.display().to_string().as_bytes()
            );
        }

        // OpenSSH flow: join REALPATH(".") + relative name, OPEN
        // that absolute home path for write, then read it back by
        // the same absolute spelling and by the relative one.
        let absolute = root.join("upload.txt");
        let mut fields = Vec::new();
        put_string(&mut fields, absolute.display().to_string().as_bytes());
        put_u32(&mut fields, P_WRITE | P_CREAT | P_TRUNC);
        put_u32(&mut fields, 0);
        let response = server.feed(&request(FXP_OPEN, 3, &fields));
        let (kind, mut reader) = parse(&response);
        assert_eq!(kind, FXP_HANDLE, "absolute home OPEN must succeed");
        let _id = reader.u32().unwrap();
        let handle = String::from_utf8(reader.string().unwrap().to_vec()).unwrap();
        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        put_u64(&mut fields, 0);
        put_string(&mut fields, b"roundtrip");
        assert_eq!(
            status_code(&server.feed(&request(FXP_WRITE, 4, &fields))),
            FX_OK
        );
        let mut fields = Vec::new();
        put_string(&mut fields, handle.as_bytes());
        assert_eq!(
            status_code(&server.feed(&request(FXP_CLOSE, 5, &fields))),
            FX_OK
        );
        assert_eq!(
            std::fs::read_to_string(root.join("upload.txt")).unwrap(),
            "roundtrip"
        );

        // OPENDIR on the absolute home path lists the upload, and a
        // sibling-prefix path does not escape into the root.
        let mut fields = Vec::new();
        put_string(&mut fields, root.display().to_string().as_bytes());
        let response = server.feed(&request(FXP_OPENDIR, 6, &fields));
        let (kind, _reader) = parse(&response);
        assert_eq!(kind, FXP_HANDLE, "absolute home OPENDIR must succeed");
        let sibling = format!("{}-evil/upload.txt", root.display());
        let mut fields = Vec::new();
        put_string(&mut fields, sibling.as_bytes());
        put_u32(&mut fields, P_READ);
        put_u32(&mut fields, 0);
        assert_eq!(
            status_code(&server.feed(&request(FXP_OPEN, 7, &fields))),
            FX_NO_SUCH_FILE,
            "sibling prefix must not resolve into the root"
        );
        // `..` after the home prefix still cannot climb out.
        let escape = format!("{}/../outside.txt", root.display());
        let mut fields = Vec::new();
        put_string(&mut fields, escape.as_bytes());
        put_u32(&mut fields, P_READ);
        put_u32(&mut fields, 0);
        assert_eq!(
            status_code(&server.feed(&request(FXP_OPEN, 8, &fields))),
            FX_NO_SUCH_FILE
        );
    }
}
