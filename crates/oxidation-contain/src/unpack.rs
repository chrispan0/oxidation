//! Safe OCI layer unpacking: streaming tar extraction that treats
//! the layer as hostile input.
//!
//! A pulled layer is verified by digest before it reaches here
//! (`pull` module), but digest verification proves the bytes are
//! the ones the manifest named, not that they are safe to extract:
//! a signed image can still carry `../../etc/cron.d/x`, a symlink
//! farm pointing at the host, device nodes, or setuid binaries.
//! This module is the boundary. Rules, all fail-closed:
//!
//! - Paths: relative only, no `..` component anywhere, no NUL,
//!   bounded depth/length. `./` prefixes and duplicate slashes
//!   are normalised away.
//! - Symlink parents are resolved **inside** the destination with
//!   container semantics (an absolute symlink target re-roots at
//!   the destination, as it will in the container), bounded hops,
//!   and any resolution that would pop above the destination is
//!   an error. A file entry never writes through a symlink: an
//!   existing symlink at the target path is unlinked first.
//! - Hardlink targets get the same in-destination resolution and
//!   must name an existing regular file, never a symlink.
//! - Device nodes and FIFOs are refused (default) or skipped and
//!   counted (explicit policy) — never created. The runtime
//!   provides `/dev`; a layer has no business minting nodes.
//! - setuid/setgid bits are stripped unless policy explicitly
//!   allows them; sticky is kept (`/tmp` needs it). Directory
//!   modes are applied after all entries so a read-only directory
//!   in the layer cannot block its own children.
//! - Whiteouts (`.wh.<name>`, `.wh..wh..opq`) delete inside the
//!   destination only, with the same path rules.
//! - Caps on entries, per-file bytes, and total bytes are checked
//!   from the header before data is written; a decompression bomb
//!   hits the cap, not the disk. Header checksums are verified.
//! - GNU longname/longlink and pax `path`/`linkpath`/`size` are
//!   honoured; pax sparse files and unknown typeflags are refused
//!   by name rather than guessed at. Ownership (uid/gid) and
//!   xattrs are not applied: rootless ID mapping is the runtime's
//!   job and xattr application needs a policy that does not exist
//!   yet (recorded gap, docs/pure-containers.md).
//!
//! Residual race, stated plainly: extraction uses path-based std
//! fs calls, so a local attacker with write access to the
//! destination tree *during* unpack could swap a directory for a
//! symlink between check and write. The destination must be a
//! private directory (compose creates it mode 0700 under the
//! project state dir). Closing this fully needs openat2-style
//! dirfd-relative opens, which std does not expose and this crate
//! will not fake with unsafe.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::inflate::GzipReader;

const BLOCK: usize = 512;
const MAX_PATH_BYTES: usize = 4096;
const MAX_DEPTH: usize = 128;
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_PAX_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePolicy {
    /// Refuse the whole layer if it carries a device node/FIFO.
    Refuse,
    /// Skip device nodes/FIFOs, count them in the report.
    Skip,
}

#[derive(Clone, Debug)]
pub struct UnpackPolicy {
    pub max_entries: u64,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub allow_setuid: bool,
    pub devices: DevicePolicy,
}

impl Default for UnpackPolicy {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_file_bytes: 16 * 1024 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024 * 1024,
            allow_setuid: false,
            devices: DevicePolicy::Refuse,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnpackReport {
    pub entries: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub hardlinks: u64,
    pub whiteouts: u64,
    pub skipped_devices: u64,
    pub stripped_setuid: u64,
    pub bytes_written: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
}

struct Header {
    path: Vec<u8>,
    linkpath: Vec<u8>,
    size: u64,
    mode: u32,
    kind: EntryKind,
}

/// Unpack an uncompressed tar stream into `dest` (created if
/// missing). Layers apply in order; call once per layer.
pub fn unpack_tar<R: Read>(
    reader: R,
    dest: &Path,
    policy: &UnpackPolicy,
) -> Result<UnpackReport, String> {
    fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let dest = dest
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", dest.display()))?;
    let mut extractor = Extractor {
        dest,
        policy: policy.clone(),
        report: UnpackReport::default(),
        deferred_dir_modes: Vec::new(),
    };
    let mut report = parse_tar(reader, policy, &mut |header, data| {
        extractor.apply(header, data)
    })?;
    extractor.finish()?;
    extractor.merge_into(&mut report);
    Ok(report)
}

/// Unpack a gzip-compressed tar layer (the OCI
/// `application/vnd.oci.image.layer.v1.tar+gzip` shape).
pub fn unpack_layer_gzip<R: Read>(
    reader: R,
    dest: &Path,
    policy: &UnpackPolicy,
) -> Result<UnpackReport, String> {
    unpack_tar(GzipReader::new(reader), dest, policy)
}

/// Parse and validate a tar stream without touching the
/// filesystem: same header/path/type/cap rules as extraction.
/// This is the fuzz entry point and a cheap pre-flight for
/// callers that want to reject a layer before creating anything.
pub fn validate_tar<R: Read>(reader: R, policy: &UnpackPolicy) -> Result<UnpackReport, String> {
    parse_tar(reader, policy, &mut |header, data| {
        let mut sink = io::sink();
        io::copy(data, &mut sink)
            .map_err(|e| format!("read {}: {e}", String::from_utf8_lossy(&header.path)))?;
        Ok(())
    })
}

/// Validate a gzip layer without extracting (fuzz entry point).
pub fn validate_layer_gzip<R: Read>(
    reader: R,
    policy: &UnpackPolicy,
) -> Result<UnpackReport, String> {
    validate_tar(GzipReader::new(reader), policy)
}

// --- tar parsing -------------------------------------------------------

fn parse_tar<R: Read>(
    mut reader: R,
    policy: &UnpackPolicy,
    apply: &mut dyn FnMut(&Header, &mut dyn Read) -> Result<(), String>,
) -> Result<UnpackReport, String> {
    let mut report = UnpackReport::default();
    let mut pending_path: Option<Vec<u8>> = None;
    let mut pending_link: Option<Vec<u8>> = None;
    let mut pending_size: Option<u64> = None;
    let mut zero_blocks = 0u32;
    loop {
        let mut block = [0u8; BLOCK];
        match read_block(&mut reader, &mut block)? {
            BlockRead::Eof => {
                if report.entries == 0 && pending_path.is_none() {
                    return Err("tar: empty stream".into());
                }
                break;
            }
            BlockRead::Full => {}
        }
        if block.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                // End of archive: only zero padding may follow.
                drain_zero_padding(&mut reader)?;
                break;
            }
            continue;
        }
        zero_blocks = 0;
        verify_checksum(&block)?;
        let typeflag = block[156];
        let size = parse_numeric(&block[124..136])?;
        let mode = parse_numeric(&block[100..108])? as u32;
        let name = field_bytes(&block[0..100]);
        let prefix = field_bytes(&block[345..500]);
        let mut path = if prefix.is_empty() {
            name.to_vec()
        } else {
            let mut joined = prefix.to_vec();
            joined.push(b'/');
            joined.extend_from_slice(name);
            joined
        };
        let mut linkpath = field_bytes(&block[157..257]).to_vec();

        match typeflag {
            b'x' | b'g' => {
                // pax extended (x) / global (g) header.
                if size > MAX_PAX_BYTES {
                    return Err("tar: pax header exceeds size cap".into());
                }
                let data = read_entry_data(&mut reader, size)?;
                let pairs = parse_pax(&data)?;
                for (key, value) in pairs {
                    match (typeflag, key.as_str()) {
                        (b'x', "path") => pending_path = Some(value),
                        (b'x', "linkpath") => pending_link = Some(value),
                        (b'x', "size") => {
                            let text = std::str::from_utf8(&value)
                                .map_err(|_| "tar: pax size is not UTF-8".to_string())?;
                            pending_size = Some(
                                text.parse()
                                    .map_err(|_| "tar: pax size is not a number".to_string())?,
                            );
                        }
                        (_, k) if k.starts_with("GNU.sparse") => {
                            return Err(
                                "tar: sparse files (GNU.sparse) are not supported; refusing".into(),
                            );
                        }
                        (b'g', "path" | "linkpath" | "size") => {
                            return Err("tar: pax global header may not set path/size".into());
                        }
                        // atime/ctime/mtime, SCHILY.*, comment,
                        // hdrcharset, etc.: parsed, deliberately
                        // not applied (see module docs).
                        _ => {}
                    }
                }
                continue;
            }
            b'L' | b'K' => {
                if size > MAX_PATH_BYTES as u64 {
                    return Err("tar: GNU longname exceeds path cap".into());
                }
                let mut data = read_entry_data(&mut reader, size)?;
                while data.last() == Some(&0) {
                    data.pop();
                }
                if typeflag == b'L' {
                    pending_path = Some(data);
                } else {
                    pending_link = Some(data);
                }
                continue;
            }
            _ => {}
        }

        if let Some(p) = pending_path.take() {
            path = p;
        }
        if let Some(l) = pending_link.take() {
            linkpath = l;
        }
        let size = pending_size.take().unwrap_or(size);

        let kind = match typeflag {
            b'0' | 0 | b'7' => EntryKind::File,
            b'5' => EntryKind::Dir,
            b'2' => EntryKind::Symlink,
            b'1' => EntryKind::Hardlink,
            b'3' => EntryKind::CharDevice,
            b'4' => EntryKind::BlockDevice,
            b'6' => EntryKind::Fifo,
            other => {
                return Err(format!(
                    "tar: unsupported typeflag {:?} for {}",
                    char::from(other),
                    String::from_utf8_lossy(&path)
                ));
            }
        };

        report.entries += 1;
        if report.entries > policy.max_entries {
            return Err(format!(
                "tar: entry count exceeds cap {}",
                policy.max_entries
            ));
        }
        // Path rules apply to every entry, including whiteouts
        // and devices, before anything is written. The one
        // exception is a directory entry naming the root itself
        // ("./", present in real busybox layers): it only sets
        // the destination mode.
        if path_components(&path)?.is_empty() && kind != EntryKind::Dir {
            return Err(format!(
                "tar: entry path names the root itself: {}",
                String::from_utf8_lossy(&path)
            ));
        }
        if matches!(kind, EntryKind::Symlink | EntryKind::Hardlink) && linkpath.is_empty() {
            return Err(format!(
                "tar: {} entry {} has no link target",
                if kind == EntryKind::Symlink {
                    "symlink"
                } else {
                    "hardlink"
                },
                String::from_utf8_lossy(&path)
            ));
        }
        if kind == EntryKind::Hardlink {
            // Hardlink targets are paths inside the layer: same
            // rules as entry paths. (Symlink targets are not:
            // absolute targets are container-correct.)
            validate_path(&linkpath)?;
        }
        if kind == EntryKind::File {
            if size > policy.max_file_bytes {
                return Err(format!(
                    "tar: {} is {size} bytes, over per-file cap {}",
                    String::from_utf8_lossy(&path),
                    policy.max_file_bytes
                ));
            }
            report.bytes_written = report
                .bytes_written
                .checked_add(size)
                .ok_or("tar: total size overflow")?;
            if report.bytes_written > policy.max_total_bytes {
                return Err(format!(
                    "tar: total unpacked bytes exceed cap {}",
                    policy.max_total_bytes
                ));
            }
        }

        let header = Header {
            path,
            linkpath,
            size,
            mode,
            kind,
        };
        let mut limited = EntryReader {
            inner: &mut reader,
            remaining: size,
        };
        apply(&header, &mut limited)?;
        // Drain whatever the applier did not consume, plus the
        // 512-byte alignment padding.
        limited.drain()?;
        let padding = (BLOCK as u64 - (size % BLOCK as u64)) % BLOCK as u64;
        skip_bytes(&mut reader, padding)?;
        match kind {
            EntryKind::File => report.files += 1,
            EntryKind::Dir => report.dirs += 1,
            EntryKind::Symlink => report.symlinks += 1,
            EntryKind::Hardlink => report.hardlinks += 1,
            _ => {}
        }
    }
    Ok(report)
}

enum BlockRead {
    Full,
    Eof,
}

fn read_block<R: Read>(reader: &mut R, block: &mut [u8; BLOCK]) -> Result<BlockRead, String> {
    let mut filled = 0;
    while filled < BLOCK {
        match reader.read(&mut block[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(BlockRead::Eof);
                }
                return Err("tar: truncated header block".into());
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("tar: read header: {e}")),
        }
    }
    Ok(BlockRead::Full)
}

fn drain_zero_padding<R: Read>(reader: &mut R) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if buf[..n].iter().any(|&b| b != 0) {
                    return Err("tar: non-zero data after end-of-archive".into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("tar: read trailing padding: {e}")),
        }
    }
}

fn skip_bytes<R: Read>(reader: &mut R, mut count: u64) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    while count > 0 {
        let want = count.min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..want]) {
            Ok(0) => return Err("tar: truncated entry data".into()),
            Ok(n) => count -= n as u64,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("tar: skip entry data: {e}")),
        }
    }
    Ok(())
}

fn read_entry_data<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>, String> {
    let mut data = vec![0u8; size as usize];
    let mut filled = 0;
    while filled < data.len() {
        match reader.read(&mut data[filled..]) {
            Ok(0) => return Err("tar: truncated pax/longname data".into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("tar: read pax/longname: {e}")),
        }
    }
    let padding = (BLOCK as u64 - (size % BLOCK as u64)) % BLOCK as u64;
    skip_bytes(reader, padding)?;
    Ok(data)
}

struct EntryReader<'a, R: Read> {
    inner: &'a mut R,
    remaining: u64,
}

impl<R: Read> EntryReader<'_, R> {
    fn drain(&mut self) -> Result<(), String> {
        let remaining = self.remaining;
        self.remaining = 0;
        skip_bytes(self.inner, remaining)
    }
}

impl<R: Read> Read for EntryReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let want = (out.len() as u64).min(self.remaining) as usize;
        match self.inner.read(&mut out[..want]) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tar: truncated file data",
            )),
            Ok(n) => {
                self.remaining -= n as u64;
                Ok(n)
            }
            Err(e) => Err(e),
        }
    }
}

fn verify_checksum(block: &[u8; BLOCK]) -> Result<(), String> {
    let stored = parse_numeric(&block[148..156])?;
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &byte) in block.iter().enumerate() {
        let byte = if (148..156).contains(&i) { b' ' } else { byte };
        unsigned += u64::from(byte);
        signed += i64::from(byte as i8);
    }
    if stored != unsigned && i64::try_from(stored).unwrap_or(-1) != signed {
        return Err("tar: header checksum mismatch".into());
    }
    Ok(())
}

/// Octal ASCII (space/NUL padded) or GNU base-256 binary.
fn parse_numeric(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // Base-256: big-endian, first bit is the marker. Negative
        // values (0x40 bit) are never valid sizes/modes here.
        if field[0] & 0x40 != 0 {
            return Err("tar: negative base-256 numeric field".into());
        }
        let mut value: u64 = u64::from(field[0] & 0x7f);
        for &byte in &field[1..] {
            value = value
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(byte)))
                .ok_or("tar: numeric field overflow")?;
        }
        return Ok(value);
    }
    let mut value: u64 = 0;
    let mut seen_digit = false;
    for &byte in field {
        match byte {
            b'0'..=b'7' => {
                seen_digit = true;
                value = value
                    .checked_mul(8)
                    .and_then(|v| v.checked_add(u64::from(byte - b'0')))
                    .ok_or("tar: numeric field overflow")?;
            }
            b' ' | 0 => {
                if seen_digit {
                    break;
                }
            }
            _ => return Err("tar: invalid octal numeric field".into()),
        }
    }
    Ok(value)
}

fn field_bytes(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

fn parse_pax(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut pairs = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let space = data[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or("tar: malformed pax record (no length)")?;
        let len_text = std::str::from_utf8(&data[pos..pos + space])
            .map_err(|_| "tar: pax record length is not UTF-8".to_string())?;
        let len: usize = len_text
            .parse()
            .map_err(|_| "tar: pax record length is not a number".to_string())?;
        // len > remaining, not pos + len: the sum can overflow
        // usize for a hostile near-usize::MAX record length
        // after a valid first record (pos > 0).
        if len < space + 2 || len > data.len() - pos {
            return Err("tar: pax record length out of bounds".into());
        }
        let record = &data[pos + space + 1..pos + len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        let eq = record
            .iter()
            .position(|&b| b == b'=')
            .ok_or("tar: pax record without '='")?;
        let key = std::str::from_utf8(&record[..eq])
            .map_err(|_| "tar: pax key is not UTF-8".to_string())?
            .to_string();
        pairs.push((key, record[eq + 1..].to_vec()));
        pos += len;
    }
    Ok(pairs)
}

/// Split a layer path into components, enforcing the path rules.
/// Returns components with `.`/empty dropped; the caller decides
/// what an empty result means (the root itself).
fn path_components(path: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if path.len() > MAX_PATH_BYTES {
        return Err(format!(
            "tar: path exceeds {MAX_PATH_BYTES} bytes: {}",
            String::from_utf8_lossy(&path[..64.min(path.len())])
        ));
    }
    if path.contains(&0) {
        return Err("tar: path contains NUL".into());
    }
    if path.first() == Some(&b'/') {
        return Err(format!(
            "tar: absolute path refused: {}",
            String::from_utf8_lossy(path)
        ));
    }
    let mut components = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                return Err(format!(
                    "tar: path traversal refused: {}",
                    String::from_utf8_lossy(path)
                ));
            }
            _ => components.push(part.to_vec()),
        }
    }
    if components.len() > MAX_DEPTH {
        return Err(format!(
            "tar: path deeper than {MAX_DEPTH}: {}",
            String::from_utf8_lossy(path)
        ));
    }
    Ok(components)
}

fn validate_path(path: &[u8]) -> Result<(), String> {
    let components = path_components(path)?;
    if components.is_empty() {
        return Err(format!(
            "tar: entry path names the root itself: {}",
            String::from_utf8_lossy(path)
        ));
    }
    Ok(())
}

// --- extraction --------------------------------------------------------

struct Extractor {
    dest: PathBuf,
    policy: UnpackPolicy,
    report: UnpackReport,
    deferred_dir_modes: Vec<(PathBuf, u32)>,
}

impl Extractor {
    fn finish(&mut self) -> Result<(), String> {
        // Deepest first, so a read-only parent cannot block
        // chmod of its children (owner can chmod regardless,
        // but ordering keeps this true for non-owner runs too).
        let mut modes = std::mem::take(&mut self.deferred_dir_modes);
        modes.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        for (path, mode) in modes {
            // The directory may have been whiteout-deleted by a
            // later layer entry; that is not an error.
            if path.symlink_metadata().is_ok() {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                    .map_err(|e| format!("chmod {}: {e}", path.display()))?;
            }
        }
        Ok(())
    }

    fn masked_mode(&mut self, mode: u32) -> u32 {
        let mut mode = mode & 0o7777;
        if !self.policy.allow_setuid && mode & 0o6000 != 0 {
            self.report.stripped_setuid += 1;
            mode &= !0o6000;
        }
        mode
    }

    /// Resolve parent components inside dest, creating missing
    /// directories, following symlinks with container semantics.
    /// Returns the real parent directory path (inside dest).
    fn resolve_parent(&self, components: &[Vec<u8>]) -> Result<PathBuf, String> {
        let mut current = self.dest.clone();
        let mut queue: std::collections::VecDeque<Vec<u8>> = components.iter().cloned().collect();
        let mut hops = 0usize;
        while let Some(component) = queue.pop_front() {
            if component == b"." || component.is_empty() {
                continue;
            }
            if component == b".." {
                if current == self.dest {
                    return Err("tar: symlink resolution escapes the destination; refusing".into());
                }
                current.pop();
                continue;
            }
            let candidate = current.join(OsStr::from_bytes(&component));
            match candidate.symlink_metadata() {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err("tar: too many symlink hops resolving parent".into());
                    }
                    let target = fs::read_link(&candidate)
                        .map_err(|e| format!("readlink {}: {e}", candidate.display()))?;
                    let target_bytes = target.as_os_str().as_bytes();
                    if target_bytes.contains(&0) {
                        return Err("tar: symlink target contains NUL".into());
                    }
                    let mut rest: std::collections::VecDeque<Vec<u8>> = target_bytes
                        .split(|&b| b == b'/')
                        .map(<[u8]>::to_vec)
                        .collect();
                    if target_bytes.first() == Some(&b'/') {
                        // Container semantics: absolute targets
                        // re-root at the destination.
                        current = self.dest.clone();
                    }
                    rest.append(&mut queue);
                    queue = rest;
                }
                Ok(meta) if meta.is_dir() => {
                    current = candidate;
                }
                Ok(_) => {
                    return Err(format!(
                        "tar: parent component {} exists and is not a directory",
                        candidate.display()
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&candidate)
                        .map_err(|e| format!("mkdir {}: {e}", candidate.display()))?;
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755))
                        .map_err(|e| format!("chmod {}: {e}", candidate.display()))?;
                    current = candidate;
                }
                Err(e) => return Err(format!("stat {}: {e}", candidate.display())),
            }
        }
        Ok(current)
    }

    /// Remove whatever is at `path` (file, symlink, or tree).
    fn clear_path(path: &Path) -> Result<(), String> {
        match path.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {
                fs::remove_dir_all(path).map_err(|e| format!("remove tree {}: {e}", path.display()))
            }
            Ok(_) => fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("stat {}: {e}", path.display())),
        }
    }

    fn apply(&mut self, header: &Header, data: &mut dyn Read) -> Result<(), String> {
        let components = path_components(&header.path)?;
        if components.is_empty() {
            // Root directory entry: destination mode only.
            let mode = self.masked_mode(header.mode);
            self.deferred_dir_modes.push((self.dest.clone(), mode));
            return Ok(());
        }
        let (name, parents) = components
            .split_last()
            .ok_or("tar: entry path names the root itself")?;

        // Whiteouts are directives, not files.
        if name == b".wh..wh..opq" {
            let dir = self.resolve_parent(parents)?;
            for entry in
                fs::read_dir(&dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?
            {
                let entry = entry.map_err(|e| format!("read dir {}: {e}", dir.display()))?;
                Self::clear_path(&entry.path())?;
            }
            self.report.whiteouts += 1;
            return Ok(());
        }
        if let Some(stripped) = name.strip_prefix(b".wh.") {
            if stripped.is_empty() || stripped == b"." || stripped == b".." {
                return Err(format!(
                    "tar: malformed whiteout {}",
                    String::from_utf8_lossy(&header.path)
                ));
            }
            let parent = self.resolve_parent(parents)?;
            Self::clear_path(&parent.join(OsStr::from_bytes(stripped)))?;
            self.report.whiteouts += 1;
            return Ok(());
        }

        match header.kind {
            EntryKind::CharDevice | EntryKind::BlockDevice | EntryKind::Fifo => {
                match self.policy.devices {
                    DevicePolicy::Refuse => Err(format!(
                        "tar: device/FIFO entry refused: {} (runtime provides /dev; \
                         set DevicePolicy::Skip to drop such entries explicitly)",
                        String::from_utf8_lossy(&header.path)
                    )),
                    DevicePolicy::Skip => {
                        self.report.skipped_devices += 1;
                        Ok(())
                    }
                }
            }
            EntryKind::Dir => {
                let parent = self.resolve_parent(parents)?;
                let target = parent.join(OsStr::from_bytes(name));
                match target.symlink_metadata() {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => {
                        Self::clear_path(&target)?;
                        fs::create_dir(&target)
                            .map_err(|e| format!("mkdir {}: {e}", target.display()))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&target)
                            .map_err(|e| format!("mkdir {}: {e}", target.display()))?;
                    }
                    Err(e) => return Err(format!("stat {}: {e}", target.display())),
                }
                // Writable now; real mode deferred to finish().
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod {}: {e}", target.display()))?;
                let mode = self.masked_mode(header.mode);
                self.deferred_dir_modes.push((target, mode));
                Ok(())
            }
            EntryKind::File => {
                let parent = self.resolve_parent(parents)?;
                let target = parent.join(OsStr::from_bytes(name));
                Self::clear_path(&target)?;
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .map_err(|e| format!("create {}: {e}", target.display()))?;
                let copied = io::copy(data, &mut file)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
                if copied != header.size {
                    return Err(format!(
                        "tar: {} truncated: header {} bytes, got {copied}",
                        String::from_utf8_lossy(&header.path),
                        header.size
                    ));
                }
                file.flush()
                    .map_err(|e| format!("flush {}: {e}", target.display()))?;
                let mode = self.masked_mode(header.mode);
                fs::set_permissions(&target, fs::Permissions::from_mode(mode))
                    .map_err(|e| format!("chmod {}: {e}", target.display()))?;
                Ok(())
            }
            EntryKind::Symlink => {
                if header.linkpath.contains(&0) {
                    return Err("tar: symlink target contains NUL".into());
                }
                let parent = self.resolve_parent(parents)?;
                let target = parent.join(OsStr::from_bytes(name));
                Self::clear_path(&target)?;
                std::os::unix::fs::symlink(OsStr::from_bytes(&header.linkpath), &target)
                    .map_err(|e| format!("symlink {}: {e}", target.display()))?;
                Ok(())
            }
            EntryKind::Hardlink => {
                let link_components = path_components(&header.linkpath)?;
                let (link_name, link_parents) = link_components
                    .split_last()
                    .ok_or("tar: hardlink target names the root itself")?;
                let link_parent = self.resolve_parent(link_parents)?;
                let source = link_parent.join(OsStr::from_bytes(link_name));
                let meta = source.symlink_metadata().map_err(|e| {
                    format!(
                        "tar: hardlink target {} not in layer: {e}",
                        String::from_utf8_lossy(&header.linkpath)
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "tar: hardlink target {} is not a regular file",
                        String::from_utf8_lossy(&header.linkpath)
                    ));
                }
                let parent = self.resolve_parent(parents)?;
                let target = parent.join(OsStr::from_bytes(name));
                Self::clear_path(&target)?;
                fs::hard_link(&source, &target)
                    .map_err(|e| format!("hardlink {}: {e}", target.display()))?;
                Ok(())
            }
        }
    }
}

// The report the parser builds counts entries; the extractor's
// own counters (whiteouts, skipped devices, stripped setuid)
// merge into it at the end of unpack_tar via this shim: parse_tar
// returns its report, so unpack_tar post-merges. Kept explicit
// rather than threading one report through both layers.
impl Extractor {
    fn merge_into(&self, report: &mut UnpackReport) {
        report.whiteouts = self.report.whiteouts;
        // Whiteouts arrive as file entries; they are directives,
        // not files on disk.
        report.files = report.files.saturating_sub(report.whiteouts);
        report.skipped_devices = self.report.skipped_devices;
        report.stripped_setuid = self.report.stripped_setuid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// Minimal tar writer for fixtures.
    struct TarBuilder {
        data: Vec<u8>,
    }

    impl TarBuilder {
        fn new() -> Self {
            Self { data: Vec::new() }
        }

        fn entry(&mut self, path: &str, typeflag: u8, mode: u32, link: &str, body: &[u8]) {
            let mut block = [0u8; BLOCK];
            block[..path.len()].copy_from_slice(path.as_bytes());
            put_octal(&mut block[100..108], u64::from(mode));
            put_octal(&mut block[108..116], 0);
            put_octal(&mut block[116..124], 0);
            put_octal(&mut block[124..136], body.len() as u64);
            put_octal(&mut block[136..148], 0);
            block[156] = typeflag;
            block[157..157 + link.len()].copy_from_slice(link.as_bytes());
            block[257..263].copy_from_slice(b"ustar\0");
            block[263..265].copy_from_slice(b"00");
            for slot in &mut block[148..156] {
                *slot = b' ';
            }
            let sum: u64 = block.iter().map(|&b| u64::from(b)).sum();
            put_octal(&mut block[148..156], sum);
            self.data.extend_from_slice(&block);
            self.data.extend_from_slice(body);
            let padding = (BLOCK - (body.len() % BLOCK)) % BLOCK;
            self.data.resize(self.data.len() + padding, 0);
        }

        fn file(&mut self, path: &str, body: &[u8]) {
            self.entry(path, b'0', 0o644, "", body);
        }

        fn finish(mut self) -> Vec<u8> {
            self.data.resize(self.data.len() + 2 * BLOCK, 0);
            self.data
        }
    }

    fn put_octal(field: &mut [u8], value: u64) {
        let text = format!("{:0width$o}", value, width = field.len() - 1);
        field[..text.len()].copy_from_slice(text.as_bytes());
        field[text.len()] = 0;
    }

    fn temp_dest(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ox-unpack-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn unpack(bytes: &[u8], dest: &Path) -> Result<UnpackReport, String> {
        unpack_tar(bytes, dest, &UnpackPolicy::default())
    }

    #[test]
    fn extracts_files_dirs_links() {
        let mut tar = TarBuilder::new();
        tar.entry("etc/", b'5', 0o755, "", b"");
        tar.file("etc/hostname", b"oxidation\n");
        tar.file("./usr/bin/tool", b"#!/bin/sh\n");
        tar.entry("bin", b'2', 0o777, "usr/bin", b"");
        tar.entry("etc/hostname-copy", b'1', 0o644, "etc/hostname", b"");
        let dest = temp_dest("basic");
        let report = unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(report.symlinks, 1);
        assert_eq!(report.hardlinks, 1);
        assert_eq!(fs::read(dest.join("etc/hostname")).unwrap(), b"oxidation\n");
        assert_eq!(
            fs::read_link(dest.join("bin")).unwrap(),
            Path::new("usr/bin")
        );
        let a = fs::metadata(dest.join("etc/hostname")).unwrap();
        let b = fs::metadata(dest.join("etc/hostname-copy")).unwrap();
        assert_eq!(a.ino(), b.ino());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn refuses_traversal_and_absolute() {
        for path in [
            "../evil",
            "a/../../evil",
            "/etc/passwd",
            "a/b/../../../evil",
        ] {
            let mut tar = TarBuilder::new();
            tar.file(path, b"x");
            let dest = temp_dest("traversal");
            let err = unpack(&tar.finish(), &dest).unwrap_err();
            assert!(err.contains("refused"), "{path}: {err}");
            assert!(!dest.parent().unwrap().join("evil").exists());
            let _ = fs::remove_dir_all(&dest);
        }
    }

    #[test]
    fn symlink_parent_cannot_escape() {
        // Relative escape: a -> ../../outside, then a/evil.
        let mut tar = TarBuilder::new();
        tar.entry("a", b'2', 0o777, "../../outside", b"");
        tar.file("a/evil", b"x");
        let dest = temp_dest("symlink-escape");
        let err = unpack(&tar.finish(), &dest).unwrap_err();
        assert!(err.contains("escapes"), "{err}");
        let _ = fs::remove_dir_all(&dest);

        // Absolute symlink re-roots inside dest (container
        // semantics): a -> /etc, a/marker lands in dest/etc.
        let mut tar = TarBuilder::new();
        tar.entry("a", b'2', 0o777, "/etc", b"");
        tar.file("a/marker", b"inside");
        let dest = temp_dest("symlink-reroot");
        unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(fs::read(dest.join("etc/marker")).unwrap(), b"inside");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn file_entry_never_writes_through_symlink() {
        let mut tar = TarBuilder::new();
        tar.file("real", b"original");
        tar.entry("link", b'2', 0o777, "real", b"");
        tar.file("link", b"replacement");
        let dest = temp_dest("no-follow");
        unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(fs::read(dest.join("real")).unwrap(), b"original");
        assert_eq!(fs::read(dest.join("link")).unwrap(), b"replacement");
        assert!(!dest
            .join("link")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn hardlink_escape_and_symlink_target_refused() {
        let mut tar = TarBuilder::new();
        tar.entry("evil", b'1', 0o644, "../../etc/passwd", b"");
        let dest = temp_dest("hardlink-escape");
        assert!(unpack(&tar.finish(), &dest).is_err());
        let _ = fs::remove_dir_all(&dest);

        let mut tar = TarBuilder::new();
        tar.entry("s", b'2', 0o777, "/etc/passwd", b"");
        tar.entry("evil", b'1', 0o644, "s", b"");
        let dest = temp_dest("hardlink-symlink");
        let err = unpack(&tar.finish(), &dest).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn device_nodes_refused_or_skipped() {
        let mut tar = TarBuilder::new();
        tar.entry("dev/null", b'3', 0o666, "", b"");
        tar.file("ok", b"x");
        let bytes = tar.finish();
        let dest = temp_dest("device-refuse");
        let err = unpack(&bytes, &dest).unwrap_err();
        assert!(err.contains("device/FIFO"), "{err}");
        let _ = fs::remove_dir_all(&dest);

        let dest = temp_dest("device-skip");
        let policy = UnpackPolicy {
            devices: DevicePolicy::Skip,
            ..UnpackPolicy::default()
        };
        let report = unpack_tar(&bytes[..], &dest, &policy).unwrap();
        assert_eq!(report.skipped_devices, 1);
        assert!(!dest.join("dev/null").exists());
        assert!(dest.join("ok").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn setuid_stripped_by_default() {
        let mut tar = TarBuilder::new();
        tar.entry("usr/bin/su", b'0', 0o4755, "", b"x");
        let dest = temp_dest("setuid");
        let report = unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(report.stripped_setuid, 1);
        let mode = fs::metadata(dest.join("usr/bin/su")).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o755);
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn whiteouts_delete_inside_dest_only() {
        let mut layer1 = TarBuilder::new();
        layer1.file("etc/keep", b"k");
        layer1.file("etc/drop", b"d");
        layer1.file("var/cache/a", b"a");
        layer1.file("var/cache/b", b"b");
        let dest = temp_dest("whiteout");
        unpack(&layer1.finish(), &dest).unwrap();
        let mut layer2 = TarBuilder::new();
        layer2.file("etc/.wh.drop", b"");
        layer2.file("var/cache/.wh..wh..opq", b"");
        layer2.file("var/cache/c", b"c");
        let report = unpack(&layer2.finish(), &dest).unwrap();
        assert_eq!(report.whiteouts, 2);
        assert!(dest.join("etc/keep").exists());
        assert!(!dest.join("etc/drop").exists());
        assert!(!dest.join("var/cache/a").exists());
        assert!(dest.join("var/cache/c").exists());
        assert!(!dest.join("etc/.wh.drop").exists());
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn pax_and_gnu_longname_paths() {
        // pax path override.
        let record = "32 path=deep/pax/named/file.txt\n";
        assert_eq!(record.len(), 32);
        let mut tar = TarBuilder::new();
        tar.entry("paxhdr", b'x', 0o644, "", record.as_bytes());
        tar.file("short", b"pax");
        let dest = temp_dest("pax");
        unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(
            fs::read(dest.join("deep/pax/named/file.txt")).unwrap(),
            b"pax"
        );
        let _ = fs::remove_dir_all(&dest);

        // GNU longname.
        let long = format!("{}/file", "a".repeat(120));
        let mut tar = TarBuilder::new();
        tar.entry(
            "././@LongLink",
            b'L',
            0o644,
            "",
            format!("{long}\0").as_bytes(),
        );
        tar.file("short", b"gnu");
        let dest = temp_dest("longname");
        unpack(&tar.finish(), &dest).unwrap();
        assert_eq!(fs::read(dest.join(&long)).unwrap(), b"gnu");
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn pax_hostile_record_length_is_refused_not_overflow() {
        // Regression: parse_pax checked `pos + len > data.len()`
        // with a registry-controlled len. A valid first record
        // (pos > 0) followed by a near-usize::MAX length wrapped
        // the sum and panicked on the record slice instead of
        // returning the out-of-bounds error.
        let mut data = String::from("32 path=deep/pax/named/file.txt\n");
        data.push_str(&format!("{} path=x\n", usize::MAX));
        let mut tar = TarBuilder::new();
        tar.entry("paxhdr", b'x', 0o644, "", data.as_bytes());
        tar.file("short", b"pax");
        let err = validate_tar(&tar.finish()[..], &UnpackPolicy::default()).unwrap_err();
        assert!(err.contains("out of bounds"), "{err}");
        // Same shape at pos 0 and with a merely-too-large length.
        for hostile in [
            format!("{} path=x\n", usize::MAX),
            "999999 path=x\n".to_string(),
        ] {
            let mut tar = TarBuilder::new();
            tar.entry("paxhdr", b'x', 0o644, "", hostile.as_bytes());
            tar.file("short", b"pax");
            assert!(validate_tar(&tar.finish()[..], &UnpackPolicy::default()).is_err());
        }
    }

    #[test]
    fn caps_and_corruption_fail_closed() {
        let mut tar = TarBuilder::new();
        tar.file("big", &vec![b'x'; 4096]);
        let bytes = tar.finish();
        let policy = UnpackPolicy {
            max_file_bytes: 1024,
            ..UnpackPolicy::default()
        };
        assert!(validate_tar(&bytes[..], &policy).is_err());
        let policy = UnpackPolicy {
            max_total_bytes: 1024,
            ..UnpackPolicy::default()
        };
        assert!(validate_tar(&bytes[..], &policy).is_err());

        // Checksum flip.
        let mut bad = bytes.clone();
        bad[10] ^= 0xff;
        assert!(validate_tar(&bad[..], &UnpackPolicy::default()).is_err());
        // Truncated mid-file.
        assert!(validate_tar(&bytes[..600], &UnpackPolicy::default()).is_err());
        // Garbage after end blocks.
        let mut bad = bytes.clone();
        bad.extend_from_slice(b"garbage!");
        assert!(validate_tar(&bad[..], &UnpackPolicy::default()).is_err());
        // Unknown typeflag.
        let mut tar = TarBuilder::new();
        tar.entry("weird", b'Z', 0o644, "", b"");
        assert!(validate_tar(&tar.finish()[..], &UnpackPolicy::default()).is_err());
    }

    #[test]
    fn root_dir_entry_sets_dest_mode() {
        // Real busybox layers start with a "./" entry.
        let mut tar = TarBuilder::new();
        tar.entry("./", b'5', 0o755, "", b"");
        tar.file("./bin/sh", b"x");
        let dest = temp_dest("root-entry");
        unpack(&tar.finish(), &dest).unwrap();
        assert!(dest.join("bin/sh").exists());
        let _ = fs::remove_dir_all(&dest);
        // A file naming the root is still refused.
        let mut tar = TarBuilder::new();
        tar.file("./", b"x");
        assert!(validate_tar(&tar.finish()[..], &UnpackPolicy::default()).is_err());
    }

    #[test]
    fn readonly_dir_still_receives_children() {
        let mut tar = TarBuilder::new();
        tar.entry("locked/", b'5', 0o555, "", b"");
        tar.file("locked/child", b"x");
        let dest = temp_dest("readonly-dir");
        unpack(&tar.finish(), &dest).unwrap();
        assert!(dest.join("locked/child").exists());
        assert_eq!(
            fs::metadata(dest.join("locked")).unwrap().mode() & 0o777,
            0o555
        );
        // Cleanup needs write back.
        fs::set_permissions(dest.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&dest);
    }
}
