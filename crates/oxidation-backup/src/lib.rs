//! Unix backup prototype using a text manifest and an ordinary directory tree.
//!
//! Planning and verification are read-only. SHA-256 detects payload corruption.
//! The manifest is unauthenticated. Use trusted snapshots and keep source,
//! snapshot and target trees stable and under trusted control during operations.
//! Path checks reject traversal and avoid following entries that are symlinks,
//! but filesystem operations are not hardened against concurrent path changes.
//! Snapshot publication uses a sibling rename without full crash durability.
//! Restore is not transactional. Ownership is recorded but never set (so setuid
//! and setgid are dropped from files whose owner or group would change), and
//! hard links, timestamps, xattrs, ACLs and security labels are not preserved.

pub mod sha256;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, BufWriter, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use sha256::{copy_and_hash, hash_reader, to_hex};

/// Fallback source when `$HOME` is unset or unusable: the user-files
/// tree. Backup scope for the admin account is user files only
/// (decision, 2026-12-25); system trees are never a default.
pub const FALLBACK_SOURCE: &str = "/var/home";
/// Fallback parent for timestamped snapshots when `$HOME` is unset or
/// unusable. With a usable `$HOME` the parent is `$HOME/backups`.
pub const FALLBACK_DEST_PARENT: &str = "/var/home/backups";
/// Pre-2026-12-25 root-scoped default destination. Still excluded from
/// snapshot walks so old snapshots there are never copied recursively.
const LEGACY_DEST_PARENT: &str = "/var/lib/oxidation/backups";
/// Whole-system sources only root may snapshot. The image ships no
/// sudo/doas, so a non-root attempt is refused up front with a clear
/// message instead of failing partway on root-only files.
const ROOT_ONLY_SOURCES: &[&str] = &["/", "/var"];
/// Manifest filename at the root of a snapshot.
pub const MANIFEST_NAME: &str = "MANIFEST.oxb";

/// Filesystem, validation, and integrity failures.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Invalid(String),
    VerificationFailed(Vec<String>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Invalid(message) => f.write_str(message),
            Self::VerificationFailed(mismatches) => {
                write!(f, "snapshot verification failed")?;
                for mismatch in mismatches {
                    write!(f, "\n  {mismatch}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Result of a backup operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Filesystem entry types represented by a manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
        })
    }
}

/// Metadata for a path relative to the snapshot data or restore root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub kind: Kind,
    pub mode: u32,
    pub size: u64,
    pub sha256: Option<String>,
    pub uid: u32,
    pub gid: u32,
    pub path: PathBuf,
    pub target: Option<PathBuf>,
}

/// Counts of supported entries, with bytes summed over regular files.
#[derive(Clone, Copy, Debug, Default)]
pub struct Totals {
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub bytes: u64,
}

impl Totals {
    fn from_entries<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Self {
        let mut totals = Self::default();
        for entry in entries {
            match entry.kind {
                Kind::File => {
                    totals.files = totals.files.saturating_add(1);
                    totals.bytes = totals.bytes.saturating_add(entry.size);
                }
                Kind::Dir => totals.dirs = totals.dirs.saturating_add(1),
                Kind::Symlink => totals.symlinks = totals.symlinks.saturating_add(1),
            }
        }
        totals
    }
}

/// Read-only source inventory and resolved destination for a snapshot.
#[derive(Debug)]
pub struct SnapshotPlan {
    dest: PathBuf,
    sources: Vec<PathBuf>,
    entries: BTreeMap<PathBuf, (Entry, PathBuf)>,
    skipped: usize,
}

impl SnapshotPlan {
    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// Entries in path order. File hashes are computed during apply.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.entries.values().map(|(entry, _)| entry)
    }

    pub fn totals(&self) -> Totals {
        Totals::from_entries(self.entries())
    }

    pub fn skipped(&self) -> usize {
        self.skipped
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

fn unix_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| invalid(format!("system clock precedes the Unix epoch: {error}")))
}

fn valid_home(home: &Path) -> bool {
    home.is_absolute()
        && home != Path::new("/")
        && !home.components().any(|c| c == Component::ParentDir)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| valid_home(home))
}

fn default_sources_for(home: Option<&Path>) -> Vec<PathBuf> {
    vec![home.map_or_else(|| PathBuf::from(FALLBACK_SOURCE), Path::to_owned)]
}

/// Sources used when the CLI gets no `--source`: the invoking user's
/// home directory (`$HOME`, which SSH sets to `/var/home/<admin>` on
/// Pure), else [`FALLBACK_SOURCE`]. User files only, by decision.
pub fn default_sources() -> Vec<PathBuf> {
    default_sources_for(home_dir().as_deref())
}

fn default_dest_parent_for(home: Option<&Path>) -> PathBuf {
    home.map_or_else(
        || PathBuf::from(FALLBACK_DEST_PARENT),
        |home| home.join("backups"),
    )
}

/// Parent directory for default timestamped snapshots:
/// `$HOME/backups`, else [`FALLBACK_DEST_PARENT`]. It sits inside the
/// default source and is excluded from the walk, so earlier snapshots
/// are not copied into later ones. It is on the same disk; pass an
/// explicit `--dest` on separate storage for real backups.
pub fn default_dest_parent() -> PathBuf {
    default_dest_parent_for(home_dir().as_deref())
}

/// Return the default destination for the current Unix second.
pub fn default_destination() -> Result<PathBuf> {
    Ok(default_dest_parent().join(format!("snapshot-{}", unix_secs()?)))
}

/// Effective UID from `/proc/self/status` (std-only; no unsafe).
/// `None` when unreadable, in which case no refusal is made and the
/// walk itself reports any permission failure.
fn effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("Uid:")?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    })
}

fn root_only_refusal(source: &Path, euid: Option<u32>) -> Option<Error> {
    let root_only = ROOT_ONLY_SOURCES
        .iter()
        .any(|path| source == Path::new(path));
    (root_only && euid.is_some_and(|uid| uid != 0)).then(|| {
        invalid(format!(
            "{} snapshot is root-only: backup scope for the admin account is user files only, and no sudo/doas ships. Snapshot your home directory (the default) or run from a root shell (console/rescue)",
            source.display()
        ))
    })
}

fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn kind(metadata: &Metadata) -> Option<Kind> {
    let file_type = metadata.file_type();
    if file_type.is_file() {
        Some(Kind::File)
    } else if file_type.is_dir() {
        Some(Kind::Dir)
    } else if file_type.is_symlink() {
        Some(Kind::Symlink)
    } else {
        None
    }
}

fn required_metadata(path: &Path) -> Result<Metadata> {
    fs::symlink_metadata(path).map_err(|error| {
        io::Error::new(error.kind(), format!("{}: {error}", path.display())).into()
    })
}

fn require_kind(path: &Path, expected: Kind) -> Result<()> {
    if kind(&required_metadata(path)?) != Some(expected) {
        return Err(invalid(format!(
            "expected {expected} at {}",
            path.display()
        )));
    }
    Ok(())
}

fn skip_vanished<T>(result: Result<T>, skipped: &mut usize) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            *skipped = skipped.saturating_add(1);
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

// Resolve the existing prefix even when the last directories do not exist yet.
fn prospective(path: &Path) -> Result<PathBuf> {
    let mut prefix = path;
    let mut suffix = Vec::new();
    while metadata(prefix)?.is_none() {
        let name = prefix
            .file_name()
            .ok_or_else(|| invalid(format!("cannot resolve {}", path.display())))?;
        suffix.push(name);
        prefix = parent(prefix)?;
    }
    Ok(fs::canonicalize(prefix)?.join(suffix.into_iter().rev().collect::<PathBuf>()))
}

fn parent(path: &Path) -> Result<&Path> {
    path.parent()
        .ok_or_else(|| invalid(format!("expected a parent for {}", path.display())))
}

fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = File::open(parent).and_then(|directory| directory.sync_all());
    }
}

fn partial_path(dest: &Path) -> PathBuf {
    let mut name = dest.as_os_str().to_os_string();
    name.push(format!(".partial-{}", std::process::id()));
    PathBuf::from(name)
}

fn reject_existing_dest(dest: &Path) -> Result<()> {
    if metadata(dest)?.is_some() {
        return Err(invalid(format!(
            "destination already exists: {}",
            dest.display()
        )));
    }
    Ok(())
}

fn default_backup_exclusion<'a>(source: &Path, backup_parent: &'a Path) -> Option<&'a Path> {
    (backup_parent != source && backup_parent.starts_with(source)).then_some(backup_parent)
}

/// Inspect sources without creating the destination or reading file contents.
/// Relative sources retain their relative layout. A source of `/` or `.`
/// contributes its descendants directly under the snapshot data directory.
pub fn plan_snapshot(sources: &[impl AsRef<Path>], dest: impl AsRef<Path>) -> Result<SnapshotPlan> {
    if sources.is_empty() {
        return Err(invalid("at least one source is required"));
    }
    let dest = absolute(dest.as_ref())?;
    let name = dest
        .file_name()
        .ok_or_else(|| invalid("destination must name a directory"))?;
    let dest = prospective(parent(&dest)?)?.join(name);
    reject_existing_dest(&dest)?;
    let partial = partial_path(&dest);
    // Resolve ancestor aliases while preserving a possible symlink at the backup path itself.
    let backup_parents: Vec<PathBuf> = [default_dest_parent(), PathBuf::from(LEGACY_DEST_PARENT)]
        .into_iter()
        .map(|backup_parent| {
            parent(&backup_parent)
                .and_then(prospective)
                .map(|path| path.join("backups"))
                .unwrap_or(backup_parent)
        })
        .collect();
    let mut plan = SnapshotPlan {
        dest,
        sources: Vec::new(),
        entries: BTreeMap::new(),
        skipped: 0,
    };
    for source in sources {
        let source = source.as_ref();
        if source.as_os_str().is_empty() || source.components().any(|c| c == Component::ParentDir) {
            return Err(invalid(format!("invalid source path: {:?}", source)));
        }
        let relative: PathBuf = source
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        let absolute = absolute(source)?;
        let root = if let Some(name) = absolute.file_name() {
            fs::canonicalize(parent(&absolute)?)?.join(name)
        } else {
            fs::canonicalize(&absolute)?
        };
        if let Some(error) = root_only_refusal(&root, effective_uid()) {
            return Err(error);
        }
        plan.sources.push(source.to_owned());
        let meta = required_metadata(&root)?;
        if root.starts_with(&plan.dest) || root.starts_with(&partial) {
            continue;
        }
        let mut excluded = vec![plan.dest.clone(), partial.clone()];
        excluded.extend(
            backup_parents
                .iter()
                .filter_map(|backup_parent| default_backup_exclusion(&root, backup_parent))
                .map(Path::to_owned),
        );
        collect_source(&root, &relative, meta, &excluded, &mut plan)?;
    }
    Ok(plan)
}

fn collect_source(
    path: &Path,
    relative: &Path,
    meta: Metadata,
    excluded: &[PathBuf],
    plan: &mut SnapshotPlan,
) -> Result<()> {
    let Some(kind) = kind(&meta) else {
        plan.skipped = plan.skipped.saturating_add(1);
        return Ok(());
    };
    let children = if kind == Kind::Dir {
        Some(fs::read_dir(path)?)
    } else {
        None
    };
    if !relative.as_os_str().is_empty() {
        let entry = Entry {
            kind,
            mode: meta.mode() & 0o7777,
            size: if kind == Kind::File { meta.len() } else { 0 },
            sha256: None,
            uid: meta.uid(),
            gid: meta.gid(),
            path: relative.to_owned(),
            target: if kind == Kind::Symlink {
                Some(fs::read_link(path)?)
            } else {
                None
            },
        };
        if plan
            .entries
            .insert(relative.to_owned(), (entry, path.to_owned()))
            .is_some()
        {
            return Err(invalid(format!(
                "duplicate destination path: {:?}",
                relative
            )));
        }
    }
    if let Some(children) = children {
        for child in children {
            let result = (|| {
                let child = child?;
                let path = child.path();
                if excluded.iter().any(|excluded| path.starts_with(excluded)) {
                    return Ok(());
                }
                collect_source(
                    &path,
                    &relative.join(child.file_name()),
                    required_metadata(&path)?,
                    excluded,
                    plan,
                )
            })();
            skip_vanished(result, &mut plan.skipped)?;
        }
    }
    Ok(())
}

/// Counts of entries published and entries skipped across planning and apply.
#[derive(Debug)]
pub struct SnapshotReport {
    pub totals: Totals,
    pub skipped: usize,
    /// SHA-256 of the written manifest; record it to pin later verify/restore.
    pub manifest_sha256: String,
}

/// Publish a snapshot via a private sibling staging directory.
pub fn apply_snapshot(plan: &SnapshotPlan) -> Result<SnapshotReport> {
    reject_existing_dest(&plan.dest)?;
    let partial = partial_path(&plan.dest);
    fs::create_dir_all(parent(&plan.dest)?)?;
    fs::DirBuilder::new().mode(0o700).create(&partial)?;
    let result = (|| {
        let data = partial.join("data");
        fs::create_dir(&data)?;
        let mut entries = Vec::with_capacity(plan.entries.len());
        let mut skipped = plan.skipped;
        for (planned, source) in plan.entries.values() {
            if skip_vanished(require_kind(source, planned.kind), &mut skipped)?.is_none() {
                continue;
            }
            let mut entry = planned.clone();
            let input = match entry.kind {
                Kind::Dir => None,
                Kind::Symlink => {
                    let Some(target) =
                        skip_vanished(fs::read_link(source).map_err(Error::from), &mut skipped)?
                    else {
                        continue;
                    };
                    entry.target = Some(target);
                    None
                }
                Kind::File => {
                    let Some(input) =
                        skip_vanished(File::open(source).map_err(Error::from), &mut skipped)?
                    else {
                        continue;
                    };
                    Some(input)
                }
            };
            let output = data.join(&entry.path);
            fs::create_dir_all(parent(&output)?)?;
            if let Some(input) = input {
                let file = File::create_new(&output)?;
                let (size, digest) = copy_and_hash(input, &file)?;
                file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
                file.sync_all()?;
                entry.size = size;
                entry.sha256 = Some(to_hex(&digest));
            } else if let Some(target) = &entry.target {
                symlink(target, &output)?;
            } else {
                fs::create_dir(&output)?;
            }
            entries.push(entry);
        }
        for entry in entries.iter().rev().filter(|entry| entry.kind == Kind::Dir) {
            fs::set_permissions(
                data.join(&entry.path),
                fs::Permissions::from_mode(entry.mode),
            )?;
        }
        write_manifest(&partial.join(MANIFEST_NAME), &plan.sources, &entries)?;
        reject_existing_dest(&plan.dest)?;
        let manifest_sha256 = read_manifest_text(&partial, None)?.1;
        fs::rename(&partial, &plan.dest)?;
        sync_parent(&plan.dest);
        Ok(SnapshotReport {
            totals: Totals::from_entries(&entries),
            skipped,
            manifest_sha256,
        })
    })();
    if result.is_err() {
        let _ = remove_tree(&partial);
    }
    result
}

fn escape(path: &Path) -> String {
    let mut encoded = String::new();
    for &byte in path.as_os_str().as_bytes() {
        match byte {
            b'\\' => encoded.push_str("\\\\"),
            b'\t' => encoded.push_str("\\t"),
            b'\n' => encoded.push_str("\\n"),
            b'\r' => encoded.push_str("\\r"),
            b' '..=b'~' => encoded.push(char::from(byte)),
            _ => {
                use fmt::Write as _;
                let _ = write!(encoded, "\\x{byte:02x}");
            }
        }
    }
    encoded
}

fn unescape(field: &str) -> Option<PathBuf> {
    let mut decoded = Vec::new();
    let mut bytes = field.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'\\' => match bytes.next()? {
                b'\\' => b'\\',
                b't' => b'\t',
                b'n' => b'\n',
                b'r' => b'\r',
                b'x' => {
                    let high = char::from(bytes.next()?).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    (high * 16 + low) as u8
                }
                _ => return None,
            },
            b'\r' => return None,
            _ => byte,
        });
    }
    if decoded.is_empty() || decoded.contains(&0) {
        return None;
    }
    Some(PathBuf::from(OsString::from_vec(decoded)))
}

fn write_manifest(path: &Path, sources: &[PathBuf], entries: &[Entry]) -> Result<()> {
    let mut out = BufWriter::new(File::create_new(path)?);
    writeln!(out, "OXB\t1\ncreated\t{}", unix_secs()?)?;
    write!(out, "sources")?;
    for source in sources {
        write!(out, "\t{}", escape(source))?;
    }
    writeln!(out)?;
    for entry in entries {
        write!(
            out,
            "{}\t{:04o}\t{}\t{}\t{}\t{}\t{}",
            entry.kind,
            entry.mode,
            entry.size,
            entry.sha256.as_deref().unwrap_or("-"),
            entry.uid,
            entry.gid,
            escape(&entry.path)
        )?;
        if let Some(target) = &entry.target {
            write!(out, "\t{}", escape(target))?;
        }
        writeln!(out)?;
    }
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(())
}

/// Upper bound on manifest size, so a hostile snapshot cannot exhaust memory.
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;

/// Parse a 64-digit SHA-256 hex string, rejecting anything else.
fn normalize_digest(value: &str) -> Result<String> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err(invalid("expected manifest digest must be 64 hex digits"))
    }
}

/// Read the manifest bytes once, optionally require their SHA-256 to equal
/// `expected`, and return the text. Hashing and parsing share one read.
fn read_manifest_text(snapshot: &Path, expected: Option<&str>) -> Result<(String, String)> {
    use std::io::Read;
    let expected = expected.map(normalize_digest).transpose()?;
    require_kind(snapshot, Kind::Dir)?;
    let path = snapshot.join(MANIFEST_NAME);
    require_kind(&path, Kind::File)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid("manifest exceeds the maximum supported size"));
    }
    let mut hasher = sha256::Sha256::new();
    hasher.update(&bytes);
    let digest = to_hex(&hasher.finalize());
    if expected
        .as_ref()
        .is_some_and(|expected| *expected != digest)
    {
        return Err(Error::VerificationFailed(vec![format!(
            "manifest SHA-256 mismatch: expected {}, found {digest}",
            expected.unwrap_or_default()
        )]));
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid("manifest is not valid UTF-8"))?;
    Ok((text, digest))
}

/// SHA-256 of the snapshot manifest as lowercase hex. Record it out of band
/// (it transitively covers every payload hash) and pass it back to detect a
/// manifest that was rewritten together with its payload.
pub fn manifest_digest(snapshot: impl AsRef<Path>) -> Result<String> {
    Ok(read_manifest_text(&fs::canonicalize(snapshot)?, None)?.1)
}

fn read_manifest(snapshot: &Path, expected: Option<&str>) -> Result<BTreeMap<PathBuf, Entry>> {
    let content = read_manifest_text(snapshot, expected)?.0;
    let mut lines = content.split_terminator('\n');
    if lines.next() != Some("OXB\t1") {
        return Err(invalid(
            "invalid manifest header or unsupported format version",
        ));
    }
    lines
        .next()
        .and_then(|line| line.strip_prefix("created\t"))
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| invalid("invalid manifest creation time"))?;
    let sources = lines
        .next()
        .and_then(|line| line.strip_prefix("sources\t"))
        .ok_or_else(|| invalid("missing manifest sources"))?;
    if sources.split('\t').any(|field| unescape(field).is_none()) {
        return Err(invalid("invalid manifest source field"));
    }
    let mut entries = BTreeMap::new();
    for (index, line) in lines.enumerate() {
        let entry = parse_entry(line, index + 4)?;
        let path = entry.path.clone();
        if entries.insert(path.clone(), entry).is_some() {
            return Err(invalid(format!("duplicate manifest path: {:?}", path)));
        }
    }
    for path in entries.keys() {
        for ancestor in path.ancestors().skip(1) {
            if entries
                .get(ancestor)
                .is_some_and(|entry| entry.kind != Kind::Dir)
            {
                return Err(invalid(format!(
                    "non-directory manifest ancestor: {:?}",
                    ancestor
                )));
            }
        }
    }
    Ok(entries)
}

fn parse_entry(line: &str, line_number: usize) -> Result<Entry> {
    let malformed = || invalid(format!("malformed manifest entry on line {line_number}"));
    let fields: Vec<_> = line.split('\t').collect();
    let [kind_field, mode, size, hash, uid, gid, path, rest @ ..] = fields.as_slice() else {
        return Err(malformed());
    };
    let mode = u32::from_str_radix(mode, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
        .ok_or_else(malformed)?;
    let size = size.parse().map_err(|_| malformed())?;
    let uid = uid.parse().map_err(|_| malformed())?;
    let gid = gid.parse().map_err(|_| malformed())?;
    let (kind, sha256, target) = match (*kind_field, *hash, rest) {
        ("file", hash, [])
            if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            (Kind::File, Some(hash.to_ascii_lowercase()), None)
        }
        ("dir", "-", []) if size == 0 => (Kind::Dir, None, None),
        ("symlink", "-", [target]) if size == 0 => (
            Kind::Symlink,
            None,
            Some(unescape(target).ok_or_else(malformed)?),
        ),
        _ => return Err(malformed()),
    };
    let path = unescape(path).ok_or_else(malformed)?;
    if !path.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(invalid(format!(
            "unsafe manifest path on line {line_number}: {:?}",
            path
        )));
    }
    let path = path.components().collect();
    Ok(Entry {
        kind,
        mode,
        size,
        sha256,
        uid,
        gid,
        path,
        target,
    })
}

/// Payload verification results. An empty mismatch list means success.
#[derive(Debug)]
pub struct VerifyReport {
    pub totals: Totals,
    pub mismatches: Vec<String>,
}

impl VerifyReport {
    pub fn is_valid(&self) -> bool {
        self.mismatches.is_empty()
    }
}

fn inventory(root: &Path, relative: &Path, actual: &mut BTreeMap<PathBuf, Metadata>) -> Result<()> {
    for child in fs::read_dir(root.join(relative))? {
        let child = child?;
        let path = relative.join(child.file_name());
        let meta = required_metadata(&child.path())?;
        if meta.is_dir() {
            inventory(root, &path, actual)?;
        }
        actual.insert(path, meta);
    }
    Ok(())
}

fn verify_entries(snapshot: &Path, entries: &BTreeMap<PathBuf, Entry>) -> Result<VerifyReport> {
    let mut report = VerifyReport {
        totals: Totals::from_entries(entries.values()),
        mismatches: Vec::new(),
    };
    let data = snapshot.join("data");
    if !metadata(&data)?.is_some_and(|meta| meta.is_dir()) {
        report
            .mismatches
            .push("missing data directory or wrong kind at data/".into());
        return Ok(report);
    }
    let mut actual = BTreeMap::new();
    inventory(&data, Path::new(""), &mut actual)?;
    let mut parents = BTreeSet::new();
    for entry in entries.values() {
        parents.extend(entry.path.ancestors().skip(1));
        let Some(meta) = actual.remove(&entry.path) else {
            report
                .mismatches
                .push(format!("missing entry: {:?}", entry.path));
            continue;
        };
        if kind(&meta) != Some(entry.kind) {
            report
                .mismatches
                .push(format!("wrong kind: {:?}", entry.path));
            continue;
        }
        let path = data.join(&entry.path);
        match entry.kind {
            Kind::File => {
                if meta.len() != entry.size {
                    report
                        .mismatches
                        .push(format!("size mismatch: {:?}", entry.path));
                }
                let digest = to_hex(&hash_reader(File::open(path)?)?);
                if entry.sha256.as_deref() != Some(digest.as_str()) {
                    report
                        .mismatches
                        .push(format!("SHA-256 mismatch: {:?}", entry.path));
                }
            }
            Kind::Symlink => {
                let actual = fs::read_link(path)?;
                if entry.target.as_deref().map(Path::as_os_str) != Some(actual.as_os_str()) {
                    report
                        .mismatches
                        .push(format!("symlink target mismatch: {:?}", entry.path));
                }
            }
            Kind::Dir => {}
        }
    }
    for (path, meta) in actual {
        if !(meta.is_dir() && parents.contains(path.as_path())) {
            report.mismatches.push(format!("extra entry: {:?}", path));
        }
    }
    Ok(report)
}

/// Read the manifest and verify the payload tree without making changes.
pub fn verify_snapshot(snapshot_dir: impl AsRef<Path>) -> Result<VerifyReport> {
    verify_snapshot_pinned(snapshot_dir, None)
}

/// Like [`verify_snapshot`], but first requires the manifest SHA-256 to equal
/// `expected_manifest_sha256`, which authenticates the manifest itself.
pub fn verify_snapshot_pinned(
    snapshot_dir: impl AsRef<Path>,
    expected_manifest_sha256: Option<&str>,
) -> Result<VerifyReport> {
    let snapshot = fs::canonicalize(snapshot_dir)?;
    verify_entries(
        &snapshot,
        &read_manifest(&snapshot, expected_manifest_sha256)?,
    )
}

/// Write a path-ordered comparison of two snapshot manifests. Returns true if entries differ.
pub fn diff_snapshots(from: &Path, to: &Path, mut out: impl Write) -> Result<bool> {
    let from = read_manifest(&fs::canonicalize(from)?, None)?;
    let to = read_manifest(&fs::canonicalize(to)?, None)?;
    let paths: BTreeSet<_> = from.keys().chain(to.keys()).collect();
    let (mut added, mut removed, mut changed) = (0, 0, 0);
    for path in paths {
        match (from.get(path), to.get(path)) {
            (None, Some(_)) => {
                writeln!(out, "added {path:?}")?;
                added += 1;
            }
            (Some(_), None) => {
                writeln!(out, "removed {path:?}")?;
                removed += 1;
            }
            (Some(before), Some(after)) => {
                let fields: Vec<_> = [
                    ("kind", before.kind != after.kind),
                    ("size", before.size != after.size),
                    ("mode", before.mode != after.mode),
                    ("hash", before.sha256 != after.sha256),
                    ("uid", before.uid != after.uid),
                    ("gid", before.gid != after.gid),
                    (
                        "target",
                        before.target.as_deref().map(Path::as_os_str)
                            != after.target.as_deref().map(Path::as_os_str),
                    ),
                ]
                .into_iter()
                .filter_map(|(field, differs)| differs.then_some(field))
                .collect();
                if !fields.is_empty() {
                    writeln!(out, "changed {path:?}: {}", fields.join(", "))?;
                    changed += 1;
                }
            }
            (None, None) => unreachable!("path came from one of the manifests"),
        }
    }
    writeln!(out, "{added} added, {removed} removed, {changed} changed")?;
    out.flush()?;
    Ok(added + removed + changed > 0)
}

/// Directories refused as a list/prune destination. Exact match after
/// canonicalization, so subdirectories such as the default backup parent work.
const PROTECTED_DESTS: &[&str] = &[
    "/",
    "/etc",
    "/var",
    "/var/lib",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/home",
    "/root",
    "/boot",
    "/bin",
    "/sbin",
    "/lib",
];

/// A snapshot directory found under a backup destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotInfo {
    pub name: String,
    pub path: PathBuf,
    /// Unix seconds parsed from the `snapshot-<unix_secs>` name.
    pub created: u64,
}

/// Snapshots oldest-first, plus notes about name matches that were not candidates.
#[derive(Debug, Default)]
pub struct Scan {
    pub snapshots: Vec<SnapshotInfo>,
    pub skipped: Vec<String>,
}

/// Retention split of a scan: `remove` is the excess oldest, `keep` the newest N.
#[derive(Debug)]
pub struct PrunePlan {
    pub keep: Vec<SnapshotInfo>,
    pub remove: Vec<SnapshotInfo>,
    pub skipped: Vec<String>,
}

fn snapshot_secs(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("snapshot-")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn has_manifest(snapshot: &Path) -> Result<bool> {
    Ok(metadata(&snapshot.join(MANIFEST_NAME))?.is_some_and(|meta| meta.is_file()))
}

/// List `snapshot-<unix_secs>` directories that contain a manifest, oldest first.
/// Symlinks are reported in `skipped` and never followed. Other names are ignored.
pub fn scan_snapshots(dest: impl AsRef<Path>) -> Result<Scan> {
    let dest = fs::canonicalize(dest)?;
    if PROTECTED_DESTS.iter().any(|path| dest == Path::new(path)) {
        return Err(invalid(format!(
            "refusing system directory as backup destination: {}",
            dest.display()
        )));
    }
    require_kind(&dest, Kind::Dir)?;
    let mut scan = Scan::default();
    for item in fs::read_dir(&dest)? {
        let item = item?;
        let file_name = item.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(created) = snapshot_secs(name) else {
            continue;
        };
        let path = item.path();
        let meta = required_metadata(&path)?;
        if meta.file_type().is_symlink() {
            scan.skipped
                .push(format!("{name}: is a symlink, not followed"));
        } else if !meta.is_dir() {
            scan.skipped.push(format!("{name}: not a directory"));
        } else if !has_manifest(&path)? {
            scan.skipped.push(format!("{name}: no {MANIFEST_NAME}"));
        } else {
            scan.snapshots.push(SnapshotInfo {
                name: name.to_owned(),
                path,
                created,
            });
        }
    }
    scan.snapshots
        .sort_by(|a, b| (a.created, &a.name).cmp(&(b.created, &b.name)));
    Ok(scan)
}

/// Choose the oldest snapshots beyond `keep`. `keep` must be at least 1, so the
/// newest snapshot is never selected. Deletes nothing.
pub fn plan_prune(dest: impl AsRef<Path>, keep: usize) -> Result<PrunePlan> {
    if keep == 0 {
        return Err(invalid("--keep must be at least 1"));
    }
    let Scan {
        mut snapshots,
        skipped,
    } = scan_snapshots(dest)?;
    let kept = snapshots.split_off(snapshots.len().saturating_sub(keep));
    Ok(PrunePlan {
        keep: kept,
        remove: snapshots,
        skipped,
    })
}

fn remove_snapshot(path: &Path) -> Result<()> {
    // Re-check at delete time: a symlink or marker-less directory is never removed.
    if !required_metadata(path)?.is_dir() || !has_manifest(path)? {
        return Err(invalid(format!(
            "no longer a snapshot directory, not removed: {}",
            path.display()
        )));
    }
    remove_tree(path)?;
    Ok(())
}

/// Snapshots keep source modes, so a read-only directory needs owner access
/// before its entries can be unlinked. Symlinks are never followed.
fn remove_tree(path: &Path) -> io::Result<()> {
    fn unlock(dir: &Path) -> io::Result<()> {
        let mode = fs::symlink_metadata(dir)?.mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            // If this fails, the removal below reports the real obstacle.
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
        }
        for child in fs::read_dir(dir)? {
            let child = child?;
            if child.file_type()?.is_dir() {
                unlock(&child.path())?;
            }
        }
        Ok(())
    }
    if fs::symlink_metadata(path)?.is_dir() {
        unlock(path)?;
    }
    fs::remove_dir_all(path)
}

/// Delete each snapshot in `plan.remove`, continuing past failures.
pub fn apply_prune(plan: &PrunePlan) -> Vec<(String, Result<()>)> {
    plan.remove
        .iter()
        .map(|snapshot| (snapshot.name.clone(), remove_snapshot(&snapshot.path)))
        .collect()
}

/// Relationship between a snapshot entry and the planned target path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreAction {
    Create,
    OverwriteIdentical,
    OverwriteDiffers,
}

impl fmt::Display for RestoreAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Create => "create",
            Self::OverwriteIdentical => "overwrite-identical",
            Self::OverwriteDiffers => "overwrite-differs",
        })
    }
}

/// A manifest entry together with its planned action.
#[derive(Debug)]
pub struct RestoreEntry {
    pub entry: Entry,
    pub action: RestoreAction,
    /// Whether applying this entry needs explicit permission to replace a path.
    pub requires_force: bool,
}

/// A read-only restore preview for a verified snapshot.
#[derive(Debug)]
pub struct RestorePlan {
    snapshot: PathBuf,
    target_root: PathBuf,
    entries: Vec<RestoreEntry>,
    pinned_manifest: Option<String>,
}

impl RestorePlan {
    pub fn target_root(&self) -> &Path {
        &self.target_root
    }

    pub fn entries(&self) -> &[RestoreEntry] {
        &self.entries
    }

    pub fn totals(&self) -> Totals {
        Totals::from_entries(self.entries.iter().map(|item| &item.entry))
    }
}

fn check_target_root(root: &Path) -> Result<()> {
    for ancestor in root.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if metadata(ancestor)?.is_some_and(|meta| !meta.is_dir()) {
            return Err(invalid(format!(
                "restore root passes through a non-directory: {:?}",
                ancestor
            )));
        }
    }
    Ok(())
}

/// Verify the snapshot first, then classify what a restore would change.
pub fn plan_restore(
    snapshot_dir: impl AsRef<Path>,
    target_root: impl AsRef<Path>,
) -> Result<RestorePlan> {
    plan_restore_pinned(snapshot_dir, target_root, None)
}

/// Like [`plan_restore`], but refuses a manifest whose SHA-256 differs from
/// `expected_manifest_sha256`. The pin is re-checked by [`apply_restore`].
pub fn plan_restore_pinned(
    snapshot_dir: impl AsRef<Path>,
    target_root: impl AsRef<Path>,
    expected_manifest_sha256: Option<&str>,
) -> Result<RestorePlan> {
    let snapshot = fs::canonicalize(snapshot_dir)?;
    let entries = read_manifest(&snapshot, expected_manifest_sha256)?;
    let report = verify_entries(&snapshot, &entries)?;
    if !report.is_valid() {
        return Err(Error::VerificationFailed(report.mismatches));
    }
    let target_root = absolute(target_root.as_ref())?;
    check_target_root(&target_root)?;
    let target_root = prospective(&target_root)?;
    let mut plan = RestorePlan {
        snapshot,
        target_root,
        entries: Vec::new(),
        pinned_manifest: expected_manifest_sha256.map(normalize_digest).transpose()?,
    };
    // Descendants of a directory that will be created or replaced are absent
    // in the planned tree, even if the old path is a symlink to a directory.
    let mut new_dirs = BTreeSet::new();
    let mut checked_parents = BTreeSet::new();
    for entry in entries.into_values() {
        let path = plan.target_root.join(&entry.path);
        if path.starts_with(&plan.snapshot) {
            return Err(invalid(format!(
                "restore path overlaps the snapshot: {:?}",
                path
            )));
        }
        let below_new_dir = entry.path.ancestors().skip(1).any(|p| new_dirs.contains(p));
        let existing = if below_new_dir {
            None
        } else {
            for ancestor in entry
                .path
                .ancestors()
                .skip(1)
                .filter(|p| !p.as_os_str().is_empty())
            {
                if checked_parents.insert(ancestor.to_owned()) {
                    let destination = plan.target_root.join(ancestor);
                    if metadata(&destination)?.is_some_and(|meta| !meta.is_dir()) {
                        return Err(invalid(format!(
                            "non-directory restore ancestor: {:?}",
                            destination
                        )));
                    }
                }
            }
            metadata(&path)?
        };
        let (action, requires_force) = classify(&entry, &path, existing.as_ref())?;
        if entry.kind == Kind::Dir && existing.as_ref().is_none_or(|meta| !meta.is_dir()) {
            new_dirs.insert(entry.path.clone());
        }
        plan.entries.push(RestoreEntry {
            entry,
            action,
            requires_force,
        });
    }
    Ok(plan)
}

fn classify(
    entry: &Entry,
    path: &Path,
    existing: Option<&Metadata>,
) -> Result<(RestoreAction, bool)> {
    let Some(meta) = existing else {
        return Ok((RestoreAction::Create, false));
    };
    if kind(meta) != Some(entry.kind) {
        return Ok((RestoreAction::OverwriteDiffers, true));
    }
    let mode_matches = meta.mode() & 0o7777 == entry.mode;
    let identical = match entry.kind {
        Kind::Dir => mode_matches,
        Kind::File => {
            mode_matches
                && meta.len() == entry.size
                && entry.sha256.as_deref()
                    == Some(to_hex(&hash_reader(File::open(path)?)?).as_str())
        }
        Kind::Symlink => {
            entry.target.as_deref().map(Path::as_os_str) == Some(fs::read_link(path)?.as_os_str())
        }
    };
    if identical {
        Ok((RestoreAction::OverwriteIdentical, false))
    } else {
        Ok((RestoreAction::OverwriteDiffers, entry.kind != Kind::Dir))
    }
}

/// Counts of entries processed by a successful restore.
#[derive(Debug, Default)]
pub struct RestoreReport {
    pub created: usize,
    pub overwritten: usize,
    pub identical: usize,
    /// Files restored without a setuid/setgid bit because the recorded owner
    /// or group is not the one the restored file ended up with.
    pub setid_dropped: usize,
}

/// Returns true if a setuid or setgid bit was withheld.
fn restore_file(source: &Path, output: &Path, entry: &Entry) -> Result<bool> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let temp = parent(output)?.join(format!(
        ".oxb-restore-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        let (size, hash) = copy_and_hash(File::open(source)?, &file)?;
        if size != entry.size || entry.sha256.as_deref() != Some(to_hex(&hash).as_str()) {
            return Err(invalid(format!(
                "snapshot file changed during restore: {:?}",
                entry.path
            )));
        }
        // Ownership is never set, so a setid bit would grant the restoring
        // user's (often root's) identity instead of the recorded one.
        let meta = file.metadata()?;
        let mut mode = entry.mode;
        if meta.uid() != entry.uid {
            mode &= !0o4000;
        }
        if meta.gid() != entry.gid {
            mode &= !0o2000;
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&temp, output)?;
        sync_parent(output);
        Ok(mode != entry.mode)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

/// Re-verify and reclassify before writing. Force permits conflicting entries
/// to be replaced, but only an empty directory can be replaced by another kind.
pub fn apply_restore(plan: &RestorePlan, force: bool) -> Result<RestoreReport> {
    let plan = plan_restore_pinned(
        &plan.snapshot,
        &plan.target_root,
        plan.pinned_manifest.as_deref(),
    )?;
    for item in &plan.entries {
        let output = plan.target_root.join(&item.entry.path);
        if item.requires_force && !force {
            return Err(invalid(format!(
                "restore conflict at {:?}; use --force to replace it",
                output
            )));
        }
        if item.requires_force
            && item.entry.kind != Kind::Dir
            && metadata(&output)?.is_some_and(|meta| meta.is_dir())
            && fs::read_dir(&output)?.next().transpose()?.is_some()
        {
            return Err(invalid(format!(
                "cannot replace nonempty directory: {:?}",
                output
            )));
        }
    }
    let mut report = RestoreReport::default();
    let mut dir_modes = Vec::new();
    for item in plan.entries {
        match item.action {
            RestoreAction::Create => report.created += 1,
            RestoreAction::OverwriteDiffers => report.overwritten += 1,
            RestoreAction::OverwriteIdentical => {
                report.identical += 1;
                continue;
            }
        }
        let entry = item.entry;
        let output = plan.target_root.join(&entry.path);
        fs::create_dir_all(parent(&output)?)?;
        let existing = metadata(&output)?;
        if let Some(meta) = &existing {
            if meta.is_dir() && entry.kind != Kind::Dir {
                fs::remove_dir(&output)?;
            } else if entry.kind == Kind::Symlink || entry.kind == Kind::Dir && !meta.is_dir() {
                fs::remove_file(&output)?;
            }
        }
        match entry.kind {
            Kind::Dir => {
                if !existing.is_some_and(|meta| meta.is_dir()) {
                    fs::DirBuilder::new().mode(0o700).create(&output)?;
                }
                dir_modes.push((output, entry.mode));
            }
            Kind::File => {
                let source = plan.snapshot.join("data").join(&entry.path);
                report.setid_dropped += usize::from(restore_file(&source, &output, &entry)?);
            }
            Kind::Symlink => {
                let target = entry
                    .target
                    .as_ref()
                    .ok_or_else(|| invalid("missing symlink target"))?;
                symlink(target, output)?;
            }
        }
    }
    for (path, mode) in dir_modes.into_iter().rev() {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests;
