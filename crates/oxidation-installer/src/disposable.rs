//! Disposable-image rehearsal: the only installer mode that writes
//! anything, and it writes only inside a regular file.
//!
//! A real (destructive) install stays unimplemented. This module lets
//! the execution plan be rehearsed end to end against a disposable VM
//! image -- a raw/`.img` file gets a real protective MBR + GPT written
//! into the file itself; a `.qcow2` container is simulated only,
//! because writing a raw GPT into it would corrupt the container
//! format. No block device is ever opened: `/dev/...` targets, loop
//! devices, mounted images, loop-attached backing files, symlinks,
//! hardlinked files, and files owned by someone else are all refused
//! before any write, and the target identity (dev + inode + sizes) is
//! re-checked on the opened file handle immediately before writing.
//!
//! The same destructive-install guards as `safety.rs` apply: explicit
//! `wipe = true`, a WIPE phrase bound to the canonical path and a
//! serial derived from the file identity, pinned serial + exact
//! virtual size, verified backup evidence (a local backup is hashed,
//! not attested, and must not alias the target), and a rollback plan.

use std::borrow::Borrow;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::exec_plan::{self, BackupEvidence, Sha256};
#[cfg(test)]
use crate::gpt::crc32;
use crate::gpt::{
    expected_lbas, role_gpt_identity, verify_gpt_regions, write_gpt, ExpectedPartition, GptImage,
    GptRegions, GptWritePartition, GPT_ENTRIES_BYTES, MIN_TOTAL_SECTORS, SECTOR_BYTES,
};
use crate::safety::{self, unescape_mount, PartitionPlanEntry};
use crate::Answers;

const SECTOR: u64 = SECTOR_BYTES as u64;
const QCOW2_MAGIC: [u8; 4] = [0x51, 0x46, 0x49, 0xfb]; // "QFI\xfb"

// Linux fcntl ABI values. Keep this crate dependency-free.
const O_NONBLOCK: i32 = if cfg!(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6",
)) {
    0x80
} else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
    0x4000
} else {
    0x800
};

type FileIdentity = (u64, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Raw,
    Qcow2,
}

/// Host state the gate needs, injected so tests can simulate a mounted
/// or loop-attached image without privileges.
#[derive(Debug, Default)]
pub struct SystemState {
    /// (source, mountpoint) pairs from /proc/mounts, unescaped.
    pub mounts: Vec<(String, String)>,
    /// Backing-file paths of attached loop devices.
    pub loop_backings: Vec<String>,
    /// Device/inode pairs for regular-file mountpoints.
    mounted_files: Vec<FileIdentity>,
    /// Regular files held open by other processes with readable fd tables.
    open_holders: Vec<(FileIdentity, u32)>,
    /// Effective uid of this process, when it can be determined.
    pub uid: Option<u32>,
    /// False when any probe source was unreadable. The gate fails
    /// closed on an incomplete snapshot instead of assuming the
    /// image is unmounted and unattached.
    pub probe_complete: bool,
}

#[derive(Debug, Clone)]
pub struct DisposableTarget {
    pub canonical: PathBuf,
    pub kind: ImageKind,
    pub file_size: u64,
    pub virtual_size: u64,
    pub dev: u64,
    pub ino: u64,
    /// `DISP-<16 hex>` derived from canonical path + dev/ino + sizes;
    /// stable across the rehearsal write (size and inode do not change).
    pub serial: String,
    pub expected_wipe_phrase: String,
    pub partition_plan: Vec<PartitionPlanEntry>,
    pub had_gpt: bool,
}

#[derive(Debug, Default)]
pub struct GateReport {
    pub target: Option<DisposableTarget>,
    pub blockers: Vec<String>,
}

impl GateReport {
    pub fn ready(&self) -> bool {
        self.blockers.is_empty() && self.target.is_some()
    }
}

fn mounted_files(mountinfo: &str) -> std::io::Result<Vec<FileIdentity>> {
    let mut files = Vec::new();
    for line in mountinfo.lines() {
        let mut fields = line.split_whitespace().skip(3);
        let (Some(root), Some(mountpoint)) = (fields.next(), fields.next()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing mount root or mountpoint",
            ));
        };
        // The root of an entire filesystem is a directory.
        if root == "/" {
            continue;
        }
        // The mount root is relative to its filesystem. Stat the visible
        // mountpoint to compare the file itself with the target.
        let metadata = std::fs::metadata(unescape_mount(mountpoint))?;
        if metadata.is_file() {
            files.push((metadata.dev(), metadata.ino()));
        }
    }
    Ok(files)
}

/// Read-only host probe: /proc/mounts, mountinfo file mounts, loop
/// backing files, processes holding files open, own uid. Any source
/// that cannot be read marks the snapshot incomplete and the gate
/// refuses; probes never fail open.
pub fn probe_system_state() -> SystemState {
    let mut complete = true;
    let mounts = match std::fs::read_to_string("/proc/mounts") {
        Ok(text) => text
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let source = fields.next()?;
                let mountpoint = fields.next()?;
                Some((unescape_mount(source), unescape_mount(mountpoint)))
            })
            .collect(),
        Err(_) => {
            complete = false;
            Vec::new()
        }
    };
    let mounted_files = match std::fs::read_to_string("/proc/self/mountinfo")
        .and_then(|text| mounted_files(&text))
    {
        Ok(files) => files,
        Err(_) => {
            complete = false;
            Vec::new()
        }
    };
    let mut loop_backings = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("loop") {
                continue;
            }
            if let Ok(backing) =
                std::fs::read_to_string(entry.path().join("loop").join("backing_file"))
            {
                let backing = backing.trim().trim_end_matches(" (deleted)").trim();
                if !backing.is_empty() {
                    loop_backings.push(backing.to_string());
                }
            }
        }
    } else {
        complete = false;
    }
    // Own pid is excluded: rehearsal holds the image handle open across
    // its final re-probe. Stat the fd itself so aliases retain their identity.
    let mut open_holders = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == std::process::id() {
                continue;
            }
            if let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(metadata) = std::fs::metadata(fd.path()) {
                        if metadata.is_file() {
                            open_holders.push(((metadata.dev(), metadata.ino()), pid));
                        }
                    }
                }
            }
        }
    } else {
        complete = false;
    }
    let uid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(2))
                .and_then(|value| value.parse().ok())
        });
    SystemState {
        mounts,
        loop_backings,
        mounted_files,
        open_holders,
        uid,
        probe_complete: complete && uid.is_some(),
    }
}

fn image_kind(path: &Path) -> Option<ImageKind> {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("qcow2") => Some(ImageKind::Qcow2),
        Some("img" | "raw") => Some(ImageKind::Raw),
        _ => None,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

fn digest_pinned(image_ref: &str) -> bool {
    image_ref
        .split_once("@sha256:")
        .is_some_and(|(name, digest)| {
            !name.is_empty()
                && !name.contains('@')
                && !name.contains(char::is_whitespace)
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// Evaluate every disposable-rehearsal guard. Reads the target header
/// and (for a local backup) hashes the backup; writes nothing.
pub fn evaluate(a: &Answers, sys: &SystemState, now_unix: u64) -> GateReport {
    evaluate_with_probe(a, Some(now_unix), || sys)
}

fn evaluate_with_probe<S: Borrow<SystemState>>(
    a: &Answers,
    backup_verification_at: Option<u64>,
    probe: impl FnOnce() -> S,
) -> GateReport {
    let mut blockers: Vec<String> = Vec::new();
    let mut block = |msg: String| blockers.push(msg);

    // The in-VM device name is plan data only; this mode never opens
    // it. A loop/ram/dm name here means the operator is pointing at a
    // host device, which is exactly what rehearsal must refuse.
    let device_base = a.disk.trim_start_matches("/dev/");
    if ["loop", "ram", "zram", "dm-"]
        .iter()
        .any(|prefix| device_base.starts_with(prefix))
    {
        block(format!(
            "disk.device {} is a host loop/ram device; rehearsal takes the \
             backing file via disk.disposable_image and never opens a device",
            a.disk
        ));
    }
    if !a.wipe {
        block(
            "disk.wipe = false: rehearsal rewrites the image's partition \
             table and requires explicit wipe = true plus the wipe phrase"
                .into(),
        );
    }
    if !digest_pinned(&a.image) {
        block(
            "image.ref must be digest-pinned with @sha256: and 64 \
             hexadecimal digits before a rehearsal"
                .into(),
        );
    }

    let Some(given) = a.disposable_image.as_deref().map(str::trim) else {
        block(
            "disk.disposable_image is not set; rehearsal only runs against \
             a disposable .qcow2/.img/.raw file"
                .into(),
        );
        return GateReport {
            target: None,
            blockers,
        };
    };
    let given_path = Path::new(given);
    if !given_path.is_absolute() {
        block(format!(
            "disk.disposable_image {given:?}: expected an absolute path"
        ));
    }
    if given.contains(char::is_whitespace) {
        block(format!(
            "disk.disposable_image {given:?}: whitespace in the path is refused"
        ));
    }
    let Some(kind) = image_kind(given_path) else {
        block(format!(
            "disk.disposable_image {given:?}: expected a .qcow2, .img, or .raw file"
        ));
        return GateReport {
            target: None,
            blockers,
        };
    };
    match std::fs::symlink_metadata(given_path) {
        Ok(meta) if meta.file_type().is_symlink() => block(format!(
            "disk.disposable_image {given} is a symlink; name the real \
             disposable file so the wipe phrase binds to it"
        )),
        Ok(meta) if !meta.is_file() => block(format!(
            "disk.disposable_image {given} is not a regular file; block \
             devices and directories are refused"
        )),
        Ok(_) => {}
        Err(error) => block(format!(
            "disk.disposable_image {given} cannot be stat'ed: {error}"
        )),
    }
    let canonical = match std::fs::canonicalize(given_path) {
        Ok(path) => path,
        Err(error) => {
            block(format!(
                "disk.disposable_image {given} cannot be resolved: {error}"
            ));
            return GateReport {
                target: None,
                blockers,
            };
        }
    };
    for prefix in ["/dev", "/proc", "/sys"] {
        if canonical.starts_with(prefix) {
            block(format!(
                "disk.disposable_image resolves to {}, under {prefix}; \
                 system paths are refused",
                canonical.display()
            ));
        }
    }
    let metadata = match std::fs::metadata(&canonical) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => {
            block(format!("{} is not a regular file", canonical.display()));
            return GateReport {
                target: None,
                blockers,
            };
        }
        Err(error) => {
            block(format!(
                "{} cannot be stat'ed: {error}",
                canonical.display()
            ));
            return GateReport {
                target: None,
                blockers,
            };
        }
    };
    if metadata.nlink() != 1 {
        block(format!(
            "{} has {} hard links; another name for this file could be \
             something that matters, refusing",
            canonical.display(),
            metadata.nlink()
        ));
    }
    let canonical_str = canonical.to_string_lossy();

    // Header: qcow2 virtual size lives in the container header; a raw
    // file's size is its virtual size. A qcow2 container mislabelled
    // .img/.raw is refused so a raw GPT never lands in a container.
    let file_size = metadata.len();
    let mut header = [0u8; SECTOR as usize];
    let header_read = File::open(&canonical).and_then(|mut file| {
        let mut filled = 0;
        while filled < header.len() {
            match file.read(&mut header[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) => return Err(error),
            }
        }
        Ok(filled)
    });
    let virtual_size = match header_read {
        Ok(filled) if filled >= 32 => {
            let is_qcow2 = header[..4] == QCOW2_MAGIC;
            match (kind, is_qcow2) {
                (ImageKind::Qcow2, false) => {
                    block(format!(
                        "{} has no qcow2 magic; refusing to guess its format",
                        canonical.display()
                    ));
                    0
                }
                (ImageKind::Raw, true) => {
                    block(format!(
                        "{} is a qcow2 container with a raw extension; \
                         rename it .qcow2 so it is simulated, not rewritten",
                        canonical.display()
                    ));
                    0
                }
                (ImageKind::Qcow2, true) => {
                    let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
                    if !matches!(version, 2 | 3) {
                        block(format!(
                            "{}: unsupported qcow2 version {version}",
                            canonical.display()
                        ));
                    }
                    u64::from_be_bytes(header[24..32].try_into().unwrap())
                }
                (ImageKind::Raw, false) => file_size,
            }
        }
        Ok(_) => {
            block(format!(
                "{} is too small to hold an image header",
                canonical.display()
            ));
            0
        }
        Err(error) => {
            block(format!("{} cannot be read: {error}", canonical.display()));
            0
        }
    };
    if virtual_size == 0 || virtual_size % SECTOR != 0 {
        block(format!(
            "{}: virtual size {virtual_size} is not a positive multiple \
             of {SECTOR}",
            canonical.display()
        ));
    }
    let had_gpt = header[510..512] == [0x55, 0xaa] && header[446 + 4] == 0xee;

    // mtime/ctime are in the seed so replacing the image contents in
    // place (same path, inode, and size) changes the serial and the
    // old wipe phrase stops matching; a rehearsal write itself also
    // re-pins, which is deliberate.
    let serial = format!(
        "DISP-{}",
        &sha256_hex(
            format!(
                "{canonical_str}|{}|{}|{file_size}|{virtual_size}|{}.{}|{}.{}",
                metadata.dev(),
                metadata.ino(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec()
            )
            .as_bytes()
        )[..16]
    );
    let expected_wipe_phrase = format!("WIPE DISPOSABLE {canonical_str} SERIAL {serial}");

    // Identity pinning, same shape as the real-disk gate.
    match &a.disk_serial {
        None => block(format!(
            "disk.serial is not pinned; pin the disposable serial {serial} \
             (see --disposable-check)"
        )),
        Some(pinned) if pinned.trim() != serial => block(format!(
            "disk.serial mismatch: answer file pins {pinned:?} but {} is \
             {serial:?}; the image file may have been replaced",
            canonical.display()
        )),
        _ => {}
    }
    match a.disk_size_bytes {
        None => block(format!(
            "disk.size_bytes is not pinned; pin the exact virtual size \
             {virtual_size}"
        )),
        Some(pinned) if pinned != virtual_size => block(format!(
            "disk.size_bytes mismatch: answer file pins {pinned} but {} \
             has virtual size {virtual_size}",
            canonical.display()
        )),
        _ => {}
    }
    match &a.wipe_phrase {
        None => block(format!(
            "safety.wipe_phrase is missing; set it to exactly: {expected_wipe_phrase}"
        )),
        Some(given) if given.trim() != expected_wipe_phrase => block(format!(
            "safety.wipe_phrase does not match; it must be exactly: \
             {expected_wipe_phrase}"
        )),
        _ => {}
    }

    if let Some(now_unix) = backup_verification_at {
        verify_backup(a, now_unix, &canonical, &metadata, &mut block);
    }

    let partition_plan =
        match safety::build_partition_plan(a.efi_size_mib, a.boot_size_mib, virtual_size) {
            Ok(plan) => plan,
            Err(errors) => {
                for error in errors {
                    block(format!("partition plan: {error}"));
                }
                Vec::new()
            }
        };

    // Local backup verification can be slow. Take the host snapshot only
    // after it completes, so a VM opening the image during hashing is seen.
    let snapshot = probe();
    let sys = snapshot.borrow();
    match sys.uid {
        Some(uid) if metadata.uid() != uid => block(format!(
            "{} is owned by uid {}, not by uid {uid}; refusing to rewrite \
             someone else's file",
            canonical.display(),
            metadata.uid()
        )),
        Some(_) => {}
        None => block("cannot determine own uid; refusing (fail closed)".into()),
    }
    if !sys.probe_complete {
        block(
            "host probe incomplete (mounts, mountinfo, loop devices, or              process table unreadable); refusing rather than assuming              the image is unmounted and unattached"
                .into(),
        );
    }
    for (source, mountpoint) in &sys.mounts {
        if *source == canonical_str || *mountpoint == canonical_str {
            block(format!(
                "{} is mounted ({source} on {mountpoint}); unmount it \
                 before rehearsal, refusing",
                canonical.display()
            ));
        }
    }
    let identity = (metadata.dev(), metadata.ino());
    if sys.mounted_files.contains(&identity) {
        block(format!(
            "{} is bind-mounted under another name; unmount it before              rehearsal, refusing",
            canonical.display()
        ));
    }
    for &(held, pid) in &sys.open_holders {
        if held == identity {
            block(format!(
                "{} is held open by another process (pid {pid}); stop the VM or process using it before rehearsal, refusing",
                canonical.display()
            ));
        }
    }
    if sys
        .loop_backings
        .iter()
        .any(|backing| backing == &canonical_str)
    {
        block(format!(
            "{} is attached to a loop device; detach it before rehearsal, \
             refusing",
            canonical.display()
        ));
    }

    GateReport {
        target: Some(DisposableTarget {
            canonical,
            kind,
            file_size,
            virtual_size,
            dev: metadata.dev(),
            ino: metadata.ino(),
            serial,
            expected_wipe_phrase,
            partition_plan,
            had_gpt,
        }),
        blockers,
    }
}

fn verify_backup(
    a: &Answers,
    now_unix: u64,
    canonical: &Path,
    metadata: &Metadata,
    block: &mut impl FnMut(String),
) {
    // Backup evidence: verified, restore-tested, and never the target.
    if !a.backup_verified {
        block("safety.backup_verified is not true".into());
    }
    let evidence = BackupEvidence {
        sha256: a.backup_sha256.clone(),
        size_bytes: a.backup_size_bytes,
        verified_at_unix: a.backup_verified_at,
        restore_tested: a.backup_restore_tested,
    };
    for blocker in exec_plan::verify_backup_evidence(&evidence, now_unix) {
        block(blocker);
    }
    match &a.backup_location {
        None => block("safety.backup_location is missing".into()),
        Some(location) if location.trim().is_empty() => {
            block("safety.backup_location is empty".into())
        }
        Some(location) => {
            // Scheme matching is case-insensitive: FILE:///path is a
            // local backup and gets local verification, never the
            // remote-attestation path.
            let local = safety::local_backup_path(location);
            if Path::new(local).is_absolute() {
                match std::fs::canonicalize(local) {
                    Ok(real) if real.starts_with("/dev") => block(format!(
                        "backup {local} resolves to {}, on a device",
                        real.display()
                    )),
                    Ok(real) if real == canonical => block(
                        "safety.backup_location is the disposable target \
                         itself; a backup the wipe would erase is not a backup"
                            .into(),
                    ),
                    Ok(real) => {
                        // Alias check and hashing share one opened
                        // handle, so the file hashed is the file whose
                        // identity was checked.
                        match OpenOptions::new()
                            .read(true)
                            .custom_flags(O_NONBLOCK)
                            .open(&real)
                        {
                            Ok(mut backup_file) => match backup_file.metadata() {
                                Ok(backup_meta)
                                    if backup_meta.dev() == metadata.dev()
                                        && backup_meta.ino() == metadata.ino() =>
                                {
                                    block(
                                        "safety.backup_location aliases the \
                                             disposable target (same inode)"
                                            .into(),
                                    );
                                }
                                Ok(backup_meta) if !backup_meta.is_file() => block(format!(
                                    "backup {} is not a regular file",
                                    real.display()
                                )),
                                Ok(backup_meta) => {
                                    if evidence.size_bytes != Some(backup_meta.len()) {
                                        block(format!(
                                            "backup {} is {} bytes, evidence \
                                                 records {:?}",
                                            real.display(),
                                            backup_meta.len(),
                                            evidence.size_bytes
                                        ));
                                    }
                                    let mut hasher = Sha256::new();
                                    let mut chunk = [0u8; 64 * 1024];
                                    let mut read_error = None;
                                    loop {
                                        match backup_file.read(&mut chunk) {
                                            Ok(0) => break,
                                            Ok(n) => hasher.update(&chunk[..n]),
                                            Err(error) => {
                                                read_error = Some(error);
                                                break;
                                            }
                                        }
                                    }
                                    match read_error {
                                        Some(error) => block(format!(
                                            "backup {} read failed: {error}",
                                            real.display()
                                        )),
                                        None => {
                                            let digest = hasher.finalize_hex();
                                            if !evidence.sha256.as_deref().is_some_and(|expected| {
                                                expected.eq_ignore_ascii_case(&digest)
                                            }) {
                                                block(format!(
                                                    "backup {} SHA-256 {digest} \
                                                         does not match the recorded \
                                                         evidence",
                                                    real.display()
                                                ));
                                            }
                                        }
                                    }
                                }
                                Err(error) => block(format!(
                                    "backup {} cannot be stat'ed: {error}",
                                    real.display()
                                )),
                            },
                            Err(error) => {
                                block(format!("backup {} cannot be read: {error}", real.display()))
                            }
                        }
                    }
                    Err(error) => block(format!("backup {local} cannot be resolved: {error}")),
                }
            } else if !local.contains("://") {
                block(format!(
                    "safety.backup_location {location:?}: expected an \
                     absolute path or a URI"
                ));
            }
        }
    }
    match &a.rollback_plan {
        None => block("safety.rollback_plan is missing".into()),
        Some(plan) if plan.trim().len() < 10 => {
            block("safety.rollback_plan is too short to be a plan".into())
        }
        _ => {}
    }
}

pub fn render_check(a: &Answers, report: &GateReport) -> String {
    let mut s =
        String::from("Oxidation installer disposable-image check (nothing will be executed)\n\n");
    if let Some(target) = &report.target {
        s += &format!(
            "disposable image: {}\nkind:             {}\nfile size:        {} bytes\n\
             virtual size:     {} bytes\nserial:           {}\nwipe phrase:      {}\n\
             in-VM device:     {} (plan data only; never opened on this host)\n",
            target.canonical.display(),
            match target.kind {
                ImageKind::Raw => "raw (GPT rehearsal writes inside the file)",
                ImageKind::Qcow2 => "qcow2 (simulated only; container never rewritten)",
            },
            target.file_size,
            target.virtual_size,
            target.serial,
            target.expected_wipe_phrase,
            a.disk,
        );
        if !target.partition_plan.is_empty() {
            s += "\npartition plan (GPT):\n";
            for part in &target.partition_plan {
                s += &format!(
                    "  {:<6} start {:>8} MiB  size {:>8} MiB  {}\n",
                    part.role, part.start_mib, part.size_mib, part.filesystem
                );
            }
        }
    }
    if report.ready() {
        s += "\ndisposable check PASSED: every rehearsal guard is satisfied.\n\
              --disposable-rehearsal would write only inside the image file\n\
              (raw) or simulate only (qcow2). No block device is opened.\n";
    } else {
        s += "\ndisposable check FAILED - rehearsal would be refused:\n";
        for blocker in &report.blockers {
            s += &format!("  - {blocker}\n");
        }
    }
    s
}

// ------------------------------------------------------------ GPT write

fn derived_guid(seed: &str) -> [u8; 16] {
    let digest = sha256_hex(seed.as_bytes());
    let mut guid = [0u8; 16];
    for (i, byte) in guid.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    guid[7] = (guid[7] & 0x0f) | 0x40; // version 4 layout
    guid[8] = (guid[8] & 0x3f) | 0x80; // RFC 4122 variant
    guid
}

/// Build the GPT regions for a gated target. Plan conversion is
/// checked and the writer in `crate::gpt` validates the whole
/// plan, so a target that somehow bypassed the gate (wrong
/// partition count, unknown role, overflowing range, degenerate
/// size) is refused with problems instead of panicking on a
/// name-table index or wrapping arithmetic. GUID derivation is
/// unchanged, so conforming gate plans produce byte-identical
/// regions to the old inline writer.
fn gpt_image(target: &DisposableTarget) -> Result<GptImage, Vec<String>> {
    let mut plan = Vec::new();
    for part in &target.partition_plan {
        let Some((first_lba, last_lba)) = expected_lbas(part.start_mib, part.size_mib) else {
            return Err(vec![format!(
                "partition {} plan range {} MiB + {} MiB overflows or is empty",
                part.role, part.start_mib, part.size_mib
            )]);
        };
        plan.push(GptWritePartition {
            role: part.role,
            first_lba,
            last_lba,
            unique_guid: derived_guid(&format!("{}:{}", target.serial, part.role)),
        });
    }
    let total_sectors = target.virtual_size / SECTOR;
    let image = write_gpt(
        total_sectors,
        derived_guid(&format!("{}:disk", target.serial)),
        &plan,
    )?;
    // Round-trip self-check before any byte reaches the file:
    // writer output must verify clean for the same plan.
    let expected: Vec<ExpectedPartition<'_>> = plan
        .iter()
        .map(|part| {
            let (name, type_guid) = role_gpt_identity(part.role).unwrap_or(("", [0; 16]));
            ExpectedPartition {
                first_lba: part.first_lba,
                last_lba: part.last_lba,
                type_guid,
                name,
            }
        })
        .collect();
    let problems = verify_gpt_regions(total_sectors, &image.regions(), &expected);
    if problems.is_empty() {
        Ok(image)
    } else {
        Err(problems
            .into_iter()
            .map(|problem| format!("GPT writer self-check: {problem}"))
            .collect())
    }
}

fn write_at(file: &mut File, offset: u64, data: &[u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.write_all(data))
        .map_err(|error| format!("write at byte {offset} failed: {error}"))
}

fn read_at(file: &mut File, offset: u64, data: &mut [u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(data))
        .map_err(|error| format!("read at byte {offset} failed: {error}"))
}

/// Re-read and verify the GPT just written. The five fixed GPT
/// regions are read at offsets derived from the expected disk
/// size and handed to the separable parser in `crate::gpt`;
/// header-claimed LBAs are compared there, never seeked to.
pub fn verify_gpt(file: &mut File, target: &DisposableTarget) -> Vec<String> {
    let total_sectors = target.virtual_size / SECTOR;
    if total_sectors < MIN_TOTAL_SECTORS {
        return vec![format!(
            "disk of {total_sectors} sectors is too small for a GPT \
             (needs at least {MIN_TOTAL_SECTORS})"
        )];
    }
    let mut expected = Vec::new();
    for part in &target.partition_plan {
        let Some((name, type_guid)) = role_gpt_identity(part.role) else {
            return vec![format!(
                "partition plan role {:?} has no GPT name",
                part.role
            )];
        };
        let Some((first_lba, last_lba)) = expected_lbas(part.start_mib, part.size_mib) else {
            return vec![format!(
                "partition {} plan range {} MiB + {} MiB overflows or is empty",
                part.role, part.start_mib, part.size_mib
            )];
        };
        expected.push(ExpectedPartition {
            first_lba,
            last_lba,
            type_guid,
            name,
        });
    }
    // Region offsets come from the expected size only, checked.
    let region_offsets = [
        ("protective MBR", Some(0u64), SECTOR_BYTES),
        ("primary GPT header", Some(SECTOR), SECTOR_BYTES),
        ("primary GPT entries", Some(2 * SECTOR), GPT_ENTRIES_BYTES),
        (
            "backup GPT entries",
            (total_sectors - 33).checked_mul(SECTOR),
            GPT_ENTRIES_BYTES,
        ),
        (
            "backup GPT header",
            (total_sectors - 1).checked_mul(SECTOR),
            SECTOR_BYTES,
        ),
    ];
    let mut regions: Vec<Vec<u8>> = Vec::new();
    let mut problems = Vec::new();
    for (label, offset, len) in region_offsets {
        let Some(offset) = offset else {
            problems.push(format!("{label}: region offset overflows"));
            regions.push(Vec::new());
            continue;
        };
        let mut buf = vec![0u8; len];
        match read_at(file, offset, &mut buf) {
            Ok(()) => regions.push(buf),
            Err(error) => {
                problems.push(format!("{label}: {error}"));
                regions.push(Vec::new());
            }
        }
    }
    if !problems.is_empty() {
        return problems;
    }
    verify_gpt_regions(
        total_sectors,
        &GptRegions {
            mbr: &regions[0],
            primary_header: &regions[1],
            primary_entries: &regions[2],
            backup_entries: &regions[3],
            backup_header: &regions[4],
        },
        &expected,
    )
}

fn hash_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hasher.update(&chunk[..n]),
            Err(error) => return Err(format!("{} read failed: {error}", path.display())),
        }
    }
    Ok(hasher.finalize_hex())
}

/// Run the rehearsal. Raw images: real GPT written inside the file,
/// filesystem/install/bootloader steps simulated (no command is ever
/// executed). qcow2: every step simulated and the container hash is
/// proven unchanged. Identity is re-probed immediately before the
/// write and re-checked on the opened handle.
pub fn execute_rehearsal(a: &Answers, now_unix: u64) -> Result<String, Vec<String>> {
    execute_with_probe(a, now_unix, probe_system_state)
}

fn execute_with_probe(
    a: &Answers,
    now_unix: u64,
    mut probe: impl FnMut() -> SystemState,
) -> Result<String, Vec<String>> {
    let report = evaluate_with_probe(a, Some(now_unix), &mut probe);
    if !report.ready() {
        return Err(report.blockers);
    }
    let target = report.target.expect("ready report has a target");
    // Open the raw image before the final re-probe and hold the
    // handle across it, so the mount/loop/holder snapshot is taken
    // after backup hashing, as late as possible before the write.
    let mut raw_file = match target.kind {
        ImageKind::Raw => Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&target.canonical)
                .map_err(|error| {
                    vec![format!(
                        "{} cannot be opened for writing: {error}",
                        target.canonical.display()
                    )]
                })?,
        ),
        ImageKind::Qcow2 => None,
    };
    // Re-probe immediately before writing: a mount, loop attach, or
    // file swap since the gate must refuse, not proceed. The backup was
    // verified against the original image identity, which must still match.
    let reprobe = evaluate_with_probe(a, None, probe);
    if !reprobe.ready() {
        return Err(reprobe.blockers);
    }
    let reprobed = reprobe.target.expect("ready report has a target");
    if reprobed.dev != target.dev
        || reprobed.ino != target.ino
        || reprobed.file_size != target.file_size
        || reprobed.virtual_size != target.virtual_size
        || reprobed.serial != target.serial
    {
        return Err(vec![
            "disposable image identity changed between gate and write; refusing".into(),
        ]);
    }

    let mut log = format!(
        "Oxidation installer disposable rehearsal\n\
         image: {} ({:?}, virtual {} bytes, serial {})\n\
         in-VM device {} is plan data only; no block device was opened\n\n",
        target.canonical.display(),
        target.kind,
        target.virtual_size,
        target.serial,
        a.disk
    );
    log += "[gate]      EXECUTED  wipe phrase, identity pins, backup evidence, \
            mount/bind/loop/holder/symlink/hardlink/owner refusals all passed\n";

    match target.kind {
        ImageKind::Qcow2 => {
            let before = hash_file(&target.canonical).map_err(|e| vec![e])?;
            log += "[partition] SIMULATED GPT layout validated against the qcow2 \
                    virtual size; writing a raw GPT would corrupt the container, \
                    so nothing was written (use a raw/.img image or attach this \
                    image to a disposable VM to exercise partitioning)\n";
            log += "[filesystem] SIMULATED mkfs.vfat/ext4/xfs not executed\n";
            log += "[install]   SIMULATED bootc install not executed\n";
            log += "[bootloader] SIMULATED efibootmgr not executed\n";
            let after = hash_file(&target.canonical).map_err(|e| vec![e])?;
            if before != after {
                return Err(vec![
                    "qcow2 container changed during a simulated rehearsal; \
                     this is a bug, treat the image as untrusted"
                        .into(),
                ]);
            }
            log += &format!("[verify]    EXECUTED  qcow2 container SHA-256 unchanged ({before})\n");
        }
        ImageKind::Raw => {
            let mut file = raw_file.take().expect("raw image handle opened");
            // The opened handle must be the exact file the gate saw.
            let opened = file
                .metadata()
                .map_err(|error| vec![format!("opened image cannot be stat'ed: {error}")])?;
            if !opened.is_file()
                || opened.dev() != target.dev
                || opened.ino() != target.ino
                || opened.len() != target.file_size
                || opened.nlink() != 1
            {
                return Err(vec!["opened image does not match the gated identity \
                     (dev/inode/size/links); refusing to write"
                    .into()]);
            }
            let total_sectors = target.virtual_size / SECTOR;
            // The writer validates the plan and total before any
            // byte is built; a refusal here writes nothing.
            let image = gpt_image(&target)?;
            let entries = &image.entries;
            let zeros = vec![0u8; safety::MIB as usize];
            let write = |file: &mut File| -> Result<(), String> {
                let sync = |file: &mut File| {
                    file.sync_all()
                        .map_err(|error| format!("sync of image file failed: {error}"))
                };
                // Clear stale filesystem magic at each planned
                // partition head first; this touches neither GPT copy.
                for part in &target.partition_plan {
                    let offset = part
                        .start_mib
                        .checked_mul(safety::MIB)
                        .ok_or_else(|| "partition head offset overflows".to_string())?;
                    write_at(file, offset, &zeros)?;
                }
                // Backup GPT first, synced, then primary: an
                // interruption leaves at least one complete GPT copy
                // (the old primary, then the new backup) usable.
                // Offsets derive from the writer-validated total
                // (>= 68 sectors, and total * SECTOR <= virtual
                // size), but stay checked regardless.
                let sector_offset = |lba: u64| {
                    lba.checked_mul(SECTOR)
                        .ok_or_else(|| "GPT region offset overflows".to_string())
                };
                write_at(file, sector_offset(total_sectors - 33)?, entries)?;
                write_at(
                    file,
                    sector_offset(total_sectors - 1)?,
                    &image.backup_header,
                )?;
                sync(file)?;
                write_at(file, 2 * SECTOR, entries)?;
                write_at(file, SECTOR, &image.primary_header)?;
                write_at(file, 0, &image.mbr)?;
                sync(file)?;
                // Finally clear the reserve space around both GPTs
                // (stale signatures) without touching either copy.
                let head_reserve = safety::MIB - 34 * SECTOR;
                write_at(file, 34 * SECTOR, &zeros[..head_reserve as usize])?;
                let tail_start = target
                    .virtual_size
                    .checked_sub(safety::MIB)
                    .ok_or_else(|| "image is smaller than the GPT tail reserve".to_string())?;
                let tail_reserve = sector_offset(total_sectors - 33)?
                    .checked_sub(tail_start)
                    .ok_or_else(|| "GPT tail reserve underflows".to_string())?;
                write_at(file, tail_start, &zeros[..tail_reserve as usize])?;
                sync(file)
            };
            write(&mut file).map_err(|error| vec![error])?;
            log += &format!(
                "[partition] EXECUTED  protective MBR + primary/backup GPT written \
                 inside the file{}; stale head/tail and partition-head signatures zeroed\n",
                if target.had_gpt {
                    " (replaced an existing GPT)"
                } else {
                    ""
                }
            );
            log += "[filesystem] SIMULATED mkfs.vfat/ext4/xfs not executed\n";
            log += "[install]   SIMULATED bootc install not executed\n";
            log += "[bootloader] SIMULATED efibootmgr not executed\n";
            let problems = verify_gpt(&mut file, &target);
            if !problems.is_empty() {
                return Err(problems
                    .into_iter()
                    .map(|problem| format!("post-write GPT verification: {problem}"))
                    .collect());
            }
            log += "[verify]    EXECUTED  GPT re-read: signatures, header/entry CRCs \
                    (primary + backup), protective MBR, and partition LBAs match the plan\n";
        }
    }
    log += "\nrehearsal complete: writes stayed inside the disposable image file; \
            no command was executed and no real disk was touched.\n";
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const VIRTUAL: u64 = 12 * 1024 * safety::MIB;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oxidation-disposable-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    fn make_raw(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let file = File::create(&path).unwrap();
        file.set_len(VIRTUAL).unwrap();
        path
    }

    fn make_qcow2(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let mut header = vec![0u8; 1024 * 1024];
        header[0..4].copy_from_slice(&QCOW2_MAGIC);
        header[4..8].copy_from_slice(&3u32.to_be_bytes());
        header[24..32].copy_from_slice(&VIRTUAL.to_be_bytes());
        std::fs::write(&path, header).unwrap();
        path
    }

    fn make_backup(dir: &Path) -> (PathBuf, BackupEvidence) {
        let path = dir.join("backup.img");
        std::fs::write(&path, b"verified backup contents").unwrap();
        let evidence = BackupEvidence {
            sha256: Some(sha256_hex(b"verified backup contents")),
            size_bytes: Some(24),
            verified_at_unix: Some(NOW - 60),
            restore_tested: true,
        };
        (path, evidence)
    }

    fn answers(image: &Path, backup: &Path, evidence: &BackupEvidence) -> Answers {
        Answers {
            disk: "/dev/vda".into(),
            wipe: true,
            efi_size_mib: 512,
            boot_size_mib: 1024,
            image: format!("ghcr.io/chrispan0/oxidation@sha256:{}", "a".repeat(64)),
            disposable_image: Some(image.to_string_lossy().into_owned()),
            backup_verified: true,
            backup_location: Some(backup.to_string_lossy().into_owned()),
            backup_sha256: evidence.sha256.clone(),
            backup_size_bytes: evidence.size_bytes,
            backup_verified_at: evidence.verified_at_unix,
            backup_restore_tested: true,
            rollback_plan: Some("delete the disposable image and recreate it".into()),
            ..Answers::default()
        }
    }

    fn sys_for(image: &Path) -> SystemState {
        SystemState {
            mounts: vec![("/dev/sda2".into(), "/".into())],
            loop_backings: vec![],
            mounted_files: vec![],
            open_holders: vec![],
            uid: Some(std::fs::metadata(image).unwrap().uid()),
            probe_complete: true,
        }
    }

    /// Pin serial/size/phrase from a first gate pass, as an operator
    /// would from --disposable-check output.
    fn pinned(a: &mut Answers, sys: &SystemState) -> GateReport {
        let first = evaluate(a, sys, NOW);
        let target = first.target.clone().expect("target classified");
        a.disk_serial = Some(target.serial.clone());
        a.disk_size_bytes = Some(target.virtual_size);
        a.wipe_phrase = Some(target.expected_wipe_phrase.clone());
        evaluate(a, sys, NOW)
    }

    #[test]
    fn raw_rehearsal_writes_verifiable_gpt_inside_file_only() {
        let dir = temp_dir("raw");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        let report = pinned(&mut a, &sys_for(&image));
        assert!(report.ready(), "{:?}", report.blockers);
        // execute_rehearsal probes the real host; the temp image is not
        // mounted or loop-attached there.
        let log = execute_rehearsal(&a, NOW).unwrap();
        assert!(log.contains("[partition] EXECUTED"), "{log}");
        assert!(log.contains("[install]   SIMULATED"), "{log}");
        assert!(log.contains("no real disk was touched"), "{log}");
        let target = report.target.unwrap();
        let mut file = File::open(&image).unwrap();
        assert!(verify_gpt(&mut file, &target).is_empty());
        assert_eq!(std::fs::metadata(&image).unwrap().len(), VIRTUAL);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn golden_target() -> DisposableTarget {
        DisposableTarget {
            canonical: PathBuf::from("/tmp/vm.img"),
            kind: ImageKind::Raw,
            file_size: VIRTUAL,
            virtual_size: VIRTUAL,
            dev: 1,
            ino: 2,
            serial: "DISP-0123456789abcdef".into(),
            expected_wipe_phrase: String::new(),
            partition_plan: vec![
                PartitionPlanEntry {
                    role: "efi",
                    start_mib: 1,
                    size_mib: 512,
                    filesystem: "vfat",
                },
                PartitionPlanEntry {
                    role: "boot",
                    start_mib: 513,
                    size_mib: 1024,
                    filesystem: "ext4",
                },
                PartitionPlanEntry {
                    role: "root",
                    start_mib: 1537,
                    size_mib: 10750,
                    filesystem: "xfs",
                },
            ],
            had_gpt: false,
        }
    }

    #[test]
    fn gpt_writer_output_is_byte_identical_to_inline_writer() {
        // Golden values captured from the pre-extraction inline
        // writer (gpt_entries/gpt_header/protective_mbr) at the
        // base commit for this exact target.
        let image = gpt_image(&golden_target()).unwrap();
        assert_eq!(crc32(&image.mbr), 0x9098_98e0);
        assert_eq!(crc32(&image.primary_header), 0xf397_191b);
        assert_eq!(crc32(&image.backup_header), 0x06f9_b570);
        assert_eq!(crc32(&image.entries), 0xdc4c_6a83);
        assert_eq!(
            sha256_hex(&image.entries),
            "4b02bd01592fe40f1f890d93cc495b369046e7ebb3b0cac4eb9a5bb321af50ed"
        );
        assert_eq!(
            sha256_hex(&image.primary_header),
            "01a916d7de09a1c025e51abfcd2ea2e33c7b8eb10428bf550260642cbb820bc7"
        );
    }

    #[test]
    fn gpt_image_refuses_ungated_targets_without_panicking() {
        // A fourth partition panicked the old writer's name-table
        // index; an unknown role was silently misnamed; a
        // degenerate size underflowed the header arithmetic.
        let mut target = golden_target();
        target.partition_plan.push(PartitionPlanEntry {
            role: "swap",
            start_mib: 12287,
            size_mib: 1,
            filesystem: "swap",
        });
        assert!(gpt_image(&target).is_err());
        let mut target = golden_target();
        target.partition_plan[2].role = "swap";
        assert!(gpt_image(&target).is_err());
        let mut target = golden_target();
        target.virtual_size = 0;
        assert!(gpt_image(&target).is_err());
        let mut target = golden_target();
        target.partition_plan[0].size_mib = u64::MAX;
        assert!(gpt_image(&target).is_err());
    }

    #[test]
    fn verify_gpt_refuses_hostile_header_without_seeking_to_it() {
        // A header claiming entries at u64::MAX used to overflow
        // the verifier's read offset; now it is a plain problem.
        let dir = temp_dir("hostile-gpt");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        let report = pinned(&mut a, &sys_for(&image));
        assert!(report.ready(), "{:?}", report.blockers);
        execute_rehearsal(&a, NOW).unwrap();
        let target = report.target.unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .unwrap();
        let mut header = [0u8; SECTOR as usize];
        read_at(&mut file, SECTOR, &mut header).unwrap();
        header[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        header[16..20].copy_from_slice(&[0; 4]);
        let crc = crc32(&header[..92]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        write_at(&mut file, SECTOR, &header).unwrap();
        let problems = verify_gpt(&mut file, &target);
        assert!(
            problems.iter().any(|p| p.contains("entries at LBA")),
            "{problems:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qcow2_rehearsal_simulates_and_leaves_container_unchanged() {
        let dir = temp_dir("qcow2");
        let image = make_qcow2(&dir, "vm.qcow2");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        let report = pinned(&mut a, &sys_for(&image));
        assert!(report.ready(), "{:?}", report.blockers);
        let before = hash_file(&image).unwrap();
        let log = execute_rehearsal(&a, NOW).unwrap();
        assert!(log.contains("[partition] SIMULATED"), "{log}");
        assert!(log.contains("SHA-256 unchanged"), "{log}");
        assert_eq!(hash_file(&image).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_refuses_devices_symlinks_hardlinks_and_system_paths() {
        let dir = temp_dir("refuse");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let sys = sys_for(&image);

        for bad in ["/dev/loop0", "/dev/null", "/dev/sda", "relative/vm.img"] {
            let mut a = answers(Path::new(bad), &backup, &evidence);
            let report = evaluate(&a, &sys, NOW);
            assert!(!report.ready(), "{bad} must refuse");
            a.disposable_image = Some(format!("{bad}.img"));
            assert!(!evaluate(&a, &sys, NOW).ready(), "{bad}.img must refuse");
        }

        let link = dir.join("link.img");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        let a = answers(&link, &backup, &evidence);
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("symlink")),
            "{:?}",
            report.blockers
        );

        let hard = dir.join("hard.img");
        std::fs::hard_link(&image, &hard).unwrap();
        let a = answers(&image, &backup, &evidence);
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("hard links")),
            "{:?}",
            report.blockers
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_refuses_mounted_loop_attached_and_foreign_owned_images() {
        let dir = temp_dir("mounted");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        let image_str = image.to_string_lossy().into_owned();

        let mut sys = sys_for(&image);
        sys.mounts.push((image_str.clone(), "/mnt/vm".into()));
        let report = pinned(&mut a, &sys);
        assert!(
            report.blockers.iter().any(|b| b.contains("is mounted")),
            "{:?}",
            report.blockers
        );

        let mut sys = sys_for(&image);
        sys.loop_backings.push(image_str);
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("loop device")),
            "{:?}",
            report.blockers
        );

        let mut sys = sys_for(&image);
        let alias = dir.join("alias with spaces.img");
        std::fs::hard_link(&image, &alias).unwrap();
        let escaped_alias = alias.to_str().unwrap().replace(' ', "\\040");
        sys.mounted_files = mounted_files(&format!(
            "42 24 8:2 /vm.img {escaped_alias} rw - ext4 /dev/sda2 rw"
        ))
        .unwrap();
        std::fs::remove_file(alias).unwrap();
        // Creating and removing the fixture's hard link changes ctime.
        let report = pinned(&mut a, &sys);
        assert_eq!(report.blockers.len(), 1, "{:?}", report.blockers);
        assert!(
            report.blockers.iter().any(|b| b.contains("bind-mounted")),
            "{:?}",
            report.blockers
        );

        let mut sys = sys_for(&image);
        let metadata = std::fs::metadata(&image).unwrap();
        sys.open_holders
            .push(((metadata.dev(), metadata.ino()), 4242));
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("held open")),
            "{:?}",
            report.blockers
        );

        let mut sys = sys_for(&image);
        sys.probe_complete = false;
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("probe incomplete")),
            "{:?}",
            report.blockers
        );

        let mut sys = sys_for(&image);
        sys.uid = Some(sys.uid.unwrap() + 1);
        let report = evaluate(&a, &sys, NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("owned by uid")),
            "{:?}",
            report.blockers
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_backup_is_refused_without_waiting_for_a_writer() {
        let dir = temp_dir("fifo");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        let sys = sys_for(&image);
        assert!(pinned(&mut a, &sys).ready());

        let fifo = dir.join("backup.fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        a.backup_location = Some(fifo.to_str().unwrap().into());

        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(evaluate(&a, &sys, NOW));
        });
        let report = receive.recv_timeout(std::time::Duration::from_secs(5));
        std::fs::remove_dir_all(dir).unwrap();
        let report = report.expect("the FIFO open must not block");
        assert!(report
            .blockers
            .iter()
            .any(|b| b.contains("is not a regular file")));
    }

    #[test]
    fn rehearsal_probes_after_backup_hash_and_refuses_a_new_holder() {
        let dir = temp_dir("late-holder");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let mut a = answers(&image, &backup, &evidence);
        assert!(pinned(&mut a, &sys_for(&image)).ready());
        let mut snapshots = 0;

        let blockers = execute_with_probe(&a, NOW, || {
            snapshots += 1;
            let mut sys = sys_for(&image);
            if snapshots == 1 {
                // Verification must already have finished by the first probe.
                std::fs::remove_file(&backup).unwrap();
            } else {
                let metadata = std::fs::metadata(&image).unwrap();
                sys.open_holders
                    .push(((metadata.dev(), metadata.ino()), 4242));
            }
            sys
        })
        .unwrap_err();
        assert_eq!(snapshots, 2);
        assert_eq!(blockers.len(), 1, "{blockers:?}");
        assert!(blockers[0].contains("held open"));
        let mut header = [0; 512];
        File::open(&image).unwrap().read_exact(&mut header).unwrap();
        assert_eq!(header, [0; 512]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn gate_requires_phrase_pins_and_backup_evidence() {
        let dir = temp_dir("guards");
        let image = make_raw(&dir, "vm.img");
        let (backup, evidence) = make_backup(&dir);
        let sys = sys_for(&image);
        let mut a = answers(&image, &backup, &evidence);

        // Nothing pinned yet: every guard names what to pin.
        let report = evaluate(&a, &sys, NOW);
        for needle in ["disk.serial", "disk.size_bytes", "wipe_phrase"] {
            assert!(
                report.blockers.iter().any(|b| b.contains(needle)),
                "{needle}: {:?}",
                report.blockers
            );
        }

        let report = pinned(&mut a, &sys);
        assert!(report.ready(), "{:?}", report.blockers);

        let mut wrong_phrase = a.clone();
        wrong_phrase.wipe_phrase = Some("WIPE /dev/vda SERIAL DISP-0000".into());
        assert!(!evaluate(&wrong_phrase, &sys, NOW).ready());

        let mut no_wipe = a.clone();
        no_wipe.wipe = false;
        assert!(!evaluate(&no_wipe, &sys, NOW).ready());

        let mut stale_backup = a.clone();
        stale_backup.backup_verified_at = Some(NOW - 31 * 24 * 60 * 60);
        assert!(!evaluate(&stale_backup, &sys, NOW).ready());

        let mut untested = a.clone();
        untested.backup_restore_tested = false;
        assert!(!evaluate(&untested, &sys, NOW).ready());

        // Backup aliasing the target is not a backup.
        let mut alias = a.clone();
        alias.backup_location = Some(image.to_string_lossy().into_owned());
        let report = evaluate(&alias, &sys, NOW);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("target itself") || b.contains("aliases")),
            "{:?}",
            report.blockers
        );

        // A FILE: URI backup is local: aliasing the target refuses
        // instead of falling through to remote attestation.
        let mut file_uri_alias = a.clone();
        file_uri_alias.backup_location = Some(format!("FILE://{}", image.to_string_lossy()));
        let report = evaluate(&file_uri_alias, &sys, NOW);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("target itself") || b.contains("aliases")),
            "{:?}",
            report.blockers
        );

        // Tag-pinned image and loop device name both refuse.
        let mut tagged = a.clone();
        tagged.image = "registry.example/oxidation:test".into();
        assert!(!evaluate(&tagged, &sys, NOW).ready());
        let mut loop_device = a;
        loop_device.disk = "/dev/loop0".into();
        assert!(!evaluate(&loop_device, &sys, NOW).ready());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_refuses_mislabelled_containers_and_small_images() {
        let dir = temp_dir("format");
        let (backup, evidence) = make_backup(&dir);

        let mislabelled = make_qcow2(&dir, "vm.img");
        let a = answers(&mislabelled, &backup, &evidence);
        let report = evaluate(&a, &sys_for(&mislabelled), NOW);
        assert!(
            report
                .blockers
                .iter()
                .any(|b| b.contains("qcow2 container")),
            "{:?}",
            report.blockers
        );

        let fake = make_raw(&dir, "vm.qcow2");
        let a = answers(&fake, &backup, &evidence);
        let report = evaluate(&a, &sys_for(&fake), NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("no qcow2 magic")),
            "{:?}",
            report.blockers
        );

        let small = dir.join("small.img");
        File::create(&small)
            .unwrap()
            .set_len(64 * safety::MIB)
            .unwrap();
        let a = answers(&small, &backup, &evidence);
        let report = evaluate(&a, &sys_for(&small), NOW);
        assert!(
            report.blockers.iter().any(|b| b.contains("partition plan")),
            "{:?}",
            report.blockers
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
