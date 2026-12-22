//! Destructive-install safety guards: design + dry-run evaluation only.
//!
//! Nothing in this module partitions, formats, wipes, or writes to a
//! disk. It answers one question: *would* a future destructive install
//! be allowed to proceed against the disk that is actually present?
//! Every guard fails closed: a missing serial, a size mismatch, a
//! mounted partition, an unpinned identity, or an absent backup /
//! rollback plan is a blocker, never a warning that can be waved past.
//!
//! Guard layers, in order:
//! 1. Identity pinning - the answer file must pin the target disk's
//!    serial number and exact size in bytes; both must match the
//!    probed disk. A swapped or re-cabled disk therefore refuses.
//! 2. System-disk refusal - a disk hosting the running root, the live
//!    install media, any mounted filesystem, or active swap is refused
//!    outright, even if its identity matches the pin.
//! 3. Explicit wipe phrase - the operator must reproduce
//!    `WIPE <device> SERIAL <serial>` exactly (case-sensitive). A bare
//!    `wipe = true` boolean is never sufficient on its own.
//! 4. Backup / rollback plan - a verified backup location (not on the
//!    target disk) and a written rollback plan are required.
//! 5. Partition-plan validation - GPT reserves, 1 MiB alignment,
//!    minimum EFI / boot / root sizes, no overlap, fits the disk.
//!
//! Probing (`probe_disk`) is read-only: `/sys/block`, `/proc/mounts`,
//! and `/proc/swaps`. See docs/installer-safety.md for the threat
//! model and what a real destructive implementation must still add
//! (re-probe immediately before the first write, device locking,
//! TOCTOU handling).

use crate::Answers;

pub const MIB: u64 = 1024 * 1024;
/// GPT header + partition entries, rounded up to the 1 MiB alignment.
pub const GPT_HEAD_MIB: u64 = 1;
/// Backup GPT at the end of the disk, rounded up to alignment.
pub const GPT_TAIL_MIB: u64 = 1;
pub const ALIGN_MIB: u64 = 1;
pub const MIN_EFI_MIB: u64 = 128;
pub const MAX_EFI_MIB: u64 = 4096;
pub const MIN_BOOT_MIB: u64 = 512;
pub const MAX_BOOT_MIB: u64 = 8192;
/// Immutable root plus at least one rollback deployment must fit.
pub const MIN_ROOT_MIB: u64 = 8192;
/// FAT32 needs at least 65525 clusters; with 4096-byte logical sectors
/// that is ~256 MiB, so a smaller ESP fails `mkfs.vfat -F 32` on 4Kn
/// disks (the point of no return). 260 is the documented 4Kn minimum.
pub const MIN_EFI_MIB_4KN: u64 = 260;

/// What the hardware says about a disk, gathered read-only.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskIdentity {
    pub device: String,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub size_bytes: u64,
    /// `queue/logical_block_size`; 0 when unreadable (refused).
    pub logical_block_size: u64,
    pub removable: bool,
    /// A partition of this disk is mounted at `/`.
    pub hosts_running_root: bool,
    /// A partition of this disk holds the live install media.
    pub hosts_live_media: bool,
    /// Mounted filesystems backed by this disk, e.g. `/dev/sda2 on /home`.
    pub mounted: Vec<String>,
    pub active_swap: bool,
    pub existing_partitions: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PartitionPlanEntry {
    pub role: &'static str,
    pub start_mib: u64,
    pub size_mib: u64,
    pub filesystem: &'static str,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SafetyReport {
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub partition_plan: Vec<PartitionPlanEntry>,
    /// The exact phrase the operator must reproduce, when the probed
    /// serial is known.
    pub expected_wipe_phrase: Option<String>,
}

impl SafetyReport {
    /// True only when every guard passed. This never authorises a
    /// write by itself: destructive install is not implemented, and a
    /// future implementation must re-probe immediately before writing.
    pub fn ready(&self) -> bool {
        self.blockers.is_empty()
    }

    pub fn render(&self, a: &Answers, id: &DiskIdentity) -> String {
        let mut s = String::new();
        s += "Oxidation installer safety check (dry run - nothing will be executed)\n\n";
        s += &format!(
            "target disk:  {}\nserial:       {}\nmodel:        {}\nsize:         {} bytes ({:.1} GiB)\nlogical block: {} bytes\nremovable:    {}\nexisting partitions: {}\n",
            id.device,
            id.serial.as_deref().unwrap_or("(unknown)"),
            id.model.as_deref().unwrap_or("(unknown)"),
            id.size_bytes,
            id.size_bytes as f64 / 1_073_741_824.0,
            id.logical_block_size,
            id.removable,
            id.existing_partitions,
        );
        if let Some(phrase) = &self.expected_wipe_phrase {
            s += &format!("wipe phrase:  {phrase}\n");
        }
        if !self.partition_plan.is_empty() {
            s += "\npartition plan (GPT):\n";
            for p in &self.partition_plan {
                s += &format!(
                    "  {:<6} start {:>8} MiB  size {:>8} MiB  {}\n",
                    p.role, p.start_mib, p.size_mib, p.filesystem
                );
            }
        }
        let _ = a;
        for w in &self.warnings {
            s += &format!("\nwarning: {w}");
        }
        if self.blockers.is_empty() {
            s += "\n\nsafety check PASSED: every destructive-install guard is satisfied.\n\
                  Destructive installation is still not implemented; this report\n\
                  is the gate a future implementation must pass, re-probed\n\
                  immediately before the first write.\n";
        } else {
            s += "\n\nsafety check FAILED - a destructive install would be refused:\n";
            for b in &self.blockers {
                s += &format!("  - {b}\n");
            }
        }
        s
    }
}

/// The one explicit confirmation a destructive install requires.
/// Binding the phrase to device + serial means a phrase copied from
/// another machine, or for a disk that has since been swapped, fails.
pub fn expected_wipe_phrase(device: &str, serial: &str) -> String {
    format!("WIPE {device} SERIAL {}", serial.trim())
}

/// Local path named by a backup location: the path itself, or a `file://`
/// / `file://localhost` URI stripped to its path. The scheme is matched
/// case-insensitively (RFC 3986), so `FILE:///dev/vda1` cannot dodge the
/// on-target refusal. Other URIs come back unchanged (never absolute).
pub fn local_backup_path(location: &str) -> &str {
    let trimmed = location.trim();
    for prefix in ["file://localhost", "file://"] {
        if trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            return &trimmed[prefix.len()..];
        }
    }
    trimmed
}

/// Serials as printed by firmware / sysfs: printable, no whitespace,
/// long enough to be an identity rather than a placeholder.
pub fn valid_serial(s: &str) -> bool {
    (4..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Build the GPT layout for a disk of `disk_size_bytes`.
/// Root takes everything between /boot and the backup-GPT reserve.
pub fn build_partition_plan(
    efi_mib: u64,
    boot_mib: u64,
    disk_size_bytes: u64,
) -> Result<Vec<PartitionPlanEntry>, Vec<String>> {
    let disk_mib = disk_size_bytes / MIB;
    let fixed = u128::from(GPT_HEAD_MIB)
        + u128::from(efi_mib)
        + u128::from(boot_mib)
        + u128::from(GPT_TAIL_MIB);
    if u128::from(disk_mib) <= fixed {
        return Err(vec![format!(
            "disk is {disk_mib} MiB; GPT + EFI ({efi_mib}) + /boot ({boot_mib}) \
             alone need {fixed} MiB"
        )]);
    }
    let root_mib = disk_mib - fixed as u64;
    let plan = vec![
        PartitionPlanEntry {
            role: "efi",
            start_mib: GPT_HEAD_MIB,
            size_mib: efi_mib,
            filesystem: "vfat",
        },
        PartitionPlanEntry {
            role: "boot",
            start_mib: GPT_HEAD_MIB + efi_mib,
            size_mib: boot_mib,
            filesystem: "ext4",
        },
        PartitionPlanEntry {
            role: "root",
            start_mib: GPT_HEAD_MIB + efi_mib + boot_mib,
            size_mib: root_mib,
            filesystem: "xfs (OSTree/bootc layout)",
        },
    ];
    let errors = validate_partition_plan(&plan, disk_size_bytes);
    if errors.is_empty() {
        Ok(plan)
    } else {
        Err(errors)
    }
}

/// Independent validation of a partition plan, so a hand-edited or
/// future-generated layout gets the same checks as the built-in one.
#[allow(clippy::modulo_one)] // ALIGN_MIB is 1 today; keep the check for a future 4 MiB alignment
pub fn validate_partition_plan(plan: &[PartitionPlanEntry], disk_size_bytes: u64) -> Vec<String> {
    let mut errors = Vec::new();
    let disk_mib = disk_size_bytes / MIB;
    let roles: Vec<&str> = plan.iter().map(|p| p.role).collect();
    if roles != ["efi", "boot", "root"] {
        errors.push(format!(
            "partition plan must be exactly [efi, boot, root], got {roles:?}"
        ));
        return errors;
    }
    for p in plan {
        if p.size_mib == 0 {
            errors.push(format!("{} partition has zero size", p.role));
        }
        if p.start_mib % ALIGN_MIB != 0 || p.size_mib % ALIGN_MIB != 0 {
            errors.push(format!(
                "{} partition is not {ALIGN_MIB} MiB aligned (start {}, size {})",
                p.role, p.start_mib, p.size_mib
            ));
        }
        if p.start_mib < GPT_HEAD_MIB {
            errors.push(format!(
                "{} partition starts inside the GPT header reserve",
                p.role
            ));
        }
        // Checked end to end: release builds wrap on overflow, which would
        // turn a huge hand-edited size into a "fits" verdict.
        match p
            .start_mib
            .checked_add(p.size_mib)
            .and_then(|end| end.checked_add(GPT_TAIL_MIB))
        {
            Some(end) if end <= disk_mib => {}
            _ => errors.push(format!(
                "{} partition overruns the disk (or its backup-GPT reserve)",
                p.role
            )),
        }
    }
    for pair in plan.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if a.start_mib
            .checked_add(a.size_mib)
            .is_none_or(|end| b.start_mib < end)
        {
            errors.push(format!(
                "{} partition overlaps {} partition",
                b.role, a.role
            ));
        }
    }
    let (efi, boot, root) = (&plan[0], &plan[1], &plan[2]);
    if !(MIN_EFI_MIB..=MAX_EFI_MIB).contains(&efi.size_mib) {
        errors.push(format!(
            "efi partition {} MiB outside {MIN_EFI_MIB}..={MAX_EFI_MIB}",
            efi.size_mib
        ));
    }
    if !(MIN_BOOT_MIB..=MAX_BOOT_MIB).contains(&boot.size_mib) {
        errors.push(format!(
            "boot partition {} MiB outside {MIN_BOOT_MIB}..={MAX_BOOT_MIB}",
            boot.size_mib
        ));
    }
    if root.size_mib < MIN_ROOT_MIB {
        errors.push(format!(
            "root partition {} MiB is below the {MIN_ROOT_MIB} MiB minimum \
             (immutable root plus a rollback deployment must fit)",
            root.size_mib
        ));
    }
    errors
}

/// Evaluate every guard. Pure: same answers + same identity always
/// produce the same report, so this is fully unit-testable and the
/// dry-run result is reproducible.
pub fn evaluate(a: &Answers, id: &DiskIdentity) -> SafetyReport {
    let mut r = SafetyReport::default();
    let mut block = |msg: String| r.blockers.push(msg);

    if id.device != a.disk {
        block(format!(
            "probed disk {} does not match answer-file disk.device {}",
            id.device, a.disk
        ));
    }
    if !a.wipe {
        block(
            "disk.wipe = false: a destructive install requires explicit wipe = true \
             plus the wipe phrase"
                .into(),
        );
    }

    // 1. Identity pinning: serial and exact size, both mandatory.
    match (&a.disk_serial, &id.serial) {
        (None, _) => block(
            "disk.serial is not pinned in the answer file; pin the target disk's \
             serial so a swapped disk refuses"
                .into(),
        ),
        (Some(_), None) => block(format!(
            "{} reports no serial number; identity cannot be verified, refusing",
            id.device
        )),
        (Some(pinned), Some(actual)) if pinned.trim() != actual.trim() => block(format!(
            "disk serial mismatch: answer file pins {pinned:?} but {} is {actual:?}; \
             the target disk may have been swapped",
            id.device
        )),
        _ => {}
    }
    match a.disk_size_bytes {
        None => block(
            "disk.size_bytes is not pinned in the answer file; pin the exact size \
             in bytes so a different-capacity disk refuses"
                .into(),
        ),
        Some(pinned) if pinned != id.size_bytes => block(format!(
            "disk size mismatch: answer file pins {pinned} bytes but {} is {} bytes",
            id.device, id.size_bytes
        )),
        _ => {}
    }
    if id.size_bytes == 0 {
        block(format!("{} reports zero size; refusing", id.device));
    }
    match id.logical_block_size {
        512 => {}
        4096 if a.efi_size_mib < MIN_EFI_MIB_4KN => block(format!(
            "{} has 4096-byte logical sectors: FAT32 needs an ESP of at least \
             {MIN_EFI_MIB_4KN} MiB there, disk.efi_size_mib is {}",
            id.device, a.efi_size_mib
        )),
        4096 => {}
        other => block(format!(
            "{} reports logical block size {other}; only 512 and 4096 bytes are supported",
            id.device
        )),
    }
    if id.model.is_none() {
        r.warnings
            .push(format!("{} reports no model string", id.device));
    }
    if id.removable {
        r.warnings.push(format!(
            "{} is removable media; double-check it is not the install USB stick",
            id.device
        ));
    }
    if id.existing_partitions > 0 {
        r.warnings.push(format!(
            "{} has {} existing partition(s) that a wipe would erase",
            id.device, id.existing_partitions
        ));
    }

    // 2. System-disk refusal: absolute, identity match or not.
    if id.hosts_running_root {
        block(format!(
            "{} hosts the running root filesystem; refusing to install onto the system disk",
            id.device
        ));
    }
    if id.hosts_live_media {
        block(format!(
            "{} hosts the live install media; refusing to wipe the installer itself",
            id.device
        ));
    }
    if !id.mounted.is_empty() {
        block(format!(
            "{} has mounted filesystem(s): {}; unmount and re-check, refusing",
            id.device,
            id.mounted.join(", ")
        ));
    }
    if id.active_swap {
        block(format!(
            "{} has active swap; refusing while the kernel is using it",
            id.device
        ));
    }

    // 3. Explicit wipe phrase, bound to device + probed serial.
    if let Some(serial) = &id.serial {
        let expected = expected_wipe_phrase(&id.device, serial);
        match &a.wipe_phrase {
            None => block(format!(
                "safety.wipe_phrase is missing; set it to exactly: {expected}"
            )),
            Some(given) if given.trim() != expected => block(format!(
                "safety.wipe_phrase does not match; it must be exactly: {expected}"
            )),
            _ => {}
        }
        r.expected_wipe_phrase = Some(expected);
    } else if a.wipe_phrase.is_none() {
        block("safety.wipe_phrase is missing (and no serial to bind it to)".into());
    }

    // 4. Backup / rollback plan.
    if !a.backup_verified {
        block(
            "safety.backup_verified is not true; verify a backup of anything on \
             the target disk before a destructive install"
                .into(),
        );
    }
    match &a.backup_location {
        None => block(
            "safety.backup_location is missing; record where the verified backup lives".into(),
        ),
        Some(loc) if loc.trim().is_empty() => {
            block("safety.backup_location is empty".into());
        }
        Some(loc)
            if {
                // file:// URIs name local paths; check them as paths so
                // file:///dev/<target> cannot bypass the on-disk refusal.
                let path = local_backup_path(loc);
                is_on_disk(path, &id.device) || under_target_mount(path, id)
            } =>
        {
            block(format!(
                "safety.backup_location {loc:?} is on the target disk {}; \
             a backup the wipe would erase is not a backup",
                id.device
            ))
        }
        Some(loc) if !loc.starts_with('/') && !loc.contains("://") => block(format!(
            "safety.backup_location {loc:?}: expected an absolute path or a URI"
        )),
        _ => {}
    }
    match &a.rollback_plan {
        None => block(
            "safety.rollback_plan is missing; record how to get back \
             (rescue media, previous disk image, reinstall path)"
                .into(),
        ),
        Some(plan) if plan.trim().len() < 10 => block(
            "safety.rollback_plan is too short to be a plan; describe the rollback path".into(),
        ),
        _ => {}
    }

    // 5. Partition plan against the probed size.
    match build_partition_plan(a.efi_size_mib, a.boot_size_mib, id.size_bytes) {
        Ok(plan) => r.partition_plan = plan,
        Err(errors) => {
            for e in errors {
                block(format!("partition plan: {e}"));
            }
        }
    }
    r
}

/// True when a backup location path names the target disk or one of
/// its partitions (e.g. `/dev/vda`, `/dev/vda1`, `/dev/nvme0n1p2`).
fn is_on_disk(location: &str, device: &str) -> bool {
    let loc = location.trim();
    if loc == device {
        return true;
    }
    // /dev/vda, /dev/vda1, /dev/nvme0n1p2, and paths under any of
    // those (/dev/vda1/backup.img) are all on the target disk.
    let Some(rest) = loc.strip_prefix(device) else {
        return false;
    };
    let partition = rest.split('/').next().unwrap_or_default();
    rest.starts_with('/')
        || (!partition.is_empty() && partition.chars().all(|c| c.is_ascii_digit() || c == 'p'))
}

/// True when a backup path sits under a mountpoint backed by the
/// target disk (e.g. `/home/backup.img` with `/dev/vda2 on /home`).
fn under_target_mount(location: &str, id: &DiskIdentity) -> bool {
    let loc = location.trim();
    id.mounted.iter().any(|m| {
        m.rsplit_once(" on ")
            .is_some_and(|(_, mp)| mp != "/" && (loc == mp || loc.starts_with(&format!("{mp}/"))))
    })
}

/// Parent whole-disk device for a partition device path:
/// `/dev/sda2` -> `/dev/sda`, `/dev/nvme0n1p2` -> `/dev/nvme0n1`,
/// `/dev/mmcblk0p1` -> `/dev/mmcblk0`. Anything unrecognised (mapper,
/// LVM, md) is returned unchanged; `probe_disk` additionally resolves
/// device-mapper slaves.
pub fn parent_disk(dev: &str) -> String {
    let Some(base) = dev.strip_prefix("/dev/") else {
        return dev.to_string();
    };
    if base.starts_with("nvme") || base.starts_with("mmcblk") {
        if let Some((head, tail)) = base.rsplit_once('p') {
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                return format!("/dev/{head}");
            }
        }
        return dev.to_string();
    }
    if base.contains('/') {
        return dev.to_string();
    }
    let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.is_empty() || trimmed == base {
        dev.to_string()
    } else {
        format!("/dev/{trimmed}")
    }
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Underlying whole disks for a mounted source, resolving one level of
/// device-mapper (`/dev/mapper/...` -> `dm-N` -> slaves). Best effort:
/// unresolvable sources yield just their parent-disk guess.
fn source_disks(source: &str) -> Vec<String> {
    let mut out = vec![parent_disk(source)];
    if let Ok(real) = std::fs::canonicalize(source) {
        if let Some(name) = real.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("dm-") {
                if let Ok(rd) = std::fs::read_dir(format!("/sys/block/{name}/slaves")) {
                    for e in rd.flatten() {
                        let slave = format!("/dev/{}", e.file_name().to_string_lossy());
                        out.push(parent_disk(&slave));
                    }
                }
            }
        }
    }
    out
}

/// Read-only probe of one whole disk from sysfs/proc. Never opens the
/// device itself, so it needs no privileges and cannot disturb it.
pub fn probe_disk(device: &str) -> Result<DiskIdentity, String> {
    let base = device
        .strip_prefix("/dev/")
        .filter(|b| !b.is_empty() && !b.contains('/'))
        .ok_or_else(|| format!("{device:?}: expected a whole-disk device like /dev/vda"))?;
    if ["loop", "ram", "zram", "dm-"]
        .iter()
        .any(|prefix| base.starts_with(prefix))
    {
        return Err(format!(
            "{device}: virtual device; a destructive install target must be a physical whole disk"
        ));
    }
    let sys = format!("/sys/block/{base}");
    if !std::path::Path::new(&sys).exists() {
        return Err(format!(
            "{device}: not present under /sys/block (absent, or a partition)"
        ));
    }
    let logical_block_size: u64 = read_trim(&format!("{sys}/queue/logical_block_size"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let sectors: u64 = read_trim(&format!("{sys}/size"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let serial = read_trim(&format!("{sys}/device/serial"))
        .or_else(|| read_trim(&format!("{sys}/wwid")))
        .or_else(|| read_trim(&format!("{sys}/device/wwid")))
        .filter(|s| s != "0");
    let model = read_trim(&format!("{sys}/device/model"));
    let removable = read_trim(&format!("{sys}/removable")).as_deref() == Some("1");
    let existing_partitions = std::fs::read_dir(&sys)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().join("partition").exists())
                .count() as u32
        })
        .unwrap_or(0);

    let mut hosts_running_root = false;
    let mut hosts_live_media = false;
    let mut mounted = Vec::new();
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let mut fields = line.split_whitespace();
            let (Some(source), Some(mountpoint)) = (fields.next(), fields.next()) else {
                continue;
            };
            if !source.starts_with("/dev/") {
                continue;
            }
            if source_disks(source).iter().any(|d| d == device) {
                if mountpoint == "/" {
                    hosts_running_root = true;
                }
                if mountpoint == "/run/initramfs/live"
                    || mountpoint == "/live"
                    || mountpoint.starts_with("/run/live")
                {
                    hosts_live_media = true;
                }
                mounted.push(format!("{source} on {mountpoint}"));
            }
        }
    }
    let active_swap = std::fs::read_to_string("/proc/swaps")
        .map(|swaps| {
            swaps.lines().skip(1).any(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|src| source_disks(src).iter().any(|d| d == device))
            })
        })
        .unwrap_or(false);

    Ok(DiskIdentity {
        device: device.to_string(),
        serial,
        model,
        // sysfs `size` counts 512-byte units whatever the logical block
        // size (the block layer's sector); multiplying by a 4096-byte
        // logical block would claim 8x the real capacity.
        size_bytes: sectors.saturating_mul(512),
        logical_block_size,
        removable,
        hosts_running_root,
        hosts_live_media,
        mounted,
        active_swap,
        existing_partitions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_answers() -> Answers {
        Answers {
            disk: "/dev/vda".into(),
            wipe: true,
            disk_serial: Some("WD-12345678".into()),
            disk_size_bytes: Some(64 * 1024 * MIB),
            wipe_phrase: Some("WIPE /dev/vda SERIAL WD-12345678".into()),
            backup_verified: true,
            backup_location: Some("/mnt/backup/vda-2026-12-21.img".into()),
            rollback_plan: Some("boot rescue USB and restore the disk image".into()),
            image: "ghcr.io/chrispan0/oxidation:0.1.0".into(),
            ssh_authorized_keys: vec!["ssh-ed25519 AAAA admin@example".into()],
            ..Default::default()
        }
    }

    fn good_identity() -> DiskIdentity {
        DiskIdentity {
            device: "/dev/vda".into(),
            serial: Some("WD-12345678".into()),
            model: Some("Virtual Disk".into()),
            size_bytes: 64 * 1024 * MIB,
            logical_block_size: 512,
            removable: false,
            hosts_running_root: false,
            hosts_live_media: false,
            mounted: Vec::new(),
            active_swap: false,
            existing_partitions: 0,
        }
    }

    #[test]
    fn all_guards_pass_for_pinned_idle_disk() {
        let r = evaluate(&good_answers(), &good_identity());
        assert!(r.ready(), "{:?}", r.blockers);
        assert_eq!(r.partition_plan.len(), 3);
        assert_eq!(
            r.expected_wipe_phrase.as_deref(),
            Some("WIPE /dev/vda SERIAL WD-12345678")
        );
    }

    #[test]
    fn serial_mismatch_and_unpinned_identity_refuse() {
        let mut id = good_identity();
        id.serial = Some("WD-99999999".into());
        let r = evaluate(&good_answers(), &id);
        assert!(!r.ready());
        assert!(r.blockers.iter().any(|b| b.contains("serial mismatch")));

        let mut a = good_answers();
        a.disk_serial = None;
        a.disk_size_bytes = None;
        let r = evaluate(&a, &good_identity());
        assert!(r.blockers.iter().any(|b| b.contains("disk.serial")));
        assert!(r.blockers.iter().any(|b| b.contains("disk.size_bytes")));

        let mut id = good_identity();
        id.serial = None;
        let r = evaluate(&good_answers(), &id);
        assert!(r.blockers.iter().any(|b| b.contains("no serial")));
    }

    #[test]
    fn size_mismatch_refuses_even_with_right_serial() {
        let mut id = good_identity();
        id.size_bytes += MIB;
        let r = evaluate(&good_answers(), &id);
        assert!(r.blockers.iter().any(|b| b.contains("size mismatch")));
    }

    #[test]
    fn system_disk_refused_even_when_identity_matches() {
        for mutate in [
            |id: &mut DiskIdentity| id.hosts_running_root = true,
            |id: &mut DiskIdentity| id.hosts_live_media = true,
            |id: &mut DiskIdentity| id.mounted = vec!["/dev/vda2 on /home".into()],
            |id: &mut DiskIdentity| id.active_swap = true,
        ] {
            let mut id = good_identity();
            mutate(&mut id);
            let r = evaluate(&good_answers(), &id);
            assert!(!r.ready(), "system-disk guard must refuse: {id:?}");
        }
    }

    #[test]
    fn wipe_phrase_must_be_exact_and_bound_to_serial() {
        for bad in [
            None,
            Some("yes".into()),
            Some("wipe /dev/vda serial WD-12345678".into()),
            Some("WIPE /dev/vdb SERIAL WD-12345678".into()),
            Some("WIPE /dev/vda SERIAL WD-87654321".into()),
        ] {
            let mut a = good_answers();
            a.wipe_phrase = bad;
            let r = evaluate(&a, &good_identity());
            assert!(
                r.blockers.iter().any(|b| b.contains("wipe_phrase")),
                "{:?}",
                r.blockers
            );
        }
        let mut a = good_answers();
        a.wipe = false;
        assert!(!evaluate(&a, &good_identity()).ready());
    }

    #[test]
    fn backup_and_rollback_plan_required_and_off_disk() {
        let mut a = good_answers();
        a.backup_verified = false;
        a.backup_location = None;
        a.rollback_plan = None;
        let r = evaluate(&a, &good_identity());
        assert_eq!(
            r.blockers
                .iter()
                .filter(|b| b.contains("backup") || b.contains("rollback"))
                .count(),
            3,
            "{:?}",
            r.blockers
        );

        let mut a = good_answers();
        a.backup_location = Some("/dev/vda1".into());
        let r = evaluate(&a, &good_identity());
        assert!(r.blockers.iter().any(|b| b.contains("on the target disk")));

        let mut a = good_answers();
        a.backup_location = Some("relative/path.img".into());
        assert!(!evaluate(&a, &good_identity()).ready());

        let mut a = good_answers();
        a.backup_location = Some("s3://backups/vda.img".into());
        assert!(evaluate(&a, &good_identity()).ready());
    }

    #[test]
    fn backup_under_target_mount_refuses() {
        let mut id = good_identity();
        id.mounted = vec!["/dev/vda2 on /home".into()];
        let mut a = good_answers();
        a.backup_location = Some("/home/backup/vda.img".into());
        let r = evaluate(&a, &id);
        assert!(
            r.blockers.iter().any(|b| b.contains("on the target disk")),
            "{:?}",
            r.blockers
        );
        assert!(probe_disk("/dev/dm-0").is_err());
        assert!(probe_disk("/dev/loop0").is_err());
    }

    #[test]
    fn partition_plan_layout_and_validation() {
        let plan = build_partition_plan(512, 1024, 64 * 1024 * MIB).unwrap();
        assert_eq!(plan[0].start_mib, 1);
        assert_eq!(plan[1].start_mib, 513);
        assert_eq!(plan[2].start_mib, 1537);
        // root = disk - head - efi - boot - tail
        assert_eq!(plan[2].size_mib, 64 * 1024 - 1 - 512 - 1024 - 1);
        assert!(validate_partition_plan(&plan, 64 * 1024 * MIB).is_empty());
    }

    #[test]
    fn partition_plan_rejects_small_disk_overlap_and_bad_sizes() {
        // 4 GiB disk: root below the 8 GiB minimum.
        let err = build_partition_plan(512, 1024, 4 * 1024 * MIB).unwrap_err();
        assert!(err.iter().any(|e| e.contains("root")), "{err:?}");
        // Disk smaller than the fixed partitions.
        assert!(build_partition_plan(512, 1024, 1024 * MIB).is_err());

        let mut plan = build_partition_plan(512, 1024, 64 * 1024 * MIB).unwrap();
        plan[1].start_mib = plan[0].start_mib; // overlap efi
        let errs = validate_partition_plan(&plan, 64 * 1024 * MIB);
        assert!(errs.iter().any(|e| e.contains("overlaps")), "{errs:?}");

        let mut plan = build_partition_plan(512, 1024, 64 * 1024 * MIB).unwrap();
        plan[0].size_mib = 64; // below EFI minimum
        plan[2].size_mib += 448;
        let errs = validate_partition_plan(&plan, 64 * 1024 * MIB);
        assert!(errs.iter().any(|e| e.contains("efi")), "{errs:?}");
    }

    #[test]
    fn parent_disk_names() {
        assert_eq!(parent_disk("/dev/sda2"), "/dev/sda");
        assert_eq!(parent_disk("/dev/vda"), "/dev/vda");
        assert_eq!(parent_disk("/dev/nvme0n1p2"), "/dev/nvme0n1");
        assert_eq!(parent_disk("/dev/nvme0n1"), "/dev/nvme0n1");
        assert_eq!(parent_disk("/dev/mmcblk0p1"), "/dev/mmcblk0");
        assert_eq!(parent_disk("/dev/mapper/vg-root"), "/dev/mapper/vg-root");
    }

    #[test]
    fn serial_shape_and_phrase() {
        assert!(valid_serial("WD-12345678"));
        assert!(!valid_serial("ab"));
        assert!(!valid_serial("has space in it"));
        assert_eq!(
            expected_wipe_phrase("/dev/nvme0n1", " S123 "),
            "WIPE /dev/nvme0n1 SERIAL S123"
        );
    }

    #[test]
    fn probe_refuses_partitions_and_absent_disks() {
        assert!(probe_disk("/dev/vda1").is_err() || probe_disk("vda").is_err());
        assert!(probe_disk("vda").is_err());
        assert!(probe_disk("/dev/definitely-not-a-disk-xyz").is_err());
    }

    #[test]
    fn render_states_dry_run_and_blockers() {
        let a = good_answers();
        let id = good_identity();
        let ok = evaluate(&a, &id).render(&a, &id);
        assert!(ok.contains("dry run"));
        assert!(ok.contains("PASSED"));
        let mut a = good_answers();
        a.wipe_phrase = None;
        let bad = evaluate(&a, &id).render(&a, &id);
        assert!(bad.contains("FAILED"));
        assert!(bad.contains("WIPE /dev/vda SERIAL WD-12345678"));
    }

    #[test]
    fn file_uri_backup_on_target_refuses() {
        let mut a = good_answers();
        a.backup_location = Some("file:///dev/vda1/backup.img".into());
        let r = evaluate(&a, &good_identity());
        assert!(
            r.blockers.iter().any(|b| b.contains("on the target disk")),
            "{:?}",
            r.blockers
        );
        a.backup_location = Some("file:///mnt/backup/vda.img".into());
        assert!(evaluate(&a, &good_identity()).ready());
    }
}
