//! Oxidation Pure install core: partition, format and populate a
//! target disk (image file or real block device) from a rootfs.
//!
//! This is the shared engine behind the scriptable
//! `oxidation-pure-install` binary and the Anaconda-style hub
//! installer the first-boot wizard offers on live media
//! ([`crate::installer_hub`]). It writes the GPT (pure Rust),
//! formats the ESP (pure-Rust FAT32 via fatfs) and the ext4
//! root-a/root-b/var partitions, installs the Rust UEFI
//! bootloader + slot A kernel/initramfs/rootfs, injects the admin
//! identity (public key and/or Argon2id console hash, hostname,
//! optional static network) into var, and writes the initial A/B
//! slot state. No SSH host key is created here or baked into the
//! rootfs: first boot generates it on var (see
//! [`crate::firstboot`]). A rootfs that contains a build-time
//! host/private key is refused.
//!
//! Documented C exception (the only one on the install path):
//! ext4 formatting/population uses `mke2fs -d` (e2fsprogs).
//! Boundaries, enforced by tests/pure-c-exceptions.sh: a static
//! mke2fs ships only in the live initramfs (and on build hosts),
//! never in the installed rootfs -- the staging step strips it,
//! the installer binary and the installer payload from the
//! installed root; it is invoked by fixed argv with no shell,
//! resolved from trusted directories only when running as root;
//! its inputs are a local directory and a validated label; and
//! the installed system neither ships nor needs e2fsprogs at
//! runtime. There is no mature pure-Rust ext4 formatter; options
//! and revisit triggers are in docs/pure-boot-update.md.
//! Everything else here is Rust, zero unsafe.
//!
//! Targets: a regular file (disk image, scriptable/proof path)
//! or a whole block device (live-media install). Block-device
//! installs require the caller to have taken the destructive
//! confirmation (the hub makes the operator type the disk name;
//! the CLI requires `--erase-block-device`) and are re-validated
//! here at execute time: whole disk only (never a partition),
//! not mounted, not swap, not boot/seed media, big enough.
//! Writes are fsynced and the kernel is asked to reread the
//! partition table afterwards.

use crate::esp::{format_esp, open_esp_region, write_esp_file, write_esp_file_from};
use crate::firstboot::stage_var_identity;
use crate::gpt::{GptLayout, SECTOR};
use crate::seed::StaticIpv4;
use crate::slot::SlotState;
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the live-media installer payload lives in the live
/// rootfs (scripts/pure-build-vm.sh installs it there). The
/// kernel and Rust bootloader the installer writes to the ESP
/// come from here; the slot initramfs is generated from the
/// staged root, so the live initramfs never carries a second
/// copy of itself.
pub const INSTALLER_PAYLOAD_DIR: &str = "/usr/lib/oxidation/installer";
/// Static mke2fs in the live rootfs (C exception, live only).
/// `/usr/sbin` is a symlink to `../bin` in the VM rootfs layout,
/// so this is `/bin/mke2fs` on disk; trusted-dir resolution
/// finds either spelling.
pub const LIVE_MKE2FS: &str = "/usr/sbin/mke2fs";

/// Smallest disk the default layout fits: ESP 512 MiB +
/// root-a/root-b 1024 MiB each + var at least 256 MiB + GPT.
pub const MIN_DISK_MIB: u64 = 512 + 1024 + 1024 + 256 + 16;

/// One install, fully described. Callers (CLI flags, hub
/// answers) build this; [`run_install`] validates everything
/// before touching the target.
#[derive(Debug, Clone)]
pub struct InstallPlan {
    /// Disk image file, or whole block device (`/dev/vda`).
    pub target: PathBuf,
    /// Required for block-device targets: the caller took the
    /// destructive confirmation. Ignored for image files.
    pub erase_block_device: bool,
    pub bootloader: PathBuf,
    pub kernel: PathBuf,
    /// Slot A initramfs file, or `None` to generate an
    /// uncompressed newc cpio from the staged root (live-media
    /// path: the staged root is the running live root minus the
    /// installer payload, so the generated initrd is exactly
    /// the installed system).
    pub initrd_a: Option<PathBuf>,
    pub rootfs_a: PathBuf,
    /// Stage from the running live root: apply the live
    /// exclusions (/proc, /sys, /dev, /run, /var contents, /tmp
    /// and /root contents) and strip the installer payload.
    /// The payload strip applies either way; exclusions only
    /// make sense for a live root.
    pub rootfs_is_live_root: bool,
    /// Image-file size; ignored for block devices (device size).
    pub size_mib: u64,
    pub esp_mib: u64,
    pub root_mib: u64,
    pub hostname: String,
    pub admin_user: String,
    /// Validated-on-use SSH public key text, if any.
    pub ssh_keys_text: Option<String>,
    /// `admin:$argon2id$...\nroot:!\n` console shadow text.
    /// Plaintext passwords never enter the plan.
    pub console_shadow_text: Option<String>,
    pub static_ipv4: Option<StaticIpv4>,
    pub update_pubkey: Option<String>,
    pub deterministic_guids: bool,
    pub shim: Option<PathBuf>,
    pub mokmanager: Option<PathBuf>,
    pub sb_cert: Option<PathBuf>,
}

impl Default for InstallPlan {
    fn default() -> Self {
        Self {
            target: PathBuf::new(),
            erase_block_device: false,
            bootloader: PathBuf::new(),
            kernel: PathBuf::new(),
            initrd_a: None,
            rootfs_a: PathBuf::new(),
            rootfs_is_live_root: false,
            size_mib: 4096,
            esp_mib: 512,
            root_mib: 1024,
            hostname: "oxidation".to_string(),
            admin_user: "oxidation".to_string(),
            ssh_keys_text: None,
            console_shadow_text: None,
            static_ipv4: None,
            update_pubkey: None,
            deterministic_guids: false,
            shim: None,
            mokmanager: None,
            sb_cert: None,
        }
    }
}

/// What a finished install did, for the caller's summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub target: PathBuf,
    pub hostname: String,
    pub admin_user: String,
    pub admin_keys: usize,
    pub console_password: bool,
    pub secure_boot: bool,
    pub block_device: bool,
    pub disk_mib: u64,
    pub esp_mib: u64,
    pub root_mib: u64,
    pub var_mib: u64,
}

/// Root partition size for a hub install on a disk of
/// `disk_mib`: 1 GiB on small disks, scaling to 4 GiB so A/B
/// updates keep room on large disks; var takes the rest.
pub fn hub_root_mib(disk_mib: u64) -> u64 {
    (disk_mib / 16).clamp(1024, 4096)
}

// ---- Disk enumeration -------------------------------------------

/// One whole disk as the destination screen shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    /// Kernel name (`vda`, `nvme0n1`, `sda`).
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub model: String,
    pub serial: String,
    pub removable: bool,
    /// Why this disk must not be offered, if it must not.
    pub excluded: Option<String>,
}

impl DiskInfo {
    pub fn size_mib(&self) -> u64 {
        self.size_bytes / (1024 * 1024)
    }
    /// One-line destination description.
    pub fn describe(&self) -> String {
        let mut text = format!("/dev/{}  {} MiB", self.name, self.size_mib());
        if !self.model.is_empty() {
            text.push_str(&format!("  {}", self.model));
        }
        if !self.serial.is_empty() {
            text.push_str(&format!("  serial {}", self.serial));
        }
        if self.removable {
            text.push_str("  (removable)");
        }
        text
    }
}

/// Whole-disk name prefixes the installer will offer. Anything
/// else (loop, ram, zram, dm, md, sr, fd) is not a destination.
fn is_offerable_disk_name(name: &str) -> bool {
    ["vd", "sd", "hd", "xvd", "nvme", "mmcblk"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        && !name.contains("boot")
        && !name.contains("rpmb")
}

/// Map a partition device name to its whole-disk name:
/// `vda1 -> vda`, `nvme0n1p2 -> nvme0n1`, `mmcblk0p1 ->
/// mmcblk0`, `sda1 -> sda`. A whole-disk name maps to itself.
pub fn whole_disk_name(partition: &str) -> String {
    if let Some(idx) = partition.rfind('p') {
        let (disk, part) = partition.split_at(idx);
        if !part[1..].is_empty()
            && part[1..].chars().all(|c| c.is_ascii_digit())
            && disk.chars().last().is_some_and(|c| c.is_ascii_digit())
        {
            return disk.to_string();
        }
    }
    // nvme/mmcblk whole-disk names end in a digit themselves
    // (nvme0n1, mmcblk0); their partitions carry the pN suffix
    // handled above, so only letter-ending families trim here.
    if partition.starts_with("nvme") || partition.starts_with("mmcblk") {
        return partition.to_string();
    }
    partition
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .to_string()
}

/// Disks named by `/proc/mounts` + `/proc/swaps` contents:
/// mounted or swap disks are never destinations (the boot disk
/// of an installed system is mounted by definition).
fn mounted_disks(mounts: &str, swaps: &str) -> std::collections::BTreeSet<String> {
    let mut disks = std::collections::BTreeSet::new();
    for line in mounts.lines().chain(swaps.lines().skip(1)) {
        let Some(source) = line.split_whitespace().next() else {
            continue;
        };
        if let Some(name) = source.strip_prefix("/dev/") {
            disks.insert(whole_disk_name(name));
        }
    }
    disks
}

fn read_trimmed(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// Best-effort filesystem labels on a device: FAT volume label,
/// ext4 label, ISO9660 volume id. Used to keep boot/seed media
/// (Ventoy stick, Oxidation ISO, OXSEED/cidata) out of the
/// destination list even when nothing from them is mounted --
/// on live media the boot stick is not mounted, so mount state
/// alone cannot protect it.
fn device_labels(path: &Path) -> Vec<String> {
    let mut labels = Vec::new();
    let Ok(mut file) = std::fs::File::open(path) else {
        return labels;
    };
    let mut read_at = |offset: u64, len: usize| -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if file.seek(SeekFrom::Start(offset)).is_ok() {
            let _ = file.read_exact(&mut buf);
        }
        buf
    };
    // FAT32 volume label at 71, FAT16 at 43 (11 bytes, padded).
    for offset in [71u64, 43] {
        let raw = read_at(offset, 11);
        if raw.iter().all(|b| (0x20..0x7f).contains(b)) {
            let label = String::from_utf8_lossy(&raw).trim().to_string();
            if !label.is_empty() && label != "NO NAME" {
                labels.push(label);
            }
        }
    }
    // ext4 volume label at superblock + 0x78 (1024 + 120), 16 B.
    let raw = read_at(1024 + 0x78, 16);
    if raw.iter().all(|b| *b == 0 || (0x20..0x7f).contains(b)) {
        let label = String::from_utf8_lossy(&raw)
            .trim_matches(char::from(0))
            .trim()
            .to_string();
        if !label.is_empty() {
            labels.push(label);
        }
    }
    // ISO9660 primary volume descriptor id at 32768 + 40, 32 B.
    let raw = read_at(32768 + 40, 32);
    if raw.iter().all(|b| (0x20..0x7f).contains(b)) {
        let label = String::from_utf8_lossy(&raw).trim().to_string();
        if !label.is_empty() {
            labels.push(label);
        }
    }
    labels
}

/// Labels that mark boot or seed media. Compared
/// case-insensitively; FAT labels are uppercase by convention.
const BOOT_MEDIA_LABELS: [&str; 6] = [
    "VENTOY",
    // Ventoy's EFI partition: FAT16, label in the boot sector.
    // Its data partition is exFAT (label lives in directory
    // entries, not the boot sector), so "VENTOY" alone never
    // matches a real Ventoy stick.
    "VTOYEFI",
    "OXIDATION_PURE",
    "OXPURE_EFI",
    "OXSEED",
    "CIDATA",
];

fn boot_media_reason(sys_block: &Path, dev_dir: &Path, name: &str) -> Option<String> {
    let mut candidates = vec![dev_dir.join(name)];
    // Partitions of this disk, from sysfs.
    if let Ok(entries) = std::fs::read_dir(sys_block.join(name)) {
        for entry in entries.flatten() {
            let part = entry.file_name().to_string_lossy().into_owned();
            if whole_disk_name(&part) == name && part != name {
                candidates.push(dev_dir.join(part));
            }
        }
    }
    for candidate in candidates {
        for label in device_labels(&candidate) {
            if BOOT_MEDIA_LABELS
                .iter()
                .any(|known| label.eq_ignore_ascii_case(known))
            {
                return Some(format!(
                    "boot/seed media (label {label}); remove it or pick another disk"
                ));
            }
        }
    }
    None
}

/// Enumerate whole disks from sysfs. `sys_block`/`dev_dir`/
/// mounts/swaps are seams for tests; production passes
/// `/sys/block`, `/dev`, `/proc/mounts`, `/proc/swaps`.
pub fn enumerate_disks_from(
    sys_block: &Path,
    dev_dir: &Path,
    mounts: &str,
    swaps: &str,
) -> Vec<DiskInfo> {
    let mounted = mounted_disks(mounts, swaps);
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir(sys_block) else {
        return disks;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        if !is_offerable_disk_name(&name) {
            continue;
        }
        let dir = sys_block.join(&name);
        // Partitions also appear in /sys/block on some kernels;
        // a `partition` file marks them. Whole disks only.
        if dir.join("partition").exists() {
            continue;
        }
        let sectors: u64 = read_trimmed(&dir.join("size")).parse().unwrap_or(0);
        // sysfs size is always in 512-byte units.
        let size_bytes = sectors.saturating_mul(512);
        let model = {
            let mut model = read_trimmed(&dir.join("device/model"));
            if model.is_empty() {
                model = read_trimmed(&dir.join("device/name"));
            }
            model
        };
        let mut serial = read_trimmed(&dir.join("device/serial"));
        if serial.is_empty() {
            serial = read_trimmed(&dir.join("device/wwid"));
        }
        let removable = read_trimmed(&dir.join("removable")) == "1";
        let read_only = read_trimmed(&dir.join("ro")) == "1";
        let excluded = if read_only {
            Some("read-only device".to_string())
        } else if mounted.contains(&name) {
            Some("mounted or swap (boot/running system disk)".to_string())
        } else if disk_has_holders(sys_block, &name) {
            Some("in use by device-mapper/RAID (LUKS/LVM/RAID system disk)".to_string())
        } else if size_bytes / (1024 * 1024) < MIN_DISK_MIB {
            Some(format!(
                "too small: {} MiB, need at least {MIN_DISK_MIB} MiB",
                size_bytes / (1024 * 1024)
            ))
        } else {
            boot_media_reason(sys_block, dev_dir, &name)
        };
        disks.push(DiskInfo {
            path: dev_dir.join(&name),
            name,
            size_bytes,
            model,
            serial,
            removable,
            excluded,
        });
    }
    disks
}

/// Is this disk (or any partition of it) held by device-mapper
/// or RAID? `/proc/mounts` names the mapper device
/// (`/dev/mapper/vg-root`), never the underlying disk, so a
/// LUKS/LVM/RAID system disk looks unmounted to
/// [`mounted_disks`] alone. A non-empty `holders/` directory in
/// sysfs is the kernel's own record that something is stacked
/// on the device; such a disk is in use by definition.
fn disk_has_holders(sys_block: &Path, name: &str) -> bool {
    let has_entries = |dir: &Path| {
        std::fs::read_dir(dir.join("holders"))
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false)
    };
    if has_entries(&sys_block.join(name)) {
        return true;
    }
    if let Ok(entries) = std::fs::read_dir(sys_block.join(name)) {
        for entry in entries.flatten() {
            let part = entry.file_name().to_string_lossy().into_owned();
            if part != name && whole_disk_name(&part) == name && has_entries(&entry.path()) {
                return true;
            }
        }
    }
    false
}

/// Production disk enumeration for the destination screen.
pub fn enumerate_disks() -> Vec<DiskInfo> {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let swaps = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    enumerate_disks_from(Path::new("/sys/block"), Path::new("/dev"), &mounts, &swaps)
}

/// Is the live installer payload present in this rootfs?
/// (Installed roots have it stripped, so the wizard there
/// honestly offers live setup only.)
pub fn live_payload_present(root: &Path) -> bool {
    let payload = root.join(INSTALLER_PAYLOAD_DIR.trim_start_matches('/'));
    payload.join("vmlinuz").is_file()
        && payload.join("oxidation-boot.efi").is_file()
        && root.join(LIVE_MKE2FS.trim_start_matches('/')).is_file()
}

// ---- Rootfs staging ---------------------------------------------

/// Paths stripped from the installed root wherever they appear:
/// the installer payload and binary, the live-only static
/// mke2fs (C exception boundary), and proof-bundle identity
/// seeds (identity on an installed disk comes from var only).
const STRIP_PATHS: [&str; 8] = [
    "usr/lib/oxidation/installer",
    "bin/oxidation-pure-install",
    "usr/bin/oxidation-pure-install",
    "bin/mke2fs",
    "usr/sbin/mke2fs",
    "usr/bin/mke2fs",
    "etc/oxidation/admin-authorized-keys",
    "etc/oxidation/console-shadow.seed",
];

/// Live-root top-level trees whose contents never enter the
/// installed root: pseudo-filesystems, runtime state, ephemeral
/// var (identity/host key of the live boot), tmp and root home
/// contents. The directories themselves are recreated as the
/// skeleton the installed system expects.
const LIVE_EXCLUDE_CONTENTS: [&str; 8] =
    ["proc", "sys", "dev", "run", "var", "tmp", "root", "home"];

fn copy_entry(src: &Path, dst: &Path, rel: &Path, live_root: bool) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("stat rootfs entry {}: {e}", src.display()))?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        let link =
            std::fs::read_link(src).map_err(|e| format!("read symlink {}: {e}", src.display()))?;
        std::os::unix::fs::symlink(&link, dst).map_err(|e| {
            format!(
                "create symlink {} -> {}: {e}",
                dst.display(),
                link.display()
            )
        })?;
        // Ownership of the link itself, best effort (root only
        // in practice; a build-host staging keeps builder uid).
        let _ = rustix::fs::chownat(
            rustix::fs::CWD,
            dst,
            Some(rustix::fs::Uid::from_raw(meta.uid())),
            Some(rustix::fs::Gid::from_raw(meta.gid())),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        );
        return Ok(());
    }
    if file_type.is_dir() {
        std::fs::create_dir_all(dst)
            .map_err(|e| format!("create staging dir {}: {e}", dst.display()))?;
        let exclude_contents = live_root
            && rel
                .parent()
                .is_some_and(|parent| parent.as_os_str().is_empty())
            && LIVE_EXCLUDE_CONTENTS
                .iter()
                .any(|name| rel == Path::new(name));
        if !exclude_contents {
            for entry in std::fs::read_dir(src)
                .map_err(|e| format!("read rootfs dir {}: {e}", src.display()))?
            {
                let entry = entry.map_err(|e| format!("read entry in {}: {e}", src.display()))?;
                let child_rel = rel.join(entry.file_name());
                if STRIP_PATHS
                    .iter()
                    .any(|strip| child_rel == Path::new(strip))
                {
                    continue;
                }
                copy_entry(
                    &entry.path(),
                    &dst.join(entry.file_name()),
                    &child_rel,
                    live_root,
                )?;
            }
        }
        // Mode and ownership after contents (a read-only dir
        // must still be fillable while copying). Ownership
        // first: a chown by a non-root builder (rootless
        // container) clears setuid/setgid/sticky bits, so the
        // mode is (re)applied after it.
        let _ = rustix::fs::chownat(
            rustix::fs::CWD,
            dst,
            Some(rustix::fs::Uid::from_raw(meta.uid())),
            Some(rustix::fs::Gid::from_raw(meta.gid())),
            rustix::fs::AtFlags::empty(),
        );
        let _ = std::fs::set_permissions(dst, meta.permissions());
        return Ok(());
    }
    if file_type.is_file() {
        std::fs::copy(src, dst).map_err(|e| {
            format!(
                "copy rootfs file {} to {}: {e}",
                src.display(),
                dst.display()
            )
        })?;
        // fs::copy carries permission bits (setuid included),
        // but the ownership fix-up below can clear them again:
        // a chown by a non-root builder (rootless container)
        // strips setuid/setgid, which silently broke the
        // setuid newuidmap/newgidmap helpers (compose up EPERM,
        // measured 2026-12-31). Reapply the mode after chown.
        let _ = rustix::fs::chownat(
            rustix::fs::CWD,
            dst,
            Some(rustix::fs::Uid::from_raw(meta.uid())),
            Some(rustix::fs::Gid::from_raw(meta.gid())),
            rustix::fs::AtFlags::empty(),
        );
        let _ = std::fs::set_permissions(dst, meta.permissions());
        return Ok(());
    }
    // Sockets, fifos and device nodes in a live root are runtime
    // state, never installed content. Skipping them is the only
    // safe option (copying a fifo would block forever).
    Ok(())
}

/// Copy a rootfs tree into staging, applying the payload strip
/// always and the live exclusions when staging the running
/// live root. The live skeleton (var/tmp 1777, var/log,
/// var/lib/oxidation/containers, tmp 1777, root 0700, home)
/// is recreated empty.
fn stage_rootfs(src: &Path, dst: &Path, live_root: bool) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("create staging dir {}: {e}", dst.display()))?;
    for entry in
        std::fs::read_dir(src).map_err(|e| format!("read rootfs dir {}: {e}", src.display()))?
    {
        let entry =
            entry.map_err(|e| format!("read entry in rootfs dir {}: {e}", src.display()))?;
        let rel = PathBuf::from(entry.file_name());
        if STRIP_PATHS.iter().any(|strip| rel == Path::new(strip)) {
            continue;
        }
        copy_entry(&entry.path(), &dst.join(entry.file_name()), &rel, live_root)?;
    }
    if live_root {
        for (dir, mode) in [
            ("proc", 0o755),
            ("sys", 0o755),
            ("dev", 0o755),
            ("run", 0o755),
            ("tmp", 0o1777),
            ("root", 0o700),
            ("home", 0o755),
            ("var/log", 0o755),
            ("var/tmp", 0o1777),
            ("var/lib/oxidation/containers", 0o755),
        ] {
            let path = dst.join(dir);
            std::fs::create_dir_all(&path)
                .map_err(|e| format!("create staged skeleton {}: {e}", path.display()))?;
            let _ =
                std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode));
        }
    }
    Ok(())
}

/// Refuse a staged rootfs carrying build-time SSH host key or
/// private key material. Host identity is a first-boot product
/// on var; a baked key would make every install share one.
fn refuse_baked_secrets(root: &Path) -> Result<(), String> {
    fn walk(dir: &Path) -> Result<(), String> {
        for entry in std::fs::read_dir(dir).map_err(|e| {
            format!(
                "scan staged rootfs dir {} for baked keys: {e}",
                dir.display()
            )
        })? {
            let entry = entry
                .map_err(|e| format!("scan entry in staged rootfs dir {}: {e}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = entry
                .file_type()
                .map_err(|e| format!("stat staged rootfs entry {}: {e}", path.display()))?;
            if file_type.is_dir() {
                walk(&path)?;
            } else if matches!(
                name.as_str(),
                "host_key" | "ssh_host_ed25519_key" | "ssh_host_rsa_key" | "id_ed25519" | "id_rsa"
            ) {
                return Err(format!(
                    "rootfs contains build-time key material at {}; \
                     host keys are generated on first boot, refusing install",
                    path.display()
                ));
            }
        }
        Ok(())
    }
    walk(root)
}

// ---- Slot initramfs generation ----------------------------------

/// Write an uncompressed newc cpio of the staged root as the
/// slot initramfs, streaming (the archive can exceed 100 MiB;
/// it is never held in memory). Modes include setuid bits,
/// symlinks carry their target, uid/gid come from the staged
/// tree, mtimes are pinned to 0. Hardlinked files are emitted
/// as full copies: the ESP budget covers it and the kernel
/// unpacker needs no hardlink bookkeeping. Uncompressed is a
/// size tradeoff, not a correctness one: the kernel accepts
/// it, and no compression crate ships in this binary.
fn write_initrd_cpio(root: &Path, out: &Path) -> Result<u64, String> {
    fn header(
        writer: &mut impl Write,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        ino: u32,
    ) -> Result<(), String> {
        let fields = [
            ino,
            mode,
            uid,
            gid,
            1,
            0,
            u32::try_from(size)
                .map_err(|_| format!("initrd entry {name} over the newc 4 GiB field limit"))?,
            0,
            0,
            0,
            0,
            u32::try_from(name.len() + 1)
                .map_err(|_| format!("initrd entry name {name} too long"))?,
            0,
        ];
        let mut head = Vec::with_capacity(110 + name.len() + 1);
        head.extend_from_slice(b"070701");
        for field in fields {
            head.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        head.extend_from_slice(name.as_bytes());
        head.push(0);
        while head.len() % 4 != 0 {
            head.push(0);
        }
        writer
            .write_all(&head)
            .map_err(|e| format!("write initrd header for {name}: {e}"))
    }
    fn pad4(writer: &mut impl Write, written: u64) -> Result<(), String> {
        let pad = (4 - (written % 4)) % 4;
        if pad > 0 {
            writer
                .write_all(&[0u8; 3][..pad as usize])
                .map_err(|e| format!("write initrd padding: {e}"))?;
        }
        Ok(())
    }
    fn walk(
        root: &Path,
        dir: &Path,
        writer: &mut impl Write,
        ino: &mut u32,
        total: &mut u64,
    ) -> Result<(), String> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("read staged dir {} for initrd: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("read staged entry in {}: {e}", dir.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|_| format!("staged path {} escapes root", path.display()))?;
            let name = rel.to_string_lossy().into_owned();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("stat staged entry {}: {e}", path.display()))?;
            *ino += 1;
            let mode = meta.mode();
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path)
                    .map_err(|e| format!("read symlink {}: {e}", path.display()))?;
                let data = target.as_os_str().as_encoded_bytes();
                header(
                    writer,
                    &name,
                    mode,
                    meta.uid(),
                    meta.gid(),
                    data.len() as u64,
                    *ino,
                )?;
                writer
                    .write_all(data)
                    .map_err(|e| format!("write initrd symlink {name}: {e}"))?;
                pad4(writer, data.len() as u64)?;
                *total += data.len() as u64;
            } else if meta.is_dir() {
                header(writer, &name, mode, meta.uid(), meta.gid(), 0, *ino)?;
                walk(root, &path, writer, ino, total)?;
            } else if meta.is_file() {
                header(
                    writer,
                    &name,
                    mode,
                    meta.uid(),
                    meta.gid(),
                    meta.len(),
                    *ino,
                )?;
                let mut file = std::fs::File::open(&path)
                    .map_err(|e| format!("open staged file {}: {e}", path.display()))?;
                let copied = std::io::copy(&mut file, writer)
                    .map_err(|e| format!("write initrd file {name}: {e}"))?;
                if copied != meta.len() {
                    return Err(format!(
                        "staged file {} changed size during initrd pack ({copied} != {})",
                        path.display(),
                        meta.len()
                    ));
                }
                pad4(writer, copied)?;
                *total += copied;
            }
            // Special files were already skipped at staging.
        }
        Ok(())
    }
    let file = std::fs::File::create(out)
        .map_err(|e| format!("create slot initrd {}: {e}", out.display()))?;
    let mut writer = std::io::BufWriter::new(file);
    let mut ino = 0u32;
    let mut total = 0u64;
    walk(root, root, &mut writer, &mut ino, &mut total)?;
    header(&mut writer, "TRAILER!!!", 0, 0, 0, 0, 0)?;
    writer
        .flush()
        .map_err(|e| format!("flush slot initrd {}: {e}", out.display()))?;
    let size = std::fs::metadata(out)
        .map_err(|e| format!("stat slot initrd {}: {e}", out.display()))?
        .len();
    Ok(size)
}

fn guid_seed(deterministic: bool) -> Result<[u8; 16], String> {
    if deterministic {
        // Reproducible proof images only; real installs get
        // fresh GUIDs so two disks never share identities.
        return Ok([0x4F; 16]);
    }
    let mut seed = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom for disk GUIDs: {e}"))?;
    Ok(seed)
}

/// Copy of a partition image into the target at offset,
/// fsynced before returning. Zero blocks are skipped only for
/// a fresh image file (`sparse_ok`): on a block device a
/// skipped zero region would keep the previous filesystem's
/// bytes inside the new ext4, so zeros are written out.
fn write_region(disk: &Path, offset: u64, image: &Path, sparse_ok: bool) -> Result<(), String> {
    let mut src = std::fs::File::open(image)
        .map_err(|e| format!("open partition image {}: {e}", image.display()))?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .open(disk)
        .map_err(|e| format!("open target {} for writing: {e}", disk.display()))?;
    dst.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek to offset {offset} in {}: {e}", disk.display()))?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = src
            .read(&mut buf)
            .map_err(|e| format!("read partition image {}: {e}", image.display()))?;
        if read == 0 {
            break;
        }
        if sparse_ok && buf[..read].iter().all(|b| *b == 0) {
            dst.seek(SeekFrom::Current(read as i64)).map_err(|e| {
                format!(
                    "seek in {} while writing {}: {e}",
                    disk.display(),
                    image.display()
                )
            })?;
        } else {
            dst.write_all(&buf[..read]).map_err(|e| {
                format!(
                    "write partition image {} into {}: {e}",
                    image.display(),
                    disk.display()
                )
            })?;
        }
    }
    dst.sync_all()
        .map_err(|e| format!("sync target {}: {e}", disk.display()))
}

// ---- mke2fs (documented C exception) ----------------------------

/// Directories a root run may take `mke2fs` from, in order.
/// The live rootfs ships the static binary at `/usr/sbin/mke2fs`
/// (a symlink into `/bin` in that layout).
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// Effective uid is root, from `/proc/self/status`; unreadable
/// or unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// The `mke2fs` executable to run. Root never resolves it
/// through the inherited `PATH` and takes the first existing
/// candidate in [`TRUSTED_DIRS`], failing closed when none
/// exists. Unprivileged build-host runs keep the PATH lookup.
fn mke2fs_program(root: bool, exists: impl Fn(&Path) -> bool) -> Result<PathBuf, String> {
    if !root {
        return Ok(PathBuf::from("mke2fs"));
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join("mke2fs"))
        .find(|candidate| exists(candidate))
        .ok_or_else(|| {
            format!(
                "mke2fs not found in trusted system directories ({}); \
                 refusing to resolve it from PATH as root",
                TRUSTED_DIRS.join(", ")
            )
        })
}

/// Format an ext4 partition image, optionally populated.
///
/// C EXCEPTION: mke2fs (e2fsprogs), live-initramfs/build-host
/// only, stripped from the installed root. Fixed argv, no
/// shell, validated label: nothing operator- or
/// network-controlled reaches this command line.
fn make_ext4(
    path: &Path,
    size_bytes: u64,
    label: &str,
    populate: Option<&Path>,
) -> Result<(), String> {
    if label.is_empty()
        || label.len() > 16
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!("invalid ext4 label {label:?}"));
    }
    if let Some(dir) = populate {
        if !dir.is_dir() {
            return Err(format!("populate dir {} is not a directory", dir.display()));
        }
    }
    let file = std::fs::File::create(path)
        .map_err(|e| format!("create {label} partition image {}: {e}", path.display()))?;
    file.set_len(size_bytes).map_err(|e| {
        format!(
            "size {label} partition image {} to {size_bytes} bytes: {e}",
            path.display()
        )
    })?;
    drop(file);
    let root = euid_is_root();
    let mut cmd = Command::new(mke2fs_program(root, |candidate| candidate.is_file())?);
    pin_child_path(&mut cmd, root);
    cmd.args(["-q", "-t", "ext4", "-F", "-L", label]);
    if populate.is_some() {
        // Never copy host xattrs into the image: build-host
        // SELinux labels are unlabeled_t under the Pure policy
        // and make the installed root/var unusable under
        // enforcing (2026-12-25 alpha installed-disk proof).
        cmd.args(["-E", "no_copy_xattrs"]);
    }
    if let Some(dir) = populate {
        cmd.arg("-d").arg(dir);
    }
    cmd.arg(path);
    let status = cmd.status().map_err(|e| {
        format!("run mke2fs (documented C exception, live installer/build-host only): {e}")
    })?;
    if !status.success() {
        return Err(format!(
            "mke2fs failed for {label} ({}); check free space on the staging \
             filesystem and that the rootfs fits the partition size",
            path.display()
        ));
    }
    Ok(())
}

/// EFI executables are PE images; refuse anything without the
/// MZ magic before it lands on the ESP. Shape only, never
/// signatures: Secure Boot trust is shim/MokManager's job.
fn read_efi_image(label: &str, path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Err(format!(
            "{label} {} is not an EFI PE image (no MZ magic, {} bytes); refusing install",
            path.display(),
            bytes.len()
        ));
    }
    Ok(bytes)
}

// ---- Staging directory ------------------------------------------

fn remove_staging_dir(path: &Path) -> std::io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(path)
    } else {
        std::fs::remove_dir_all(path)
    }
}

fn staging_cleanup_error(path: &Path, error: &std::io::Error) -> String {
    format!(
        "could not remove staging dir {}: {error}; it may hold a rootfs copy, \
         partition images and the staged console-password hash -- remove it \
         manually: rm -rf -- {:?}",
        path.display(),
        path
    )
}

/// Temporary staging directory, removed on every exit path.
/// Exclusive creation under an unpredictable name, mode 0700:
/// the tree holds the staged console-password hash.
struct StagingDir {
    path: PathBuf,
    armed: bool,
}

impl StagingDir {
    fn create() -> Result<Self, String> {
        Self::create_in(&std::env::temp_dir())
    }

    fn create_in(parent: &Path) -> Result<Self, String> {
        for _ in 0..16 {
            let mut suffix = [0u8; 8];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut suffix))
                .map_err(|e| format!("read /dev/urandom for staging dir name: {e}"))?;
            let path = parent.join(format!(
                "oxpure-install-{}-{:016x}",
                std::process::id(),
                u64::from_le_bytes(suffix)
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o700);
                    if let Err(e) = std::fs::set_permissions(&path, permissions) {
                        let _ = remove_staging_dir(&path);
                        return Err(format!(
                            "set permissions on staging dir {}: {e}",
                            path.display()
                        ));
                    }
                    return Ok(Self { path, armed: true });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("create staging dir {}: {e}", path.display()));
                }
            }
        }
        Err(format!(
            "create staging dir in {}: could not find an unused name after 16 tries",
            parent.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(mut self) -> Result<(), String> {
        self.armed = false;
        remove_staging_dir(&self.path).map_err(|e| staging_cleanup_error(&self.path, &e))
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if self.armed {
            if let Err(e) = remove_staging_dir(&self.path) {
                eprintln!(
                    "oxidation-pure-install: warning: {}",
                    staging_cleanup_error(&self.path, &e)
                );
            }
        }
    }
}

// ---- Target validation ------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    ImageFile,
    BlockDevice { size_bytes: u64 },
}

/// Classify and validate the target before anything is
/// written. Block devices get the full destructive-action
/// checks against current system state, not just the state
/// when the destination screen was drawn.
fn validate_target(plan: &InstallPlan) -> Result<TargetKind, String> {
    let meta = std::fs::symlink_metadata(&plan.target);
    match meta {
        Ok(meta) if meta.file_type().is_block_device() => {
            if !plan.erase_block_device {
                return Err(format!(
                    "refusing block-device target {} without the destructive \
                     confirmation (hub: type the disk name; CLI: --erase-block-device)",
                    plan.target.display()
                ));
            }
            let name = plan
                .target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !is_offerable_disk_name(&name)
                || Path::new("/sys/block")
                    .join(&name)
                    .join("partition")
                    .exists()
                || !Path::new("/sys/block").join(&name).exists()
            {
                return Err(format!(
                    "refusing {}: not a whole offerable disk (partitions and \
                     loop/ram/mapper devices are never install targets)",
                    plan.target.display()
                ));
            }
            let disk = enumerate_disks()
                .into_iter()
                .find(|disk| disk.name == name)
                .ok_or_else(|| format!("disk {name} vanished during enumeration"))?;
            if let Some(reason) = &disk.excluded {
                return Err(format!("refusing to erase /dev/{name}: {reason}"));
            }
            // Cross-check sysfs size against the device itself.
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&plan.target)
                .map_err(|e| format!("open {} for writing: {e}", plan.target.display()))?;
            let device_size = file
                .seek(SeekFrom::End(0))
                .map_err(|e| format!("size {}: {e}", plan.target.display()))?;
            if device_size != disk.size_bytes {
                return Err(format!(
                    "disk {name} size mismatch: sysfs {} bytes, device {device_size} bytes; refusing",
                    disk.size_bytes
                ));
            }
            Ok(TargetKind::BlockDevice {
                size_bytes: device_size,
            })
        }
        Ok(meta) if meta.is_file() => Ok(TargetKind::ImageFile),
        Ok(_) => Err(format!(
            "refusing to overwrite {}: not a regular file or whole block device",
            plan.target.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TargetKind::ImageFile),
        Err(e) => Err(format!("stat target {}: {e}", plan.target.display())),
    }
}

/// Ask the kernel to reread the partition table and wait
/// briefly for the new partition nodes. Best effort with a
/// plain report: firmware and the next boot see the table
/// regardless, but a live system that cannot see the new
/// partitions should say so.
fn reread_partitions(target: &Path) -> String {
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Closing and reopening the whole disk triggers a rescan
    // when no partition is in use; the sysfs check below is
    // the measured result either way.
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(target) {
        let _ = file.sync_all();
        drop(file);
    }
    for _ in 0..25 {
        let parts = std::fs::read_dir(Path::new("/sys/block").join(&name))
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| {
                        let part = entry.file_name().to_string_lossy().into_owned();
                        part != name && whole_disk_name(&part) == name
                    })
                    .count()
            })
            .unwrap_or(0);
        if parts >= 4 {
            return format!("kernel sees {parts} new partitions on /dev/{name}");
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    format!("kernel has not rescanned /dev/{name} yet (new partitions appear on reboot)")
}

// ---- The install itself -----------------------------------------

/// Total bytes of regular files under `dir` (symlinks counted
/// at their link length, never followed). Staging trees only.
fn tree_bytes(dir: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    for entry in std::fs::read_dir(dir)
        .map_err(|e| format!("read staged dir {} for size check: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("read staged entry in {}: {e}", dir.display()))?;
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| format!("stat staged entry {}: {e}", entry.path().display()))?;
        if meta.file_type().is_dir() {
            total = total.saturating_add(tree_bytes(&entry.path())?);
        } else {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

/// Refuse, before the target is touched, a payload that cannot
/// fit its partition. Without this the fit is only discovered
/// mid-wipe: ESP writes fail after the GPT and format, and
/// `mke2fs -d` fails after root-a's predecessors are already
/// on the disk -- an install that could never succeed has
/// still erased the operator's disk. `margin` covers
/// filesystem metadata, directory entries and cluster slack.
fn check_payload_fits(
    what: &str,
    payload_bytes: u64,
    partition_bytes: u64,
    margin_bytes: u64,
) -> Result<(), String> {
    let need = payload_bytes.saturating_add(margin_bytes);
    if need > partition_bytes {
        return Err(format!(
            "{what} payload is {payload_bytes} bytes (+{margin_bytes} filesystem              margin) but its partition is {partition_bytes} bytes; refusing              before touching the target (enlarge the partition or shrink the payload)"
        ));
    }
    Ok(())
}

/// Progress stages, in order, as plain lines for the hub
/// progress screen / CLI log. Percent is stage-weighted, not
/// byte-measured; the wording says what is happening now.
pub fn run_install(
    plan: &InstallPlan,
    progress: &mut dyn FnMut(&str),
) -> Result<InstallReport, String> {
    let target_kind = validate_target(plan)?;
    let block_device = matches!(target_kind, TargetKind::BlockDevice { .. });
    let total_bytes = match target_kind {
        TargetKind::BlockDevice { size_bytes } => size_bytes,
        TargetKind::ImageFile => plan
            .size_mib
            .checked_mul(1024 * 1024)
            .ok_or("--size-mib too large")?,
    };

    // Validate everything before touching the target, so a bad
    // key or missing payload cannot leave a half-installed disk.
    if !crate::seed::valid_hostname(&plan.hostname) {
        return Err(format!("invalid hostname {:?}", plan.hostname));
    }
    if !crate::firstboot::valid_admin_user(&plan.admin_user) {
        return Err(format!("invalid admin user {:?}", plan.admin_user));
    }
    for (label, path) in [("bootloader", &plan.bootloader), ("kernel", &plan.kernel)] {
        if !path.is_file() {
            return Err(format!("{label} {} is not a file", path.display()));
        }
    }
    if let Some(initrd) = &plan.initrd_a {
        if !initrd.is_file() {
            return Err(format!("initrd-a {} is not a file", initrd.display()));
        }
    }
    let secure_boot = match (&plan.shim, &plan.mokmanager, &plan.sb_cert) {
        (None, None, None) => false,
        (Some(_), Some(_), Some(_)) => true,
        _ => {
            return Err("--shim, --mokmanager and --sb-cert must be given together \
                 (Secure Boot ESP layout) or not at all"
                .to_string())
        }
    };
    for (label, path) in [
        ("shim", &plan.shim),
        ("mokmanager", &plan.mokmanager),
        ("sb-cert", &plan.sb_cert),
    ] {
        if let Some(path) = path {
            if !path.is_file() {
                return Err(format!("{label} {} is not a file", path.display()));
            }
        }
    }
    let bootloader_bytes = read_efi_image("bootloader", &plan.bootloader)?;
    let shim_bytes = match &plan.shim {
        Some(path) => Some(read_efi_image("shim", path)?),
        None => None,
    };
    let mokmanager_bytes = match &plan.mokmanager {
        Some(path) => Some(read_efi_image("mokmanager", path)?),
        None => None,
    };
    let sb_cert_bytes = match &plan.sb_cert {
        Some(path) => {
            let bytes =
                std::fs::read(path).map_err(|e| format!("read sb-cert {}: {e}", path.display()))?;
            if bytes.is_empty() || bytes[0] != 0x30 {
                return Err(format!(
                    "sb-cert {} is not a DER certificate (no ASN.1 SEQUENCE); refusing install",
                    path.display()
                ));
            }
            Some(bytes)
        }
        None => None,
    };
    if !plan.rootfs_a.is_dir() {
        return Err(format!(
            "rootfs-a {} is not a directory",
            plan.rootfs_a.display()
        ));
    }
    if let Some(text) = &plan.ssh_keys_text {
        crate::firstboot::validate_authorized_keys(text).map_err(|e| format!("ssh key: {e}"))?;
    }
    if let Some(shadow) = &plan.console_shadow_text {
        crate::firstboot::validate_console_shadow(shadow, &plan.admin_user)
            .map_err(|e| format!("console shadow: {e}"))?;
    }
    if plan.ssh_keys_text.is_none() && plan.console_shadow_text.is_none() {
        progress(
            "WARNING: no SSH key and no console password; first boot needs a \
             seed volume or the console wizard, otherwise it stays fail-closed",
        );
    }

    let seed = guid_seed(plan.deterministic_guids)?;
    let layout = GptLayout::pure_layout(total_bytes, plan.esp_mib, plan.root_mib, &seed)
        .map_err(|e| format!("disk layout (size/esp/root): {e}"))?;
    for part in &layout.partitions {
        progress(&format!(
            "partition {}: {} MiB at LBA {}",
            part.name,
            part.size_bytes(SECTOR) / (1024 * 1024),
            part.first_lba
        ));
    }

    progress("[ 5%] Staging the installed root filesystem...");
    let staging_guard = StagingDir::create()?;
    let staging = staging_guard.path();
    let staged_root = staging.join("root-a");
    stage_rootfs(&plan.rootfs_a, &staged_root, plan.rootfs_is_live_root)?;
    refuse_baked_secrets(&staged_root)?;
    let staged_etc = staged_root.join("etc/oxidation");
    std::fs::create_dir_all(&staged_etc)
        .map_err(|e| format!("create staged dir {}: {e}", staged_etc.display()))?;
    let staged_hostname = staged_root.join("etc/hostname");
    std::fs::write(&staged_hostname, format!("{}\n", plan.hostname))
        .map_err(|e| format!("write staged hostname {}: {e}", staged_hostname.display()))?;
    let staged_install_conf = staged_etc.join("install.conf");
    std::fs::write(
        &staged_install_conf,
        format!(
            "admin_user={}\nhostname={}\nlayout=esp+root-a+root-b+var\n",
            plan.admin_user, plan.hostname
        ),
    )
    .map_err(|e| {
        format!(
            "write staged install.conf {}: {e}",
            staged_install_conf.display()
        )
    })?;
    if let Some(pubkey) = &plan.update_pubkey {
        let staged_pub = staged_etc.join("update.pub");
        std::fs::write(&staged_pub, format!("{}\n", pubkey.trim()))
            .map_err(|e| format!("write staged update.pub {}: {e}", staged_pub.display()))?;
    }
    // Persistent identity into var. No host key here; first
    // boot generates it on this partition.
    let staged_var = staging.join("var");
    let admin_key_count = stage_var_identity(
        &staged_var,
        &plan.admin_user,
        &plan.hostname,
        plan.ssh_keys_text.as_deref(),
        plan.console_shadow_text.as_deref(),
    )
    .map_err(|e| format!("stage admin identity for var partition: {e}"))?;
    if let Some(static_ipv4) = &plan.static_ipv4 {
        let network_conf = staged_var.join("lib/oxidation/network.conf");
        std::fs::write(&network_conf, static_ipv4.to_network_conf())
            .map_err(|e| format!("write staged network.conf {}: {e}", network_conf.display()))?;
    }

    // Slot initrd: supplied file, or generated from the staged
    // root (live path). Generated before the target is touched
    // so a pack failure leaves the disk alone.
    let generated_initrd;
    let initrd_path: &Path = match &plan.initrd_a {
        Some(path) => path,
        None => {
            progress("[15%] Packing the slot initramfs from the staged root...");
            generated_initrd = staging.join("initrd.img");
            let size = write_initrd_cpio(&staged_root, &generated_initrd)?;
            progress(&format!(
                "slot initramfs: {size} bytes (uncompressed newc cpio)"
            ));
            &generated_initrd
        }
    };

    // Preflight: every payload must fit its partition before
    // the first byte lands on the target (see check_payload_fits).
    let file_len = |label: &str, path: &Path| -> Result<u64, String> {
        std::fs::metadata(path)
            .map(|meta| meta.len())
            .map_err(|e| format!("stat {label} {}: {e}", path.display()))
    };
    let mut esp_payload = bootloader_bytes.len() as u64
        + SlotState::default().render().len() as u64
        + file_len("kernel", &plan.kernel)?
        + file_len("initrd", initrd_path)?;
    for bytes in [&shim_bytes, &mokmanager_bytes, &sb_cert_bytes]
        .into_iter()
        .flatten()
    {
        esp_payload += bytes.len() as u64;
    }
    check_payload_fits(
        "ESP",
        esp_payload,
        layout.partitions[0].size_bytes(SECTOR),
        esp_payload / 16 + 2 * 1024 * 1024,
    )?;
    let root_payload = tree_bytes(&staged_root)?;
    check_payload_fits(
        "root-a",
        root_payload,
        layout.partitions[1].size_bytes(SECTOR),
        root_payload / 16 + 8 * 1024 * 1024,
    )?;
    let var_payload = tree_bytes(&staged_var)?;
    check_payload_fits(
        "var",
        var_payload,
        layout.partitions[3].size_bytes(SECTOR),
        var_payload / 16 + 8 * 1024 * 1024,
    )?;

    progress("[25%] Writing the partition table (GPT, pure Rust)...");
    if !block_device {
        let file = std::fs::File::create(&plan.target)
            .map_err(|e| format!("create disk image {}: {e}", plan.target.display()))?;
        file.set_len(total_bytes).map_err(|e| {
            format!(
                "size disk image {} to {total_bytes} bytes (check free space): {e}",
                plan.target.display()
            )
        })?;
    }
    {
        let mut disk = std::fs::OpenOptions::new()
            .write(true)
            .open(&plan.target)
            .map_err(|e| format!("open target {} for writing: {e}", plan.target.display()))?;
        disk.write_all(&layout.head_bytes(seed))
            .map_err(|e| format!("write GPT head to {}: {e}", plan.target.display()))?;
        let (tail_offset, tail) = layout.tail_bytes(seed);
        disk.seek(SeekFrom::Start(tail_offset))
            .map_err(|e| format!("seek to backup GPT in {}: {e}", plan.target.display()))?;
        disk.write_all(&tail)
            .map_err(|e| format!("write backup GPT to {}: {e}", plan.target.display()))?;
        disk.sync_all()
            .map_err(|e| format!("sync target {}: {e}", plan.target.display()))?;
    }

    progress("[35%] Formatting the ESP (FAT32, pure Rust) and installing the bootloader...");
    let esp = &layout.partitions[0];
    format_esp(
        open_esp_region(
            &plan.target,
            esp.offset_bytes(SECTOR),
            esp.size_bytes(SECTOR),
        )
        .map_err(|e| format!("open ESP region in {}: {e}", plan.target.display()))?,
    )
    .map_err(|e| format!("format ESP (FAT32) in {}: {e}", plan.target.display()))?;
    let esp_write = |path: &str, bytes: &[u8]| -> Result<(), String> {
        write_esp_file(
            open_esp_region(
                &plan.target,
                esp.offset_bytes(SECTOR),
                esp.size_bytes(SECTOR),
            )
            .map_err(|e| format!("open ESP region in {}: {e}", plan.target.display()))?,
            path,
            bytes,
        )
        .map_err(|e| format!("write {path} to ESP in {}: {e}", plan.target.display()))
    };
    let esp_write_file = |path: &str, source: &Path| -> Result<(), String> {
        let mut file = std::fs::File::open(source)
            .map_err(|e| format!("open {path} source {}: {e}", source.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("stat {path} source {}: {e}", source.display()))?
            .len();
        write_esp_file_from(
            open_esp_region(
                &plan.target,
                esp.offset_bytes(SECTOR),
                esp.size_bytes(SECTOR),
            )
            .map_err(|e| format!("open ESP region in {}: {e}", plan.target.display()))?,
            path,
            &mut file,
            len,
        )
        .map_err(|e| format!("write {path} to ESP in {}: {e}", plan.target.display()))
    };
    if secure_boot {
        esp_write(
            "EFI/BOOT/BOOTX64.EFI",
            shim_bytes.as_ref().expect("checked above"),
        )?;
        esp_write(
            "EFI/BOOT/mmx64.efi",
            mokmanager_bytes.as_ref().expect("checked above"),
        )?;
        esp_write("EFI/BOOT/grubx64.efi", &bootloader_bytes)?;
        esp_write(
            "EFI/oxidation/oxidation-sb.der",
            sb_cert_bytes.as_ref().expect("checked above"),
        )?;
        progress(
            "ESP Secure Boot layout: shim BOOTX64.EFI + mmx64.efi + grubx64.efi \
             (bootloader, signature not verified by installer)",
        );
    } else {
        esp_write("EFI/BOOT/BOOTX64.EFI", &bootloader_bytes)?;
    }
    esp_write_file("EFI/oxidation/slot-a/vmlinuz", &plan.kernel)?;
    esp_write_file("EFI/oxidation/slot-a/initrd.img", initrd_path)?;
    esp_write(
        "EFI/oxidation/slot.conf",
        SlotState::default().render().as_bytes(),
    )?;

    // Root A populated, root B empty awaiting first update,
    // var with identity. C exception: mke2fs (live/build only).
    let sparse_ok = !block_device;
    progress("[55%] Writing root-a (ext4; C exception: mke2fs -d, live installer only)...");
    let root_a_img = staging.join("root-a.img");
    make_ext4(
        &root_a_img,
        layout.partitions[1].size_bytes(SECTOR),
        "root-a",
        Some(&staged_root),
    )?;
    write_region(
        &plan.target,
        layout.partitions[1].offset_bytes(SECTOR),
        &root_a_img,
        sparse_ok,
    )?;
    progress("[75%] Writing root-b (empty ext4 for A/B updates)...");
    let root_b_img = staging.join("root-b.img");
    make_ext4(
        &root_b_img,
        layout.partitions[2].size_bytes(SECTOR),
        "root-b",
        None,
    )?;
    write_region(
        &plan.target,
        layout.partitions[2].offset_bytes(SECTOR),
        &root_b_img,
        sparse_ok,
    )?;
    progress("[90%] Writing var (persistent identity; host key is generated at first boot)...");
    let var_img = staging.join("var.img");
    make_ext4(
        &var_img,
        layout.partitions[3].size_bytes(SECTOR),
        "oxidation-var",
        Some(&staged_var),
    )?;
    write_region(
        &plan.target,
        layout.partitions[3].offset_bytes(SECTOR),
        &var_img,
        sparse_ok,
    )?;

    if block_device {
        progress("[97%] Syncing and asking the kernel to reread partitions...");
        progress(&reread_partitions(&plan.target));
    }
    if let Err(e) = staging_guard.cleanup() {
        progress(&format!("WARNING: install succeeded but {e}"));
    }
    progress("[100%] Install complete.");
    Ok(InstallReport {
        target: plan.target.clone(),
        hostname: plan.hostname.clone(),
        admin_user: plan.admin_user.clone(),
        admin_keys: admin_key_count,
        console_password: plan.console_shadow_text.is_some(),
        secure_boot,
        block_device,
        disk_mib: total_bytes / (1024 * 1024),
        esp_mib: layout.partitions[0].size_bytes(SECTOR) / (1024 * 1024),
        root_mib: layout.partitions[1].size_bytes(SECTOR) / (1024 * 1024),
        var_mib: layout.partitions[3].size_bytes(SECTOR) / (1024 * 1024),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn root_resolves_mke2fs_from_trusted_dirs_only() {
        assert_eq!(
            mke2fs_program(true, |candidate| {
                candidate == Path::new("/usr/sbin/mke2fs")
            })
            .unwrap(),
            PathBuf::from("/usr/sbin/mke2fs")
        );
        assert!(mke2fs_program(true, |_| false).is_err());
        assert_eq!(
            mke2fs_program(false, |_| false).unwrap(),
            PathBuf::from("mke2fs")
        );
    }

    #[test]
    fn root_child_path_is_pinned_to_trusted_dirs() {
        assert_eq!(TRUSTED_PATH, TRUSTED_DIRS.join(":"));
        let mut root_cmd = Command::new("/usr/bin/bootc");
        pin_child_path(&mut root_cmd, true);
        assert!(root_cmd.get_envs().any(|(key, value)| {
            key == "PATH" && value.is_some_and(|value| value == TRUSTED_PATH)
        }));
        let mut user_cmd = Command::new("bootc");
        pin_child_path(&mut user_cmd, false);
        assert_eq!(user_cmd.get_envs().count(), 0, "non-root inherits PATH");
    }

    #[test]
    fn whole_disk_names_map_partitions() {
        assert_eq!(whole_disk_name("vda1"), "vda");
        assert_eq!(whole_disk_name("vda"), "vda");
        assert_eq!(whole_disk_name("sda12"), "sda");
        assert_eq!(whole_disk_name("nvme0n1p2"), "nvme0n1");
        assert_eq!(whole_disk_name("nvme0n1"), "nvme0n1");
        assert_eq!(whole_disk_name("mmcblk0p1"), "mmcblk0");
        assert_eq!(whole_disk_name("mmcblk0"), "mmcblk0");
    }

    #[test]
    fn mounted_and_swap_disks_are_excluded() {
        let mounts =
            "/dev/vda2 / ext4 ro 0 0\n/dev/sdb1 /media vfat rw 0 0\nproc /proc proc rw 0 0\n";
        let swaps = "Filename Type Size Used Priority\n/dev/nvme0n1p3 partition 1024 0 -2\n";
        let disks = mounted_disks(mounts, swaps);
        assert!(disks.contains("vda"));
        assert!(disks.contains("sdb"));
        assert!(disks.contains("nvme0n1"));
        assert_eq!(disks.len(), 3);
    }

    fn fixture_sys_block(label: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "oxpure-install-disks-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        // vda: 8 GiB blank target. vdb: mounted. vdc: too
        // small. loop0: not offerable. sr0: cdrom.
        for (name, mib, removable, ro) in [
            ("vda", 8192u64, "0", "0"),
            ("vdb", 8192, "0", "0"),
            ("vdc", 512, "1", "0"),
            ("loop0", 8192, "0", "0"),
            ("sr0", 8192, "1", "1"),
        ] {
            let dir = base.join(name);
            std::fs::create_dir_all(dir.join("device")).unwrap();
            std::fs::write(dir.join("size"), format!("{}\n", mib * 2048)).unwrap();
            std::fs::write(dir.join("removable"), format!("{removable}\n")).unwrap();
            std::fs::write(dir.join("ro"), format!("{ro}\n")).unwrap();
            std::fs::write(dir.join("device/model"), "QEMU HARDDISK\n").unwrap();
            std::fs::write(dir.join("device/serial"), "QM00001\n").unwrap();
        }
        base
    }

    #[test]
    fn enumeration_excludes_mounted_small_and_non_disks() {
        let sys = fixture_sys_block("enum");
        let dev = sys.join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        let disks = enumerate_disks_from(
            &sys,
            &dev,
            "/dev/vdb1 / ext4 ro 0 0\n",
            "Filename Type Size Used Priority\n",
        );
        let names: Vec<&str> = disks.iter().map(|disk| disk.name.as_str()).collect();
        assert_eq!(names, ["vda", "vdb", "vdc"]);
        assert!(disks[0].excluded.is_none(), "{:?}", disks[0]);
        assert_eq!(disks[0].size_mib(), 8192);
        assert!(disks[0].describe().contains("QEMU HARDDISK"));
        assert!(disks[1]
            .excluded
            .as_deref()
            .is_some_and(|why| why.contains("mounted")));
        assert!(disks[2]
            .excluded
            .as_deref()
            .is_some_and(|why| why.contains("too small")));
        let _ = std::fs::remove_dir_all(&sys);
    }

    #[test]
    fn enumeration_excludes_dm_holders_and_ventoy_efi() {
        // Regression (run-0455 audit): a LUKS/LVM system disk
        // mounts as /dev/mapper/*, so the mounts check never
        // names it, and a Ventoy stick's only boot-sector label
        // is VTOYEFI on its FAT16 EFI partition. Both were
        // offered as install targets.
        let sys = fixture_sys_block("holders");
        let dev = sys.join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        // vda gains a dm holder on partition vda2; vdb is a
        // Ventoy stick (VTOYEFI label on vdb2).
        std::fs::create_dir_all(sys.join("vda/vda2/holders")).unwrap();
        std::fs::write(sys.join("vda/vda2/holders/dm-0"), "").unwrap();
        std::fs::create_dir_all(sys.join("vdb/vdb2")).unwrap();
        let mut part = vec![0u8; 4096];
        part[43..54].copy_from_slice(b"VTOYEFI    ");
        std::fs::write(dev.join("vdb2"), &part).unwrap();
        let disks = enumerate_disks_from(
            &sys,
            &dev,
            "/dev/mapper/vg-root / ext4 rw 0 0\n",
            "Filename Type Size Used Priority\n/dev/mapper/vg-swap partition 1024 0 -2\n",
        );
        let by_name = |name: &str| disks.iter().find(|disk| disk.name == name).unwrap();
        assert!(
            by_name("vda")
                .excluded
                .as_deref()
                .is_some_and(|why| why.contains("device-mapper")),
            "{:?}",
            by_name("vda")
        );
        assert!(
            by_name("vdb")
                .excluded
                .as_deref()
                .is_some_and(|why| why.contains("VTOYEFI")),
            "{:?}",
            by_name("vdb")
        );
        let _ = std::fs::remove_dir_all(&sys);
    }

    #[test]
    fn payload_fit_preflight_refuses_oversize() {
        assert!(check_payload_fits("ESP", 100, 1000, 100).is_ok());
        assert!(check_payload_fits("ESP", 950, 1000, 100).is_err());
        assert!(check_payload_fits("root-a", u64::MAX, 1000, u64::MAX).is_err());
        let base =
            std::env::temp_dir().join(format!("oxpure-install-treebytes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("a"), [0u8; 100]).unwrap();
        std::fs::write(base.join("sub/b"), [0u8; 23]).unwrap();
        std::os::unix::fs::symlink("a", base.join("link")).unwrap();
        // 100 + 23 + link length 1; the link target is not followed.
        assert_eq!(tree_bytes(&base).unwrap(), 124);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hub_root_size_scales_and_clamps() {
        assert_eq!(hub_root_mib(4096), 1024);
        assert_eq!(hub_root_mib(16384), 1024);
        assert_eq!(hub_root_mib(32768), 2048);
        assert_eq!(hub_root_mib(262144), 4096);
    }

    #[test]
    fn staging_strips_payload_and_live_state() {
        let base =
            std::env::temp_dir().join(format!("oxpure-install-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("live");
        for dir in [
            "bin",
            "usr/lib/oxidation/installer",
            "etc/oxidation",
            "var/lib/oxidation/ssh",
            "proc",
            "tmp",
        ] {
            std::fs::create_dir_all(src.join(dir)).unwrap();
        }
        std::fs::write(src.join("bin/oxidation-init"), b"init").unwrap();
        std::fs::write(src.join("bin/oxidation-pure-install"), b"installer").unwrap();
        std::fs::write(src.join("bin/mke2fs"), b"mke2fs").unwrap();
        std::fs::write(src.join("usr/lib/oxidation/installer/vmlinuz"), b"kernel").unwrap();
        std::fs::write(src.join("etc/oxidation/console-shadow.seed"), b"seed").unwrap();
        std::fs::write(src.join("var/lib/oxidation/ssh/host_key"), b"live-key").unwrap();
        std::fs::write(src.join("proc/cmdline"), b"live").unwrap();
        std::fs::write(src.join("tmp/junk"), b"junk").unwrap();
        std::os::unix::fs::symlink("oxidation-init", src.join("bin/oxsh")).unwrap();

        let dst = base.join("staged");
        stage_rootfs(&src, &dst, true).unwrap();
        assert!(dst.join("bin/oxidation-init").is_file());
        assert!(dst.join("bin/oxsh").is_symlink());
        assert!(!dst.join("bin/oxidation-pure-install").exists());
        assert!(!dst.join("bin/mke2fs").exists());
        assert!(!dst.join("usr/lib/oxidation/installer").exists());
        assert!(!dst.join("etc/oxidation/console-shadow.seed").exists());
        assert!(!dst.join("var/lib/oxidation/ssh/host_key").exists());
        assert!(!dst.join("proc/cmdline").exists());
        assert!(!dst.join("tmp/junk").exists());
        assert!(dst.join("var/tmp").is_dir());
        assert!(dst.join("var/lib/oxidation/containers").is_dir());
        refuse_baked_secrets(&dst).unwrap();
        // A baked key outside the live exclusions still refuses.
        std::fs::write(dst.join("etc/ssh_host_ed25519_key"), b"key").unwrap();
        assert!(refuse_baked_secrets(&dst).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn generated_initrd_is_newc_with_symlinks_and_modes() {
        let base = std::env::temp_dir().join(format!("oxpure-install-cpio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("init"), b"ELF-init").unwrap();
        std::fs::set_permissions(
            root.join("init"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("../init", root.join("bin/oxsh")).unwrap();
        let out = base.join("initrd.img");
        let size = write_initrd_cpio(&root, &out).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(&bytes[..6], b"070701");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("init"));
        assert!(text.contains("bin/oxsh"));
        assert!(text.contains("../init"));
        assert!(text.contains("TRAILER!!!"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn staging_dir_is_private_unique_and_removed_on_drop() {
        let parent = std::env::temp_dir();
        let first = StagingDir::create_in(&parent).unwrap();
        let second = StagingDir::create_in(&parent).unwrap();
        assert_ne!(first.path(), second.path());
        let mode = std::fs::metadata(first.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let first_path = first.path().to_path_buf();
        drop(first);
        assert!(!first_path.exists());
        second.cleanup().unwrap();
    }

    #[test]
    fn staging_cleanup_never_follows_symlinks() {
        let sandbox = StagingDir::create_in(&std::env::temp_dir()).unwrap();
        let victim = sandbox.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), b"keep").unwrap();
        let link = sandbox.path().join("swapped");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        remove_staging_dir(&link).unwrap();
        assert_eq!(std::fs::read(victim.join("keep.txt")).unwrap(), b"keep");
    }
}
