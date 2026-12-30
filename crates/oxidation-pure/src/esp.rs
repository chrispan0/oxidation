//! ESP access inside a disk image, pure Rust.
//!
//! The ESP is a FAT filesystem (UEFI spec). Formatting and populating it
//! used to need `mkfs.vfat` + `mtools` (C). The `fatfs` crate does both
//! in Rust, so the installer and updater can work on the ESP partition
//! region of a disk image rootlessly, and on a real ESP block device
//! with the same code. This removes the mkfs.vfat/mtools C gap; the
//! remaining formatter gap is ext4 root partitions (`mke2fs -d`).
//!
//! [`RegionFile`] itself is dependency-free and always compiled (the
//! fuzz crate drives it over an in-memory cursor); only the fatfs
//! wrappers below need the default `esp` feature. Those wrappers are
//! the one place Pure hands an existing (possibly hostile) FAT image
//! to a third-party parser: `oxidation-abupdate` reads/writes
//! `slot.conf` on an ESP it did not just format. So before fatfs sees
//! the image, [`validate_fat_boot_sector`] refuses geometries fatfs
//! itself only warns about or never checks against the region
//! (claimed volume larger than the partition, FAT too small for the
//! cluster count, active FAT / root cluster out of range), the
//! FAT32 chain entries and directory entries are scanned for
//! cluster numbers outside the volume (fatfs computes
//! `cluster * 4` in `u32` when following a chain, so a directory
//! entry whose first cluster is at least 0x4000_0000 overflows --
//! a panic with overflow checks on, a wrapped seek into the wrong
//! FAT entry with them off), reads are capped at the region
//! length, any residual fatfs panic on a hostile image is caught
//! and returned as `InvalidData` where the build unwinds, and the
//! `pure_esp_fat` fuzz target drives these exact entry points
//! over mutated images.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// A bounded region of a file (one partition inside a disk image),
/// presented as its own Read+Write+Seek device for fatfs. Generic
/// over the backing store so tests and the fuzz target can drive
/// the bounds logic over an in-memory cursor; production uses
/// `RegionFile<File>` (the default type parameter).
///
/// Invariant: reads and writes never touch bytes outside
/// `[start, start + len)` of the backing store, whatever seek
/// positions the caller (fatfs parsing a possibly hostile image)
/// asks for. Seeking past the end is allowed (POSIX-style); reads
/// there return 0 and writes fail with `StorageFull`.
pub struct RegionFile<S = File> {
    file: S,
    start: u64,
    len: u64,
    pos: u64,
}

impl<S> RegionFile<S> {
    pub fn new(file: S, start: u64, len: u64) -> RegionFile<S> {
        RegionFile {
            file,
            start,
            len,
            pos: 0,
        }
    }

    /// Length of the bounded region in bytes.
    pub fn region_len(&self) -> u64 {
        self.len
    }

    /// Recover the backing store (tests/fuzz model checks).
    pub fn into_inner(self) -> S {
        self.file
    }

    /// Absolute backing-store offset of the current position, or an
    /// error if `start + pos` overflows (a region starting near
    /// `u64::MAX` must fail, not wrap into the start of the disk).
    fn absolute_pos(&self) -> io::Result<u64> {
        self.start.checked_add(self.pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "ESP region offset overflow")
        })
    }
}

impl RegionFile<File> {
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

impl<S: Read + Seek> Read for RegionFile<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.file.seek(SeekFrom::Start(self.absolute_pos()?))?;
        let read = self.file.read(&mut buf[..want])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl<S: Write + Seek> Write for RegionFile<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "ESP region full",
            ));
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.file.seek(SeekFrom::Start(self.absolute_pos()?))?;
        let written = self.file.write(&buf[..want])?;
        self.pos += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl<S> Seek for RegionFile<S> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.len as i128 + i128::from(n),
            SeekFrom::Current(n) => self.pos as i128 + i128::from(n),
        };
        // Reject, never truncate: a seek past u64::MAX used to wrap
        // to a small offset inside the region.
        let next = u64::try_from(next)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek out of range"))?;
        self.pos = next;
        Ok(self.pos)
    }
}

/// Refuse a FAT boot sector whose geometry is not safe to hand to
/// fatfs inside a region of `region_len` bytes.
///
/// fatfs 0.3 validates the BPB, but three gaps matter on a hostile
/// ESP: it never compares the claimed volume size with the actual
/// partition (a small region can claim a multi-TiB volume, and every
/// later seek/cluster computation trusts that claim), a FAT too
/// small for the cluster count is only a log warning (cluster-chain
/// walks then read past the FAT into neighbouring structures), and
/// the FAT32 root-directory cluster and the active-FAT index from
/// the extended flags are never range-checked. This pre-validation
/// is dependency-free (always compiled, fuzzed directly) and accepts
/// conforming FAT12/16/32 geometries, including the ones
/// `format_esp`, mkfs.vfat and Windows produce; anything else is
/// `InvalidData` before fatfs parses a single directory entry.
pub fn validate_fat_boot_sector(boot: &[u8], region_len: u64) -> io::Result<()> {
    parse_fat_geometry(boot, region_len).map(|_| ())
}

/// The BPB geometry [`validate_fat_boot_sector`] proved, for the
/// chain-entry scan in `prevalidate_region`.
struct FatGeometry {
    is_fat32: bool,
    bytes_per_sector: u64,
    reserved_sectors: u64,
    sectors_per_fat: u64,
    total_clusters: u64,
    active_fat: u64,
    sectors_per_cluster: u64,
    first_data_sector: u64,
    root_cluster: u64,
}

fn parse_fat_geometry(boot: &[u8], region_len: u64) -> io::Result<FatGeometry> {
    fn refuse(why: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ESP FAT boot sector refused: {why}"),
        )
    }
    if boot.len() < 512 {
        return Err(refuse("shorter than one sector"));
    }
    // BS_jmpBoot: short jump + NOP, or near jump (MS FAT spec).
    if !(boot[0] == 0xEB && boot[2] == 0x90) && boot[0] != 0xE9 {
        return Err(refuse("missing boot jump"));
    }
    if boot[510] != 0x55 || boot[511] != 0xAA {
        return Err(refuse("missing 0x55AA signature"));
    }
    let u16_at = |at: usize| u16::from_le_bytes([boot[at], boot[at + 1]]);
    let u32_at =
        |at: usize| u32::from_le_bytes([boot[at], boot[at + 1], boot[at + 2], boot[at + 3]]);
    let bytes_per_sector = u64::from(u16_at(11));
    if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
        return Err(refuse("bytes_per_sector not a power of two in 512..=4096"));
    }
    let sectors_per_cluster = u64::from(boot[13]);
    if !sectors_per_cluster.is_power_of_two() || sectors_per_cluster > 128 {
        return Err(refuse("sectors_per_cluster not a power of two in 1..=128"));
    }
    if bytes_per_sector * sectors_per_cluster > 64 * 1024 {
        return Err(refuse("cluster larger than 64 KiB"));
    }
    let reserved_sectors = u64::from(u16_at(14));
    if reserved_sectors == 0 {
        return Err(refuse("reserved_sectors is zero"));
    }
    let fats = u64::from(boot[16]);
    if !(1..=2).contains(&fats) {
        return Err(refuse("FAT count not 1 or 2"));
    }
    let root_entries = u64::from(u16_at(17));
    let total_sectors_16 = u64::from(u16_at(19));
    let media = boot[21];
    if media != 0xF0 && media < 0xF8 {
        return Err(refuse("media byte not 0xF0 or >= 0xF8"));
    }
    let sectors_per_fat_16 = u64::from(u16_at(22));
    let total_sectors_32 = u64::from(u32_at(32));
    // fatfs (and the MS spec) discriminate FAT32 by a zero
    // sectors_per_fat_16; mirror that exactly so the geometry we
    // check is the geometry fatfs will parse.
    let is_fat32 = sectors_per_fat_16 == 0;
    let mut active_fat = 0u64;
    let (sectors_per_fat, total_sectors) = if is_fat32 {
        if root_entries != 0 || total_sectors_16 != 0 || total_sectors_32 == 0 {
            return Err(refuse(
                "FAT32 root_entries/total_sectors_16/total_sectors_32",
            ));
        }
        let sectors_per_fat_32 = u64::from(u32_at(36));
        if sectors_per_fat_32 == 0 {
            return Err(refuse("sectors_per_fat_32 is zero"));
        }
        if u16_at(42) != 0 {
            return Err(refuse("unknown FAT32 fs_version"));
        }
        // fatfs seeks to the FSInfo sector unconditionally; 0 would
        // make it parse the boot sector as FSInfo.
        let fs_info_sector = u64::from(u16_at(48));
        if fs_info_sector == 0 || fs_info_sector >= reserved_sectors {
            return Err(refuse("FSInfo sector outside reserved region"));
        }
        let backup_boot_sector = u64::from(u16_at(50));
        if backup_boot_sector >= reserved_sectors {
            return Err(refuse("backup boot sector outside reserved region"));
        }
        // With mirroring disabled the extended flags name the one
        // active FAT; fatfs trusts the index as a sector offset.
        let extended_flags = u16_at(40);
        if extended_flags & 0x0080 != 0 {
            active_fat = u64::from(extended_flags & 0x000F);
            if active_fat >= fats {
                return Err(refuse("active FAT index out of range"));
            }
        }
        (sectors_per_fat_32, total_sectors_32)
    } else {
        if root_entries == 0 || (root_entries * 32) % bytes_per_sector != 0 {
            return Err(refuse("FAT12/16 root directory does not fill sectors"));
        }
        if (total_sectors_16 == 0) == (total_sectors_32 == 0) {
            return Err(refuse("exactly one total_sectors field must be non-zero"));
        }
        (
            sectors_per_fat_16,
            if total_sectors_16 != 0 {
                total_sectors_16
            } else {
                total_sectors_32
            },
        )
    };
    let root_dir_sectors = (root_entries * 32) / bytes_per_sector;
    let first_data_sector = reserved_sectors
        .checked_add(fats * sectors_per_fat)
        .and_then(|n| n.checked_add(root_dir_sectors))
        .ok_or_else(|| refuse("geometry overflow"))?;
    if total_sectors <= first_data_sector {
        return Err(refuse("no data region"));
    }
    // The check fatfs cannot make: the claimed volume must fit the
    // partition region it was handed, not just its own arithmetic.
    let claimed_bytes = total_sectors
        .checked_mul(bytes_per_sector)
        .ok_or_else(|| refuse("geometry overflow"))?;
    if claimed_bytes > region_len {
        return Err(refuse("claimed volume larger than ESP region"));
    }
    let total_clusters = (total_sectors - first_data_sector) / sectors_per_cluster;
    if total_clusters == 0 {
        return Err(refuse("no clusters"));
    }
    // Cluster-count FAT-type determination must agree with the
    // sectors_per_fat_16 discriminator, as fatfs requires.
    if is_fat32 != (total_clusters >= 65_525) {
        return Err(refuse("cluster count disagrees with FAT32 discriminator"));
    }
    if total_clusters > 0x0FFF_FFFF {
        return Err(refuse("too many clusters"));
    }
    // Every cluster (plus the two reserved entries) needs a FAT
    // entry inside the FAT itself; fatfs only warns when it does
    // not, then chain walks spill past the FAT.
    let bits_per_entry: u64 = if total_clusters < 4_085 {
        12
    } else if is_fat32 {
        32
    } else {
        16
    };
    let fat_entries = sectors_per_fat * bytes_per_sector * 8 / bits_per_entry;
    if fat_entries < total_clusters + 2 {
        return Err(refuse("FAT too small for cluster count"));
    }
    if is_fat32 {
        let root_cluster = u64::from(u32_at(44));
        if !(2..=total_clusters + 1).contains(&root_cluster) {
            return Err(refuse("root directory cluster out of range"));
        }
    }
    Ok(FatGeometry {
        is_fat32,
        bytes_per_sector,
        reserved_sectors,
        sectors_per_fat,
        total_clusters,
        active_fat,
        sectors_per_cluster,
        first_data_sector,
        root_cluster: if is_fat32 { u64::from(u32_at(44)) } else { 0 },
    })
}

/// Read the boot sector, pre-validate it against the region, scan
/// the FAT32 chain entries fatfs will follow, and rewind so fatfs
/// starts at offset 0 exactly as before.
///
/// The chain scan is the part the BPB check cannot do: a single
/// flipped byte in a FAT entry can point a file's chain outside
/// the volume, and fatfs 0.3 follows it without a bounds check.
/// Every entry for a real cluster must therefore hold free (0),
/// another real cluster (2..=total_clusters + 1), bad
/// (0x0FFF_FFF7) or end-of-chain (0x0FFF_FFF8 and above);
/// anything else refuses the image before fatfs sees it. Only
/// the active FAT is scanned: it is the only copy fatfs reads,
/// and mirror copies are overwritten from it on write, never
/// followed. The directory scan that follows covers
/// the overflow the FAT scan cannot: a directory entry's first
/// cluster is a full `u32` fatfs does not mask, and indexing the
/// FAT with it (`cluster * 4`) overflows for values of
/// 0x4000_0000 and above. FAT12/16 first clusters and chain
/// entries are at most 16 bits and cannot overflow their index,
/// so they rely on the panic backstop in `guard_fatfs` alone.
#[cfg(feature = "esp")]
fn prevalidate_region<S: Read + Seek>(region: &mut RegionFile<S>) -> io::Result<()> {
    region.seek(SeekFrom::Start(0))?;
    let mut boot = [0u8; 512];
    region.read_exact(&mut boot)?;
    let geometry = parse_fat_geometry(&boot, region.region_len())?;
    if geometry.is_fat32 {
        let fat_range = geometry.active_fat..geometry.active_fat + 1;
        // Entries 0 and 1 are the media/EOC markers, not chains.
        let entries = geometry.total_clusters + 2;
        let mut chunk = [0u8; 8192];
        for fat in fat_range {
            let fat_start = (geometry.reserved_sectors + fat * geometry.sectors_per_fat)
                * geometry.bytes_per_sector;
            region.seek(SeekFrom::Start(fat_start))?;
            let mut index = 0u64;
            while index < entries {
                let want = ((entries - index) * 4).min(chunk.len() as u64) as usize;
                region.read_exact(&mut chunk[..want])?;
                for (slot, raw) in chunk[..want].as_chunks::<4>().0.iter().enumerate() {
                    let entry_index = index + slot as u64;
                    if entry_index < 2 {
                        continue;
                    }
                    let value = u64::from(u32::from_le_bytes(*raw)) & 0x0FFF_FFFF;
                    let valid = value == 0
                        || (2..=geometry.total_clusters + 1).contains(&value)
                        || value >= 0x0FFF_FFF7;
                    if !valid {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "ESP FAT chain entry {entry_index} in FAT {fat} points outside the volume (cluster {value:#x})"
                            ),
                        ));
                    }
                }
                index += (want / 4) as u64;
            }
        }
        validate_fat32_directories(region, &geometry)?;
    }
    region.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// Walk every FAT32 directory (root plus subdirectories) and
/// refuse any entry whose first cluster lies outside the volume.
///
/// This mirrors only what fatfs itself will follow: end-of-dir
/// (0x00) stops a directory, deleted (0xE5) and long-name
/// (attribute 0x0F) entries are skipped, `.`/`..` are range
/// checked but not recursed into. Directory chains must not
/// repeat a cluster (a cycle or shared directory cluster is
/// corruption fatfs would walk forever), which also bounds the
/// walk by the cluster count. File chains are not walked: their
/// values were range-checked by the FAT scan, and reading them
/// is capped at the region length.
#[cfg(feature = "esp")]
fn validate_fat32_directories<S: Read + Seek>(
    region: &mut RegionFile<S>,
    geometry: &FatGeometry,
) -> io::Result<()> {
    fn refuse(why: String) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, why)
    }
    let cluster_bytes = geometry.bytes_per_sector * geometry.sectors_per_cluster;
    let fat_start = (geometry.reserved_sectors + geometry.active_fat * geometry.sectors_per_fat)
        * geometry.bytes_per_sector;
    let data_start = geometry.first_data_sector * geometry.bytes_per_sector;
    let max_cluster = geometry.total_clusters + 1;
    let mut visited: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut stack = vec![geometry.root_cluster];
    let mut cluster_buf = vec![0u8; cluster_bytes as usize];
    while let Some(mut cluster) = stack.pop() {
        loop {
            if !(2..=max_cluster).contains(&cluster) {
                return Err(refuse(format!(
                    "ESP directory cluster {cluster:#x} outside the volume"
                )));
            }
            if !visited.insert(cluster) {
                return Err(refuse(format!(
                    "ESP directory chain repeats cluster {cluster}"
                )));
            }
            region.seek(SeekFrom::Start(data_start + (cluster - 2) * cluster_bytes))?;
            region.read_exact(&mut cluster_buf)?;
            let mut end_of_dir = false;
            for entry in cluster_buf.as_chunks::<32>().0 {
                match entry[0] {
                    0x00 => {
                        end_of_dir = true;
                        break;
                    }
                    0xE5 => continue,
                    _ => {}
                }
                let attr = entry[11];
                if attr == 0x0F {
                    continue;
                }
                let first_cluster = u64::from(u32::from_le_bytes([
                    entry[26], entry[27], entry[20], entry[21],
                ]));
                if first_cluster != 0 && !(2..=max_cluster).contains(&first_cluster) {
                    return Err(refuse(format!(
                        "ESP directory entry first cluster {first_cluster:#x} \
                         outside the volume"
                    )));
                }
                let is_dot = entry[0] == b'.'
                    && (entry[1] == b' ' || (entry[1] == b'.' && entry[2] == b' '));
                if attr & 0x10 != 0 && !is_dot && first_cluster != 0 {
                    stack.push(first_cluster);
                }
            }
            if end_of_dir {
                break;
            }
            // Follow the directory chain through the active FAT.
            region.seek(SeekFrom::Start(fat_start + cluster * 4))?;
            let mut raw = [0u8; 4];
            region.read_exact(&mut raw)?;
            let next = u64::from(u32::from_le_bytes(raw)) & 0x0FFF_FFFF;
            if next >= 0x0FFF_FFF7 || next == 0 {
                break;
            }
            cluster = next;
        }
    }
    Ok(())
}

/// Run one fatfs operation on a possibly hostile image, converting
/// a fatfs panic into `InvalidData`. The BPB and chain-entry scans
/// refuse the geometries and chain values known to break fatfs,
/// but a directory entry's first cluster is only reachable by
/// walking directories the way fatfs itself does; a flipped byte
/// there must still be an error, never a process abort in the
/// updater. This is a backstop, not the primary defence: it
/// cannot catch anything in a panic=abort build (the fuzz build
/// is one, which is how the 2026-12-30 `pure_esp_fat` crash --
/// one byte in the BOOT directory cluster giving BOOTX64.EFI a
/// first cluster of 0x4000_0000 or more, overflowing
/// `cluster * 4` when truncate freed its chain -- proved the
/// directory scan above is load-bearing), and with overflow
/// checks off the same input wraps instead of panicking.
#[cfg(feature = "esp")]
fn guard_fatfs<T>(op: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(op)) {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ESP FAT parser panicked on a corrupt or hostile image",
        )),
    }
}

/// Open the ESP partition region of a disk image. The Pure layout puts
/// the ESP first at a fixed 1 MiB offset; callers pass the exact region
/// from the GPT layout they wrote/read.
pub fn open_esp_region(disk_image: &Path, offset: u64, len: u64) -> io::Result<RegionFile> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(disk_image)?;
    Ok(RegionFile::new(file, offset, len))
}

/// Format a region as FAT32 with the Oxidation volume label.
/// (fatfs wrapper; needs the default `esp` feature.)
///
/// fatfs silently downgrades the request on small regions
/// (below roughly 32 MiB the volume comes out FAT12/16, which
/// UEFI still accepts and [`validate_fat_boot_sector`] accepts);
/// the production ESP is 512 MiB and always FAT32. Regions too
/// small to format at all (under 64 KiB) are a clean error, and
/// a fatfs panic on a degenerate region is converted to
/// `InvalidData` like every other ESP entry point: formatting
/// runs after the GPT write on a real disk, so it must never
/// abort the installer mid-wipe.
#[cfg(feature = "esp")]
pub fn format_esp<S: Read + Write + Seek>(region: RegionFile<S>) -> io::Result<()> {
    guard_fatfs(|| {
        let options = fatfs::FormatVolumeOptions::new()
            .fat_type(fatfs::FatType::Fat32)
            .volume_label(*b"OXIDATION  ");
        fatfs::format_volume(region, options)
    })
}

/// Write (create or replace) a file on the ESP, creating parent dirs.
/// Paths use `/` separators, e.g. `EFI/BOOT/BOOTX64.EFI`.
#[cfg(feature = "esp")]
pub fn write_esp_file<S: Read + Write + Seek>(
    region: RegionFile<S>,
    path: &str,
    bytes: &[u8],
) -> io::Result<()> {
    guard_fatfs(|| write_esp_file_inner(region, path, bytes))
}

#[cfg(feature = "esp")]
fn write_esp_file_inner<S: Read + Write + Seek>(
    mut region: RegionFile<S>,
    path: &str,
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.len() as u64 > region.region_len() {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "file larger than ESP region",
        ));
    }
    prevalidate_region(&mut region)?;
    let fs = fatfs::FileSystem::new(region, fatfs::FsOptions::new())?;
    let root = fs.root_dir();
    let mut dir_path = String::new();
    if let Some((parent, _)) = path.rsplit_once('/') {
        for component in parent.split('/') {
            if !dir_path.is_empty() {
                dir_path.push('/');
            }
            dir_path.push_str(component);
            // create_dir errors if it already exists; that is fine.
            let _ = root.create_dir(&dir_path);
        }
    }
    let mut file = root.create_file(path)?;
    file.truncate()?;
    file.write_all(bytes)?;
    file.flush()?;
    drop(file);
    drop(root);
    fs.unmount()
}

/// Streaming [`write_esp_file`]: copy `len` bytes from `source`
/// without holding the file in memory. The slot initramfs the
/// live installer generates can exceed 100 MiB; loading it
/// whole just to write it to the ESP would waste live RAM.
/// A source that yields fewer or more bytes than `len` is an
/// error, never a silently truncated ESP file.
#[cfg(feature = "esp")]
pub fn write_esp_file_from<S: Read + Write + Seek>(
    region: RegionFile<S>,
    path: &str,
    source: &mut dyn Read,
    len: u64,
) -> io::Result<()> {
    guard_fatfs(|| write_esp_file_from_inner(region, path, source, len))
}

#[cfg(feature = "esp")]
fn write_esp_file_from_inner<S: Read + Write + Seek>(
    mut region: RegionFile<S>,
    path: &str,
    source: &mut dyn Read,
    len: u64,
) -> io::Result<()> {
    if len > region.region_len() {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "file larger than ESP region",
        ));
    }
    prevalidate_region(&mut region)?;
    let fs = fatfs::FileSystem::new(region, fatfs::FsOptions::new())?;
    let root = fs.root_dir();
    let mut dir_path = String::new();
    if let Some((parent, _)) = path.rsplit_once('/') {
        for component in parent.split('/') {
            if !dir_path.is_empty() {
                dir_path.push('/');
            }
            dir_path.push_str(component);
            let _ = root.create_dir(&dir_path);
        }
    }
    let mut file = root.create_file(path)?;
    file.truncate()?;
    let copied = io::copy(&mut source.take(len), &mut file)?;
    if copied != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "ESP source ended before its stated length",
        ));
    }
    // One extra byte would mean the stated length lied; the
    // ESP copy must be the whole source or nothing.
    let mut extra = [0u8; 1];
    if source.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ESP source is longer than its stated length",
        ));
    }
    file.flush()?;
    drop(file);
    drop(root);
    fs.unmount()
}

/// Read a file from the ESP. The result is capped at the region
/// length: a hostile directory entry / cyclic cluster chain must
/// not turn `slot.conf` into an unbounded allocation or read loop
/// (no file on the volume can legitimately exceed the volume).
#[cfg(feature = "esp")]
pub fn read_esp_file<S: Read + Write + Seek>(
    region: RegionFile<S>,
    path: &str,
) -> io::Result<Vec<u8>> {
    read_esp_file_capped(region, path, u64::MAX)
}

/// [`read_esp_file`] with a caller cap below the region length,
/// for fixed-form files (`slot.conf` is exactly 27 bytes): a
/// hostile or corrupt directory entry must not make the reader
/// allocate up to the whole ESP before the parser rejects the
/// length. Reading stops one byte past the cap.
#[cfg(feature = "esp")]
pub fn read_esp_file_capped<S: Read + Write + Seek>(
    region: RegionFile<S>,
    path: &str,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    guard_fatfs(|| read_esp_file_capped_inner(region, path, max_bytes))
}

#[cfg(feature = "esp")]
fn read_esp_file_capped_inner<S: Read + Write + Seek>(
    mut region: RegionFile<S>,
    path: &str,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    let region_len = region.region_len();
    let cap = region_len.min(max_bytes);
    prevalidate_region(&mut region)?;
    let fs = fatfs::FileSystem::new(region, fatfs::FsOptions::new())?;
    let root = fs.root_dir();
    let mut file = root.open_file(path)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            if max_bytes < region_len {
                "ESP file larger than the caller's cap (corrupt or hostile file)"
            } else {
                "ESP file larger than ESP region (corrupt directory or cluster chain)"
            },
        ));
    }
    drop(file);
    drop(root);
    let _ = fs.unmount();
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn region_bounds_are_never_crossed() {
        // Backing store larger than the region on both sides;
        // sentinel bytes outside [4, 12) must survive every op.
        let backing = Cursor::new(vec![0xEEu8; 32]);
        let mut region = RegionFile::new(backing, 4, 8);
        region.write_all(b"0123456789ABCDEF").unwrap_err();
        // write_all retries after the short write hits the bound;
        // the first 8 bytes landed, the rest were refused.
        region.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(region.read(&mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"01234567");
        // Seek past the end: read 0, write StorageFull.
        region.seek(SeekFrom::Start(100)).unwrap();
        assert_eq!(region.read(&mut buf).unwrap(), 0);
        assert_eq!(
            region.write(b"x").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        // Negative and overflowing seeks are errors, pos unchanged.
        assert!(region.seek(SeekFrom::End(-100)).is_err());
        assert_eq!(region.stream_position().unwrap(), 100);
        region.seek(SeekFrom::Start(u64::MAX)).unwrap();
        assert!(region.seek(SeekFrom::Current(1)).is_err());
        assert_eq!(region.stream_position().unwrap(), u64::MAX);
        let inner = region.file.into_inner();
        assert!(inner[..4].iter().all(|b| *b == 0xEE));
        assert!(inner[12..].iter().all(|b| *b == 0xEE));
    }

    #[test]
    fn region_offset_overflow_is_an_error_not_a_wrap() {
        let backing = Cursor::new(vec![0u8; 16]);
        let mut region = RegionFile::new(backing, u64::MAX - 2, 8);
        region.seek(SeekFrom::Start(4)).unwrap();
        let mut buf = [0u8; 4];
        assert!(region.read(&mut buf).is_err());
        assert!(region.write(b"x").is_err());
    }

    #[cfg(feature = "esp")]
    #[test]
    fn format_write_read_round_trip_in_image_region() {
        let dir = std::env::temp_dir().join(format!("oxpure-esp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("disk.img");
        {
            let file = File::create(&image).unwrap();
            file.set_len(64 * 1024 * 1024).unwrap();
        }
        // ESP region at 1 MiB, 32 MiB long (small FAT32 for the test).
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        format_esp(region).unwrap();
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        write_esp_file(
            region,
            "EFI/oxidation/slot.conf",
            b"active=a\npending=-\ntries=0\n",
        )
        .unwrap();
        // Overwrite with same-length content (slot flip).
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        write_esp_file(
            region,
            "EFI/oxidation/slot.conf",
            b"active=b\npending=-\ntries=0\n",
        )
        .unwrap();
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        let bytes = read_esp_file(region, "EFI/oxidation/slot.conf").unwrap();
        assert_eq!(bytes, b"active=b\npending=-\ntries=0\n");
        // Capped read: exactly-at-cap passes, over-cap refuses
        // without allocating the whole file/region first.
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        let bytes = read_esp_file_capped(region, "EFI/oxidation/slot.conf", 27).unwrap();
        assert_eq!(bytes.len(), 27);
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        write_esp_file(region, "EFI/oxidation/big.conf", &[b'x'; 4096]).unwrap();
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        let err = read_esp_file_capped(region, "EFI/oxidation/big.conf", 27).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        assert_eq!(
            read_esp_file(region, "EFI/oxidation/big.conf")
                .unwrap()
                .len(),
            4096
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn put_u16(boot: &mut [u8; 512], at: usize, value: u16) {
        boot[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u32(boot: &mut [u8; 512], at: usize, value: u32) {
        boot[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Conforming FAT32 geometry: 64 MiB, 512 B sectors, 1
    /// sector/cluster, 32 reserved, 2 FATs of 1024 sectors.
    fn fat32_boot() -> [u8; 512] {
        let mut boot = [0u8; 512];
        boot[0] = 0xEB;
        boot[1] = 0x58;
        boot[2] = 0x90;
        put_u16(&mut boot, 11, 512);
        boot[13] = 1;
        put_u16(&mut boot, 14, 32);
        boot[16] = 2;
        boot[21] = 0xF8;
        put_u32(&mut boot, 32, 131_072);
        put_u32(&mut boot, 36, 1024);
        put_u32(&mut boot, 44, 2);
        put_u16(&mut boot, 48, 1);
        put_u16(&mut boot, 50, 6);
        boot[510] = 0x55;
        boot[511] = 0xAA;
        boot
    }

    /// Conforming FAT16 geometry: 16 MiB, 512 root entries,
    /// 2 FATs of 128 sectors.
    fn fat16_boot() -> [u8; 512] {
        let mut boot = fat32_boot();
        put_u16(&mut boot, 14, 1);
        put_u16(&mut boot, 17, 512);
        put_u16(&mut boot, 22, 128);
        put_u32(&mut boot, 32, 32_768);
        put_u32(&mut boot, 36, 0);
        put_u32(&mut boot, 44, 0);
        put_u16(&mut boot, 48, 0);
        put_u16(&mut boot, 50, 0);
        boot
    }

    #[test]
    fn validate_accepts_conforming_fat32_and_fat16() {
        assert!(validate_fat_boot_sector(&fat32_boot(), 64 * 1024 * 1024).is_ok());
        // A region larger than the claimed volume is fine (the
        // partition may be bigger than the filesystem on it).
        assert!(validate_fat_boot_sector(&fat32_boot(), 512 * 1024 * 1024).is_ok());
        assert!(validate_fat_boot_sector(&fat16_boot(), 16 * 1024 * 1024).is_ok());
        // FAT12 floppy geometry (1.44 MiB) is conforming too.
        let mut fat12 = fat16_boot();
        put_u16(&mut fat12, 17, 224);
        put_u16(&mut fat12, 19, 2880);
        fat12[21] = 0xF0;
        put_u16(&mut fat12, 22, 9);
        put_u32(&mut fat12, 32, 0);
        assert!(validate_fat_boot_sector(&fat12, 2880 * 512).is_ok());
    }

    #[test]
    fn validate_refuses_hostile_geometries() {
        const REGION: u64 = 64 * 1024 * 1024;
        let base = fat32_boot();
        // (name, mutated sector, region_len)
        let mut cases: Vec<(&str, [u8; 512], u64)> = Vec::new();
        let mut case = |name: &'static str, boot: [u8; 512]| cases.push((name, boot, REGION));
        let mut b = base;
        b[510] = 0;
        case("bad signature", b);
        let mut b = base;
        b[0] = 0;
        case("missing jump", b);
        let mut b = base;
        put_u16(&mut b, 11, 256);
        case("sector too small", b);
        let mut b = base;
        put_u16(&mut b, 11, 1000);
        case("sector not power of two", b);
        let mut b = base;
        b[13] = 0;
        case("zero sectors per cluster", b);
        let mut b = base;
        b[13] = 3;
        case("sectors per cluster not power of two", b);
        let mut b = base;
        put_u16(&mut b, 11, 4096);
        b[13] = 32;
        case("cluster over 64 KiB", b);
        let mut b = base;
        put_u16(&mut b, 14, 0);
        case("zero reserved sectors", b);
        let mut b = base;
        b[16] = 0;
        case("zero FATs", b);
        let mut b = base;
        b[16] = 3;
        case("three FATs", b);
        let mut b = base;
        b[21] = 0x00;
        case("bad media byte", b);
        let mut b = base;
        put_u16(&mut b, 17, 512);
        case("FAT32 root entries non-zero", b);
        let mut b = base;
        put_u16(&mut b, 19, 100);
        case("FAT32 total_sectors_16 non-zero", b);
        let mut b = base;
        put_u32(&mut b, 36, 0);
        case("zero sectors per FAT32", b);
        let mut b = base;
        put_u16(&mut b, 42, 1);
        case("unknown fs version", b);
        let mut b = base;
        put_u16(&mut b, 48, 0);
        case("FSInfo at boot sector", b);
        let mut b = base;
        put_u16(&mut b, 48, 32);
        case("FSInfo outside reserved", b);
        let mut b = base;
        put_u16(&mut b, 50, 32);
        case("backup boot outside reserved", b);
        let mut b = base;
        put_u16(&mut b, 40, 0x0082);
        case("active FAT index out of range", b);
        let mut b = base;
        put_u32(&mut b, 44, 1);
        case("root cluster reserved", b);
        let mut b = base;
        put_u32(&mut b, 44, 0x0FFF_FFFF);
        case("root cluster beyond volume", b);
        let mut b = base;
        put_u32(&mut b, 36, 512);
        case("FAT too small for cluster count", b);
        let mut b = base;
        put_u32(&mut b, 32, 32_768);
        case("cluster count too small for FAT32", b);
        // Claimed volume larger than the region it sits in: the
        // gap fatfs itself cannot check.
        cases.push(("claimed volume exceeds region", base, 32 * 1024 * 1024));
        // FAT16-specific refusals.
        let base16 = fat16_boot();
        let mut b = base16;
        put_u16(&mut b, 17, 0);
        cases.push(("FAT16 zero root entries", b, REGION));
        let mut b = base16;
        put_u16(&mut b, 17, 100);
        cases.push(("FAT16 root dir not sector-aligned", b, REGION));
        let mut b = base16;
        put_u32(&mut b, 32, 0);
        cases.push(("FAT16 no total sectors", b, REGION));
        let mut b = base16;
        put_u16(&mut b, 19, 100);
        cases.push(("FAT16 both total sector fields", b, REGION));
        for (name, boot, region) in cases {
            let err = validate_fat_boot_sector(&boot, region)
                .expect_err(&format!("{name} must be refused"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}");
        }
        assert!(validate_fat_boot_sector(&base[..511], REGION).is_err());
        assert!(validate_fat_boot_sector(&[], REGION).is_err());
    }

    #[cfg(feature = "esp")]
    #[test]
    fn format_tiny_and_unaligned_regions_error_not_panic() {
        // Degenerate sizes are clean errors; unaligned and
        // small-but-formattable sizes produce a volume our own
        // pre-validation accepts (FAT12/16 below ~32 MiB).
        for len in [0u64, 512, 4096] {
            let region = RegionFile::new(Cursor::new(vec![0u8; len as usize]), 0, len);
            assert!(format_esp(region).is_err(), "len {len} must refuse");
        }
        for len in [1024 * 1024u64, 33 * 1024 * 1024 + 12345] {
            let mut image = vec![0u8; len as usize];
            format_esp(RegionFile::new(Cursor::new(&mut image[..]), 0, len)).unwrap();
            validate_fat_boot_sector(&image[..512], len).unwrap();
        }
    }

    #[cfg(feature = "esp")]
    #[test]
    fn read_write_refuse_hostile_image_before_fatfs() {
        // Garbage image and a plausible BPB claiming a volume far
        // larger than its region are both refused up front.
        for image in [vec![0xFFu8; 1024 * 1024], {
            let mut image = vec![0u8; 1024 * 1024];
            image[..512].copy_from_slice(&fat32_boot());
            image
        }] {
            let len = image.len() as u64;
            let region = RegionFile::new(Cursor::new(image.clone()), 0, len);
            let err = read_esp_file(region, "EFI/oxidation/slot.conf").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let region = RegionFile::new(Cursor::new(image), 0, len);
            let err = write_esp_file(region, "EFI/oxidation/slot.conf", b"x").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        // A file larger than the whole region is refused before
        // any directory walk.
        let region = RegionFile::new(Cursor::new(vec![0u8; 4096]), 0, 4096);
        let err = write_esp_file(region, "BIG.BIN", &[0u8; 8192]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    }

    #[cfg(feature = "esp")]
    #[test]
    fn read_is_capped_at_region_len_on_cyclic_chain() {
        // Format + populate a real ESP, then corrupt slot.conf:
        // directory size 4 GiB-1 and a FAT chain that cycles on
        // its first cluster. Without the cap this read would
        // allocate gigabytes; it must refuse at the region bound.
        let dir = std::env::temp_dir().join(format!("oxpure-esp-cycle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("disk.img");
        {
            let file = File::create(&image).unwrap();
            file.set_len(64 * 1024 * 1024).unwrap();
        }
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        format_esp(region).unwrap();
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        write_esp_file(
            region,
            "EFI/oxidation/slot.conf",
            b"active=a\npending=-\ntries=0\n",
        )
        .unwrap();
        let mut bytes = std::fs::read(&image).unwrap();
        let esp = 1024 * 1024usize;
        let bps = u16::from_le_bytes([bytes[esp + 11], bytes[esp + 12]]) as usize;
        let reserved = u16::from_le_bytes([bytes[esp + 14], bytes[esp + 15]]) as usize;
        let entry = (esp..bytes.len() - 32)
            .find(|&at| {
                bytes[at..at + 4] == *b"SLOT"
                    && u32::from_le_bytes(bytes[at + 28..at + 32].try_into().unwrap()) == 27
            })
            .expect("slot.conf directory entry");
        let cluster = u32::from_le_bytes([
            bytes[entry + 26],
            bytes[entry + 27],
            bytes[entry + 20],
            bytes[entry + 21],
        ]);
        assert!(cluster >= 2);
        bytes[entry + 28..entry + 32].copy_from_slice(&u32::MAX.to_le_bytes());
        // Patch every FAT copy. (A 32 MiB region formats as
        // FAT16 despite the FAT32 request -- too few clusters
        // for FAT32 -- so entry width follows sectors_per_fat_16.)
        let spf16 = u16::from_le_bytes([bytes[esp + 22], bytes[esp + 23]]) as usize;
        let fats = bytes[esp + 16] as usize;
        if spf16 == 0 {
            let spf32 = u32::from_le_bytes(bytes[esp + 36..esp + 40].try_into().unwrap()) as usize;
            for fat in 0..fats {
                let at = esp + (reserved + fat * spf32) * bps + cluster as usize * 4;
                bytes[at..at + 4].copy_from_slice(&cluster.to_le_bytes());
            }
        } else {
            for fat in 0..fats {
                let at = esp + (reserved + fat * spf16) * bps + cluster as usize * 2;
                bytes[at..at + 2].copy_from_slice(&(cluster as u16).to_le_bytes());
            }
        }
        std::fs::write(&image, &bytes).unwrap();
        let region = open_esp_region(&image, 1024 * 1024, 32 * 1024 * 1024).unwrap();
        let err = read_esp_file(region, "EFI/oxidation/slot.conf").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(feature = "esp")]
    #[test]
    fn hostile_fat_chain_and_dir_cluster_are_refused_not_panics() {
        // Regression for the pure_esp_fat crash of 2026-12-30
        // (input 5b40b5dcffffffff): one flipped byte in the BOOT
        // directory cluster gave BOOTX64.EFI a first cluster
        // at least 0x4000_0000 and fatfs overflowed `cluster * 4`
        // freeing its chain on truncate. A flipped FAT entry
        // pointing outside the volume is the same bug one level
        // down. Both must be InvalidData, never a panic.
        let dir = std::env::temp_dir().join(format!("oxpure-esp-chain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("esp.img");
        const LEN: u64 = 64 * 1024 * 1024;
        {
            let file = File::create(&image).unwrap();
            file.set_len(LEN).unwrap();
        }
        format_esp(open_esp_region(&image, 0, LEN).unwrap()).unwrap();
        write_esp_file(
            open_esp_region(&image, 0, LEN).unwrap(),
            "EFI/oxidation/slot.conf",
            b"active=a\npending=-\ntries=0\n",
        )
        .unwrap();
        write_esp_file(
            open_esp_region(&image, 0, LEN).unwrap(),
            "EFI/BOOT/BOOTX64.EFI",
            &[0x5Au8; 8192],
        )
        .unwrap();
        let clean = std::fs::read(&image).unwrap();
        // Sanity: the clean image reads back.
        assert_eq!(
            read_esp_file(
                open_esp_region(&image, 0, LEN).unwrap(),
                "EFI/BOOT/BOOTX64.EFI"
            )
            .unwrap()
            .len(),
            8192
        );
        // (a) FAT chain entry pointing outside the volume, in
        // every FAT copy: refused by the pre-validation scan on
        // both read and write.
        let bps = u16::from_le_bytes([clean[11], clean[12]]) as usize;
        let reserved = u16::from_le_bytes([clean[14], clean[15]]) as usize;
        let fats = clean[16] as usize;
        let spf = u32::from_le_bytes(clean[36..40].try_into().unwrap()) as usize;
        assert!(spf > 0, "64 MiB template must be FAT32");
        let mut bytes = clean.clone();
        for fat in 0..fats {
            let at = (reserved + fat * spf) * bps + 1000 * 4;
            bytes[at..at + 4].copy_from_slice(&0x0FFF_FFF0u32.to_le_bytes());
        }
        std::fs::write(&image, &bytes).unwrap();
        let err = read_esp_file(
            open_esp_region(&image, 0, LEN).unwrap(),
            "EFI/oxidation/slot.conf",
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = write_esp_file(
            open_esp_region(&image, 0, LEN).unwrap(),
            "EFI/BOOT/BOOTX64.EFI",
            &[0xA5u8; 4096],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // (b) The exact fuzz mutation: flip one byte in the BOOT
        // directory cluster, then rewrite BOOTX64.EFI (truncate
        // frees the hostile chain). Offset is specific to this
        // template geometry and write order.
        let mut bytes = clean;
        bytes[1_039_541] ^= 0xFF;
        std::fs::write(&image, &bytes).unwrap();
        let err = write_esp_file(
            open_esp_region(&image, 0, LEN).unwrap(),
            "EFI/BOOT/BOOTX64.EFI",
            &[0xA5u8; 4096],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).ok();
    }
}
