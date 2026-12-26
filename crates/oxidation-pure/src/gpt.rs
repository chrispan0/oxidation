//! Pure-Rust GPT partition table writer for the Pure installer.
//!
//! Replaces `sgdisk`/`parted` (C) on the product path. Writes a
//! protective MBR, primary + backup GPT headers and partition entry
//! arrays with correct CRC-32s. The installer builds a disk *image*
//! rootlessly; on real hardware the same code writes to the block
//! device (that path needs the installer's privilege story, see docs).

/// CRC-32 (IEEE, as used by GPT). Table-free bitwise version: partition
/// tables are tiny, clarity beats speed here.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Well-known GPT partition type GUIDs (stored little-endian on disk).
pub mod type_guid {
    /// EFI System Partition.
    pub const ESP: [u8; 16] = guid(
        0xC12A_7328,
        0xF81F,
        0x11D2,
        [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
    );
    /// Linux filesystem data.
    pub const LINUX_FS: [u8; 16] = guid(
        0x0FC6_3DAF,
        0x8483,
        0x4772,
        [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4],
    );
    /// Linux /var or generic data partition reuse: Linux filesystem data.
    pub const DATA: [u8; 16] = LINUX_FS;

    const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ]
    }
}

#[derive(Clone, Debug)]
pub struct Partition {
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64, // inclusive
    pub name: String,
}

impl Partition {
    /// Saturating: a degenerate partition (`last_lba < first_lba`,
    /// constructible through the public fields) has size 0, and a
    /// huge one saturates instead of overflowing.
    pub fn size_bytes(&self, sector_size: u64) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(u64::from(self.last_lba >= self.first_lba))
            .saturating_mul(sector_size)
    }
    pub fn offset_bytes(&self, sector_size: u64) -> u64 {
        self.first_lba.saturating_mul(sector_size)
    }
}

pub const SECTOR: u64 = 512;
const ENTRIES: u32 = 128;
const ENTRY_SIZE: u32 = 128;
/// First usable LBA: protective MBR (0), header (1), entries (2..34),
/// aligned up to 1 MiB for flash/VM friendliness.
pub const FIRST_USABLE_LBA: u64 = 2048;

fn entries_bytes(partitions: &[Partition]) -> Vec<u8> {
    let mut out = vec![0u8; (ENTRIES * ENTRY_SIZE) as usize];
    // GPT holds at most ENTRIES partitions; extras (only reachable
    // through the public fields, never from `pure_layout`) are
    // dropped rather than panicking on the fixed-size array.
    for (i, part) in partitions.iter().take(ENTRIES as usize).enumerate() {
        let base = i * ENTRY_SIZE as usize;
        out[base..base + 16].copy_from_slice(&part.type_guid);
        out[base + 16..base + 32].copy_from_slice(&part.unique_guid);
        out[base + 32..base + 40].copy_from_slice(&part.first_lba.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&part.last_lba.to_le_bytes());
        // attributes at +48 stay zero; name is UTF-16LE, 36 code units.
        for (j, unit) in part.name.encode_utf16().take(36).enumerate() {
            out[base + 56 + j * 2..base + 58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

fn header_bytes(
    current_lba: u64,
    backup_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: [u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR as usize];
    out[0..8].copy_from_slice(b"EFI PART");
    out[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
    out[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
    out[24..32].copy_from_slice(&current_lba.to_le_bytes());
    out[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    out[40..48].copy_from_slice(&first_usable.to_le_bytes());
    out[48..56].copy_from_slice(&last_usable.to_le_bytes());
    out[56..72].copy_from_slice(&disk_guid);
    out[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    out[80..84].copy_from_slice(&ENTRIES.to_le_bytes());
    out[84..88].copy_from_slice(&ENTRY_SIZE.to_le_bytes());
    out[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32(&out[..92]);
    out[16..20].copy_from_slice(&crc.to_le_bytes());
    out
}

fn protective_mbr(total_lbas: u64) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR as usize];
    // One partition entry at 446: type 0xEE, covering the whole disk.
    out[446 + 4] = 0xEE;
    out[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let size = u32::try_from(total_lbas.saturating_sub(1)).unwrap_or(0xFFFF_FFFF);
    out[446 + 12..446 + 16].copy_from_slice(&size.to_le_bytes());
    out[510] = 0x55;
    out[511] = 0xAA;
    out
}

/// A complete GPT layout for a disk of `total_bytes`, ready to write at
/// the start and end of the image.
pub struct GptLayout {
    pub partitions: Vec<Partition>,
    pub total_lbas: u64,
}

impl GptLayout {
    /// Pure layout: ESP, root-a, root-b, var (var takes the rest, at least 256 MiB).
    /// Sizes in MiB; `guid_seed` makes unique GUIDs deterministic for
    /// reproducible images (installer passes random bytes on hardware).
    pub fn pure_layout(
        total_bytes: u64,
        esp_mib: u64,
        root_mib: u64,
        guid_seed: &[u8; 16],
    ) -> Result<GptLayout, String> {
        // Sizes come from installer CLI arguments: every step is
        // checked so a hostile or fat-fingered value is an error,
        // never an overflow panic (debug) or a wrapped, degenerate
        // layout (release). Zero-size ESP/root partitions are
        // refused for the same reason.
        if esp_mib == 0 || root_mib == 0 {
            return Err(format!(
                "ESP and root partitions must be at least 1 MiB (got ESP {esp_mib} MiB, root {root_mib} MiB)"
            ));
        }
        let mib = 1024 * 1024 / SECTOR; // LBAs per MiB
        let total_lbas = total_bytes / SECTOR;
        // Backup GPT: 32 entry sectors + header, plus the last
        // usable LBA itself.
        let last_usable = total_lbas
            .checked_sub(34)
            .ok_or_else(|| format!("disk too small: {total_bytes} bytes cannot hold a GPT"))?;
        let mut next = FIRST_USABLE_LBA;
        let mut make = |name: &str, type_guid: [u8; 16], size_mib: u64, idx: u8| {
            let first = next;
            let span = size_mib.checked_mul(mib)?;
            let last = first.checked_add(span)?.checked_sub(1)?;
            next = last.checked_add(1)?;
            let mut unique = *guid_seed;
            unique[0] ^= idx;
            unique[15] ^= idx.wrapping_mul(0x5A);
            Some(Partition {
                type_guid,
                unique_guid: unique,
                first_lba: first,
                last_lba: last,
                name: name.to_string(),
            })
        };
        let too_big = || {
            format!(
                "disk too small: need ESP {esp_mib} MiB + 2x root {root_mib} MiB + var >= 256 MiB"
            )
        };
        let esp = make("ESP", type_guid::ESP, esp_mib, 1).ok_or_else(too_big)?;
        let root_a = make("root-a", type_guid::LINUX_FS, root_mib, 2).ok_or_else(too_big)?;
        let root_b = make("root-b", type_guid::LINUX_FS, root_mib, 3).ok_or_else(too_big)?;
        // Var partition: everything up to the backup GPT, with a
        // floor so identity/logs cannot starve.
        let var_lbas = last_usable.saturating_sub(next) + 1;
        if next > last_usable || var_lbas < 256 * mib {
            return Err(too_big());
        }
        let mut unique = *guid_seed;
        unique[0] ^= 4;
        let data = Partition {
            type_guid: type_guid::DATA,
            unique_guid: unique,
            first_lba: next,
            last_lba: last_usable,
            name: "var".to_string(),
        };
        Ok(GptLayout {
            partitions: vec![esp, root_a, root_b, data],
            total_lbas,
        })
    }

    /// Bytes to write at offset 0 (protective MBR + header + entries),
    /// padded to FIRST_USABLE_LBA.
    pub fn head_bytes(&self, disk_guid: [u8; 16]) -> Vec<u8> {
        let entries = entries_bytes(&self.partitions);
        let entries_crc = crc32(&entries);
        // Saturating: `total_lbas` is a public field, so a layout
        // too small to hold a GPT must still not panic here (the
        // bytes are meaningless, but the caller gets bytes, not a
        // crash). `pure_layout` never produces such a layout.
        let last_usable = self.total_lbas.saturating_sub(34);
        let mut out = vec![0u8; (FIRST_USABLE_LBA * SECTOR) as usize];
        out[0..SECTOR as usize].copy_from_slice(&protective_mbr(self.total_lbas));
        let header = header_bytes(
            1,
            self.total_lbas.saturating_sub(1),
            FIRST_USABLE_LBA,
            last_usable,
            disk_guid,
            2,
            entries_crc,
        );
        out[SECTOR as usize..2 * SECTOR as usize].copy_from_slice(&header);
        out[2 * SECTOR as usize..2 * SECTOR as usize + entries.len()].copy_from_slice(&entries);
        out
    }

    /// Bytes to write at the end of the disk (backup entries + header),
    /// and the byte offset to write them at.
    pub fn tail_bytes(&self, disk_guid: [u8; 16]) -> (u64, Vec<u8>) {
        let entries = entries_bytes(&self.partitions);
        let entries_crc = crc32(&entries);
        let last_usable = self.total_lbas.saturating_sub(34);
        let backup_entries_lba = self.total_lbas.saturating_sub(33);
        let header = header_bytes(
            self.total_lbas.saturating_sub(1),
            1,
            FIRST_USABLE_LBA,
            last_usable,
            disk_guid,
            backup_entries_lba,
            entries_crc,
        );
        let mut out = entries;
        out.extend_from_slice(&header);
        (backup_entries_lba.saturating_mul(SECTOR), out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn pure_layout_partitions_are_ordered_and_disjoint() {
        let layout = GptLayout::pure_layout(4 * 1024 * 1024 * 1024, 512, 1024, &[7u8; 16]).unwrap();
        assert_eq!(layout.partitions.len(), 4);
        for pair in layout.partitions.windows(2) {
            assert!(pair[0].last_lba < pair[1].first_lba);
        }
        assert_eq!(layout.partitions[0].type_guid, type_guid::ESP);
        let head = layout.head_bytes([9u8; 16]);
        assert_eq!(&head[512..520], b"EFI PART");
        assert_eq!(head[510], 0x55);
        let (offset, tail) = layout.tail_bytes([9u8; 16]);
        assert_eq!(offset + tail.len() as u64, layout.total_lbas * SECTOR);
    }

    #[test]
    fn var_partition_is_named_and_has_a_floor() {
        let layout = GptLayout::pure_layout(4 * 1024 * 1024 * 1024, 512, 1024, &[7u8; 16]).unwrap();
        assert_eq!(layout.partitions[3].name, "var");
        assert!(
            GptLayout::pure_layout((512 + 2048 + 128) * 1024 * 1024, 512, 1024, &[0u8; 16])
                .is_err()
        );
    }

    #[test]
    fn too_small_disk_is_rejected() {
        assert!(GptLayout::pure_layout(600 * 1024 * 1024, 512, 1024, &[0u8; 16]).is_err());
    }
    #[test]
    fn degenerate_sizes_are_rejected_not_wrapped() {
        // Zero-size ESP/root used to be accepted with
        // last_lba < first_lba; tiny disks and huge sizes used to
        // overflow (panic in debug, wrap in release).
        assert!(GptLayout::pure_layout(4 * 1024 * 1024 * 1024, 0, 1024, &[0u8; 16]).is_err());
        assert!(GptLayout::pure_layout(4 * 1024 * 1024 * 1024, 512, 0, &[0u8; 16]).is_err());
        assert!(GptLayout::pure_layout(1024, 512, 1024, &[0u8; 16]).is_err());
        assert!(GptLayout::pure_layout(0, 512, 1024, &[0u8; 16]).is_err());
        assert!(
            GptLayout::pure_layout(4 * 1024 * 1024 * 1024, u64::MAX / 1024, 1024, &[0u8; 16])
                .is_err()
        );
        assert!(GptLayout::pure_layout(u64::MAX, u64::MAX, u64::MAX, &[0u8; 16]).is_err());
    }

    #[test]
    fn public_field_degenerates_do_not_panic() {
        let inverted = Partition {
            type_guid: [0; 16],
            unique_guid: [0; 16],
            first_lba: 100,
            last_lba: 50,
            name: "x".to_string(),
        };
        assert_eq!(inverted.size_bytes(SECTOR), 0);
        assert_eq!(inverted.offset_bytes(u64::MAX), u64::MAX);
        // More partitions than the GPT array holds: extras drop.
        let many: Vec<Partition> = (0..200u64)
            .map(|i| Partition {
                type_guid: type_guid::LINUX_FS,
                unique_guid: [i as u8; 16],
                first_lba: FIRST_USABLE_LBA + i,
                last_lba: FIRST_USABLE_LBA + i,
                name: format!("p{i}"),
            })
            .collect();
        let layout = GptLayout {
            partitions: many,
            total_lbas: 1_000_000,
        };
        assert_eq!(layout.head_bytes([0u8; 16]).len(), 1024 * 1024);
        // A layout too small for a GPT still renders without panic.
        let tiny = GptLayout {
            partitions: Vec::new(),
            total_lbas: 0,
        };
        assert_eq!(tiny.head_bytes([0u8; 16]).len(), 1024 * 1024);
        let (offset, tail) = tiny.tail_bytes([0u8; 16]);
        assert_eq!(offset, 0);
        assert_eq!(tail.len(), 33 * SECTOR as usize);
    }
}
