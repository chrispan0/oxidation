//! Separable GPT writer and verifier for the disposable-image
//! rehearsal.
//!
//! This module is pure slice logic: no file, plan, or host state.
//! `write_gpt` builds the five fixed regions for a validated
//! plan and refuses hostile or degenerate plans with a problem
//! list instead of panicking; the caller
//! (`disposable::verify_gpt`) reads the five fixed
//! regions a GPT occupies -- protective MBR, primary header,
//! primary entries, backup entries, backup header -- at offsets
//! derived from the *expected* disk size, and this module decides
//! whether those bytes are exactly the GPT the rehearsal writer
//! should have produced for the expected partition plan.
//!
//! Header fields are never used as offsets or lengths. The old
//! verifier read the entry array from the header's claimed
//! `entries_lba`, so a hostile or corrupt header could make it
//! seek to an arbitrary (overflowing) offset and verify bytes
//! that are not the entry array at all. Here a claimed LBA that
//! differs from the plan is a problem, full stop.
//!
//! Strictness is canonical, not merely UEFI-tolerable: this
//! verifies our own writer's output, so reserved bytes must be
//! zero, the protective MBR must match byte for byte, unused
//! entries must be zero, and every planned entry must carry the
//! expected type GUID, name, LBAs, zero attributes, and a unique
//! non-zero partition GUID distinct from the disk GUID. Anything
//! malformed is reported in the returned problem list; this
//! module never panics on hostile input and the verifier's
//! problem list is capped (see `MAX_PROBLEMS`): a hostile plan
//! or entry array can fail hundreds of checks, so past the cap
//! problems are counted, not formatted or stored, and a
//! truncation summary closes the list. Capping never empties
//! the list, so refusal stays fail-closed.

/// Logical sector size the rehearsal writer assumes.
pub const SECTOR_BYTES: usize = 512;
/// Entries in the GPT partition array the writer emits.
pub const GPT_ENTRIES: u32 = 128;
/// Bytes per partition entry the writer emits.
pub const GPT_ENTRY_BYTES: u32 = 128;
/// Bytes in the whole partition entry array.
pub const GPT_ENTRIES_BYTES: usize = (GPT_ENTRIES * GPT_ENTRY_BYTES) as usize;
/// Sectors the entry array occupies.
pub const GPT_ENTRIES_SECTORS: u64 = GPT_ENTRIES_BYTES as u64 / SECTOR_BYTES as u64;
/// First usable LBA: MBR + primary header + entry array.
pub const FIRST_USABLE_LBA: u64 = GPT_ENTRIES_SECTORS + 2;
/// Smallest disk (sectors) whose primary and backup GPTs do not
/// overlap and which still has one usable LBA.
pub const MIN_TOTAL_SECTORS: u64 = 2 * FIRST_USABLE_LBA;
/// Header bytes covered by the header CRC (UEFI 1.0 header).
const HEADER_BYTES: usize = 92;
/// GPT revision 1.0, as written.
const REVISION: u32 = 0x0001_0000;
/// MiB, the partition plan's unit.
const MIB: u64 = 1024 * 1024;
/// Most problems `verify_gpt_regions` returns, truncation
/// summary included. The checks below can fail hundreds of
/// times on hostile input (128 entries, several fields each,
/// plus an over-long plan), so the list is capped well below
/// that; see `ProblemList`.
const MAX_PROBLEMS: usize = 64;

/// EFI System Partition type GUID in GPT wire byte order
/// (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, first three fields
/// little-endian).
pub const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// Linux filesystem type GUID in GPT wire byte order
/// (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const LINUX_FS_TYPE_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

/// One partition the verifier expects to find, in plan order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedPartition<'a> {
    /// First LBA of the partition.
    pub first_lba: u64,
    /// Last LBA of the partition (inclusive).
    pub last_lba: u64,
    /// Expected type GUID, GPT wire byte order.
    pub type_guid: [u8; 16],
    /// Expected partition name (UTF-16LE on disk, NUL padded).
    pub name: &'a str,
}

/// The five fixed GPT regions, as read by the caller. Lengths
/// must be exactly `SECTOR_BYTES` / `GPT_ENTRIES_BYTES`; anything
/// else is reported, never sliced into.
#[derive(Debug, Clone, Copy)]
pub struct GptRegions<'a> {
    /// LBA 0, the protective MBR.
    pub mbr: &'a [u8],
    /// LBA 1.
    pub primary_header: &'a [u8],
    /// LBAs 2..=33.
    pub primary_entries: &'a [u8],
    /// LBAs `total-33..=total-2`.
    pub backup_entries: &'a [u8],
    /// LBA `total-1`.
    pub backup_header: &'a [u8],
}

/// CRC-32 (IEEE, reflected) as GPT headers and entry arrays use.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Plan MiB range to inclusive LBA range, checked. `None` for a
/// zero size or any overflow; the old unchecked multiplication
/// wrapped huge plans into small plausible LBAs.
pub fn expected_lbas(start_mib: u64, size_mib: u64) -> Option<(u64, u64)> {
    if size_mib == 0 {
        return None;
    }
    let first = start_mib.checked_mul(MIB)? / SECTOR_BYTES as u64;
    let end_mib = start_mib.checked_add(size_mib)?;
    let last = (end_mib.checked_mul(MIB)? / SECTOR_BYTES as u64).checked_sub(1)?;
    if last < first {
        return None;
    }
    Some((first, last))
}

/// GPT name and type GUID for a plan role, or `None` for a role
/// the writer does not emit. The single role mapping shared by
/// the writer and the rehearsal verifier.
pub fn role_gpt_identity(role: &str) -> Option<(&'static str, [u8; 16])> {
    match role {
        "efi" => Some(("EFI System", ESP_TYPE_GUID)),
        "boot" => Some(("boot", LINUX_FS_TYPE_GUID)),
        "root" => Some(("root", LINUX_FS_TYPE_GUID)),
        _ => None,
    }
}

/// The exact role sequence the writer emits, in plan order. The
/// old writer indexed a fixed name table by plan position, so a
/// plan with more than three entries panicked and a reordered or
/// unknown role was silently misnamed; the sequence is now
/// validated before any byte is built.
const WRITE_ROLES: [&str; 3] = ["efi", "boot", "root"];

/// One partition to write, in plan order. GUIDs are supplied by
/// the caller (the rehearsal derives them from the image
/// serial); the writer validates them like the verifier does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptWritePartition<'a> {
    /// Plan role: exactly `efi`, `boot`, `root` in that order.
    pub role: &'a str,
    /// First LBA of the partition.
    pub first_lba: u64,
    /// Last LBA of the partition (inclusive).
    pub last_lba: u64,
    /// Unique partition GUID, GPT wire byte order.
    pub unique_guid: [u8; 16],
}

/// The GPT regions `write_gpt` built. Primary and backup entry
/// arrays are byte-identical by construction, so one array is
/// stored and `regions` borrows it for both copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptImage {
    /// LBA 0, the protective MBR.
    pub mbr: [u8; SECTOR_BYTES],
    /// LBA 1.
    pub primary_header: [u8; SECTOR_BYTES],
    /// LBAs 2..=33 and `total-33..=total-2`.
    pub entries: Vec<u8>,
    /// LBA `total-1`.
    pub backup_header: [u8; SECTOR_BYTES],
}

impl GptImage {
    /// Borrow as the five regions `verify_gpt_regions` checks.
    pub fn regions(&self) -> GptRegions<'_> {
        GptRegions {
            mbr: &self.mbr,
            primary_header: &self.primary_header,
            primary_entries: &self.entries,
            backup_entries: &self.entries,
            backup_header: &self.backup_header,
        }
    }
}

fn gpt_header(
    total_sectors: u64,
    disk_guid: [u8; 16],
    current_lba: u64,
    backup_lba: u64,
    entries_lba: u64,
    entries_crc: u32,
) -> [u8; SECTOR_BYTES] {
    let mut header = [0u8; SECTOR_BYTES];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&REVISION.to_le_bytes());
    header[12..16].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
    header[24..32].copy_from_slice(&current_lba.to_le_bytes());
    header[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    header[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
    // Caller validated total_sectors >= MIN_TOTAL_SECTORS.
    header[48..56].copy_from_slice(&(total_sectors - FIRST_USABLE_LBA).to_le_bytes());
    header[56..72].copy_from_slice(&disk_guid);
    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    header[80..84].copy_from_slice(&GPT_ENTRIES.to_le_bytes());
    header[84..88].copy_from_slice(&GPT_ENTRY_BYTES.to_le_bytes());
    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32(&header[..HEADER_BYTES]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    header
}

/// Build the canonical GPT for a disk of `total_sectors` and the
/// gate plan (exactly `efi`, `boot`, `root`, in order, ranges
/// inside the usable LBAs and non-overlapping, GUIDs non-zero
/// and mutually distinct). Anything else is refused with every
/// problem found and no bytes built; this never panics, indexes
/// by plan position unchecked, or wraps arithmetic on hostile
/// totals, counts, roles, ranges, or GUIDs. Accepted output
/// verifies clean under `verify_gpt_regions` for the same plan.
pub fn write_gpt(
    total_sectors: u64,
    disk_guid: [u8; 16],
    plan: &[GptWritePartition<'_>],
) -> Result<GptImage, Vec<String>> {
    let mut problems = Vec::new();
    if total_sectors < MIN_TOTAL_SECTORS {
        problems.push(format!(
            "disk of {total_sectors} sectors is too small for a GPT \
             (needs at least {MIN_TOTAL_SECTORS})"
        ));
    }
    if plan.len() != WRITE_ROLES.len() {
        problems.push(format!(
            "partition plan has {} entries, the GPT writer emits \
             exactly {} (efi, boot, root)",
            plan.len(),
            WRITE_ROLES.len()
        ));
    }
    if !problems.is_empty() {
        // Degenerate total or count: refuse without touching
        // ranges or GUIDs, so a hostile plan length costs O(1).
        return Err(problems);
    }
    let last_usable = total_sectors - FIRST_USABLE_LBA;
    if disk_guid == [0; 16] {
        problems.push("disk GUID is zero".into());
    }
    let mut previous_last: Option<u64> = None;
    for (i, part) in plan.iter().enumerate() {
        if part.role != WRITE_ROLES[i] {
            // The role value itself is not echoed: it is
            // caller-controlled and could be huge or carry
            // control characters into logs.
            problems.push(format!(
                "partition {} role is not {:?} (plan must be exactly \
                 efi, boot, root, in order)",
                i + 1,
                WRITE_ROLES[i]
            ));
        }
        if part.first_lba > part.last_lba
            || part.first_lba < FIRST_USABLE_LBA
            || part.last_lba > last_usable
        {
            problems.push(format!(
                "partition {} LBAs {}..={} are outside the usable \
                 range {FIRST_USABLE_LBA}..={last_usable}",
                i + 1,
                part.first_lba,
                part.last_lba
            ));
        }
        if let Some(previous) = previous_last {
            if part.first_lba <= previous {
                problems.push(format!(
                    "partition {} overlaps or is out of order \
                     (starts {}, previous ends {previous})",
                    i + 1,
                    part.first_lba
                ));
            }
        }
        previous_last = Some(part.last_lba);
        if part.unique_guid == [0; 16] {
            problems.push(format!("partition {} unique GUID is zero", i + 1));
        } else if part.unique_guid == disk_guid
            || plan[..i]
                .iter()
                .any(|earlier| earlier.unique_guid == part.unique_guid)
        {
            problems.push(format!(
                "partition {} unique GUID duplicates the disk or an \
                 earlier partition GUID",
                i + 1
            ));
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }

    let mut entries = vec![0u8; GPT_ENTRIES_BYTES];
    for (i, part) in plan.iter().enumerate() {
        let offset = i * GPT_ENTRY_BYTES as usize;
        // Roles were validated above, so the identity exists;
        // fall back to refusing rather than indexing blindly.
        let Some((name, type_guid)) = role_gpt_identity(part.role) else {
            return Err(vec![format!("partition {} role has no GPT name", i + 1)]);
        };
        entries[offset..offset + 16].copy_from_slice(&type_guid);
        entries[offset + 16..offset + 32].copy_from_slice(&part.unique_guid);
        entries[offset + 32..offset + 40].copy_from_slice(&part.first_lba.to_le_bytes());
        entries[offset + 40..offset + 48].copy_from_slice(&part.last_lba.to_le_bytes());
        for (j, unit) in name.encode_utf16().enumerate() {
            entries[offset + 56 + j * 2..offset + 58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    Ok(GptImage {
        mbr: expected_mbr(total_sectors),
        primary_header: gpt_header(
            total_sectors,
            disk_guid,
            1,
            total_sectors - 1,
            2,
            entries_crc,
        ),
        backup_header: gpt_header(
            total_sectors,
            disk_guid,
            total_sectors - 1,
            1,
            total_sectors - 1 - GPT_ENTRIES_SECTORS,
            entries_crc,
        ),
        entries,
    })
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap_or([0; 8]))
}

/// The protective MBR for a disk of `total_sectors`, byte for
/// byte: emitted by `write_gpt`, expected by the verifier.
fn expected_mbr(total_sectors: u64) -> [u8; SECTOR_BYTES] {
    let mut mbr = [0u8; SECTOR_BYTES];
    let sectors = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]); // starting CHS
    mbr[450] = 0xee; // GPT protective
    mbr[451..454].copy_from_slice(&[0xff, 0xff, 0xff]); // ending CHS
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes()); // starting LBA
    mbr[458..462].copy_from_slice(&sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    mbr
}

/// Bounded problem collector for the verifier. Keeping every
/// failed check would let a hostile plan or entry array dictate
/// how many strings are formatted and stored (and how large the
/// caller's error output grows), so only the first
/// `MAX_PROBLEMS - 1` problems are kept; the rest are counted
/// without being formatted, and `finish` closes the list with a
/// truncation summary naming that count. The list is non-empty
/// exactly when a check failed, so capping can never turn a
/// refusal into an acceptance.
#[derive(Default)]
struct ProblemList {
    problems: Vec<String>,
    suppressed: usize,
}

impl ProblemList {
    /// Record a problem, formatting it only if it will be kept.
    fn push(&mut self, problem: impl FnOnce() -> String) {
        if self.problems.len() < MAX_PROBLEMS - 1 {
            self.problems.push(problem());
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.suppressed > 0 {
            self.problems.push(format!(
                "... and {} more GPT problems (list truncated at \
                 {MAX_PROBLEMS} entries)",
                self.suppressed
            ));
        }
        self.problems
    }
}

struct HeaderExpect {
    label: &'static str,
    current_lba: u64,
    backup_lba: u64,
    entries_lba: u64,
}

fn check_header(
    header: &[u8],
    entries: &[u8],
    expect: &HeaderExpect,
    last_usable: u64,
    problems: &mut ProblemList,
) -> [u8; 16] {
    let label = expect.label;
    if &header[0..8] != b"EFI PART" {
        problems.push(|| format!("{label} GPT header: bad signature"));
    }
    if u32_at(header, 8) != REVISION {
        problems.push(|| {
            format!(
                "{label} GPT header: revision {:#010x}, expected {REVISION:#010x}",
                u32_at(header, 8)
            )
        });
    }
    if u32_at(header, 12) as usize != HEADER_BYTES {
        problems.push(|| {
            format!(
                "{label} GPT header: header size {}, expected {HEADER_BYTES}",
                u32_at(header, 12)
            )
        });
    }
    if header[20..24] != [0; 4] {
        problems.push(|| format!("{label} GPT header: reserved field is not zero"));
    }
    if header[HEADER_BYTES..].iter().any(|&byte| byte != 0) {
        problems.push(|| {
            format!("{label} GPT header: bytes past the {HEADER_BYTES}-byte header are not zero")
        });
    }
    let stored_crc = u32_at(header, 16);
    let mut zeroed = [0u8; HEADER_BYTES];
    zeroed.copy_from_slice(&header[..HEADER_BYTES]);
    zeroed[16..20].copy_from_slice(&[0; 4]);
    if crc32(&zeroed) != stored_crc {
        problems.push(|| format!("{label} GPT header: CRC mismatch"));
    }
    let current_lba = u64_at(header, 24);
    let backup_lba = u64_at(header, 32);
    let first_usable = u64_at(header, 40);
    let got_last_usable = u64_at(header, 48);
    if current_lba != expect.current_lba
        || backup_lba != expect.backup_lba
        || first_usable != FIRST_USABLE_LBA
        || got_last_usable != last_usable
    {
        problems.push(|| {
            format!(
                "{label} GPT header: LBA pointers current={current_lba} \
             backup={backup_lba} usable={first_usable}..={got_last_usable} \
             do not match the plan"
            )
        });
    }
    let entries_lba = u64_at(header, 72);
    if entries_lba != expect.entries_lba {
        problems.push(|| {
            format!(
                "{label} GPT header: entries at LBA {entries_lba}, \
             expected {}",
                expect.entries_lba
            )
        });
    }
    if u32_at(header, 80) != GPT_ENTRIES || u32_at(header, 84) != GPT_ENTRY_BYTES {
        problems.push(|| {
            format!(
                "{label} GPT header: {} entries of {} bytes, expected \
             {GPT_ENTRIES} of {GPT_ENTRY_BYTES}",
                u32_at(header, 80),
                u32_at(header, 84)
            )
        });
    }
    if crc32(entries) != u32_at(header, 88) {
        problems.push(|| format!("{label} GPT entries: CRC mismatch"));
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&header[56..72]);
    if disk_guid == [0; 16] {
        problems.push(|| format!("{label} GPT header: disk GUID is zero"));
    }
    disk_guid
}

fn check_plan(expected: &[ExpectedPartition<'_>], last_usable: u64, problems: &mut ProblemList) {
    if expected.is_empty() {
        problems.push(|| "partition plan is empty".into());
    }
    if expected.len() > GPT_ENTRIES as usize {
        problems.push(|| {
            format!(
                "partition plan has {} entries, GPT holds {GPT_ENTRIES}",
                expected.len()
            )
        });
    }
    let mut previous_last: Option<u64> = None;
    // Only the first GPT_ENTRIES plan entries are checked in
    // detail: anything past capacity is already refused by the
    // count check above and has no on-disk entry, so scanning an
    // arbitrarily long caller plan would only let its length
    // dictate the verifier's work.
    for (i, part) in expected.iter().take(GPT_ENTRIES as usize).enumerate() {
        if part.first_lba > part.last_lba
            || part.first_lba < FIRST_USABLE_LBA
            || part.last_lba > last_usable
        {
            problems.push(|| {
                format!(
                    "partition {} plan LBAs {}..={} are outside the usable \
                 range {FIRST_USABLE_LBA}..={last_usable}",
                    i + 1,
                    part.first_lba,
                    part.last_lba
                )
            });
        }
        if let Some(previous) = previous_last {
            if part.first_lba <= previous {
                problems.push(|| {
                    format!(
                        "partition {} plan overlaps or is out of order \
                     (starts {}, previous ends {previous})",
                        i + 1,
                        part.first_lba
                    )
                });
            }
        }
        previous_last = Some(part.last_lba);
        if part.name.is_empty() || part.name.encode_utf16().take(37).count() > 36 {
            problems.push(|| {
                format!(
                    "partition {} plan name does not fit the 36-unit GPT name field",
                    i + 1
                )
            });
        }
        if part.type_guid == [0; 16] {
            problems.push(|| format!("partition {} plan type GUID is zero", i + 1));
        }
    }
}

fn check_entries(
    entries: &[u8],
    expected: &[ExpectedPartition<'_>],
    disk_guid: [u8; 16],
    problems: &mut ProblemList,
) {
    let mut unique_guids: Vec<[u8; 16]> = Vec::new();
    for (i, part) in expected.iter().take(GPT_ENTRIES as usize).enumerate() {
        let offset = i * GPT_ENTRY_BYTES as usize;
        let entry = &entries[offset..offset + GPT_ENTRY_BYTES as usize];
        if entry[0..16] != part.type_guid {
            problems.push(|| format!("partition {} type GUID does not match the plan", i + 1));
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&entry[16..32]);
        if unique_guid == [0; 16] {
            problems.push(|| format!("partition {} unique GUID is zero", i + 1));
        } else if unique_guid == disk_guid || unique_guids.contains(&unique_guid) {
            problems.push(|| {
                format!(
                    "partition {} unique GUID duplicates the disk or an \
                 earlier partition GUID",
                    i + 1
                )
            });
        }
        unique_guids.push(unique_guid);
        let got_first = u64_at(entry, 32);
        let got_last = u64_at(entry, 40);
        if got_first != part.first_lba || got_last != part.last_lba {
            problems.push(|| {
                format!(
                    "partition {} LBAs {got_first}..={got_last}, plan is \
                 {}..={}",
                    i + 1,
                    part.first_lba,
                    part.last_lba
                )
            });
        }
        if u64_at(entry, 48) != 0 {
            problems.push(|| {
                format!(
                    "partition {} attributes {:#018x}, expected zero",
                    i + 1,
                    u64_at(entry, 48)
                )
            });
        }
        // Name: expected UTF-16LE units, then zero padding only.
        let mut expected_name = [0u8; 72];
        let mut fits = true;
        for (j, unit) in part.name.encode_utf16().enumerate() {
            if j >= 36 {
                fits = false;
                break;
            }
            expected_name[j * 2..j * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        if !fits || entry[56..128] != expected_name {
            problems.push(|| format!("partition {} name does not match the plan", i + 1));
        }
    }
    // Every entry past the plan must be all zero; report the
    // first offender only so a hostile array cannot flood the
    // problem list.
    for i in expected.len().min(GPT_ENTRIES as usize)..GPT_ENTRIES as usize {
        let offset = i * GPT_ENTRY_BYTES as usize;
        if entries[offset..offset + GPT_ENTRY_BYTES as usize]
            .iter()
            .any(|&byte| byte != 0)
        {
            problems.push(|| format!("unused GPT entry {} is not zero", i + 1));
            break;
        }
    }
}

/// Verify the five GPT regions of a disk of `total_sectors`
/// against the expected plan. Returns the problems found,
/// capped at `MAX_PROBLEMS` entries including a truncation
/// summary when more were found; an empty list means the
/// regions are exactly the canonical GPT for that plan (modulo
/// the disk/partition GUID values, which must be non-zero and
/// mutually distinct).
pub fn verify_gpt_regions(
    total_sectors: u64,
    regions: &GptRegions<'_>,
    expected: &[ExpectedPartition<'_>],
) -> Vec<String> {
    let mut problems = ProblemList::default();
    if total_sectors < MIN_TOTAL_SECTORS {
        problems.push(|| {
            format!(
                "disk of {total_sectors} sectors is too small for a GPT \
             (needs at least {MIN_TOTAL_SECTORS})"
            )
        });
        return problems.finish();
    }
    let mut lengths_ok = true;
    for (label, region, want) in [
        ("protective MBR", regions.mbr, SECTOR_BYTES),
        ("primary GPT header", regions.primary_header, SECTOR_BYTES),
        (
            "primary GPT entries",
            regions.primary_entries,
            GPT_ENTRIES_BYTES,
        ),
        (
            "backup GPT entries",
            regions.backup_entries,
            GPT_ENTRIES_BYTES,
        ),
        ("backup GPT header", regions.backup_header, SECTOR_BYTES),
    ] {
        if region.len() != want {
            problems.push(|| format!("{label}: {} bytes read, expected {want}", region.len()));
            lengths_ok = false;
        }
    }
    if !lengths_ok {
        return problems.finish();
    }
    let last_usable = total_sectors - FIRST_USABLE_LBA;
    check_plan(expected, last_usable, &mut problems);

    let mbr = expected_mbr(total_sectors);
    if regions.mbr != mbr {
        let offset = regions
            .mbr
            .iter()
            .zip(mbr.iter())
            .position(|(got, want)| got != want)
            .unwrap_or(0);
        problems.push(|| {
            format!(
                "protective MBR: byte {offset} is {:#04x}, expected {:#04x}",
                regions.mbr[offset], mbr[offset]
            )
        });
    }

    let primary_guid = check_header(
        regions.primary_header,
        regions.primary_entries,
        &HeaderExpect {
            label: "primary",
            current_lba: 1,
            backup_lba: total_sectors - 1,
            entries_lba: 2,
        },
        last_usable,
        &mut problems,
    );
    let backup_guid = check_header(
        regions.backup_header,
        regions.backup_entries,
        &HeaderExpect {
            label: "backup",
            current_lba: total_sectors - 1,
            backup_lba: 1,
            entries_lba: total_sectors - 1 - GPT_ENTRIES_SECTORS,
        },
        last_usable,
        &mut problems,
    );
    if primary_guid != backup_guid {
        problems.push(|| "backup GPT disk GUID diverges from primary".into());
    }
    if regions.primary_entries != regions.backup_entries {
        problems.push(|| "backup GPT entries diverge from primary entries".into());
    }
    check_entries(
        regions.primary_entries,
        expected,
        primary_guid,
        &mut problems,
    );
    problems.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOTAL: u64 = 12 * 1024 * 2048; // 12 GiB in sectors

    fn plan() -> Vec<ExpectedPartition<'static>> {
        vec![
            ExpectedPartition {
                first_lba: 2048,
                last_lba: 2048 + 512 * 2048 - 1,
                type_guid: ESP_TYPE_GUID,
                name: "EFI System",
            },
            ExpectedPartition {
                first_lba: 2048 + 512 * 2048,
                last_lba: 2048 + (512 + 1024) * 2048 - 1,
                type_guid: LINUX_FS_TYPE_GUID,
                name: "boot",
            },
            ExpectedPartition {
                first_lba: 2048 + (512 + 1024) * 2048,
                last_lba: TOTAL - 2048 - 1,
                type_guid: LINUX_FS_TYPE_GUID,
                name: "root",
            },
        ]
    }

    /// Build the canonical regions the writer would emit.
    fn canonical(total: u64, expected: &[ExpectedPartition<'_>]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut entries = vec![0u8; GPT_ENTRIES_BYTES];
        for (i, part) in expected.iter().enumerate() {
            let offset = i * GPT_ENTRY_BYTES as usize;
            entries[offset..offset + 16].copy_from_slice(&part.type_guid);
            entries[offset + 16] = 0xa0 + i as u8; // unique GUID
            entries[offset + 32..offset + 40].copy_from_slice(&part.first_lba.to_le_bytes());
            entries[offset + 40..offset + 48].copy_from_slice(&part.last_lba.to_le_bytes());
            for (j, unit) in part.name.encode_utf16().enumerate() {
                entries[offset + 56 + j * 2..offset + 58 + j * 2]
                    .copy_from_slice(&unit.to_le_bytes());
            }
        }
        let header = |current: u64, backup: u64, entries_lba: u64| {
            let mut header = [0u8; SECTOR_BYTES];
            header[0..8].copy_from_slice(b"EFI PART");
            header[8..12].copy_from_slice(&REVISION.to_le_bytes());
            header[12..16].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
            header[24..32].copy_from_slice(&current.to_le_bytes());
            header[32..40].copy_from_slice(&backup.to_le_bytes());
            header[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
            header[48..56].copy_from_slice(&(total - FIRST_USABLE_LBA).to_le_bytes());
            header[56] = 0xd1; // disk GUID
            header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
            header[80..84].copy_from_slice(&GPT_ENTRIES.to_le_bytes());
            header[84..88].copy_from_slice(&GPT_ENTRY_BYTES.to_le_bytes());
            header[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
            let crc = crc32(&header[..HEADER_BYTES]);
            header[16..20].copy_from_slice(&crc.to_le_bytes());
            header.to_vec()
        };
        (
            expected_mbr(total).to_vec(),
            header(1, total - 1, 2),
            entries,
        )
    }

    fn regions<'a>(
        mbr: &'a [u8],
        primary_header: &'a [u8],
        entries: &'a [u8],
        backup_header: &'a [u8],
    ) -> GptRegions<'a> {
        GptRegions {
            mbr,
            primary_header,
            primary_entries: entries,
            backup_entries: entries,
            backup_header,
        }
    }

    fn backup_header(total: u64, entries: &[u8]) -> Vec<u8> {
        let mut header = [0u8; SECTOR_BYTES];
        header[0..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&REVISION.to_le_bytes());
        header[12..16].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
        header[24..32].copy_from_slice(&(total - 1).to_le_bytes());
        header[32..40].copy_from_slice(&1u64.to_le_bytes());
        header[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
        header[48..56].copy_from_slice(&(total - FIRST_USABLE_LBA).to_le_bytes());
        header[56] = 0xd1;
        header[72..80].copy_from_slice(&(total - 1 - GPT_ENTRIES_SECTORS).to_le_bytes());
        header[80..84].copy_from_slice(&GPT_ENTRIES.to_le_bytes());
        header[84..88].copy_from_slice(&GPT_ENTRY_BYTES.to_le_bytes());
        header[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
        let crc = crc32(&header[..HEADER_BYTES]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        header.to_vec()
    }

    #[test]
    fn canonical_gpt_verifies_clean() {
        let expected = plan();
        let (mbr, primary, entries) = canonical(TOTAL, &expected);
        let backup = backup_header(TOTAL, &entries);
        assert!(verify_gpt_regions(
            TOTAL,
            &regions(&mbr, &primary, &entries, &backup),
            &expected
        )
        .is_empty());
    }

    #[test]
    fn hostile_entries_lba_is_a_problem_not_a_seek() {
        // The old verifier read entries from this claimed LBA:
        // u64::MAX overflowed the byte offset. Now it is only
        // compared, even with a repaired header CRC.
        let expected = plan();
        let (mbr, mut primary, entries) = canonical(TOTAL, &expected);
        let backup = backup_header(TOTAL, &entries);
        primary[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        primary[16..20].copy_from_slice(&[0; 4]);
        let crc = crc32(&primary[..HEADER_BYTES]);
        primary[16..20].copy_from_slice(&crc.to_le_bytes());
        let problems = verify_gpt_regions(
            TOTAL,
            &regions(&mbr, &primary, &entries, &backup),
            &expected,
        );
        assert!(
            problems.iter().any(|p| p.contains("entries at LBA")),
            "{problems:?}"
        );
    }

    #[test]
    fn degenerate_totals_and_truncated_regions_refuse() {
        let expected = plan();
        let (mbr, primary, entries) = canonical(TOTAL, &expected);
        let backup = backup_header(TOTAL, &entries);
        for total in [0, 1, 33, MIN_TOTAL_SECTORS - 1] {
            let problems = verify_gpt_regions(
                total,
                &regions(&mbr, &primary, &entries, &backup),
                &expected,
            );
            assert_eq!(problems.len(), 1, "total {total}: {problems:?}");
            assert!(problems[0].contains("too small"), "{problems:?}");
        }
        let truncated = GptRegions {
            mbr: &mbr[..100],
            primary_header: &primary,
            primary_entries: &entries[..1000],
            backup_entries: &entries,
            backup_header: &[],
        };
        let problems = verify_gpt_regions(TOTAL, &truncated, &expected);
        assert_eq!(problems.len(), 3, "{problems:?}");
    }

    #[test]
    fn hostile_plan_problem_list_is_capped_with_truncation_summary() {
        // Regression (installer_gpt fuzz): a 200-entry plan of
        // degenerate partitions against zeroed regions fails
        // hundreds of plan, header, and entry checks. The
        // returned list must stay capped instead of growing per
        // failed check, and must stay non-empty (fail-closed).
        let expected = vec![
            ExpectedPartition {
                first_lba: 0,
                last_lba: 0,
                type_guid: [0; 16],
                name: "",
            };
            200
        ];
        let sector = vec![0u8; SECTOR_BYTES];
        let entries = vec![0u8; GPT_ENTRIES_BYTES];
        let regions = GptRegions {
            mbr: &sector,
            primary_header: &sector,
            primary_entries: &entries,
            backup_entries: &entries,
            backup_header: &sector,
        };
        let problems = verify_gpt_regions(TOTAL, &regions, &expected);
        assert_eq!(problems.len(), MAX_PROBLEMS, "{problems:?}");
        assert!(
            problems[0].contains("partition plan has 200 entries"),
            "{problems:?}"
        );
        let summary = problems.last().unwrap();
        assert!(
            summary.contains("more GPT problems") && summary.contains("truncated"),
            "{problems:?}"
        );
        // Deterministic, with no empty or control-character
        // entries (the fuzz target's invariants).
        assert_eq!(problems, verify_gpt_regions(TOTAL, &regions, &expected));
        assert!(problems
            .iter()
            .all(|p| !p.is_empty() && !p.chars().any(char::is_control)));
    }

    #[test]
    fn strict_fields_reject_even_with_repaired_crcs() {
        let expected = plan();
        // Header size / entry geometry / reserved bytes were
        // ignored before; each must now refuse on its own.
        for (offset, value) in [(12usize, 512u32), (80, 64), (84, 256)] {
            let (mbr, mut primary, entries) = canonical(TOTAL, &expected);
            let backup = backup_header(TOTAL, &entries);
            primary[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            primary[16..20].copy_from_slice(&[0; 4]);
            let crc = crc32(&primary[..HEADER_BYTES]);
            primary[16..20].copy_from_slice(&crc.to_le_bytes());
            assert!(
                !verify_gpt_regions(
                    TOTAL,
                    &regions(&mbr, &primary, &entries, &backup),
                    &expected
                )
                .is_empty(),
                "offset {offset} value {value} must refuse"
            );
        }
        // Non-zero unused entry and a flipped MBR boot flag.
        let (mut mbr, primary, mut entries) = canonical(TOTAL, &expected);
        entries[10 * GPT_ENTRY_BYTES as usize] = 1;
        let backup = backup_header(TOTAL, &entries);
        // Repair both entry CRCs (backup header above already
        // covers the mutated entries; fix the primary header).
        let mut primary = primary;
        primary[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
        primary[16..20].copy_from_slice(&[0; 4]);
        let crc = crc32(&primary[..HEADER_BYTES]);
        primary[16..20].copy_from_slice(&crc.to_le_bytes());
        let problems = verify_gpt_regions(
            TOTAL,
            &regions(&mbr, &primary, &entries, &backup),
            &expected,
        );
        assert!(
            problems.iter().any(|p| p.contains("unused GPT entry 11")),
            "{problems:?}"
        );
        mbr[446] = 0x80;
        let (_, primary_ok, entries_ok) = canonical(TOTAL, &expected);
        let backup_ok = backup_header(TOTAL, &entries_ok);
        assert!(!verify_gpt_regions(
            TOTAL,
            &regions(&mbr, &primary_ok, &entries_ok, &backup_ok),
            &expected
        )
        .is_empty());
    }

    #[test]
    fn expected_lbas_is_checked() {
        assert_eq!(expected_lbas(1, 512), Some((2048, 2048 + 512 * 2048 - 1)));
        assert_eq!(expected_lbas(1, 0), None);
        assert_eq!(expected_lbas(u64::MAX, 1), None);
        assert_eq!(expected_lbas(1, u64::MAX), None);
        assert_eq!(expected_lbas(u64::MAX / MIB + 1, 1), None);
    }

    fn write_plan() -> Vec<GptWritePartition<'static>> {
        plan()
            .iter()
            .enumerate()
            .map(|(i, part)| GptWritePartition {
                role: WRITE_ROLES[i],
                first_lba: part.first_lba,
                last_lba: part.last_lba,
                unique_guid: {
                    let mut guid = [0u8; 16];
                    guid[0] = 0xa0 + i as u8;
                    guid
                },
            })
            .collect()
    }

    #[test]
    fn writer_output_matches_canonical_and_verifies_clean() {
        let expected = plan();
        let mut disk_guid = [0u8; 16];
        disk_guid[0] = 0xd1;
        let image = write_gpt(TOTAL, disk_guid, &write_plan()).unwrap();
        // Byte-identical to the verifier tests' canonical builder.
        let (mbr, primary, entries) = canonical(TOTAL, &expected);
        assert_eq!(image.mbr.as_slice(), mbr.as_slice());
        assert_eq!(image.primary_header.as_slice(), primary.as_slice());
        assert_eq!(image.entries, entries);
        assert_eq!(
            image.backup_header.as_slice(),
            backup_header(TOTAL, &entries).as_slice()
        );
        assert!(verify_gpt_regions(TOTAL, &image.regions(), &expected).is_empty());
        // Deterministic.
        assert_eq!(image, write_gpt(TOTAL, disk_guid, &write_plan()).unwrap());
    }

    #[test]
    fn writer_refuses_hostile_and_degenerate_plans() {
        let mut disk_guid = [0u8; 16];
        disk_guid[0] = 0xd1;
        let good = write_plan();
        let refuse = |total: u64, disk: [u8; 16], plan: &[GptWritePartition<'_>]| {
            let problems = write_gpt(total, disk, plan).unwrap_err();
            assert!(!problems.is_empty() && problems.len() <= 16, "{problems:?}");
        };
        // Degenerate and huge totals.
        for total in [0, 1, 33, MIN_TOTAL_SECTORS - 1] {
            refuse(total, disk_guid, &good);
        }
        // Three partitions cannot fit the smallest legal disk
        // (one usable LBA), but do fit at 71 sectors.
        refuse(MIN_TOTAL_SECTORS, disk_guid, &good);
        let tiny: Vec<_> = (0..3)
            .map(|i| GptWritePartition {
                role: WRITE_ROLES[i],
                first_lba: FIRST_USABLE_LBA + i as u64,
                last_lba: FIRST_USABLE_LBA + i as u64,
                unique_guid: [0xa0 + i as u8; 16],
            })
            .collect();
        let image = write_gpt(71, disk_guid, &tiny).unwrap();
        let expected: Vec<_> = tiny
            .iter()
            .map(|part| {
                let (name, type_guid) = role_gpt_identity(part.role).unwrap();
                ExpectedPartition {
                    first_lba: part.first_lba,
                    last_lba: part.last_lba,
                    type_guid,
                    name,
                }
            })
            .collect();
        assert!(verify_gpt_regions(71, &image.regions(), &expected).is_empty());
        // A huge total is fine when the ranges fit.
        assert!(write_gpt(u64::MAX, disk_guid, &good).is_ok());
        // Wrong counts, including past the 128-entry array: the
        // old writer panicked indexing its name table at 4.
        refuse(TOTAL, disk_guid, &[]);
        refuse(TOTAL, disk_guid, &good[..2]);
        let mut four = good.clone();
        four.push(good[2]);
        refuse(TOTAL, disk_guid, &four);
        refuse(TOTAL, disk_guid, &vec![good[0]; 200]);
        // Unknown, duplicate, empty, and reordered roles.
        for roles in [
            ["efi", "boot", "swap"],
            ["efi", "efi", "root"],
            ["", "boot", "root"],
            ["root", "boot", "efi"],
            ["EFI", "boot", "root"],
        ] {
            let mut plan = good.clone();
            for (part, role) in plan.iter_mut().zip(roles) {
                part.role = role;
            }
            refuse(TOTAL, disk_guid, &plan);
        }
        // Zero, inverted, overlapping, out-of-usable, and huge
        // ranges.
        for (i, first, last) in [
            (0usize, 0u64, 0u64),
            (0, 2048, 2047),
            (0, FIRST_USABLE_LBA - 1, 4095),
            (2, good[2].first_lba, TOTAL - FIRST_USABLE_LBA + 1),
            (2, good[2].first_lba, u64::MAX),
            (1, good[0].last_lba, good[1].last_lba),
            (1, good[0].first_lba, good[1].last_lba),
        ] {
            let mut plan = good.clone();
            plan[i].first_lba = first;
            plan[i].last_lba = last;
            refuse(TOTAL, disk_guid, &plan);
        }
        // GUID edge cases.
        refuse(TOTAL, [0; 16], &good);
        let mut plan = good.clone();
        plan[1].unique_guid = [0; 16];
        refuse(TOTAL, disk_guid, &plan);
        let mut plan = good.clone();
        plan[1].unique_guid = plan[0].unique_guid;
        refuse(TOTAL, disk_guid, &plan);
        let mut plan = good.clone();
        plan[2].unique_guid = disk_guid;
        refuse(TOTAL, disk_guid, &plan);
    }

    #[test]
    fn crc32_matches_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }
}
