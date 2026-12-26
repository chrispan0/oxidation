#![no_main]
//! Legacy installer GPT writer and verifier
//! (`oxidation-installer::gpt`, extracted from
//! `disposable::verify_gpt` and its inline writer): the five
//! fixed GPT regions of a disposable image checked against the
//! expected partition plan, and the writer that builds them.
//! The image bytes are hostile -- a corrupt or crafted header
//! must never become a seek offset, a length, or an index, and
//! acceptance must mean the regions are exactly the canonical
//! GPT for the plan (protective MBR byte for byte, header
//! geometry/reserved bytes exact, entry CRCs and header CRCs
//! valid, planned entries exact, unused entries zero, GUIDs
//! non-zero and distinct, backup identical).
//!
//! Structured input builds a canonical image for a chosen disk
//! size, applies byte mutations, and optionally repairs the
//! CRCs and/or copies primary entries over the backup, so the
//! deep field checks are reached instead of dying at the first
//! CRC. A sampled single-byte-flip phase asserts every flip of
//! a canonical image is refused. Raw mode carves regions and a
//! plan (including >128 entries) straight from the input.
//! `expected_lbas` MiB-to-LBA conversion is checked against
//! u128 arithmetic. The builder's CRC-32 is an independent
//! table implementation cross-checked against the crate's.
//!
//! Every iteration also runs the writer round-trip: a
//! conforming gate plan (efi/boot/root) must be accepted,
//! verify clean under the parser for the same plan, and be
//! deterministic; an arbitrary plan (wrong count, unknown or
//! duplicate roles, zero/huge/overlapping/out-of-usable
//! ranges, degenerate totals, zero/duplicate/disk-equal GUIDs)
//! must either be refused with a bounded problem list or, if
//! accepted, independently satisfy the gate shape and verify
//! clean. The old writer indexed a fixed name table by plan
//! position, so a fourth partition panicked.

use libfuzzer_sys::fuzz_target;
use oxidation_installer::gpt::{
    crc32, expected_lbas, role_gpt_identity, verify_gpt_regions, write_gpt, ExpectedPartition,
    GptRegions, GptWritePartition, ESP_TYPE_GUID, GPT_ENTRIES, GPT_ENTRIES_BYTES, GPT_ENTRY_BYTES,
    LINUX_FS_TYPE_GUID, SECTOR_BYTES,
};

const NAMES: [&str; 3] = ["EFI System", "boot", "root"];

fn table_crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut crc = i as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
            *slot = crc;
        }
        table
    });
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = table[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> u8 {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        byte
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }
    fn u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        for byte in &mut bytes {
            *byte = self.byte();
        }
        u64::from_le_bytes(bytes)
    }
    fn take(&mut self, count: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.byte());
        }
        out
    }
}

/// Plan for a canonical image of `total` sectors: the writer's
/// three partitions when they fit, one partition on the
/// smallest legal disk.
fn canonical_plan(total: u64) -> Vec<ExpectedPartition<'static>> {
    let last_usable = total - 34;
    if total < 4_194_304 {
        return vec![ExpectedPartition {
            first_lba: 34,
            last_lba: last_usable,
            type_guid: ESP_TYPE_GUID,
            name: NAMES[0],
        }];
    }
    vec![
        ExpectedPartition {
            first_lba: 2048,
            last_lba: 2048 + 512 * 2048 - 1,
            type_guid: ESP_TYPE_GUID,
            name: NAMES[0],
        },
        ExpectedPartition {
            first_lba: 2048 + 512 * 2048,
            last_lba: 2048 + (512 + 1024) * 2048 - 1,
            type_guid: LINUX_FS_TYPE_GUID,
            name: NAMES[1],
        },
        ExpectedPartition {
            first_lba: 2048 + (512 + 1024) * 2048,
            last_lba: last_usable - 2014,
            type_guid: LINUX_FS_TYPE_GUID,
            name: NAMES[2],
        },
    ]
}

struct Image {
    mbr: Vec<u8>,
    primary_header: Vec<u8>,
    primary_entries: Vec<u8>,
    backup_entries: Vec<u8>,
    backup_header: Vec<u8>,
}

impl Image {
    fn regions(&self) -> GptRegions<'_> {
        GptRegions {
            mbr: &self.mbr,
            primary_header: &self.primary_header,
            primary_entries: &self.primary_entries,
            backup_entries: &self.backup_entries,
            backup_header: &self.backup_header,
        }
    }
    fn region_mut(&mut self, index: u8) -> &mut Vec<u8> {
        match index % 5 {
            0 => &mut self.mbr,
            1 => &mut self.primary_header,
            2 => &mut self.primary_entries,
            3 => &mut self.backup_entries,
            _ => &mut self.backup_header,
        }
    }
    /// Repair entry CRCs in both headers, then header CRCs, so
    /// mutations reach the field checks behind the CRCs.
    fn repair_crcs(&mut self) {
        for (header, entries) in [
            (&mut self.primary_header, &self.primary_entries),
            (&mut self.backup_header, &self.backup_entries),
        ] {
            if header.len() == SECTOR_BYTES {
                let entries_crc = table_crc32(entries);
                header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
                header[16..20].copy_from_slice(&[0; 4]);
                let header_crc = table_crc32(&header[..92]);
                header[16..20].copy_from_slice(&header_crc.to_le_bytes());
            }
        }
    }
}

fn canonical_image(total: u64, plan: &[ExpectedPartition<'_>]) -> Image {
    let mut entries = vec![0u8; GPT_ENTRIES_BYTES];
    for (i, part) in plan.iter().enumerate() {
        let offset = i * GPT_ENTRY_BYTES as usize;
        entries[offset..offset + 16].copy_from_slice(&part.type_guid);
        entries[offset + 16] = 0xa0 + i as u8;
        entries[offset + 17] = 0x5a;
        entries[offset + 32..offset + 40].copy_from_slice(&part.first_lba.to_le_bytes());
        entries[offset + 40..offset + 48].copy_from_slice(&part.last_lba.to_le_bytes());
        for (j, unit) in part.name.encode_utf16().enumerate() {
            entries[offset + 56 + j * 2..offset + 58 + j * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let header = |current: u64, backup: u64, entries_lba: u64| {
        let mut header = vec![0u8; SECTOR_BYTES];
        header[0..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&current.to_le_bytes());
        header[32..40].copy_from_slice(&backup.to_le_bytes());
        header[40..48].copy_from_slice(&34u64.to_le_bytes());
        header[48..56].copy_from_slice(&(total - 34).to_le_bytes());
        header[56] = 0xd1;
        header[57] = 0x5a;
        header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        header[80..84].copy_from_slice(&GPT_ENTRIES.to_le_bytes());
        header[84..88].copy_from_slice(&GPT_ENTRY_BYTES.to_le_bytes());
        header[88..92].copy_from_slice(&table_crc32(&entries).to_le_bytes());
        let crc = table_crc32(&header[..92]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        header
    };
    let mut mbr = vec![0u8; SECTOR_BYTES];
    let sectors = (total - 1).min(u64::from(u32::MAX)) as u32;
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[450] = 0xee;
    mbr[451..454].copy_from_slice(&[0xff, 0xff, 0xff]);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    let primary_header = header(1, total - 1, 2);
    let backup_header = header(total - 1, 1, total - 33);
    Image {
        mbr,
        primary_header,
        backup_entries: entries.clone(),
        primary_entries: entries,
        backup_header,
    }
}

/// Independent acceptance checker: if the verifier accepts,
/// every canonical property must actually hold.
fn assert_accepted_is_canonical(
    total: u64,
    image: &Image,
    plan: &[ExpectedPartition<'_>],
    problems: &[String],
) {
    assert!(problems.len() <= 64, "problem list unbounded: {problems:?}");
    for problem in problems {
        assert!(!problem.is_empty());
        assert!(!problem.chars().any(char::is_control), "{problem:?}");
    }
    if !problems.is_empty() {
        return;
    }
    assert!(total >= 68 && !plan.is_empty() && plan.len() <= GPT_ENTRIES as usize);
    assert_eq!(image.primary_entries, image.backup_entries);
    assert_eq!(image.mbr.len(), SECTOR_BYTES);
    assert_eq!(image.mbr[450], 0xee);
    assert_eq!(&image.mbr[510..512], &[0x55, 0xaa]);
    for header in [&image.primary_header, &image.backup_header] {
        assert_eq!(&header[0..8], b"EFI PART");
        let mut zeroed = header[..92].to_vec();
        zeroed[16..20].copy_from_slice(&[0; 4]);
        assert_eq!(
            table_crc32(&zeroed),
            u32::from_le_bytes(header[16..20].try_into().unwrap())
        );
        assert!(header[92..].iter().all(|&b| b == 0));
    }
    assert_eq!(
        table_crc32(&image.primary_entries),
        u32::from_le_bytes(image.primary_header[88..92].try_into().unwrap())
    );
    let mut guids: Vec<&[u8]> = vec![&image.primary_header[56..72]];
    assert!(guids[0].iter().any(|&b| b != 0));
    assert_eq!(&image.primary_header[56..72], &image.backup_header[56..72]);
    for (i, part) in plan.iter().enumerate() {
        let offset = i * GPT_ENTRY_BYTES as usize;
        let entry = &image.primary_entries[offset..offset + GPT_ENTRY_BYTES as usize];
        assert_eq!(&entry[0..16], &part.type_guid);
        assert!(entry[16..32].iter().any(|&b| b != 0));
        assert!(!guids.contains(&&entry[16..32]));
        guids.push(&entry[16..32]);
        assert_eq!(
            u64::from_le_bytes(entry[32..40].try_into().unwrap()),
            part.first_lba
        );
        assert_eq!(
            u64::from_le_bytes(entry[40..48].try_into().unwrap()),
            part.last_lba
        );
        assert!(part.first_lba >= 34 && part.last_lba <= total - 34);
        assert_eq!(&entry[48..56], &[0; 8]);
    }
    for i in plan.len()..GPT_ENTRIES as usize {
        let offset = i * GPT_ENTRY_BYTES as usize;
        assert!(
            image.primary_entries[offset..offset + GPT_ENTRY_BYTES as usize]
                .iter()
                .all(|&b| b == 0)
        );
    }
}

const WRITE_ROLES: [&str; 3] = ["efi", "boot", "root"];

fn guid_from(cursor: &mut Cursor<'_>, disk_guid: [u8; 16], index: usize) -> [u8; 16] {
    match cursor.byte() % 5 {
        0 => [0; 16],
        1 => disk_guid,
        2 => [0xa0 + (index % 16) as u8; 16],
        3 => {
            let mut guid = [0u8; 16];
            guid[0] = 0xa0 + (index % 16) as u8;
            guid
        }
        _ => cursor.take(16).try_into().unwrap(),
    }
}

/// Writer round-trip, run every iteration: a conforming plan is
/// always accepted and verifies clean; an arbitrary plan is
/// refused cleanly or independently satisfies the gate shape.
fn writer_round_trip(cursor: &mut Cursor<'_>) {
    // Conforming gate plan on a chosen total.
    let totals = [
        2048u64,
        12 * 1024 * 2048,
        u64::from(u32::MAX) + 4096,
        u64::MAX,
    ];
    let total = totals[usize::from(cursor.byte()) % totals.len()];
    let last_usable = total - 34;
    let efi_last = 34 + u64::from(cursor.byte() % 100);
    let boot_last = efi_last + 1 + u64::from(cursor.byte() % 100);
    let root_last = (boot_last + 1 + u64::from(cursor.u16() % 500)).min(last_usable);
    let ranges = [
        (34, efi_last),
        (efi_last + 1, boot_last),
        (boot_last + 1, root_last),
    ];
    let mut disk_guid = [0u8; 16];
    disk_guid[0] = 0xd1;
    disk_guid[1] = cursor.byte();
    let plan: Vec<GptWritePartition<'_>> = WRITE_ROLES
        .iter()
        .zip(ranges)
        .enumerate()
        .map(|(i, (role, (first_lba, last_lba)))| GptWritePartition {
            role,
            first_lba,
            last_lba,
            unique_guid: [0xa0 + i as u8; 16],
        })
        .collect();
    let image = write_gpt(total, disk_guid, &plan).expect("conforming plan refused");
    assert_eq!(image, write_gpt(total, disk_guid, &plan).unwrap());
    let expected: Vec<ExpectedPartition<'_>> = plan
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
    let problems = verify_gpt_regions(total, &image.regions(), &expected);
    assert!(problems.is_empty(), "writer output refused: {problems:?}");

    // Arbitrary, possibly hostile plan.
    let total = match cursor.byte() % 6 {
        0 => u64::from(cursor.byte()),
        1 => [0u64, 1, 33, 67, 68, 71][usize::from(cursor.byte()) % 6],
        2 => cursor.u64(),
        3 => u64::MAX - u64::from(cursor.byte()),
        _ => totals[usize::from(cursor.byte()) % totals.len()],
    };
    let count = if cursor.byte().is_multiple_of(2) {
        usize::from(cursor.byte()) % 6
    } else {
        usize::from(cursor.byte()) % 140
    };
    let role_pool = ["efi", "boot", "root", "swap", "", "EFI", "efi"];
    let disk_guid = match cursor.byte() % 3 {
        0 => [0; 16],
        1 => [0xd1; 16],
        _ => cursor.take(16).try_into().unwrap(),
    };
    let mut plan: Vec<GptWritePartition<'_>> = Vec::new();
    for i in 0..count {
        let (first_lba, last_lba) = match cursor.byte() % 4 {
            0 => (cursor.u64(), cursor.u64()),
            1 => {
                let first = 34 + u64::from(cursor.u16() % 2000);
                (first, first + u64::from(cursor.u16() % 2000))
            }
            2 => (
                [0u64, 33, 34, u64::MAX][usize::from(cursor.byte()) % 4],
                [0u64, 34, u64::MAX][usize::from(cursor.byte()) % 3],
            ),
            _ => {
                // Near-conforming sequential ranges.
                let first = 34 + (i as u64) * 100;
                (first, first + 99)
            }
        };
        plan.push(GptWritePartition {
            role: if cursor.byte().is_multiple_of(2) {
                WRITE_ROLES.get(i).copied().unwrap_or("swap")
            } else {
                role_pool[usize::from(cursor.byte()) % role_pool.len()]
            },
            first_lba,
            last_lba,
            unique_guid: guid_from(cursor, disk_guid, i),
        });
    }
    let first = write_gpt(total, disk_guid, &plan);
    let second = write_gpt(total, disk_guid, &plan);
    assert_eq!(first, second, "writer is not deterministic");
    match first {
        Ok(image) => {
            // Acceptance independently implies the gate shape.
            assert!(total >= 68);
            assert_eq!(plan.len(), 3);
            assert!(disk_guid != [0; 16]);
            let mut previous_last = None;
            let mut expected = Vec::new();
            for (i, part) in plan.iter().enumerate() {
                assert_eq!(part.role, WRITE_ROLES[i]);
                assert!(part.first_lba >= 34 && part.first_lba <= part.last_lba);
                assert!(part.last_lba <= total - 34);
                if let Some(previous) = previous_last {
                    assert!(part.first_lba > previous);
                }
                previous_last = Some(part.last_lba);
                assert!(part.unique_guid != [0; 16] && part.unique_guid != disk_guid);
                assert!(plan[..i]
                    .iter()
                    .all(|earlier| earlier.unique_guid != part.unique_guid));
                let (name, type_guid) = role_gpt_identity(part.role).unwrap();
                expected.push(ExpectedPartition {
                    first_lba: part.first_lba,
                    last_lba: part.last_lba,
                    type_guid,
                    name,
                });
            }
            let problems = verify_gpt_regions(total, &image.regions(), &expected);
            assert!(
                problems.is_empty(),
                "accepted plan does not verify: {problems:?}"
            );
            assert_accepted_is_canonical(
                total,
                &{
                    Image {
                        mbr: image.mbr.to_vec(),
                        primary_header: image.primary_header.to_vec(),
                        primary_entries: image.entries.clone(),
                        backup_entries: image.entries.clone(),
                        backup_header: image.backup_header.to_vec(),
                    }
                },
                &expected,
                &problems,
            );
        }
        Err(problems) => {
            assert!(!problems.is_empty() && problems.len() <= 16, "{problems:?}");
            for problem in &problems {
                assert!(!problem.is_empty());
                assert!(!problem.chars().any(char::is_control), "{problem:?}");
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // The two CRC implementations must agree on arbitrary data.
    assert_eq!(crc32(data), table_crc32(data));

    let mut cursor = Cursor { data, pos: 0 };
    let mode = cursor.byte();

    // expected_lbas against u128 ground truth.
    for _ in 0..4 {
        let (start_mib, size_mib) = (cursor.u64(), cursor.u64());
        match expected_lbas(start_mib, size_mib) {
            Some((first, last)) => {
                assert!(size_mib > 0 && last >= first);
                assert_eq!(u128::from(first) * 512, u128::from(start_mib) * 1024 * 1024);
                assert_eq!(
                    (u128::from(last) + 1) * 512,
                    (u128::from(start_mib) + u128::from(size_mib)) * 1024 * 1024
                );
            }
            None => {
                let overflow = u128::from(start_mib) * 1024 * 1024 > u128::from(u64::MAX)
                    || (u128::from(start_mib) + u128::from(size_mib)) * 1024 * 1024
                        > u128::from(u64::MAX);
                assert!(size_mib == 0 || overflow);
            }
        }
    }

    if mode % 4 == 3 {
        // Raw mode: hostile regions and plan straight from input.
        let total = cursor.u64();
        let plan_len = usize::from(cursor.byte()) % 140;
        let mut plan = Vec::new();
        for i in 0..plan_len {
            plan.push(ExpectedPartition {
                first_lba: cursor.u64(),
                last_lba: cursor.u64(),
                type_guid: if i % 2 == 0 {
                    ESP_TYPE_GUID
                } else {
                    LINUX_FS_TYPE_GUID
                },
                name: NAMES[i % NAMES.len()],
            });
        }
        let mbr_len = usize::from(cursor.u16()) % 600;
        let image = Image {
            mbr: cursor.take(mbr_len),
            primary_header: cursor.take(SECTOR_BYTES),
            primary_entries: cursor.take(GPT_ENTRIES_BYTES),
            backup_entries: cursor.take(GPT_ENTRIES_BYTES),
            backup_header: cursor.take(SECTOR_BYTES),
        };
        let problems = verify_gpt_regions(total, &image.regions(), &plan);
        assert_accepted_is_canonical(total, &image, &plan, &problems);
        assert_eq!(problems, verify_gpt_regions(total, &image.regions(), &plan));
        writer_round_trip(&mut cursor);
        return;
    }

    // Structured mode: canonical image, then mutations.
    let totals = [
        68u64,
        2048,
        12 * 1024 * 2048,
        u64::from(u32::MAX) + 4096, // protective-MBR size cap
        100_000,
    ];
    let total = totals[usize::from(cursor.byte()) % totals.len()];
    let mut plan = canonical_plan(total);
    // Occasional plan tweak: the image no longer matches it.
    match cursor.byte() % 8 {
        0 => plan[0].first_lba = plan[0].first_lba.wrapping_add(1),
        1 => plan[0].name = "renamed",
        2 => plan[0].type_guid = LINUX_FS_TYPE_GUID,
        3 => plan.truncate(1),
        _ => {}
    }
    let mut image = canonical_image(total, &canonical_plan(total));
    let flags = cursor.byte();
    let mutations = usize::from(cursor.byte()) % 24;
    for _ in 0..mutations {
        let region = cursor.byte();
        let offset = usize::from(cursor.u16());
        let xor = cursor.byte();
        let bytes = image.region_mut(region);
        if !bytes.is_empty() {
            let index = offset % bytes.len();
            bytes[index] ^= xor;
        }
    }
    if flags & 1 != 0 {
        image.backup_entries = image.primary_entries.clone();
    }
    if flags & 2 != 0 {
        image.repair_crcs();
    }
    // Claimed-total tweak: regions built for another disk size.
    let claimed_total = if flags & 4 != 0 {
        total.wrapping_add(u64::from(cursor.byte()))
    } else {
        total
    };
    let problems = verify_gpt_regions(claimed_total, &image.regions(), &plan);
    assert_accepted_is_canonical(claimed_total, &image, &plan, &problems);
    assert_eq!(
        problems,
        verify_gpt_regions(claimed_total, &image.regions(), &plan)
    );
    if mutations == 0 && flags & 4 == 0 && plan == canonical_plan(total) {
        assert!(problems.is_empty(), "canonical image refused: {problems:?}");
    }

    // Single-byte-flip strictness on a fresh canonical image:
    // every sampled flip, in any region, must be refused.
    let clean_plan = canonical_plan(total);
    for _ in 0..16 {
        let region = cursor.byte() % 5;
        let offset = usize::from(cursor.u16());
        let mut flipped = canonical_image(total, &clean_plan);
        let bytes = flipped.region_mut(region);
        let index = offset % bytes.len();
        bytes[index] ^= 0xff;
        let problems = verify_gpt_regions(total, &flipped.regions(), &clean_plan);
        assert!(
            !problems.is_empty(),
            "single flip region {region} offset {index} accepted"
        );
    }

    writer_round_trip(&mut cursor);
});
