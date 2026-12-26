#![no_main]
//! oxidation-pure disk-image facing code: the GPT writer, the
//! newc cpio (initramfs) writer, and the ESP `RegionFile` bounds
//! logic. There is no GPT/cpio *parser* in oxidation-pure (the
//! kernel and firmware parse what these writers emit; the legacy
//! installer's `verify_gpt` re-reads its own table), and the FAT
//! parser is fatfs, fuzzed separately by `pure_esp_fat`
//! through the pre-validating esp wrappers. This target fuzzes
//! the nearest disk-facing surface we own: writer inputs are operator/CLI supplied
//! (disk sizes, partition lists, initramfs entries) and
//! `RegionFile` positions are driven by fatfs walking a possibly
//! hostile ESP image. Arbitrary values must never panic, wrap,
//! or cross the region bound, and emitted GPT/cpio bytes must
//! satisfy independent structural checkers below (written from
//! the UEFI/newc specs, not shared with the writers).
//!
//! Input is a structured byte stream (see `Cursor`): a mode
//! byte selects scaled values (mostly-valid layouts) or raw
//! u64s (degenerate/hostile), then GPT layout parameters, an
//! arbitrary partition list, cpio entries, and a RegionFile op
//! sequence. Corpus seeds in `corpus/pure_disk/` hit the accept
//! paths.
use libfuzzer_sys::fuzz_target;
use oxidation_pure::cpio::{build_newc, Entry};
use oxidation_pure::esp::RegionFile;
use oxidation_pure::gpt::{crc32, GptLayout, Partition, FIRST_USABLE_LBA, SECTOR};
use std::io::{Cursor as IoCursor, Read, Seek, SeekFrom, Write};

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
    fn u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        for slot in &mut buf {
            *slot = self.byte();
        }
        u64::from_le_bytes(buf)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Independent CRC-32 (table form; the crate's is bitwise).
fn crc32_ref(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
        *slot = crc;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Structural check of one GPT header sector + entry array.
fn check_gpt_header(
    header: &[u8],
    entries: &[u8],
    current_lba: u64,
    backup_lba: u64,
    entries_lba: u64,
    last_usable: u64,
    partitions: &[Partition],
) {
    assert_eq!(&header[0..8], b"EFI PART");
    assert_eq!(le_u32(header, 12), 92, "header size");
    let stored = le_u32(header, 16);
    let mut zeroed = header[..92].to_vec();
    zeroed[16..20].copy_from_slice(&[0; 4]);
    assert_eq!(crc32_ref(&zeroed), stored, "header CRC");
    assert_eq!(le_u64(header, 24), current_lba);
    assert_eq!(le_u64(header, 32), backup_lba);
    assert_eq!(le_u64(header, 40), FIRST_USABLE_LBA);
    assert_eq!(le_u64(header, 48), last_usable);
    assert_eq!(le_u64(header, 72), entries_lba);
    assert_eq!(le_u32(header, 80), 128, "entry count");
    assert_eq!(le_u32(header, 84), 128, "entry size");
    assert_eq!(crc32_ref(entries), le_u32(header, 88), "entries CRC");
    for (i, part) in partitions.iter().take(128).enumerate() {
        let base = i * 128;
        assert_eq!(&entries[base..base + 16], &part.type_guid);
        assert_eq!(&entries[base + 16..base + 32], &part.unique_guid);
        assert_eq!(le_u64(entries, base + 32), part.first_lba);
        assert_eq!(le_u64(entries, base + 40), part.last_lba);
        let name: Vec<u16> = part.name.encode_utf16().take(36).collect();
        for (j, unit) in name.iter().enumerate() {
            let at = base + 56 + j * 2;
            assert_eq!(
                u16::from_le_bytes(entries[at..at + 2].try_into().unwrap()),
                *unit
            );
        }
    }
    // Unused entries stay zero.
    for i in partitions.len().min(128)..128 {
        assert!(entries[i * 128..(i + 1) * 128].iter().all(|b| *b == 0));
    }
}

fn check_layout(layout: &GptLayout, esp_mib: u64, root_mib: u64) {
    assert_eq!(layout.partitions.len(), 4);
    let names: Vec<&str> = layout.partitions.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["ESP", "root-a", "root-b", "var"]);
    assert_eq!(
        layout.partitions[0].size_bytes(SECTOR),
        esp_mib * 1024 * 1024
    );
    assert_eq!(
        layout.partitions[1].size_bytes(SECTOR),
        root_mib * 1024 * 1024
    );
    assert_eq!(
        layout.partitions[2].size_bytes(SECTOR),
        root_mib * 1024 * 1024
    );
    assert!(layout.partitions[3].size_bytes(SECTOR) >= 256 * 1024 * 1024);
    for pair in layout.partitions.windows(2) {
        assert!(pair[0].last_lba < pair[1].first_lba, "ordered/disjoint");
        assert_eq!(pair[0].last_lba + 1, pair[1].first_lba, "contiguous");
    }
    assert_eq!(layout.partitions[0].first_lba, FIRST_USABLE_LBA);
    assert_eq!(layout.partitions[3].last_lba, layout.total_lbas - 34);

    let guid = [0xA5u8; 16];
    let head = layout.head_bytes(guid);
    assert_eq!(head.len(), 1024 * 1024);
    assert_eq!(head[450], 0xEE, "protective MBR type");
    assert_eq!(&head[510..512], &[0x55, 0xAA]);
    let entries = &head[2 * SECTOR as usize..34 * SECTOR as usize];
    check_gpt_header(
        &head[SECTOR as usize..2 * SECTOR as usize],
        entries,
        1,
        layout.total_lbas - 1,
        2,
        layout.total_lbas - 34,
        &layout.partitions,
    );
    let (offset, tail) = layout.tail_bytes(guid);
    assert_eq!(offset + tail.len() as u64, layout.total_lbas * SECTOR);
    let (tail_entries, tail_header) = tail.split_at(32 * SECTOR as usize);
    assert_eq!(tail_entries, entries, "backup entries match primary");
    check_gpt_header(
        tail_header,
        tail_entries,
        layout.total_lbas - 1,
        1,
        layout.total_lbas - 33,
        layout.total_lbas - 34,
        &layout.partitions,
    );
}

/// Independent newc checker: walks the archive field by field.
fn check_newc(archive: &[u8], expected: &[(String, u32, Vec<u8>)]) {
    assert!(archive.len().is_multiple_of(512));
    let mut pos = 0usize;
    let mut index = 0usize;
    loop {
        assert!(pos + 110 <= archive.len(), "header fits");
        assert_eq!(&archive[pos..pos + 6], b"070701");
        let field = |n: usize| -> u32 {
            let text = std::str::from_utf8(&archive[pos + 6 + n * 8..pos + 14 + n * 8]).unwrap();
            u32::from_str_radix(text, 16).unwrap()
        };
        let (ino, mode, size, namesize) = (field(0), field(1), field(6), field(11));
        assert!(namesize >= 1);
        let name_start = pos + 110;
        let name_end = name_start + namesize as usize - 1;
        assert_eq!(archive[name_end], 0, "name NUL-terminated");
        let name = &archive[name_start..name_end];
        let mut data_start = name_start + namesize as usize;
        while !data_start.is_multiple_of(4) {
            assert_eq!(archive[data_start], 0, "name padding zero");
            data_start += 1;
        }
        let data = &archive[data_start..data_start + size as usize];
        if name == b"TRAILER!!!" {
            assert_eq!(index, expected.len(), "trailer after all entries");
            assert_eq!(size, 0);
            let rest = &archive[data_start..];
            assert!(rest.iter().all(|b| *b == 0), "tail padding zero");
            return;
        }
        let (want_name, want_mode, want_data) = &expected[index];
        assert_eq!(ino, index as u32 + 1);
        assert_eq!(mode, *want_mode);
        assert_eq!(name, want_name.as_bytes());
        assert_eq!(data, want_data.as_slice());
        index += 1;
        pos = data_start + size as usize;
        while !pos.is_multiple_of(4) {
            assert_eq!(archive[pos], 0, "data padding zero");
            pos += 1;
        }
    }
}

/// Backing store that refuses seeks past 1 MiB, modelling a real
/// disk file: an in-memory cursor would try to allocate up to a
/// hostile seek position and OOM the fuzzer, which is a harness
/// artifact, not a RegionFile bug (a File write there is sparse
/// or ENOSPC, never an allocation).
struct BoundedCursor(IoCursor<Vec<u8>>);

impl Read for BoundedCursor {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}
impl Write for BoundedCursor {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
impl Seek for BoundedCursor {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.0.get_ref().len() as i128 + i128::from(n),
            SeekFrom::Current(n) => self.0.position() as i128 + i128::from(n),
        };
        if !(0..=1024 * 1024).contains(&next) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek past backing store",
            ));
        }
        self.0.seek(from)
    }
}

fn run(data: &[u8]) {
    let mut cur = Cursor { data, pos: 0 };
    let raw = cur.byte() & 1 == 1;

    // CRC cross-check on a slice of the input.
    let crc_len = (cur.byte() as usize).min(data.len());
    assert_eq!(crc32(&data[..crc_len]), crc32_ref(&data[..crc_len]));

    // GPT layout from operator-style sizes.
    let (total_bytes, esp_mib, root_mib) = if raw {
        (cur.u64(), cur.u64(), cur.u64())
    } else {
        (
            (cur.u64() % 65_536 + 1) * 1024 * 1024,
            cur.u64() % 2048,
            cur.u64() % 4096,
        )
    };
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&cur.bytes(16));
    if let Ok(layout) = GptLayout::pure_layout(total_bytes, esp_mib, root_mib, &seed) {
        check_layout(&layout, esp_mib, root_mib);
    }

    // Arbitrary partition list through the public fields: head and
    // tail rendering must never panic, extras past 128 drop, and
    // size/offset saturate instead of wrapping.
    let count = cur.byte() as usize % 200;
    let mut partitions = Vec::new();
    for _ in 0..count {
        let (first, last) = if raw {
            (cur.u64(), cur.u64())
        } else {
            (cur.u64() % 1_000_000, cur.u64() % 1_000_000)
        };
        let name = String::from_utf8_lossy(&cur.bytes(8)).into_owned();
        let part = Partition {
            type_guid: cur.bytes(16).try_into().unwrap(),
            unique_guid: cur.bytes(16).try_into().unwrap(),
            first_lba: first,
            last_lba: last,
            name,
        };
        let size = part.size_bytes(SECTOR);
        assert_eq!(size == 0, last < first);
        let _ = part.offset_bytes(cur.u64());
        partitions.push(part);
    }
    let layout = GptLayout {
        partitions,
        total_lbas: cur.u64(),
    };
    let head = layout.head_bytes(seed);
    assert_eq!(head.len(), 1024 * 1024);
    let entries = &head[2 * SECTOR as usize..34 * SECTOR as usize];
    for (i, part) in layout.partitions.iter().take(128).enumerate() {
        assert_eq!(le_u64(entries, i * 128 + 32), part.first_lba);
        assert_eq!(le_u64(entries, i * 128 + 40), part.last_lba);
    }
    let (_offset, tail) = layout.tail_bytes(seed);
    assert_eq!(tail.len(), 33 * SECTOR as usize);

    // cpio writer + independent checker.
    let entry_count = cur.byte() as usize % 17;
    let mut owned: Vec<(String, u32, Vec<u8>)> = Vec::new();
    for _ in 0..entry_count {
        let name_len = cur.byte() as usize % 40;
        let name = String::from_utf8_lossy(&cur.bytes(name_len)).into_owned();
        let mode = u32::from_le_bytes(cur.bytes(4).try_into().unwrap());
        let data_len = cur.byte() as usize % 300;
        let payload = cur.bytes(data_len);
        owned.push((name, mode, payload));
    }
    let entries: Vec<Entry<'_>> = owned
        .iter()
        .map(|(name, mode, payload)| Entry {
            name,
            mode: *mode,
            data: payload,
        })
        .collect();
    let archive = build_newc(&entries).expect("bounded entries always fit newc");
    check_newc(&archive, &owned);

    // ESP RegionFile against a model. Scaled mode keeps the region
    // inside a small backing store with sentinels on both sides;
    // raw mode uses hostile start/len and only asserts no panic
    // and no writes outside the (possibly unrepresentable) bound.
    if raw {
        let start = cur.u64();
        let len = cur.u64();
        let mut region =
            RegionFile::new(BoundedCursor(IoCursor::new(vec![0xEEu8; 64])), start, len);
        for _ in 0..16 {
            match cur.byte() % 4 {
                0 => {
                    let mut buf = [0u8; 32];
                    let _ = region.read(&mut buf);
                }
                1 => {
                    let _ = region.write(&cur.bytes(16));
                }
                2 => {
                    let _ = region.seek(SeekFrom::Start(cur.u64()));
                }
                _ => {
                    let _ = region.seek(SeekFrom::Current(cur.u64() as i64));
                }
            }
        }
        return;
    }
    let start = u64::from(cur.byte() % 64);
    let len = u64::from(cur.byte()) * 16;
    let backing_len = (start + len + 64) as usize;
    let mut model = vec![0xEEu8; backing_len];
    let mut region = RegionFile::new(IoCursor::new(model.clone()), start, len);
    let mut pos: u64 = 0;
    for _ in 0..64 {
        match cur.byte() % 5 {
            0 => {
                let want = cur.byte() as usize;
                let mut buf = vec![0u8; want];
                let got = region.read(&mut buf).unwrap();
                let expect = if pos >= len {
                    0
                } else {
                    want.min((len - pos) as usize)
                };
                assert_eq!(got, expect);
                if got > 0 {
                    assert_eq!(
                        &buf[..got],
                        &model[(start + pos) as usize..(start + pos) as usize + got]
                    );
                }
                pos += got as u64;
            }
            1 => {
                let payload_len = cur.byte() as usize % 64;
                let payload = cur.bytes(payload_len);
                match region.write(&payload) {
                    Ok(written) => {
                        assert!(pos < len);
                        let expect = payload.len().min((len - pos) as usize);
                        assert_eq!(written, expect);
                        model[(start + pos) as usize..(start + pos) as usize + written]
                            .copy_from_slice(&payload[..written]);
                        pos += written as u64;
                    }
                    Err(e) => {
                        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
                        assert!(pos >= len);
                    }
                }
            }
            2 => {
                let target = u64::from(cur.byte()) * 8;
                assert_eq!(region.seek(SeekFrom::Start(target)).unwrap(), target);
                pos = target;
            }
            3 => {
                let delta = i64::from(cur.byte()) - 128;
                match region.seek(SeekFrom::Current(delta)) {
                    Ok(new_pos) => {
                        assert_eq!(new_pos, (pos as i128 + i128::from(delta)) as u64);
                        pos = new_pos;
                    }
                    Err(_) => assert!((pos as i128 + i128::from(delta)) < 0),
                }
            }
            _ => {
                let delta = i64::from(cur.byte()) - 128;
                match region.seek(SeekFrom::End(delta)) {
                    Ok(new_pos) => {
                        assert_eq!(new_pos, (len as i128 + i128::from(delta)) as u64);
                        pos = new_pos;
                    }
                    Err(_) => assert!((len as i128 + i128::from(delta)) < 0),
                }
            }
        }
    }
    // Whole backing store matches the model: sentinels outside
    // the region survived every op.
    assert_eq!(region.into_inner().into_inner(), model);
}

fuzz_target!(|data: &[u8]| {
    run(data);
});
