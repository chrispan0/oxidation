#![no_main]
//! Hostile-FAT parsing: the exact entry points Pure uses on an
//! ESP it did not just format. `oxidation-abupdate` reads/writes
//! `EFI/oxidation/slot.conf` through `read_esp_file` /
//! `write_esp_file`, which pre-validate the BPB
//! (`validate_fat_boot_sector`: claimed volume fits the region,
//! FAT large enough for the cluster count, root/active-FAT
//! indices in range) and then hand the image to fatfs. Until now
//! fatfs was kept out of this audit surface; this target puts it
//! in, because a tampered ESP is precisely the input the updater
//! parses. Arbitrary images/mutations must never panic, hang
//! (libFuzzer timeout), or return a file larger than the region.
//!
//! Input: a mode byte. Mode 0 is a raw image (refusal paths and
//! whatever fatfs makes of a mutated BPB). Mode 1 starts from a
//! valid formatted 64 MiB FAT32 ESP (sparse in-memory store, so
//! cloning it per iteration is cheap), applies up to 64 byte
//! mutations biased to the boot/FAT/root-dir area, then performs
//! one read/write op. Mode 2 is the unmutated template and
//! asserts the write/read round-trip is exact.
use libfuzzer_sys::fuzz_target;
use oxidation_pure::esp::{
    format_esp, read_esp_file, validate_fat_boot_sector, write_esp_file, RegionFile,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::OnceLock;

const REGION_LEN: u64 = 64 * 1024 * 1024;
const PAGE: u64 = 4096;
const SLOT: &str = "EFI/oxidation/slot.conf";
const BOOT: &str = "EFI/BOOT/BOOTX64.EFI";

/// Sparse backing store: only touched 4 KiB pages exist, so a
/// 64 MiB FAT32 template clones cheaply per iteration.
#[derive(Clone)]
struct Sparse {
    len: u64,
    pages: BTreeMap<u64, Box<[u8; PAGE as usize]>>,
    pos: u64,
}

impl Sparse {
    fn new(len: u64) -> Self {
        Sparse {
            len,
            pages: BTreeMap::new(),
            pos: 0,
        }
    }
    fn peek(&self, at: u64, out: &mut [u8]) {
        for (i, slot) in out.iter_mut().enumerate() {
            let offset = at + i as u64;
            *slot = self
                .pages
                .get(&(offset / PAGE))
                .map_or(0, |page| page[(offset % PAGE) as usize]);
        }
    }
    fn poke(&mut self, at: u64, xor: u8) {
        if at >= self.len {
            return;
        }
        let page = self
            .pages
            .entry(at / PAGE)
            .or_insert_with(|| Box::new([0u8; PAGE as usize]));
        page[(at % PAGE) as usize] ^= xor;
    }
}

impl Read for Sparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.peek(self.pos, &mut buf[..want]);
        self.pos += want as u64;
        Ok(want)
    }
}

impl Write for Sparse {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "sparse full"));
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        for (i, &byte) in buf[..want].iter().enumerate() {
            let offset = self.pos + i as u64;
            let page = self
                .pages
                .entry(offset / PAGE)
                .or_insert_with(|| Box::new([0u8; PAGE as usize]));
            page[(offset % PAGE) as usize] = byte;
        }
        self.pos += want as u64;
        Ok(want)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for Sparse {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.len as i128 + i128::from(n),
            SeekFrom::Current(n) => self.pos as i128 + i128::from(n),
        };
        self.pos = u64::try_from(next)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek out of range"))?;
        Ok(self.pos)
    }
}

/// Shared handle so the template can be built through the
/// consuming esp wrappers and still be recovered afterwards.
#[derive(Clone)]
struct Shared(Rc<RefCell<Sparse>>);

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.borrow_mut().read(buf)
    }
}
impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Seek for Shared {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.0.borrow_mut().seek(from)
    }
}

fn region(store: Sparse) -> RegionFile<Shared> {
    RegionFile::new(Shared(Rc::new(RefCell::new(store))), 0, REGION_LEN)
}

fn template() -> Sparse {
    static TEMPLATE: OnceLock<Sparse> = OnceLock::new();
    TEMPLATE
        .get_or_init(|| {
            let shared = Shared(Rc::new(RefCell::new(Sparse::new(REGION_LEN))));
            format_esp(RegionFile::new(shared.clone(), 0, REGION_LEN)).expect("template format");
            write_esp_file(
                RegionFile::new(shared.clone(), 0, REGION_LEN),
                SLOT,
                b"active=a\npending=-\ntries=0\n",
            )
            .expect("template slot.conf");
            write_esp_file(
                RegionFile::new(shared.clone(), 0, REGION_LEN),
                BOOT,
                &[0x5Au8; 8192],
            )
            .expect("template boot file");
            let store = shared.0.borrow().clone();
            // The template must be a conforming FAT32 ESP that
            // our own pre-validation accepts.
            let mut boot = [0u8; 512];
            store.peek(0, &mut boot);
            validate_fat_boot_sector(&boot, REGION_LEN).expect("template validates");
            store
        })
        .clone()
}

fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            // Raw hostile image, exactly as supplied.
            let image = &rest[..rest.len().min(2 * 1024 * 1024)];
            if image.len() >= 512 {
                let _ = validate_fat_boot_sector(&image[..512], image.len() as u64);
            }
            let len = image.len() as u64;
            if let Ok(bytes) =
                read_esp_file(RegionFile::new(Cursor::new(image.to_vec()), 0, len), SLOT)
            {
                assert!(bytes.len() as u64 <= len, "read larger than region");
            }
            let _ = write_esp_file(
                RegionFile::new(Cursor::new(image.to_vec()), 0, len),
                SLOT,
                b"active=b\npending=-\ntries=0\n",
            );
        }
        1 => {
            // Mutated valid ESP: BPB/FAT/dir/cluster-chain
            // corruption reaching fatfs through the real entry.
            let mut store = template();
            let count = usize::from(rest.first().copied().unwrap_or(0) % 65);
            let mut at = 1usize;
            for _ in 0..count {
                let Some(chunk) = rest.get(at..at + 5) else {
                    break;
                };
                let offset =
                    u64::from(u32::from_le_bytes(chunk[..4].try_into().unwrap())) % (1536 * 1024);
                store.poke(offset, chunk[4]);
                at += 5;
            }
            let mut boot = [0u8; 512];
            store.peek(0, &mut boot);
            let _ = validate_fat_boot_sector(&boot, REGION_LEN);
            match rest.get(at).copied().unwrap_or(0) % 4 {
                0 => {
                    if let Ok(bytes) = read_esp_file(region(store), SLOT) {
                        assert!(bytes.len() as u64 <= REGION_LEN, "read larger than region");
                    }
                }
                1 => {
                    let _ = write_esp_file(region(store), SLOT, b"active=b\npending=a\ntries=3\n");
                }
                2 => {
                    if let Ok(bytes) = read_esp_file(region(store), BOOT) {
                        assert!(bytes.len() as u64 <= REGION_LEN, "read larger than region");
                    }
                }
                _ => {
                    let _ = write_esp_file(region(store), BOOT, &[0xA5u8; 4096]);
                }
            }
        }
        _ => {
            // Unmutated template: round-trip must be exact.
            let store = template();
            let payload = &rest[..rest.len().min(4096)];
            let shared = Shared(Rc::new(RefCell::new(store)));
            write_esp_file(
                RegionFile::new(shared.clone(), 0, REGION_LEN),
                SLOT,
                payload,
            )
            .expect("clean write");
            let bytes =
                read_esp_file(RegionFile::new(shared, 0, REGION_LEN), SLOT).expect("clean read");
            assert_eq!(bytes, payload, "clean round-trip");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    run(data);
});
