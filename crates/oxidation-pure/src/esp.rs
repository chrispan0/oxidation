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
//! wrappers below need the default `esp` feature.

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
#[cfg(feature = "esp")]
pub fn format_esp(region: RegionFile) -> io::Result<()> {
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .volume_label(*b"OXIDATION  ");
    fatfs::format_volume(region, options)
}

/// Write (create or replace) a file on the ESP, creating parent dirs.
/// Paths use `/` separators, e.g. `EFI/BOOT/BOOTX64.EFI`.
#[cfg(feature = "esp")]
pub fn write_esp_file(region: RegionFile, path: &str, bytes: &[u8]) -> io::Result<()> {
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

/// Read a file from the ESP.
#[cfg(feature = "esp")]
pub fn read_esp_file(region: RegionFile, path: &str) -> io::Result<Vec<u8>> {
    let fs = fatfs::FileSystem::new(region, fatfs::FsOptions::new())?;
    let root = fs.root_dir();
    let mut file = root.open_file(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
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
        std::fs::remove_dir_all(&dir).ok();
    }
}
