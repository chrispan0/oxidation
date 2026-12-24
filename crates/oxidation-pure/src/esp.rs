//! ESP access inside a disk image, pure Rust.
//!
//! The ESP is a FAT filesystem (UEFI spec). Formatting and populating it
//! used to need `mkfs.vfat` + `mtools` (C). The `fatfs` crate does both
//! in Rust, so the installer and updater can work on the ESP partition
//! region of a disk image rootlessly, and on a real ESP block device
//! with the same code. This removes the mkfs.vfat/mtools C gap; the
//! remaining formatter gap is ext4 root partitions (`mke2fs -d`).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// A bounded region of a file (one partition inside a disk image),
/// presented as its own Read+Write+Seek device for fatfs.
pub struct RegionFile {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl RegionFile {
    pub fn new(file: File, start: u64, len: u64) -> RegionFile {
        RegionFile {
            file,
            start,
            len,
            pos: 0,
        }
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

impl Read for RegionFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        let read = self.file.read(&mut buf[..want])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl Write for RegionFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "ESP region full",
            ));
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        let written = self.file.write(&buf[..want])?;
        self.pos += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for RegionFile {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.len as i128 + i128::from(n),
            SeekFrom::Current(n) => self.pos as i128 + i128::from(n),
        };
        if next < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = next as u64;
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
pub fn format_esp(region: RegionFile) -> io::Result<()> {
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .volume_label(*b"OXIDATION  ");
    fatfs::format_volume(region, options)
}

/// Write (create or replace) a file on the ESP, creating parent dirs.
/// Paths use `/` separators, e.g. `EFI/BOOT/BOOTX64.EFI`.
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
