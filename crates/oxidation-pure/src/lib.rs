//! Oxidation Pure core-path library.
//!
//! Pure replaces the AlmaLinux/bootc/systemd appliance as the final
//! Oxidation. This crate carries the parts of that path that used to be
//! Anaconda (installer), bootc/OSTree (atomic update/rollback) and
//! cloud-init (first-boot metadata), reimplemented in Rust:
//!
//! - [`gpt`]: pure-Rust GPT partition table writer for the installer.
//! - [`slot`]: A/B slot state shared by bootloader, installer, updater.
//! - [`manifest`]: ed25519-signed update manifests with SHA-256 payloads.
//! - [`esp`]: ESP access inside a disk image: the bounded
//!   `RegionFile` always, FAT formatting/population via fatfs
//!   under the default `esp` feature.
//! - [`cloudinit`]: NoCloud seed + Oracle (OCI) metadata subset.
//! - [`cpio`]: initramfs (newc cpio) writer.
//! - [`firstboot`]: persistent-var identity: first-boot host key
//!   generation (never at build/install time), admin key seeding.
//! - [`seed`]: first-credential seeding for keyless images:
//!   `OXSEED` USB volume (`oxidation-seed.toml`), NoCloud mapping,
//!   applied-once marker, static network config on var.
//! - [`wizard`]: local-console first-boot wizard state machine
//!   (timeout/abort leaves the machine fail-closed).
//! - [`install`]: install core (GPT/ESP/ext4, image file or
//!   whole block device, live-root staging with payload strip).
//! - [`installer_hub`]: Anaconda-style hub-and-spoke installer
//!   TUI offered on live media.
//!
//! Remaining documented C gaps on this path: `mke2fs -d` populates ext4
//! root partitions rootlessly (no mature pure-Rust ext4 formatter yet),
//! and the Linux kernel itself. Everything else here is Rust with zero
//! `unsafe` in Oxidation code (workspace lint denies it).

#![forbid(unsafe_code)]

pub mod cloudinit;
pub mod cpio;
pub mod esp;
pub mod firstboot;
pub mod gpt;
pub mod install;
pub mod installer_hub;
pub mod manifest;
pub mod seed;
pub mod slot;
pub mod wizard;

/// Lowercase hex encoding (no external hex crate needed).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Hex decoding; rejects odd length and non-hex input.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.trim().as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// SHA-256 hex digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex_encode(&sha2::Sha256::digest(bytes))
}
