//! Initramfs (newc cpio) writer, pure Rust.
//!
//! The Pure initramfs is tiny: the Rust init binary, the cloud-init
//! subset binary, and marker files. Writing newc ourselves removes the
//! `cpio`/`find` shell pipeline from the product path (proof harnesses
//! may still use them, the shipped builder does not).

pub struct Entry<'a> {
    pub name: &'a str,
    pub mode: u32,
    pub data: &'a [u8],
}

fn header(name: &str, mode: u32, size: u32, ino: u32) -> Vec<u8> {
    // newc: 110-byte ASCII header, fields are 8-digit hex.
    let fields = [
        ino,  // ino
        mode, // mode
        0,    // uid
        0,    // gid
        1,    // nlink
        0,    // mtime (reproducible)
        size,
        0,                     // devMajor
        0,                     // devMinor
        0,                     // rdevMajor
        0,                     // rdevMinor
        name.len() as u32 + 1, // namesize incl NUL (checked by caller)
        0,                     // check
    ];
    let mut out = Vec::with_capacity(110 + name.len() + 1);
    out.extend_from_slice(b"070701");
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

/// Build an uncompressed newc archive. The kernel accepts uncompressed
/// initramfs; compression (zstd, Rust crate) is a size optimisation for
/// the release builder, not a correctness requirement.
///
/// newc header fields are 32-bit: an entry whose data or name does
/// not fit, or more entries than the ino field holds, is an error
/// rather than a silently truncated (corrupt) archive.
pub fn build_newc(entries: &[Entry<'_>]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let ino = u32::try_from(i + 1)
            .map_err(|_| "too many initramfs entries for newc ino field".to_string())?;
        let size = u32::try_from(entry.data.len()).map_err(|_| {
            format!(
                "initramfs entry {} is {} bytes, over the newc 4 GiB field limit",
                entry.name,
                entry.data.len()
            )
        })?;
        // namesize includes the terminating NUL, so the name itself
        // must leave room for it in the u32 field.
        if entry.name.len() >= u32::MAX as usize {
            return Err(format!(
                "initramfs entry name is {} bytes, over the newc field limit",
                entry.name.len()
            ));
        }
        out.extend_from_slice(&header(entry.name, entry.mode, size, ino));
        out.extend_from_slice(entry.data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out.extend_from_slice(&header("TRAILER!!!", 0, 0, 0));
    while out.len() % 512 != 0 {
        out.push(0);
    }
    Ok(out)
}

pub const MODE_FILE: u32 = 0o100_644;
pub const MODE_EXEC: u32 = 0o100_755;
pub const MODE_DIR: u32 = 0o040_755;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_has_magic_and_trailer() {
        let archive = build_newc(&[
            Entry {
                name: "init",
                mode: MODE_EXEC,
                data: b"ELF",
            },
            Entry {
                name: "etc/marker",
                mode: MODE_FILE,
                data: b"a",
            },
        ])
        .unwrap();
        assert_eq!(&archive[0..6], b"070701");
        assert!(archive.windows(10).any(|w| w == b"TRAILER!!!"));
        assert_eq!(archive.len() % 512, 0);
    }
    #[test]
    fn empty_archive_is_just_the_trailer() {
        let archive = build_newc(&[]).unwrap();
        assert_eq!(&archive[0..6], b"070701");
        assert!(archive.windows(10).any(|w| w == b"TRAILER!!!"));
        assert_eq!(archive.len() % 512, 0);
    }
}
