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

fn header(name: &str, mode: u32, size: usize, ino: u32) -> Vec<u8> {
    // newc: 110-byte ASCII header, fields are 8-digit hex.
    let fields = [
        ino,  // ino
        mode, // mode
        0,    // uid
        0,    // gid
        1,    // nlink
        0,    // mtime (reproducible)
        size as u32,
        0,                       // devMajor
        0,                       // devMinor
        0,                       // rdevMajor
        0,                       // rdevMinor
        (name.len() + 1) as u32, // namesize incl NUL
        0,                       // check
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
pub fn build_newc(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        out.extend_from_slice(&header(
            entry.name,
            entry.mode,
            entry.data.len(),
            i as u32 + 1,
        ));
        out.extend_from_slice(entry.data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out.extend_from_slice(&header("TRAILER!!!", 0, 0, 0));
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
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
        ]);
        assert_eq!(&archive[0..6], b"070701");
        assert!(archive.windows(10).any(|w| w == b"TRAILER!!!"));
        assert_eq!(archive.len() % 512, 0);
    }
}
