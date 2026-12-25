#![no_main]
//! OCI layer unpacking: tar + gzip parsers fed registry bytes.
//! A signed image can still carry traversal paths, symlink farms
//! and decompression bombs, so both the raw-tar and tar+gzip
//! validation paths are fuzzed with tight caps. Extraction itself
//! writes to disk and is covered by unit tests; the parser and
//! path/type/cap rules it shares with validate_* are what the
//! fuzzer exercises.
use libfuzzer_sys::fuzz_target;
use oxidation_contain::unpack::{validate_layer_gzip, validate_tar, UnpackPolicy};

fuzz_target!(|data: &[u8]| {
    let policy = UnpackPolicy {
        max_entries: 512,
        max_file_bytes: 1024 * 1024,
        max_total_bytes: 4 * 1024 * 1024,
        ..UnpackPolicy::default()
    };
    let _ = validate_tar(data, &policy);
    let _ = validate_layer_gzip(data, &policy);
});
