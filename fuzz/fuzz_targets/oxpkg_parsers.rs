#![no_main]
//! oxpkg extra repository parsers: the signed index/manifest a
//! hostile or compromised repository serves, the trusted-keys
//! file, the repository base URL, and the HTTP response framing
//! under them. A panic is a client crash before verification; a
//! wrong accept is an unsigned-package path, so the signed
//! parsers run under a fixed test key and any accept must also
//! parse structurally. The `*_body_unverified` parses exist for
//! this target: a signature gate alone would reject mutated
//! inputs before the body parser ever runs.
use libfuzzer_sys::fuzz_target;
use oxpkg::{
    parse_index_body_unverified, parse_manifest_body_unverified, parse_pubkeys, parse_signed_index,
    parse_signed_manifest, read_response, Url,
};
use std::io::Cursor;

/// Public half of the unit-test fixture key (signing seed
/// `[42u8; 32]` in crates/oxpkg/src/extra.rs tests). Test-only;
/// the signed corpus seeds verify under it.
const TEST_PUBKEY: [u8; 32] = [
    25, 127, 107, 35, 225, 108, 133, 50, 198, 171, 200, 56, 250, 205, 94, 167, 137, 190, 12, 118,
    178, 146, 3, 52, 3, 155, 250, 139, 61, 54, 141, 97,
];

fuzz_target!(|data: &[u8]| {
    // Raw bytes: HTTP response framing under a tight cap; an
    // accepted body must never exceed the cap it was read with.
    let mut stream = Cursor::new(data);
    if let Ok(response) = read_response(&mut stream, 64 * 1024) {
        assert!(response.body.len() <= 64 * 1024);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_index_body_unverified(text);
        let _ = parse_manifest_body_unverified(text);
        if let Ok(keys) = parse_pubkeys(text) {
            assert!(keys.len() <= 16, "trusted-key list unbounded");
        }
        if parse_signed_index(text, &TEST_PUBKEY).is_ok() {
            // Verified implies the signed part parses structurally.
            let signed = text.rsplit_once("signature=").unwrap().0;
            assert!(parse_index_body_unverified(signed).is_ok());
        }
        if parse_signed_manifest(text, &TEST_PUBKEY).is_ok() {
            let signed = text.rsplit_once("signature=").unwrap().0;
            assert!(parse_manifest_body_unverified(signed).is_ok());
        }
        if let Ok(url) = Url::parse_base(text) {
            // Accepted base URLs are always https with no query to
            // leak; joins and redirects stay https or refuse.
            assert!(url.redacted().starts_with("https://"));
            assert!(!url.redacted().contains('?'));
            let _ = url.join("index.txt");
            if let Ok(target) = url.resolve_redirect(text) {
                assert!(target.redacted().starts_with("https://"));
            }
        }
    }
});
