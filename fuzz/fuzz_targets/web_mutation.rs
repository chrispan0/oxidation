#![no_main]
//! Network-facing: oxidation-web mutation bodies and the allowlist
//! file that gates them. Strict shape parser; must never panic and
//! never accept trailing/duplicate-key shapes.
use libfuzzer_sys::fuzz_target;
use oxidation_web::mutations::{parse_allowlist, parse_mutation_body};

fuzz_target!(|data: &[u8]| {
    let _ = parse_mutation_body(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_allowlist(text);
    }
});
