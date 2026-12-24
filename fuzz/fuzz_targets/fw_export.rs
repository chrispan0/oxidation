#![no_main]
//! Firewall zone export parser: operator-supplied files that become
//! firewalld rules; a panic or wrong accept changes packet policy.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = oxidation_fw::parse_export(text);
    }
});
