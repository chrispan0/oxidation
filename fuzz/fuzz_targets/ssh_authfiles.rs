#![no_main]
//! authorized_keys / trusted-CA parsers. Invariant: unknown options
//! or malformed lines reject the whole file (fail closed), never
//! widen; accepted keys are Ed25519-only with bounded restrictions.
use libfuzzer_sys::fuzz_target;
use oxidation_ssh::authorized::{parse_authorized_keys, parse_trusted_ca_keys};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(parsed) = parse_authorized_keys(text) {
        for key in &parsed.keys {
            assert!(!key.key_b64.is_empty());
            if let Some(command) = &key.restrictions.forced_command {
                assert!(command.len() <= 4096);
            }
        }
    }
    let _ = parse_trusted_ca_keys(text);
});
