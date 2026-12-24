#![no_main]
//! Journal export / JSON log parsers: fed file and pipe input that a
//! compromised service could influence.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = oxidation_log::parse_export(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = oxidation_log::parse_json(text);
        let _ = oxidation_log::parse_json_line(text);
    }
});
