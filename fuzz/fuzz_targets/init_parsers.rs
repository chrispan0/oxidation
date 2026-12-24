#![no_main]
//! Supervisor parsers: unit files, sd_notify payloads (socket input
//! from services), and the control-socket line protocol.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = oxidation_init::notify::parse_notify(data);
    let _ = oxidation_init::control::parse_control_line(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = oxidation_init::unit::parse_unit("fuzz.service", text);
        let _ = oxidation_init::spec::parse(text);
        let _ = oxidation_init::timer::parse_timer("fuzz.timer", text);
        let _ = oxidation_init::condition::parse_condition("ConditionPathExists", text);
    }
});
