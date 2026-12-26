#![no_main]
//! Supervisor parsers: unit files, sd_notify payloads (socket input
//! from services), the control-socket line protocol, and the
//! pre-auth console getty's capped line reader + shadow parser.
use libfuzzer_sys::fuzz_target;
use oxidation_init::console_auth::{read_console_line, ConsoleLine, ConsoleShadow};

fuzz_target!(|data: &[u8]| {
    let _ = oxidation_init::notify::parse_notify(data);
    let _ = oxidation_init::control::parse_control_line(data);
    // Getty line reader at a small cap so generated input
    // reaches the refusal paths: an accepted line is within
    // the cap and carries no newline; over-long and non-UTF-8
    // lines are refused whole and consumed, so reading always
    // terminates in EOF and never hands back a truncated or
    // lossy prefix. No verify here: Argon2 cost would starve
    // the fuzzer, and the reader is the untrusted-input part.
    let cap = 32;
    let mut reader = std::io::Cursor::new(data);
    loop {
        match read_console_line(&mut reader, cap) {
            Ok(ConsoleLine::Line(line)) => {
                assert!(line.len() <= cap, "line over cap: {}", line.len());
                assert!(!line.contains('\n'));
            }
            Ok(ConsoleLine::TooLong | ConsoleLine::InvalidUtf8) => {}
            Ok(ConsoleLine::Eof) => break,
            Err(error) => panic!("cursor read failed: {error}"),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = oxidation_init::unit::parse_unit("fuzz.service", text);
        let _ = oxidation_init::spec::parse(text);
        let _ = oxidation_init::timer::parse_timer("fuzz.timer", text);
        let _ = oxidation_init::condition::parse_condition("ConditionPathExists", text);
        if let Ok(shadow) = ConsoleShadow::parse(text) {
            assert!(shadow.users().len() <= 32);
            assert!(shadow.users().iter().all(|user| user.len() <= 32));
        }
    }
});
