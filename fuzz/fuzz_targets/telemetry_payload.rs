#![no_main]
//! Network-facing: the public telemetry receiver parses exactly these
//! shapes from unauthenticated POST bodies. A panic here is a remote
//! crash of the receiver; a wrong accept is a privacy bug.
use libfuzzer_sys::fuzz_target;
use oxidation_telemetry::{parse_delete_json, Config, Payload, Store};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(payload) = Payload::from_json(text) {
            // Round-trip invariant: anything accepted must re-serialize
            // and re-parse to an accepted payload.
            let json = payload.to_json();
            assert!(Payload::from_json(&json).is_ok());
            let mut store = Store::new(90);
            store.ingest(payload, 100);
            let lines = store.to_lines();
            assert!(Store::from_lines(&lines, 90).is_ok());
        }
        let _ = parse_delete_json(text);
        let _ = Config::parse(text);
        let _ = Store::from_lines(text, 90);
    }
});
