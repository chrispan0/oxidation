#![no_main]
//! Monitor/worker claim wire parser + monitor decision. Invariant:
//! a claim is approved only when its fingerprint is in the monitor's
//! authorized set; a worker can never self-approve, and replaying a
//! consumed connection id never approves twice.
use libfuzzer_sys::fuzz_target;
use oxidation_ssh::privsep::{Monitor, WorkerClaim};
use std::path::PathBuf;

const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(claim) = WorkerClaim::from_wire(text.trim()) else {
        return;
    };
    // Round-trip: anything the parser accepts must re-serialize and
    // re-parse to itself.
    assert_eq!(WorkerClaim::from_wire(&claim.to_wire()).unwrap(), claim);
    let mut monitor = Monitor::new(
        [FP.to_string()],
        1000,
        1000,
        PathBuf::from("/var/home/admin"),
    );
    if let Ok(spec) = monitor.decide(&claim, false, 1_000) {
        assert_eq!(spec.fingerprint, FP, "approved a fingerprint not authorized");
        assert_ne!(spec.uid, 0, "approved a root session");
        spec.validate().unwrap();
        // Replay must never approve again.
        assert!(monitor.decide(&claim, false, 1_000).is_err());
    }
});
