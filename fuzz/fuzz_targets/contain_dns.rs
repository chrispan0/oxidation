#![no_main]
//! Compose service-name DNS: arbitrary packets must never panic
//! the gateway resolver, and answers must stay inside the
//! project zone (no upstream, no rebinding).
use libfuzzer_sys::fuzz_target;
use oxidation_contain::dns::{answer_query, DnsZone};
use std::net::{Ipv4Addr, Ipv6Addr};

fuzz_target!(|data: &[u8]| {
    let zone = DnsZone {
        project: "demo".into(),
        gateway: Ipv4Addr::new(10, 99, 77, 1),
        gateway6: Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, 1),
        services: vec![
            (
                "web".into(),
                Ipv4Addr::new(10, 99, 77, 2),
                Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, 2),
            ),
            (
                "cache".into(),
                Ipv4Addr::new(10, 99, 77, 3),
                Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, 3),
            ),
        ],
    };
    if let Some(response) = answer_query(&zone, data) {
        // RA never set: this resolver does not recurse.
        assert_eq!(response[3] & 0x80, 0);
        // Any answer present is a project address: A answers end
        // in 10.99.77.x, AAAA answers carry the fd10:9977::/64 ULA.
        let ancount = u16::from_be_bytes([response[6], response[7]]);
        if ancount > 0 {
            let v4 = response.ends_with(&[10, 99, 77, 1])
                || response.ends_with(&[10, 99, 77, 2])
                || response.ends_with(&[10, 99, 77, 3]);
            let ula = [0xfd, 0x10, 0x99, 0x77];
            let v6 = response.windows(4).any(|w| w == ula);
            assert!(v4 || v6, "answer outside project zone: {response:?}");
        }
    }
});
