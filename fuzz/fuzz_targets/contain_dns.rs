#![no_main]
//! Compose service-name DNS: arbitrary packets must never panic
//! the gateway resolver, and answers must stay inside the
//! project zone (no upstream, no rebinding).
use libfuzzer_sys::fuzz_target;
use oxidation_contain::dns::{answer_query, DnsZone};
use std::net::Ipv4Addr;

fuzz_target!(|data: &[u8]| {
    let zone = DnsZone {
        project: "demo".into(),
        gateway: Ipv4Addr::new(10, 99, 77, 1),
        services: vec![
            ("web".into(), Ipv4Addr::new(10, 99, 77, 2)),
            ("cache".into(), Ipv4Addr::new(10, 99, 77, 3)),
        ],
    };
    if let Some(response) = answer_query(&zone, data) {
        // RA never set: this resolver does not recurse.
        assert_eq!(response[3] & 0x80, 0);
        // Any A answer present is a project address.
        let ancount = u16::from_be_bytes([response[6], response[7]]);
        if ancount > 0 {
            assert_eq!(&response[response.len() - 4..response.len() - 1], &[10, 99, 77]);
        }
    }
});
