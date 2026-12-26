#![no_main]
//! oxidation-net wire parsers: the DHCPv4 packet codec, the DNS
//! stub-resolver response parser, and the rtnetlink ACK / MAC
//! parsers. These eat hostile-network bytes (a rogue DHCP server,
//! a spoofed DNS answer) or kernel replies, so arbitrary input
//! must never panic, and anything accepted must round-trip or
//! satisfy the parser's stated invariants.
use libfuzzer_sys::fuzz_target;
use oxidation_net::dhcp::{opt, Packet, MAX_PACKET_BYTES};
use oxidation_net::dns::{build_query, parse_response, valid_name, RecordType};
use oxidation_net::link::{parse_ack, parse_mac};

fuzz_target!(|data: &[u8]| {
    // DHCP: an accepted packet re-encodes to a packet that decodes
    // to itself (options are length-checked on decode, so encode
    // never truncates one), and every typed accessor is total.
    if let Ok(packet) = Packet::decode(data) {
        assert!(data.len() <= MAX_PACKET_BYTES);
        assert!(!packet.options.contains_key(&opt::PAD));
        assert!(!packet.options.contains_key(&opt::END));
        for value in packet.options.values() {
            assert!(value.len() <= 255);
        }
        let _ = packet.message_type();
        let _ = packet.option_ipv4(opt::SUBNET_MASK);
        let _ = packet.option_ipv4_list(opt::ROUTER);
        let _ = packet.option_ipv4_list(opt::DNS);
        let _ = packet.option_u32(opt::LEASE_TIME);
        if let Some(domain) = packet.option_string(opt::DOMAIN) {
            assert!(domain.len() <= 253);
            assert!(!domain.chars().any(char::is_whitespace));
        }
        let round_tripped = Packet::decode(&packet.encode()).expect("re-encoded packet decodes");
        assert_eq!(round_tripped, packet);
    }

    // DNS: drive the response parser with the packet's own id so
    // mutated seeds reach the record walk instead of dying at the
    // id check, across the record types the stub understands.
    let id = if data.len() >= 2 {
        u16::from_be_bytes([data[0], data[1]])
    } else {
        0x1234
    };
    for record_type in [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Txt,
        RecordType::Srv,
    ] {
        if let Ok(response) = parse_response(data, id, "example.com", record_type) {
            assert_eq!(response.id, id);
            for record in response.answers.iter().chain(&response.authorities) {
                assert!(record.name.len() <= 255);
            }
        }
    }
    // Name validation / query building over lossy text.
    let text = String::from_utf8_lossy(&data[..data.len().min(300)]);
    if valid_name(&text) {
        assert!(build_query(id, &text, RecordType::A).is_ok());
    }

    // Netlink ACK: with the packet's own sequence number (bytes
    // 8..12, native endian as on the wire) and a fixed one. A
    // short NLMSG_ERROR must be an error, never a panic.
    let seq = if data.len() >= 12 {
        u32::from_ne_bytes([data[8], data[9], data[10], data[11]])
    } else {
        7
    };
    let _ = parse_ack(data, seq);
    let _ = parse_ack(data, 7);
    let _ = parse_mac(&text);
});
