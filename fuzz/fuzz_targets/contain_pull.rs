#![no_main]
//! oxidation-contain registry + compose parsers: the OCI
//! manifest/index/image-config JSON a (possibly hostile or
//! compromised) registry serves, the image reference and
//! compose YAML an operator supplies, and the rtnetlink ACK
//! parser compose networking reads kernel replies with.
//! Arbitrary input must never panic, and anything accepted
//! must satisfy the parser's stated invariants (digest shape,
//! platform selection never picks an attestation, canonical
//! references re-parse to themselves, compose start order
//! covers every service exactly once).
//!
//! Not covered here: https.rs response framing. It is private
//! behind the `https` feature, and pulling rustls into the
//! fuzz audit surface (or widening the API for fuzzing) is a
//! bigger change than this slice; the pull core above is the
//! zero-dependency half every registry byte reaches first.
use libfuzzer_sys::fuzz_target;
use oxidation_contain::compose::{parse_compose, parse_image_config, MAX_SERVICES};
use oxidation_contain::netlink::{parse_ack, parse_link_index};
use oxidation_contain::pull::{parse_index, parse_manifest, select_platform, Descriptor, ImageRef};

fn assert_digest(descriptor: &Descriptor) {
    let hex = descriptor
        .digest
        .strip_prefix("sha256:")
        .expect("accepted descriptor digest is sha256");
    assert_eq!(hex.len(), 64);
    assert!(hex
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
}

fuzz_target!(|data: &[u8]| {
    // Registry JSON: manifest + index + image config all run
    // over the same bytes; mutated seeds reach whichever
    // shape they are closest to.
    if let Ok(manifest) = parse_manifest(data) {
        assert_digest(&manifest.config);
        for layer in &manifest.layers {
            assert_digest(layer);
        }
    }
    if let Ok(entries) = parse_index(data) {
        for entry in &entries {
            assert_digest(&entry.descriptor);
        }
        if let Ok(selected) = select_platform(&entries, "linux", "amd64") {
            assert!(!selected.is_attestation);
            assert_eq!(selected.os, "linux");
            assert_eq!(selected.arch, "amd64");
        }
    }
    let _ = parse_image_config(data);

    // Operator text: image reference (canonical form must
    // re-parse to the same reference) and compose YAML.
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    if let Ok(reference) = ImageRef::parse(&text) {
        let reparsed =
            ImageRef::parse(&reference.canonical()).expect("canonical image reference re-parses");
        assert_eq!(reparsed, reference);
    }
    if let Ok(file) = parse_compose(&text) {
        assert!(!file.services.is_empty());
        assert!(file.services.len() <= MAX_SERVICES);
        let order = file.start_order().expect("parsed compose orders");
        assert_eq!(order.len(), file.services.len());
        assert!(file.volumes.len() <= 256);
        for service in &file.services {
            // Per-service list caps (bounded diagnostics/work).
            assert!(service.ports.len() <= 256);
            assert!(service.volumes.len() <= 256);
            assert!(service.environment.len() <= 512);
            assert!(service.depends_on.len() <= MAX_SERVICES);
            assert!(service.command.as_ref().is_none_or(|c| c.len() <= 256));
            assert!(ImageRef::parse(&service.image).is_ok());
            // Every dependency starts before its dependent.
            let position = order.iter().position(|n| n == &service.name).unwrap();
            for dep in &service.depends_on {
                let dep_position = order.iter().position(|n| n == dep).unwrap();
                assert!(dep_position < position);
            }
        }
    }

    // Kernel replies: with the packet's own sequence number
    // (bytes 8..12, native endian as on the wire) and a fixed
    // one. A hostile length or i32::MIN error field must be
    // an error, never a panic.
    let seq = if data.len() >= 12 {
        u32::from_ne_bytes([data[8], data[9], data[10], data[11]])
    } else {
        7
    };
    let _ = parse_ack(data, seq);
    let _ = parse_ack(data, 7);
    let _ = parse_link_index(data, seq);
});
