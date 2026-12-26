#![no_main]
//! oxidation-contain identity + guard policy parsers: the
//! setuid `newuidmap`/`newgidmap` helper's argument, subuid and
//! passwd parsers (a caller who can talk this parser into a
//! wider mapping owns ids they were never granted), the
//! seccomp/capability allowlist validators, and the compose
//! guard plan encoder. Arbitrary input must never panic, and
//! anything accepted must satisfy the stated invariants:
//! extents positive, in-range and non-overlapping; subordinate
//! ranges positive and in-range; an allowed mapping's endpoints
//! inside granted ranges or the self id; guard batches walk as
//! well-formed nlmsg sequences; accepted syscall/cap names are
//! on their allowlists.
use libfuzzer_sys::fuzz_target;
use oxidation_contain::guard::{encode_guard_remove_batch, GuardApplyPlan};
use oxidation_contain::idmap::{
    extents_allowed, parse_args, sub_ranges, user_name, validate_extents, Extent, Target,
};
use oxidation_contain::{
    render_nft_guard_publish_v6, validate_caps, validate_syscall_names, NetworkGuard, PublishRule,
    DEFAULT_CAPS, KNOWN_SYSCALLS,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn assert_extents_valid(extents: &[Extent]) {
    assert!(!extents.is_empty());
    assert!(extents.len() <= 64);
    assert!(validate_extents(extents).is_ok());
    let mut inside_end = 0u64;
    for extent in extents {
        assert!(extent.count > 0);
        let inside = u64::from(extent.inside);
        let outside = u64::from(extent.outside);
        let count = u64::from(extent.count);
        assert!(inside + count <= u64::from(u32::MAX));
        assert!(outside + count <= u64::from(u32::MAX));
        assert!(inside >= inside_end, "inside ranges overlap/descend");
        inside_end = inside + count;
    }
}

/// Walk an encoded nfnetlink batch: every message length is
/// in-bounds and 4-aligned, and the walk ends exactly at the
/// end of the buffer (no truncated or trailing garbage).
fn assert_batch_well_formed(bytes: &[u8]) {
    assert!(!bytes.is_empty());
    let mut offset = 0usize;
    while offset < bytes.len() {
        assert!(bytes.len() - offset >= 16, "trailing partial nlmsg");
        let len = u32::from_ne_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        assert!(len >= 16, "nlmsg shorter than its header");
        assert_eq!(len % 4, 0, "nlmsg not 4-aligned");
        assert!(len <= bytes.len() - offset, "nlmsg overruns batch");
        offset += len;
    }
    assert_eq!(offset, bytes.len());
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(&data[..data.len().min(8192)]);
    let tokens: Vec<String> = text
        .split_whitespace()
        .take(64)
        .map(|token| token.chars().take(128).collect())
        .collect();
    let token_refs: Vec<&str> = tokens.iter().map(String::as_str).collect();

    // Setuid helper arguments: `pid|fd:N inside outside count...`.
    if let Ok((target, extents)) = parse_args(&tokens) {
        if let Target::Pid(pid) = target {
            assert!(pid > 1);
        }
        assert_extents_valid(&extents);
    }

    // Raw extents straight from the input bytes: validation and
    // authorization must agree with the invariants above even
    // for extents parse_args would never produce.
    let mut raw_extents: Vec<Extent> = Vec::new();
    for chunk in data.as_chunks::<12>().0.iter().take(8) {
        let word = |at: usize| {
            u32::from_ne_bytes([chunk[at], chunk[at + 1], chunk[at + 2], chunk[at + 3]])
        };
        raw_extents.push(Extent {
            inside: word(0),
            outside: word(4),
            count: word(8),
        });
    }
    if validate_extents(&raw_extents).is_ok() {
        assert_extents_valid(&raw_extents);
    }

    // /etc/subuid + /etc/passwd contents for a fixed account.
    let ranges = sub_ranges(&text, "oxidation", 1000);
    for &(start, count) in &ranges {
        assert!(count > 0);
        assert!(u64::from(start) + u64::from(count) <= u64::from(u32::MAX));
    }
    let uid = if data.len() >= 4 {
        u32::from_ne_bytes([data[0], data[1], data[2], data[3]])
    } else {
        1000
    };
    let _ = user_name(&text, uid);
    let _ = user_name(&text, 1000);

    // Authorization: an allowed mapping's first and last outside
    // ids sit inside a granted range or are the self id, and
    // the single self mapping is always allowed.
    let self_id = uid;
    if extents_allowed(&raw_extents, &ranges, self_id) {
        for extent in &raw_extents {
            if extent.count == 0 {
                continue;
            }
            for id in [
                u64::from(extent.outside),
                u64::from(extent.outside) + u64::from(extent.count) - 1,
            ] {
                let granted = id == u64::from(self_id)
                    || ranges.iter().any(|&(start, count)| {
                        u64::from(start) <= id && id < u64::from(start) + u64::from(count)
                    });
                assert!(granted, "allowed extent reaches ungranted id {id}");
            }
        }
    }
    assert!(extents_allowed(
        &[Extent {
            inside: 0,
            outside: self_id,
            count: 1,
        }],
        &[],
        self_id,
    ));

    // Seccomp / capability allowlists: acceptance means every
    // name was on the list (youki silently drops unknown
    // syscalls, so a false accept here is a missing filter).
    if validate_syscall_names(token_refs.iter().copied()).is_ok() {
        for name in &token_refs {
            assert!(KNOWN_SYSCALLS.contains(name));
        }
    }
    if validate_caps(token_refs.iter().copied()).is_ok() {
        for cap in &token_refs {
            assert!(DEFAULT_CAPS.contains(cap));
        }
    }

    // Compose guard plan: operator-supplied table/bridge names
    // (first two tokens) plus policy bits from the input. An
    // accepted plan encodes well-formed batches and renders a
    // ruleset naming its own table.
    let table = tokens
        .first()
        .map_or("oxidation_compose_guard", String::as_str);
    let bridge = tokens.get(1).map_or("oxbr0", String::as_str);
    let bits = data.first().copied().unwrap_or(0);
    let guard = NetworkGuard {
        allow_egress: bits & 1 != 0,
        allow_peer: bits & 2 != 0,
        gateway_dns: bits & 4 != 0,
        gateway_icmp_echo: bits & 8 != 0,
    };
    if let Ok(plan) = GuardApplyPlan::with_table(
        table,
        bridge,
        Ipv4Addr::new(10, 99, 77, 1),
        Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, 1),
        guard,
    ) {
        // A validated plan always encodes: table/bridge names
        // are length-capped at construction, so the fallible
        // encoders cannot refuse here.
        assert_batch_well_formed(&plan.encode_apply_batch().expect("validated plan encodes"));
        assert_batch_well_formed(&plan.encode_remove_batch().expect("validated plan encodes"));
        assert!(plan.ruleset().contains(plan.table()));
    }
    // The unvalidated removal encoder over the raw first token:
    // it must either refuse (name too long for the u16 attr
    // length) or emit a well-formed batch, never truncate.
    if let Ok(bytes) = encode_guard_remove_batch(table) {
        assert_batch_well_formed(&bytes);
    }
    // The auditable DNAT rendering over the same names plus a
    // publish rule built from input bytes.
    let port = if data.len() >= 6 {
        u16::from_ne_bytes([data[4], data[5]])
    } else {
        8080
    };
    let publish = [PublishRule {
        host_ip: tokens.get(2).cloned(),
        host_port: port,
        container_ip: tokens
            .get(3)
            .cloned()
            .unwrap_or_else(|| "10.99.77.2".into()),
        container_port: 80,
        protocol: tokens.get(4).cloned().unwrap_or_else(|| "tcp".into()),
    }];
    if let Ok(ruleset) = render_nft_guard_publish_v6(
        table,
        bridge,
        "10.99.77.1",
        Some("fd10:9977::1"),
        &guard,
        &publish,
    ) {
        assert!(ruleset.starts_with(&format!("table inet {table}")));
    }
});
