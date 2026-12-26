#![no_main]
//! oxidation-pure first-boot / update parsers: the NoCloud seed
//! (`meta-data` + `#cloud-config` user-data) and Oracle metadata
//! JSON a seed ISO or link-local metadata service serves, the
//! `oxidation-seed.toml` USB seed, the ed25519-signed A/B update
//! manifest a bundle directory carries, and the ESP slot state.
//! All of it is operator/removable-media or network supplied and
//! parsed before any trust is established, so arbitrary input
//! must never panic and anything accepted must satisfy the
//! parser's caps and round-trip invariants. The manifest body
//! parse is the unverified structural half (a signature gate
//! alone would starve it, same as oxpkg); the verified parse
//! runs under the fixed unit-test key so the signed corpus seed
//! reaches it.
use libfuzzer_sys::fuzz_target;
use oxidation_pure::cloudinit::{
    parse_meta_data, parse_oracle_metadata, parse_user_data, CloudConfig, MAX_CLOUD_USERS,
    MAX_KEYS_PER_USER,
};
use oxidation_pure::manifest::{
    signing_key_from_hex, verifying_key_from_hex, Manifest, MAX_PAYLOAD_FILES,
};
use oxidation_pure::seed::{
    parse_pmk_hex, parse_seed_toml, seed_from_cloud_config, valid_hostname, valid_ssid,
    MAX_SEED_DNS_SERVERS,
};
use oxidation_pure::slot::{SlotState, SLOT_CONF_LEN};

/// Signing seed `[42u8; 32]`, the manifest unit-test fixture key.
/// Test-only; the signed corpus seed verifies under it.
const TEST_KEY_HEX: &str = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a";

fn check_cloud_config(config: &CloudConfig) {
    assert!(config.ssh_keys.len() <= MAX_CLOUD_USERS);
    for (user, keys) in &config.ssh_keys {
        assert!(!user.is_empty());
        assert!(keys.len() <= MAX_KEYS_PER_USER);
        for key in keys {
            // Stored keys are normalised `type body`, canonical
            // base64 body, no comment or control injection.
            let mut parts = key.split_whitespace();
            let _kind = parts.next().expect("key type");
            let body = parts.next().expect("key body");
            assert!(parts.next().is_none());
            assert!((40..=8192).contains(&body.len()) && body.len().is_multiple_of(4));
        }
    }
    if let Some(hostname) = &config.hostname {
        // Non-empty always; full hostname validity is enforced
        // by apply/seed_from_cloud_config (an OCI displayName
        // may legitimately contain spaces and fail there).
        assert!(!hostname.is_empty());
    }
    if let Some(instance_id) = &config.instance_id {
        assert!(!instance_id.is_empty());
    }
    // The single-admin seed mapping must never invent a
    // credential or accept an invalid hostname.
    if let Ok(Some(seed)) = seed_from_cloud_config(config, "oxidation") {
        assert!(seed.has_credential());
        assert!(!seed.authorized_keys.is_empty());
        if let Some(hostname) = &seed.hostname {
            assert!(valid_hostname(hostname));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    // NoCloud seed: meta-data then user-data into one config,
    // exactly as load_nocloud_seed composes them.
    let mut config = CloudConfig::default();
    parse_meta_data(&text, &mut config);
    if parse_user_data(&text, &mut config).is_ok() {
        check_cloud_config(&config);
    }

    // Oracle (OCI) metadata JSON.
    if let Ok(config) = parse_oracle_metadata(&text) {
        check_cloud_config(&config);
    }

    // OXSEED oxidation-seed.toml.
    if let Ok(seed) = parse_seed_toml(&text) {
        assert!(seed.has_credential());
        if let Some(hostname) = &seed.hostname {
            assert!(valid_hostname(hostname));
        }
        if let Some(net) = &seed.static_ipv4 {
            assert!((1..=32).contains(&net.prefix));
            assert!(net.dns.len() <= MAX_SEED_DNS_SERVERS);
            // The rendered network.conf carries the same address.
            assert!(net
                .to_network_conf()
                .contains(&format!("static_addr={}/{}", net.addr, net.prefix)));
        }
        if let Some(wifi) = &seed.wifi {
            assert!(valid_ssid(&wifi.ssid));
            // wifi.conf round-trips the PMK through parse_pmk_hex.
            let conf = wifi.to_wifi_conf();
            let pmk_line = conf
                .lines()
                .find_map(|l| l.strip_prefix("pmk_hex="))
                .expect("wifi.conf pmk line");
            assert_eq!(parse_pmk_hex(pmk_line).expect("pmk round-trip"), wifi.pmk);
        }
    }
    let _ = parse_pmk_hex(&text);
    if valid_hostname(&text) {
        assert!(text.len() <= 253);
    }
    if valid_ssid(&text) {
        assert!(!text.is_empty() && text.len() <= 32);
    }

    // Update manifest: structural body parse (whole input, and
    // the part before a signature line), then verified parse
    // under the test key. An accepted body is byte-identical to
    // its canonical rendering; an accepted signed manifest is
    // canonical body + exact signature line.
    let bodies = [
        text.as_ref(),
        text.rsplit_once("\nsignature=")
            .map(|(head, _)| head)
            .unwrap_or(""),
    ];
    for body in bodies {
        // parse_body_unverified expects the trailing newline the
        // canonical form ends with; try both spellings.
        for candidate in [body.to_string(), format!("{body}\n")] {
            if let Ok(manifest) = Manifest::parse_body_unverified(&candidate) {
                assert_eq!(manifest.canonical(), candidate);
                assert!(!manifest.files.is_empty());
                assert!(manifest.files.len() <= MAX_PAYLOAD_FILES);
                let mut names: Vec<&str> = manifest.files.iter().map(|f| f.name.as_str()).collect();
                names.sort_unstable();
                names.dedup();
                assert_eq!(names.len(), manifest.files.len(), "duplicate payload");
                for file in &manifest.files {
                    assert_eq!(file.sha256.len(), 64);
                    assert!(file
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
                    assert!(!file.name.contains(['/', '\\']));
                }
            }
        }
    }
    let test_key = signing_key_from_hex(TEST_KEY_HEX).expect("test key");
    if let Ok(manifest) = Manifest::parse_and_verify(&text, &test_key.verifying_key()) {
        let canonical = manifest.canonical();
        assert!(text.starts_with(&canonical));
        let rest = &text[canonical.len()..];
        let sig = rest
            .strip_prefix("signature=")
            .expect("signature line follows canonical body");
        let sig = sig.strip_suffix('\n').unwrap_or(sig);
        assert_eq!(sig.len(), 128);
        assert!(manifest.check_payload("not-in-manifest", b"x").is_err());
    }
    let _ = verifying_key_from_hex(&text);
    let _ = signing_key_from_hex(&text);

    // ESP slot state: the parser accepts exactly the canonical
    // 27-byte form, so accepted input is byte-identical to its
    // rendering (no duplicate/missing/reordered keys, no CRLF or
    // trailing junk, pending never equals active); decide()
    // boots the active or the pending slot, never a third state,
    // and every state the system writes next re-parses.
    if let Some(state) = SlotState::parse(&text) {
        assert!(state.tries <= 9);
        assert_ne!(state.pending, Some(state.active));
        let rendered = state.render();
        assert_eq!(rendered.len(), SLOT_CONF_LEN);
        assert_eq!(rendered, text.as_ref());
        assert_eq!(SlotState::parse(&rendered), Some(state));
        let (boot, next) = state.decide();
        assert!(boot == state.active || Some(boot) == state.pending);
        for written in [
            next,
            state.mark_good(),
            state.rollback(),
            state.stage_update(state.tries).1,
        ] {
            assert!(written.tries <= 9);
            assert_ne!(written.pending, Some(written.active));
            assert_eq!(SlotState::parse(&written.render()), Some(written));
        }
    }

    // Hex codec round-trip on a bounded slice.
    let bounded = text.get(..text.len().min(512)).unwrap_or(&text);
    if let Some(bytes) = oxidation_pure::hex_decode(bounded) {
        assert_eq!(
            oxidation_pure::hex_encode(&bytes),
            bounded.trim().to_ascii_lowercase()
        );
    }
});
