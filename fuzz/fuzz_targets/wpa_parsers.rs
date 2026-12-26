#![no_main]
//! oxidation-wpa untrusted-frame parsers: the EAPOL-Key codec and
//! GTK KDE walk (over-air, unauthenticated until the MIC checks),
//! the supplicant state machine fed raw frames, the AF_PACKET
//! Ethernet filter, the nl80211 message/attr/BSS/family parsers
//! (kernel-facing, but BSS information elements are beacon bytes
//! relayed by the kernel), AES key unwrap, and the boot wifi.conf
//! text parser. Arbitrary input must never panic, and anything
//! accepted must round-trip or satisfy the parser's invariants.
//! Simulated-air only: this proves parser robustness, not real-AP
//! interop.
use libfuzzer_sys::fuzz_target;
use oxidation_wpa::boot::{parse_pmk_hex, parse_wifi_config};
use oxidation_wpa::eapol::{
    parse_gtk_kde, parse_rsn_ie, EapolKeyFrame, MAX_KEY_DATA_LEN, RSN_IE_ID,
};
use oxidation_wpa::nl80211::{parse_attrs, parse_bss, parse_family_info, parse_message, MAX_ATTRS};
use oxidation_wpa::packet::parse_ethernet_frame;
use oxidation_wpa::transport::split_messages;
use oxidation_wpa::{Action, Supplicant};

const SPA: [u8; 6] = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];
const AA: [u8; 6] = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];

fuzz_target!(|data: &[u8]| {
    // EAPOL-Key: an accepted frame re-serializes to the exact
    // wire prefix it was parsed from (trailing padding past the
    // declared body is the only bytes dropped), and re-parses to
    // itself. This is what makes MIC verification cover the
    // bytes the authenticator actually sent.
    if let Ok(frame) = EapolKeyFrame::parse(data) {
        assert!(frame.key_data.len() <= MAX_KEY_DATA_LEN);
        // key_length is range-checked at parse: only the legal
        // RSN TK/GTK lengths survive.
        assert!(frame.key_length == 16 || frame.key_length == 32);
        let serialized = frame.serialize();
        assert_eq!(serialized.len(), 99 + frame.key_data.len());
        assert_eq!(&data[..serialized.len()], &serialized[..]);
        assert_eq!(
            EapolKeyFrame::parse(&serialized).expect("re-serialized frame parses"),
            frame
        );
        let _ = frame.verify_mic(&[3u8; 16]);
    }

    // GTK KDE walk over decrypted key data, and RFC 3394 unwrap
    // over raw key data (bounded to the EAPOL key-data cap).
    // RSN IE extraction from key data: an accepted element is
    // a well-formed id-48 element whose length field matches
    // the slice exactly (it is compared byte-for-byte in M3).
    if let Some(ie) = parse_rsn_ie(data) {
        assert_eq!(ie[0], RSN_IE_ID);
        assert_eq!(ie.len(), 2 + usize::from(ie[1]));
        // The walk is strict: one trailing non-padding byte, or
        // a second RSN element, refuses the whole key data
        // instead of being invisible after the first element.
        let mut trailed = data.to_vec();
        trailed.push(0x42);
        assert_eq!(parse_rsn_ie(&trailed), None);
        let mut duplicated = data.to_vec();
        duplicated.extend_from_slice(ie);
        assert_eq!(parse_rsn_ie(&duplicated), None);
    }
    if let Some((key_id, gtk)) = parse_gtk_kde(data) {
        assert!(key_id <= 3);
        assert!(gtk.len() == 16 || gtk.len() == 32);
        // Same strictness for the GTK KDE (the group-rekey
        // path has no RSN walk beside it): trailing garbage
        // or a duplicate GTK KDE refuses the key data.
        let mut trailed = data.to_vec();
        trailed.push(0x42);
        assert_eq!(parse_gtk_kde(&trailed), None);
        let mut duplicated = data.to_vec();
        duplicated.extend_from_slice(&[0xdd, 6 + gtk.len() as u8, 0x00, 0x0f, 0xac, 1, 1, 0]);
        duplicated.extend_from_slice(&gtk);
        assert_eq!(parse_gtk_kde(&duplicated), None);
    }
    let _ = oxidation_wpa::aes::key_unwrap(&[7u8; 16], &data[..data.len().min(1032)]);

    // AF_PACKET Ethernet filter: only EAPOL to us from the
    // authenticator passes, and what passes is fed to the codec.
    if let Some((src, payload)) = parse_ethernet_frame(data, SPA, AA) {
        assert_eq!(src, AA);
        let _ = EapolKeyFrame::parse(&payload);
    }

    // nl80211: datagram splitting, message/attr parsing, family
    // info and BSS extraction. An accepted SSID is a legal
    // 1..=32 byte 802.11 SSID.
    for message in split_messages(data) {
        let _ = parse_message(message);
    }
    if let Some(msg) = parse_message(data) {
        let _ = parse_family_info(&msg);
        if let Some(bss) = parse_bss(&msg) {
            if let Some(ssid) = &bss.ssid {
                assert!(!ssid.is_empty() && ssid.len() <= 32);
            }
            if let Some(ie) = &bss.rsn_ie {
                assert_eq!(ie[0], RSN_IE_ID);
                assert_eq!(ie.len(), 2 + usize::from(ie[1]));
            }
        }
        assert!(msg.attrs.len() <= MAX_ATTRS);
        for attr in &msg.attrs {
            if let Some(nested) = parse_attrs(&attr.value) {
                assert!(nested.len() <= MAX_ATTRS);
            }
        }
        let _ = msg.attr_u16(1);
        let _ = msg.attr_u32(3);
        let _ = msg.attr_mac(6);
    }
    if let Some(attrs) = parse_attrs(data) {
        assert!(attrs.len() <= MAX_ATTRS);
    }

    // Supplicant state machine: fixed PMK (no PBKDF2 cost per
    // input), the same frame fed twice (retransmit / state
    // confusion), clock taken from the input so extreme values
    // reach the deadline math. Anything it asks to send must
    // itself parse; any group key it installs is a legal GTK.
    let now = if data.len() >= 8 {
        u64::from_be_bytes(data[..8].try_into().expect("8"))
    } else {
        0
    };
    let mut sup = Supplicant::with_pmk(b"OxidationPure".to_vec(), [0x11; 32], SPA, AA, [9; 32]);
    for _ in 0..2 {
        for action in sup.on_eapol(data, now) {
            match action {
                Action::SendEapol(bytes) => {
                    EapolKeyFrame::parse(&bytes).expect("supplicant sends parseable EAPOL");
                }
                Action::InstallGroupKey { key_id, gtk, .. } => {
                    assert!(key_id <= 3);
                    assert!(gtk.len() == 16 || gtk.len() == 32);
                }
                _ => {}
            }
        }
        let _ = sup.tick(now);
        let _ = sup.tick(u64::MAX);
    }

    // Boot config text (operator-supplied, fail-closed parser).
    let text = String::from_utf8_lossy(&data[..data.len().min(512)]);
    if let Ok(config) = parse_wifi_config(&text) {
        assert!(!config.ssid.is_empty() && config.ssid.len() <= 32);
    }
    let _ = parse_pmk_hex(&text);
});
