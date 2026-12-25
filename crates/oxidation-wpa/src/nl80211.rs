//! nl80211 generic-netlink codec: message builders and parsers for
//! the WPA2-PSK station flow. Constants verified against the
//! kernel UAPI header `linux/nl80211.h` (2026-12-24).
//!
//! This module is bytes-only. Opening the AF_NETLINK socket needs
//! a syscall layer (the workspace already pins `nix` for
//! oxidation-net; reusing that pin is the integration step, see
//! docs/pure-wifi-wpa2.md). Keeping the codec socket-free makes it
//! unit-testable in a VM with no wireless device, which is exactly
//! where this was written.

// Commands (enum nl80211_commands).
pub const CMD_TRIGGER_SCAN: u8 = 33;
pub const CMD_AUTHENTICATE: u8 = 37;
pub const CMD_ASSOCIATE: u8 = 38;
pub const CMD_DEAUTHENTICATE: u8 = 39;
pub const CMD_CONNECT: u8 = 46;
pub const CMD_DISCONNECT: u8 = 48;
pub const CMD_NEW_KEY: u8 = 11;
pub const CMD_SET_KEY: u8 = 10;
pub const CMD_DEL_KEY: u8 = 12;
pub const CMD_SET_STATION: u8 = 18;

// Attributes (enum nl80211_attrs).
pub const ATTR_IFINDEX: u16 = 3;
pub const ATTR_MAC: u16 = 6;
pub const ATTR_KEY_DATA: u16 = 7;
pub const ATTR_KEY_IDX: u16 = 8;
pub const ATTR_KEY_CIPHER: u16 = 9;
pub const ATTR_KEY_SEQ: u16 = 10;
pub const ATTR_KEY_DEFAULT: u16 = 11;
pub const ATTR_IE: u16 = 42;
pub const ATTR_SCAN_SSIDS: u16 = 45;
pub const ATTR_SSID: u16 = 52;
pub const ATTR_AUTH_TYPE: u16 = 53;
pub const ATTR_KEY_TYPE: u16 = 55;
pub const ATTR_USE_MFP: u16 = 66;
pub const ATTR_STA_FLAGS2: u16 = 67;
pub const ATTR_CIPHER_SUITES_PAIRWISE: u16 = 73;
pub const ATTR_CIPHER_SUITE_GROUP: u16 = 74;
pub const ATTR_WPA_VERSIONS: u16 = 75;
pub const ATTR_AKM_SUITES: u16 = 76;
pub const ATTR_SOCKET_OWNER: u16 = 204;
pub const ATTR_BSSID: u16 = 245;

pub const AUTHTYPE_OPEN_SYSTEM: u32 = 0;
pub const KEYTYPE_GROUP: u32 = 0;
pub const KEYTYPE_PAIRWISE: u32 = 1;
pub const MFP_NO: u32 = 0;
pub const WPA_VERSION_2: u32 = 1 << 1;
/// WLAN_CIPHER_SUITE_CCMP (OUI 00-0f-ac, type 4), host order value
/// as passed in NL80211_ATTR_KEY_CIPHER / cipher suite attrs.
pub const CIPHER_CCMP: u32 = 0x000f_ac04;
/// WLAN_AKM_SUITE_PSK (OUI 00-0f-ac, type 2).
pub const AKM_PSK: u32 = 0x000f_ac02;
/// NL80211_STA_FLAG_AUTHORIZED bit position in STA_FLAGS2 mask/set.
pub const STA_FLAG_AUTHORIZED_BIT: u32 = 1 << 1;

pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_ACK: u16 = 4;
pub const NLMSG_ERROR: u16 = 2;
/// GENL_ID_CTRL.
pub const GENL_ID_CTRL: u16 = 16;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attr {
    pub kind: u16,
    pub value: Vec<u8>,
}

fn push_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// One generic-netlink message: nlmsghdr + genlmsghdr + attrs.
/// `family_id` is resolved at runtime via CTRL_CMD_GETFAMILY
/// ("nl80211"); it is not a compile-time constant.
pub fn build_message(family_id: u16, cmd: u8, seq: u32, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(cmd);
    body.push(1); // genl version
    body.extend_from_slice(&[0, 0]); // reserved
    for (kind, value) in attrs {
        push_attr(&mut body, *kind, value);
    }
    let total = 16 + body.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_ne_bytes());
    out.extend_from_slice(&family_id.to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // pid: kernel assigns
    out.extend_from_slice(&body);
    out
}

/// Resolve-family request for the generic netlink controller.
pub fn build_get_family(seq: u32, name: &str) -> Vec<u8> {
    let mut name_z = name.as_bytes().to_vec();
    name_z.push(0);
    build_message(
        GENL_ID_CTRL,
        CTRL_CMD_GETFAMILY,
        seq,
        &[(CTRL_ATTR_FAMILY_NAME, name_z)],
    )
}

/// CMD_CONNECT for WPA2-PSK/CCMP. The kernel/driver does open-system
/// auth + association; the 4-way handshake is ours over EAPOL.
/// SOCKET_OWNER makes the connection die with our socket, so a
/// crashed supplicant never leaves a half-authorized station.
pub fn build_connect(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    ssid: &[u8],
    bssid: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut attrs: Vec<(u16, Vec<u8>)> = vec![
        (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
        (ATTR_SSID, ssid.to_vec()),
        (ATTR_AUTH_TYPE, AUTHTYPE_OPEN_SYSTEM.to_ne_bytes().to_vec()),
        (ATTR_WPA_VERSIONS, WPA_VERSION_2.to_ne_bytes().to_vec()),
        (
            ATTR_CIPHER_SUITES_PAIRWISE,
            CIPHER_CCMP.to_ne_bytes().to_vec(),
        ),
        (ATTR_CIPHER_SUITE_GROUP, CIPHER_CCMP.to_ne_bytes().to_vec()),
        (ATTR_AKM_SUITES, AKM_PSK.to_ne_bytes().to_vec()),
        (ATTR_USE_MFP, MFP_NO.to_ne_bytes().to_vec()),
        (ATTR_IE, crate::eapol::rsn_ie()),
        (ATTR_SOCKET_OWNER, Vec::new()),
    ];
    if let Some(mac) = bssid {
        attrs.push((ATTR_MAC, mac.to_vec()));
    }
    build_message(family_id, CMD_CONNECT, seq, &attrs)
}

pub fn build_disconnect(family_id: u16, seq: u32, ifindex: u32) -> Vec<u8> {
    build_message(
        family_id,
        CMD_DISCONNECT,
        seq,
        &[(ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec())],
    )
}

/// CMD_NEW_KEY. Pairwise: mac = authenticator, key_idx 0, seq zero.
/// Group: mac = authenticator too (station mode), key_idx from the
/// GTK KDE, seq = RSC from message 3 (little-endian PN).
pub struct NewKey<'a> {
    pub ifindex: u32,
    pub authenticator: [u8; 6],
    pub key_idx: u8,
    pub pairwise: bool,
    pub key: &'a [u8],
    pub rsc: [u8; 8],
}

pub fn build_new_key(family_id: u16, seq: u32, params: &NewKey<'_>) -> Vec<u8> {
    let NewKey {
        ifindex,
        authenticator,
        key_idx,
        pairwise,
        key,
        rsc,
    } = *params;
    let mut attrs: Vec<(u16, Vec<u8>)> = vec![
        (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
        (ATTR_MAC, authenticator.to_vec()),
        (ATTR_KEY_IDX, vec![key_idx]),
        (ATTR_KEY_CIPHER, CIPHER_CCMP.to_ne_bytes().to_vec()),
        (ATTR_KEY_DATA, key.to_vec()),
        (ATTR_KEY_SEQ, rsc.to_vec()),
        (
            ATTR_KEY_TYPE,
            if pairwise {
                KEYTYPE_PAIRWISE
            } else {
                KEYTYPE_GROUP
            }
            .to_ne_bytes()
            .to_vec(),
        ),
    ];
    if !pairwise {
        // Default group key for broadcast/multicast decryption.
        attrs.push((ATTR_KEY_DEFAULT, Vec::new()));
    }
    build_message(family_id, CMD_NEW_KEY, seq, &attrs)
}

/// CMD_SET_KEY marking the pairwise key default for unicast TX.
pub fn build_set_default_key(family_id: u16, seq: u32, ifindex: u32, key_idx: u8) -> Vec<u8> {
    build_message(
        family_id,
        CMD_SET_KEY,
        seq,
        &[
            (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
            (ATTR_KEY_IDX, vec![key_idx]),
            (ATTR_KEY_DEFAULT, Vec::new()),
        ],
    )
}

/// CMD_SET_STATION with STA_FLAGS2 {mask, set} authorizing the port
/// after message 4 (or deauthorizing on failure).
pub fn build_set_port_authorized(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    authenticator: [u8; 6],
    authorized: bool,
) -> Vec<u8> {
    let mut flags2 = Vec::with_capacity(8);
    flags2.extend_from_slice(&STA_FLAG_AUTHORIZED_BIT.to_ne_bytes()); // mask
    flags2.extend_from_slice(
        &(if authorized {
            STA_FLAG_AUTHORIZED_BIT
        } else {
            0
        })
        .to_ne_bytes(),
    ); // set
    build_message(
        family_id,
        CMD_SET_STATION,
        seq,
        &[
            (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
            (ATTR_MAC, authenticator.to_vec()),
            (ATTR_STA_FLAGS2, flags2),
        ],
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMessage {
    pub family_id: u16,
    pub cmd: Option<u8>,
    pub seq: u32,
    pub attrs: Vec<Attr>,
    /// For NLMSG_ERROR: 0 = ACK, negative = -errno.
    pub error: Option<i32>,
}

pub fn parse_message(bytes: &[u8]) -> Option<ParsedMessage> {
    if bytes.len() < 16 {
        return None;
    }
    let len = u32::from_ne_bytes(bytes[0..4].try_into().expect("4")) as usize;
    if len < 16 || len > bytes.len() {
        return None;
    }
    let family_id = u16::from_ne_bytes(bytes[4..6].try_into().expect("2"));
    let seq = u32::from_ne_bytes(bytes[8..12].try_into().expect("4"));
    if family_id == NLMSG_ERROR {
        if len < 20 {
            return None;
        }
        let error = i32::from_ne_bytes(bytes[16..20].try_into().expect("4"));
        return Some(ParsedMessage {
            family_id,
            cmd: None,
            seq,
            attrs: Vec::new(),
            error: Some(error),
        });
    }
    if len < 20 {
        return None;
    }
    let cmd = bytes[16];
    let mut attrs = Vec::new();
    let mut offset = 20;
    while offset + 4 <= len {
        let attr_len = usize::from(u16::from_ne_bytes(
            bytes[offset..offset + 2].try_into().expect("2"),
        ));
        let kind = u16::from_ne_bytes(bytes[offset + 2..offset + 4].try_into().expect("2"));
        if attr_len < 4 || offset + attr_len > len {
            return None;
        }
        attrs.push(Attr {
            kind,
            value: bytes[offset + 4..offset + attr_len].to_vec(),
        });
        offset += (attr_len + 3) & !3;
    }
    Some(ParsedMessage {
        family_id,
        cmd: Some(cmd),
        seq,
        attrs,
        error: None,
    })
}

impl ParsedMessage {
    pub fn attr_u16(&self, kind: u16) -> Option<u16> {
        self.attrs
            .iter()
            .find(|a| a.kind == kind && a.value.len() >= 2)
            .map(|a| u16::from_ne_bytes(a.value[..2].try_into().expect("2")))
    }
    pub fn attr_u32(&self, kind: u16) -> Option<u32> {
        self.attrs
            .iter()
            .find(|a| a.kind == kind && a.value.len() >= 4)
            .map(|a| u32::from_ne_bytes(a.value[..4].try_into().expect("4")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_message_roundtrip() {
        let msg = build_connect(
            42,
            7,
            3,
            b"OxidationPure",
            Some([0, 0x13, 0x18, 0x2a, 0x4b, 0x5c]),
        );
        let parsed = parse_message(&msg).expect("parse");
        assert_eq!(parsed.family_id, 42);
        assert_eq!(parsed.cmd, Some(CMD_CONNECT));
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.attr_u32(ATTR_IFINDEX), Some(3));
        assert_eq!(parsed.attr_u32(ATTR_WPA_VERSIONS), Some(WPA_VERSION_2));
        assert_eq!(parsed.attr_u32(ATTR_AKM_SUITES), Some(AKM_PSK));
        let ssid = parsed
            .attrs
            .iter()
            .find(|a| a.kind == ATTR_SSID)
            .expect("ssid attr");
        assert_eq!(ssid.value, b"OxidationPure");
        // Socket-owner flag attr present with empty value.
        assert!(parsed
            .attrs
            .iter()
            .any(|a| a.kind == ATTR_SOCKET_OWNER && a.value.is_empty()));
    }

    #[test]
    fn new_key_and_authorize_layout() {
        let aa = [0, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let msg = build_new_key(
            42,
            8,
            &NewKey {
                ifindex: 3,
                authenticator: aa,
                key_idx: 0,
                pairwise: true,
                key: &[0x11; 16],
                rsc: [0; 8],
            },
        );
        let parsed = parse_message(&msg).expect("parse");
        assert_eq!(parsed.cmd, Some(CMD_NEW_KEY));
        assert_eq!(parsed.attr_u32(ATTR_KEY_CIPHER), Some(CIPHER_CCMP));
        assert_eq!(parsed.attr_u32(ATTR_KEY_TYPE), Some(KEYTYPE_PAIRWISE));
        let gtk = build_new_key(
            42,
            9,
            &NewKey {
                ifindex: 3,
                authenticator: aa,
                key_idx: 1,
                pairwise: false,
                key: &[0x22; 16],
                rsc: [1, 0, 0, 0, 0, 0, 0, 0],
            },
        );
        let parsed = parse_message(&gtk).expect("parse gtk");
        assert_eq!(parsed.attr_u32(ATTR_KEY_TYPE), Some(KEYTYPE_GROUP));
        assert!(parsed.attrs.iter().any(|a| a.kind == ATTR_KEY_DEFAULT));

        let auth = build_set_port_authorized(42, 10, 3, aa, true);
        let parsed = parse_message(&auth).expect("parse auth");
        assert_eq!(parsed.cmd, Some(CMD_SET_STATION));
        let flags = parsed
            .attrs
            .iter()
            .find(|a| a.kind == ATTR_STA_FLAGS2)
            .expect("flags2");
        assert_eq!(flags.value.len(), 8);
        assert_eq!(
            u32::from_ne_bytes(flags.value[0..4].try_into().expect("mask")),
            STA_FLAG_AUTHORIZED_BIT
        );
        assert_eq!(
            u32::from_ne_bytes(flags.value[4..8].try_into().expect("set")),
            STA_FLAG_AUTHORIZED_BIT
        );
    }

    #[test]
    fn ack_and_error_parse() {
        let mut ack = Vec::new();
        ack.extend_from_slice(&36u32.to_ne_bytes());
        ack.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack.extend_from_slice(&0u16.to_ne_bytes());
        ack.extend_from_slice(&7u32.to_ne_bytes());
        ack.extend_from_slice(&0u32.to_ne_bytes());
        ack.extend_from_slice(&0i32.to_ne_bytes()); // ACK
        ack.extend_from_slice(&[0u8; 16]);
        let parsed = parse_message(&ack).expect("ack");
        assert_eq!(parsed.error, Some(0));
        ack[16..20].copy_from_slice(&(-95i32).to_ne_bytes()); // -EOPNOTSUPP
        assert_eq!(parse_message(&ack).expect("err").error, Some(-95));
    }

    #[test]
    fn get_family_request() {
        let msg = build_get_family(1, "nl80211");
        let parsed = parse_message(&msg).expect("parse");
        assert_eq!(parsed.family_id, GENL_ID_CTRL);
        assert_eq!(parsed.cmd, Some(CTRL_CMD_GETFAMILY));
        let name = parsed
            .attrs
            .iter()
            .find(|a| a.kind == CTRL_ATTR_FAMILY_NAME)
            .expect("name");
        assert_eq!(name.value, b"nl80211\0");
    }
}
