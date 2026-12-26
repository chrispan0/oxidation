//! nl80211 generic-netlink codec: message builders and parsers for
//! the WPA2-PSK station flow. Constants verified against the
//! kernel UAPI header `linux/nl80211.h` (2026-12-24).
//!
//! This module is bytes-only. The session driver that speaks it
//! over a transport lives in `crate::transport`; the real
//! AF_NETLINK socket (workspace `nix` pin, binary only, behind the
//! `transport` feature) lives in the binary. Keeping the codec
//! socket-free makes it unit-testable in a VM with no wireless
//! device.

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
pub const CMD_GET_SCAN: u8 = 32;
pub const CMD_NEW_SCAN_RESULTS: u8 = 34;
pub const CMD_SCAN_ABORTED: u8 = 35;
/// Control-port (EAPOL) frame TX request / RX notification. The
/// frame attr carries raw EAPOL, no Ethernet/802.11 headers.
pub const CMD_CONTROL_PORT_FRAME: u8 = 129;

// Attributes (enum nl80211_attrs).
pub const ATTR_IFINDEX: u16 = 3;
pub const ATTR_WIPHY_FREQ: u16 = 38;
/// Flag on an MLME event: the auth/assoc exchange timed out.
pub const ATTR_TIMED_OUT: u16 = 65;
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
pub const ATTR_BSS: u16 = 47;
pub const ATTR_FRAME: u16 = 51;
/// Flag: userspace controls the 802.1X port (STA_FLAG_AUTHORIZED).
pub const ATTR_CONTROL_PORT: u16 = 68;
pub const ATTR_STATUS_CODE: u16 = 72;
pub const ATTR_CONTROL_PORT_ETHERTYPE: u16 = 102;
pub const ATTR_CONTROL_PORT_NO_ENCRYPT: u16 = 103;
/// Flag: control-port frames travel over the nl80211 socket
/// (CMD_CONTROL_PORT_FRAME) instead of the netdev / AF_PACKET.
pub const ATTR_CONTROL_PORT_OVER_NL80211: u16 = 264;
/// ETH_P_PAE.
pub const ETHERTYPE_PAE: u16 = 0x888e;

// Nested BSS attributes (enum nl80211_bss), inside ATTR_BSS.
pub const BSS_BSSID: u16 = 1;
pub const BSS_FREQUENCY: u16 = 2;
pub const BSS_CAPABILITY: u16 = 5;
pub const BSS_INFORMATION_ELEMENTS: u16 = 6;
pub const BSS_SIGNAL_MBM: u16 = 7;
pub const BSS_STATUS: u16 = 9;
pub const BSS_SEEN_MS_AGO: u16 = 10;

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
/// NLM_F_ROOT | NLM_F_MATCH: dump request (GET_SCAN).
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
/// GENL_ID_CTRL.
pub const GENL_ID_CTRL: u16 = 16;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
// Nested inside CTRL_ATTR_MCAST_GROUPS entries.
pub const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
pub const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attr {
    pub kind: u16,
    pub value: Vec<u8>,
}

fn push_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    // Programmer error, never wire input: every value built
    // here is an SSID, key, MAC or our own EAPOL frame. Refuse
    // loudly instead of truncating the u16 attr length, which
    // would make the kernel parse the value tail as attrs.
    assert!(
        value.len() <= usize::from(u16::MAX) - 4,
        "nl80211 attr value exceeds u16 length field"
    );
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
    build_message_flags(family_id, cmd, seq, NLM_F_REQUEST | NLM_F_ACK, attrs)
}

pub fn build_message_flags(
    family_id: u16,
    cmd: u8,
    seq: u32,
    flags: u16,
    attrs: &[(u16, Vec<u8>)],
) -> Vec<u8> {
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
    out.extend_from_slice(&flags.to_ne_bytes());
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
    build_connect_mode(family_id, seq, ifindex, ssid, bssid, false)
}

/// CMD_CONNECT asking the driver to deliver EAPOL over the nl80211
/// socket itself (ATTR_CONTROL_PORT_OVER_NL80211 +
/// CMD_CONTROL_PORT_FRAME), so the supplicant needs no AF_PACKET
/// socket. Drivers without control-port-over-nl80211 support
/// reject this spelling with EOPNOTSUPP; the session driver then
/// retries with EAPOL on AF_PACKET (see `crate::packet` for the
/// safe-Rust route and docs/pure-wifi-wpa2.md).
pub fn build_connect_control_port(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    ssid: &[u8],
    bssid: Option<[u8; 6]>,
) -> Vec<u8> {
    build_connect_mode(family_id, seq, ifindex, ssid, bssid, true)
}

fn build_connect_mode(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    ssid: &[u8],
    bssid: Option<[u8; 6]>,
    control_port_over_nl80211: bool,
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
    if control_port_over_nl80211 {
        attrs.push((ATTR_CONTROL_PORT, Vec::new()));
        attrs.push((
            ATTR_CONTROL_PORT_ETHERTYPE,
            ETHERTYPE_PAE.to_ne_bytes().to_vec(),
        ));
        attrs.push((ATTR_CONTROL_PORT_OVER_NL80211, Vec::new()));
    }
    if let Some(mac) = bssid {
        attrs.push((ATTR_MAC, mac.to_vec()));
    }
    build_message(family_id, CMD_CONNECT, seq, &attrs)
}

/// CMD_AUTHENTICATE, open-system, for the userspace-SME flow the
/// session driver uses. Why not CMD_CONNECT (kernel SME): measured
/// on mac80211_hwsim 2026-12-24 (Debian 13 VM, kernel
/// 6.12.122+deb13-amd64, hostapd WPA2-PSK/CCMP), CMD_CONNECT --
/// ours, a raw-netlink replica with/without control-port attrs,
/// and `iw connect` -- all ended in a CMD_CONNECT event with
/// STATUS_CODE 1 + TIMED_OUT and no auth frame ever reaching the
/// AP, while AUTHENTICATE+ASSOCIATE (the wpa_supplicant flow on
/// mac80211) associated immediately. mac80211 is also the Intel
/// iwlwifi stack, so the driver does userspace SME everywhere
/// rather than hoping a given driver's kernel SME works.
/// SOCKET_OWNER: the connection dies with our socket.
pub fn build_authenticate(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    bssid: [u8; 6],
    ssid: &[u8],
    frequency_mhz: u32,
) -> Vec<u8> {
    build_message(
        family_id,
        CMD_AUTHENTICATE,
        seq,
        &[
            (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
            (ATTR_MAC, bssid.to_vec()),
            (ATTR_SSID, ssid.to_vec()),
            (ATTR_AUTH_TYPE, AUTHTYPE_OPEN_SYSTEM.to_ne_bytes().to_vec()),
            (ATTR_WIPHY_FREQ, frequency_mhz.to_ne_bytes().to_vec()),
            (ATTR_SOCKET_OWNER, Vec::new()),
        ],
    )
}

/// CMD_ASSOCIATE for WPA2-PSK/CCMP with EAPOL on the nl80211
/// control port. The ethertype attr is a native-order u16
/// (0x888e); measured on hwsim, the big-endian spelling associates
/// but EAPOL M1 is never delivered to the socket.
pub fn build_associate(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    bssid: [u8; 6],
    ssid: &[u8],
    frequency_mhz: u32,
) -> Vec<u8> {
    build_associate_mode(family_id, seq, ifindex, bssid, ssid, frequency_mhz, true)
}

/// CMD_ASSOCIATE with the EAPOL channel spelled out.
/// `control_port_over_nl80211: true` delivers EAPOL as
/// CMD_CONTROL_PORT_FRAME events on the netlink socket. `false`
/// keeps ATTR_CONTROL_PORT + ethertype (so the kernel treats
/// 0x888e as the control-port protocol: port-unauthorized data
/// is dropped, EAPOL is not encrypted before authorization) but
/// delivers EAPOL to an AF_PACKET socket instead -- the fallback
/// for drivers without control-port-over-nl80211 support, which
/// reject the `true` spelling with EOPNOTSUPP. See
/// `crate::packet`.
pub fn build_associate_mode(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    bssid: [u8; 6],
    ssid: &[u8],
    frequency_mhz: u32,
    control_port_over_nl80211: bool,
) -> Vec<u8> {
    let mut attrs: Vec<(u16, Vec<u8>)> = vec![
        (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
        (ATTR_MAC, bssid.to_vec()),
        (ATTR_SSID, ssid.to_vec()),
        (ATTR_WIPHY_FREQ, frequency_mhz.to_ne_bytes().to_vec()),
        (ATTR_IE, crate::eapol::rsn_ie()),
        (ATTR_USE_MFP, MFP_NO.to_ne_bytes().to_vec()),
        (ATTR_WPA_VERSIONS, WPA_VERSION_2.to_ne_bytes().to_vec()),
        (
            ATTR_CIPHER_SUITES_PAIRWISE,
            CIPHER_CCMP.to_ne_bytes().to_vec(),
        ),
        (ATTR_CIPHER_SUITE_GROUP, CIPHER_CCMP.to_ne_bytes().to_vec()),
        (ATTR_AKM_SUITES, AKM_PSK.to_ne_bytes().to_vec()),
        (ATTR_CONTROL_PORT, Vec::new()),
        (
            ATTR_CONTROL_PORT_ETHERTYPE,
            ETHERTYPE_PAE.to_ne_bytes().to_vec(),
        ),
    ];
    if control_port_over_nl80211 {
        attrs.push((ATTR_CONTROL_PORT_OVER_NL80211, Vec::new()));
    }
    attrs.push((ATTR_SOCKET_OWNER, Vec::new()));
    build_message(family_id, CMD_ASSOCIATE, seq, &attrs)
}

pub fn build_disconnect(family_id: u16, seq: u32, ifindex: u32) -> Vec<u8> {
    build_message(
        family_id,
        CMD_DISCONNECT,
        seq,
        &[(ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec())],
    )
}

/// CMD_TRIGGER_SCAN. `ssid: None` is a broadcast scan (one empty
/// SSID entry, which is how nl80211 spells "any"); `Some` probes
/// for one hidden SSID.
pub fn build_trigger_scan(family_id: u16, seq: u32, ifindex: u32, ssid: Option<&[u8]>) -> Vec<u8> {
    let mut nested = Vec::new();
    push_attr(&mut nested, 0, ssid.unwrap_or(&[]));
    build_message(
        family_id,
        CMD_TRIGGER_SCAN,
        seq,
        &[
            (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
            (ATTR_SCAN_SSIDS, nested),
        ],
    )
}

/// CMD_GET_SCAN dump request: one CMD_NEW_SCAN_RESULTS message per
/// BSS, terminated by NLMSG_DONE. Dump requests carry no ACK flag.
pub fn build_get_scan(family_id: u16, seq: u32, ifindex: u32) -> Vec<u8> {
    build_message_flags(
        family_id,
        CMD_GET_SCAN,
        seq,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[(ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec())],
    )
}

/// CMD_CONTROL_PORT_FRAME TX: raw EAPOL to the authenticator.
pub fn build_control_port_frame(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    authenticator: [u8; 6],
    frame: &[u8],
) -> Vec<u8> {
    build_message(
        family_id,
        CMD_CONTROL_PORT_FRAME,
        seq,
        &[
            (ATTR_IFINDEX, ifindex.to_ne_bytes().to_vec()),
            (ATTR_MAC, authenticator.to_vec()),
            (
                ATTR_CONTROL_PORT_ETHERTYPE,
                ETHERTYPE_PAE.to_ne_bytes().to_vec(),
            ),
            // EAPOL-Key must go out unencrypted even after the
            // pairwise key is installed (message 4 is sent after
            // InstallPairwiseKey, and the AP cannot decrypt it
            // until it has verified M4 and installed its side).
            // Without this flag mac80211 encrypts M4 with the TK,
            // hostapd drops it, and the AP deauthenticates with
            // reason 15 (4WAY_HANDSHAKE_TIMEOUT) seconds after a
            // locally-"connected" handshake -- measured on
            // mac80211_hwsim 2026-12-24.
            (ATTR_CONTROL_PORT_NO_ENCRYPT, Vec::new()),
            (ATTR_FRAME, frame.to_vec()),
        ],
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
        // CCMP RSC is the 6-byte PN; the EAPOL key RSC field is
        // 8 bytes and the kernel rejects NEW_KEY with EINVAL if
        // all 8 are passed (measured on mac80211_hwsim
        // 2026-12-24: association + M1-M3 fine, key install
        // EINVAL). Pass the low 6 bytes, little-endian PN order
        // as it arrived.
        (ATTR_KEY_SEQ, rsc[..6].to_vec()),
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

/// Cap on attributes accepted in one message / nested list.
/// Real nl80211 messages carry a few dozen at most; the cap
/// bounds allocation amplification from a hostile datagram
/// (each 4-byte empty attr would otherwise become a heap
/// `Attr` plus a value copy, ~6x the input, unbounded in the
/// count the sender chooses).
pub const MAX_ATTRS: usize = 512;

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
        if attr_len < 4 || offset + attr_len > len || attrs.len() >= MAX_ATTRS {
            return None;
        }
        attrs.push(Attr {
            kind,
            value: bytes[offset + 4..offset + attr_len].to_vec(),
        });
        offset += (attr_len + 3) & !3;
    }
    if offset < len {
        return None; // 1-3 trailing bytes: not an attr, not padding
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

impl ParsedMessage {
    pub fn attr_bytes(&self, kind: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|a| a.kind == kind)
            .map(|a| a.value.as_slice())
    }
    pub fn attr_mac(&self, kind: u16) -> Option<[u8; 6]> {
        let v = self.attr_bytes(kind)?;
        v.get(..6)?.try_into().ok()
    }
}

/// Parse a nested attribute list (the value of one outer attr).
/// Returns None on any truncated/overrunning entry: kernel data is
/// trusted more than wire data, but a bad length must never panic
/// the supplicant.
pub fn parse_attrs(bytes: &[u8]) -> Option<Vec<Attr>> {
    let mut attrs = Vec::new();
    let mut offset = 0;
    while offset + 4 <= bytes.len() {
        let attr_len = usize::from(u16::from_ne_bytes(
            bytes[offset..offset + 2].try_into().expect("2"),
        ));
        let kind = u16::from_ne_bytes(bytes[offset + 2..offset + 4].try_into().expect("2"));
        if attr_len < 4 || offset + attr_len > bytes.len() || attrs.len() >= MAX_ATTRS {
            return None;
        }
        attrs.push(Attr {
            kind,
            value: bytes[offset + 4..offset + attr_len].to_vec(),
        });
        offset += (attr_len + 3) & !3;
    }
    if offset < bytes.len() {
        return None; // 1-3 trailing bytes: not an attr, not padding
    }
    Some(attrs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyInfo {
    pub id: u16,
    /// (name, group id) e.g. ("scan", 5), ("mlme", 6). The bind
    /// mask bit for a group is `1 << (id - 1)`.
    pub mcast_groups: Vec<(String, u32)>,
}

impl FamilyInfo {
    pub fn group_mask(&self, names: &[&str]) -> u32 {
        let mut mask = 0u32;
        for (name, id) in &self.mcast_groups {
            if names.contains(&name.as_str()) && *id >= 1 && *id <= 32 {
                mask |= 1u32 << (id - 1);
            }
        }
        mask
    }
}

/// Parse a CTRL_CMD_GETFAMILY reply into family id + multicast
/// groups. This is how the transport learns which groups to join
/// for scan/mlme events; group ids are not constants.
pub fn parse_family_info(msg: &ParsedMessage) -> Option<FamilyInfo> {
    let id = msg.attr_u16(CTRL_ATTR_FAMILY_ID)?;
    let mut mcast_groups = Vec::new();
    if let Some(groups) = msg.attr_bytes(CTRL_ATTR_MCAST_GROUPS) {
        for entry in parse_attrs(groups)? {
            let inner = parse_attrs(&entry.value)?;
            let name = inner
                .iter()
                .find(|a| a.kind == CTRL_ATTR_MCAST_GRP_NAME)
                .map(|a| {
                    String::from_utf8_lossy(a.value.split(|b| *b == 0).next().unwrap_or(&[]))
                        .into_owned()
                });
            let gid = inner
                .iter()
                .find(|a| a.kind == CTRL_ATTR_MCAST_GRP_ID && a.value.len() >= 4)
                .map(|a| u32::from_ne_bytes(a.value[..4].try_into().expect("4")));
            if let (Some(name), Some(gid)) = (name, gid) {
                mcast_groups.push((name, gid));
            }
        }
    }
    Some(FamilyInfo { id, mcast_groups })
}

/// One scan result (nested ATTR_BSS of a CMD_NEW_SCAN_RESULTS dump
/// message). SSID comes from information element 0; a zero-length
/// SSID element is a hidden network, reported as None.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
    /// Hundredths of a dBm (NL80211_BSS_SIGNAL_MBM), if present.
    pub signal_mbm: Option<i32>,
    pub ssid: Option<Vec<u8>>,
    pub capability: u16,
    /// The AP's RSN information element (id 48, header
    /// included) from its beacon/probe IEs, verbatim. This is
    /// the association RSN IE message 3 is compared against
    /// (see `Supplicant::set_expected_rsn_ie`). None when the
    /// scan carried no RSN element, or a duplicated one
    /// (ambiguous over-air data is not trusted as the
    /// comparison target; the supplicant then keeps its
    /// fail-closed default).
    pub rsn_ie: Option<Vec<u8>>,
}

pub fn parse_bss(msg: &ParsedMessage) -> Option<Bss> {
    let nested = parse_attrs(msg.attr_bytes(ATTR_BSS)?)?;
    let get = |kind: u16| nested.iter().find(|a| a.kind == kind).map(|a| &a.value);
    let bssid: [u8; 6] = get(BSS_BSSID)?.get(..6)?.try_into().ok()?;
    let frequency_mhz = get(BSS_FREQUENCY)
        .filter(|v| v.len() >= 4)
        .map(|v| u32::from_ne_bytes(v[..4].try_into().expect("4")))
        .unwrap_or(0);
    let signal_mbm = get(BSS_SIGNAL_MBM)
        .filter(|v| v.len() >= 4)
        .map(|v| i32::from_ne_bytes(v[..4].try_into().expect("4")));
    let capability = get(BSS_CAPABILITY)
        .filter(|v| v.len() >= 2)
        .map(|v| u16::from_ne_bytes(v[..2].try_into().expect("2")))
        .unwrap_or(0);
    let mut ssid = None;
    let mut ssid_seen = false;
    let mut rsn_ie = None;
    let mut rsn_seen = false;
    if let Some(ies) = get(BSS_INFORMATION_ELEMENTS) {
        let mut offset = 0;
        while offset + 2 <= ies.len() {
            let (id, len) = (ies[offset], usize::from(ies[offset + 1]));
            if offset + 2 + len > ies.len() {
                // Malformed element: the rest of the list is
                // unwalkable, so it could hide a second RSN
                // element the duplicate check never sees. The
                // RSN element found so far is not trusted as
                // the message-3 comparison target.
                rsn_ie = None;
                break;
            }
            if id == 0 && !ssid_seen {
                // The first SSID element decides. 802.11 caps
                // SSIDs at 32 bytes; a longer element is
                // malformed over-air data (beacon IEs reach us
                // via the kernel), and a zero-length one is a
                // hidden network. Neither falls through to a
                // second SSID element.
                ssid_seen = true;
                if (1..=32).contains(&len) {
                    ssid = Some(ies[offset + 2..offset + 2 + len].to_vec());
                }
            } else if id == crate::eapol::RSN_IE_ID {
                if rsn_seen {
                    // Duplicate RSN elements: neither is trusted
                    // as the message-3 comparison target.
                    rsn_ie = None;
                } else {
                    rsn_seen = true;
                    rsn_ie = Some(ies[offset..offset + 2 + len].to_vec());
                }
            }
            offset += 2 + len;
        }
        if offset < ies.len() {
            // Single trailing byte: same unwalkable-tail
            // refusal as a malformed element above.
            rsn_ie = None;
        }
    }
    Some(Bss {
        bssid,
        frequency_mhz,
        signal_mbm,
        ssid,
        capability,
        rsn_ie,
    })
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
    fn associate_spells_eapol_channel() {
        let aa = [0, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let has = |msg: &[u8], kind: u16| {
            parse_message(msg)
                .expect("parse")
                .attrs
                .iter()
                .any(|a| a.kind == kind)
        };
        // Control-port spelling: EAPOL over nl80211.
        let cp = build_associate(42, 7, 3, aa, b"OxidationPure", 2437);
        assert!(has(&cp, ATTR_CONTROL_PORT));
        assert!(has(&cp, ATTR_CONTROL_PORT_ETHERTYPE));
        assert!(has(&cp, ATTR_CONTROL_PORT_OVER_NL80211));
        // AF_PACKET spelling: control-port protocol still declared
        // (port gating + no-encrypt-before-authorized), delivery
        // to the packet socket instead of netlink.
        let pkt = build_associate_mode(42, 7, 3, aa, b"OxidationPure", 2437, false);
        assert!(has(&pkt, ATTR_CONTROL_PORT));
        assert!(has(&pkt, ATTR_CONTROL_PORT_ETHERTYPE));
        assert!(!has(&pkt, ATTR_CONTROL_PORT_OVER_NL80211));
        assert!(has(&pkt, ATTR_SOCKET_OWNER));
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

    #[test]
    fn control_port_connect_and_frame_layout() {
        let aa = [0, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let msg = build_connect_control_port(42, 7, 3, b"OxidationPure", Some(aa));
        let parsed = parse_message(&msg).expect("parse");
        assert!(parsed.attr_bytes(ATTR_CONTROL_PORT).is_some());
        assert!(parsed.attr_bytes(ATTR_CONTROL_PORT_OVER_NL80211).is_some());
        assert_eq!(parsed.attr_u16(ATTR_CONTROL_PORT_ETHERTYPE), Some(0x888e));
        // The plain variant must not claim the control port.
        let plain = parse_message(&build_connect(42, 7, 3, b"x", None)).expect("plain");
        assert!(plain.attr_bytes(ATTR_CONTROL_PORT_OVER_NL80211).is_none());

        let frame = build_control_port_frame(42, 8, 3, aa, &[1, 3, 0, 95]);
        let parsed = parse_message(&frame).expect("frame");
        assert_eq!(parsed.cmd, Some(CMD_CONTROL_PORT_FRAME));
        assert_eq!(parsed.attr_mac(ATTR_MAC), Some(aa));
        assert_eq!(parsed.attr_bytes(ATTR_FRAME), Some(&[1, 3, 0, 95][..]));
    }

    #[test]
    fn scan_builders_and_bss_parse() {
        let trig = parse_message(&build_trigger_scan(42, 1, 3, None)).expect("trig");
        assert_eq!(trig.cmd, Some(CMD_TRIGGER_SCAN));
        let nested = parse_attrs(trig.attr_bytes(ATTR_SCAN_SSIDS).expect("ssids")).expect("nested");
        assert_eq!(nested.len(), 1);
        assert!(nested[0].value.is_empty(), "broadcast scan = empty SSID");
        let dump = build_get_scan(42, 2, 3);
        let flags = u16::from_ne_bytes(dump[6..8].try_into().expect("flags"));
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_DUMP);

        // Synthetic NEW_SCAN_RESULTS with one BSS.
        let mut bss = Vec::new();
        push_attr(&mut bss, BSS_BSSID, &[0, 0x13, 0x18, 0x2a, 0x4b, 0x5c]);
        push_attr(&mut bss, BSS_FREQUENCY, &5180u32.to_ne_bytes());
        push_attr(&mut bss, BSS_SIGNAL_MBM, &(-4500i32).to_ne_bytes());
        push_attr(&mut bss, BSS_CAPABILITY, &0x0431u16.to_ne_bytes());
        let mut ies = vec![0u8, 13];
        ies.extend_from_slice(b"OxidationPure");
        ies.extend_from_slice(&[3, 1, 36]); // DS params, must be skipped
        ies.extend_from_slice(&crate::eapol::rsn_ie());
        push_attr(&mut bss, BSS_INFORMATION_ELEMENTS, &ies);
        let msg = build_message(42, CMD_NEW_SCAN_RESULTS, 2, &[(ATTR_BSS, bss)]);
        let parsed = parse_message(&msg).expect("scan result");
        let bss = parse_bss(&parsed).expect("bss");
        assert_eq!(bss.bssid, [0, 0x13, 0x18, 0x2a, 0x4b, 0x5c]);
        assert_eq!(bss.frequency_mhz, 5180);
        assert_eq!(bss.signal_mbm, Some(-4500));
        assert_eq!(bss.ssid.as_deref(), Some(&b"OxidationPure"[..]));
        assert_eq!(bss.rsn_ie, Some(crate::eapol::rsn_ie()));
        // Truncated nested attrs fail closed, never panic.
        assert!(parse_attrs(&[8, 0, 1, 0, 1]).is_none());
    }

    #[test]
    fn bss_ssid_ie_is_first_wins_and_capped() {
        let bss_with_ies = |ies: &[u8]| {
            let mut bss = Vec::new();
            push_attr(&mut bss, BSS_BSSID, &[0, 0x13, 0x18, 0x2a, 0x4b, 0x5c]);
            push_attr(&mut bss, BSS_INFORMATION_ELEMENTS, ies);
            let msg = build_message(42, CMD_NEW_SCAN_RESULTS, 2, &[(ATTR_BSS, bss)]);
            parse_bss(&parse_message(&msg).expect("parse")).expect("bss")
        };
        // Oversized SSID element (33 bytes): malformed, no SSID.
        let mut ies = vec![0u8, 33];
        ies.extend_from_slice(&[b'x'; 33]);
        assert_eq!(bss_with_ies(&ies).ssid, None);
        // Hidden (zero-length) first, named second: still hidden.
        let mut ies = vec![0u8, 0, 0, 4];
        ies.extend_from_slice(b"late");
        assert_eq!(bss_with_ies(&ies).ssid, None);
        // 32 bytes exactly is the legal maximum.
        let mut ies = vec![0u8, 32];
        ies.extend_from_slice(&[b'y'; 32]);
        assert_eq!(bss_with_ies(&ies).ssid.as_deref(), Some(&[b'y'; 32][..]));
        // RSN element after the SSID is still found (the walk
        // no longer stops at the SSID), verbatim with header.
        let mut ies = vec![0u8, 4];
        ies.extend_from_slice(b"late");
        ies.extend_from_slice(&crate::eapol::rsn_ie());
        let bss = bss_with_ies(&ies);
        assert_eq!(bss.ssid.as_deref(), Some(&b"late"[..]));
        assert_eq!(bss.rsn_ie, Some(crate::eapol::rsn_ie()));
        // Duplicate RSN elements: neither is trusted.
        let mut ies = crate::eapol::rsn_ie();
        ies.extend_from_slice(&crate::eapol::rsn_ie());
        assert_eq!(bss_with_ies(&ies).rsn_ie, None);
        // No RSN element: None (open network or truncated IEs).
        assert_eq!(bss_with_ies(&[0, 4, b'l', b'a', b't', b'e']).rsn_ie, None);
    }

    #[test]
    fn family_info_parses_mcast_groups() {
        let mut groups = Vec::new();
        for (idx, (name, gid)) in [("scan", 5u32), ("mlme", 6), ("regulatory", 7)]
            .iter()
            .enumerate()
        {
            let mut entry = Vec::new();
            let mut name_z = name.as_bytes().to_vec();
            name_z.push(0);
            push_attr(&mut entry, CTRL_ATTR_MCAST_GRP_NAME, &name_z);
            push_attr(&mut entry, CTRL_ATTR_MCAST_GRP_ID, &gid.to_ne_bytes());
            push_attr(&mut groups, idx as u16, &entry);
        }
        let msg = build_message(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            1,
            &[
                (CTRL_ATTR_FAMILY_ID, 42u16.to_ne_bytes().to_vec()),
                (CTRL_ATTR_MCAST_GROUPS, groups),
            ],
        );
        let info = parse_family_info(&parse_message(&msg).expect("parse")).expect("family");
        assert_eq!(info.id, 42);
        assert_eq!(info.group_mask(&["scan", "mlme"]), (1 << 4) | (1 << 5));
        assert_eq!(info.group_mask(&["nope"]), 0);
    }

    #[test]
    fn attr_parsers_reject_trailing_and_flood() {
        // 1-3 trailing bytes after the last attr are neither an
        // attr header nor alignment padding.
        assert!(parse_attrs(&[4, 0, 1, 0, 9, 9, 9]).is_none());
        let mut msg = build_message(42, 1, 7, &[(ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec())]);
        let declared = msg.len() as u32 + 2;
        msg.extend_from_slice(&[9, 9]);
        msg[0..4].copy_from_slice(&declared.to_ne_bytes());
        assert!(parse_message(&msg).is_none());
        // Attr flood: MAX_ATTRS empty attrs parse, one more is
        // refused instead of allocating without bound.
        let flood = |n: usize| -> Vec<u8> { (0..n).flat_map(|_| [4u8, 0, 1, 0]).collect() };
        assert_eq!(
            parse_attrs(&flood(MAX_ATTRS)).map(|a| a.len()),
            Some(MAX_ATTRS)
        );
        assert!(parse_attrs(&flood(MAX_ATTRS + 1)).is_none());
        // Control: a normal message still parses.
        let msg = build_message(42, 1, 7, &[(ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec())]);
        assert!(parse_message(&msg).is_some());
    }

    #[test]
    fn bss_rsn_not_trusted_behind_malformed_ie() {
        let bss_with_ies = |ies: &[u8]| {
            let mut bss = Vec::new();
            push_attr(&mut bss, BSS_BSSID, &[0, 0x13, 0x18, 0x2a, 0x4b, 0x5c]);
            push_attr(&mut bss, BSS_INFORMATION_ELEMENTS, ies);
            let msg = build_message(42, CMD_NEW_SCAN_RESULTS, 2, &[(ATTR_BSS, bss)]);
            parse_bss(&parse_message(&msg).expect("parse")).expect("bss")
        };
        // RSN, then a malformed element whose claimed length
        // swallows a second RSN: the duplicate check cannot
        // see the tail, so the first RSN is not trusted.
        let mut ies = crate::eapol::rsn_ie();
        ies.extend_from_slice(&[0xdd, 200]);
        ies.extend_from_slice(&crate::eapol::rsn_ie());
        assert_eq!(bss_with_ies(&ies).rsn_ie, None);
        // RSN plus a single trailing byte: same refusal.
        let mut ies = crate::eapol::rsn_ie();
        ies.push(0x42);
        assert_eq!(bss_with_ies(&ies).rsn_ie, None);
        // Control: clean RSN still trusted verbatim.
        assert_eq!(
            bss_with_ies(&crate::eapol::rsn_ie()).rsn_ie,
            Some(crate::eapol::rsn_ie())
        );
    }
}
