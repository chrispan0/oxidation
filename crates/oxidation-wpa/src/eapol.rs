//! EAPOL-Key frame codec (IEEE 802.11i / 802.1X). Pure bytes in,
//! bytes out; transport (AF_PACKET ETH_P_PAE or nl80211 control
//! port) lives outside this module.

pub const EAPOL_VERSION: u8 = 2;
pub const EAPOL_TYPE_KEY: u8 = 3;
pub const KEY_DESCRIPTOR_RSN: u8 = 2;
/// Descriptor version 2 = HMAC-SHA-1 MIC + AES key wrap (WPA2/CCMP).
/// Version 1 (RC4/MD5, WPA/TKIP) and 3 (AES-CMAC, WPA3) are refused.
pub const KEY_INFO_VERSION_HMAC_SHA1_AES: u16 = 2;
/// Element ID of the RSN information element (802.11).
pub const RSN_IE_ID: u8 = 48;
/// CCMP temporal-key length: the only pairwise `key_length`
/// this supplicant negotiates (WPA2-PSK/CCMP, see lib.rs).
pub const CCMP_TK_LEN: u16 = 16;

pub const HEADER_LEN: usize = 99;
/// Largest EAPOL-Key key-data payload accepted off the air (and
/// the largest `serialize` will emit). Real message-3 key data
/// is a GTK KDE plus an RSN IE, well under 100 bytes; the cap
/// bounds allocation from a hostile length field.
pub const MAX_KEY_DATA_LEN: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyInfo(pub u16);

impl KeyInfo {
    pub fn new() -> Self {
        Self(KEY_INFO_VERSION_HMAC_SHA1_AES)
    }
    pub fn version(self) -> u16 {
        self.0 & 0x0007
    }
    pub fn pairwise(self) -> bool {
        self.0 & (1 << 3) != 0
    }
    pub fn key_index(self) -> u8 {
        ((self.0 >> 4) & 0x3) as u8
    }
    pub fn install(self) -> bool {
        self.0 & (1 << 6) != 0
    }
    pub fn ack(self) -> bool {
        self.0 & (1 << 7) != 0
    }
    pub fn mic(self) -> bool {
        self.0 & (1 << 8) != 0
    }
    pub fn secure(self) -> bool {
        self.0 & (1 << 9) != 0
    }
    pub fn error(self) -> bool {
        self.0 & (1 << 10) != 0
    }
    pub fn encrypted_key_data(self) -> bool {
        self.0 & (1 << 12) != 0
    }
    pub fn set_pairwise(&mut self, v: bool) {
        self.set_bit(3, v);
    }
    pub fn set_key_index(&mut self, idx: u8) {
        self.0 = (self.0 & !(0x3 << 4)) | ((u16::from(idx & 0x3)) << 4);
    }
    pub fn set_install(&mut self, v: bool) {
        self.set_bit(6, v);
    }
    pub fn set_ack(&mut self, v: bool) {
        self.set_bit(7, v);
    }
    pub fn set_mic(&mut self, v: bool) {
        self.set_bit(8, v);
    }
    pub fn set_secure(&mut self, v: bool) {
        self.set_bit(9, v);
    }
    pub fn set_encrypted_key_data(&mut self, v: bool) {
        self.set_bit(12, v);
    }
    fn set_bit(&mut self, bit: u16, v: bool) {
        if v {
            self.0 |= 1 << bit;
        } else {
            self.0 &= !(1 << bit);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EapolKeyFrame {
    /// EAPOL protocol version as received (1-3 accepted). Kept
    /// verbatim: the MIC covers the whole frame, so re-serializing
    /// a received frame under a normalized version would verify
    /// the MIC over bytes the authenticator never sent.
    pub version: u8,
    pub key_info: KeyInfo,
    pub key_length: u16,
    pub replay_counter: u64,
    pub nonce: [u8; 32],
    pub key_iv: [u8; 16],
    pub key_rsc: [u8; 8],
    pub key_id: [u8; 8],
    pub mic: [u8; 16],
    pub key_data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TooShort,
    BadVersion,
    NotKeyFrame,
    BadDescriptor,
    BadKeyLength,
    LengthMismatch,
    KeyDataTooLarge,
}

impl EapolKeyFrame {
    pub fn new(key_info: KeyInfo, replay_counter: u64) -> Self {
        Self {
            version: EAPOL_VERSION,
            key_info,
            key_length: CCMP_TK_LEN,
            replay_counter,
            nonce: [0; 32],
            key_iv: [0; 16],
            key_rsc: [0; 8],
            key_id: [0; 8],
            mic: [0; 16],
            key_data: Vec::new(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() < HEADER_LEN {
            return Err(ParseError::TooShort);
        }
        if bytes[0] == 0 || bytes[0] > 3 {
            return Err(ParseError::BadVersion);
        }
        if bytes[1] != EAPOL_TYPE_KEY {
            return Err(ParseError::NotKeyFrame);
        }
        let body_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if body_len + 4 > bytes.len() || body_len < HEADER_LEN - 4 {
            return Err(ParseError::LengthMismatch);
        }
        if bytes[4] != KEY_DESCRIPTOR_RSN {
            return Err(ParseError::BadDescriptor);
        }
        // key_length is the TK length (pairwise) or GTK length
        // (group). For RSN ciphers the only legal values are 16
        // (CCMP/GCMP-128) and 32 (TKIP, CCMP-256/GCMP-256); 0 or
        // anything larger is a malformed/hostile field, rejected
        // here so the supplicant silently discards the frame like
        // other parse errors. The supplicant additionally pins
        // pairwise frames to exactly CCMP_TK_LEN and group frames
        // to the unwrapped GTK length.
        let key_length = u16::from_be_bytes([bytes[7], bytes[8]]);
        if key_length != 16 && key_length != 32 {
            return Err(ParseError::BadKeyLength);
        }
        let key_data_len = usize::from(u16::from_be_bytes([bytes[97], bytes[98]]));
        // Exact: slack between the key data and the end of the
        // declared body would be dropped by serialize(), so the
        // MIC would be verified over a normalized frame instead
        // of the wire bytes. Trailing bytes past the body (e.g.
        // Ethernet padding) stay allowed; the length field
        // delimits the frame.
        if HEADER_LEN + key_data_len != 4 + body_len {
            return Err(ParseError::LengthMismatch);
        }
        if key_data_len > MAX_KEY_DATA_LEN {
            return Err(ParseError::KeyDataTooLarge);
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[17..49]);
        let mut key_iv = [0u8; 16];
        key_iv.copy_from_slice(&bytes[49..65]);
        let mut key_rsc = [0u8; 8];
        key_rsc.copy_from_slice(&bytes[65..73]);
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&bytes[73..81]);
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&bytes[81..97]);
        Ok(Self {
            version: bytes[0],
            key_info: KeyInfo(u16::from_be_bytes([bytes[5], bytes[6]])),
            key_length,
            replay_counter: u64::from_be_bytes(bytes[9..17].try_into().expect("8-byte slice")),
            nonce,
            key_iv,
            key_rsc,
            key_id,
            mic,
            key_data: bytes[HEADER_LEN..HEADER_LEN + key_data_len].to_vec(),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        // Programmer error, never attacker input: parsed frames
        // are capped at MAX_KEY_DATA_LEN and our own messages
        // carry at most an RSN IE. Refuse loudly instead of
        // silently truncating the u16 length fields, which
        // would emit a frame whose declared lengths lie about
        // the bytes that follow (and MIC over the lie).
        assert!(
            self.key_data.len() <= MAX_KEY_DATA_LEN,
            "EAPOL key_data exceeds MAX_KEY_DATA_LEN"
        );
        let body_len = HEADER_LEN - 4 + self.key_data.len();
        let mut out = Vec::with_capacity(HEADER_LEN + self.key_data.len());
        out.push(self.version);
        out.push(EAPOL_TYPE_KEY);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        out.push(KEY_DESCRIPTOR_RSN);
        out.extend_from_slice(&self.key_info.0.to_be_bytes());
        out.extend_from_slice(&self.key_length.to_be_bytes());
        out.extend_from_slice(&self.replay_counter.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.key_iv);
        out.extend_from_slice(&self.key_rsc);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.mic);
        out.extend_from_slice(&(self.key_data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.key_data);
        out
    }

    /// MIC over the serialized frame with the MIC field zeroed.
    pub fn compute_mic(&self, kck: &[u8; 16]) -> [u8; 16] {
        let mut zeroed = self.clone();
        zeroed.mic = [0; 16];
        let digest = crate::sha1::hmac_sha1(kck, &zeroed.serialize());
        digest[..16].try_into().expect("16-byte slice")
    }

    pub fn verify_mic(&self, kck: &[u8; 16]) -> bool {
        constant_time_eq(&self.compute_mic(kck), &self.mic)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// RSN information element for WPA2-PSK/CCMP, as carried in
/// our association request and in message 2 key data. The
/// authenticator's own RSN IE is expected back in message 3
/// key data and compared against the association RSN IE (see
/// `Supplicant::set_expected_rsn_ie`); by default that is this
/// element, the only profile alpha negotiates.
pub fn rsn_ie() -> Vec<u8> {
    vec![
        RSN_IE_ID, 20, // element id, length
        1, 0, // RSN version 1 (LE)
        0x00, 0x0f, 0xac, 4, // group cipher: CCMP
        1, 0, // pairwise count
        0x00, 0x0f, 0xac, 4, // pairwise: CCMP
        1, 0, // AKM count
        0x00, 0x0f, 0xac, 2, // AKM: PSK
        0, 0, // RSN capabilities: no preauth, no MFP (alpha)
    ]
}

/// Walk a decrypted key-data element list (KDEs/IEs, then
/// optional 0xdd padding to an 8-byte boundary), calling
/// `visit(id, element_with_header)` per element. Returns false
/// -- the list cannot be trusted -- on a malformed element
/// (length past the end), a single trailing byte that is not
/// padding, non-padding bytes after the padding starts, or
/// `visit` returning false (duplicate/ambiguous element).
/// Walking the whole list, not stopping at the first element
/// of interest, is the point: a second conflicting element or
/// malformed tail after the first must not be invisible to
/// the check that consumes the first.
fn walk_key_data<'a>(key_data: &'a [u8], mut visit: impl FnMut(u8, &'a [u8]) -> bool) -> bool {
    let mut i = 0;
    while i < key_data.len() {
        // Padding is a run of 0xdd to the end (1-7 bytes to the
        // 8-byte boundary). A 0xdd run followed by anything
        // else is not padding; it falls through to the element
        // parse, where its 0xdd length byte overruns any real
        // key data and fails the walk.
        if key_data[i..].iter().all(|b| *b == 0xdd) {
            return true;
        }
        if i + 2 > key_data.len() {
            return false; // single trailing non-padding byte
        }
        let (id, len) = (key_data[i], usize::from(key_data[i + 1]));
        if i + 2 + len > key_data.len() {
            return false;
        }
        if !visit(id, &key_data[i..i + 2 + len]) {
            return false;
        }
        i += 2 + len;
    }
    true
}

/// Extract the RSN information element (id 48, header included)
/// from decrypted message-3 key data, walking the same KDE/IE
/// list as `parse_gtk_kde`. Returns None when the element is
/// absent, duplicated, or the walk hits a malformed element
/// or trailing garbage: all are handshake failures at the
/// supplicant, never a reason to skip the comparison.
pub fn parse_rsn_ie(key_data: &[u8]) -> Option<&[u8]> {
    let mut found: Option<&[u8]> = None;
    let ok = walk_key_data(key_data, |id, element| {
        if id == RSN_IE_ID {
            if found.is_some() {
                return false; // duplicate RSN IE: ambiguous, refuse
            }
            found = Some(element);
        }
        true
    });
    if ok {
        found
    } else {
        None
    }
}

/// Extract the GTK from decrypted message-3 / group-message-1
/// key data: a vendor KDE (0xdd, OUI 00-0f-ac, type 1) whose
/// body is key-id byte, reserved byte, then the GTK. Other
/// KDEs/IEs and 0xdd padding are skipped. A duplicate GTK KDE,
/// a GTK of illegal length, or a malformed/trailing element
/// anywhere in the list refuses the whole key data: the
/// group-rekey path consumes this without the message-3 RSN
/// walk beside it, so it must not stop at the first GTK and
/// ignore a conflicting second one.
pub fn parse_gtk_kde(key_data: &[u8]) -> Option<(u8, Vec<u8>)> {
    let mut found: Option<(u8, Vec<u8>)> = None;
    let ok = walk_key_data(key_data, |id, element| {
        let body = &element[2..];
        if id == 0xdd && body.len() >= 6 && body[0..3] == [0x00, 0x0f, 0xac] && body[3] == 1 {
            if found.is_some() {
                return false; // duplicate GTK KDE: ambiguous, refuse
            }
            let gtk = &body[6..];
            if gtk.len() != 16 && gtk.len() != 32 {
                return false;
            }
            found = Some((body[4] & 0x03, gtk.to_vec()));
        }
        true
    });
    if ok {
        found
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_mic() {
        let mut info = KeyInfo::new();
        info.set_pairwise(true);
        info.set_ack(true);
        let mut frame = EapolKeyFrame::new(info, 42);
        frame.nonce = [7; 32];
        let bytes = frame.serialize();
        assert_eq!(bytes.len(), HEADER_LEN);
        let parsed = EapolKeyFrame::parse(&bytes).expect("parse");
        assert_eq!(parsed, frame);
        let kck = [3u8; 16];
        frame.mic = frame.compute_mic(&kck);
        assert!(frame.verify_mic(&kck));
        assert!(!frame.verify_mic(&[4u8; 16]));
        let mut tampered = frame.clone();
        tampered.nonce[0] ^= 1;
        assert!(!tampered.verify_mic(&kck));
    }

    #[test]
    fn parse_rejects_garbage() {
        assert_eq!(EapolKeyFrame::parse(&[0; 10]), Err(ParseError::TooShort));
        let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
        bytes[1] = 0;
        assert_eq!(EapolKeyFrame::parse(&bytes), Err(ParseError::NotKeyFrame));
        let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
        bytes[4] = 254;
        assert_eq!(EapolKeyFrame::parse(&bytes), Err(ParseError::BadDescriptor));
    }

    #[test]
    fn parse_rejects_key_data_length_slack() {
        // Body declares 8 key-data bytes; the key-data length
        // field then claims 0. The 8 slack bytes must not be
        // silently dropped (they are inside the MIC'd body).
        let mut frame = EapolKeyFrame::new(KeyInfo::new(), 1);
        frame.key_data = vec![0xdd; 8];
        let mut bytes = frame.serialize();
        bytes[97] = 0;
        bytes[98] = 0;
        assert_eq!(
            EapolKeyFrame::parse(&bytes),
            Err(ParseError::LengthMismatch)
        );
        // And the reverse: key-data length past the body end.
        let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
        bytes[98] = 8;
        assert_eq!(
            EapolKeyFrame::parse(&bytes),
            Err(ParseError::LengthMismatch)
        );
        // Trailing padding past the declared body is still fine.
        let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
        bytes.extend_from_slice(&[0; 18]);
        assert!(EapolKeyFrame::parse(&bytes).is_ok());
    }

    #[test]
    fn received_version_is_preserved_for_mic() {
        // An AP speaking EAPOL version 1: its MIC covers the
        // version byte, so parse/serialize must not normalize
        // it to 2 before verifying.
        let mut frame = EapolKeyFrame::new(KeyInfo::new(), 7);
        frame.version = 1;
        let kck = [3u8; 16];
        frame.mic = frame.compute_mic(&kck);
        let bytes = frame.serialize();
        assert_eq!(bytes[0], 1);
        let parsed = EapolKeyFrame::parse(&bytes).expect("parse v1");
        assert_eq!(parsed, frame);
        assert!(parsed.verify_mic(&kck));
        // Flipping the version byte in flight breaks the MIC.
        let mut tampered = bytes.clone();
        tampered[0] = 2;
        let parsed = EapolKeyFrame::parse(&tampered).expect("parse v2");
        assert!(!parsed.verify_mic(&kck));
    }

    #[test]
    fn gtk_kde_parse_with_padding() {
        let gtk = [0xabu8; 16];
        let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 2, 0];
        kd.extend_from_slice(&gtk);
        kd.extend_from_slice(&[0xdd; 8]);
        let (id, parsed) = parse_gtk_kde(&kd).expect("gtk");
        assert_eq!(id, 2);
        assert_eq!(parsed, gtk);
        assert!(parse_gtk_kde(&[0xdd, 4, 1, 2]).is_none());
    }

    #[test]
    fn parse_rejects_bad_key_length() {
        // Only 16 (CCMP TK/GTK) and 32 (TKIP / 256-bit ciphers)
        // are legal RSN key lengths; everything else, including
        // the 0 and >64 absurdities, is a parse error so the
        // frame is discarded before the state machine sees it.
        for bad in [0u16, 1, 15, 17, 31, 33, 64, 65, 1024, u16::MAX] {
            let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
            bytes[7..9].copy_from_slice(&bad.to_be_bytes());
            assert_eq!(
                EapolKeyFrame::parse(&bytes),
                Err(ParseError::BadKeyLength),
                "key_length {bad} must be rejected"
            );
        }
        // Boundary controls: both legal values parse and are
        // preserved verbatim (the MIC covers the field).
        for good in [16u16, 32] {
            let mut bytes = EapolKeyFrame::new(KeyInfo::new(), 1).serialize();
            bytes[7..9].copy_from_slice(&good.to_be_bytes());
            let parsed = EapolKeyFrame::parse(&bytes).expect("legal key_length");
            assert_eq!(parsed.key_length, good);
            assert_eq!(parsed.serialize(), bytes);
        }
    }

    #[test]
    fn rsn_ie_extract_from_key_data() {
        // GTK KDE + RSN IE + 0xdd padding, the message-3 shape.
        let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0];
        kd.extend_from_slice(&[0x42; 16]);
        kd.extend_from_slice(&rsn_ie());
        while kd.len() % 8 != 0 {
            kd.push(0xdd);
        }
        assert_eq!(parse_rsn_ie(&kd), Some(rsn_ie().as_slice()));
        // RSN IE first, GTK after: order in the list is free.
        let mut kd = rsn_ie();
        kd.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0]);
        kd.extend_from_slice(&[0x42; 16]);
        assert_eq!(parse_rsn_ie(&kd), Some(rsn_ie().as_slice()));
        // Missing: GTK KDE + padding only.
        let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0];
        kd.extend_from_slice(&[0x42; 16]);
        kd.extend_from_slice(&[0xdd; 8]);
        assert_eq!(parse_rsn_ie(&kd), None);
        // Duplicate RSN IEs are ambiguous: refuse, don't pick one.
        let mut kd = rsn_ie();
        kd.extend_from_slice(&rsn_ie());
        assert_eq!(parse_rsn_ie(&kd), None);
        // Malformed element (length past the end) before the RSN
        // IE: the walk cannot be trusted, so no extraction.
        let mut kd = vec![0xdd, 200, 1, 2];
        kd.extend_from_slice(&rsn_ie());
        assert_eq!(parse_rsn_ie(&kd), None);
        assert_eq!(parse_rsn_ie(&[]), None);
    }

    #[test]
    fn kde_walk_rejects_duplicates_and_trailing_garbage() {
        let kde = |id: u8, gtk: u8| {
            let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, id, 0];
            kd.extend_from_slice(&[gtk; 16]);
            kd
        };
        // Duplicate GTK KDEs with different keys/ids: the first
        // must not silently win (group rekey has no RSN walk
        // beside this one to catch the tail).
        let mut kd = kde(1, 0x42);
        kd.extend_from_slice(&kde(2, 0x43));
        assert_eq!(parse_gtk_kde(&kd), None);
        // Malformed element after a good GTK.
        let mut kd = kde(1, 0x42);
        kd.extend_from_slice(&[0xdd, 200, 1, 2]);
        assert_eq!(parse_gtk_kde(&kd), None);
        // Single trailing non-padding byte after GTK or RSN IE.
        let mut kd = kde(1, 0x42);
        kd.push(0x42);
        assert_eq!(parse_gtk_kde(&kd), None);
        let mut kd = rsn_ie();
        kd.push(0x42);
        assert_eq!(parse_rsn_ie(&kd), None);
        // Padding run followed by garbage is not padding.
        let mut kd = kde(1, 0x42);
        kd.extend_from_slice(&[0xdd, 0xdd, 0x00]);
        assert_eq!(parse_gtk_kde(&kd), None);
        let mut kd = rsn_ie();
        kd.extend_from_slice(&[0xdd, 0xdd, 0x00, 0x30]);
        assert_eq!(parse_rsn_ie(&kd), None);
        // Controls: 1-7 bytes of pure 0xdd padding still parse
        // (the 8-byte-boundary pad can be a single byte), and a
        // lone GTK / RSN IE with no padding still parses.
        for pad in 0..8 {
            let mut kd = kde(1, 0x42);
            kd.extend_from_slice(&vec![0xdd; pad]);
            assert_eq!(parse_gtk_kde(&kd).map(|(id, _)| id), Some(1), "pad {pad}");
            let mut kd = rsn_ie();
            kd.extend_from_slice(&vec![0xdd; pad]);
            assert_eq!(parse_rsn_ie(&kd), Some(rsn_ie().as_slice()), "pad {pad}");
        }
    }

    #[test]
    #[should_panic(expected = "MAX_KEY_DATA_LEN")]
    fn serialize_refuses_oversized_key_data() {
        // Oversized key_data must fail loud, not truncate the
        // u16 body/key-data length fields into a lying frame.
        let mut frame = EapolKeyFrame::new(KeyInfo::new(), 1);
        frame.key_data = vec![0u8; MAX_KEY_DATA_LEN + 1];
        let _ = frame.serialize();
    }
}
