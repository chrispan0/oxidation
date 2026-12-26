//! Oxidation Pure WPA2-PSK supplicant (alpha).
//!
//! Chris decision (2026-12-24): no iwd/wpa_supplicant C exception;
//! Pure writes its own Rust supplicant. Scope for alpha is exactly
//! WPA2-PSK with CCMP: PMK from passphrase, 4-way handshake,
//! GTK install, group rekey. WPA3-SAE, EAP/802.1X, FT/roaming,
//! PMK caching and MFP are explicit non-goals until beta gates in
//! docs/pure-wifi-wpa2.md are met. Do not claim Wi-Fi support from
//! this crate alone: nl80211 association + key install + a real AP
//! interop run are still required (see the same doc).
//!
//! The supplicant is a pure state machine: bytes and a clock in,
//! actions out. It owns no sockets, so the handshake is unit-tested
//! against an in-test authenticator. The kernel-facing session
//! driver (`transport` module: scan/connect, EAPOL over the
//! nl80211 control port with an AF_PACKET fallback channel in
//! `packet`) is likewise socket-free and mock-tested; only the
//! binary opens the real sockets.
#![forbid(unsafe_code)]

pub mod aes;
pub mod boot;
pub mod eapol;
pub mod nl80211;
pub mod packet;
pub mod sha1;
pub mod transport;

use eapol::{EapolKeyFrame, KeyInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Associated (or associating), waiting for message 1.
    AwaitMessage1,
    /// Message 2 sent, waiting for message 3.
    AwaitMessage3,
    /// 4-way complete, port authorized. Group rekey still handled.
    Connected,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailReason {
    BadPassphrase,
    BadSsid,
    UnsupportedKeyVersion(u16),
    MicFailure,
    ReplayRegression,
    KeyUnwrapFailure,
    MissingGtk,
    Timeout,
    Protocol(&'static str),
}

/// Side effects the caller must perform, in order. Key material in
/// Install* actions must go straight to nl80211 NEW_KEY and must
/// never be logged; Debug is redacted for those variants by hand
/// below via `redacted` — callers must not format actions raw.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    SendEapol(Vec<u8>),
    InstallPairwiseKey {
        tk: [u8; 16],
        authenticator: [u8; 6],
    },
    InstallGroupKey {
        key_id: u8,
        gtk: Vec<u8>,
        rsc: [u8; 8],
    },
    SetPortAuthorized(bool),
    Connected,
    Failed(FailReason),
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::SendEapol(b) => write!(f, "SendEapol({} bytes)", b.len()),
            Action::InstallPairwiseKey { .. } => write!(f, "InstallPairwiseKey(<redacted>)"),
            Action::InstallGroupKey { key_id, .. } => {
                write!(f, "InstallGroupKey(id={key_id}, <redacted>)")
            }
            Action::SetPortAuthorized(v) => write!(f, "SetPortAuthorized({v})"),
            Action::Connected => write!(f, "Connected"),
            Action::Failed(r) => write!(f, "Failed({r:?})"),
        }
    }
}

pub struct Supplicant {
    ssid: Vec<u8>,
    pmk: [u8; 32],
    spa: [u8; 6],
    aa: [u8; 6],
    snonce: [u8; 32],
    state: State,
    ptk: Option<[u8; 48]>, // KCK || KEK || TK (CCMP)
    last_replay: Option<u64>,
    message1_replay: Option<u64>,
    deadline_secs: Option<u64>,
    retries: u8,
}

const HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const MAX_RETRIES: u8 = 3;

impl Supplicant {
    /// `snonce` must come from the kernel CRNG (binary reads
    /// /dev/urandom); it is injected so tests are deterministic.
    pub fn new(
        ssid: &[u8],
        passphrase: &[u8],
        spa: [u8; 6],
        aa: [u8; 6],
        snonce: [u8; 32],
    ) -> Result<Self, FailReason> {
        if ssid.is_empty() || ssid.len() > 32 {
            return Err(FailReason::BadSsid);
        }
        if passphrase.len() < 8 || passphrase.len() > 63 {
            return Err(FailReason::BadPassphrase);
        }
        let mut pmk = [0u8; 32];
        sha1::pbkdf2_hmac_sha1(passphrase, ssid, 4096, &mut pmk);
        Ok(Self::with_pmk(ssid.to_vec(), pmk, spa, aa, snonce))
    }

    pub fn with_pmk(
        ssid: Vec<u8>,
        pmk: [u8; 32],
        spa: [u8; 6],
        aa: [u8; 6],
        snonce: [u8; 32],
    ) -> Self {
        Self {
            ssid,
            pmk,
            spa,
            aa,
            snonce,
            state: State::AwaitMessage1,
            ptk: None,
            last_replay: None,
            message1_replay: None,
            deadline_secs: None,
            retries: 0,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn ssid(&self) -> &[u8] {
        &self.ssid
    }

    /// PMK derivation exposed for test vectors / raw-PSK config.
    pub fn derive_pmk(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
        let mut pmk = [0u8; 32];
        sha1::pbkdf2_hmac_sha1(passphrase, ssid, 4096, &mut pmk);
        pmk
    }

    fn derive_ptk(&self, anonce: &[u8; 32]) -> [u8; 48] {
        let mut data = Vec::with_capacity(76);
        data.extend_from_slice(std::cmp::min(&self.aa, &self.spa));
        data.extend_from_slice(std::cmp::max(&self.aa, &self.spa));
        data.extend_from_slice(std::cmp::min(anonce, &self.snonce));
        data.extend_from_slice(std::cmp::max(anonce, &self.snonce));
        let mut ptk = [0u8; 48];
        sha1::prf(&self.pmk, b"Pairwise key expansion", &data, &mut ptk);
        ptk
    }

    fn fail(&mut self, reason: FailReason) -> Vec<Action> {
        self.state = State::Failed;
        self.ptk = None;
        vec![Action::SetPortAuthorized(false), Action::Failed(reason)]
    }

    /// Feed one received EAPOL-Key frame. `now_secs` is a monotonic
    /// clock in seconds supplied by the caller.
    pub fn on_eapol(&mut self, bytes: &[u8], now_secs: u64) -> Vec<Action> {
        let frame = match EapolKeyFrame::parse(bytes) {
            Ok(f) => f,
            Err(_) => return Vec::new(), // not ours / garbage: ignore
        };
        if frame.key_info.version() != eapol::KEY_INFO_VERSION_HMAC_SHA1_AES {
            return self.fail(FailReason::UnsupportedKeyVersion(frame.key_info.version()));
        }
        if frame.key_info.error() {
            return self.fail(FailReason::Protocol("authenticator key error bit"));
        }
        match self.state {
            State::AwaitMessage1 | State::AwaitMessage3 => {
                if frame.key_info.pairwise() && frame.key_info.ack() && !frame.key_info.mic() {
                    self.on_message1(&frame, now_secs)
                } else if frame.key_info.pairwise()
                    && frame.key_info.ack()
                    && frame.key_info.mic()
                    && frame.key_info.install()
                {
                    self.on_message3(&frame, now_secs)
                } else {
                    Vec::new()
                }
            }
            State::Connected => {
                if !frame.key_info.pairwise() && frame.key_info.ack() && frame.key_info.mic() {
                    self.on_group_message1(&frame)
                } else if frame.key_info.pairwise() && frame.key_info.ack() && !frame.key_info.mic()
                {
                    // AP restarted the 4-way (rekey): start over with
                    // the same SNonce is wrong; caller must rebuild
                    // the supplicant with a fresh SNonce. Fail loud.
                    self.fail(FailReason::Protocol(
                        "pairwise rekey requires fresh supplicant/SNonce",
                    ))
                } else {
                    Vec::new()
                }
            }
            State::Failed => Vec::new(),
        }
    }

    fn on_message1(&mut self, frame: &EapolKeyFrame, now_secs: u64) -> Vec<Action> {
        if let Some(last) = self.last_replay {
            if frame.replay_counter < last {
                return self.fail(FailReason::ReplayRegression);
            }
            if frame.replay_counter == last && self.state == State::AwaitMessage3 {
                // Retransmitted M1: resend M2 unchanged.
                return vec![Action::SendEapol(self.build_message2(frame.replay_counter))];
            }
        }
        self.last_replay = Some(frame.replay_counter);
        self.message1_replay = Some(frame.replay_counter);
        self.ptk = Some(self.derive_ptk(&frame.nonce));
        self.state = State::AwaitMessage3;
        self.deadline_secs = Some(now_secs.saturating_add(HANDSHAKE_TIMEOUT_SECS));
        self.retries = 0;
        vec![Action::SendEapol(self.build_message2(frame.replay_counter))]
    }

    fn build_message2(&self, replay: u64) -> Vec<u8> {
        let ptk = self.ptk.expect("PTK derived in on_message1");
        let mut info = KeyInfo::new();
        info.set_pairwise(true);
        info.set_mic(true);
        let mut msg = EapolKeyFrame::new(info, replay);
        msg.nonce = self.snonce;
        msg.key_data = eapol::rsn_ie();
        msg.mic = msg.compute_mic(ptk[..16].try_into().expect("KCK"));
        msg.serialize()
    }

    fn on_message3(&mut self, frame: &EapolKeyFrame, _now_secs: u64) -> Vec<Action> {
        if self.state != State::AwaitMessage3 {
            return Vec::new();
        }
        if let Some(m1) = self.message1_replay {
            if frame.replay_counter <= m1 {
                return self.fail(FailReason::ReplayRegression);
            }
        }
        let ptk = match self.ptk {
            Some(p) => p,
            None => return self.fail(FailReason::Protocol("message 3 before message 1")),
        };
        let kck: [u8; 16] = ptk[..16].try_into().expect("KCK");
        if !frame.verify_mic(&kck) {
            return self.fail(FailReason::MicFailure);
        }
        if !frame.key_info.encrypted_key_data() {
            return self.fail(FailReason::Protocol("message 3 key data not encrypted"));
        }
        let kek: [u8; 16] = ptk[16..32].try_into().expect("KEK");
        let plain = match aes::key_unwrap(&kek, &frame.key_data) {
            Some(p) => p,
            None => return self.fail(FailReason::KeyUnwrapFailure),
        };
        let (gtk_id, gtk) = match eapol::parse_gtk_kde(&plain) {
            Some(g) => g,
            None => return self.fail(FailReason::MissingGtk),
        };
        self.last_replay = Some(frame.replay_counter);
        self.state = State::Connected;
        self.deadline_secs = None;

        let mut info = KeyInfo::new();
        info.set_pairwise(true);
        info.set_mic(true);
        info.set_secure(true);
        let mut msg4 = EapolKeyFrame::new(info, frame.replay_counter);
        msg4.mic = msg4.compute_mic(&kck);

        let tk: [u8; 16] = ptk[32..48].try_into().expect("TK");
        vec![
            Action::InstallPairwiseKey {
                tk,
                authenticator: self.aa,
            },
            Action::InstallGroupKey {
                key_id: gtk_id,
                gtk,
                rsc: frame.key_rsc,
            },
            Action::SendEapol(msg4.serialize()),
            Action::SetPortAuthorized(true),
            Action::Connected,
        ]
    }

    fn on_group_message1(&mut self, frame: &EapolKeyFrame) -> Vec<Action> {
        if let Some(last) = self.last_replay {
            if frame.replay_counter <= last {
                return self.fail(FailReason::ReplayRegression);
            }
        }
        let ptk = match self.ptk {
            Some(p) => p,
            None => return self.fail(FailReason::Protocol("group rekey without PTK")),
        };
        let kck: [u8; 16] = ptk[..16].try_into().expect("KCK");
        if !frame.verify_mic(&kck) {
            return self.fail(FailReason::MicFailure);
        }
        // Same gate as message 3: group key data must arrive
        // encrypted, never as plaintext KDEs.
        if !frame.key_info.encrypted_key_data() {
            return self.fail(FailReason::Protocol("group key data not encrypted"));
        }
        let kek: [u8; 16] = ptk[16..32].try_into().expect("KEK");
        let plain = match aes::key_unwrap(&kek, &frame.key_data) {
            Some(p) => p,
            None => return self.fail(FailReason::KeyUnwrapFailure),
        };
        let (gtk_id, gtk) = match eapol::parse_gtk_kde(&plain) {
            Some(g) => g,
            None => return self.fail(FailReason::MissingGtk),
        };
        self.last_replay = Some(frame.replay_counter);
        let mut info = KeyInfo::new();
        info.set_pairwise(false);
        info.set_key_index(gtk_id);
        info.set_mic(true);
        info.set_secure(true);
        let mut msg2 = EapolKeyFrame::new(info, frame.replay_counter);
        msg2.key_rsc = frame.key_rsc;
        msg2.mic = msg2.compute_mic(&kck);
        vec![
            Action::InstallGroupKey {
                key_id: gtk_id,
                gtk,
                rsc: frame.key_rsc,
            },
            Action::SendEapol(msg2.serialize()),
        ]
    }

    /// Drive timeouts. Returns Failed(Timeout) after MAX_RETRIES
    /// deadline expiries in AwaitMessage3; the caller deauthenticates
    /// and may retry association with a fresh supplicant.
    pub fn tick(&mut self, now_secs: u64) -> Vec<Action> {
        if self.state != State::AwaitMessage3 {
            return Vec::new();
        }
        if let Some(deadline) = self.deadline_secs {
            if now_secs >= deadline {
                self.retries += 1;
                if self.retries > MAX_RETRIES {
                    return self.fail(FailReason::Timeout);
                }
                self.deadline_secs = Some(now_secs.saturating_add(HANDSHAKE_TIMEOUT_SECS));
            }
        }
        Vec::new()
    }
}

impl Drop for Supplicant {
    fn drop(&mut self) {
        // Best-effort scrub; not a guarantee against compiler
        // elision, stated honestly in docs/pure-wifi-wpa2.md.
        self.pmk = [0; 32];
        self.ptk = None;
        self.snonce = [0; 32];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn pmk_ieee_test_vectors() {
        // Widely published WPA PMK vectors (IEEE 802.11i examples).
        assert_eq!(
            hex(&Supplicant::derive_pmk(b"password", b"IEEE")),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
        assert_eq!(
            hex(&Supplicant::derive_pmk(b"ThisIsAPassword", b"ThisIsASSID")),
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"
        );
    }

    #[test]
    fn ptk_derivation_vector() {
        // Independently computed with Python hashlib/hmac
        // (PBKDF2 + 802.11 PRF) for these fixed inputs.
        let spa = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];
        let aa = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let mut snonce = [0u8; 32];
        for (i, b) in snonce.iter_mut().enumerate() {
            *b = (i + 32) as u8;
        }
        let mut anonce = [0u8; 32];
        for (i, b) in anonce.iter_mut().enumerate() {
            *b = i as u8;
        }
        let sup = Supplicant::new(
            b"OxidationPure",
            b"correct horse battery staple",
            spa,
            aa,
            snonce,
        )
        .expect("supplicant");
        assert_eq!(
            hex(&sup.pmk),
            "34ffc110f85e3334510d84778a47e7de75ae7385d069f2895909300107660cf9"
        );
        assert_eq!(
            hex(&sup.derive_ptk(&anonce)),
            "db5859e2b0a527057e9ca5453ec1a432bf3d3aa8f7534b69865f295be3157ac6\
             7e00f90d26cd8e3e8b0b9b56ac46e591"
        );
    }

    /// Minimal authenticator: builds M1/M3 the way an AP would,
    /// verifies M2/M4 MICs, so the test is a real 4-way exchange,
    /// not the supplicant talking to itself.
    struct Authenticator {
        pmk: [u8; 32],
        aa: [u8; 6],
        spa: [u8; 6],
        anonce: [u8; 32],
        gtk: [u8; 16],
        replay: u64,
        ptk: Option<[u8; 48]>,
    }

    impl Authenticator {
        fn message1(&mut self) -> Vec<u8> {
            self.replay += 1;
            let mut info = KeyInfo::new();
            info.set_pairwise(true);
            info.set_ack(true);
            let mut f = EapolKeyFrame::new(info, self.replay);
            f.nonce = self.anonce;
            f.serialize()
        }
        fn accept_message2(&mut self, bytes: &[u8]) -> bool {
            let f = EapolKeyFrame::parse(bytes).expect("m2 parse");
            let mut data = Vec::new();
            data.extend_from_slice(std::cmp::min(&self.aa, &self.spa));
            data.extend_from_slice(std::cmp::max(&self.aa, &self.spa));
            data.extend_from_slice(std::cmp::min(&self.anonce, &f.nonce));
            data.extend_from_slice(std::cmp::max(&self.anonce, &f.nonce));
            let mut ptk = [0u8; 48];
            sha1::prf(&self.pmk, b"Pairwise key expansion", &data, &mut ptk);
            self.ptk = Some(ptk);
            f.key_info.mic()
                && !f.key_info.ack()
                && f.replay_counter == self.replay
                && f.verify_mic(ptk[..16].try_into().expect("kck"))
        }
        fn message3(&mut self) -> Vec<u8> {
            self.replay += 1;
            let ptk = self.ptk.expect("ptk");
            let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0];
            kd.extend_from_slice(&self.gtk);
            kd.extend_from_slice(&eapol::rsn_ie());
            while kd.len() % 8 != 0 {
                kd.push(0xdd);
            }
            let wrapped =
                aes::key_wrap(ptk[16..32].try_into().expect("kek"), &kd).expect("wrap gtk");
            let mut info = KeyInfo::new();
            info.set_pairwise(true);
            info.set_ack(true);
            info.set_mic(true);
            info.set_install(true);
            info.set_secure(true);
            info.set_encrypted_key_data(true);
            let mut f = EapolKeyFrame::new(info, self.replay);
            f.nonce = self.anonce;
            f.key_data = wrapped;
            f.mic = f.compute_mic(ptk[..16].try_into().expect("kck"));
            f.serialize()
        }
        fn accept_message4(&self, bytes: &[u8]) -> bool {
            let f = EapolKeyFrame::parse(bytes).expect("m4 parse");
            let ptk = self.ptk.expect("ptk");
            f.key_info.mic()
                && f.key_info.secure()
                && f.replay_counter == self.replay
                && f.verify_mic(ptk[..16].try_into().expect("kck"))
        }
        fn group_message1(&mut self, new_gtk: [u8; 16], key_id: u8) -> Vec<u8> {
            self.replay += 1;
            self.gtk = new_gtk;
            let ptk = self.ptk.expect("ptk");
            let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, key_id, 0];
            kd.extend_from_slice(&new_gtk);
            while kd.len() % 8 != 0 {
                kd.push(0xdd);
            }
            let wrapped =
                aes::key_wrap(ptk[16..32].try_into().expect("kek"), &kd).expect("wrap gtk");
            let mut info = KeyInfo::new();
            info.set_pairwise(false);
            info.set_key_index(key_id);
            info.set_ack(true);
            info.set_mic(true);
            info.set_secure(true);
            info.set_encrypted_key_data(true);
            let mut f = EapolKeyFrame::new(info, self.replay);
            f.key_data = wrapped;
            f.mic = f.compute_mic(ptk[..16].try_into().expect("kck"));
            f.serialize()
        }
    }

    fn pair() -> (Supplicant, Authenticator) {
        let spa = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];
        let aa = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let sup = Supplicant::new(
            b"OxidationPure",
            b"correct horse battery staple",
            spa,
            aa,
            [9; 32],
        )
        .expect("supplicant");
        let auth = Authenticator {
            pmk: Supplicant::derive_pmk(b"correct horse battery staple", b"OxidationPure"),
            aa,
            spa,
            anonce: [5; 32],
            gtk: [0x42; 16],
            replay: 0,
            ptk: None,
        };
        (sup, auth)
    }

    #[test]
    fn four_way_handshake_end_to_end() {
        let (mut sup, mut auth) = pair();
        let actions = sup.on_eapol(&auth.message1(), 0);
        let m2 = match &actions[0] {
            Action::SendEapol(b) => b.clone(),
            other => panic!("expected M2, got {other:?}"),
        };
        assert!(auth.accept_message2(&m2), "AP must verify M2 MIC");
        let actions = sup.on_eapol(&auth.message3(), 1);
        assert_eq!(sup.state(), State::Connected);
        assert!(matches!(actions[0], Action::InstallPairwiseKey { .. }));
        match &actions[1] {
            Action::InstallGroupKey { key_id, gtk, .. } => {
                assert_eq!(*key_id, 1);
                assert_eq!(gtk, &[0x42; 16]);
            }
            other => panic!("expected GTK install, got {other:?}"),
        }
        let m4 = match &actions[2] {
            Action::SendEapol(b) => b.clone(),
            other => panic!("expected M4, got {other:?}"),
        };
        assert!(auth.accept_message4(&m4), "AP must verify M4 MIC");
        assert_eq!(actions[3], Action::SetPortAuthorized(true));
        assert_eq!(actions[4], Action::Connected);

        // Group rekey after connection.
        let actions = sup.on_eapol(&auth.group_message1([0x77; 16], 2), 10);
        match &actions[0] {
            Action::InstallGroupKey { key_id, gtk, .. } => {
                assert_eq!(*key_id, 2);
                assert_eq!(gtk, &[0x77; 16]);
            }
            other => panic!("expected GTK rekey install, got {other:?}"),
        }
        assert!(matches!(actions[1], Action::SendEapol(_)));
    }

    #[test]
    fn wrong_passphrase_fails_at_message3_mic() {
        let spa = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];
        let aa = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
        let mut sup = Supplicant::new(b"OxidationPure", b"wrong passphrase here", spa, aa, [9; 32])
            .expect("supplicant");
        let (_good, mut auth) = pair();
        let actions = sup.on_eapol(&auth.message1(), 0);
        let m2 = match &actions[0] {
            Action::SendEapol(b) => b.clone(),
            other => panic!("expected M2, got {other:?}"),
        };
        assert!(!auth.accept_message2(&m2), "AP rejects wrong-passphrase M2");
        // Even if a forged/confused AP sent M3, MIC must fail here.
        let actions = sup.on_eapol(&auth.message3(), 1);
        assert_eq!(sup.state(), State::Failed);
        assert_eq!(actions[1], Action::Failed(FailReason::MicFailure));
    }

    #[test]
    fn replay_regression_and_timeout() {
        let (mut sup, mut auth) = pair();
        let m1 = auth.message1();
        sup.on_eapol(&m1, 0);
        // Retransmitted M1 (same replay) resends M2, no failure.
        let actions = sup.on_eapol(&m1, 1);
        assert!(matches!(actions[0], Action::SendEapol(_)));
        assert_eq!(sup.state(), State::AwaitMessage3);
        // Timeout after retries.
        let mut last = Vec::new();
        for t in [10, 20, 30, 40] {
            last = sup.tick(t);
        }
        assert_eq!(sup.state(), State::Failed);
        assert_eq!(last[1], Action::Failed(FailReason::Timeout));
    }

    #[test]
    fn group_rekey_requires_encrypted_key_data() {
        let (mut sup, mut auth) = pair();
        let actions = sup.on_eapol(&auth.message1(), 0);
        let m2 = match &actions[0] {
            Action::SendEapol(b) => b.clone(),
            other => panic!("expected M2, got {other:?}"),
        };
        assert!(auth.accept_message2(&m2));
        sup.on_eapol(&auth.message3(), 1);
        assert_eq!(sup.state(), State::Connected);
        // Valid MIC, but the encrypted-key-data bit is clear:
        // refuse instead of unwrapping plaintext-shaped data.
        let bytes = auth.group_message1([0x77; 16], 2);
        let mut frame = EapolKeyFrame::parse(&bytes).expect("group m1");
        frame.key_info.set_encrypted_key_data(false);
        let ptk = auth.ptk.expect("ptk");
        frame.mic = frame.compute_mic(ptk[..16].try_into().expect("kck"));
        let actions = sup.on_eapol(&frame.serialize(), 10);
        assert_eq!(sup.state(), State::Failed);
        assert_eq!(
            actions[1],
            Action::Failed(FailReason::Protocol("group key data not encrypted"))
        );
    }

    #[test]
    fn extreme_clock_does_not_overflow_deadline() {
        // now_secs is caller-supplied; a clock near u64::MAX
        // must saturate the handshake deadline, not panic
        // (debug) or wrap into the past (release).
        let (mut sup, mut auth) = pair();
        let actions = sup.on_eapol(&auth.message1(), u64::MAX);
        assert!(matches!(actions[0], Action::SendEapol(_)));
        for _ in 0..8 {
            sup.tick(u64::MAX);
        }
        assert_eq!(sup.state(), State::Failed);
    }

    #[test]
    fn config_validation() {
        assert!(matches!(
            Supplicant::new(b"", b"long enough passphrase", [0; 6], [0; 6], [0; 32]),
            Err(FailReason::BadSsid)
        ));
        assert!(matches!(
            Supplicant::new(b"ssid", b"short", [0; 6], [0; 6], [0; 32]),
            Err(FailReason::BadPassphrase)
        ));
    }
}
