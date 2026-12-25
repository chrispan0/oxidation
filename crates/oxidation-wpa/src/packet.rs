//! AF_PACKET EAPOL fallback channel: Ethernet framing for the
//! 4-way handshake on drivers without control-port-over-nl80211.
//!
//! Why this exists: the primary EAPOL path rides nl80211 control
//! port frames (`transport` module). Drivers that do not support
//! `NL80211_ATTR_CONTROL_PORT_OVER_NL80211` reject the ASSOCIATE
//! with EOPNOTSUPP; for those, EAPOL must travel as ordinary
//! Ethernet frames (ethertype 0x888e) on an AF_PACKET socket, the
//! spelling wpa_supplicant has used for decades. Association then
//! carries `ATTR_CONTROL_PORT` + ethertype but not
//! `ATTR_CONTROL_PORT_OVER_NL80211`, and the kernel delivers
//! inbound EAPOL to the packet socket instead of the netlink one.
//!
//! Safe-Rust route, measured 2026-12-25 (see
//! docs/pure-wifi-wpa2.md): neither `nix` 0.31.4/0.32.0 (the
//! `LinkAddr` tuple field is `pub(in super::super)`, the
//! `SockaddrLike` trait is sealed and its `from_raw` is unsafe)
//! nor `rustix` 1.1.7 (no `sockaddr_ll` type; `SocketAddrArg` is
//! an unsafe trait) nor `socket2` 0.6.7 (no packet address) can
//! bind/sendto AF_PACKET from safe Rust. The one maintained,
//! permissively licensed safe API that can is `smoltcp`'s
//! `phy::RawSocket` (0BSD, AF_PACKET/SOCK_RAW internally), so the
//! binary -- and only the binary, behind the `transport`
//! feature -- uses it as the frame socket. This module and the
//! session driver stay zero-dependency and zero-unsafe: framing,
//! filtering and the channel state are pure bytes over a
//! [`FrameSocket`] trait, mock-tested without a wireless device.
//!
//! Exposure note, stated plainly: smoltcp binds ETH_P_ALL, so the
//! fallback socket receives every frame on the interface while it
//! is open, not only EAPOL. [`PacketEapolChannel`] drops
//! everything that is not EAPOL addressed to us from the
//! authenticator before it reaches the supplicant, the socket is
//! opened only for the handshake (or only after the control-port
//! attempt failed, in auto mode), and it needs CAP_NET_RAW --
//! which the supplicant process already effectively holds via
//! CAP_NET_ADMIN for nl80211. A future nix `LinkAddr` constructor
//! would let this bind ETH_P_PAE only; that upstream gap is the
//! reason for the wider bind, not a preference.

use std::time::{Duration, Instant};

use crate::transport::{EapolChannel, ReceivedEapol};

/// IEEE 802.1X Port Access Entity ethertype.
pub const ETHERTYPE_PAE: u16 = 0x888e;
/// Ethernet header length (dst, src, ethertype).
pub const ETHERNET_HEADER_LEN: usize = 14;
/// Largest EAPOL frame we accept off the wire. EAPOL-Key frames
/// are a few hundred bytes; anything near MTU is not ours.
pub const MAX_EAPOL_FRAME_LEN: usize = 2048;

/// One raw Ethernet frame each way. `recv_frame` returns
/// `Ok(None)` on timeout. The binary supplies the real AF_PACKET
/// socket (smoltcp `RawSocket`, `transport` feature); tests
/// supply a scripted mock.
pub trait FrameSocket {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), String>;
    fn recv_frame(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
}

/// Build the Ethernet frame carrying one EAPOL payload to the
/// authenticator.
pub fn build_ethernet_frame(dst: [u8; 6], src: [u8; 6], eapol: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETHERNET_HEADER_LEN + eapol.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ETHERTYPE_PAE.to_be_bytes());
    frame.extend_from_slice(eapol);
    frame
}

/// Parse one received Ethernet frame. Returns `(src, eapol)` only
/// for EAPOL frames addressed to `spa` from `aa`; everything else
/// (other ethertypes, other stations, our own transmitted frames
/// looped back by the packet socket, truncated or oversized
/// frames) is `None`, never an error: on an ETH_P_ALL socket,
/// foreign traffic is the normal case, not a failure.
pub fn parse_ethernet_frame(frame: &[u8], spa: [u8; 6], aa: [u8; 6]) -> Option<ReceivedEapol> {
    if frame.len() < ETHERNET_HEADER_LEN + 4 || frame.len() > MAX_EAPOL_FRAME_LEN {
        return None;
    }
    if frame[0..6] != spa || frame[6..12] != aa {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_PAE {
        return None;
    }
    Some((aa, frame[ETHERNET_HEADER_LEN..].to_vec()))
}

/// EAPOL channel over an AF_PACKET frame socket. Bound (by the
/// socket implementation) before association so message 1 cannot
/// race past us; the session driver owns that ordering.
pub struct PacketEapolChannel<S: FrameSocket> {
    socket: S,
    spa: [u8; 6],
}

impl<S: FrameSocket> PacketEapolChannel<S> {
    pub fn new(socket: S, spa: [u8; 6]) -> Self {
        Self { socket, spa }
    }
}

impl<S: FrameSocket> EapolChannel for PacketEapolChannel<S> {
    fn send_eapol(&mut self, aa: [u8; 6], frame: &[u8]) -> Result<(), String> {
        // Message 4 must go out before the pairwise key is
        // installed: mac80211 encrypts AF_PACKET data frames
        // once a TK exists, the AP has not installed its side
        // until it verifies M4, and the encrypted M4 is dropped
        // (measured on mac80211_hwsim 2026-12-25). The session
        // driver defers InstallPairwiseKey until after this
        // send on the AF_PACKET channel; the control-port
        // spelling instead carries ATTR_CONTROL_PORT_NO_ENCRYPT
        // (see build_control_port_frame).
        self.socket
            .send_frame(&build_ethernet_frame(aa, self.spa, frame))
    }

    fn recv_eapol(&mut self, timeout: Duration) -> Result<Option<ReceivedEapol>, String> {
        // The authenticator address is not known to the channel
        // until the session driver has associated; it filters by
        // the returned source. Here we can only pre-filter on
        // destination + ethertype, so parse with a wildcard
        // source check done by hand instead of parse_ethernet_frame.
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(frame) = self.socket.recv_frame(remaining)? else {
                return Ok(None);
            };
            if frame.len() < ETHERNET_HEADER_LEN + 4 || frame.len() > MAX_EAPOL_FRAME_LEN {
                continue;
            }
            if frame[0..6] != self.spa {
                continue;
            }
            if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_PAE {
                continue;
            }
            let mut src = [0u8; 6];
            src.copy_from_slice(&frame[6..12]);
            if src == self.spa {
                continue; // our own frame looped back
            }
            return Ok(Some((src, frame[ETHERNET_HEADER_LEN..].to_vec())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const AA: [u8; 6] = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
    const SPA: [u8; 6] = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];

    #[derive(Default)]
    struct MockSocket {
        inbox: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl FrameSocket for MockSocket {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
            self.sent.push(frame.to_vec());
            Ok(())
        }
        fn recv_frame(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            Ok(self.inbox.pop_front())
        }
    }

    #[test]
    fn ethernet_frame_round_trip_and_filters() {
        let eapol = [2u8, 3, 0, 95, 2];
        let frame = build_ethernet_frame(AA, SPA, &eapol);
        assert_eq!(&frame[0..6], &AA);
        assert_eq!(&frame[6..12], &SPA);
        assert_eq!(&frame[12..14], &[0x88, 0x8e]);
        // Inbound direction: AP -> us parses, us -> AP does not.
        let inbound = build_ethernet_frame(SPA, AA, &eapol);
        assert_eq!(
            parse_ethernet_frame(&inbound, SPA, AA),
            Some((AA, eapol.to_vec()))
        );
        assert_eq!(parse_ethernet_frame(&frame, SPA, AA), None, "own TX");
        // Wrong ethertype, wrong peer, truncated, oversized.
        let mut ip = inbound.clone();
        ip[12] = 0x08;
        ip[13] = 0x00;
        assert_eq!(parse_ethernet_frame(&ip, SPA, AA), None);
        assert_eq!(parse_ethernet_frame(&inbound, SPA, [1; 6]), None);
        assert_eq!(parse_ethernet_frame(&inbound[..10], SPA, AA), None);
        let big = build_ethernet_frame(SPA, AA, &vec![0u8; MAX_EAPOL_FRAME_LEN]);
        assert_eq!(parse_ethernet_frame(&big, SPA, AA), None);
    }

    #[test]
    fn channel_skips_foreign_traffic_until_eapol() {
        let mut socket = MockSocket::default();
        // Foreign IP frame, our own looped-back M2, then real M1.
        let mut ip = build_ethernet_frame(SPA, AA, &[0x45; 40]);
        ip[12] = 0x08;
        ip[13] = 0x00;
        socket.inbox.push_back(ip);
        socket
            .inbox
            .push_back(build_ethernet_frame(AA, SPA, &[2, 3, 0, 95]));
        socket
            .inbox
            .push_back(build_ethernet_frame([0xff; 6], AA, &[2, 3, 0, 95]));
        socket
            .inbox
            .push_back(build_ethernet_frame(SPA, AA, &[2, 3, 0, 95, 9]));
        let mut channel = PacketEapolChannel::new(socket, SPA);
        let (src, frame) = channel
            .recv_eapol(Duration::from_secs(1))
            .expect("recv")
            .expect("eapol");
        assert_eq!(src, AA);
        assert_eq!(frame, vec![2, 3, 0, 95, 9]);
        // Empty inbox is a timeout, not an error.
        assert_eq!(
            channel.recv_eapol(Duration::from_millis(1)).expect("recv"),
            None
        );
        // Send wraps in Ethernet to the authenticator.
        channel.send_eapol(AA, &[2, 3, 0, 95]).expect("send");
        assert_eq!(channel.socket.sent.len(), 1);
        assert_eq!(&channel.socket.sent[0][0..6], &AA);
        assert_eq!(&channel.socket.sent[0][12..14], &[0x88, 0x8e]);
    }
}
