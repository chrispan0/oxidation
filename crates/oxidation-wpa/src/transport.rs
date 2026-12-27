//! nl80211 session driver: scan / connect / EAPOL handshake glue
//! between the byte codec (`crate::nl80211`), the pure supplicant
//! state machine (`crate::Supplicant`) and a byte transport.
//!
//! The driver owns no socket. [`Transport`] is one datagram in,
//! one datagram out; the binary supplies the real AF_NETLINK
//! socket (workspace `nix` pin, `transport` feature), tests supply
//! a scripted mock that plays kernel + authenticator. That split
//! keeps this crate zero-unsafe and the library zero-dependency,
//! and it is what makes the full connect sequence testable in a
//! VM with no wireless device.
//!
//! EAPOL travels as nl80211 control-port frames
//! (`CMD_CONTROL_PORT_FRAME`) when the driver supports it, with
//! an AF_PACKET fallback channel (`crate::packet`) for drivers
//! that reject control-port-over-nl80211 with EOPNOTSUPP or
//! associate but never deliver EAPOL. See docs/pure-wifi-wpa2.md
//! for the safe-Rust route, the ETH_P_ALL exposure note and the
//! hwsim proof steps. No hardware claim is made here.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::nl80211::{self, Bss, ParsedMessage};
use crate::{Action, Supplicant};

/// Most BSS entries one scan dump may return. The pending-event
/// queue is already flood-capped, but the result list itself
/// grew for the whole dump deadline; a hostile driver/kernel
/// reply stream must not dictate allocation. Real scans see
/// tens of APs, dense ones a few hundred.
const MAX_SCAN_RESULTS: usize = 1024;

/// One netlink datagram each way. `recv` returns `Ok(None)` on
/// timeout so the driver can drive supplicant timers; a datagram
/// may contain several netlink messages (dump replies do).
pub trait Transport {
    fn send(&mut self, datagram: &[u8]) -> Result<(), String>;
    fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
    /// Join nl80211 multicast groups by bind mask. Called once,
    /// after family resolution and before any request that can
    /// produce events. The real socket implementation swaps in a
    /// fresh socket bound with the mask (nix has no
    /// NETLINK_ADD_MEMBERSHIP setsockopt wrapper, and a socket
    /// auto-bound by its first send cannot be re-bound).
    fn join_multicast(&mut self, _mask: u32) -> Result<(), String> {
        Ok(())
    }
}

/// One received EAPOL frame: (source MAC, raw EAPOL payload).
pub type ReceivedEapol = ([u8; 6], Vec<u8>);

/// One EAPOL channel beside the nl80211 socket: the AF_PACKET
/// fallback. `recv_eapol` returns the source MAC with the raw
/// EAPOL payload; the session driver still checks the source is
/// the authenticator it associated with.
pub trait EapolChannel {
    fn send_eapol(&mut self, aa: [u8; 6], frame: &[u8]) -> Result<(), String>;
    fn recv_eapol(&mut self, timeout: Duration) -> Result<Option<ReceivedEapol>, String>;
}

/// How EAPOL should travel for one connect attempt.
pub enum EapolMode<'a> {
    /// nl80211 control-port frames only. Drivers without
    /// control-port-over-nl80211 support fail loud (EOPNOTSUPP).
    ControlPort,
    /// AF_PACKET only: associate without the over-nl80211 attr
    /// and run the handshake on this channel, which the caller
    /// must have bound before association so M1 cannot race past.
    AfPacket(&'a mut (dyn EapolChannel + 'a)),
    /// Control port first; on EOPNOTSUPP at ASSOCIATE, or on
    /// association with no EAPOL delivered within
    /// [`AUTO_FALLBACK_FIRST_FRAME`], disconnect and retry the
    /// whole authenticate/associate/handshake on a channel from
    /// this factory. The factory runs only when the fallback is
    /// actually needed, so a missing CAP_NET_RAW never breaks a
    /// control-port-capable driver.
    Auto(&'a mut dyn FnMut() -> Result<Box<dyn EapolChannel>, String>),
}

/// In auto mode, how long to wait for the first EAPOL frame via
/// the control port before concluding the driver associates but
/// does not deliver EAPOL and falling back to AF_PACKET. APs send
/// M1 immediately after association; 4 s is generous.
pub const AUTO_FALLBACK_FIRST_FRAME: Duration = Duration::from_secs(4);

/// NLMSG_ERROR carries `-errno` in an `i32`. Negating it
/// directly overflows for `i32::MIN` (panic in debug, a
/// negative "errno" in release), so report the magnitude as
/// `u32` and clamp only the `io::Error` rendering, which
/// cannot represent 2147483648.
fn kernel_errno(error: i32) -> u32 {
    error.unsigned_abs()
}

fn kernel_os_error(error: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(error.checked_neg().unwrap_or(i32::MAX))
}

/// A kernel ACK rejection, with the errno kept structured so the
/// auto fallback can key on EOPNOTSUPP instead of matching text.
struct AckError {
    message: String,
    errno: Option<i32>,
}

impl From<AckError> for String {
    fn from(e: AckError) -> String {
        e.message
    }
}

impl From<String> for AckError {
    fn from(message: String) -> AckError {
        AckError {
            message,
            errno: None,
        }
    }
}

/// One connect attempt's failure. `fallback` marks the two
/// control-port failure shapes auto mode retries on AF_PACKET;
/// everything else (wrong passphrase MIC failure, association
/// status, timeout after EAPOL flowed) is fatal in every mode.
struct AttemptError {
    message: String,
    fallback: bool,
}

impl From<String> for AttemptError {
    fn from(message: String) -> AttemptError {
        AttemptError {
            message,
            fallback: false,
        }
    }
}

impl From<AckError> for AttemptError {
    fn from(e: AckError) -> AttemptError {
        AttemptError {
            message: e.message,
            fallback: false,
        }
    }
}

/// Split one datagram into its netlink messages. Trailing garbage
/// or a truncated final message stops the split instead of
/// panicking; the messages before it are still usable.
pub fn split_messages(datagram: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + 16 <= datagram.len() {
        let len = u32::from_ne_bytes(datagram[offset..offset + 4].try_into().expect("4")) as usize;
        if len < 16 || offset + len > datagram.len() {
            break;
        }
        out.push(&datagram[offset..offset + len]);
        offset += (len + 3) & !3;
    }
    out
}

const RECV_SLICE: Duration = Duration::from_millis(250);

pub struct Session<T: Transport> {
    transport: T,
    family_id: u16,
    ifindex: u32,
    seq: u32,
    /// Events that arrived while waiting for an ACK or a dump.
    /// Dropping these is how supplicants lose the connect result
    /// that raced the CONNECT ack, so they queue instead.
    pending: VecDeque<ParsedMessage>,
}

impl<T: Transport> Session<T> {
    /// Resolve the nl80211 family id + multicast groups, join the
    /// scan/mlme groups, and return a ready session. Fails loud if
    /// the kernel has no nl80211 (no cfg80211): that is the wired
    /// VM case, and it must never look like "no networks found".
    pub fn open(mut transport: T, ifindex: u32) -> Result<Self, String> {
        let mut seq = 1u32;
        transport.send(&nl80211::build_get_family(seq, "nl80211"))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let info = loop {
            let Some(datagram) = transport.recv(remaining(deadline, "family resolve")?)? else {
                continue;
            };
            let mut found = None;
            for raw in split_messages(&datagram) {
                let Some(msg) = nl80211::parse_message(raw) else {
                    continue;
                };
                if msg.seq != seq {
                    continue;
                }
                if let Some(error) = msg.error {
                    if error != 0 {
                        return Err(format!(
                            "nl80211 family resolve rejected: {} (errno {})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ));
                    }
                    continue;
                }
                found = nl80211::parse_family_info(&msg);
            }
            if let Some(info) = found {
                break info;
            }
        };
        seq += 1;
        transport.join_multicast(info.group_mask(&["scan", "mlme"]))?;
        Ok(Self {
            transport,
            family_id: info.id,
            ifindex,
            seq,
            pending: VecDeque::new(),
        })
    }

    pub fn family_id(&self) -> u16 {
        self.family_id
    }

    fn next_seq(&mut self) -> u32 {
        self.seq += 1;
        self.seq
    }

    /// Next parsed message: queued events first, then the wire.
    /// `Ok(None)` means the slice timed out with nothing queued.
    fn next_message(&mut self, timeout: Duration) -> Result<Option<ParsedMessage>, String> {
        if let Some(msg) = self.pending.pop_front() {
            return Ok(Some(msg));
        }
        let Some(datagram) = self.transport.recv(timeout)? else {
            return Ok(None);
        };
        let mut msgs: VecDeque<ParsedMessage> = split_messages(&datagram)
            .into_iter()
            .filter_map(nl80211::parse_message)
            .collect();
        let first = msgs.pop_front();
        self.pending.extend(msgs);
        Ok(first)
    }

    /// Send a request and wait for its ACK, queueing any events
    /// that arrive first. A nonzero NLMSG_ERROR is the kernel
    /// rejecting the request (e.g. EOPNOTSUPP for a driver without
    /// control-port-over-nl80211) and is reported with its errno.
    fn request_ack(
        &mut self,
        what: &str,
        build: impl FnOnce(u16, u32) -> Vec<u8>,
    ) -> Result<(), String> {
        self.request_ack_errno(what, build).map_err(String::from)
    }

    fn request_ack_errno(
        &mut self,
        what: &str,
        build: impl FnOnce(u16, u32) -> Vec<u8>,
    ) -> Result<(), AckError> {
        let seq = self.next_seq();
        let family = self.family_id;
        self.transport.send(&build(family, seq))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let Some(msg) = self.next_message(remaining(deadline, what)?)? else {
                continue;
            };
            if msg.seq == seq {
                if let Some(error) = msg.error {
                    if error == 0 {
                        return Ok(());
                    }
                    return Err(AckError {
                        message: format!(
                            "{what} rejected by kernel: {} (errno {})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ),
                        errno: error.checked_neg(),
                    });
                }
            }
            // An event (or a reply to something else): queue it for
            // whoever waits next instead of dropping it.
            self.pending.push_back(msg);
            // Avoid spinning on a queue that only holds events
            // while the ACK is still in flight: if the queue grew
            // without a wire read, next_message returns instantly.
            // The deadline check in remaining() still bounds us,
            // but yield the slice to the transport.
            if self.pending.len() > 64 {
                return Err(AckError::from(format!(
                    "{what}: event flood while waiting for ACK"
                )));
            }
            std::thread::sleep(Duration::from_millis(1));
            // Re-queue order is preserved; but to actually read the
            // wire next, move queued events aside. Simpler: read
            // the transport directly here.
            if let Some(datagram) = self.transport.recv(RECV_SLICE)? {
                {
                    for raw in split_messages(&datagram) {
                        if let Some(m) = nl80211::parse_message(raw) {
                            if m.seq == seq {
                                if let Some(error) = m.error {
                                    if error == 0 {
                                        return Ok(());
                                    }
                                    return Err(AckError {
                                        message: format!(
                                            "{what} rejected by kernel: {} (errno {})",
                                            kernel_os_error(error),
                                            kernel_errno(error)
                                        ),
                                        errno: error.checked_neg(),
                                    });
                                }
                            }
                            self.pending.push_back(m);
                        }
                    }
                }
            }
        }
    }

    /// Trigger a scan, wait for completion, dump and parse the
    /// BSS list. An aborted scan is an error, not an empty list.
    pub fn scan(&mut self, ssid: Option<&[u8]>, timeout: Duration) -> Result<Vec<Bss>, String> {
        let ifindex = self.ifindex;
        self.request_ack("trigger scan", |family, seq| {
            nl80211::build_trigger_scan(family, seq, ifindex, ssid)
        })?;
        let deadline = Instant::now() + timeout;
        loop {
            let Some(msg) = self.next_message(remaining(deadline, "scan")?)? else {
                continue;
            };
            match msg.cmd {
                Some(nl80211::CMD_NEW_SCAN_RESULTS) => break,
                Some(nl80211::CMD_SCAN_ABORTED) => {
                    return Err("scan aborted by kernel/driver".into());
                }
                _ => self.pending.push_back(msg),
            }
            if self.pending.len() > 64 {
                return Err("scan: event flood while waiting for results".into());
            }
            std::thread::sleep(Duration::from_millis(1));
            // Same wire-read concern as request_ack: if only queued
            // events exist, next_message never blocks. Force a wire
            // read when the queue is non-empty and no scan event
            // has been seen by checking the transport directly.
            if let Some(datagram) = self.transport.recv(RECV_SLICE)? {
                for raw in split_messages(&datagram) {
                    if let Some(m) = nl80211::parse_message(raw) {
                        self.pending.push_back(m);
                    }
                }
            }
        }
        // Dump results.
        let seq = self.next_seq();
        self.transport
            .send(&nl80211::build_get_scan(self.family_id, seq, ifindex))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut results = Vec::new();
        loop {
            let Some(msg) = self.next_message(remaining(deadline, "scan dump")?)? else {
                continue;
            };
            if msg.family_id == nl80211::NLMSG_DONE && msg.seq == seq {
                return Ok(results);
            }
            if msg.seq == seq {
                if let Some(error) = msg.error {
                    if error != 0 {
                        return Err(format!(
                            "scan dump rejected: {} (errno {})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ));
                    }
                    continue;
                }
                if msg.cmd == Some(nl80211::CMD_NEW_SCAN_RESULTS) {
                    if let Some(bss) = nl80211::parse_bss(&msg) {
                        if results.len() >= MAX_SCAN_RESULTS {
                            return Err(format!(
                                "scan dump: more than {MAX_SCAN_RESULTS} results; refusing"
                            ));
                        }
                        results.push(bss);
                    }
                    continue;
                }
            }
            self.pending.push_back(msg);
            if self.pending.len() > 256 {
                return Err("scan dump: event flood".into());
            }
            std::thread::sleep(Duration::from_millis(1));
            if let Some(datagram) = self.transport.recv(RECV_SLICE)? {
                for raw in split_messages(&datagram) {
                    if let Some(m) = nl80211::parse_message(raw) {
                        self.pending.push_back(m);
                    }
                }
            }
        }
    }

    pub fn disconnect(&mut self) -> Result<(), String> {
        let ifindex = self.ifindex;
        self.request_ack("disconnect", |family, seq| {
            nl80211::build_disconnect(family, seq, ifindex)
        })
    }

    /// Hold an established association for up to `timeout`:
    /// `Ok(true)` when the kernel reports the link dropped
    /// (CMD_DISCONNECT / CMD_DEAUTHENTICATE on the mlme group --
    /// AP deauth, beacon loss, driver reset), `Ok(false)` when
    /// the slice elapsed with the link still up. Other events
    /// (scan results, control-port frames such as a group
    /// rekey) are drained and discarded: post-connect group
    /// rekey handling is still owed (docs/pure-wifi-wpa2.md), and
    /// if a rekey failure drops the link the disconnect event
    /// still arrives here and the caller reconnects. A
    /// transport error is a drop the caller must reconnect
    /// from, reported as `Err` so it is logged distinctly.
    pub fn wait_disconnect(&mut self, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            let slice = (deadline - Instant::now()).min(RECV_SLICE);
            let Some(msg) = self.next_message(slice)? else {
                continue;
            };
            if matches!(
                msg.cmd,
                Some(nl80211::CMD_DISCONNECT) | Some(nl80211::CMD_DEAUTHENTICATE)
            ) {
                return Ok(true);
            }
        }
    }

    /// Full station flow over the nl80211 control port: scan,
    /// AUTHENTICATE, ASSOCIATE, then the 4-way handshake applying
    /// every supplicant action to nl80211 (keys, port-authorized)
    /// and the control port (EAPOL) until Connected or Failed.
    /// Any failure disconnects before returning: a
    /// half-authorized station must not linger.
    /// `make_supplicant` may be called more than once in auto
    /// mode (fresh SNonce per call is the caller's job).
    pub fn connect_and_handshake(
        &mut self,
        ssid: &[u8],
        bssid: Option<[u8; 6]>,
        timeout: Duration,
        make_supplicant: impl FnMut([u8; 6]) -> Result<Supplicant, String>,
    ) -> Result<[u8; 6], String> {
        self.connect_and_handshake_with(
            ssid,
            bssid,
            timeout,
            make_supplicant,
            EapolMode::ControlPort,
        )
    }

    /// [`Self::connect_and_handshake`] with the EAPOL channel
    /// spelled out: control port, AF_PACKET, or auto (control
    /// port, falling back to AF_PACKET on EOPNOTSUPP at ASSOCIATE
    /// or on association with no EAPOL delivered).
    pub fn connect_and_handshake_with(
        &mut self,
        ssid: &[u8],
        bssid: Option<[u8; 6]>,
        timeout: Duration,
        mut make_supplicant: impl FnMut([u8; 6]) -> Result<Supplicant, String>,
        mode: EapolMode<'_>,
    ) -> Result<[u8; 6], String> {
        match self.connect_inner(ssid, bssid, timeout, &mut make_supplicant, mode) {
            Ok(aa) => Ok(aa),
            Err(e) => {
                // Best effort: SOCKET_OWNER also drops the
                // connection when this process exits.
                let _ = self.disconnect();
                Err(e)
            }
        }
    }

    fn connect_inner(
        &mut self,
        ssid: &[u8],
        bssid: Option<[u8; 6]>,
        timeout: Duration,
        make_supplicant: &mut dyn FnMut([u8; 6]) -> Result<Supplicant, String>,
        mode: EapolMode<'_>,
    ) -> Result<[u8; 6], String> {
        let started = Instant::now();
        let deadline = started + timeout;
        // Userspace SME: scan, pick the BSS, AUTHENTICATE, then
        // ASSOCIATE. CMD_CONNECT (kernel SME) timed out with
        // status 1 on mac80211_hwsim for every spelling tried
        // including `iw connect`, while this flow associated
        // immediately; see build_authenticate in nl80211.rs.
        let results = self.scan(Some(ssid), timeout.min(Duration::from_secs(15)))?;
        let bss = results
            .into_iter()
            .filter(|b| b.ssid.as_deref() == Some(ssid))
            .filter(|b| bssid.is_none_or(|pin| pin == b.bssid))
            .max_by_key(|b| b.signal_mbm.unwrap_or(i32::MIN))
            .ok_or_else(|| {
                format!(
                    "SSID {:?} not found in scan{}",
                    String::from_utf8_lossy(ssid),
                    if bssid.is_some() {
                        " at pinned BSSID"
                    } else {
                        ""
                    }
                )
            })?;
        if bss.frequency_mhz == 0 {
            return Err("scan result carried no frequency".into());
        }
        match mode {
            EapolMode::ControlPort => self
                .attempt(ssid, &bss, started, deadline, make_supplicant, None, None)
                .map_err(|e| e.message),
            EapolMode::AfPacket(channel) => self
                .attempt(
                    ssid,
                    &bss,
                    started,
                    deadline,
                    make_supplicant,
                    Some(channel),
                    None,
                )
                .map_err(|e| e.message),
            EapolMode::Auto(factory) => {
                match self.attempt(
                    ssid,
                    &bss,
                    started,
                    deadline,
                    make_supplicant,
                    None,
                    Some(AUTO_FALLBACK_FIRST_FRAME),
                ) {
                    Ok(aa) => Ok(aa),
                    Err(e) if e.fallback => {
                        // Drop the half-open association before
                        // retrying on AF_PACKET; the channel is
                        // opened now, before the second ASSOCIATE,
                        // so message 1 cannot race past it.
                        let _ = self.disconnect();
                        self.pending.clear();
                        let mut channel = factory().map_err(|open_err| {
                            format!(
                                "control-port EAPOL unavailable ({}) and AF_PACKET \
                                 fallback could not open: {open_err}",
                                e.message
                            )
                        })?;
                        self.attempt(
                            ssid,
                            &bss,
                            started,
                            deadline,
                            make_supplicant,
                            Some(&mut *channel),
                            None,
                        )
                        .map_err(|retry| {
                            format!(
                                "AF_PACKET fallback failed after control-port \
                                 failure ({}): {}",
                                e.message, retry.message
                            )
                        })
                    }
                    Err(e) => Err(e.message),
                }
            }
        }
    }

    /// One authenticate/associate/handshake attempt. `channel:
    /// None` is the control-port spelling; `Some` is AF_PACKET.
    /// `auto_first_frame: Some(d)` marks the control-port
    /// attempt of auto mode, whose EOPNOTSUPP / silent-EAPOL
    /// (no frame within `d` of association) failures are
    /// fallback-eligible instead of fatal.
    #[allow(clippy::too_many_arguments)]
    fn attempt(
        &mut self,
        ssid: &[u8],
        bss: &Bss,
        started: Instant,
        deadline: Instant,
        make_supplicant: &mut dyn FnMut([u8; 6]) -> Result<Supplicant, String>,
        mut channel: Option<&mut (dyn EapolChannel + '_)>,
        auto_first_frame: Option<Duration>,
    ) -> Result<[u8; 6], AttemptError> {
        let ifindex = self.ifindex;
        let aa = bss.bssid;
        self.request_ack("authenticate", |family, seq| {
            nl80211::build_authenticate(family, seq, ifindex, aa, ssid, bss.frequency_mhz)
        })?;
        let status = self.wait_mlme(nl80211::CMD_AUTHENTICATE, aa, deadline, "authenticate")?;
        if status != 0 {
            return Err(AttemptError::from(format!(
                "authentication failed: 802.11 status code {status}"
            )));
        }
        let control_port = channel.is_none();
        self.request_ack_errno("associate", |family, seq| {
            nl80211::build_associate_mode(
                family,
                seq,
                ifindex,
                aa,
                ssid,
                bss.frequency_mhz,
                control_port,
            )
        })
        .map_err(|e| AttemptError {
            fallback: auto_first_frame.is_some() && e.errno == Some(95), // EOPNOTSUPP
            message: e.message,
        })?;
        let status = self.wait_mlme(nl80211::CMD_ASSOCIATE, aa, deadline, "associate")?;
        if status != 0 {
            return Err(AttemptError::from(format!(
                "association failed: 802.11 status code {status}"
            )));
        }
        let associated_at = Instant::now();
        let mut supplicant = make_supplicant(aa)?;
        // Downgrade protection: message 3 must repeat the RSN
        // IE this BSS advertised in scan. Without one in scan
        // the supplicant keeps its fail-closed default (the IE
        // we associated with).
        if let Some(rsn_ie) = &bss.rsn_ie {
            supplicant.set_expected_rsn_ie(rsn_ie.clone());
        }
        let mut received_eapol = false;
        loop {
            if Instant::now() >= deadline {
                return Err(AttemptError::from("handshake timed out".to_string()));
            }
            if !received_eapol
                && auto_first_frame.is_some_and(|limit| associated_at.elapsed() >= limit)
            {
                return Err(AttemptError {
                    message: format!(
                        "associated but no EAPOL delivered via control port \
                         within {}s",
                        auto_first_frame.map_or(0, |d| d.as_secs())
                    ),
                    fallback: true,
                });
            }
            // EAPOL in: control-port event, or AF_PACKET frame.
            // In AF_PACKET mode still drain netlink (nonblocking)
            // so a disconnect event is not missed while waiting
            // on the packet socket.
            let mut eapol: Option<Vec<u8>> = None;
            let nl_timeout = if channel.is_some() {
                Duration::ZERO
            } else {
                RECV_SLICE
            };
            match self.next_message(nl_timeout)? {
                Some(msg) if msg.cmd == Some(nl80211::CMD_CONTROL_PORT_FRAME) => {
                    // Only the authenticator we associated with may
                    // drive the handshake.
                    let peer_ok = msg
                        .attr_mac(nl80211::ATTR_MAC)
                        .is_none_or(|peer| peer == aa);
                    if peer_ok && channel.is_none() {
                        eapol = msg.attr_bytes(nl80211::ATTR_FRAME).map(<[u8]>::to_vec);
                    }
                }
                Some(msg) if msg.cmd == Some(nl80211::CMD_DISCONNECT) => {
                    return Err(AttemptError::from(
                        "disconnected during handshake".to_string(),
                    ));
                }
                Some(_) => {}
                None => {}
            }
            if eapol.is_none() {
                if let Some(channel) = channel.as_deref_mut() {
                    if let Some((src, frame)) = channel.recv_eapol(RECV_SLICE)? {
                        if src == aa {
                            eapol = Some(frame);
                        }
                    }
                }
            }
            match eapol {
                Some(frame) => {
                    received_eapol = true;
                    let actions = supplicant.on_eapol(&frame, started.elapsed().as_secs());
                    if self.apply_actions(aa, actions, channel.as_deref_mut())? {
                        return Ok(aa);
                    }
                }
                None => {
                    let actions = supplicant.tick(started.elapsed().as_secs());
                    if self.apply_actions(aa, actions, channel.as_deref_mut())? {
                        return Ok(aa);
                    }
                }
            }
        }
    }

    /// Wait for an AUTHENTICATE/ASSOCIATE result event from `aa`
    /// and return its 802.11 status code (0 = success). The
    /// kernel reports the status inside the management frame in
    /// ATTR_FRAME (auth: algo/transaction/status at bytes
    /// 24/26/28; assoc resp: capability/status/AID at 24/26/28),
    /// or ATTR_STATUS_CODE on some drivers; TIMED_OUT means the
    /// AP never answered. Other events (EAPOL M1 can race the
    /// associate result, the CMD_CONNECT result follows it) queue
    /// for the handshake loop instead of being dropped.
    fn wait_mlme(
        &mut self,
        cmd: u8,
        aa: [u8; 6],
        deadline: Instant,
        what: &str,
    ) -> Result<u16, String> {
        loop {
            let Some(msg) = self.next_message(remaining(deadline, what)?)? else {
                continue;
            };
            if msg.cmd == Some(cmd) && msg.seq == 0 {
                if msg.attr_bytes(nl80211::ATTR_TIMED_OUT).is_some() {
                    return Err(format!("{what} timed out: AP did not answer"));
                }
                if let Some(status) = msg.attr_u16(nl80211::ATTR_STATUS_CODE) {
                    return Ok(status);
                }
                let frame = msg
                    .attr_bytes(nl80211::ATTR_FRAME)
                    .ok_or_else(|| format!("{what} result carried no frame"))?;
                // addr2 (transmitter) must be the AP we addressed.
                if frame.len() < 30 || frame[10..16] != aa {
                    continue;
                }
                let offset = if cmd == nl80211::CMD_AUTHENTICATE {
                    28
                } else {
                    26
                };
                return Ok(u16::from_le_bytes([frame[offset], frame[offset + 1]]));
            }
            if msg.cmd == Some(nl80211::CMD_DISCONNECT) {
                return Err(format!("disconnected by AP/driver during {what}"));
            }
            self.pending.push_back(msg);
            if self.pending.len() > 64 {
                return Err(format!("{what}: event flood"));
            }
            std::thread::sleep(Duration::from_millis(1));
            if let Some(datagram) = self.transport.recv(RECV_SLICE)? {
                for raw in split_messages(&datagram) {
                    if let Some(m) = nl80211::parse_message(raw) {
                        self.pending.push_back(m);
                    }
                }
            }
        }
    }

    fn install_pairwise_key(
        &mut self,
        tk: &[u8; 16],
        authenticator: [u8; 6],
    ) -> Result<(), String> {
        let ifindex = self.ifindex;
        self.request_ack("install pairwise key", |family, seq| {
            nl80211::build_new_key(
                family,
                seq,
                &nl80211::NewKey {
                    ifindex,
                    authenticator,
                    key_idx: 0,
                    pairwise: true,
                    key: tk,
                    rsc: [0; 8],
                },
            )
        })?;
        self.request_ack("set default key", |family, seq| {
            nl80211::build_set_default_key(family, seq, ifindex, 0)
        })
    }

    /// Apply supplicant actions in order. Returns true on
    /// Connected. Key material goes straight into the NEW_KEY
    /// message and is never logged (Action Debug is redacted, and
    /// nothing here formats actions at all).
    ///
    /// One ordering exception, measured on mac80211_hwsim
    /// 2026-12-25: on the AF_PACKET channel the pairwise key
    /// install is deferred until after the next SendEapol
    /// (message 4). Installed first, mac80211 encrypts M4 with
    /// the TK, the AP has not installed its side yet and drops
    /// it, and the AP deauthenticates on handshake timeout while
    /// the supplicant locally believes it connected. The
    /// control-port spelling needs no deferral because
    /// CMD_CONTROL_PORT_FRAME carries NO_ENCRYPT. Group key
    /// install is not deferred (GTK is not the unicast TX key).
    fn apply_actions(
        &mut self,
        aa: [u8; 6],
        actions: Vec<Action>,
        mut channel: Option<&mut (dyn EapolChannel + '_)>,
    ) -> Result<bool, String> {
        let ifindex = self.ifindex;
        let mut deferred_pairwise: Option<([u8; 16], [u8; 6])> = None;
        for action in actions {
            match action {
                Action::SendEapol(frame) => {
                    match channel.as_deref_mut() {
                        Some(channel) => channel.send_eapol(aa, &frame)?,
                        None => {
                            self.request_ack("control port frame", |family, seq| {
                                nl80211::build_control_port_frame(family, seq, ifindex, aa, &frame)
                            })?;
                        }
                    }
                    if let Some((tk, authenticator)) = deferred_pairwise.take() {
                        self.install_pairwise_key(&tk, authenticator)?;
                    }
                }
                Action::InstallPairwiseKey { tk, authenticator } => {
                    if channel.is_some() {
                        deferred_pairwise = Some((tk, authenticator));
                    } else {
                        self.install_pairwise_key(&tk, authenticator)?;
                    }
                }
                Action::InstallGroupKey { key_id, gtk, rsc } => {
                    self.request_ack("install group key", |family, seq| {
                        nl80211::build_new_key(
                            family,
                            seq,
                            &nl80211::NewKey {
                                ifindex,
                                authenticator: aa,
                                key_idx: key_id,
                                pairwise: false,
                                key: &gtk,
                                rsc,
                            },
                        )
                    })?;
                }
                Action::SetPortAuthorized(authorized) => {
                    self.request_ack("set port authorized", |family, seq| {
                        nl80211::build_set_port_authorized(family, seq, ifindex, aa, authorized)
                    })?;
                }
                Action::Connected => {
                    // No SendEapol followed the install (should
                    // not happen in the 4-way); never report
                    // Connected with the TK uninstalled.
                    if let Some((tk, authenticator)) = deferred_pairwise.take() {
                        self.install_pairwise_key(&tk, authenticator)?;
                    }
                    return Ok(true);
                }
                Action::Failed(reason) => {
                    return Err(format!("supplicant failed: {reason:?}"));
                }
            }
        }
        Ok(false)
    }
}

fn remaining(deadline: Instant, what: &str) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(format!("{what}: timed out"));
    }
    Ok((deadline - now).min(RECV_SLICE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eapol::{EapolKeyFrame, KeyInfo};
    use crate::{aes, sha1};

    const AA: [u8; 6] = [0x00, 0x13, 0x18, 0x2a, 0x4b, 0x5c];
    const SPA: [u8; 6] = [0x7c, 0x2f, 0x80, 0x11, 0x22, 0x33];
    const FAMILY: u16 = 42;

    fn ack(seq: u32, error: i32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&36u32.to_ne_bytes());
        out.extend_from_slice(&nl80211::NLMSG_ERROR.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&error.to_ne_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    fn done(seq: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&20u32.to_ne_bytes());
        out.extend_from_slice(&nl80211::NLMSG_DONE.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&0i32.to_ne_bytes());
        out
    }

    /// AUTHENTICATE/ASSOCIATE result event the way mac80211 sends
    /// it: the management frame in ATTR_FRAME, status inside it.
    fn mlme_event(cmd: u8, status: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 30];
        // frame control: auth resp 0x00b0, assoc resp 0x0010 (LE)
        let fc: u16 = if cmd == nl80211::CMD_AUTHENTICATE {
            0x00b0
        } else {
            0x0010
        };
        frame[0..2].copy_from_slice(&fc.to_le_bytes());
        frame[4..10].copy_from_slice(&SPA); // addr1: us
        frame[10..16].copy_from_slice(&AA); // addr2: AP
        frame[16..22].copy_from_slice(&AA); // addr3: BSSID
        let offset = if cmd == nl80211::CMD_AUTHENTICATE {
            28
        } else {
            26
        };
        frame[offset..offset + 2].copy_from_slice(&status.to_le_bytes());
        nl80211::build_message(
            FAMILY,
            cmd,
            0,
            &[
                (nl80211::ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec()),
                (nl80211::ATTR_FRAME, frame),
            ],
        )
    }

    fn family_reply(seq: u32) -> Vec<u8> {
        // Rebuild nested groups the way the kernel sends them.
        let mut groups = Vec::new();
        for (idx, (name, gid)) in [("scan", 5u32), ("mlme", 6)].iter().enumerate() {
            let mut entry = Vec::new();
            let mut name_z = name.as_bytes().to_vec();
            name_z.push(0);
            // push_attr is private to nl80211; build via build_message
            // attr encoding by hand: len/kind/value padded to 4.
            let push = |out: &mut Vec<u8>, kind: u16, value: &[u8]| {
                // Test-only kernel-reply builder with fixed small
                // values; fail loud rather than truncate the u16
                // attr length if a future fixture grows one.
                assert!(value.len() <= usize::from(u16::MAX) - 4);
                out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
                out.extend_from_slice(&kind.to_ne_bytes());
                out.extend_from_slice(value);
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
            };
            push(&mut entry, nl80211::CTRL_ATTR_MCAST_GRP_NAME, &name_z);
            push(
                &mut entry,
                nl80211::CTRL_ATTR_MCAST_GRP_ID,
                &gid.to_ne_bytes(),
            );
            push(&mut groups, idx as u16, &entry);
        }
        nl80211::build_message(
            nl80211::GENL_ID_CTRL,
            nl80211::CTRL_CMD_GETFAMILY,
            seq,
            &[
                (nl80211::CTRL_ATTR_FAMILY_ID, FAMILY.to_ne_bytes().to_vec()),
                (nl80211::CTRL_ATTR_MCAST_GROUPS, groups),
            ],
        )
    }

    fn authenticator_m1(replay: u64) -> Vec<u8> {
        let mut info = KeyInfo::new();
        info.set_pairwise(true);
        info.set_ack(true);
        let mut f = EapolKeyFrame::new(info, replay);
        f.nonce = [5; 32];
        f.serialize()
    }

    /// Verify M2 the way an AP would, return M3 with wrapped GTK.
    fn authenticator_m3(m2: &[u8], replay: u64, verify_mic: bool) -> Vec<u8> {
        let f = EapolKeyFrame::parse(m2).expect("m2 parse");
        let pmk = Supplicant::derive_pmk(b"correct horse battery staple", b"OxidationPure");
        let mut data = Vec::new();
        data.extend_from_slice(std::cmp::min(&AA, &SPA));
        data.extend_from_slice(std::cmp::max(&AA, &SPA));
        data.extend_from_slice(std::cmp::min(&[5; 32], &f.nonce));
        data.extend_from_slice(std::cmp::max(&[5; 32], &f.nonce));
        let mut ptk = [0u8; 48];
        sha1::prf(&pmk, b"Pairwise key expansion", &data, &mut ptk);
        if verify_mic {
            assert!(
                f.verify_mic(ptk[..16].try_into().expect("kck")),
                "mock AP must verify M2 MIC"
            );
        }
        let mut kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 1, 1, 0];
        kd.extend_from_slice(&[0x42; 16]);
        kd.extend_from_slice(&crate::eapol::rsn_ie());
        while kd.len() % 8 != 0 {
            kd.push(0xdd);
        }
        let wrapped = aes::key_wrap(ptk[16..32].try_into().expect("kek"), &kd).expect("wrap");
        let mut info = KeyInfo::new();
        info.set_pairwise(true);
        info.set_ack(true);
        info.set_mic(true);
        info.set_install(true);
        info.set_secure(true);
        info.set_encrypted_key_data(true);
        let mut m3 = EapolKeyFrame::new(info, replay);
        m3.nonce = [5; 32];
        m3.key_data = wrapped;
        m3.mic = m3.compute_mic(ptk[..16].try_into().expect("kck"));
        m3.serialize()
    }

    /// Scripted AF_PACKET channel + authenticator, for the
    /// fallback tests. Records sent EAPOL in shared state so the
    /// auto-mode factory closure can be inspected afterwards.
    struct MockChannel {
        inbox: VecDeque<Vec<u8>>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>,
        m1_sent: bool,
    }

    impl MockChannel {
        fn new(sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>) -> Self {
            Self {
                inbox: VecDeque::new(),
                sent,
                m1_sent: false,
            }
        }
    }

    impl EapolChannel for MockChannel {
        fn send_eapol(&mut self, aa: [u8; 6], frame: &[u8]) -> Result<(), String> {
            assert_eq!(aa, AA);
            self.sent.borrow_mut().push(frame.to_vec());
            let parsed = EapolKeyFrame::parse(frame).expect("eapol");
            if !parsed.key_info.secure() {
                self.inbox.push_back(authenticator_m3(frame, 2, true));
            }
            Ok(())
        }
        fn recv_eapol(&mut self, _timeout: Duration) -> Result<Option<ReceivedEapol>, String> {
            if !self.m1_sent {
                self.m1_sent = true;
                return Ok(Some((AA, authenticator_m1(1))));
            }
            Ok(self.inbox.pop_front().map(|f| (AA, f)))
        }
    }

    /// Scripted kernel + authenticator. Records every command the
    /// driver sends so tests assert the exact sequence, and plays
    /// M1/M3 when the driver sends M2.
    struct Mock {
        inbox: VecDeque<Vec<u8>>,
        sent_cmds: Vec<u8>,
        joined_mask: Option<u32>,
        replay: u64,
        fail_connect_errno: Option<i32>,
        fail_associate_control_port: bool,
        suppress_control_port_m1: bool,
        verify_m2_mic: bool,
        assoc_status: Option<u16>,
        eapol_sent: Vec<Vec<u8>>,
        scan_results: usize,
    }

    impl Mock {
        fn new() -> Self {
            Self {
                inbox: VecDeque::new(),
                sent_cmds: Vec::new(),
                joined_mask: None,
                replay: 0,
                fail_connect_errno: None,
                fail_associate_control_port: false,
                suppress_control_port_m1: false,
                verify_m2_mic: true,
                assoc_status: None,
                eapol_sent: Vec::new(),
                scan_results: 1,
            }
        }

        fn control_port_event(&self, frame: Vec<u8>) -> Vec<u8> {
            nl80211::build_message(
                FAMILY,
                nl80211::CMD_CONTROL_PORT_FRAME,
                0,
                &[
                    (nl80211::ATTR_MAC, AA.to_vec()),
                    (
                        nl80211::ATTR_CONTROL_PORT_ETHERTYPE,
                        nl80211::ETHERTYPE_PAE.to_ne_bytes().to_vec(),
                    ),
                    (nl80211::ATTR_FRAME, frame),
                ],
            )
        }

        fn message1(&mut self) -> Vec<u8> {
            self.replay += 1;
            authenticator_m1(self.replay)
        }

        fn accept_m2_make_m3(&mut self, m2: &[u8]) -> Vec<u8> {
            self.replay += 1;
            authenticator_m3(m2, self.replay, self.verify_m2_mic)
        }
    }

    impl Transport for Mock {
        fn send(&mut self, datagram: &[u8]) -> Result<(), String> {
            let msg = nl80211::parse_message(datagram).expect("driver sends parseable nl80211");
            let cmd = msg.cmd.expect("cmd");
            self.sent_cmds.push(cmd);
            match cmd {
                nl80211::CTRL_CMD_GETFAMILY => self.inbox.push_back(family_reply(msg.seq)),
                nl80211::CMD_TRIGGER_SCAN => {
                    self.inbox.push_back(ack(msg.seq, 0));
                    self.inbox.push_back(nl80211::build_message(
                        FAMILY,
                        nl80211::CMD_NEW_SCAN_RESULTS,
                        0,
                        &[(nl80211::ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec())],
                    ));
                }
                nl80211::CMD_GET_SCAN => {
                    let mut bss = Vec::new();
                    let push = |out: &mut Vec<u8>, kind: u16, value: &[u8]| {
                        // Test-only kernel-reply builder; see the
                        // family_reply push closure.
                        assert!(value.len() <= usize::from(u16::MAX) - 4);
                        out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
                        out.extend_from_slice(&kind.to_ne_bytes());
                        out.extend_from_slice(value);
                        while !out.len().is_multiple_of(4) {
                            out.push(0);
                        }
                    };
                    push(&mut bss, nl80211::BSS_BSSID, &AA);
                    push(&mut bss, nl80211::BSS_FREQUENCY, &5180u32.to_ne_bytes());
                    let mut ies = vec![0u8, 13];
                    ies.extend_from_slice(b"OxidationPure");
                    push(&mut bss, nl80211::BSS_INFORMATION_ELEMENTS, &ies);
                    let one = nl80211::build_message(
                        FAMILY,
                        nl80211::CMD_NEW_SCAN_RESULTS,
                        msg.seq,
                        &[(nl80211::ATTR_BSS, bss)],
                    );
                    // Dump reply + DONE in ONE datagram, like the kernel.
                    let mut datagram = Vec::new();
                    for _ in 0..self.scan_results {
                        datagram.extend_from_slice(&one);
                    }
                    datagram.extend_from_slice(&done(msg.seq));
                    self.inbox.push_back(datagram);
                }
                nl80211::CMD_AUTHENTICATE => {
                    if let Some(errno) = self.fail_connect_errno {
                        self.inbox.push_back(ack(msg.seq, errno));
                    } else {
                        self.inbox.push_back(ack(msg.seq, 0));
                        self.inbox
                            .push_back(mlme_event(nl80211::CMD_AUTHENTICATE, 0));
                    }
                }
                nl80211::CMD_ASSOCIATE => {
                    let over_nl80211 = msg
                        .attrs
                        .iter()
                        .any(|a| a.kind == nl80211::ATTR_CONTROL_PORT_OVER_NL80211);
                    if over_nl80211 && self.fail_associate_control_port {
                        // Driver without control-port-over-nl80211.
                        self.inbox.push_back(ack(msg.seq, -95));
                        return Ok(());
                    }
                    self.inbox.push_back(ack(msg.seq, 0));
                    if self.assoc_status.is_none() && over_nl80211 && !self.suppress_control_port_m1
                    {
                        // M1 races ahead of the associate result:
                        // driver must queue, not drop, the event.
                        let m1 = self.message1();
                        let event = self.control_port_event(m1);
                        self.inbox.push_back(event);
                    }
                    self.inbox.push_back(mlme_event(
                        nl80211::CMD_ASSOCIATE,
                        self.assoc_status.unwrap_or(0),
                    ));
                }
                nl80211::CMD_CONTROL_PORT_FRAME => {
                    let frame = msg.attr_bytes(nl80211::ATTR_FRAME).expect("frame").to_vec();
                    self.eapol_sent.push(frame.clone());
                    self.inbox.push_back(ack(msg.seq, 0));
                    // M2 in -> M3 out. M4 gets no reply.
                    let parsed = EapolKeyFrame::parse(&frame).expect("eapol");
                    if !parsed.key_info.secure() {
                        let m3 = self.accept_m2_make_m3(&frame);
                        let event = self.control_port_event(m3);
                        self.inbox.push_back(event);
                    }
                }
                _ => self.inbox.push_back(ack(msg.seq, 0)),
            }
            Ok(())
        }

        fn recv(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            Ok(self.inbox.pop_front())
        }

        fn join_multicast(&mut self, mask: u32) -> Result<(), String> {
            self.joined_mask = Some(mask);
            Ok(())
        }
    }

    #[test]
    fn split_messages_handles_dump_and_garbage() {
        let mut d = ack(1, 0);
        d.extend_from_slice(&done(2));
        d.extend_from_slice(&[0xff; 8]);
        assert_eq!(split_messages(&d).len(), 2);
        assert!(split_messages(&[]).is_empty());
        assert!(split_messages(&[1, 2, 3]).is_empty());
    }

    #[test]
    fn wait_disconnect_reports_drop_and_quiet_slice() {
        let mut session = Session::open(Mock::new(), 3).expect("open");
        // Quiet slice: no events, link still up.
        assert_eq!(
            session.wait_disconnect(Duration::from_millis(20)),
            Ok(false)
        );
        // A scan-results event is drained, then the disconnect
        // event reports the drop.
        session.transport.inbox.push_back(nl80211::build_message(
            FAMILY,
            nl80211::CMD_NEW_SCAN_RESULTS,
            0,
            &[(nl80211::ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec())],
        ));
        session.transport.inbox.push_back(nl80211::build_message(
            FAMILY,
            nl80211::CMD_DISCONNECT,
            0,
            &[(nl80211::ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec())],
        ));
        assert_eq!(session.wait_disconnect(Duration::from_secs(1)), Ok(true));
    }

    #[test]
    fn scan_flow_joins_groups_and_parses_bss() {
        let mut session = Session::open(Mock::new(), 3).expect("open");
        assert_eq!(session.family_id(), FAMILY);
        let results = session.scan(None, Duration::from_secs(5)).expect("scan");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].ssid.as_deref(), Some(&b"OxidationPure"[..]));
        assert_eq!(results[0].frequency_mhz, 5180);
        assert_eq!(
            session.transport.joined_mask,
            Some((1 << 4) | (1 << 5)),
            "scan+mlme groups joined"
        );
        assert_eq!(
            session.transport.sent_cmds,
            vec![
                nl80211::CTRL_CMD_GETFAMILY,
                nl80211::CMD_TRIGGER_SCAN,
                nl80211::CMD_GET_SCAN
            ]
        );
    }

    #[test]
    fn scan_dump_result_flood_is_refused() {
        let mut mock = Mock::new();
        mock.scan_results = MAX_SCAN_RESULTS + 1;
        let mut session = Session::open(mock, 3).expect("open");
        let err = session.scan(None, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("more than"), "{err}");
        // Exactly at the cap still returns.
        let mut mock = Mock::new();
        mock.scan_results = MAX_SCAN_RESULTS;
        let mut session = Session::open(mock, 3).expect("open");
        assert_eq!(
            session.scan(None, Duration::from_secs(5)).unwrap().len(),
            MAX_SCAN_RESULTS
        );
    }

    #[test]
    fn connect_handshake_end_to_end_over_mock() {
        let mut session = Session::open(Mock::new(), 3).expect("open");
        let aa = session
            .connect_and_handshake(b"OxidationPure", None, Duration::from_secs(10), |aa| {
                Supplicant::new(
                    b"OxidationPure",
                    b"correct horse battery staple",
                    SPA,
                    aa,
                    [9; 32],
                )
                .map_err(|e| format!("{e:?}"))
            })
            .expect("connect+handshake");
        assert_eq!(aa, AA);
        // Exact kernel-facing sequence: resolve, scan, dump,
        // authenticate, associate, M2, pairwise NEW_KEY, SET_KEY
        // default, group NEW_KEY, M4, SET_STATION authorized.
        assert_eq!(
            session.transport.sent_cmds,
            vec![
                nl80211::CTRL_CMD_GETFAMILY,
                nl80211::CMD_TRIGGER_SCAN,
                nl80211::CMD_GET_SCAN,
                nl80211::CMD_AUTHENTICATE,
                nl80211::CMD_ASSOCIATE,
                nl80211::CMD_CONTROL_PORT_FRAME, // M2
                nl80211::CMD_NEW_KEY,            // pairwise
                nl80211::CMD_SET_KEY,            // default
                nl80211::CMD_NEW_KEY,            // group
                nl80211::CMD_CONTROL_PORT_FRAME, // M4
                nl80211::CMD_SET_STATION,        // authorized
            ]
        );
        assert_eq!(session.transport.eapol_sent.len(), 2, "M2 and M4");
    }

    #[test]
    fn connect_rejected_errno_fails_loud_and_disconnects() {
        let mut mock = Mock::new();
        mock.fail_connect_errno = Some(-95); // EOPNOTSUPP: no control-port support
        let mut session = Session::open(mock, 3).expect("open");
        let err = session
            .connect_and_handshake(b"OxidationPure", None, Duration::from_secs(5), |_| {
                panic!("supplicant must not be built when AUTHENTICATE is rejected")
            })
            .unwrap_err();
        assert!(err.contains("errno 95"), "got: {err}");
        assert_eq!(
            session.transport.sent_cmds.last(),
            Some(&nl80211::CMD_DISCONNECT),
            "failure path disconnects"
        );
    }

    #[test]
    fn association_status_failure_is_reported() {
        let mut mock = Mock::new();
        mock.assoc_status = Some(17); // AP unable to handle additional STAs
        let mut session = Session::open(mock, 3).expect("open");
        let err = session
            .connect_and_handshake(b"OxidationPure", None, Duration::from_secs(5), |_| {
                panic!("no supplicant on association failure")
            })
            .unwrap_err();
        assert!(err.contains("status code 17"), "got: {err}");
    }

    fn make_supplicant(
        passphrase: &'static [u8],
    ) -> impl FnMut([u8; 6]) -> Result<Supplicant, String> {
        move |aa| {
            Supplicant::new(b"OxidationPure", passphrase, SPA, aa, [9; 32])
                .map_err(|e| format!("{e:?}"))
        }
    }

    #[test]
    fn af_packet_connect_end_to_end_over_mock() {
        let mut session = Session::open(Mock::new(), 3).expect("open");
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut channel = MockChannel::new(sent.clone());
        let aa = session
            .connect_and_handshake_with(
                b"OxidationPure",
                None,
                Duration::from_secs(10),
                make_supplicant(b"correct horse battery staple"),
                EapolMode::AfPacket(&mut channel),
            )
            .expect("af_packet connect+handshake");
        assert_eq!(aa, AA);
        // No control-port frames at all: EAPOL rode the channel,
        // keys/port-authorized still went through nl80211.
        assert!(
            !session
                .transport
                .sent_cmds
                .contains(&nl80211::CMD_CONTROL_PORT_FRAME),
            "sent: {:?}",
            session.transport.sent_cmds
        );
        assert_eq!(
            session.transport.sent_cmds,
            vec![
                nl80211::CTRL_CMD_GETFAMILY,
                nl80211::CMD_TRIGGER_SCAN,
                nl80211::CMD_GET_SCAN,
                nl80211::CMD_AUTHENTICATE,
                nl80211::CMD_ASSOCIATE,
                // Group NEW_KEY, then (after M4 on the channel)
                // pairwise NEW_KEY + SET_KEY default: pairwise
                // install is deferred past M4 on AF_PACKET.
                nl80211::CMD_NEW_KEY,
                nl80211::CMD_NEW_KEY,
                nl80211::CMD_SET_KEY,
                nl80211::CMD_SET_STATION,
            ]
        );
        assert_eq!(sent.borrow().len(), 2, "M2 and M4 on AF_PACKET");
    }

    #[test]
    fn auto_falls_back_to_af_packet_on_eopnotsupp() {
        let mut mock = Mock::new();
        mock.fail_associate_control_port = true;
        let mut session = Session::open(mock, 3).expect("open");
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let factory_sent = sent.clone();
        let mut factory = move || -> Result<Box<dyn EapolChannel>, String> {
            Ok(Box::new(MockChannel::new(factory_sent.clone())))
        };
        let aa = session
            .connect_and_handshake_with(
                b"OxidationPure",
                None,
                Duration::from_secs(10),
                make_supplicant(b"correct horse battery staple"),
                EapolMode::Auto(&mut factory),
            )
            .expect("auto fallback connect");
        assert_eq!(aa, AA);
        assert_eq!(sent.borrow().len(), 2, "M2 and M4 on AF_PACKET");
        // Two ASSOCIATEs (control-port rejected, AF_PACKET
        // accepted) with a DISCONNECT between them.
        let cmds = &session.transport.sent_cmds;
        assert_eq!(
            cmds.iter()
                .filter(|c| **c == nl80211::CMD_ASSOCIATE)
                .count(),
            2,
            "sent: {cmds:?}"
        );
        assert!(cmds.contains(&nl80211::CMD_DISCONNECT), "sent: {cmds:?}");
    }

    #[test]
    fn auto_silent_control_port_is_fallback_eligible() {
        // Driver associates but never delivers EAPOL: the
        // control-port attempt must report fallback-eligible
        // instead of hanging to the handshake deadline.
        let mut mock = Mock::new();
        mock.suppress_control_port_m1 = true;
        let mut session = Session::open(mock, 3).expect("open");
        let bss = Bss {
            bssid: AA,
            frequency_mhz: 2437,
            signal_mbm: None,
            ssid: Some(b"OxidationPure".to_vec()),
            capability: 0,
            rsn_ie: None,
        };
        let started = Instant::now();
        let mut make = make_supplicant(b"correct horse battery staple");
        let err = session
            .attempt(
                b"OxidationPure",
                &bss,
                started,
                started + Duration::from_secs(10),
                &mut make,
                None,
                Some(Duration::from_millis(50)),
            )
            .unwrap_err();
        assert!(err.fallback, "got: {}", err.message);
        assert!(err.message.contains("no EAPOL"), "got: {}", err.message);
    }

    #[test]
    fn auto_does_not_fall_back_on_wrong_passphrase() {
        // EAPOL flowed and MIC failed: that is a credential
        // problem, not a channel problem. The factory must not
        // run and the failure must stay loud.
        let mut mock = Mock::new();
        // AP that sends M3 anyway; the supplicant must reject
        // its MIC. (A real AP drops the bad-MIC M2 and the
        // handshake times out -- also not fallback-eligible,
        // since EAPOL flowed.)
        mock.verify_m2_mic = false;
        let mut session = Session::open(mock, 3).expect("open");
        let factory_ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = factory_ran.clone();
        let mut factory = move || -> Result<Box<dyn EapolChannel>, String> {
            flag.set(true);
            Err("factory must not run".into())
        };
        let err = session
            .connect_and_handshake_with(
                b"OxidationPure",
                None,
                Duration::from_secs(10),
                make_supplicant(b"wrong passphrase entirely"),
                EapolMode::Auto(&mut factory),
            )
            .unwrap_err();
        assert!(!factory_ran.get(), "fallback ran on MIC failure: {err}");
        assert!(err.contains("MicFailure"), "got: {err}");
    }

    #[test]
    fn af_packet_defers_pairwise_install_until_after_m4() {
        // Shared event log across netlink + channel: on AF_PACKET
        // the pairwise NEW_KEY must land after M4 is sent or
        // mac80211 encrypts M4 and the AP drops it (hwsim
        // measured). Control-port order is unchanged (existing
        // end-to-end test).
        use std::cell::RefCell;
        use std::rc::Rc;
        struct RecordingTransport {
            log: Rc<RefCell<Vec<String>>>,
            inbox: VecDeque<Vec<u8>>,
        }
        impl Transport for RecordingTransport {
            fn send(&mut self, datagram: &[u8]) -> Result<(), String> {
                let msg = nl80211::parse_message(datagram).expect("parse");
                let cmd = msg.cmd.expect("cmd");
                let pairwise =
                    msg.attr_u32(nl80211::ATTR_KEY_TYPE) == Some(nl80211::KEYTYPE_PAIRWISE);
                self.log.borrow_mut().push(format!(
                    "nl:{cmd}{}",
                    if pairwise { ":pairwise" } else { "" }
                ));
                self.inbox.push_back(ack(msg.seq, 0));
                Ok(())
            }
            fn recv(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, String> {
                Ok(self.inbox.pop_front())
            }
        }
        struct RecordingChannel {
            log: Rc<RefCell<Vec<String>>>,
        }
        impl EapolChannel for RecordingChannel {
            fn send_eapol(&mut self, _aa: [u8; 6], _frame: &[u8]) -> Result<(), String> {
                self.log.borrow_mut().push("eapol".to_string());
                Ok(())
            }
            fn recv_eapol(&mut self, _timeout: Duration) -> Result<Option<ReceivedEapol>, String> {
                Ok(None)
            }
        }
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut session = Session {
            transport: RecordingTransport {
                log: log.clone(),
                inbox: VecDeque::new(),
            },
            family_id: FAMILY,
            ifindex: 3,
            seq: 10,
            pending: VecDeque::new(),
        };
        let mut channel = RecordingChannel { log: log.clone() };
        // Supplicant action order on message 3.
        let actions = vec![
            Action::InstallPairwiseKey {
                tk: [1; 16],
                authenticator: AA,
            },
            Action::InstallGroupKey {
                key_id: 1,
                gtk: vec![2; 16],
                rsc: [0; 8],
            },
            Action::SendEapol(vec![2, 3, 0, 95]),
            Action::SetPortAuthorized(true),
            Action::Connected,
        ];
        assert!(session
            .apply_actions(AA, actions, Some(&mut channel))
            .expect("apply"));
        assert_eq!(
            *log.borrow(),
            vec![
                format!("nl:{}", nl80211::CMD_NEW_KEY), // group first
                "eapol".to_string(),                    // M4 plaintext
                format!("nl:{}:pairwise", nl80211::CMD_NEW_KEY),
                format!("nl:{}", nl80211::CMD_SET_KEY),
                format!("nl:{}", nl80211::CMD_SET_STATION),
            ]
        );
    }

    #[test]
    fn kernel_errno_min_does_not_overflow() {
        assert_eq!(kernel_errno(-95), 95);
        assert_eq!(kernel_errno(i32::MIN), 2147483648);
        // Rendering must not panic/wrap either.
        let _ = kernel_os_error(i32::MIN);
        assert_eq!(kernel_os_error(-95).raw_os_error(), Some(95));
    }
}
