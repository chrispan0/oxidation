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
//! (`CMD_CONTROL_PORT_FRAME`), not AF_PACKET: neither `nix`
//! 0.31.4 (no public `LinkAddr` constructor) nor `rustix` 1.1.6
//! (no sockaddr_ll type) can bind/sendto AF_PACKET from safe
//! Rust. Drivers without control-port-over-nl80211 support reject
//! the CONNECT; see docs/pure-wifi-wpa2.md for the honest gap and
//! the hwsim proof steps. No hardware claim is made here.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::nl80211::{self, Bss, ParsedMessage};
use crate::{Action, Supplicant};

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
                            std::io::Error::from_raw_os_error(-error),
                            -error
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
                    return Err(format!(
                        "{what} rejected by kernel: {} (errno {})",
                        std::io::Error::from_raw_os_error(-error),
                        -error
                    ));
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
                return Err(format!("{what}: event flood while waiting for ACK"));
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
                                    return Err(format!(
                                        "{what} rejected by kernel: {} (errno {})",
                                        std::io::Error::from_raw_os_error(-error),
                                        -error
                                    ));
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
                            std::io::Error::from_raw_os_error(-error),
                            -error
                        ));
                    }
                    continue;
                }
                if msg.cmd == Some(nl80211::CMD_NEW_SCAN_RESULTS) {
                    if let Some(bss) = nl80211::parse_bss(&msg) {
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

    /// Full station flow: CONNECT (control-port-over-nl80211),
    /// wait for the connect result, build the supplicant for the
    /// authenticator the kernel actually associated with, then run
    /// the 4-way handshake applying every supplicant action to
    /// nl80211 (keys, port-authorized) and the control port
    /// (EAPOL) until Connected or Failed. Any failure disconnects
    /// before returning: a half-authorized station must not linger.
    pub fn connect_and_handshake(
        &mut self,
        ssid: &[u8],
        bssid: Option<[u8; 6]>,
        timeout: Duration,
        make_supplicant: impl FnOnce([u8; 6]) -> Result<Supplicant, String>,
    ) -> Result<[u8; 6], String> {
        match self.connect_inner(ssid, bssid, timeout, make_supplicant) {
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
        make_supplicant: impl FnOnce([u8; 6]) -> Result<Supplicant, String>,
    ) -> Result<[u8; 6], String> {
        let ifindex = self.ifindex;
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
        let aa = bss.bssid;
        self.request_ack("authenticate", |family, seq| {
            nl80211::build_authenticate(family, seq, ifindex, aa, ssid, bss.frequency_mhz)
        })?;
        let status = self.wait_mlme(nl80211::CMD_AUTHENTICATE, aa, deadline, "authenticate")?;
        if status != 0 {
            return Err(format!(
                "authentication failed: 802.11 status code {status}"
            ));
        }
        self.request_ack("associate", |family, seq| {
            nl80211::build_associate(family, seq, ifindex, aa, ssid, bss.frequency_mhz)
        })?;
        let status = self.wait_mlme(nl80211::CMD_ASSOCIATE, aa, deadline, "associate")?;
        if status != 0 {
            return Err(format!("association failed: 802.11 status code {status}"));
        }
        let mut supplicant = make_supplicant(aa)?;
        loop {
            if Instant::now() >= deadline {
                return Err("handshake timed out".into());
            }
            let msg = self.next_message(RECV_SLICE)?;
            match msg {
                Some(msg) if msg.cmd == Some(nl80211::CMD_CONTROL_PORT_FRAME) => {
                    // Only the authenticator we associated with may
                    // drive the handshake.
                    if let Some(peer) = msg.attr_mac(nl80211::ATTR_MAC) {
                        if peer != aa {
                            continue;
                        }
                    }
                    let Some(frame) = msg.attr_bytes(nl80211::ATTR_FRAME) else {
                        continue;
                    };
                    let frame = frame.to_vec();
                    let actions = supplicant.on_eapol(&frame, started.elapsed().as_secs());
                    if self.apply_actions(aa, actions)? {
                        return Ok(aa);
                    }
                }
                Some(msg) if msg.cmd == Some(nl80211::CMD_DISCONNECT) => {
                    return Err("disconnected during handshake".into());
                }
                Some(_) => {}
                None => {
                    let actions = supplicant.tick(started.elapsed().as_secs());
                    if self.apply_actions(aa, actions)? {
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

    /// Apply supplicant actions in order. Returns true on
    /// Connected. Key material goes straight into the NEW_KEY
    /// message and is never logged (Action Debug is redacted, and
    /// nothing here formats actions at all).
    fn apply_actions(&mut self, aa: [u8; 6], actions: Vec<Action>) -> Result<bool, String> {
        let ifindex = self.ifindex;
        for action in actions {
            match action {
                Action::SendEapol(frame) => {
                    self.request_ack("control port frame", |family, seq| {
                        nl80211::build_control_port_frame(family, seq, ifindex, aa, &frame)
                    })?;
                }
                Action::InstallPairwiseKey { tk, authenticator } => {
                    self.request_ack("install pairwise key", |family, seq| {
                        nl80211::build_new_key(
                            family,
                            seq,
                            &nl80211::NewKey {
                                ifindex,
                                authenticator,
                                key_idx: 0,
                                pairwise: true,
                                key: &tk,
                                rsc: [0; 8],
                            },
                        )
                    })?;
                    self.request_ack("set default key", |family, seq| {
                        nl80211::build_set_default_key(family, seq, ifindex, 0)
                    })?;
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
                Action::Connected => return Ok(true),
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

    /// Scripted kernel + authenticator. Records every command the
    /// driver sends so tests assert the exact sequence, and plays
    /// M1/M3 when the driver sends M2.
    struct Mock {
        inbox: VecDeque<Vec<u8>>,
        sent_cmds: Vec<u8>,
        joined_mask: Option<u32>,
        auth_ptk: Option<[u8; 48]>,
        replay: u64,
        fail_connect_errno: Option<i32>,
        assoc_status: Option<u16>,
        eapol_sent: Vec<Vec<u8>>,
    }

    impl Mock {
        fn new() -> Self {
            Self {
                inbox: VecDeque::new(),
                sent_cmds: Vec::new(),
                joined_mask: None,
                auth_ptk: None,
                replay: 0,
                fail_connect_errno: None,
                assoc_status: None,
                eapol_sent: Vec::new(),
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
            let mut info = KeyInfo::new();
            info.set_pairwise(true);
            info.set_ack(true);
            let mut f = EapolKeyFrame::new(info, self.replay);
            f.nonce = [5; 32];
            f.serialize()
        }

        fn accept_m2_make_m3(&mut self, m2: &[u8]) -> Vec<u8> {
            let f = EapolKeyFrame::parse(m2).expect("m2 parse");
            let pmk = Supplicant::derive_pmk(b"correct horse battery staple", b"OxidationPure");
            let mut data = Vec::new();
            data.extend_from_slice(std::cmp::min(&AA, &SPA));
            data.extend_from_slice(std::cmp::max(&AA, &SPA));
            data.extend_from_slice(std::cmp::min(&[5; 32], &f.nonce));
            data.extend_from_slice(std::cmp::max(&[5; 32], &f.nonce));
            let mut ptk = [0u8; 48];
            sha1::prf(&pmk, b"Pairwise key expansion", &data, &mut ptk);
            assert!(
                f.verify_mic(ptk[..16].try_into().expect("kck")),
                "mock AP must verify M2 MIC"
            );
            self.auth_ptk = Some(ptk);
            self.replay += 1;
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
            let mut m3 = EapolKeyFrame::new(info, self.replay);
            m3.nonce = [5; 32];
            m3.key_data = wrapped;
            m3.mic = m3.compute_mic(ptk[..16].try_into().expect("kck"));
            m3.serialize()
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
                    let mut datagram = one;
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
                    self.inbox.push_back(ack(msg.seq, 0));
                    if self.assoc_status.is_none() {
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
}
