//! Tamper-evident audit log for the Pure SSH daemon.
//!
//! Every security-relevant event (auth accept/reject, penalty ban,
//! session start/end, subsystem, config load) is appended as one
//! JSON line carrying a SHA-256 hash chain: each record's `hash`
//! covers the previous record's hash plus this record's canonical
//! fields, so deleting, reordering or editing a line breaks
//! verification from that point on. This is the Pure replacement for
//! the auditd login record the beta lacks; it is *not* a substitute
//! for shipping the log off-box, which the docs call out as an
//! operator duty (a root compromise can rewrite the whole chain).
//!
//! SHA-256 is implemented here in safe Rust (zero `unsafe`, no new
//! dependency) and pinned by FIPS 180-4 test vectors. It is used only
//! for the audit chain, never for SSH itself (russh/ring owns that).

use std::fmt::Write as _;
use std::sync::Mutex;

// ---- SHA-256 (FIPS 180-4), safe Rust, audit-chain use only. ----

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

// ---- Audit records ----

/// One audit event. Field values are operator/peer data; they are
/// JSON-escaped on write and length-capped so a hostile username or
/// key comment cannot bloat or forge records. Command text is never
/// recorded (only its kind), matching the existing log policy.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub ts_unix: u64,
    pub event: &'static str,
    pub peer: String,
    pub user: String,
    pub method: String,
    pub detail: String,
}

impl AuditEvent {
    pub fn new(ts_unix: u64, event: &'static str) -> Self {
        Self {
            ts_unix,
            event,
            peer: String::new(),
            user: String::new(),
            method: String::new(),
            detail: String::new(),
        }
    }

    fn canonical(&self, seq: u64) -> String {
        // Length-prefixed fields: no delimiter ambiguity between
        // adjacent attacker-controlled values.
        let mut out = format!("v1|{seq}|{}|{}", self.ts_unix, self.event);
        for field in [&self.peer, &self.user, &self.method, &self.detail] {
            let capped: String = field.chars().take(256).collect();
            let _ = write!(out, "|{}:{}", capped.len(), capped);
        }
        out
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars().take(256) {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug)]
struct ChainState {
    seq: u64,
    prev_hash: [u8; 32],
}

/// Append-only hash chain. `record` returns the JSON line to append
/// to the audit file (and/or stderr); the caller owns the file so
/// rotation policy stays with the init/supervisor layer.
#[derive(Debug)]
pub struct AuditChain {
    state: Mutex<ChainState>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ChainState {
                seq: 0,
                prev_hash: [0u8; 32],
            }),
        }
    }

    /// Resume from a verified tail (seq + hash of the last record) so
    /// a daemon restart continues the chain instead of forking it.
    pub fn resume(seq: u64, prev_hash_hex: &str) -> Option<Self> {
        let bytes = unhex(prev_hash_hex)?;
        let prev_hash: [u8; 32] = bytes.try_into().ok()?;
        Some(Self {
            state: Mutex::new(ChainState { seq, prev_hash }),
        })
    }

    pub fn record(&self, event: &AuditEvent) -> String {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.seq += 1;
        let seq = state.seq;
        let mut material = state.prev_hash.to_vec();
        material.extend_from_slice(event.canonical(seq).as_bytes());
        let hash = sha256(&material);
        let line = format!(
            "{{\"seq\":{seq},\"ts\":{},\"event\":\"{}\",\"peer\":\"{}\",\"user\":\"{}\",\"method\":\"{}\",\"detail\":\"{}\",\"prev\":\"{}\",\"hash\":\"{}\"}}",
            event.ts_unix,
            event.event,
            json_escape(&event.peer),
            json_escape(&event.user),
            json_escape(&event.method),
            json_escape(&event.detail),
            hex(&state.prev_hash),
            hex(&hash),
        );
        state.prev_hash = hash;
        line
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    // Scan respecting backslash escapes: a hostile value containing
    // an escaped quote must not terminate the field early.
    let mut escaped = false;
    for (index, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(&rest[..index]);
        }
    }
    None
}

fn number_field(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('u') => {
                    let code: String = chars.by_ref().take(4).collect();
                    if let Some(c) = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                    }
                }
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Verify a whole audit file's lines. Returns the number of records,
/// or the 1-based line number where the chain breaks.
pub fn verify_chain<'a>(lines: impl Iterator<Item = &'a str>) -> Result<u64, usize> {
    let mut prev_hash = [0u8; 32];
    let mut expected_seq = 0u64;
    for (index, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fail = || index + 1;
        let seq = number_field(line, "seq").ok_or_else(fail)?;
        expected_seq += 1;
        if seq != expected_seq {
            return Err(fail());
        }
        let event = AuditEvent {
            ts_unix: number_field(line, "ts").ok_or_else(fail)?,
            // Leaked only in the sense of a static table lookup below;
            // unknown events fail verification rather than allocate.
            event: {
                let name = field(line, "event").ok_or_else(fail)?;
                KNOWN_EVENTS
                    .iter()
                    .copied()
                    .find(|known| *known == name)
                    .ok_or_else(fail)?
            },
            peer: unescape(field(line, "peer").ok_or_else(fail)?),
            user: unescape(field(line, "user").ok_or_else(fail)?),
            method: unescape(field(line, "method").ok_or_else(fail)?),
            detail: unescape(field(line, "detail").ok_or_else(fail)?),
        };
        if field(line, "prev").ok_or_else(fail)? != hex(&prev_hash) {
            return Err(fail());
        }
        let mut material = prev_hash.to_vec();
        material.extend_from_slice(event.canonical(seq).as_bytes());
        let hash = sha256(&material);
        if field(line, "hash").ok_or_else(fail)? != hex(&hash) {
            return Err(fail());
        }
        prev_hash = hash;
    }
    Ok(expected_seq)
}

/// How an existing audit file resumes at daemon startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditResume {
    /// Complete, verified records in the file.
    pub count: u64,
    /// Hash of the last verified record (`None` for an empty log).
    pub tail_hash: Option<String>,
    /// Byte length of the verified prefix. Anything past this is a
    /// torn tail the caller truncates before appending.
    pub valid_len: usize,
    /// Bytes of unterminated final record dropped as a torn write
    /// (0 when the file ends cleanly at a record boundary).
    pub torn_tail_bytes: usize,
}

/// Resume state for an existing audit file's raw bytes.
///
/// Records are appended as one `line + "\n"` write with no fsync
/// (an fsync per refused connection would hand a flooder a disk
/// amplifier), so a power cut -- or a killed VM -- can persist a
/// prefix of the final record: truncated JSON, zero padding, a
/// split multi-byte character. That unterminated tail is a torn
/// write, not tampering, and refusing to start over it bricks SSH
/// permanently across reboots until someone hand-edits the log on
/// the console (2026-12-27 QEMU polling-abuse finding: SSH dead on
/// an installed disk across reboots, fresh install fine). So: the
/// complete, newline-terminated records must verify as a chain
/// exactly as before, and a final unterminated chunk is reported
/// for truncation. A broken *complete* record -- edited, deleted,
/// reordered, or a complete final record with a bad hash -- still
/// fails closed with its 1-based line number. The one thing this
/// cannot distinguish is an attacker with write access to the log
/// truncating the last record mid-line to hide it; that attacker
/// could delete the whole file just as easily, which is why the
/// module docs make shipping the log off-box an operator duty.
pub fn resume_from_bytes(bytes: &[u8]) -> Result<AuditResume, usize> {
    let complete_len = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let (complete, torn) = bytes.split_at(complete_len);
    // Lossy on purpose: invalid UTF-8 inside a complete record
    // changes its fields, so its hash cannot verify and startup
    // refuses; invalid UTF-8 in the torn tail never reaches here.
    let text = String::from_utf8_lossy(complete);
    let lines: Vec<&str> = text.lines().collect();
    let count = verify_chain(lines.iter().copied())?;
    let tail_hash = if count == 0 {
        None
    } else {
        let tail = lines
            .iter()
            .rev()
            .find(|line| !line.trim().is_empty())
            .ok_or(lines.len())?;
        Some(field(tail, "hash").ok_or(lines.len())?.to_string())
    };
    Ok(AuditResume {
        count,
        tail_hash,
        valid_len: complete_len,
        torn_tail_bytes: torn.len(),
    })
}

/// Event names the daemon may emit. Verification rejects anything
/// else, so a forged line with a novel event cannot verify even if
/// its hash were recomputed by someone without chain continuity.
pub const KNOWN_EVENTS: &[&str] = &[
    "daemon_start",
    "config_loaded",
    "auth_accept",
    "auth_reject",
    "auth_timeout",
    "auth_disconnect",
    "penalty_ban",
    "penalty_refused",
    "session_start",
    "session_end",
    "session_reject",
    "subsystem_sftp",
    "subsystem_reject",
    "input_flood",
    "signal",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_fips_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha256(&vec![b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    fn sample_chain() -> Vec<String> {
        let chain = AuditChain::new();
        let mut first = AuditEvent::new(1_700_000_000, "daemon_start");
        first.detail = "port=22 profile=pure".into();
        let mut second = AuditEvent::new(1_700_000_010, "auth_reject");
        second.peer = "203.0.113.7:51234".into();
        second.user = "root\"}\n{\"seq\":99".into(); // injection attempt
        second.method = "publickey".into();
        second.detail = "reason=key-not-authorized".into();
        let mut third = AuditEvent::new(1_700_000_020, "auth_accept");
        third.peer = "192.0.2.5:40000".into();
        third.user = "chris".into();
        third.method = "publickey".into();
        vec![
            chain.record(&first),
            chain.record(&second),
            chain.record(&third),
        ]
    }

    #[test]
    fn chain_verifies_and_injection_is_escaped() {
        let lines = sample_chain();
        assert_eq!(verify_chain(lines.iter().map(String::as_str)), Ok(3));
        // The hostile username stayed inside its JSON string.
        assert!(!lines[1].contains("\n"));
        assert!(lines[1].contains("\\\""));
    }

    #[test]
    fn tampering_deletion_and_reorder_break_the_chain() {
        let lines = sample_chain();
        let mut edited = lines.clone();
        edited[1] = edited[1].replace("key-not-authorized", "key-authorized!!");
        assert_eq!(verify_chain(edited.iter().map(String::as_str)), Err(2));

        let deleted = [lines[0].clone(), lines[2].clone()];
        assert_eq!(verify_chain(deleted.iter().map(String::as_str)), Err(2));

        let reordered = [lines[1].clone(), lines[0].clone(), lines[2].clone()];
        assert_eq!(verify_chain(reordered.iter().map(String::as_str)), Err(1));
    }

    #[test]
    fn torn_final_record_recovers_but_complete_tamper_refuses() {
        let lines = sample_chain();
        let whole = format!("{}\n", lines.join("\n"));
        // Clean file: no torn tail, resume at the last record.
        let resume = resume_from_bytes(whole.as_bytes()).unwrap();
        assert_eq!(resume.count, 3);
        assert_eq!(resume.torn_tail_bytes, 0);
        assert_eq!(resume.valid_len, whole.len());
        assert_eq!(resume.tail_hash.as_deref(), field(&lines[2], "hash"));
        // Power cut mid-append: a prefix of the next record (and
        // zero padding, and a split multi-byte character) is a torn
        // tail to truncate, not a reason to brick SSH forever.
        for torn in [
            &b"{\"seq\":4,\"ts\":1700"[..],
            &[0u8; 64][..],
            &b"{\"seq\":4,\"user\":\"caf\xc3"[..],
        ] {
            let mut bytes = whole.clone().into_bytes();
            bytes.extend_from_slice(torn);
            let resume = resume_from_bytes(&bytes).unwrap();
            assert_eq!(resume.count, 3);
            assert_eq!(resume.valid_len, whole.len());
            assert_eq!(resume.torn_tail_bytes, torn.len());
        }
        // A file that is only a torn first record resumes empty.
        let resume = resume_from_bytes(b"{\"seq\":1,\"ev").unwrap();
        assert_eq!(resume.count, 0);
        assert_eq!(resume.valid_len, 0);
        assert_eq!(resume.tail_hash, None);
        // But a complete record with a bad hash -- including a
        // complete final record -- is tampering, not a torn write:
        // still fail closed, torn tail or not.
        let mut edited = lines.clone();
        edited[2] = edited[2].replace("chris", "mallory");
        let edited_whole = format!("{}\n", edited.join("\n"));
        assert_eq!(resume_from_bytes(edited_whole.as_bytes()), Err(3));
        let mut edited_torn = edited_whole.into_bytes();
        edited_torn.extend_from_slice(b"{\"seq\":4");
        assert_eq!(resume_from_bytes(&edited_torn), Err(3));
        // Empty file resumes empty and clean.
        let resume = resume_from_bytes(b"").unwrap();
        assert_eq!(resume.count, 0);
        assert_eq!(resume.torn_tail_bytes, 0);
    }

    #[test]
    fn resume_continues_sequence() {
        let lines = sample_chain();
        let tail_hash = field(&lines[2], "hash").unwrap().to_string();
        let chain = AuditChain::resume(3, &tail_hash).unwrap();
        let mut event = AuditEvent::new(1_700_000_030, "session_start");
        event.user = "chris".into();
        let fourth = chain.record(&event);
        let all: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .chain([fourth.as_str()])
            .collect();
        assert_eq!(verify_chain(all.into_iter()), Ok(4));
        assert!(AuditChain::resume(3, "not-hex").is_none());
    }
}
