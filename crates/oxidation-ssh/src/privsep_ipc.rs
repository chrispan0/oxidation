//! Monitor/worker/session IPC for the privilege-separated SSH daemon.
//!
//! Transport is a Unix socketpair per connection (monitor end kept by
//! the monitor, worker end inherited as the worker's stdout fd; the
//! client socket is the worker's stdin, duplicated for writing).
//! Every message is one length-prefixed frame: a `u32` big-endian
//! length followed by that many bytes of strict `key=value` text.
//! Binary values (host key, forced command, environment values,
//! signature material) travel hex-encoded so the text parser never
//! has to guess at quoting. Unknown or duplicate fields are parse
//! errors, exactly like [`crate::privsep::WorkerClaim`]: a
//! compromised worker sending `approved=1` gets a parse error or a
//! wrong-direction message, never an approval. Only the monitor
//! constructs [`IpcMessage::Decision`] and
//! [`IpcMessage::SessionReply`], and the monitor's read loop accepts
//! only worker-to-monitor variants.
//!
//! Authentication evidence: russh 0.67.1 verifies the client's
//! publickey signature internally and hands the handler a
//! `VerifiedPublicKey` with no raw signature or session id, so today
//! the worker's evidence is the verified fingerprint bound to the
//! monitor-issued per-connection nonce. The monitor re-checks that
//! fingerprint against its own `authorized_keys` (restrictions,
//! source CIDRs, expiry), the penalty table, the deadline and the
//! replay set before approving. When evidence *does* carry the
//! RFC 4252 signature and session id (the upstream russh hook this
//! design is waiting for), the monitor verifies the Ed25519
//! signature itself against the authorized key blob and rejects on
//! any mismatch; `privsep_require_signature=yes` makes that
//! evidence mandatory and fails closed until the hook exists. See
//! docs/pure-network-ssh.md for the honest gate list.
//!
//! Signature-hook assessment (russh =0.67.1, source-checked
//! 2026-12-25): `VerifiedPublicKey` carries only `public_key` and
//! `algorithm`; `PublicKeyOffer` likewise; `Session` exposes no
//! exchange hash/session id (`remote_sshid` is the client version
//! string); the certificate callback gets the certificate but not
//! the auth signature. There is no hook to enable — it needs an
//! upstream additive change (both structs are `#[non_exhaustive]`).
//! And the hook alone would not bind evidence to *this*
//! connection: the session id would still be worker-asserted, the
//! monitor nonce is not in the RFC 4252 signed data, and a worker
//! that terminated one legitimate login has seen a valid
//! (session id, signature) pair it could replay on a fresh
//! connection. The monitor therefore consumes each verified pair
//! exactly once (bounded set, fail closed when full), so a
//! captured pair is dead after the legitimate login uses it. The
//! residual — a worker suppressing the real evidence and spending
//! the pair itself, or simply proxying the authenticated channel
//! it terminates — is inherent to a worker that terminates KEX;
//! true binding needs the monitor in the KEX transcript (remote
//! signer / exchange-hash verification), which is the same
//! upstream gate as the host-key signer. Privsep's claim stays
//! pre-auth containment plus monitor approval, not channel
//! confidentiality from the worker.
//!
//! Zero `unsafe` here, as everywhere in Oxidation code. The syscall
//! plumbing lives in pinned dependencies: `rustix` (socketpair fd
//! passing via SCM_RIGHTS, `no_new_privs`), `nix` (uid/gid drops),
//! `signature`/`ssh-key` via russh (Ed25519 verification). Those
//! crates contain `unsafe` internally; Oxidation code calls only
//! their safe APIs.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use russh::keys::ssh_key::{Algorithm, Signature};
use russh::keys::{HashAlg, PublicKey};
use signature::Verifier;

use crate::authorized::{AuthorizedKeys, Restrictions};
use crate::privsep::{Monitor, RejectReason, SessionSpec, WorkerClaim};

/// Hard cap on one IPC frame. The largest legitimate frame is the
/// monitor `Init` carrying the Ed25519 host key hex-encoded
/// (~1 KiB); session data frames are chunked well below this.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Session-channel data chunk cap (worker <-> session helper).
pub const MAX_SESSION_CHUNK: usize = 32 * 1024;

// ---------------------------------------------------------------- hex

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex value has odd length".into());
    }
    let value = |byte: u8| -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err("hex value contains a non-hex byte".into()),
        }
    };
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok((value(pair[0])? << 4) | value(pair[1])?))
        .collect()
}

/// Random bytes from the OS (nonces, session tokens). Never falls
/// back to a weaker source: failure is an error, not a guess.
pub fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buffer))
        .map_err(|error| format!("cannot read /dev/urandom: {error}"))?;
    Ok(hex_encode(&buffer))
}

/// Constant-time equality for nonce/token comparison.
pub fn ct_eq(expected: &str, given: &str) -> bool {
    let (expected, given) = (expected.as_bytes(), given.as_bytes());
    let mut diff = expected.len() ^ given.len();
    for index in 0..expected.len().max(given.len()) {
        let a = expected.get(index).copied().unwrap_or(0);
        let b = given.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

// ------------------------------------------------------------- framing

/// Write one length-prefixed frame and flush. Frames are never
/// truncated: oversize is an error before anything is written.
pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IPC frame size out of range",
        ));
    }
    let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read one length-prefixed frame. `Ok(None)` is a clean EOF at a
/// frame boundary (peer exited); a partial frame is an error.
pub fn read_frame(reader: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame size out of range",
        ));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub fn write_message(writer: &mut impl Write, message: &IpcMessage) -> std::io::Result<()> {
    write_frame(writer, message.to_wire().as_bytes())
}

pub fn read_message(reader: &mut impl Read) -> Result<Option<IpcMessage>, String> {
    let Some(payload) = read_frame(reader).map_err(|error| error.to_string())? else {
        return Ok(None);
    };
    let text = String::from_utf8(payload).map_err(|_| "IPC frame is not UTF-8".to_string())?;
    IpcMessage::from_wire(&text).map(Some)
}

// --------------------------------------------------------- fd passing

/// Send one file descriptor over a Unix socket (SCM_RIGHTS) with a
/// single marker byte, via rustix's safe ancillary-data API. Used
/// by the monitor to hand the session-helper socket to the worker:
/// the worker never opens the session socket by path, so there is
/// no filesystem race or name to guess.
pub fn send_fd(socket: &impl AsFd, fd: BorrowedFd<'_>) -> std::io::Result<()> {
    let fds = [fd];
    let message = rustix::net::SendAncillaryMessage::ScmRights(&fds);
    let mut space = [std::mem::MaybeUninit::uninit(); 64];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
    if !control.push(message) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ancillary buffer too small for one fd",
        ));
    }
    let sent = rustix::net::sendmsg(
        socket.as_fd(),
        &[std::io::IoSlice::new(b"F")],
        &mut control,
        rustix::net::SendFlags::empty(),
    )
    .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
    if sent != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "fd marker byte was not sent",
        ));
    }
    Ok(())
}

/// Receive one file descriptor sent by [`send_fd`]. Fails closed on
/// truncation, a missing fd, or more than one fd.
pub fn recv_fd(socket: &impl AsFd) -> std::io::Result<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut space = [std::mem::MaybeUninit::uninit(); 64];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
    let received = rustix::net::recvmsg(
        socket.as_fd(),
        &mut [std::io::IoSliceMut::new(&mut byte)],
        &mut control,
        rustix::net::RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
    if received.bytes != 1 || byte[0] != b'F' {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fd transfer marker missing",
        ));
    }
    if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fd transfer was truncated",
        ));
    }
    let mut fds = Vec::new();
    for message in control.drain() {
        if let rustix::net::RecvAncillaryMessage::ScmRights(iter) = message {
            fds.extend(iter);
        }
    }
    if fds.len() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fd transfer did not carry exactly one fd",
        ));
    }
    Ok(fds.remove(0))
}

// ------------------------------------------------------------ messages

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Shell,
    Exec,
    Sftp,
}

impl SessionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionKind::Shell => "shell",
            SessionKind::Exec => "exec",
            SessionKind::Sftp => "sftp",
        }
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "shell" => Ok(SessionKind::Shell),
            "exec" => Ok(SessionKind::Exec),
            "sftp" => Ok(SessionKind::Sftp),
            other => Err(format!("unknown session kind {other:?}")),
        }
    }
}

/// One IPC message. Direction matters and is enforced by the
/// receiving loop, not by this type: `Init`, `ProbeReply`,
/// `Decision`, `SessionReply` and `SessionSpecMsg` are
/// monitor-to-worker/helper only; `Probe`, `Evidence`,
/// `AuthFailure` and `SessionRequest` are worker-to-monitor only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcMessage {
    /// Monitor -> worker, first frame after spawn. Carries the host
    /// key in memory because russh's server config takes private
    /// keys directly (no remote-signer hook upstream yet): the
    /// worker cannot read the host key *file* (0600, monitor/admin
    /// owned, worker uid has no access), but a compromised worker
    /// does hold the key material for its connection. That is the
    /// documented beta gate, not an alpha claim.
    Init {
        conn_id: u64,
        nonce: String,
        deadline_unix: u64,
        peer: String,
        admin_user: String,
        admin_uid: u32,
        admin_gid: u32,
        admin_home: PathBuf,
        admin_shell: PathBuf,
        worker_uid: u32,
        host_key_hex: String,
        allow_pty: bool,
        sftp_enabled: bool,
        profile_pure: bool,
        max_auth_attempts: usize,
        auth_timeout_secs: u64,
        idle_timeout_secs: u64,
        max_session_secs: u64,
    },
    /// Worker -> monitor: unsigned key probe. The monitor answers
    /// from its own authorized_keys; the worker never reads them.
    Probe {
        fingerprint: String,
    },
    ProbeReply {
        authorized: bool,
    },
    /// Worker -> monitor: signed-auth evidence. There is no
    /// approval field to forge; approval is the monitor's reply.
    Evidence {
        conn_id: u64,
        nonce: String,
        fingerprint: String,
        user: String,
        session_id_hex: Option<String>,
        signature_hex: Option<String>,
    },
    /// Monitor -> worker: the only approval in the system.
    Decision {
        approved: bool,
        reason: String,
        allow_pty: bool,
        forced_command: Option<String>,
        session_token: Option<String>,
    },
    /// Worker -> monitor: an authentication failure for the
    /// monitor's penalty table (the worker owns no penalty state).
    AuthFailure {
        signed: bool,
    },
    /// Worker -> monitor: spawn the session process as the admin.
    /// The one-time session token came from `Decision`; the monitor
    /// re-filters `env` through the allowlist before exec.
    SessionRequest {
        session_token: String,
        kind: SessionKind,
        command: Option<String>,
        term: Option<String>,
        cols: u32,
        rows: u32,
        env: Vec<(String, String)>,
    },
    /// Monitor -> worker, followed by one SCM_RIGHTS fd: the
    /// session-helper data socket.
    SessionReply {
        approved: bool,
        reason: String,
    },
    /// Monitor -> session helper, first frame on the data socket.
    /// Everything the helper needs, nothing the client chose raw:
    /// command and environment were already filtered by the monitor.
    SessionSpecMsg {
        kind: SessionKind,
        command: Option<String>,
        user: String,
        uid: u32,
        gid: u32,
        home: PathBuf,
        shell: PathBuf,
        term: Option<String>,
        cols: u32,
        rows: u32,
        env: Vec<(String, String)>,
    },
}

fn encode_env(env: &[(String, String)]) -> String {
    env.iter()
        .map(|(key, value)| format!("{key}:{}", hex_encode(value.as_bytes())))
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_env(text: &str) -> Result<Vec<(String, String)>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut env = Vec::new();
    for pair in text.split(',') {
        let (key, value_hex) = pair
            .split_once(':')
            .ok_or_else(|| format!("malformed env pair {pair:?}"))?;
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(format!("invalid env name {key:?}"));
        }
        let value = String::from_utf8(hex_decode(value_hex)?)
            .map_err(|_| "env value is not UTF-8".to_string())?;
        if value.len() > 4096 || value.bytes().any(|b| b == 0) {
            return Err("env value too large or contains NUL".into());
        }
        env.push((key.to_string(), value));
    }
    if env.len() > 32 {
        return Err("too many env pairs".into());
    }
    Ok(env)
}

struct Fields(HashMap<String, String>);

impl Fields {
    fn take(&mut self, key: &str) -> Result<String, String> {
        self.0
            .remove(key)
            .ok_or_else(|| format!("missing IPC field {key}"))
    }
    /// Optional fields must still be present, as `-` when absent:
    /// a missing field is a malformed message, not a default.
    fn take_opt(&mut self, key: &str) -> Result<Option<String>, String> {
        self.take(key)
            .map(|value| if value == "-" { None } else { Some(value) })
    }
    fn take_u64(&mut self, key: &str) -> Result<u64, String> {
        self.take(key)?
            .parse()
            .map_err(|_| format!("bad IPC field {key}"))
    }
    fn take_u32(&mut self, key: &str) -> Result<u32, String> {
        self.take(key)?
            .parse()
            .map_err(|_| format!("bad IPC field {key}"))
    }
    fn take_bool(&mut self, key: &str) -> Result<bool, String> {
        match self.take(key)?.as_str() {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err(format!("bad IPC bool field {key}")),
        }
    }
    fn take_hex_text(&mut self, key: &str) -> Result<String, String> {
        let bytes = hex_decode(&self.take(key)?)?;
        String::from_utf8(bytes).map_err(|_| format!("IPC field {key} is not UTF-8"))
    }
    fn take_opt_hex_text(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.take_opt(key)? {
            None => Ok(None),
            Some(hex) => Ok(Some(
                String::from_utf8(hex_decode(&hex)?)
                    .map_err(|_| format!("IPC field {key} is not UTF-8"))?,
            )),
        }
    }
    fn finish(self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            let mut keys: Vec<&String> = self.0.keys().collect();
            keys.sort();
            Err(format!("unknown IPC field {:?}", keys[0]))
        }
    }
}

fn bool_text(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

fn opt_hex_text(value: &Option<String>) -> String {
    value
        .as_ref()
        .map(|text| hex_encode(text.as_bytes()))
        .unwrap_or_else(|| "-".into())
}

impl IpcMessage {
    pub fn to_wire(&self) -> String {
        match self {
            IpcMessage::Init {
                conn_id,
                nonce,
                deadline_unix,
                peer,
                admin_user,
                admin_uid,
                admin_gid,
                admin_home,
                admin_shell,
                worker_uid,
                host_key_hex,
                allow_pty,
                sftp_enabled,
                profile_pure,
                max_auth_attempts,
                auth_timeout_secs,
                idle_timeout_secs,
                max_session_secs,
            } => format!(
                "v1 init conn={conn_id} nonce={nonce} deadline={deadline_unix} \
                 peer={} admin_user={admin_user} admin_uid={admin_uid} \
                 admin_gid={admin_gid} admin_home={} admin_shell={} \
                 worker_uid={worker_uid} host_key={host_key_hex} \
                 allow_pty={} sftp={} pure={} max_auth={max_auth_attempts} \
                 auth_timeout={auth_timeout_secs} idle_timeout={idle_timeout_secs} \
                 max_session={max_session_secs}",
                hex_encode(peer.as_bytes()),
                hex_encode(admin_home.to_string_lossy().as_bytes()),
                hex_encode(admin_shell.to_string_lossy().as_bytes()),
                bool_text(*allow_pty),
                bool_text(*sftp_enabled),
                bool_text(*profile_pure),
            ),
            IpcMessage::Probe { fingerprint } => format!("v1 probe fp={fingerprint}"),
            IpcMessage::ProbeReply { authorized } => {
                format!("v1 probe-reply authorized={}", bool_text(*authorized))
            }
            IpcMessage::Evidence {
                conn_id,
                nonce,
                fingerprint,
                user,
                session_id_hex,
                signature_hex,
            } => format!(
                "v1 evidence conn={conn_id} nonce={nonce} fp={fingerprint} \
                 user={user} session_id={} signature={}",
                session_id_hex.as_deref().unwrap_or("-"),
                signature_hex.as_deref().unwrap_or("-"),
            ),
            IpcMessage::Decision {
                approved,
                reason,
                allow_pty,
                forced_command,
                session_token,
            } => format!(
                "v1 decision approved={} reason={} allow_pty={} forced={} token={}",
                bool_text(*approved),
                hex_encode(reason.as_bytes()),
                bool_text(*allow_pty),
                opt_hex_text(forced_command),
                session_token.as_deref().unwrap_or("-"),
            ),
            IpcMessage::AuthFailure { signed } => {
                format!("v1 auth-failure signed={}", bool_text(*signed))
            }
            IpcMessage::SessionRequest {
                session_token,
                kind,
                command,
                term,
                cols,
                rows,
                env,
            } => format!(
                "v1 session-request token={session_token} kind={} command={} \
                 term={} cols={cols} rows={rows} env={}",
                kind.as_str(),
                opt_hex_text(command),
                opt_hex_text(term),
                encode_env(env),
            ),
            IpcMessage::SessionReply { approved, reason } => format!(
                "v1 session-reply approved={} reason={}",
                bool_text(*approved),
                hex_encode(reason.as_bytes()),
            ),
            IpcMessage::SessionSpecMsg {
                kind,
                command,
                user,
                uid,
                gid,
                home,
                shell,
                term,
                cols,
                rows,
                env,
            } => format!(
                "v1 session-spec kind={} command={} user={user} uid={uid} \
                 gid={gid} home={} shell={} term={} cols={cols} rows={rows} env={}",
                kind.as_str(),
                opt_hex_text(command),
                hex_encode(home.to_string_lossy().as_bytes()),
                hex_encode(shell.to_string_lossy().as_bytes()),
                opt_hex_text(term),
                encode_env(env),
            ),
        }
    }

    /// Strict parser: exact version/verb, each field exactly once,
    /// no unknown fields, bounded by the frame cap, no controls.
    pub fn from_wire(line: &str) -> Result<Self, String> {
        if line.len() > MAX_FRAME_BYTES {
            return Err("IPC line too long".into());
        }
        if line.bytes().any(|b| b.is_ascii_control()) {
            return Err("IPC line contains control bytes".into());
        }
        let mut parts = line.split(' ');
        if parts.next() != Some("v1") {
            return Err("IPC line must start with 'v1'".into());
        }
        let verb = parts.next().ok_or("IPC line missing verb")?;
        let mut map = HashMap::new();
        for field in parts {
            if field.is_empty() {
                return Err("IPC line contains an empty field".into());
            }
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| format!("malformed IPC field {field:?}"))?;
            if map.insert(key.to_string(), value.to_string()).is_some() {
                return Err(format!("duplicate IPC field {key:?}"));
            }
        }
        let mut fields = Fields(map);
        let message = match verb {
            "init" => IpcMessage::Init {
                conn_id: fields.take_u64("conn")?,
                nonce: fields.take("nonce")?,
                deadline_unix: fields.take_u64("deadline")?,
                peer: fields.take_hex_text("peer")?,
                admin_user: fields.take("admin_user")?,
                admin_uid: fields.take_u32("admin_uid")?,
                admin_gid: fields.take_u32("admin_gid")?,
                admin_home: PathBuf::from(fields.take_hex_text("admin_home")?),
                admin_shell: PathBuf::from(fields.take_hex_text("admin_shell")?),
                worker_uid: fields.take_u32("worker_uid")?,
                host_key_hex: fields.take("host_key")?,
                allow_pty: fields.take_bool("allow_pty")?,
                sftp_enabled: fields.take_bool("sftp")?,
                profile_pure: fields.take_bool("pure")?,
                max_auth_attempts: usize::try_from(fields.take_u64("max_auth")?)
                    .map_err(|_| "bad IPC field max_auth".to_string())?,
                auth_timeout_secs: fields.take_u64("auth_timeout")?,
                idle_timeout_secs: fields.take_u64("idle_timeout")?,
                max_session_secs: fields.take_u64("max_session")?,
            },
            "probe" => IpcMessage::Probe {
                fingerprint: fields.take("fp")?,
            },
            "probe-reply" => IpcMessage::ProbeReply {
                authorized: fields.take_bool("authorized")?,
            },
            "evidence" => IpcMessage::Evidence {
                conn_id: fields.take_u64("conn")?,
                nonce: fields.take("nonce")?,
                fingerprint: fields.take("fp")?,
                user: fields.take("user")?,
                session_id_hex: fields.take_opt("session_id")?,
                signature_hex: fields.take_opt("signature")?,
            },
            "decision" => IpcMessage::Decision {
                approved: fields.take_bool("approved")?,
                reason: fields.take_hex_text("reason")?,
                allow_pty: fields.take_bool("allow_pty")?,
                forced_command: fields.take_opt_hex_text("forced")?,
                session_token: fields.take_opt("token")?,
            },
            "auth-failure" => IpcMessage::AuthFailure {
                signed: fields.take_bool("signed")?,
            },
            "session-request" => IpcMessage::SessionRequest {
                session_token: fields.take("token")?,
                kind: SessionKind::parse(&fields.take("kind")?)?,
                command: fields.take_opt_hex_text("command")?,
                term: fields.take_opt_hex_text("term")?,
                cols: fields.take_u32("cols")?,
                rows: fields.take_u32("rows")?,
                env: decode_env(&fields.take("env")?)?,
            },
            "session-reply" => IpcMessage::SessionReply {
                approved: fields.take_bool("approved")?,
                reason: fields.take_hex_text("reason")?,
            },
            "session-spec" => IpcMessage::SessionSpecMsg {
                kind: SessionKind::parse(&fields.take("kind")?)?,
                command: fields.take_opt_hex_text("command")?,
                user: fields.take("user")?,
                uid: fields.take_u32("uid")?,
                gid: fields.take_u32("gid")?,
                home: PathBuf::from(fields.take_hex_text("home")?),
                shell: PathBuf::from(fields.take_hex_text("shell")?),
                term: fields.take_opt_hex_text("term")?,
                cols: fields.take_u32("cols")?,
                rows: fields.take_u32("rows")?,
                env: decode_env(&fields.take("env")?)?,
            },
            other => return Err(format!("unknown IPC verb {other:?}")),
        };
        fields.finish()?;
        Ok(message)
    }
}

// ------------------------------------------------- session data frames

/// Worker <-> session-helper multiplexed channel frames. Raw shell
/// bytes never share the socket with control messages unframed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFrame {
    Data(Vec<u8>),
    Stderr(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Signal(String),
    Eof,
    Exit(i32),
}

impl SessionFrame {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            SessionFrame::Data(bytes) => {
                let mut out = vec![b'D'];
                out.extend_from_slice(bytes);
                out
            }
            SessionFrame::Stderr(bytes) => {
                let mut out = vec![b'E'];
                out.extend_from_slice(bytes);
                out
            }
            SessionFrame::Resize { cols, rows } => format!("R{cols} {rows}").into_bytes(),
            SessionFrame::Signal(name) => format!("S{name}").into_bytes(),
            SessionFrame::Eof => b"F".to_vec(),
            SessionFrame::Exit(code) => format!("X{code}").into_bytes(),
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let Some((tag, rest)) = payload.split_first() else {
            return Err("empty session frame".into());
        };
        match tag {
            b'D' => Ok(SessionFrame::Data(rest.to_vec())),
            b'E' => Ok(SessionFrame::Stderr(rest.to_vec())),
            b'R' => {
                let text = std::str::from_utf8(rest).map_err(|_| "bad resize frame")?;
                let (cols, rows) = text.split_once(' ').ok_or("bad resize frame")?;
                // PTY winsize fields are u16; 0 is not a terminal
                // size and anything past u16::MAX can only be
                // truncated/clamped downstream, so neither is a
                // well-formed frame. (The helper still clamps to
                // its 1000x500 PTY policy; this bound is the wire
                // sanity check, and send_resize clamps client
                // values into it so a bogus window-change cannot
                // kill the session via a decode error here.)
                let cols: u32 = cols.parse().map_err(|_| "bad resize cols")?;
                let rows: u32 = rows.parse().map_err(|_| "bad resize rows")?;
                if !(1..=u32::from(u16::MAX)).contains(&cols) {
                    return Err("resize cols out of range (1..=65535)".into());
                }
                if !(1..=u32::from(u16::MAX)).contains(&rows) {
                    return Err("resize rows out of range (1..=65535)".into());
                }
                Ok(SessionFrame::Resize { cols, rows })
            }
            b'S' => {
                let name = std::str::from_utf8(rest).map_err(|_| "bad signal frame")?;
                if name.is_empty()
                    || name.len() > 16
                    || !name.bytes().all(|b| b.is_ascii_uppercase())
                {
                    return Err("bad signal name".into());
                }
                Ok(SessionFrame::Signal(name.to_string()))
            }
            b'F' if rest.is_empty() => Ok(SessionFrame::Eof),
            b'X' => {
                let text = std::str::from_utf8(rest).map_err(|_| "bad exit frame")?;
                Ok(SessionFrame::Exit(
                    text.parse().map_err(|_| "bad exit code")?,
                ))
            }
            _ => Err("unknown session frame tag".into()),
        }
    }
}

pub fn write_session_frame(writer: &mut impl Write, frame: &SessionFrame) -> std::io::Result<()> {
    write_frame(writer, &frame.encode())
}

pub fn read_session_frame(reader: &mut impl Read) -> Result<Option<SessionFrame>, String> {
    match read_frame(reader).map_err(|error| error.to_string())? {
        None => Ok(None),
        Some(payload) => SessionFrame::decode(&payload).map(Some),
    }
}

// ------------------------------------------- monitor auth verification

/// Fingerprint of an authorized_keys Ed25519 blob, as the daemon
/// compares it everywhere else.
pub fn fingerprint_of_blob(key_b64: &str) -> Result<String, String> {
    let public = PublicKey::from_openssh(&format!("ssh-ed25519 {key_b64}"))
        .map_err(|error| format!("invalid ssh-ed25519 key blob: {error}"))?;
    Ok(public.fingerprint(HashAlg::Sha256).to_string())
}

/// Minimal base64 decoder for authorized_keys blobs (the parser in
/// `authorized` already validated the alphabet and padding shape).
pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let value = |byte: u8| -> Result<u32, String> {
        match byte {
            b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
            b'a'..=b'z' => Ok(u32::from(byte - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(byte - b'0' + 52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 byte".into()),
        }
    };
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("base64 length is not a multiple of 4".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let padding = chunk.iter().filter(|b| **b == b'=').count();
        if padding > 2 || (padding > 0 && chunk[4 - padding..].iter().any(|b| *b != b'=')) {
            return Err("invalid base64 padding".into());
        }
        let mut acc: u32 = 0;
        for byte in chunk {
            acc = (acc << 6) | if *byte == b'=' { 0 } else { value(*byte)? };
        }
        out.push((acc >> 16) as u8);
        if padding < 2 {
            out.push((acc >> 8) as u8);
        }
        if padding < 1 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The exact byte string an SSH client signs for publickey auth
/// (RFC 4252 section 7), reconstructed by the monitor so it can
/// verify the signature itself instead of trusting the worker.
pub fn rfc4252_signed_data(session_id: &[u8], user: &str, key_blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_string(&mut out, session_id);
    out.push(50); // SSH_MSG_USERAUTH_REQUEST
    ssh_string(&mut out, user.as_bytes());
    ssh_string(&mut out, b"ssh-connection");
    ssh_string(&mut out, b"publickey");
    out.push(1); // signature present
    ssh_string(&mut out, b"ssh-ed25519");
    ssh_string(&mut out, key_blob);
    out
}

/// Verify an Ed25519 auth signature against the authorized key
/// blob. This is the monitor-side check a compromised worker
/// cannot forge: it needs the client's private key.
pub fn verify_auth_signature(
    key_b64: &str,
    session_id: &[u8],
    user: &str,
    signature_bytes: &[u8],
) -> Result<(), String> {
    if signature_bytes.len() != 64 {
        return Err("Ed25519 signature must be 64 bytes".into());
    }
    if session_id.is_empty() || session_id.len() > 64 {
        return Err("session id length out of range".into());
    }
    let public = PublicKey::from_openssh(&format!("ssh-ed25519 {key_b64}"))
        .map_err(|error| format!("invalid ssh-ed25519 key blob: {error}"))?;
    let key_blob = base64_decode(key_b64)?;
    let signed = rfc4252_signed_data(session_id, user, &key_blob);
    let signature = Signature::new(Algorithm::Ed25519, signature_bytes.to_vec())
        .map_err(|error| format!("invalid signature encoding: {error}"))?;
    Verifier::verify(&public, &signed, &signature)
        .map_err(|_| "auth signature verification failed".to_string())
}

/// Monitor-side authentication state for one daemon: the contract
/// [`Monitor`] (replay/ban/deadline/fingerprint set) plus the
/// authorized entries themselves for restrictions and signature
/// verification. Reloaded from disk by the monitor on every
/// decision so key removal takes effect immediately.
/// Cap on remembered consumed signature pairs. When full the
/// monitor fails closed rather than forgetting one (a forgotten
/// pair could be replayed); a monitor restart clears the set,
/// which is why this is replay mitigation, not connection
/// binding — see the module docs.
pub const MAX_CONSUMED_SIGNATURES: usize = 4096;

pub struct MonitorAuth {
    pub admin_user: String,
    pub require_signature: bool,
    monitor: Monitor,
    consumed_signatures: HashSet<String>,
}

impl MonitorAuth {
    pub fn new(
        authorized: &AuthorizedKeys,
        admin_user: String,
        admin_uid: u32,
        admin_gid: u32,
        admin_home: PathBuf,
        require_signature: bool,
    ) -> Result<Self, String> {
        let mut fingerprints = Vec::new();
        for entry in &authorized.keys {
            fingerprints.push(fingerprint_of_blob(&entry.key_b64)?);
        }
        Ok(Self {
            admin_user,
            require_signature,
            monitor: Monitor::new(fingerprints, admin_uid, admin_gid, admin_home),
            consumed_signatures: HashSet::new(),
        })
    }

    /// Reload the authorized fingerprint set from a fresh
    /// authorized_keys parse, preserving replay state.
    pub fn refresh(&mut self, authorized: &AuthorizedKeys) -> Result<(), String> {
        let mut fingerprints = Vec::new();
        for entry in &authorized.keys {
            fingerprints.push(fingerprint_of_blob(&entry.key_b64)?);
        }
        self.monitor.refresh_authorized(fingerprints);
        Ok(())
    }

    /// Unsigned-probe answer: is this fingerprint authorized for
    /// this peer right now? No state is consumed.
    pub fn probe(
        &self,
        authorized: &AuthorizedKeys,
        fingerprint: &str,
        peer: Option<IpAddr>,
        now_unix: u64,
    ) -> bool {
        authorized.keys.iter().any(|entry| {
            fingerprint_of_blob(&entry.key_b64).is_ok_and(|fp| fp == fingerprint)
                && entry.restrictions.permits(peer, now_unix)
        })
    }

    /// The one approval path for worker evidence. Checks, in
    /// order: connection/nonce binding (evidence replayed from
    /// another connection is dead), admin user, authorized entry
    /// and its restrictions, signature evidence (verified when
    /// present, required when configured), then the contract
    /// monitor (replay consumption, ban, deadline, fingerprint
    /// set). A worker that invents an approval, a fingerprint, or
    /// a signature is rejected here; there is no other path to a
    /// [`SessionSpec`].
    #[allow(clippy::too_many_arguments)]
    pub fn decide_evidence(
        &mut self,
        authorized: &AuthorizedKeys,
        evidence: &IpcMessage,
        expected_conn_id: u64,
        expected_nonce: &str,
        peer: IpAddr,
        banned: bool,
        now_unix: u64,
        deadline_unix: u64,
    ) -> Result<(SessionSpec, Restrictions), RejectReason> {
        let IpcMessage::Evidence {
            conn_id,
            nonce,
            fingerprint,
            user,
            session_id_hex,
            signature_hex,
        } = evidence
        else {
            return Err(RejectReason::InvalidClaim);
        };
        if *conn_id != expected_conn_id || !ct_eq(expected_nonce, nonce) {
            return Err(RejectReason::InvalidClaim);
        }
        if user != &self.admin_user {
            return Err(RejectReason::UnauthorizedKey);
        }
        let entry = authorized
            .keys
            .iter()
            .find(|entry| fingerprint_of_blob(&entry.key_b64).is_ok_and(|fp| &fp == fingerprint))
            .ok_or(RejectReason::UnauthorizedKey)?;
        if !entry.restrictions.permits(Some(peer), now_unix) {
            return Err(RejectReason::UnauthorizedKey);
        }
        match (session_id_hex, signature_hex) {
            (Some(session_id_hex), Some(signature_hex)) => {
                let session_id =
                    hex_decode(session_id_hex).map_err(|_| RejectReason::InvalidClaim)?;
                let signature =
                    hex_decode(signature_hex).map_err(|_| RejectReason::InvalidClaim)?;
                verify_auth_signature(&entry.key_b64, &session_id, user, &signature)
                    .map_err(|_| RejectReason::UnauthorizedKey)?;
                // Consume the pair exactly once. The session id
                // is worker-asserted (the monitor cannot see the
                // KEX transcript), so without this a worker that
                // observed one legitimate login could replay its
                // (session id, signature) on a fresh connection
                // with a fresh nonce — the nonce is not in the
                // signed data. Burning the pair here, before the
                // contract checks, is fail-closed: a banned or
                // expired attempt still spends it, and the real
                // client simply re-signs on a new connection.
                let pair = format!("{}:{}", hex_encode(&session_id), hex_encode(&signature));
                if self.consumed_signatures.len() >= MAX_CONSUMED_SIGNATURES
                    || !self.consumed_signatures.insert(pair)
                {
                    return Err(RejectReason::Replay);
                }
            }
            (None, None) => {
                if self.require_signature {
                    return Err(RejectReason::InvalidClaim);
                }
            }
            _ => return Err(RejectReason::InvalidClaim),
        }
        let claim = WorkerClaim {
            conn_id: *conn_id,
            peer,
            fingerprint: fingerprint.clone(),
            deadline_unix,
        };
        let spec = self.monitor.decide(&claim, banned, now_unix)?;
        Ok((spec, entry.restrictions.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorized::parse_authorized_keys;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use signature::Signer;

    fn test_keypair(seed: u8) -> (Ed25519Keypair, String, String) {
        let keypair = Ed25519Keypair::from_seed(&[seed; 32]);
        let public = PublicKey::new(keypair.public.into(), "");
        let openssh = public.to_openssh().unwrap();
        let blob = openssh.split_whitespace().nth(1).unwrap().to_string();
        let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
        (keypair, blob, fingerprint)
    }

    fn authorized_with(blob: &str) -> AuthorizedKeys {
        parse_authorized_keys(&format!("ssh-ed25519 {blob} test\n")).unwrap()
    }

    fn monitor_auth(blob: &str, require_signature: bool) -> MonitorAuth {
        MonitorAuth::new(
            &authorized_with(blob),
            "admin".into(),
            1000,
            1000,
            PathBuf::from("/var/home/admin"),
            require_signature,
        )
        .unwrap()
    }

    fn evidence(
        fingerprint: &str,
        session_id: Option<&[u8]>,
        signature: Option<&[u8]>,
    ) -> IpcMessage {
        IpcMessage::Evidence {
            conn_id: 7,
            nonce: "abcd".into(),
            fingerprint: fingerprint.into(),
            user: "admin".into(),
            session_id_hex: session_id.map(hex_encode),
            signature_hex: signature.map(hex_encode),
        }
    }

    fn evidence_conn(
        conn_id: u64,
        nonce: &str,
        fingerprint: &str,
        session_id: Option<&[u8]>,
        signature: Option<&[u8]>,
    ) -> IpcMessage {
        IpcMessage::Evidence {
            conn_id,
            nonce: nonce.into(),
            fingerprint: fingerprint.into(),
            user: "admin".into(),
            session_id_hex: session_id.map(hex_encode),
            signature_hex: signature.map(hex_encode),
        }
    }

    #[test]
    fn framing_roundtrip_and_bounds() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, b"hello").unwrap();
        write_frame(&mut buffer, b"world!").unwrap();
        let mut reader = buffer.as_slice();
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"hello");
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"world!");
        assert!(read_frame(&mut reader).unwrap().is_none());
        // Oversize and empty frames are refused before writing.
        assert!(write_frame(&mut Vec::new(), &[]).is_err());
        assert!(write_frame(&mut Vec::new(), &vec![0u8; MAX_FRAME_BYTES + 1]).is_err());
        // A lying length header is refused without allocating it.
        let mut lying = (u32::MAX).to_be_bytes().to_vec();
        lying.extend_from_slice(b"x");
        assert!(read_frame(&mut lying.as_slice()).is_err());
        // Partial frame is an error, not a clean EOF.
        let mut partial = Vec::new();
        write_frame(&mut partial, b"hello").unwrap();
        partial.truncate(6);
        assert!(read_frame(&mut partial.as_slice()).is_err());
    }

    #[test]
    fn message_wire_roundtrip_all_variants() {
        let messages = vec![
            IpcMessage::Init {
                conn_id: 7,
                nonce: "abcd".into(),
                deadline_unix: 2_000,
                peer: "192.0.2.10:1234".into(),
                admin_user: "admin".into(),
                admin_uid: 1000,
                admin_gid: 1000,
                admin_home: PathBuf::from("/var/home/admin"),
                admin_shell: PathBuf::from("/bin/oxsh"),
                worker_uid: 999,
                host_key_hex: "00ff".into(),
                allow_pty: true,
                sftp_enabled: false,
                profile_pure: true,
                max_auth_attempts: 3,
                auth_timeout_secs: 30,
                idle_timeout_secs: 600,
                max_session_secs: 86_400,
            },
            IpcMessage::Probe {
                fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            },
            IpcMessage::ProbeReply { authorized: true },
            evidence(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                None,
                None,
            ),
            IpcMessage::Decision {
                approved: true,
                reason: "ok".into(),
                allow_pty: false,
                forced_command: Some("echo hi there".into()),
                session_token: Some("deadbeef".into()),
            },
            IpcMessage::AuthFailure { signed: true },
            IpcMessage::SessionRequest {
                session_token: "deadbeef".into(),
                kind: SessionKind::Exec,
                command: Some("id; echo done".into()),
                term: Some("xterm-256color".into()),
                cols: 80,
                rows: 24,
                env: vec![
                    ("TERM".into(), "xterm".into()),
                    ("LANG".into(), "C.UTF-8".into()),
                ],
            },
            IpcMessage::SessionReply {
                approved: false,
                reason: "no".into(),
            },
            IpcMessage::SessionSpecMsg {
                kind: SessionKind::Shell,
                command: None,
                user: "admin".into(),
                uid: 1000,
                gid: 1000,
                home: PathBuf::from("/var/home/admin"),
                shell: PathBuf::from("/bin/oxsh"),
                term: None,
                cols: 0,
                rows: 0,
                env: vec![("HOME".into(), "/var/home/admin".into())],
            },
        ];
        for message in messages {
            assert_eq!(
                IpcMessage::from_wire(&message.to_wire()).unwrap(),
                message,
                "{message:?}"
            );
        }
    }

    #[test]
    fn forged_approval_and_junk_are_parse_errors() {
        for junk in [
            "",
            "v2 probe fp=x",
            "v1 probe fp=x approved=1",
            "v1 decision approved=1 reason=6f6b allow_pty=1 forced=- token=- extra=1",
            "v1 evidence conn=7 conn=8 nonce=a fp=b user=admin session_id=- signature=-",
            "v1 evidence conn=7 nonce=a fp=b user=admin",
            "v1 session-request token=t kind=shell command=- term=- cols=0 rows=0 env=LD_PRELOAD:2f746d70",
            "v1 probe fp=x\nv1 decision approved=1",
            "v1 unknown-verb a=b",
        ] {
            // Note: env names are shape-checked only; LD_PRELOAD is
            // dropped later by the monitor allowlist, not here. That
            // case parses, so it is asserted separately below.
            if junk.contains("LD_PRELOAD") {
                assert!(IpcMessage::from_wire(junk).is_ok());
                continue;
            }
            assert!(IpcMessage::from_wire(junk).is_err(), "{junk:?}");
        }
    }

    #[test]
    fn session_frame_roundtrip() {
        for frame in [
            SessionFrame::Data(b"hello\x00world".to_vec()),
            SessionFrame::Stderr(b"err".to_vec()),
            SessionFrame::Resize {
                cols: 132,
                rows: 43,
            },
            SessionFrame::Signal("INT".into()),
            SessionFrame::Eof,
            SessionFrame::Exit(7),
            SessionFrame::Exit(-1),
        ] {
            assert_eq!(SessionFrame::decode(&frame.encode()).unwrap(), frame);
        }
        assert!(SessionFrame::decode(b"").is_err());
        assert!(SessionFrame::decode(b"Zjunk").is_err());
        assert!(SessionFrame::decode(b"Sint;rm").is_err());
        // Resize bounds: winsize is u16 and 0 is not a size.
        assert!(SessionFrame::decode(b"R0 24").is_err());
        assert!(SessionFrame::decode(b"R80 0").is_err());
        assert!(SessionFrame::decode(b"R65536 24").is_err());
        assert!(SessionFrame::decode(b"R80 4294967295").is_err());
        assert_eq!(
            SessionFrame::decode(b"R65535 65535").unwrap(),
            SessionFrame::Resize {
                cols: 65535,
                rows: 65535
            }
        );
    }

    #[test]
    fn fd_passing_over_socketpair() {
        use std::os::unix::net::UnixStream;
        let (left, right) = UnixStream::pair().unwrap();
        let path =
            std::env::temp_dir().join(format!("oxidation-privsep-fd-test-{}", std::process::id()));
        std::fs::write(&path, "fd-passing-works\n").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        send_fd(&left, file.as_fd()).unwrap();
        let received = recv_fd(&right).unwrap();
        let mut text = String::new();
        std::fs::File::from(received)
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text.trim(), "fd-passing-works");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn monitor_verifies_real_signature_and_rejects_forgeries() {
        let (keypair, blob, fingerprint) = test_keypair(42);
        let authorized = authorized_with(&blob);
        let session_id = [9u8; 32];
        let signed = rfc4252_signed_data(&session_id, "admin", &base64_decode(&blob).unwrap());
        let signature = keypair.sign(&signed);
        let signature_bytes: &[u8] = signature.as_ref();

        // Valid signature evidence is approved.
        let mut auth = monitor_auth(&blob, true);
        let (spec, _) = auth
            .decide_evidence(
                &authorized,
                &evidence(&fingerprint, Some(&session_id), Some(signature_bytes)),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            )
            .unwrap();
        assert_eq!(spec.uid, 1000);
        // Replay of the same evidence on the same connection dies.
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&fingerprint, Some(&session_id), Some(signature_bytes)),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::Replay)
        );

        // Cross-connection replay: a compromised worker that
        // observed the legitimate login replays the same
        // (session id, signature) pair on a fresh connection
        // with a fresh monitor nonce. The pair was consumed by
        // the real login, so this dies even though the signature
        // itself verifies and conn/nonce are new.
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence_conn(
                    8,
                    "ef01",
                    &fingerprint,
                    Some(&session_id),
                    Some(signature_bytes)
                ),
                8,
                "ef01",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::Replay)
        );

        // Signature from a different key (worker compromise
        // simulation: it knows the authorized fingerprint but not
        // the client's private key) is rejected.
        let (other, _, _) = test_keypair(7);
        let forged = other.sign(&signed);
        let mut auth = monitor_auth(&blob, true);
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&fingerprint, Some(&session_id), Some(forged.as_ref())),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::UnauthorizedKey)
        );

        // Signature over a different session id than the one
        // claimed is rejected (mismatched pair).
        let other_session =
            rfc4252_signed_data(&[3u8; 32], "admin", &base64_decode(&blob).unwrap());
        let replayed = keypair.sign(&other_session);
        let mut auth = monitor_auth(&blob, true);
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&fingerprint, Some(&session_id), Some(replayed.as_ref())),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::UnauthorizedKey)
        );

        // Missing signature evidence fails closed when required,
        // and wrong nonce / unauthorized fingerprint always fail.
        let mut auth = monitor_auth(&blob, true);
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&fingerprint, None, None),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::InvalidClaim)
        );
        let mut auth = monitor_auth(&blob, false);
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&fingerprint, None, None),
                7,
                "wrong-nonce",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::InvalidClaim)
        );
        let (_, _, other_fp) = test_keypair(7);
        assert_eq!(
            auth.decide_evidence(
                &authorized,
                &evidence(&other_fp, None, None),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            ),
            Err(RejectReason::UnauthorizedKey)
        );
        // Fingerprint-only evidence (today's russh shape) approves
        // only when signature evidence is not required, and the
        // monitor still re-checks authorized_keys itself.
        let (spec, _) = auth
            .decide_evidence(
                &authorized,
                &evidence(&fingerprint, None, None),
                7,
                "abcd",
                "192.0.2.10".parse().unwrap(),
                false,
                1_000,
                2_000,
            )
            .unwrap();
        assert_eq!(spec.fingerprint, fingerprint);
    }

    #[test]
    fn probe_and_restrictions_come_from_monitor_copy() {
        let (_, blob, fingerprint) = test_keypair(42);
        let restricted =
            parse_authorized_keys(&format!("from=\"10.0.0.0/8\" ssh-ed25519 {blob} test\n"))
                .unwrap();
        let auth = monitor_auth(&blob, false);
        assert!(auth.probe(
            &restricted,
            &fingerprint,
            Some("10.1.2.3".parse().unwrap()),
            1_000
        ));
        assert!(!auth.probe(
            &restricted,
            &fingerprint,
            Some("192.0.2.10".parse().unwrap()),
            1_000
        ));
        assert!(!auth.probe(&restricted, &fingerprint, None, 1_000));
    }

    #[test]
    fn base64_and_hex_helpers() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG9hZA==").unwrap(), b"helload");
        assert!(base64_decode("aGVsbG8").is_err());
        assert!(base64_decode("aGVs!G8=").is_err());
        assert_eq!(hex_decode("00ff10").unwrap(), vec![0, 255, 16]);
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
        assert!(ct_eq("abcd", "abcd"));
        assert!(!ct_eq("abcd", "abce"));
        assert!(!ct_eq("abcd", "abc"));
    }
}
