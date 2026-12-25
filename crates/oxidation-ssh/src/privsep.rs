//! Privilege-separation and session contract for Pure SSH (alpha).
//!
//! Current state, honestly: the daemon is still one process running as
//! the admin user (docs/pure-network-ssh.md). This module is the
//! contract the monitor/worker/session split must satisfy, expressed
//! as code with proof tests so the split can land behind it without
//! re-deciding the security properties:
//!
//! * **Monitor** (dedicated unprivileged user): owns the listening
//!   socket, host key, penalty table and audit log. It is the only
//!   role that can approve an authentication or spawn a session.
//! * **Pre-auth worker** (same unprivileged user, one process per
//!   connection): runs russh key exchange and authentication and
//!   sends the monitor a [`WorkerClaim`]. A claim is *evidence*, not
//!   approval: there is deliberately no `approved` field, and the
//!   wire parser rejects one. The monitor re-checks the claimed key
//!   fingerprint against its own authorized set, so a compromised
//!   worker cannot self-approve a key the operator never authorized.
//! * **Session** (admin user): spawned by the monitor/init only from
//!   a validated [`SessionSpec`]. No forwarding, agent or X11, ever;
//!   environment is an allowlist, never client-supplied wholesale.
//!
//! Decisions recorded 2026-12-24 (Chris) that this contract encodes:
//! the session shell target is brush as `/bin/sh` (oxsh is the
//! interim shell until brush is packaged); SELinux is permissive in
//! alpha and must be enforcing for beta ([`SelinuxMode::beta_gate`]);
//! the upstream Microsoft-signed shim is an accepted C exception for
//! Secure Boot and does not weaken anything here. Wi-Fi (Rust WPA2
//! supplicant), optional Intel firmware and youki (proof only) are
//! other tracks and do not change this contract.
//!
//! Known blocker, unchanged: russh's server config takes private
//! keys directly, so until a remote-signer hook exists upstream the
//! worker would still hold the host key. The contract therefore
//! treats "worker cannot read the host key from disk" as required
//! and "worker never holds host-key material" as the beta gate, not
//! an alpha claim. Zero `unsafe` in this module, as everywhere in
//! Oxidation code.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Hard cap on one monitor/worker wire line. Claims are tiny; anything
/// larger is a bug or an attack and is rejected, never truncated.
pub const MAX_CLAIM_BYTES: usize = 1024;
/// Cap on remembered connection ids (replay protection). When full
/// the monitor fails closed rather than forgetting a consumed id.
pub const MAX_TRACKED_CONNECTIONS: usize = 4096;
pub const MAX_CHANNELS_PER_SESSION: usize = 8;
pub const MAX_SESSION_SECS: u64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Monitor,
    Worker,
    Session,
}

impl Role {
    /// Only the monitor may approve authentication or spawn sessions.
    pub fn can_approve_auth(self) -> bool {
        matches!(self, Role::Monitor)
    }
    pub fn can_spawn_session(self) -> bool {
        matches!(self, Role::Monitor)
    }
    /// The worker must not be able to read the host private key from
    /// disk; host-key signing is a monitor RPC once russh grows a
    /// signer hook (see module docs for the interim state).
    pub fn can_read_host_key_file(self) -> bool {
        matches!(self, Role::Monitor)
    }
    /// No role gets forwarding/agent/X11 in Pure. Not a config knob.
    pub fn forwarding_allowed(self) -> bool {
        false
    }
}

/// SELinux posture per release phase (Chris, 2026-12-24): permissive
/// is acceptable in alpha while policy is written; beta requires
/// enforcing. A session spec that would run under a permissive
/// system in beta is a release blocker, not a runtime choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelinuxMode {
    AlphaPermissive,
    BetaEnforcing,
}

impl SelinuxMode {
    pub fn beta_gate(self) -> Result<(), &'static str> {
        match self {
            SelinuxMode::BetaEnforcing => Ok(()),
            SelinuxMode::AlphaPermissive => {
                Err("SELinux must be enforcing for Pure beta (permissive is alpha-only)")
            }
        }
    }
}

/// Session shell. Brush as `/bin/sh` is the decided target
/// (2026-12-24); oxsh is the interim shell shipped in the alpha
/// image. Arbitrary client- or config-supplied shell paths are not
/// accepted by [`SessionSpec::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionShell {
    BrushBinSh,
    OxshInterim,
}

impl SessionShell {
    pub fn path(self) -> &'static Path {
        match self {
            SessionShell::BrushBinSh => Path::new("/bin/sh"),
            SessionShell::OxshInterim => Path::new("/bin/oxsh"),
        }
    }
    pub fn is_target(self) -> bool {
        matches!(self, SessionShell::BrushBinSh)
    }
}

/// What a pre-auth worker may tell the monitor: which connection,
/// from where, which key fingerprint verified, and by when. Note
/// what is absent: no approval bit, no username to trust (single
/// admin), no command, no environment. The monitor derives all of
/// that itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerClaim {
    pub conn_id: u64,
    pub peer: IpAddr,
    /// `SHA256:...` fingerprint as produced by the ssh-key crate.
    pub fingerprint: String,
    /// Auth must complete by this unix time; stale claims are dead.
    pub deadline_unix: u64,
}

fn valid_fingerprint(text: &str) -> bool {
    // SHA256: + 43 chars of unpadded base64 (ssh-key crate format).
    let Some(body) = text.strip_prefix("SHA256:") else {
        return false;
    };
    body.len() == 43
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

impl WorkerClaim {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.conn_id == 0 {
            return Err("conn_id must be non-zero");
        }
        if !valid_fingerprint(&self.fingerprint) {
            return Err("fingerprint is not a SHA256 fingerprint");
        }
        if self.deadline_unix == 0 {
            return Err("deadline must be set");
        }
        Ok(())
    }

    /// Wire form: `v1 claim conn=<u64> peer=<ip> fp=<fp> deadline=<u64>`
    pub fn to_wire(&self) -> String {
        format!(
            "v1 claim conn={} peer={} fp={} deadline={}",
            self.conn_id, self.peer, self.fingerprint, self.deadline_unix
        )
    }

    /// Strict parser: exact version/verb, each field exactly once, no
    /// unknown fields (an `approved=1` from a compromised worker is
    /// a parse error, not a hint), bounded length, no controls.
    pub fn from_wire(line: &str) -> Result<Self, String> {
        if line.len() > MAX_CLAIM_BYTES {
            return Err("claim line too long".into());
        }
        if line.bytes().any(|b| b.is_ascii_control()) {
            return Err("claim line contains control bytes".into());
        }
        let mut fields = line.split(' ');
        if fields.next() != Some("v1") || fields.next() != Some("claim") {
            return Err("claim must start with 'v1 claim'".into());
        }
        let (mut conn, mut peer, mut fp, mut deadline) = (None, None, None, None);
        for field in fields {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!("malformed claim field {field:?}"));
            };
            let slot = match key {
                "conn" => &mut conn,
                "peer" => &mut peer,
                "fp" => &mut fp,
                "deadline" => &mut deadline,
                other => return Err(format!("unknown claim field {other:?}")),
            };
            if slot.is_some() {
                return Err(format!("duplicate claim field {key:?}"));
            }
            *slot = Some(value);
        }
        let claim = WorkerClaim {
            conn_id: conn
                .ok_or("missing conn")?
                .parse()
                .map_err(|_| "bad conn")?,
            peer: peer
                .ok_or("missing peer")?
                .parse()
                .map_err(|_| "bad peer")?,
            fingerprint: fp.ok_or("missing fp")?.to_string(),
            deadline_unix: deadline
                .ok_or("missing deadline")?
                .parse()
                .map_err(|_| "bad deadline")?,
        };
        claim.validate().map_err(str::to_string)?;
        Ok(claim)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Fingerprint not in the monitor's authorized set. This is the
    /// worker-cannot-self-approve gate.
    UnauthorizedKey,
    /// Source is inside a penalty ban; refused before any session.
    Banned,
    /// Claim arrived after its auth deadline.
    Expired,
    /// Connection id already consumed (replay) or table full.
    Replay,
    InvalidClaim,
}

/// Everything init/monitor needs to spawn the session process, and
/// nothing the client chose. Constructed only by [`Monitor::decide`]
/// in production; `validate` is the last gate before exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSpec {
    pub conn_id: u64,
    pub peer: IpAddr,
    pub fingerprint: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: SessionShell,
    pub max_channels: usize,
    pub max_session_secs: u64,
    pub selinux: SelinuxMode,
}

impl SessionSpec {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.uid == 0 {
            return Err("session must never run as root");
        }
        if !valid_fingerprint(&self.fingerprint) {
            return Err("session fingerprint invalid");
        }
        if !self.home.is_absolute()
            || self
                .home
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("session home must be absolute with no '..'");
        }
        if self.max_channels == 0 || self.max_channels > MAX_CHANNELS_PER_SESSION {
            return Err("channel cap out of range");
        }
        if self.max_session_secs == 0 || self.max_session_secs > MAX_SESSION_SECS {
            return Err("session lifetime cap out of range");
        }
        Ok(())
    }
}

/// Environment allowlist for sessions. Client `env` requests are
/// honoured only for these names, with bounded, control-free values;
/// loader variables (`LD_*`, `DYLD_*`) and anything else are dropped
/// silently, never passed through.
pub const ENV_ALLOWLIST: &[&str] = &["TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"];

pub fn session_env(
    home: &Path,
    user: &str,
    shell: SessionShell,
    client_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env = vec![
        ("HOME".into(), home.to_string_lossy().into_owned()),
        ("USER".into(), user.to_string()),
        ("LOGNAME".into(), user.to_string()),
        ("SHELL".into(), shell.path().to_string_lossy().into_owned()),
        (
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ),
    ];
    for name in ENV_ALLOWLIST {
        if let Some((_, value)) = client_env.iter().find(|(k, _)| k == name) {
            if value.len() <= 128 && !value.bytes().any(|b| b.is_ascii_control()) {
                env.push((name.to_string(), value.clone()));
            }
        }
    }
    if !env.iter().any(|(k, _)| k == "LANG") {
        env.push(("LANG".into(), "C.UTF-8".into()));
    }
    env
}

/// Monitor-side decision state. Owns the authorized fingerprint set
/// (reloaded from authorized_keys/CA by the monitor, never supplied
/// by the worker) and the consumed-connection set.
pub struct Monitor {
    authorized_fingerprints: HashSet<String>,
    consumed: HashSet<u64>,
    pub admin_uid: u32,
    pub admin_gid: u32,
    pub admin_home: PathBuf,
    pub shell: SessionShell,
    pub selinux: SelinuxMode,
}

impl Monitor {
    pub fn new(
        authorized_fingerprints: impl IntoIterator<Item = String>,
        admin_uid: u32,
        admin_gid: u32,
        admin_home: PathBuf,
    ) -> Self {
        Self {
            authorized_fingerprints: authorized_fingerprints.into_iter().collect(),
            consumed: HashSet::new(),
            admin_uid,
            admin_gid,
            admin_home,
            shell: SessionShell::OxshInterim,
            selinux: SelinuxMode::AlphaPermissive,
        }
    }

    /// Replace the authorized fingerprint set (monitor reloads
    /// authorized_keys per decision so key removal is immediate)
    /// without forgetting consumed connection ids.
    pub fn refresh_authorized(
        &mut self,
        authorized_fingerprints: impl IntoIterator<Item = String>,
    ) {
        self.authorized_fingerprints = authorized_fingerprints.into_iter().collect();
    }

    /// The one approval path. `banned` comes from the monitor's own
    /// penalty table. A claim is consumed whether approved or not,
    /// so a rejected claim cannot be retried into a different answer.
    pub fn decide(
        &mut self,
        claim: &WorkerClaim,
        banned: bool,
        now_unix: u64,
    ) -> Result<SessionSpec, RejectReason> {
        claim.validate().map_err(|_| RejectReason::InvalidClaim)?;
        if self.consumed.len() >= MAX_TRACKED_CONNECTIONS || !self.consumed.insert(claim.conn_id) {
            return Err(RejectReason::Replay);
        }
        if banned {
            return Err(RejectReason::Banned);
        }
        if now_unix > claim.deadline_unix {
            return Err(RejectReason::Expired);
        }
        if !self.authorized_fingerprints.contains(&claim.fingerprint) {
            return Err(RejectReason::UnauthorizedKey);
        }
        let spec = SessionSpec {
            conn_id: claim.conn_id,
            peer: claim.peer,
            fingerprint: claim.fingerprint.clone(),
            uid: self.admin_uid,
            gid: self.admin_gid,
            home: self.admin_home.clone(),
            shell: self.shell,
            max_channels: MAX_CHANNELS_PER_SESSION,
            max_session_secs: MAX_SESSION_SECS,
            selinux: self.selinux,
        };
        spec.validate().map_err(|_| RejectReason::InvalidClaim)?;
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 43-char unpadded base64 body, shape only (not a real key).
    const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const FP_OTHER: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn claim(conn_id: u64) -> WorkerClaim {
        WorkerClaim {
            conn_id,
            peer: "192.0.2.10".parse().unwrap(),
            fingerprint: FP.into(),
            deadline_unix: 2_000,
        }
    }

    fn monitor() -> Monitor {
        Monitor::new(
            [FP.to_string()],
            1000,
            1000,
            PathBuf::from("/var/home/admin"),
        )
    }

    #[test]
    fn only_monitor_approves_and_spawns() {
        assert!(Role::Monitor.can_approve_auth());
        assert!(!Role::Worker.can_approve_auth());
        assert!(!Role::Session.can_approve_auth());
        assert!(Role::Monitor.can_spawn_session());
        assert!(!Role::Worker.can_spawn_session());
        assert!(!Role::Worker.can_read_host_key_file());
        for role in [Role::Monitor, Role::Worker, Role::Session] {
            assert!(!role.forwarding_allowed());
        }
    }

    #[test]
    fn worker_cannot_self_approve_unauthorized_key() {
        let mut mon = monitor();
        let mut forged = claim(1);
        forged.fingerprint = FP_OTHER.into();
        assert_eq!(
            mon.decide(&forged, false, 1_000),
            Err(RejectReason::UnauthorizedKey)
        );
        // And the wire form has no approval field to smuggle in.
        let wire = format!("{} approved=1", claim(2).to_wire());
        assert!(WorkerClaim::from_wire(&wire).is_err());
    }

    #[test]
    fn approved_claim_yields_bounded_nonroot_session() {
        let mut mon = monitor();
        let spec = mon.decide(&claim(7), false, 1_000).unwrap();
        assert_eq!(spec.uid, 1000);
        assert_eq!(spec.shell, SessionShell::OxshInterim);
        assert!(spec.max_channels <= MAX_CHANNELS_PER_SESSION);
        spec.validate().unwrap();
        // Replay of the same connection is refused.
        assert_eq!(
            mon.decide(&claim(7), false, 1_000),
            Err(RejectReason::Replay)
        );
    }

    #[test]
    fn banned_and_expired_claims_are_refused_and_consumed() {
        let mut mon = monitor();
        assert_eq!(
            mon.decide(&claim(1), true, 1_000),
            Err(RejectReason::Banned)
        );
        assert_eq!(
            mon.decide(&claim(1), false, 1_000),
            Err(RejectReason::Replay)
        );
        assert_eq!(
            mon.decide(&claim(2), false, 2_001),
            Err(RejectReason::Expired)
        );
    }

    #[test]
    fn wire_roundtrip_and_strict_rejection() {
        let original = claim(42);
        assert_eq!(
            WorkerClaim::from_wire(&original.to_wire()).unwrap(),
            original
        );
        for junk in [
            "",
            "v2 claim conn=1 peer=192.0.2.1 fp=x deadline=9",
            "v1 claim conn=1 conn=2 peer=192.0.2.1 deadline=9",
            "v1 claim conn=0 peer=192.0.2.1 deadline=9",
            "v1 claim conn=1 peer=not-an-ip deadline=9",
            "v1 claim conn=1 peer=192.0.2.1 fp=SHA256:short deadline=9",
            "v1 claim conn=1 peer=192.0.2.1 deadline=0",
        ] {
            assert!(WorkerClaim::from_wire(junk).is_err(), "{junk:?}");
        }
        let long = format!("v1 claim {}", "x".repeat(MAX_CLAIM_BYTES));
        assert!(WorkerClaim::from_wire(&long).is_err());
    }

    #[test]
    fn session_env_is_allowlist_only() {
        let client = vec![
            ("TERM".into(), "xterm-256color".into()),
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("PATH".into(), "/tmp".into()),
            ("LANG".into(), "en_CA.UTF-8\ninjected".into()),
        ];
        let env = session_env(
            Path::new("/var/home/admin"),
            "admin",
            SessionShell::BrushBinSh,
            &client,
        );
        assert!(env.contains(&("TERM".into(), "xterm-256color".into())));
        assert!(!env.iter().any(|(k, _)| k == "LD_PRELOAD"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "PATH" && !v.starts_with("/tmp")));
        assert!(env.contains(&("SHELL".into(), "/bin/sh".into())));
        assert!(env.contains(&("LANG".into(), "C.UTF-8".into())));
    }

    #[test]
    fn decisions_brush_shell_and_selinux_beta_gate() {
        assert_eq!(SessionShell::BrushBinSh.path(), Path::new("/bin/sh"));
        assert!(SessionShell::BrushBinSh.is_target());
        assert!(SelinuxMode::AlphaPermissive.beta_gate().is_err());
        assert!(SelinuxMode::BetaEnforcing.beta_gate().is_ok());
    }

    #[test]
    fn root_or_escaping_session_spec_is_invalid() {
        let mut mon = monitor();
        mon.admin_uid = 0;
        assert_eq!(
            mon.decide(&claim(1), false, 1_000),
            Err(RejectReason::InvalidClaim)
        );
        let mut mon = monitor();
        mon.admin_home = PathBuf::from("/var/home/../etc");
        assert_eq!(
            mon.decide(&claim(1), false, 1_000),
            Err(RejectReason::InvalidClaim)
        );
    }
}
