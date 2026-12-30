//! Oxidation SSH daemon (russh), two profiles:
//!
//! * `beta`: opt-in side-by-side daemon on port 2222 for appliance
//!   Oxidation; OpenSSH on port 22 is the supported login path and
//!   the rollback (docs/ssh-russh-beta.md).
//! * `pure`: the default and only SSH server of Oxidation Pure on
//!   port 22. Pure is a fully Rust userspace — there is no OpenSSH —
//!   so this profile carries the production gates: per-source
//!   penalties, hash-chained audit log, native SFTP
//!   (docs/pure-network-ssh.md).
//!
//! Both profiles are single-admin, Ed25519 key/certificate-only, and
//! refuse password, keyboard-interactive, agent, X11 and every kind
//! of forwarding. `--listen` enforces connection caps and penalties
//! in-process; socket activation (`--systemd-accept`, appliance) or
//! Pure init's per-connection spawn is the production shape.
//!
//! Session model, honestly: the default daemon runs *as* the admin
//! user and spawns the shell directly, refusing root and any other
//! uid. The opt-in privsep staging mode (`serve --privsep`) splits
//! it into a root monitor (listener, host key file, authorized_keys,
//! penalties, audit; the only auth approver), a per-connection
//! pre-auth worker dropped to the `oxidation-ssh`/`nobody` account
//! running russh, and a per-auth session process spawned by the
//! monitor as the admin. See `privsep_main` and
//! docs/pure-network-ssh.md for the exact gates that remain
//! (russh host-key/signature hooks, seccomp/Landlock, PAM).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxidation_ssh::audit::{resume_from_bytes, verify_chain, AuditChain, AuditEvent};
use oxidation_ssh::authorized::{
    parse_authorized_keys, parse_trusted_ca_keys, AuthorizedKeys, Cidr, Restrictions,
};
use oxidation_ssh::beta_config::{BetaConfig, Profile, BETA_PORT, DEFAULT_CONFIG_PATH};
use oxidation_ssh::caps::{
    ConnectionCaps, CHANNEL_WINDOW_BYTES, INPUT_QUEUE_CHUNKS, MAX_CHANNELS_PER_CONNECTION,
    MAX_PACKET_BYTES,
};
use oxidation_ssh::penalty::{Penalties, PenaltyConfig, PenaltyOutcome};
use oxidation_ssh::sftp::SftpServer;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use russh::keys::ssh_key::Fingerprint;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config, Handle, Msg, PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, MethodSet, Preferred};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

mod privsep_main;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 256 * 1024;
/// Port reported in SSH_CLIENT/SSH_CONNECTION, by profile.
fn profile_port(config: &BetaConfig) -> u16 {
    match config.profile {
        Profile::Pure => oxidation_ssh::PURE_PORT,
        Profile::Beta => BETA_PORT,
    }
}
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn log(event: &str, detail: &str) {
    // Journald timestamps stderr; keep one greppable line per event.
    // Never log key material, passwords (none exist) or command text.
    // Control characters are escaped so a client-controlled value can
    // never forge a second log line (log injection).
    let detail = detail
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect::<String>();
    eprintln!("oxidation-ssh-beta event={event} {detail}");
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub(crate) struct Account {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
    shell: PathBuf,
}

fn effective_uid() -> Result<u32, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // real, effective, saved, fs — effective is the second field.
            let mut fields = rest.split_whitespace();
            let _real = fields.next();
            if let Some(effective) = fields.next().and_then(|value| value.parse::<u32>().ok()) {
                return Ok(effective);
            }
        }
    }
    Err("cannot determine effective uid".into())
}

fn lookup_account(name: &str) -> Result<Account, String> {
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map_err(|error| format!("cannot read /etc/passwd: {error}"))?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() == 7 && fields[0] == name {
            let uid: u32 = fields[2]
                .parse()
                .map_err(|_| "bad uid in /etc/passwd".to_string())?;
            let gid: u32 = fields[3]
                .parse()
                .map_err(|_| "bad gid in /etc/passwd".to_string())?;
            return Ok(Account {
                name: name.to_string(),
                uid,
                gid,
                home: PathBuf::from(fields[5]),
                shell: PathBuf::from(fields[6]),
            });
        }
    }
    Err(format!("account {name:?} not found in /etc/passwd"))
}

fn check_file(path: &Path, owner_uid: u32, max_mode: u32, what: &str) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| format!("{what}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{what} must be a regular file, not a symlink"));
    }
    if metadata.uid() != owner_uid {
        return Err(format!("{what} is not owned by the expected account"));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & !max_mode != 0 {
        return Err(format!(
            "{what} has mode {mode:04o}, stricter than {max_mode:04o} required"
        ));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{what} is too large"));
    }
    std::fs::read(path).map_err(|error| format!("{what}: {error}"))
}

/// Like [`check_file`] but any of `owner_uids` may own the file.
/// Privsep monitor mode accepts root- or admin-owned config/host
/// key/audit files (Pure firstboot currently writes them
/// admin-owned; root ownership is the migration target) while
/// still guaranteeing the worker uid cannot read them: mode is
/// capped at 0600 and the worker is never an accepted owner.
fn check_file_owned_by(
    path: &Path,
    owner_uids: &[u32],
    max_mode: u32,
    what: &str,
) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| format!("{what}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{what} must be a regular file, not a symlink"));
    }
    if !owner_uids.contains(&metadata.uid()) {
        return Err(format!(
            "{what} is owned by uid {}, expected one of {owner_uids:?}",
            metadata.uid()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & !max_mode != 0 {
        return Err(format!(
            "{what} has mode {mode:04o}, stricter than {max_mode:04o} required"
        ));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{what} is too large"));
    }
    std::fs::read(path).map_err(|error| format!("{what}: {error}"))
}

fn check_dir(path: &Path, owner_uid: u32, what: &str) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| format!("{what}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{what} must be a directory, not a symlink"));
    }
    if metadata.uid() != owner_uid {
        return Err(format!("{what} is not owned by the expected account"));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "{what} is group/world writable (mode {mode:04o}); StrictModes refuses it"
        ));
    }
    Ok(())
}

pub(crate) struct State {
    config: BetaConfig,
    account: Account,
    host_key: PrivateKey,
    host_fingerprint: String,
    authorized_keys_path: PathBuf,
    penalties: Arc<Penalties>,
    audit: Arc<AuditChain>,
    audit_file: Option<Mutex<std::fs::File>>,
    /// Privsep monitor only: the pre-auth worker account.
    worker_account: Option<Account>,
    /// Privsep monitor only: host key bytes handed to each worker
    /// over IPC (the worker cannot read the 0600 file itself).
    host_key_bytes: Vec<u8>,
    /// Privsep worker only: IPC channel to the monitor. When set,
    /// auth approval, penalties, audit and session spawn are the
    /// monitor's job; this process only runs russh pre-auth.
    privsep: Option<Arc<privsep_main::WorkerIpc>>,
    /// Config path, so the monitor can exec worker/session copies
    /// of itself.
    config_path: PathBuf,
}

impl State {
    /// Append one hash-chained audit record (file if configured,
    /// always mirrored to stderr/journal via `log`). Audit write
    /// failure is loud but does not kill live sessions; a daemon
    /// that cannot open its audit log at startup refuses to start
    /// (see load_state), so this only fires on disk-full class
    /// errors mid-run.
    fn audit(&self, event: &str, peer: &str, user: &str, method: &str, detail: &str) {
        let mut record = AuditEvent::new(now_unix(), leak_event_name(event));
        record.peer = peer.to_string();
        record.user = user.to_string();
        record.method = method.to_string();
        record.detail = detail.to_string();
        let line = self.audit.record(&record);
        if let Some(file) = &self.audit_file {
            if let Ok(mut file) = file.lock() {
                // One write for record + newline: the torn-tail
                // recovery at startup assumes a record is either
                // newline-terminated whole or an unterminated
                // prefix, never interleaved pieces.
                if file
                    .write_all(format!("{line}\n").as_bytes())
                    .and_then(|_| file.flush())
                    .is_err()
                {
                    log("audit_write_failed", &format!("event={event}"));
                }
            }
        }
        log(
            event,
            &format!("peer={peer} user={user:?} method={method} {detail}"),
        );
    }
}

/// Audit event names are a fixed table (audit::KNOWN_EVENTS);
/// map the caller's literal to the table entry.
fn leak_event_name(event: &str) -> &'static str {
    oxidation_ssh::audit::KNOWN_EVENTS
        .iter()
        .copied()
        .find(|known| *known == event)
        .unwrap_or("session_reject")
}

/// Open (and verify) the hash-chained audit log. Shared by the
/// single-process daemon and the privsep monitor; the worker never
/// opens it.
fn open_audit(
    config: &BetaConfig,
) -> Result<(Arc<AuditChain>, Option<Mutex<std::fs::File>>), String> {
    // Audit chain: resume from a verified existing log, refuse to
    // start on a broken one (fail closed -- a tampered audit log is
    // exactly when the daemon must not quietly fork the chain). The
    // one exception is a torn final record: appends are not fsynced
    // (see audit::resume_from_bytes), so a power cut can persist a
    // prefix of the last record, and refusing over that bricks SSH
    // across every reboot. A torn tail is truncated loudly; a
    // broken complete record still refuses.
    let result = match &config.audit_log {
        Some(path) => {
            let mut chain = AuditChain::new();
            match std::fs::read(path) {
                Ok(existing) if !existing.is_empty() => {
                    let resume = resume_from_bytes(&existing).map_err(|line| {
                        format!("audit log {path:?} chain broken at line {line}; refusing to start")
                    })?;
                    if resume.torn_tail_bytes > 0 {
                        let file = std::fs::OpenOptions::new().write(true).open(path).map_err(
                            |error| format!("cannot truncate torn audit tail {path:?}: {error}"),
                        )?;
                        file.set_len(resume.valid_len as u64).map_err(|error| {
                            format!("cannot truncate torn audit tail {path:?}: {error}")
                        })?;
                        let _ = file.sync_all();
                        log(
                            "audit_torn_tail_truncated",
                            &format!(
                                "path={path:?} dropped_bytes={} records={}",
                                resume.torn_tail_bytes, resume.count
                            ),
                        );
                    }
                    if let Some(hash) = &resume.tail_hash {
                        chain = AuditChain::resume(resume.count, hash)
                            .ok_or("audit log tail hash is malformed")?;
                    }
                }
                Ok(_) => {}
                // A missing log is a fresh start; any other read
                // failure refuses rather than silently forking the
                // chain at seq 1 over an unreadable existing log.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!("cannot read audit log {path:?}: {error}"));
                }
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|error| format!("cannot open audit log {path:?}: {error}"))?;
            (Arc::new(chain), Some(Mutex::new(file)))
        }
        None => (Arc::new(AuditChain::new()), None),
    };
    Ok(result)
}

fn load_state(config_path: &Path) -> Result<State, String> {
    let euid = effective_uid()?;
    if euid == 0 {
        return Err(
            "refusing to run as root: the beta daemon runs as the admin user only \
             (systemd User= drop-in from the opt-in script)"
                .into(),
        );
    }
    let config_bytes = check_file(config_path, euid, 0o600, "config")?;
    if config_bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err("config file too large".into());
    }
    let config_text = String::from_utf8(config_bytes).map_err(|_| "config is not UTF-8")?;
    let config = BetaConfig::parse(&config_text)?;
    let account = lookup_account(&config.admin_user)?;
    if account.uid != euid {
        return Err("daemon account does not match admin_user: refusing to start".into());
    }
    if account.uid < 1000 {
        return Err("admin_user is a system account".into());
    }
    check_dir(&account.home, account.uid, "home directory")?;
    // Shell must be a real login shell listed in /etc/shells.
    let shells = std::fs::read_to_string("/etc/shells").unwrap_or_default();
    let shell_text = account.shell.to_string_lossy().to_string();
    if !account.shell.is_absolute()
        || !shells.lines().any(|line| line.trim() == shell_text)
        || !account.shell.exists()
    {
        return Err("admin shell is not listed in /etc/shells".into());
    }
    let host_key_bytes = check_file(&config.host_key, euid, 0o600, "host key")?;
    let host_key =
        PrivateKey::from_openssh(&host_key_bytes).map_err(|error| format!("host key: {error}"))?;
    if host_key.is_encrypted() {
        return Err("host key is passphrase-encrypted; the beta needs an unencrypted Ed25519 host key (mode 0600)".into());
    }
    if host_key.algorithm() != Algorithm::Ed25519 {
        return Err(format!(
            "host key algorithm {} is not ssh-ed25519",
            host_key.algorithm()
        ));
    }
    let host_fingerprint = host_key.fingerprint(HashAlg::Sha256).to_string();
    let authorized_keys_path = config
        .authorized_keys
        .clone()
        .unwrap_or_else(|| account.home.join(".ssh/authorized_keys"));
    let penalties = Arc::new(Penalties::new(PenaltyConfig {
        threshold: config.penalty_threshold,
        subnet_threshold: config.penalty_subnet_threshold,
        base_ban_secs: config.penalty_base_ban_secs,
        max_ban_secs: config.penalty_max_ban_secs,
        ..PenaltyConfig::default()
    }));
    let (audit, audit_file) = open_audit(&config)?;
    Ok(State {
        config,
        account,
        host_key,
        host_fingerprint,
        authorized_keys_path,
        penalties,
        audit,
        audit_file,
        worker_account: None,
        host_key_bytes: Vec::new(),
        privsep: None,
        config_path: config_path.to_path_buf(),
    })
}

impl State {
    /// Reloaded on every auth attempt so key removal takes effect
    /// immediately and a broken file fails closed, never open.
    fn load_authorized_keys(&self) -> Result<AuthorizedKeys, String> {
        if self.config.authorized_keys.is_none() {
            check_dir(
                &self.account.home.join(".ssh"),
                self.account.uid,
                ".ssh directory",
            )?;
        }
        let bytes = if self.worker_account.is_some() {
            check_file_owned_by(
                &self.authorized_keys_path,
                &[0, self.account.uid],
                0o600,
                "authorized_keys",
            )?
        } else {
            check_file(
                &self.authorized_keys_path,
                self.account.uid,
                0o600,
                "authorized_keys",
            )?
        };
        let text = String::from_utf8(bytes).map_err(|_| "authorized_keys is not UTF-8")?;
        parse_authorized_keys(&text)
    }

    fn load_ca_fingerprints(&self) -> Result<Vec<Fingerprint>, String> {
        let Some(path) = &self.config.trusted_user_ca_keys else {
            return Ok(Vec::new());
        };
        // CA file may be root-owned (operator-provisioned) or admin-owned,
        // but never group/world writable.
        let metadata =
            std::fs::symlink_metadata(path).map_err(|error| format!("trusted CA keys: {error}"))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("trusted CA keys must be a regular file, not a symlink".into());
        }
        if metadata.uid() != 0 && metadata.uid() != self.account.uid {
            return Err("trusted CA keys must be owned by root or the admin user".into());
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err("trusted CA keys are group/world writable".into());
        }
        let bytes = std::fs::read(path).map_err(|error| format!("trusted CA keys: {error}"))?;
        if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
            return Err("trusted CA keys file too large".into());
        }
        let text = String::from_utf8(bytes).map_err(|_| "trusted CA keys are not UTF-8")?;
        let blobs = parse_trusted_ca_keys(&text)?;
        blobs.iter().map(|blob| fingerprint_of_blob(blob)).collect()
    }
}

fn fingerprint_of_blob(key_b64: &str) -> Result<Fingerprint, String> {
    let public = PublicKey::from_openssh(&format!("ssh-ed25519 {key_b64}"))
        .map_err(|error| format!("invalid ssh-ed25519 key blob: {error}"))?;
    Ok(public.fingerprint(HashAlg::Sha256))
}

fn russh_config(state: &State) -> Config {
    let mut config = Config::default();
    config.server_id =
        russh::SshId::Standard(std::borrow::Cow::Borrowed(match state.config.profile {
            Profile::Pure => "SSH-2.0-Oxidation_Pure",
            Profile::Beta => "SSH-2.0-Oxidation_russh_beta",
        }));
    // Publickey is the only method ever offered. Password and
    // keyboard-interactive are not in the method set at all.
    config.methods = MethodSet::from(&[MethodKind::PublicKey][..]);
    config.auth_rejection_time = Duration::from_secs(1);
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.keys = vec![state.host_key.clone()];
    config.limits = russh::Limits::new(
        256 * 1024 * 1024,
        256 * 1024 * 1024,
        Duration::from_secs(3600),
    );
    config.window_size = CHANNEL_WINDOW_BYTES;
    config.maximum_packet_size = MAX_PACKET_BYTES;
    config.channel_buffer_size = 16;
    config.max_channels = MAX_CHANNELS_PER_CONNECTION;
    config.event_buffer_size = 16;
    // Backstop only. russh counts every rejection (including the
    // initial "none" probe and unsigned key probes) toward this, but
    // OpenSSH MaxAuthTries semantics count signed failures — a client
    // whose agent holds many keys must not be disconnected before it
    // can offer the right one. The handler enforces the real caps:
    // max_auth_attempts signed failures, 32 unsigned probes, both
    // inside the auth timeout.
    config.max_auth_attempts = 64;
    config.inactivity_timeout = Some(Duration::from_secs(state.config.idle_timeout_secs));
    config.keepalive_interval = Some(Duration::from_secs(60));
    config.keepalive_max = 3;
    config.nodelay = true;
    config.preferred = Preferred {
        kex: std::borrow::Cow::Owned(vec![
            russh::kex::MLKEM768X25519_SHA256,
            russh::kex::CURVE25519,
        ]),
        key: std::borrow::Cow::Owned(vec![Algorithm::Ed25519]),
        host_key_certificates: std::borrow::Cow::Owned(Vec::new()),
        cipher: std::borrow::Cow::Owned(vec![
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_256_GCM,
        ]),
        // AEAD ciphers only; MAC list is for negotiation completeness.
        mac: std::borrow::Cow::Owned(vec![russh::mac::HMAC_SHA256_ETM]),
        compression: std::borrow::Cow::Owned(vec![russh::compression::NONE]),
    };
    config
}

#[derive(Debug, Clone)]
pub(crate) struct AuthInfo {
    restrictions: Restrictions,
    identity: String,
    method: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct PtyRequest {
    term: String,
    cols: u32,
    rows: u32,
}

type KillHandle = Box<dyn portable_pty::ChildKiller + Send + Sync>;
type MasterPtyHandle = Arc<Mutex<Box<dyn MasterPty + Send>>>;

pub(crate) struct ChannelState {
    id: ChannelId,
    kill: KillHandle,
    master_pty: Option<MasterPtyHandle>,
    process_started: bool,
    /// Privsep only: framed writer to the session-helper socket
    /// (resize/signal frames; stdin data flows through the
    /// channel reader task, see `Handler::spawn_input_reader`).
    session_writer: Option<Arc<Mutex<std::os::unix::net::UnixStream>>>,
}

pub(crate) struct Handler {
    pub(crate) state: Arc<State>,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) auth: Option<AuthInfo>,
    pub(crate) authed: Arc<AtomicBool>,
    pub(crate) auth_attempts: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) signed_failures_shared: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) channel: Option<ChannelState>,
    /// The russh `Channel` for the accepted session channel, held
    /// until a session actually starts. russh 0.67 refills the
    /// receive window as the application reads this handle, and
    /// refills on packet arrival only once it is dropped. Every
    /// session kind (shell, exec, SFTP; privsep or not) keeps and
    /// reads it, so a slow consumer closes the window and the
    /// client is throttled instead of being disconnected for
    /// outrunning a fixed input budget. It is taken only after
    /// the spawn it feeds has succeeded, so a failed shell/exec/
    /// subsystem request leaves it in place for a retry on the
    /// same channel.
    pub(crate) channel_handle: Option<Channel<Msg>>,
    pub(crate) pty: Option<PtyRequest>,
    pub(crate) env: HashMap<String, String>,
    pub(crate) signed_failures: usize,
    pub(crate) probe_failures: usize,
}

impl Handler {
    fn peer_text(&self) -> String {
        self.peer
            .map(|peer| peer.to_string())
            .unwrap_or_else(|| "unknown".into())
    }

    fn peer_ip(&self) -> Option<IpAddr> {
        self.peer.map(|peer| peer.ip())
    }

    fn reject(&self, user: &str, method: &str, reason: &str) -> Auth {
        log(
            "auth_reject",
            &format!(
                "peer={} user={user:?} method={method} reason={reason}",
                self.peer_text()
            ),
        );
        Auth::reject()
    }

    /// Signed/method failure: counts toward max_auth_attempts.
    fn reject_signed(
        &mut self,
        user: &str,
        method: &str,
        reason: &str,
    ) -> Result<Auth, russh::Error> {
        self.reject_signed_inner(user, method, reason, true)
    }

    /// Signed failure the privsep monitor has already recorded
    /// against the penalty table (a rejected evidence decision):
    /// the worker must not report it over IPC a second time, or
    /// one failure would count twice toward the ban threshold,
    /// unlike the same failure in the single-process daemon.
    fn reject_signed_recorded_by_monitor(
        &mut self,
        user: &str,
        method: &str,
        reason: &str,
    ) -> Result<Auth, russh::Error> {
        self.reject_signed_inner(user, method, reason, false)
    }

    fn reject_signed_inner(
        &mut self,
        user: &str,
        method: &str,
        reason: &str,
        report_to_monitor: bool,
    ) -> Result<Auth, russh::Error> {
        self.signed_failures += 1;
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        self.signed_failures_shared.fetch_add(1, Ordering::SeqCst);
        if let Some(ipc) = &self.state.privsep {
            // Penalties and audit are the monitor's in privsep mode.
            if report_to_monitor {
                ipc.auth_failure(true);
            }
            let auth = self.reject(user, method, reason);
            if self.signed_failures >= self.state.config.max_auth_attempts {
                return Err(russh::Error::Disconnect);
            }
            return Ok(auth);
        }
        let auth = self.reject(user, method, reason);
        self.state.audit(
            "auth_reject",
            &self.peer_text(),
            user,
            method,
            &format!("reason={reason}"),
        );
        if let Some(ip) = self.peer_ip() {
            match self.state.penalties.record_failure(ip, now_unix()) {
                PenaltyOutcome::IpBanned { secs } | PenaltyOutcome::SubnetBanned { secs } => {
                    self.state.audit(
                        "penalty_ban",
                        &self.peer_text(),
                        user,
                        method,
                        &format!("ban_secs={secs}"),
                    );
                }
                _ => {}
            }
        }
        if self.signed_failures >= self.state.config.max_auth_attempts {
            log(
                "auth_disconnect",
                &format!(
                    "peer={} signed_failures={}",
                    self.peer_text(),
                    self.signed_failures
                ),
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(auth)
    }

    /// Unsigned key probe failure: generous cap, does not burn the
    /// signed-attempt budget (agent key enumeration stays usable).
    fn reject_probe(&mut self, user: &str, reason: &str) -> Result<Auth, russh::Error> {
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        self.probe_failures += 1;
        if let Some(ipc) = &self.state.privsep {
            ipc.auth_failure(false);
        }
        let auth = self.reject(user, "publickey-offered", reason);
        if self.probe_failures > 32 {
            log(
                "auth_disconnect",
                &format!(
                    "peer={} probe_failures={}",
                    self.peer_text(),
                    self.probe_failures
                ),
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(auth)
    }

    fn accept(&mut self, info: AuthInfo) -> Auth {
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if self.state.privsep.is_some() {
            log(
                "auth_accept",
                &format!(
                    "peer={} method={} identity={} via=monitor",
                    self.peer_text(),
                    info.method,
                    info.identity
                ),
            );
            self.auth = Some(info);
            return Auth::Accept;
        }
        if let Some(ip) = self.peer_ip() {
            self.state.penalties.record_success(ip, now_unix());
        }
        self.state.audit(
            "auth_accept",
            &self.peer_text(),
            &self.state.account.name.clone(),
            info.method,
            &format!("identity={}", info.identity),
        );
        self.auth = Some(info);
        Auth::Accept
    }

    fn check_key(&self, user: &str, fingerprint: &str) -> Result<AuthInfo, String> {
        if user != self.state.account.name {
            return Err("unknown-user".into());
        }
        if let Some(ipc) = &self.state.privsep {
            // Probe stage only: the monitor answers from its own
            // authorized_keys. Signed auth goes through evidence
            // (see auth_publickey), never through this path.
            return if ipc.probe(fingerprint) {
                Ok(AuthInfo {
                    restrictions: Restrictions::default(),
                    identity: fingerprint.to_string(),
                    method: "publickey",
                })
            } else {
                Err("key-not-authorized".into())
            };
        }
        let authorized = self
            .state
            .load_authorized_keys()
            .map_err(|error| format!("authorized-keys-unusable:{error}"))?;
        for entry in &authorized.keys {
            let entry_fingerprint = fingerprint_of_blob(&entry.key_b64)
                .map_err(|error| format!("authorized-keys-unusable:{error}"))?
                .to_string();
            if entry_fingerprint == fingerprint {
                if !entry.restrictions.permits(self.peer_ip(), now_unix()) {
                    return Err("key-restriction".into());
                }
                return Ok(AuthInfo {
                    restrictions: entry.restrictions.clone(),
                    identity: fingerprint.to_string(),
                    method: "publickey",
                });
            }
        }
        Err("key-not-authorized".into())
    }

    fn check_certificate(&self, user: &str, cert: &Certificate) -> Result<AuthInfo, String> {
        if user != self.state.account.name {
            return Err("unknown-user".into());
        }
        let ca_fingerprints = self
            .state
            .load_ca_fingerprints()
            .map_err(|error| format!("ca-unusable:{error}"))?;
        if ca_fingerprints.is_empty() {
            return Err("certificates-not-enabled".into());
        }
        // russh already verified: user cert, validity window, CA
        // signature over the embedded CA key, client key ownership.
        // We verify the CA is trusted, the principal is the admin, and
        // every critical option is one we enforce.
        cert.validate(ca_fingerprints.iter())
            .map_err(|_| "untrusted-ca".to_string())?;
        if !cert
            .valid_principals()
            .iter()
            .any(|principal| principal == &self.state.account.name)
        {
            return Err("principal-mismatch".into());
        }
        let mut restrictions = Restrictions {
            allow_pty: false,
            ..Restrictions::default()
        };
        for (name, value) in &cert.critical_options().0 {
            match name.as_str() {
                "force-command" => {
                    if value.is_empty() || value.len() > 4096 || value.contains(['\0', '\n']) {
                        return Err("bad-force-command".into());
                    }
                    restrictions.forced_command = Some(value.clone());
                }
                "source-address" => {
                    for pattern in value.split(',') {
                        restrictions
                            .source_cidrs
                            .push(Cidr::parse(pattern).map_err(|_| "bad-source-address")?);
                    }
                }
                _ => return Err("unknown-critical-option".into()),
            }
        }
        for name in cert.extensions().0.keys() {
            match name.as_str() {
                "permit-pty" => restrictions.allow_pty = true,
                // Known OpenSSH extensions we simply never grant:
                // forwarding/agent/X11/user-rc stay off regardless.
                "permit-port-forwarding"
                | "permit-agent-forwarding"
                | "permit-X11-forwarding"
                | "permit-user-rc" => {}
                _ => return Err("unknown-extension".into()),
            }
        }
        if !restrictions.permits(self.peer_ip(), now_unix()) {
            return Err("cert-restriction".into());
        }
        Ok(AuthInfo {
            restrictions,
            identity: format!(
                "cert:serial={},ca={}",
                cert.serial(),
                PublicKey::new(cert.signature_key().clone(), "").fingerprint(HashAlg::Sha256)
            ),
            method: "certificate",
        })
    }
}

pub(crate) enum ProcessKind {
    Shell,
    Exec(String),
}

impl Handler {
    fn session_env(&self, original_command: Option<&str>) -> Vec<(String, String)> {
        let account = &self.state.account;
        let mut env = vec![
            ("HOME".into(), account.home.to_string_lossy().to_string()),
            ("USER".into(), account.name.clone()),
            ("LOGNAME".into(), account.name.clone()),
            ("SHELL".into(), account.shell.to_string_lossy().to_string()),
            ("PATH".into(), SAFE_PATH.into()),
            (
                "LANG".into(),
                self.env
                    .get("LANG")
                    .cloned()
                    .unwrap_or_else(|| "C.UTF-8".into()),
            ),
        ];
        for key in ["LC_ALL", "LC_CTYPE"] {
            if let Some(value) = self.env.get(key) {
                env.push((key.into(), value.clone()));
            }
        }
        if let Some(pty) = &self.pty {
            env.push(("TERM".into(), pty.term.clone()));
        }
        if let Some(peer) = self.peer {
            let port = profile_port(&self.state.config);
            env.push((
                "SSH_CLIENT".into(),
                format!("{} {} {}", peer.ip(), peer.port(), port),
            ));
            env.push((
                "SSH_CONNECTION".into(),
                format!("{} {} 0.0.0.0 {}", peer.ip(), peer.port(), port),
            ));
        }
        if let Some(command) = original_command {
            env.push(("SSH_ORIGINAL_COMMAND".into(), command.to_string()));
        }
        env
    }

    /// Spawn the single child process for this connection and wire its
    /// stdio to the channel with bounded queues in both directions.
    fn spawn_process(
        &mut self,
        channel_id: ChannelId,
        kind: ProcessKind,
        handle: Handle,
    ) -> Result<(), String> {
        let auth = self.auth.clone().ok_or("not authenticated")?;
        if self
            .channel
            .as_ref()
            .is_some_and(|channel| channel.process_started)
        {
            return Err("process already started on this connection".into());
        }
        // The Channel handle is deliberately not taken here:
        // every failure below (invalid command, PTY refused,
        // spawn error, privsep helper error) must leave it in
        // place so the client can retry shell/exec/SFTP on this
        // channel. The reader task takes it only once the child
        // (or helper bridge) exists. Its absence here is an
        // internal invariant break, so fail before spawning.
        if self.channel_handle.is_none() {
            return Err("channel handle missing".into());
        }
        if self.state.privsep.is_some() {
            return privsep_main::spawn_privsep_session(self, channel_id, kind, handle);
        }
        let (program, args, original_command): (PathBuf, Vec<String>, Option<String>) =
            if let Some(forced) = &auth.restrictions.forced_command {
                let original = match &kind {
                    ProcessKind::Exec(command) => Some(command.clone()),
                    _ => None,
                };
                (
                    self.state.account.shell.clone(),
                    vec!["-c".into(), forced.clone()],
                    original,
                )
            } else {
                match kind {
                    ProcessKind::Shell => {
                        (self.state.account.shell.clone(), vec!["-l".into()], None)
                    }
                    ProcessKind::Exec(command) => {
                        if command.is_empty() || command.len() > 32 * 1024 || command.contains('\0')
                        {
                            return Err("invalid exec command".into());
                        }
                        (
                            self.state.account.shell.clone(),
                            vec!["-c".into(), command],
                            None,
                        )
                    }
                }
            };
        let env = self.session_env(original_command.as_deref());
        // Bounded stdin handoff: when it fills, the channel
        // reader stops reading and the SSH receive window
        // throttles the client (see `spawn_input_reader`).
        let (input_tx, input_rx) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE_CHUNKS);

        let (kill, master_pty): (KillHandle, Option<MasterPtyHandle>) = if let Some(pty) = &self.pty
        {
            if !self.state.config.allow_pty || !auth.restrictions.allow_pty {
                return Err("pty not permitted for this key".into());
            }
            let pair = native_pty_system()
                .openpty(PtySize {
                    rows: pty.rows.clamp(1, 500) as u16,
                    cols: pty.cols.clamp(1, 1000) as u16,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|error| format!("openpty: {error}"))?;
            let mut builder = CommandBuilder::new(&program);
            builder.args(&args);
            builder.env_clear();
            for (key, value) in &env {
                builder.env(key, value);
            }
            if let Some(tty_name) = pair.master.tty_name() {
                builder.env("SSH_TTY", tty_name.to_string_lossy().to_string());
            }
            builder.cwd(&self.state.account.home);
            let mut child = pair
                .slave
                .spawn_command(builder)
                .map_err(|error| format!("spawn: {error}"))?;
            drop(pair.slave);
            let kill = child.clone_killer();
            let mut reader = pair
                .master
                .try_clone_reader()
                .map_err(|error| format!("pty reader: {error}"))?;
            let mut writer = pair
                .master
                .take_writer()
                .map_err(|error| format!("pty writer: {error}"))?;
            let master = Arc::new(Mutex::new(pair.master));
            // Output: blocking PTY reads on a thread, bounded handoff.
            let (output_tx, mut output_rx) = mpsc::channel::<Vec<u8>>(16);
            std::thread::spawn(move || {
                let mut buffer = [0u8; 8192];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if output_tx.blocking_send(buffer[..read].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let output_handle = handle.clone();
            let output_task = tokio::spawn(async move {
                while let Some(chunk) = output_rx.recv().await {
                    if output_handle.data(channel_id, chunk).await.is_err() {
                        break;
                    }
                }
            });
            // Input: bounded queue drained by a blocking writer thread.
            std::thread::spawn(move || {
                let mut input_rx = input_rx;
                while let Some(chunk) = input_rx.blocking_recv() {
                    if writer.write_all(&chunk).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            });
            // Waiter: exit status, EOF, close — in that order, after
            // the output forwarder has drained the PTY.
            let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<u32>();
            std::thread::spawn(move || {
                let status = child.wait().map(|status| status.exit_code()).unwrap_or(1);
                let _ = exit_tx.send(status);
            });
            tokio::spawn(async move {
                let status = exit_rx.await.unwrap_or(1);
                let _ = output_task.await;
                let _ = handle.exit_status_request(channel_id, status).await;
                let _ = handle.eof(channel_id).await;
                let _ = handle.close(channel_id).await;
            });
            (kill, Some(master))
        } else {
            self.spawn_piped(channel_id, program, args, env, handle, input_rx)?;
            return self.spawn_input_reader(input_tx);
        };

        self.channel = Some(ChannelState {
            id: channel_id,
            kill,
            master_pty,
            process_started: true,
            session_writer: None,
        });
        self.spawn_input_reader(input_tx)
    }

    fn spawn_piped(
        &mut self,
        channel_id: ChannelId,
        program: PathBuf,
        args: Vec<String>,
        env: Vec<(String, String)>,
        handle: Handle,
        mut input_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), String> {
        let mut command = tokio::process::Command::new(&program);
        command
            .args(&args)
            .env_clear()
            .envs(env)
            .current_dir(&self.state.account.home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|error| format!("spawn {}: {error}", program.display()))?;
        let mut child_stdin = child.stdin.take().ok_or("child stdin unavailable")?;
        let mut child_stdout = child.stdout.take().ok_or("child stdout unavailable")?;
        let mut child_stderr = child.stderr.take().ok_or("child stderr unavailable")?;

        tokio::spawn(async move {
            while let Some(chunk) = input_rx.recv().await {
                if child_stdin.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = child_stdin.flush().await;
            }
            let _ = child_stdin.shutdown().await;
        });
        let stdout_handle = handle.clone();
        let stdout_task = tokio::spawn(async move {
            let mut buffer = [0u8; 8192];
            loop {
                match child_stdout.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if stdout_handle
                            .data(channel_id, buffer[..read].to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        let stderr_handle = handle.clone();
        let stderr_task = tokio::spawn(async move {
            let mut buffer = [0u8; 8192];
            loop {
                match child_stderr.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if stderr_handle
                            .extended_data(channel_id, 1, buffer[..read].to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        // Kill handle for channel_close/signal: a oneshot into the waiter.
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let status = tokio::select! {
                waited = child.wait() => waited.map(|s| s.code().unwrap_or(1) as u32).unwrap_or(1),
                _ = kill_rx => {
                    let _ = child.kill().await;
                    child.wait().await.map(|s| s.code().unwrap_or(1) as u32).unwrap_or(1)
                }
            };
            let _ = stdout_task.await;
            let _ = stderr_task.await;
            let _ = handle.exit_status_request(channel_id, status).await;
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
        });
        struct OneshotKiller(Option<tokio::sync::oneshot::Sender<()>>);
        impl std::fmt::Debug for OneshotKiller {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("OneshotKiller")
            }
        }
        impl portable_pty::ChildKiller for OneshotKiller {
            fn kill(&mut self) -> std::io::Result<()> {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
                Ok(())
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(OneshotKiller(None))
            }
        }
        self.channel = Some(ChannelState {
            id: channel_id,
            kill: Box::new(OneshotKiller(Some(kill_tx))),
            master_pty: None,
            process_started: true,
            session_writer: None,
        });
        Ok(())
    }

    /// Forward channel stdin to a started session's bounded input
    /// queue, reading the russh `Channel` handle so the receive
    /// window paces the client: `send().await` blocks while the
    /// queue is full, this task stops reading, russh stops
    /// refilling the window, and a client piping faster than the
    /// child (or SFTP helper) drains is throttled instead of
    /// disconnected. Unread input is bounded by the window plus
    /// the queue (`INPUT_QUEUE_CHUNKS` chunks of at most the
    /// 32 KiB maximum packet size).
    ///
    /// Call only after the spawn this feeds has succeeded, so a
    /// failed request leaves `channel_handle` in place for a
    /// retry. `input_tx` must be the queue's sole sender: when
    /// the client half-closes, `Eof` arrives in queue order
    /// after the last data, this task exits and drops the
    /// sender, and the drained queue gives the child stdin EOF
    /// (or the helper its Eof frame / socket half-close).
    /// Non-data messages are ignored here; window-change and
    /// signal requests are handled by their `Handler` callbacks.
    /// If the stdin writer is gone (child exited or closed
    /// stdin), `send` fails and this task exits; further client
    /// data is dropped by `Handler::data` and the exit/close
    /// path ends the channel.
    pub(crate) fn spawn_input_reader(
        &mut self,
        input_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), String> {
        let mut channel_handle = self.channel_handle.take().ok_or("channel handle missing")?;
        tokio::spawn(async move {
            loop {
                match channel_handle.wait().await {
                    Some(ChannelMsg::Data { data }) => {
                        if input_tx.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                    Some(_) => {}
                }
            }
        });
        Ok(())
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        // Register the none-auth method query as an unsigned
        // attempt. A session that completes key exchange and then
        // ends without offering a key is an unauthenticated
        // session like a probe-only one (one session failure at
        // session end), not a pre-auth drop counted double; only
        // a connection with no auth interaction at all keeps the
        // double weight. A session that goes on to authenticate
        // is unaffected: success clears the count and session-end
        // accounting only runs for unauthenticated endings, so
        // the none-auth reject every normal client receives first
        // never accrues toward a ban.
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        self.probe_failures += 1;
        if let Some(ipc) = &self.state.privsep {
            ipc.auth_failure(false);
        }
        let auth = self.reject(user, "none", "publickey-only");
        if self.probe_failures > 32 {
            log(
                "auth_disconnect",
                &format!(
                    "peer={} probe_failures={}",
                    self.peer_text(),
                    self.probe_failures
                ),
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(auth)
    }

    async fn auth_password(&mut self, user: &str, _password: &str) -> Result<Auth, Self::Error> {
        self.reject_signed(user, "password", "password-auth-disabled")
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.reject_signed(
            user,
            "keyboard-interactive",
            "keyboard-interactive-disabled",
        )
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Probe stage: only say whether this key could authenticate, so
        // clients do not sign with keys the beta will refuse. Ownership
        // is verified by russh before auth_publickey runs.
        if offer.algorithm != &Algorithm::Ed25519 {
            return self.reject_probe(user, "algorithm-not-ed25519");
        }
        let fingerprint = offer.public_key.fingerprint(HashAlg::Sha256).to_string();
        match self.check_key(user, &fingerprint) {
            Ok(_) => Ok(Auth::Accept),
            // russh presents a certificate offer here as its underlying
            // public key, indistinguishable from a plain key offer. When
            // a trusted CA is configured the probe must be accepted so
            // the signed request can reach auth_openssh_certificate,
            // where trust/principal/options are enforced. A plain
            // unauthorized key then fails at the signed stage instead.
            Err(_) if self.state.config.trusted_user_ca_keys.is_some() => Ok(Auth::Accept),
            Err(reason) => self.reject_probe(user, &reason),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key.algorithm != &Algorithm::Ed25519 {
            return self.reject_signed(user, "publickey", "algorithm-not-ed25519");
        }
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(ipc) = &self.state.privsep {
            // russh verified the client signature; the monitor
            // re-checks the fingerprint against its own
            // authorized_keys before approving. The worker cannot
            // approve itself: no Decision, no session.
            return match ipc.evidence(user, &fingerprint) {
                Ok(info) => Ok(self.accept(info)),
                // The monitor recorded this signed failure when
                // it rejected the evidence; reporting it again
                // would double-count it (see
                // reject_signed_recorded_by_monitor).
                Err(reason) => self.reject_signed_recorded_by_monitor(user, "publickey", &reason),
            };
        }
        match self.check_key(user, &fingerprint) {
            Ok(info) => Ok(self.accept(info)),
            Err(reason) => self.reject_signed(user, "publickey", &reason),
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        if self.state.privsep.is_some() {
            // Staging gap, fail closed: certificate evidence is not
            // forwarded to the monitor yet, so privsep mode is
            // plain-key only. The non-privsep daemon still does
            // certificates.
            return self.reject_signed(user, "certificate", "certificates-not-in-privsep");
        }
        match self.check_certificate(user, certificate) {
            Ok(info) => Ok(self.accept(info)),
            Err(reason) => self.reject_signed(user, "certificate", &reason),
        }
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        self.authed.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(Some(format!(
            "{}\n",
            match self.state.config.profile {
                Profile::Pure => oxidation_ssh::PURE_BANNER,
                Profile::Beta => oxidation_ssh::BANNER,
            }
        )))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.auth.is_none() || self.channel.is_some() {
            log(
                "channel_reject",
                &format!(
                    "peer={} reason=unauthenticated-or-second-channel",
                    self.peer_text()
                ),
            );
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        // Placeholder state; spawn_process/spawn_sftp replaces it
        // with real IO. The Channel handle is kept, not dropped:
        // see the field comment on `channel_handle` (window
        // refill semantics). Data a client pipelines before its
        // shell/exec/subsystem request stays queued in the handle
        // and is delivered, in order, once a session starts.
        let channel_id = channel.id();
        self.channel_handle = Some(channel);
        struct NoopKiller;
        impl std::fmt::Debug for NoopKiller {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("NoopKiller")
            }
        }
        impl portable_pty::ChildKiller for NoopKiller {
            fn kill(&mut self) -> std::io::Result<()> {
                Ok(())
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(NoopKiller)
            }
        }
        self.channel = Some(ChannelState {
            id: channel_id,
            kill: Box::new(NoopKiller),
            master_pty: None,
            process_started: false,
            session_writer: None,
        });
        reply.accept().await;
        Ok(())
    }

    // Forwarding, X11 and agent channels: default trait impls drop the
    // reply handle, which rejects the open. Named here so the refusal
    // is explicit in review, not an accident of defaults.
    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _socket_path: &str,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(false)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let allowed = self.state.config.allow_pty
            && self
                .auth
                .as_ref()
                .is_some_and(|auth| auth.restrictions.allow_pty)
            && self
                .channel
                .as_ref()
                .is_some_and(|state| state.id == channel && !state.process_started)
            && (term.is_empty() || valid_term(term));
        if !allowed {
            log(
                "pty_reject",
                &format!(
                    "peer={} term={term:?} config_allow={} key_allow={:?} channel_match={:?}",
                    self.peer_text(),
                    self.state.config.allow_pty,
                    self.auth.as_ref().map(|auth| auth.restrictions.allow_pty),
                    self.channel
                        .as_ref()
                        .map(|state| (state.id == channel, state.process_started)),
                ),
            );
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        self.pty = Some(PtyRequest {
            // Clients with no TERM send an empty terminal type; give
            // the shell a sane default instead of refusing the PTY.
            term: if term.is_empty() {
                "xterm".to_string()
            } else {
                term.to_string()
            },
            cols: col_width,
            rows: row_height,
        });
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(writer) = self
            .channel
            .as_ref()
            .filter(|state| state.id == channel)
            .and_then(|state| state.session_writer.clone())
        {
            privsep_main::send_resize(&writer, col_width, row_height);
            let _ = session.channel_success(channel);
            return Ok(());
        }
        if let Some(master) = self
            .channel
            .as_ref()
            .filter(|state| state.id == channel)
            .and_then(|state| state.master_pty.clone())
        {
            if let Ok(master) = master.lock() {
                let _ = master.resize(PtySize {
                    rows: row_height.clamp(1, 500) as u16,
                    cols: col_width.clamp(1, 1000) as u16,
                    pixel_width: 0,
                    pixel_height: 0,
                });
            }
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Same AcceptEnv shape as a stock EL sshd: LANG/LC_* only,
        // values restricted to locale-name characters.
        let accepted = matches!(variable_name, "LANG" | "LC_ALL" | "LC_CTYPE")
            && variable_value.len() <= 64
            && variable_value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
        if accepted {
            self.env
                .insert(variable_name.to_string(), variable_value.to_string());
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start(channel, ProcessKind::Shell, session, "shell")
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = match std::str::from_utf8(data) {
            Ok(command) => command.to_string(),
            Err(_) => {
                let _ = session.channel_failure(channel);
                return Ok(());
            }
        };
        self.start(channel, ProcessKind::Exec(command), session, "exec")
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Native SFTP (oxidation_ssh::sftp), confined to the admin
        // home. Pure has no OpenSSH sftp-server binary; the beta
        // profile uses the same native server so the soak covers it.
        // Forced-command keys get no subsystem at all.
        let forced = self
            .auth
            .as_ref()
            .is_some_and(|auth| auth.restrictions.forced_command.is_some());
        if name != "sftp" || forced || !self.state.config.sftp_enabled {
            self.state.audit(
                "subsystem_reject",
                &self.peer_text(),
                &self.state.account.name.clone(),
                "sftp",
                &format!(
                    "name={name} forced={forced} enabled={}",
                    self.state.config.sftp_enabled
                ),
            );
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        // SFTP must never inherit a PTY.
        self.pty = None;
        let handle = session.handle();
        match self.spawn_sftp(channel, handle) {
            Ok(()) => {
                self.state.audit(
                    "subsystem_sftp",
                    &self.peer_text(),
                    &self.state.account.name.clone(),
                    "sftp",
                    "root=home",
                );
                let _ = session.channel_success(channel);
            }
            Err(error) => {
                log("subsystem_reject", &format!("reason={error}"));
                let _ = session.channel_failure(channel);
            }
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Never queue here. Once a session has started, the
        // reader task consumes the same bytes from the russh
        // Channel queue, which is also what paces the receive
        // window; queueing them here too would double-deliver.
        // Before a session starts, the bytes stay in that queue
        // (window-bounded) for the reader to deliver in order.
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // No action here: the reader task sees `Eof` in the
        // Channel queue after the last data, exits, and drops
        // the input queue's sole sender, which is what gives
        // the child stdin EOF once queued input has drained.
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channel.as_mut().filter(|state| state.id == channel) {
            let _ = state.kill.kill();
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // No safe per-signal delivery without libc calls in our code;
        // INT/TERM/HUP terminate the child, the rest are logged only.
        log(
            "signal",
            &format!("peer={} signal={signal:?}", self.peer_text()),
        );
        if matches!(signal, russh::Sig::INT | russh::Sig::TERM | russh::Sig::HUP) {
            if let Some(writer) = self
                .channel
                .as_ref()
                .filter(|state| state.id == channel)
                .and_then(|state| state.session_writer.clone())
            {
                privsep_main::send_signal(&writer, signal);
            } else if let Some(state) = self.channel.as_mut().filter(|state| state.id == channel) {
                let _ = state.kill.kill();
            }
        }
        Ok(())
    }
}

impl Handler {
    /// Native SFTP session: channel bytes feed the SftpServer core,
    /// responses go back on the channel. Input is paced by the SSH
    /// receive window via the russh Channel queue (see
    /// `channel_handle`), like shell/exec stdin.
    fn spawn_sftp(&mut self, channel_id: ChannelId, handle: Handle) -> Result<(), String> {
        if self.auth.is_none() {
            return Err("not authenticated".into());
        }
        if self
            .channel
            .as_ref()
            .is_some_and(|channel| channel.process_started)
        {
            return Err("process already started on this connection".into());
        }
        if self.state.privsep.is_some() {
            return privsep_main::spawn_privsep_sftp(self, channel_id, handle);
        }
        let mut server = SftpServer::new(&self.state.account.home)
            .map_err(|error| format!("sftp root: {error}"))?;
        // Read SFTP bytes from the russh Channel, not from
        // Handler::data: russh refills the receive window only as
        // this queue is read, so a client putting faster than the
        // disk drains is throttled by the window instead of
        // filling a fixed input budget and being disconnected
        // mid-transfer (the 705 KiB put truncation). Queued-but-
        // unread data is bounded by the window itself. The handle
        // is taken only now, after the server exists, so an
        // earlier failure left it in place for a retry.
        let mut channel_handle = self.channel_handle.take().ok_or("channel handle missing")?;
        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    message = channel_handle.wait() => {
                        match message {
                            Some(ChannelMsg::Data { data }) => {
                                let response = server.feed(&data);
                                if !response.is_empty()
                                    && handle.data(channel_id, response).await.is_err()
                                {
                                    break;
                                }
                                if server.broken {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                            Some(_) => {}
                        }
                    }
                    _ = &mut kill_rx => break,
                }
            }
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
        });
        struct OneshotKiller(Option<tokio::sync::oneshot::Sender<()>>);
        impl std::fmt::Debug for OneshotKiller {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("OneshotKiller")
            }
        }
        impl portable_pty::ChildKiller for OneshotKiller {
            fn kill(&mut self) -> std::io::Result<()> {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
                Ok(())
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(OneshotKiller(None))
            }
        }
        self.channel = Some(ChannelState {
            id: channel_id,
            kill: Box::new(OneshotKiller(Some(kill_tx))),
            master_pty: None,
            process_started: true,
            session_writer: None,
        });
        Ok(())
    }

    fn start(
        &mut self,
        channel: ChannelId,
        kind: ProcessKind,
        session: &mut Session,
        label: &str,
    ) -> Result<(), russh::Error> {
        let handle = session.handle();
        match self.spawn_process(channel, kind, handle) {
            Ok(()) => {
                log(
                    "session_start",
                    &format!(
                        "peer={} kind={label} pty={}",
                        self.peer_text(),
                        self.pty.is_some()
                    ),
                );
                let _ = session.channel_success(channel);
            }
            Err(error) => {
                log(
                    "session_reject",
                    &format!("peer={} kind={label} reason={error}", self.peer_text()),
                );
                let _ = session.channel_failure(channel);
            }
        }
        Ok(())
    }
}

fn valid_term(term: &str) -> bool {
    !term.is_empty()
        && term.len() <= 64
        && term
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

impl Drop for Handler {
    fn drop(&mut self) {
        if let Some(state) = self.channel.as_mut() {
            let _ = state.kill.kill();
        }
    }
}

/// systemd `Accept=yes` passes the accepted socket as stdin/stdout.
///
/// The socket is duplicated with the safe `try_clone_to_owned` fd API
/// (zero `unsafe` in Oxidation code) and wrapped as a real
/// `tokio::net::TcpStream`, so reads are epoll-driven and cancellable:
/// a silent pre-auth client is dropped at `auth_timeout_secs` instead
/// of lingering in Tokio's blocking stdin pool past the deadline
/// (CodeRabbit PR #15 major). Stdin and stdout must be the two ends
/// of the same connection (same local/peer tuple); anything else --
/// a pipe, a file, two different sockets -- fails closed.
fn socket_from_fd(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<std::net::TcpStream> {
    let stream = std::net::TcpStream::from(fd.try_clone_to_owned()?);
    // Fail closed on non-sockets and unconnected sockets: both
    // address queries must succeed on a live accepted connection.
    stream.peer_addr()?;
    stream.local_addr()?;
    Ok(stream)
}

fn accepted_socket() -> Result<(tokio::net::TcpStream, SocketAddr), String> {
    use std::os::fd::AsFd;
    let stdin_socket = socket_from_fd(std::io::stdin().as_fd())
        .map_err(|error| format!("stdin is not an accepted TCP socket: {error}"))?;
    let stdout_socket = socket_from_fd(std::io::stdout().as_fd())
        .map_err(|error| format!("stdout is not an accepted TCP socket: {error}"))?;
    let peer = stdin_socket
        .peer_addr()
        .map_err(|error| error.to_string())?;
    let same_connection = stdout_socket.peer_addr().ok() == Some(peer)
        && stdout_socket.local_addr().ok() == stdin_socket.local_addr().ok();
    if !same_connection {
        return Err("stdin and stdout are not the same accepted connection".into());
    }
    drop(stdout_socket);
    stdin_socket
        .set_nonblocking(true)
        .map_err(|error| format!("cannot set accepted socket nonblocking: {error}"))?;
    let _ = stdin_socket.set_nodelay(true);
    let stream = tokio::net::TcpStream::from_std(stdin_socket)
        .map_err(|error| format!("cannot register accepted socket: {error}"))?;
    Ok((stream, peer))
}

async fn run_connection<S>(state: Arc<State>, stream: S, peer: Option<SocketAddr>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Penalty gate before any banner/key-exchange work is spent.
    if let Some(peer_addr) = peer {
        if let Err(retry_after) = state.penalties.check(peer_addr.ip(), now_unix()) {
            state.audit(
                "penalty_refused",
                &peer_addr.to_string(),
                "",
                "",
                &format!("retry_after_secs={retry_after}"),
            );
            return;
        }
    }
    let authed = Arc::new(AtomicBool::new(false));
    let auth_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let signed_failures_shared = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler = Handler {
        state: Arc::clone(&state),
        peer,
        auth: None,
        authed: Arc::clone(&authed),
        auth_attempts: Arc::clone(&auth_attempts),
        signed_failures_shared: Arc::clone(&signed_failures_shared),
        channel: None,
        channel_handle: None,
        pty: None,
        env: HashMap::new(),
        signed_failures: 0,
        probe_failures: 0,
    };
    let config = Arc::new(russh_config(&state));
    // Spawn the whole session (including banner/kex establishment,
    // which blocks on a silent client) so the auth deadline can abort
    // it. A queued disconnect message alone never reaches a client
    // that sends nothing — caught by live pre-auth idle test.
    let mut join = tokio::spawn(async move {
        let (_handle, session) = russh::server::start_stream(config, stream, handler).await?;
        session.await
    });
    let abort = join.abort_handle();
    {
        let authed = Arc::clone(&authed);
        let limit = state.config.auth_timeout_secs;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(limit)).await;
            if !authed.load(Ordering::SeqCst) {
                log("auth_timeout", &format!("peer={peer:?} limit_secs={limit}"));
                abort.abort();
            }
        });
    }
    let max_deadline = tokio::time::sleep(Duration::from_secs(state.config.max_session_secs));
    tokio::pin!(max_deadline);
    let outcome = tokio::select! {
        result = &mut join => format!("{result:?}"),
        _ = &mut max_deadline => {
            log("session_timeout", &format!("peer={peer:?} limit_secs={}", state.config.max_session_secs));
            join.abort();
            "max-session".to_string()
        }
    };
    let was_authed = authed.load(Ordering::SeqCst);
    // Session-level penalty accounting for unauthenticated endings:
    // * no auth interaction at all (scanner / protocol garbage):
    //   pre-auth drop, counted double (OpenSSH crash analogue);
    // * probe-only failures (client offered keys, none accepted,
    //   never signed): one authfail for the session, so repeated
    //   bad-key connections still throttle without punishing a
    //   single agent enumeration inside one connection.
    // Signed failures were already recorded per attempt.
    if !was_authed {
        if let Some(peer_addr) = peer {
            let outcome = if auth_attempts.load(Ordering::SeqCst) == 0 {
                Some(
                    state
                        .penalties
                        .record_pre_auth_drop(peer_addr.ip(), now_unix()),
                )
            } else if signed_failures_shared.load(Ordering::SeqCst) == 0 {
                Some(state.penalties.record_failure(peer_addr.ip(), now_unix()))
            } else {
                None
            };
            if let Some(PenaltyOutcome::IpBanned { secs } | PenaltyOutcome::SubnetBanned { secs }) =
                outcome
            {
                state.audit(
                    "penalty_ban",
                    &peer_addr.to_string(),
                    "",
                    "session-failure",
                    &format!("ban_secs={secs}"),
                );
            }
        }
    }
    log(
        "session_end",
        &format!("peer={peer:?} authed={was_authed} outcome={outcome}"),
    );
}

fn print_check(state: &State) -> Result<(), String> {
    let authorized = state.load_authorized_keys();
    let ca = state.load_ca_fingerprints()?;
    println!("host_key=configured");
    println!("host_key_fingerprint={}", state.host_fingerprint);
    println!("authorized_keys=configured");
    // Expired keys cannot log in, so they do not count toward
    // "somebody can use this port" (enable relies on this check).
    let usable_keys = match &authorized {
        Ok(keys) => keys
            .keys
            .iter()
            .filter(|key| {
                key.restrictions
                    .expiry_unix
                    .is_none_or(|expiry| now_unix() < expiry)
            })
            .count(),
        Err(_) => 0,
    };
    match &authorized {
        Ok(keys) => {
            println!("authorized_ed25519_keys={usable_keys}");
            println!(
                "authorized_ed25519_keys_expired={}",
                keys.keys.len() - usable_keys
            );
            println!(
                "authorized_skipped_unsupported={}",
                keys.skipped_unsupported
            );
        }
        Err(error) => println!("authorized_keys_error={error}"),
    }
    println!("trusted_ca_keys={}", ca.len());
    println!("allow_pty={}", state.config.allow_pty);
    println!("max_auth_attempts={}", state.config.max_auth_attempts);
    println!("auth_timeout_secs={}", state.config.auth_timeout_secs);
    match state.config.profile {
        Profile::Pure => {
            println!("profile=pure");
            println!(
                "port={} (default SSH server; no OpenSSH in Pure)",
                oxidation_ssh::PURE_PORT
            );
        }
        Profile::Beta => {
            println!("profile=beta");
            println!("port={BETA_PORT} (systemd socket; OpenSSH keeps port 22)");
        }
    }
    println!("password_auth=no keyboard_interactive=no forwarding=no agent=no x11=no");
    println!(
        "sftp=native enabled={} root=home",
        state.config.sftp_enabled
    );
    println!(
        "penalties=threshold:{} subnet:{} base_ban:{}s max_ban:{}s",
        state.config.penalty_threshold,
        state.config.penalty_subnet_threshold,
        state.config.penalty_base_ban_secs,
        state.config.penalty_max_ban_secs
    );
    println!(
        "audit_log={}",
        state
            .config
            .audit_log
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "stderr-only".into())
    );
    match &state.worker_account {
        Some(worker) => {
            println!(
                "privsep=monitor worker_user={} worker_uid={} session_uid={}",
                worker.name, worker.uid, state.account.uid
            );
            println!(
                "privsep_require_signature={}",
                if state.config.privsep_require_signature {
                    "yes (fails closed until russh exposes auth signatures)"
                } else {
                    "no (monitor re-checks fingerprint; signature verified when present)"
                }
            );
        }
        None => println!("privsep=off (single admin-user process)"),
    }
    println!("pam_session=no (gap, see docs/pure-network-ssh.md)");
    match authorized {
        Ok(_) if usable_keys > 0 || !ca.is_empty() => Ok(()),
        Ok(_) => Err("no authorized Ed25519 keys and no trusted CA: nobody could log in".into()),
        Err(error) if ca.is_empty() => Err(error),
        Err(_) => Ok(()),
    }
}

const USAGE: &str = "\
oxidation-ssh — russh SSH daemon (beta profile: opt-in 2222 beside
OpenSSH; pure profile: default SSH server on port 22, no OpenSSH)

USAGE:
  oxidation-ssh-beta check [--config PATH]
  oxidation-ssh-beta serve --systemd-accept [--config PATH]
  oxidation-ssh-beta serve --listen ADDR [--config PATH]
  oxidation-ssh-beta serve --privsep --listen ADDR [--config PATH]
                                privilege-separated staging mode:
                                root monitor + per-connection worker
                                (oxidation-ssh/nobody) + per-auth
                                session process as the admin
  oxidation-ssh-beta check --privsep [--config PATH]
  oxidation-ssh-beta verify-audit PATH
  oxidation-ssh-beta --version

Profile comes from the config file (profile=beta|pure). `--listen`
refuses port 22 unless the profile is pure. See
docs/ssh-russh-beta.md and docs/pure-network-ssh.md.
";

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Internal trampoline (monitor-spawned only): setexeccon to
    // the worker/session SELinux domain, then exec this binary
    // with the remaining args in place. Under enforcing a failed
    // transition is fatal; permissive/no-policy alpha logs and
    // execs (documented fallback, docs/pure-selinux-gates.md).
    if args.first().map(String::as_str) == Some("--selinux-exec") {
        let Some(context) = args.get(1) else {
            eprintln!("--selinux-exec needs CONTEXT -- ARGS...");
            return std::process::ExitCode::from(2);
        };
        let rest = if args.get(2).map(String::as_str) == Some("--") {
            &args[3..]
        } else {
            eprintln!("--selinux-exec needs CONTEXT -- ARGS...");
            return std::process::ExitCode::from(2);
        };
        if let Err(error) = std::fs::write("/proc/self/attr/exec", context) {
            let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce")
                .map(|text| text.trim() == "1")
                .unwrap_or(false);
            if enforcing {
                eprintln!("selinux-exec {context}: {error}; refusing unconfined spawn");
                return std::process::ExitCode::FAILURE;
            }
            eprintln!("selinux-exec {context}: {error}; permissive fallback");
        }
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(error) => {
                eprintln!("selinux-exec: cannot locate own executable: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        use std::os::unix::process::CommandExt as _;
        let error = std::process::Command::new(exe).args(rest).exec();
        eprintln!("selinux-exec: exec failed: {error}");
        return std::process::ExitCode::FAILURE;
    }
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut mode: Option<String> = None;
    let mut listen: Option<SocketAddr> = None;
    let mut systemd_accept = false;
    let mut privsep = false;
    let mut privsep_allow_unprivileged = false;
    let mut privsep_worker = false;
    let mut privsep_session = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--help" | "-h" => {
                print!("{USAGE}");
                return std::process::ExitCode::SUCCESS;
            }
            "--version" => {
                println!(
                    "oxidation-ssh-beta {} (russh {})",
                    env!("CARGO_PKG_VERSION"),
                    oxidation_ssh::russh::PINNED_VERSION
                );
                return std::process::ExitCode::SUCCESS;
            }
            "--config" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--config needs a path\n{USAGE}");
                    return std::process::ExitCode::from(2);
                };
                config_path = PathBuf::from(value);
            }
            "--listen" => {
                index += 1;
                let Some(value) = args
                    .get(index)
                    .and_then(|value| value.parse::<SocketAddr>().ok())
                else {
                    eprintln!("--listen needs an IP:port address\n{USAGE}");
                    return std::process::ExitCode::from(2);
                };
                listen = Some(value);
            }
            "--systemd-accept" => systemd_accept = true,
            "--privsep" => privsep = true,
            // Test-only escape hatch: run the monitor as the admin
            // (no uid drop is possible, worker/session share the
            // uid). Production privsep requires root so the drops
            // are real. Loudly logged at startup.
            "--privsep-allow-unprivileged-monitor" => privsep_allow_unprivileged = true,
            // Internal modes, exec'd by the monitor only. They take
            // their instructions from inherited socket fds, never
            // from argv beyond the config path.
            "--privsep-worker" => privsep_worker = true,
            "--privsep-session" => privsep_session = true,
            "check" | "serve" | "verify-audit" if mode.is_none() => {
                mode = Some(args[index].clone())
            }
            path if mode.as_deref() == Some("verify-audit") => {
                // verify-audit PATH: check the hash chain, no daemon state.
                let text = match std::fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(error) => {
                        eprintln!("verify-audit: cannot read {path}: {error}");
                        return std::process::ExitCode::FAILURE;
                    }
                };
                return match verify_chain(text.lines()) {
                    Ok(count) => {
                        println!("audit chain OK: {count} records");
                        std::process::ExitCode::SUCCESS
                    }
                    Err(line) => {
                        eprintln!("audit chain BROKEN at line {line}");
                        std::process::ExitCode::FAILURE
                    }
                };
            }
            other => {
                eprintln!("unknown argument {other:?}\n{USAGE}");
                return std::process::ExitCode::from(2);
            }
        }
        index += 1;
    }
    if privsep_session {
        return match privsep_main::run_session_helper() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("oxidation-ssh-beta session: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if privsep_worker {
        return match privsep_main::run_worker(&config_path) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("oxidation-ssh-beta worker: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let Some(mode) = mode else {
        eprint!("{USAGE}");
        return std::process::ExitCode::from(2);
    };
    let state = match if privsep {
        privsep_main::load_monitor_state(&config_path, privsep_allow_unprivileged)
    } else {
        load_state(&config_path)
    } {
        Ok(state) => Arc::new(state),
        Err(error) => {
            eprintln!("oxidation-ssh-beta: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if mode == "check" {
        return match print_check(&state) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("oxidation-ssh-beta check: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if privsep && systemd_accept {
        eprintln!("serve --privsep needs --listen ADDR (the monitor owns the listener)\n{USAGE}");
        return std::process::ExitCode::from(2);
    }
    if systemd_accept == listen.is_some() {
        eprintln!("serve needs exactly one of --systemd-accept or --listen ADDR\n{USAGE}");
        return std::process::ExitCode::from(2);
    }
    if privsep {
        let address = listen.expect("checked above");
        if address.port() == 22 && state.config.profile != Profile::Pure {
            eprintln!(
                "oxidation-ssh-beta: port 22 belongs to OpenSSH in the beta profile; \
                 refusing to bind it (profile=pure makes this daemon the SSH server)"
            );
            return std::process::ExitCode::FAILURE;
        }
        return match privsep_main::run_monitor(state, address) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("oxidation-ssh-beta monitor: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if let Some(address) = listen {
        if address.port() == 22 && state.config.profile != Profile::Pure {
            eprintln!(
                "oxidation-ssh-beta: port 22 belongs to OpenSSH in the beta profile; \
                 refusing to bind it (profile=pure makes this daemon the SSH server)"
            );
            return std::process::ExitCode::FAILURE;
        }
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("oxidation-ssh-beta: cannot start runtime: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        if systemd_accept {
            let (stream, peer) = match accepted_socket() {
                Ok(pair) => pair,
                Err(error) => {
                    eprintln!("oxidation-ssh-beta: {error}");
                    std::process::exit(1);
                }
            };
            log("connection", &format!("peer={peer} mode=systemd-accept"));
            run_connection(state, stream, Some(peer)).await;
            return;
        }
        let address = listen.expect("checked above");
        let listener = match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("oxidation-ssh-beta: cannot bind {address}: {error}");
                std::process::exit(1);
            }
        };
        log("listening", &format!("address={address} mode=listen"));
        let caps = ConnectionCaps::default();
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    log("accept_error", &format!("error={error}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(guard) = caps.try_acquire(peer.ip()) else {
                log(
                    "connection_refused",
                    &format!("peer={peer} reason=connection-cap total={}", caps.total()),
                );
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _guard = guard;
                run_connection(state, stream, Some(peer)).await;
            });
        }
    });
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_socket_conversion_is_cancellable() {
        use std::os::fd::AsFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(address).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let dup = socket_from_fd(server.as_fd()).unwrap();
        assert_eq!(dup.peer_addr().unwrap(), peer);
        dup.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut stream = tokio::net::TcpStream::from_std(dup).unwrap();
            // Silent peer: the read must be cancellable by timeout,
            // which Tokio's blocking stdin read was not.
            let mut byte = [0u8; 1];
            let silent = tokio::time::timeout(
                Duration::from_millis(100),
                tokio::io::AsyncReadExt::read(&mut stream, &mut byte),
            )
            .await;
            assert!(silent.is_err(), "silent read should time out, not hang");
            client.write_all(b"x").unwrap();
            let read = tokio::io::AsyncReadExt::read(&mut stream, &mut byte)
                .await
                .unwrap();
            assert_eq!((read, byte[0]), (1, b'x'));
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"y")
                .await
                .unwrap();
            let mut reply = [0u8; 1];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply[0], b'y');
        });
    }

    #[test]
    fn accepted_socket_rejects_non_socket_fd() {
        use std::os::fd::AsFd;
        let file = std::fs::File::open("/etc/hostname").unwrap();
        assert!(socket_from_fd(file.as_fd()).is_err());
    }

    #[test]
    fn term_validation_rejects_injection() {
        assert!(valid_term("xterm-256color"));
        assert!(!valid_term("xterm;rm -rf /"));
        assert!(!valid_term(""));
        assert!(!valid_term(&"a".repeat(65)));
    }
}
