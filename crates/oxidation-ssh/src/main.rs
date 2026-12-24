//! `oxidation-ssh-beta`: opt-in russh SSH daemon on port 2222.
//!
//! OpenSSH on port 22 is the supported login path and the rollback.
//! This daemon is single-admin, Ed25519 key/certificate-only, and
//! refuses password, keyboard-interactive, agent, X11 and every kind
//! of forwarding. Production runs under systemd socket activation
//! (`Accept=yes`: one sandboxed process per connection, per-IP caps at
//! the socket layer); `--listen` exists for tests and benchmarks and
//! enforces the same caps in-process.
//!
//! Session model, honestly: the daemon runs *as* the admin user
//! (systemd `User=` drop-in written by the opt-in script) and spawns
//! the shell directly. It refuses to run as root or as any other uid,
//! so there is no setuid path to get wrong — but there is also no PAM
//! session, no auditd login record, no pam_systemd user session, and
//! a pre-auth parser compromise is an admin-account compromise. Those
//! are the gates in docs/ssh-russh-beta.md, not hidden limitations.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxidation_ssh::authorized::{
    parse_authorized_keys, parse_trusted_ca_keys, AuthorizedKeys, Cidr, Restrictions,
};
use oxidation_ssh::beta_config::{BetaConfig, BETA_PORT, DEFAULT_CONFIG_PATH};
use oxidation_ssh::caps::{
    ConnectionCaps, InputBudget, CHANNEL_WINDOW_BYTES, MAX_CHANNELS_PER_CONNECTION,
    MAX_PACKET_BYTES,
};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use russh::keys::ssh_key::Fingerprint;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config, Handle, Msg, PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Preferred};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 256 * 1024;
const SFTP_SERVER_PATHS: &[&str] = &[
    "/usr/libexec/openssh/sftp-server",
    "/usr/lib/openssh/sftp-server",
];
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn log(event: &str, detail: &str) {
    // Journald timestamps stderr; keep one greppable line per event.
    // Never log key material, passwords (none exist) or command text.
    eprintln!("oxidation-ssh-beta event={event} {detail}");
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct Account {
    name: String,
    uid: u32,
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
                .map_err(|_| format!("bad uid for {name} in /etc/passwd"))?;
            return Ok(Account {
                name: name.to_string(),
                uid,
                home: PathBuf::from(fields[5]),
                shell: PathBuf::from(fields[6]),
            });
        }
    }
    Err(format!("admin user {name:?} not found in /etc/passwd"))
}

fn check_file(path: &Path, owner_uid: u32, max_mode: u32, what: &str) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("{what} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{what} {} must be a regular file, not a symlink",
            path.display()
        ));
    }
    if metadata.uid() != owner_uid {
        return Err(format!(
            "{what} {} must be owned by uid {owner_uid}, is owned by {}",
            path.display(),
            metadata.uid()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & !max_mode != 0 {
        return Err(format!(
            "{what} {} has mode {mode:04o}, stricter than {max_mode:04o} required",
            path.display()
        ));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{what} {} is too large", path.display()));
    }
    std::fs::read(path).map_err(|error| format!("{what} {}: {error}", path.display()))
}

fn check_dir(path: &Path, owner_uid: u32, what: &str) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("{what} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "{what} {} must be a directory, not a symlink",
            path.display()
        ));
    }
    if metadata.uid() != owner_uid {
        return Err(format!(
            "{what} {} must be owned by uid {owner_uid}",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "{what} {} is group/world writable (mode {mode:04o}); StrictModes refuses it",
            path.display()
        ));
    }
    Ok(())
}

struct State {
    config: BetaConfig,
    account: Account,
    host_key: PrivateKey,
    host_fingerprint: String,
    authorized_keys_path: PathBuf,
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
        return Err(format!(
            "daemon uid {euid} does not match admin_user {} (uid {}): refusing to start",
            account.name, account.uid
        ));
    }
    if account.uid < 1000 {
        return Err(format!(
            "admin_user {} is a system account (uid {})",
            account.name, account.uid
        ));
    }
    check_dir(&account.home, account.uid, "home directory")?;
    // Shell must be a real login shell listed in /etc/shells.
    let shells = std::fs::read_to_string("/etc/shells").unwrap_or_default();
    let shell_text = account.shell.to_string_lossy().to_string();
    if !account.shell.is_absolute()
        || !shells.lines().any(|line| line.trim() == shell_text)
        || !account.shell.exists()
    {
        return Err(format!(
            "admin shell {shell_text} is not listed in /etc/shells"
        ));
    }
    let host_key_bytes = check_file(&config.host_key, euid, 0o600, "host key")?;
    let host_key = PrivateKey::from_openssh(&host_key_bytes)
        .map_err(|error| format!("host key {}: {error}", config.host_key.display()))?;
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
    Ok(State {
        config,
        account,
        host_key,
        host_fingerprint,
        authorized_keys_path,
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
        let bytes = check_file(
            &self.authorized_keys_path,
            self.account.uid,
            0o600,
            "authorized_keys",
        )?;
        let text = String::from_utf8(bytes).map_err(|_| "authorized_keys is not UTF-8")?;
        parse_authorized_keys(&text)
    }

    fn load_ca_fingerprints(&self) -> Result<Vec<Fingerprint>, String> {
        let Some(path) = &self.config.trusted_user_ca_keys else {
            return Ok(Vec::new());
        };
        // CA file may be root-owned (operator-provisioned) or admin-owned,
        // but never group/world writable.
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| format!("trusted CA keys {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("trusted CA keys must be a regular file, not a symlink".into());
        }
        if metadata.uid() != 0 && metadata.uid() != self.account.uid {
            return Err("trusted CA keys must be owned by root or the admin user".into());
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err("trusted CA keys are group/world writable".into());
        }
        let bytes = std::fs::read(path)
            .map_err(|error| format!("trusted CA keys {}: {error}", path.display()))?;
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
        russh::SshId::Standard(std::borrow::Cow::Borrowed("SSH-2.0-Oxidation_russh_beta"));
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
struct AuthInfo {
    restrictions: Restrictions,
    identity: String,
    method: &'static str,
}

#[derive(Debug, Clone)]
struct PtyRequest {
    term: String,
    cols: u32,
    rows: u32,
}

struct ChannelState {
    id: ChannelId,
    input_tx: mpsc::Sender<Vec<u8>>,
    budget: InputBudget,
    kill: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    master_pty: Option<Arc<Mutex<Box<dyn MasterPty + Send>>>>,
    process_started: bool,
}

struct Handler {
    state: Arc<State>,
    peer: Option<SocketAddr>,
    auth: Option<AuthInfo>,
    authed: Arc<AtomicBool>,
    channel: Option<ChannelState>,
    pty: Option<PtyRequest>,
    env: HashMap<String, String>,
    signed_failures: usize,
    probe_failures: usize,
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
        self.signed_failures += 1;
        let auth = self.reject(user, method, reason);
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
        self.probe_failures += 1;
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
        log(
            "auth_accept",
            &format!(
                "peer={} user={} method={} identity={}",
                self.peer_text(),
                self.state.account.name,
                info.method,
                info.identity
            ),
        );
        self.auth = Some(info);
        Auth::Accept
    }

    fn check_key(&self, user: &str, fingerprint: &str) -> Result<AuthInfo, String> {
        if user != self.state.account.name {
            return Err("unknown-user".into());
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
                other => return Err(format!("unknown-critical-option:{other}")),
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
                other => return Err(format!("unknown-extension:{other}")),
            }
        }
        if !restrictions.permits(self.peer_ip(), now_unix()) {
            return Err("cert-restriction".into());
        }
        Ok(AuthInfo {
            restrictions,
            identity: format!("cert:key_id={:?},serial={}", cert.key_id(), cert.serial()),
            method: "certificate",
        })
    }
}

enum ProcessKind {
    Shell,
    Exec(String),
    Sftp(PathBuf),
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
            env.push((
                "SSH_CLIENT".into(),
                format!("{} {} {}", peer.ip(), peer.port(), BETA_PORT),
            ));
            env.push((
                "SSH_CONNECTION".into(),
                format!("{} {} 0.0.0.0 {}", peer.ip(), peer.port(), BETA_PORT),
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
                    ProcessKind::Sftp(path) => (path, Vec::new(), None),
                }
            };
        let env = self.session_env(original_command.as_deref());
        let budget = InputBudget::default();
        let (input_tx, input_rx) = mpsc::channel::<Vec<u8>>(64);

        let (kill, master_pty): (
            Box<dyn portable_pty::ChildKiller + Send + Sync>,
            Option<Arc<Mutex<Box<dyn MasterPty + Send>>>>,
        ) = if let Some(pty) = &self.pty {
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
            let input_budget = budget.clone();
            std::thread::spawn(move || {
                let mut input_rx = input_rx;
                while let Some(chunk) = input_rx.blocking_recv() {
                    let length = chunk.len();
                    if writer.write_all(&chunk).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                    input_budget.release(length);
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
            return self.spawn_piped(
                channel_id, program, args, env, handle, input_tx, input_rx, budget,
            );
        };

        self.channel = Some(ChannelState {
            id: channel_id,
            input_tx,
            budget,
            kill,
            master_pty,
            process_started: true,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_piped(
        &mut self,
        channel_id: ChannelId,
        program: PathBuf,
        args: Vec<String>,
        env: Vec<(String, String)>,
        handle: Handle,
        input_tx: mpsc::Sender<Vec<u8>>,
        mut input_rx: mpsc::Receiver<Vec<u8>>,
        budget: InputBudget,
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

        let input_budget = budget.clone();
        tokio::spawn(async move {
            while let Some(chunk) = input_rx.recv().await {
                let length = chunk.len();
                if child_stdin.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = child_stdin.flush().await;
                input_budget.release(length);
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
            input_tx,
            budget,
            kill: Box::new(OneshotKiller(Some(kill_tx))),
            master_pty: None,
            process_started: true,
        });
        Ok(())
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        Ok(self.reject(user, "none", "publickey-only"))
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
        Ok(Some(format!("{}\n", oxidation_ssh::BANNER)))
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
        // Placeholder state; spawn_process replaces it with real IO.
        let (input_tx, _input_rx) = mpsc::channel::<Vec<u8>>(1);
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
            id: channel.id(),
            input_tx,
            budget: InputBudget::default(),
            kill: Box::new(NoopKiller),
            master_pty: None,
            process_started: false,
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
        // SFTP is served by OpenSSH's sftp-server binary at a fixed
        // absolute path (no shell, no client-chosen program). That
        // dependency is documented; a native SFTP implementation is a
        // gate item, and forced-command keys get no subsystem at all.
        let forced = self
            .auth
            .as_ref()
            .is_some_and(|auth| auth.restrictions.forced_command.is_some());
        if name != "sftp" || forced {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let Some(path) = SFTP_SERVER_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|path| path.exists())
        else {
            log("subsystem_reject", "reason=sftp-server-binary-missing");
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        // SFTP must never inherit a PTY.
        self.pty = None;
        self.start(channel, ProcessKind::Sftp(path), session, "sftp")
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(state) = self.channel.as_ref().filter(|state| state.id == channel) else {
            return Ok(());
        };
        if !state.process_started {
            return Ok(());
        }
        if !state.budget.reserve(data.len()) {
            log(
                "input_flood",
                &format!(
                    "peer={} buffered={} action=disconnect",
                    self.peer_text(),
                    state.budget.buffered()
                ),
            );
            return Err(russh::Error::Disconnect);
        }
        match state.input_tx.try_send(data.to_vec()) {
            Ok(()) => Ok(()),
            Err(_) => {
                state.budget.release(data.len());
                log(
                    "input_flood",
                    &format!(
                        "peer={} reason=queue-full action=disconnect",
                        self.peer_text()
                    ),
                );
                let _ = session;
                Err(russh::Error::Disconnect)
            }
        }
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channel.as_mut().filter(|state| state.id == channel) {
            // Closing the input queue gives the child stdin EOF.
            let (closed_tx, _closed_rx) = mpsc::channel::<Vec<u8>>(1);
            state.input_tx = closed_tx;
        }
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
            if let Some(state) = self.channel.as_mut().filter(|state| state.id == channel) {
                let _ = state.kill.kill();
            }
        }
        Ok(())
    }
}

impl Handler {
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
/// Wrapping tokio's stdio keeps Oxidation code free of `unsafe` fd
/// conversion; the process serves exactly one connection and exits.
struct StdioStream {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl tokio::io::AsyncRead for StdioStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StdioStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

/// Peer address for a socket-activation connection, recovered from
/// /proc without unsafe fd handling. Failure means "unknown peer":
/// source-restricted keys/certificates then fail closed, and systemd's
/// MaxConnectionsPerSource still caps per-IP connections.
fn peer_from_proc() -> Option<SocketAddr> {
    let link = std::fs::read_link("/proc/self/fd/0").ok()?;
    let inode = link
        .to_string_lossy()
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .to_string();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(table) {
            if let Some(peer) = parse_proc_net_tcp(&text, &inode) {
                return Some(peer);
            }
        }
    }
    None
}

fn parse_proc_net_tcp(text: &str, inode: &str) -> Option<SocketAddr> {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || fields[9] != inode {
            continue;
        }
        let (addr_hex, port_hex) = fields[2].split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        let ip: IpAddr = match addr_hex.len() {
            8 => {
                let raw = u32::from_str_radix(addr_hex, 16).ok()?;
                IpAddr::V4(std::net::Ipv4Addr::from(raw.to_le_bytes()))
            }
            32 => {
                let mut bytes = [0u8; 16];
                for word in 0..4 {
                    let chunk = addr_hex.get(word * 8..word * 8 + 8)?;
                    let raw = u32::from_str_radix(chunk, 16).ok()?;
                    bytes[word * 4..word * 4 + 4].copy_from_slice(&raw.to_le_bytes());
                }
                IpAddr::V6(std::net::Ipv6Addr::from(bytes))
            }
            _ => return None,
        };
        return Some(SocketAddr::new(ip, port));
    }
    None
}

async fn run_connection<S>(state: Arc<State>, stream: S, peer: Option<SocketAddr>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let authed = Arc::new(AtomicBool::new(false));
    let handler = Handler {
        state: Arc::clone(&state),
        peer,
        auth: None,
        authed: Arc::clone(&authed),
        channel: None,
        pty: None,
        env: HashMap::new(),
        signed_failures: 0,
        probe_failures: 0,
    };
    let config = Arc::new(russh_config(&state));
    let mut session = match russh::server::run_stream(config, stream, handler).await {
        Ok(session) => session,
        Err(error) => {
            log("session_error", &format!("peer={peer:?} error={error}"));
            return;
        }
    };
    let handle = session.handle();
    let auth_deadline = tokio::time::sleep(Duration::from_secs(state.config.auth_timeout_secs));
    let max_deadline = tokio::time::sleep(Duration::from_secs(state.config.max_session_secs));
    tokio::pin!(auth_deadline);
    tokio::pin!(max_deadline);
    let outcome = loop {
        tokio::select! {
            result = &mut session => break format!("{result:?}"),
            _ = &mut auth_deadline, if !authed.load(Ordering::SeqCst) => {
                log("auth_timeout", &format!("peer={peer:?} limit_secs={}", state.config.auth_timeout_secs));
                break "auth-timeout".to_string();
            }
            _ = &mut max_deadline => {
                log("session_timeout", &format!("peer={peer:?} limit_secs={}", state.config.max_session_secs));
                break "max-session".to_string();
            }
        }
    };
    if outcome == "auth-timeout" || outcome == "max-session" {
        let _ = handle
            .disconnect(
                russh::Disconnect::ByApplication,
                "Oxidation russh beta: time limit".into(),
                "en".into(),
            )
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut session).await;
    }
    log(
        "session_end",
        &format!(
            "peer={peer:?} authed={} outcome={outcome}",
            authed.load(Ordering::SeqCst)
        ),
    );
}

fn print_check(state: &State) -> Result<(), String> {
    let authorized = state.load_authorized_keys();
    let ca = state.load_ca_fingerprints()?;
    println!("admin_user={}", state.account.name);
    println!("uid={}", state.account.uid);
    println!("home={}", state.account.home.display());
    println!("shell={}", state.account.shell.display());
    println!("host_key={}", state.config.host_key.display());
    println!("host_key_fingerprint={}", state.host_fingerprint);
    println!("authorized_keys={}", state.authorized_keys_path.display());
    match &authorized {
        Ok(keys) => {
            println!("authorized_ed25519_keys={}", keys.keys.len());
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
    println!("port={BETA_PORT} (systemd socket; OpenSSH keeps port 22)");
    println!("password_auth=no keyboard_interactive=no forwarding=no agent=no x11=no");
    println!("pam_session=no auditd_login_record=no (beta limits, see docs/ssh-russh-beta.md)");
    match authorized {
        Ok(keys) if !keys.keys.is_empty() || !ca.is_empty() => Ok(()),
        Ok(_) => Err("no authorized Ed25519 keys and no trusted CA: nobody could log in".into()),
        Err(error) if ca.is_empty() => Err(error),
        Err(_) => Ok(()),
    }
}

const USAGE: &str = "\
oxidation-ssh-beta — opt-in russh SSH daemon (port 2222; OpenSSH keeps 22)

USAGE:
  oxidation-ssh-beta check [--config PATH]
  oxidation-ssh-beta serve --systemd-accept [--config PATH]
  oxidation-ssh-beta serve --listen ADDR [--config PATH]
  oxidation-ssh-beta --version

Production is `serve --systemd-accept` from oxidation-ssh-beta@.service
(socket activation, disabled by default; see docs/ssh-russh-beta.md).
`--listen` is for tests/benchmarks and refuses port 22.
";

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut mode: Option<String> = None;
    let mut listen: Option<SocketAddr> = None;
    let mut systemd_accept = false;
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
            "check" | "serve" if mode.is_none() => mode = Some(args[index].clone()),
            other => {
                eprintln!("unknown argument {other:?}\n{USAGE}");
                return std::process::ExitCode::from(2);
            }
        }
        index += 1;
    }
    let Some(mode) = mode else {
        eprint!("{USAGE}");
        return std::process::ExitCode::from(2);
    };
    let state = match load_state(&config_path) {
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
    if systemd_accept == listen.is_some() {
        eprintln!("serve needs exactly one of --systemd-accept or --listen ADDR\n{USAGE}");
        return std::process::ExitCode::from(2);
    }
    if let Some(address) = listen {
        if address.port() == 22 {
            eprintln!("oxidation-ssh-beta: port 22 belongs to OpenSSH; refusing to bind it");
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
            let peer = peer_from_proc();
            log(
                "connection",
                &format!(
                    "peer={peer:?} mode=systemd-accept admin={}",
                    state.account.name
                ),
            );
            run_connection(
                state,
                StdioStream {
                    stdin: tokio::io::stdin(),
                    stdout: tokio::io::stdout(),
                },
                peer,
            )
            .await;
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
        log(
            "listening",
            &format!("address={address} admin={} mode=listen", state.account.name),
        );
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
    fn proc_net_tcp_peer_parsing() {
        // 10.0.0.5:51000 little-endian hex, inode 424242.
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                    0: 0100007F:08AE 0500000A:C738 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000 100 0 0 10 0\n";
        assert_eq!(
            parse_proc_net_tcp(text, "424242"),
            Some("10.0.0.5:51000".parse().unwrap())
        );
        assert_eq!(parse_proc_net_tcp(text, "999"), None);
        assert_eq!(parse_proc_net_tcp("", "424242"), None);
        assert_eq!(parse_proc_net_tcp("garbage\n", "424242"), None);
    }

    #[test]
    fn term_validation_rejects_injection() {
        assert!(valid_term("xterm-256color"));
        assert!(!valid_term("xterm;rm -rf /"));
        assert!(!valid_term(""));
        assert!(!valid_term(&"a".repeat(65)));
    }
}
