//! Privilege-separated process split (staging, opt-in `--privsep`).
//!
//! Three processes, three uids, no shared memory:
//!
//! * **Monitor** (root): owns the listening socket, the host key
//!   file, `authorized_keys`, the penalty table and the audit log.
//!   Accepts connections, applies the penalty gate, execs one
//!   worker per connection dropped to the `oxidation-ssh` account
//!   (or `nobody`), and is the only process that can approve
//!   authentication or spawn a session. Auth approval re-checks
//!   the worker's evidence against the monitor's own
//!   `authorized_keys` (see `privsep_ipc::MonitorAuth`).
//! * **Worker** (`oxidation-ssh`/`nobody`, `no_new_privs`, cleared
//!   environment): runs russh key exchange and auth on the client
//!   socket inherited as stdin; IPC to the monitor is a socketpair
//!   inherited as stdout. It cannot read the host key file, the
//!   config, `authorized_keys` or the admin home (all 0600/0700,
//!   owned by root/admin). It holds the host key *in memory*
//!   because russh's server config takes private keys directly and
//!   has no remote-signer hook yet — the documented beta gate.
//!   Certificates are refused in this mode until certificate
//!   evidence is forwarded to the monitor.
//! * **Session helper** (admin uid, exec'd by the monitor only
//!   after approval, one-time token): runs the shell/exec/PTY or
//!   the native SFTP server confined to the admin home. Channel
//!   bytes flow worker <-> helper over a socketpair whose fd the
//!   monitor passes to the worker via SCM_RIGHTS; the worker never
//!   spawns anything itself and never holds admin credentials.
//!   Supplementary groups are cleared by the uid drop (std
//!   `CommandExt`); PAM/loginuid session registration remains a
//!   gap, as in the single-process daemon.
//!
//! Environment is an allowlist at every exec: workers get
//! `PATH`/`LANG` only; sessions get the monitor-constructed
//! `HOME`/`USER`/`LOGNAME`/`SHELL`/`PATH` plus allowlisted client
//! `TERM`/`LANG`/`LC_*`/`TZ` and `SSH_CLIENT`/`SSH_CONNECTION`.
//! Loader variables and everything else are dropped by the monitor,
//! not trusted from the worker.
//!
//! The worker is additionally sandboxed before it touches the
//! client socket (src/sandbox.rs): Landlock deny-all filesystem +
//! TCP bind/connect (ABI v3/v4, hard requirement) and a seccomp
//! allowlist for the russh/tokio syscall set on inherited fds
//! (default EPERM; exec/open/socket/ptrace/mount absent), via the
//! safe-API `landlock` and `seccompiler` crates — no libseccomp C
//! dependency in the musl Pure build, zero `unsafe` in Oxidation
//! code. Either layer failing refuses to serve (fail closed;
//! needs Landlock ABI v4, Linux 6.7+).
//!
//! The session helper is sandboxed too, per kind: SFTP gets
//! Landlock home-only (no execute) + the native SFTP file
//! syscall allowlist before any SFTP byte is read; shell/exec
//! spawns the shell first, then the helper sandboxes *itself*
//! (Landlock deny-all + proxy allowlist, `kill` filtered to the
//! session child pid) before its proxy threads start. The
//! already-exec'd shell is unaffected — full admin session,
//! `sudo` included — while the helper code parsing
//! worker-controlled frames cannot open, exec, socket or signal
//! anything else. Sandbox failure kills the just-spawned shell
//! and refuses the session: fail closed, never an unsandboxed
//! helper. The single-process (non-privsep) daemon has no
//! helper to sandbox; that remains a beta-daemon limit.
//!
//! `--privsep-allow-unprivileged-monitor` is a test-only escape
//! hatch that runs the monitor as the admin with no uid drops
//! (worker/session share the uid). It exists so the IPC and
//! approval logic can be exercised without root; production
//! privsep requires root and the drops are then real. The
//! user-namespace proof in scripts/ssh-privsep-itest.sh runs the
//! real root monitor with real drops.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxidation_ssh::authorized::Restrictions;
use oxidation_ssh::beta_config::{BetaConfig, Profile};
use oxidation_ssh::caps::INPUT_QUEUE_CHUNKS;
use oxidation_ssh::penalty::PenaltyOutcome;
use oxidation_ssh::privsep::ENV_ALLOWLIST;
use oxidation_ssh::privsep_ipc::{
    ct_eq, hex_decode, hex_encode, random_hex, read_message, read_session_frame, recv_fd, send_fd,
    write_message, write_session_frame, IpcMessage, MonitorAuth, SessionFrame, SessionKind,
    MAX_SESSION_CHUNK,
};
use oxidation_ssh::sftp::SftpServer;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::Handle;
use russh::ChannelId;
use tokio::sync::mpsc;

use super::{
    check_dir, check_file_owned_by, effective_uid, log, lookup_account, now_unix, run_connection,
    russh_config, socket_from_fd, valid_term, Account, AuthInfo, ChannelState, Handler,
    ProcessKind, State, MAX_CONFIG_BYTES, SAFE_PATH,
};

const WORKER_ENV: &[(&str, &str)] = &[("PATH", SAFE_PATH), ("LANG", "C.UTF-8")];

// ------------------------------------------------------------ worker IPC

/// Worker-side IPC handle. One mutex serializes request/reply
/// pairs; the monitor answers in order on the same socketpair.
pub(crate) struct WorkerIpc {
    stream: Mutex<UnixStream>,
    conn_id: u64,
    nonce: String,
    session_token: Mutex<Option<String>>,
}

impl WorkerIpc {
    fn roundtrip(&self, message: &IpcMessage) -> Result<IpcMessage, String> {
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| "monitor IPC lock poisoned".to_string())?;
        write_message(&mut *stream, message)
            .map_err(|error| format!("monitor IPC write: {error}"))?;
        read_message(&mut *stream)?.ok_or_else(|| "monitor closed IPC".to_string())
    }

    pub(crate) fn probe(&self, fingerprint: &str) -> bool {
        match self.roundtrip(&IpcMessage::Probe {
            fingerprint: fingerprint.to_string(),
        }) {
            Ok(IpcMessage::ProbeReply { authorized }) => authorized,
            Ok(_) => false,
            Err(error) => {
                log("privsep_probe_failed", &format!("error={error}"));
                false
            }
        }
    }

    pub(crate) fn evidence(&self, user: &str, fingerprint: &str) -> Result<AuthInfo, String> {
        let reply = self.roundtrip(&IpcMessage::Evidence {
            conn_id: self.conn_id,
            nonce: self.nonce.clone(),
            fingerprint: fingerprint.to_string(),
            user: user.to_string(),
            // russh 0.67.1 does not expose the raw signature or
            // session id to handlers; see privsep_ipc docs. The
            // monitor verifies signature evidence when present and
            // can require it (privsep_require_signature).
            session_id_hex: None,
            signature_hex: None,
        })?;
        match reply {
            IpcMessage::Decision {
                approved: true,
                allow_pty,
                forced_command,
                session_token,
                ..
            } => {
                *self
                    .session_token
                    .lock()
                    .map_err(|_| "session token lock poisoned".to_string())? = session_token;
                Ok(AuthInfo {
                    restrictions: Restrictions {
                        forced_command,
                        allow_pty,
                        ..Restrictions::default()
                    },
                    identity: fingerprint.to_string(),
                    method: "publickey",
                })
            }
            IpcMessage::Decision { reason, .. } => Err(format!("monitor-rejected:{reason}")),
            _ => Err("monitor IPC protocol error".into()),
        }
    }

    pub(crate) fn auth_failure(&self, signed: bool) {
        if let Ok(mut stream) = self.stream.lock() {
            let _ = write_message(&mut *stream, &IpcMessage::AuthFailure { signed });
        }
    }

    fn session_request(
        &self,
        kind: SessionKind,
        command: Option<String>,
        term: Option<String>,
        cols: u32,
        rows: u32,
        env: Vec<(String, String)>,
    ) -> Result<UnixStream, String> {
        let token = self
            .session_token
            .lock()
            .map_err(|_| "session token lock poisoned".to_string())?
            .take()
            .ok_or("no session token (monitor did not approve)")?;
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| "monitor IPC lock poisoned".to_string())?;
        write_message(
            &mut *stream,
            &IpcMessage::SessionRequest {
                session_token: token,
                kind,
                command,
                term,
                cols,
                rows,
                env,
            },
        )
        .map_err(|error| format!("monitor IPC write: {error}"))?;
        match read_message(&mut *stream)? {
            Some(IpcMessage::SessionReply { approved: true, .. }) => {
                let fd =
                    recv_fd(&*stream).map_err(|error| format!("session fd receive: {error}"))?;
                Ok(UnixStream::from(fd))
            }
            Some(IpcMessage::SessionReply { reason, .. }) => {
                Err(format!("monitor refused session: {reason}"))
            }
            _ => Err("monitor IPC protocol error".into()),
        }
    }
}

// ------------------------------------------------- worker channel bridge

struct ShutdownKiller(Option<UnixStream>);
impl std::fmt::Debug for ShutdownKiller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShutdownKiller")
    }
}
impl portable_pty::ChildKiller for ShutdownKiller {
    fn kill(&mut self) -> std::io::Result<()> {
        if let Some(stream) = &self.0 {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        Ok(())
    }
    fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
        Box::new(ShutdownKiller(
            self.0.as_ref().and_then(|s| s.try_clone().ok()),
        ))
    }
}

fn client_env(handler: &Handler) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = handler
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(pty) = &handler.pty {
        env.push(("TERM".into(), pty.term.clone()));
    }
    env
}

/// Shell/exec session in privsep mode: ask the monitor to spawn
/// the session helper as the admin, then proxy framed channel
/// bytes. The worker spawns nothing and holds no admin credential.
pub(crate) fn spawn_privsep_session(
    handler: &mut Handler,
    channel_id: ChannelId,
    kind: ProcessKind,
    handle: Handle,
) -> Result<(), String> {
    let auth = handler.auth.clone().ok_or("not authenticated")?;
    let (session_kind, command) = match kind {
        ProcessKind::Shell => (SessionKind::Shell, None),
        ProcessKind::Exec(command) => {
            if command.is_empty() || command.len() > 32 * 1024 || command.contains('\0') {
                return Err("invalid exec command".into());
            }
            (SessionKind::Exec, Some(command))
        }
    };
    let (term, cols, rows) = match &handler.pty {
        Some(pty) => {
            if !handler.state.config.allow_pty || !auth.restrictions.allow_pty {
                return Err("pty not permitted for this key".into());
            }
            (Some(pty.term.clone()), pty.cols, pty.rows)
        }
        None => (None, 0, 0),
    };
    let ipc = handler.state.privsep.clone().ok_or("privsep IPC missing")?;
    let socket =
        ipc.session_request(session_kind, command, term, cols, rows, client_env(handler))?;
    bridge_framed(handler, channel_id, handle, socket)
}

/// SFTP in privsep mode: the helper runs the native SFTP server
/// as the admin; channel bytes proxy raw (SFTP is its own
/// framing, confined to the admin home by the helper).
pub(crate) fn spawn_privsep_sftp(
    handler: &mut Handler,
    channel_id: ChannelId,
    handle: Handle,
) -> Result<(), String> {
    if handler.auth.is_none() {
        return Err("not authenticated".into());
    }
    if handler
        .channel
        .as_ref()
        .is_some_and(|channel| channel.process_started)
    {
        return Err("process already started on this connection".into());
    }
    // Fail before asking the monitor for a helper if the handle
    // the bridge must read is somehow gone; a failed request
    // otherwise leaves it in place for a retry.
    if handler.channel_handle.is_none() {
        return Err("channel handle missing".into());
    }
    let ipc = handler.state.privsep.clone().ok_or("privsep IPC missing")?;
    let socket = ipc.session_request(SessionKind::Sftp, None, None, 0, 0, client_env(handler))?;
    bridge_raw(handler, channel_id, handle, socket)
}

fn bridge_framed(
    handler: &mut Handler,
    channel_id: ChannelId,
    handle: Handle,
    socket: UnixStream,
) -> Result<(), String> {
    // Stdin comes from the russh Channel queue via
    // `spawn_input_reader`, not Handler::data: the receive
    // window then throttles a client piping faster than the
    // helper's child drains, instead of a fixed input budget
    // disconnecting it mid-transfer. The handle is taken only
    // at the end, after every fallible step here, so a failure
    // leaves it in place for a retry on the same channel.
    if handler.channel_handle.is_none() {
        return Err("channel handle missing".into());
    }
    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE_CHUNKS);
    let writer = Arc::new(Mutex::new(
        socket
            .try_clone()
            .map_err(|error| format!("session socket clone: {error}"))?,
    ));
    let input_writer = Arc::clone(&writer);
    std::thread::spawn(move || {
        while let Some(chunk) = input_rx.blocking_recv() {
            let mut failed = false;
            for piece in chunk.chunks(MAX_SESSION_CHUNK) {
                let Ok(mut stream) = input_writer.lock() else {
                    failed = true;
                    break;
                };
                if write_session_frame(&mut *stream, &SessionFrame::Data(piece.to_vec())).is_err() {
                    failed = true;
                    break;
                }
            }
            if failed {
                break;
            }
        }
        // Queue drained and closed (client half-close, via the
        // reader task dropping the sole sender): tell the
        // helper its stdin is at EOF.
        if let Ok(mut stream) = input_writer.lock() {
            let _ = write_session_frame(&mut *stream, &SessionFrame::Eof);
        }
    });
    let (frame_tx, mut frame_rx) = mpsc::channel::<SessionFrame>(16);
    let mut reader = socket
        .try_clone()
        .map_err(|error| format!("session socket clone: {error}"))?;
    std::thread::spawn(move || {
        while let Ok(Some(frame)) = read_session_frame(&mut reader) {
            let is_exit = matches!(frame, SessionFrame::Exit(_));
            if frame_tx.blocking_send(frame).is_err() || is_exit {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut exit_status = 1u32;
        while let Some(frame) = frame_rx.recv().await {
            match frame {
                SessionFrame::Data(bytes) => {
                    if handle.data(channel_id, bytes).await.is_err() {
                        break;
                    }
                }
                SessionFrame::Stderr(bytes) => {
                    if handle.extended_data(channel_id, 1, bytes).await.is_err() {
                        break;
                    }
                }
                SessionFrame::Exit(code) => {
                    exit_status = u32::try_from(code).unwrap_or(1);
                    break;
                }
                _ => {}
            }
        }
        let _ = handle.exit_status_request(channel_id, exit_status).await;
        let _ = handle.eof(channel_id).await;
        let _ = handle.close(channel_id).await;
    });
    handler.channel = Some(ChannelState {
        id: channel_id,
        kill: Box::new(ShutdownKiller(socket.try_clone().ok())),
        master_pty: None,
        process_started: true,
        session_writer: Some(writer),
    });
    handler.spawn_input_reader(input_tx)
}

fn bridge_raw(
    handler: &mut Handler,
    channel_id: ChannelId,
    handle: Handle,
    socket: UnixStream,
) -> Result<(), String> {
    let mut input_socket = socket
        .try_clone()
        .map_err(|error| format!("session socket clone: {error}"))?;
    // SFTP input comes from the russh Channel queue, not
    // Handler::data: russh refills the receive window only as
    // this queue is read, so when the helper (or the disk under
    // it) is slower than the client, the reader task blocks on
    // the bounded handoff, stops reading, and the window
    // throttles the client instead of a fixed input budget
    // disconnecting it and truncating large puts. Unread data
    // is bounded by the window plus this handoff. The reader
    // owns the handoff's sole sender, so client half-close
    // closes the drained handoff and the writer thread below
    // half-closes the helper socket.
    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE_CHUNKS);
    std::thread::spawn(move || {
        while let Some(chunk) = input_rx.blocking_recv() {
            if input_socket.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = input_socket.shutdown(std::net::Shutdown::Write);
    });
    let (output_tx, mut output_rx) = mpsc::channel::<Vec<u8>>(16);
    let mut reader = socket
        .try_clone()
        .map_err(|error| format!("session socket clone: {error}"))?;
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
    tokio::spawn(async move {
        while let Some(chunk) = output_rx.recv().await {
            if handle.data(channel_id, chunk).await.is_err() {
                break;
            }
        }
        let _ = handle.eof(channel_id).await;
        let _ = handle.close(channel_id).await;
    });
    handler.channel = Some(ChannelState {
        id: channel_id,
        kill: Box::new(ShutdownKiller(socket.try_clone().ok())),
        master_pty: None,
        process_started: true,
        session_writer: None,
    });
    // Last, after every fallible step above: taking the handle
    // earlier would burn the client's retry on a bridge failure.
    handler.spawn_input_reader(input_tx)
}

pub(crate) fn send_resize(writer: &Arc<Mutex<UnixStream>>, cols: u32, rows: u32) {
    // Client window-change values are untrusted u32s; clamp into
    // the frame's 1..=65535 wire range so SessionFrame::decode
    // on the helper side never rejects a resize this side sent
    // (a decode error there ends the session input loop). The
    // helper applies its tighter PTY clamp on receipt.
    let cols = cols.clamp(1, u32::from(u16::MAX));
    let rows = rows.clamp(1, u32::from(u16::MAX));
    if let Ok(mut stream) = writer.lock() {
        let _ = write_session_frame(&mut *stream, &SessionFrame::Resize { cols, rows });
    }
}

pub(crate) fn send_signal(writer: &Arc<Mutex<UnixStream>>, signal: russh::Sig) {
    let name = match signal {
        russh::Sig::INT => "INT",
        russh::Sig::TERM => "TERM",
        russh::Sig::HUP => "HUP",
        _ => return,
    };
    if let Ok(mut stream) = writer.lock() {
        let _ = write_session_frame(&mut *stream, &SessionFrame::Signal(name.to_string()));
    }
}

// ------------------------------------------------------------- monitor

fn resolve_worker_account(
    config: &BetaConfig,
    admin: &Account,
    allow_unprivileged: bool,
    euid: u32,
) -> Result<Account, String> {
    if allow_unprivileged && euid != 0 {
        log(
            "privsep_unprivileged_monitor",
            "WARNING: test-only mode, worker/session share the monitor uid; \
             no privilege separation is in effect",
        );
        return Ok(admin.clone());
    }
    let worker = if !config.privsep_worker_user.is_empty() {
        lookup_account(&config.privsep_worker_user)?
    } else if let Ok(account) = lookup_account("oxidation-ssh") {
        account
    } else {
        lookup_account("nobody")?
    };
    if worker.uid == 0 {
        return Err("privsep worker account must not be root".into());
    }
    if worker.uid == admin.uid {
        return Err("privsep worker account must differ from the admin account".into());
    }
    Ok(worker)
}

/// Monitor state: root (or the explicit test-only unprivileged
/// escape hatch), config/host key owned by root or admin at 0600,
/// worker account resolved and distinct from the admin.
pub(crate) fn load_monitor_state(
    config_path: &Path,
    allow_unprivileged: bool,
) -> Result<State, String> {
    let euid = effective_uid()?;
    if euid != 0 && !allow_unprivileged {
        return Err(
            "privsep monitor must run as root so worker/session uid drops are real \
             (--privsep-allow-unprivileged-monitor is a test-only escape hatch)"
                .into(),
        );
    }
    let config_bytes =
        check_file_owned_by(config_path, &[0, euid], 0o600, "config").or_else(|_| {
            // Pure firstboot writes the config admin-owned; accept
            // that while the monitor is root (worker still cannot
            // read it). Root ownership is the migration target.
            let text =
                std::fs::read_to_string(config_path).map_err(|error| format!("config: {error}"))?;
            let parsed = BetaConfig::parse(&text)?;
            let admin = lookup_account(&parsed.admin_user)?;
            check_file_owned_by(config_path, &[0, admin.uid], 0o600, "config")
        })?;
    if config_bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err("config file too large".into());
    }
    let config_text = String::from_utf8(config_bytes).map_err(|_| "config is not UTF-8")?;
    let config = BetaConfig::parse(&config_text)?;
    let account = lookup_account(&config.admin_user)?;
    if account.uid < 1000 {
        return Err("admin_user is a system account".into());
    }
    check_dir(&account.home, account.uid, "home directory")?;
    let shells = std::fs::read_to_string("/etc/shells").unwrap_or_default();
    let shell_text = account.shell.to_string_lossy().to_string();
    if !account.shell.is_absolute()
        || !shells.lines().any(|line| line.trim() == shell_text)
        || !account.shell.exists()
    {
        return Err("admin shell is not listed in /etc/shells".into());
    }
    let host_key_bytes =
        check_file_owned_by(&config.host_key, &[0, account.uid], 0o600, "host key")?;
    let host_key =
        PrivateKey::from_openssh(&host_key_bytes).map_err(|error| format!("host key: {error}"))?;
    if host_key.is_encrypted() {
        return Err("host key is passphrase-encrypted; privsep needs an unencrypted Ed25519 host key (mode 0600)".into());
    }
    if host_key.algorithm() != Algorithm::Ed25519 {
        return Err(format!(
            "host key algorithm {} is not ssh-ed25519",
            host_key.algorithm()
        ));
    }
    let host_fingerprint = host_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let authorized_keys_path = config
        .authorized_keys
        .clone()
        .unwrap_or_else(|| account.home.join(".ssh/authorized_keys"));
    let worker_account = resolve_worker_account(&config, &account, allow_unprivileged, euid)?;
    let penalties = Arc::new(oxidation_ssh::penalty::Penalties::new(
        oxidation_ssh::penalty::PenaltyConfig {
            threshold: config.penalty_threshold,
            subnet_threshold: config.penalty_subnet_threshold,
            base_ban_secs: config.penalty_base_ban_secs,
            max_ban_secs: config.penalty_max_ban_secs,
            ..oxidation_ssh::penalty::PenaltyConfig::default()
        },
    ));
    let (audit, audit_file) = super::open_audit(&config)?;
    Ok(State {
        config,
        account,
        host_key,
        host_fingerprint,
        authorized_keys_path,
        penalties,
        audit,
        audit_file,
        worker_account: Some(worker_account),
        host_key_bytes,
        privsep: None,
        config_path: config_path.to_path_buf(),
    })
}

pub(crate) fn run_monitor(state: Arc<State>, address: SocketAddr) -> Result<(), String> {
    let listener =
        TcpListener::bind(address).map_err(|error| format!("cannot bind {address}: {error}"))?;
    let worker = state
        .worker_account
        .as_ref()
        .ok_or("worker account missing")?;
    log(
        "privsep_monitor",
        &format!(
            "address={address} monitor_uid={} worker={}({}) session_user={}({}) \
             require_signature={}",
            effective_uid().unwrap_or(u32::MAX),
            worker.name,
            worker.uid,
            state.account.name,
            state.account.uid,
            state.config.privsep_require_signature,
        ),
    );
    let authorized = state.load_authorized_keys()?;
    let auth = Arc::new(Mutex::new(MonitorAuth::new(
        &authorized,
        state.account.name.clone(),
        state.account.uid,
        state.account.gid,
        state.account.home.clone(),
        state.config.privsep_require_signature,
    )?));
    let caps = oxidation_ssh::caps::ConnectionCaps::default();
    let counter = AtomicU64::new(1);
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(error) => {
                log("accept_error", &format!("error={error}"));
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Some(guard) = caps.try_acquire(peer.ip()) else {
            log(
                "connection_refused",
                &format!("peer={peer} reason=connection-cap"),
            );
            continue;
        };
        let conn_id =
            (u64::from(std::process::id()) << 32) | counter.fetch_add(1, Ordering::SeqCst);
        let state = Arc::clone(&state);
        let auth = Arc::clone(&auth);
        std::thread::spawn(move || {
            let _guard = guard;
            handle_monitor_conn(&state, &auth, stream, peer, conn_id);
        });
    }
}

struct PendingSession {
    token: String,
    allow_pty: bool,
    forced_command: Option<String>,
    fingerprint: String,
}

/// SELinux domains for the privsep split (Pure policy,
/// selinux/pure/policy.conf): the pre-auth worker gets no
/// crown-jewel file access, the session helper runs the shell
/// in the same admin_t domain as a console login.
const WORKER_CONTEXT: &str = "system_u:system_r:ssh_worker_t";
const SESSION_CONTEXT: &str = "user_u:user_r:admin_t";

fn spawn_child(
    args: &[&str],
    stdin: Stdio,
    stdout: Stdio,
    env: &[(String, String)],
    cwd: &Path,
    drop_to: Option<&Account>,
    selinux_context: &str,
) -> Result<Child, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("cannot locate own executable: {error}"))?;
    let mut command = Command::new(exe);
    // Trampoline through --selinux-exec so setexeccon happens in
    // the child, not the monitor (attr/exec would otherwise leak
    // into the monitor's next spawn). Without a loaded policy the
    // trampoline logs and execs anyway in permissive alpha; under
    // enforcing a failed transition fails the spawn.
    command
        .arg("--selinux-exec")
        .arg(selinux_context)
        .arg("--")
        .args(args)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(Stdio::inherit())
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir(cwd);
    if let Some(account) = drop_to {
        if effective_uid()? == 0 {
            // std applies setgroups(0) + setgid + setuid before
            // exec; failure to drop fails the spawn, never runs
            // with monitor credentials.
            command.gid(account.gid);
            command.uid(account.uid);
        } else if account.uid != effective_uid()? {
            return Err("monitor is not root and cannot drop to the target uid".into());
        }
    }
    command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", args.join(" ")))
}

fn handle_monitor_conn(
    state: &Arc<State>,
    auth: &Arc<Mutex<MonitorAuth>>,
    stream: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
) {
    // Penalty gate in the monitor, before any worker exists.
    if let Err(retry_after) = state.penalties.check(peer.ip(), now_unix()) {
        state.audit(
            "penalty_refused",
            &peer.to_string(),
            "",
            "",
            &format!("retry_after_secs={retry_after}"),
        );
        return;
    }
    let worker = match &state.worker_account {
        Some(worker) => worker.clone(),
        None => return,
    };
    let (mut ipc, ipc_worker) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(error) => {
            log("privsep_socketpair_failed", &format!("error={error}"));
            return;
        }
    };
    let config_arg = state.config_path.to_string_lossy().to_string();
    let mut worker_child = match spawn_child(
        &["--privsep-worker", "--config", &config_arg],
        Stdio::from(std::os::fd::OwnedFd::from(stream)),
        Stdio::from(std::os::fd::OwnedFd::from(ipc_worker)),
        &WORKER_ENV
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>(),
        Path::new("/"),
        Some(&worker),
        WORKER_CONTEXT,
    ) {
        Ok(child) => child,
        Err(error) => {
            log(
                "privsep_worker_spawn_failed",
                &format!("peer={peer} error={error}"),
            );
            return;
        }
    };
    let nonce = match random_hex(32) {
        Ok(nonce) => nonce,
        Err(error) => {
            log("privsep_nonce_failed", &format!("error={error}"));
            let _ = worker_child.kill();
            return;
        }
    };
    let deadline = now_unix().saturating_add(state.config.auth_timeout_secs);
    let init = IpcMessage::Init {
        conn_id,
        nonce: nonce.clone(),
        deadline_unix: deadline,
        peer: peer.to_string(),
        admin_user: state.account.name.clone(),
        admin_uid: state.account.uid,
        admin_gid: state.account.gid,
        admin_home: state.account.home.clone(),
        admin_shell: state.account.shell.clone(),
        worker_uid: worker.uid,
        host_key_hex: hex_encode(&state.host_key_bytes),
        allow_pty: state.config.allow_pty,
        sftp_enabled: state.config.sftp_enabled,
        profile_pure: state.config.profile == Profile::Pure,
        max_auth_attempts: state.config.max_auth_attempts,
        auth_timeout_secs: state.config.auth_timeout_secs,
        idle_timeout_secs: state.config.idle_timeout_secs,
        max_session_secs: state.config.max_session_secs,
    };
    if write_message(&mut ipc, &init).is_err() {
        let _ = worker_child.kill();
        let _ = worker_child.wait();
        return;
    }
    log(
        "privsep_connection",
        &format!(
            "peer={peer} conn={conn_id} worker_pid={} worker_uid={}",
            worker_child.id(),
            worker.uid
        ),
    );

    let mut pending: Option<PendingSession> = None;
    let mut helper_child: Option<Child> = None;
    let mut authed = false;
    let mut attempts = 0usize;
    let mut signed_failures = 0usize;
    let mut probe_failed = false;

    loop {
        let message = match read_message(&mut ipc) {
            Ok(Some(message)) => message,
            Ok(None) => break,
            Err(error) => {
                log(
                    "privsep_ipc_error",
                    &format!("peer={peer} conn={conn_id} error={error}"),
                );
                break;
            }
        };
        match message {
            IpcMessage::Probe { fingerprint } => {
                attempts += 1;
                let authorized = match state.load_authorized_keys() {
                    Ok(keys) => auth
                        .lock()
                        .map(|auth| auth.probe(&keys, &fingerprint, Some(peer.ip()), now_unix()))
                        .unwrap_or(false),
                    Err(_) => false,
                };
                if write_message(&mut ipc, &IpcMessage::ProbeReply { authorized }).is_err() {
                    break;
                }
            }
            IpcMessage::Evidence {
                ref fingerprint, ..
            } => {
                attempts += 1;
                let decision =
                    decide_in_monitor(state, auth, &message, conn_id, &nonce, peer.ip(), deadline);
                match decision {
                    Ok((allow_pty, forced_command)) => {
                        authed = true;
                        state.penalties.record_success(peer.ip(), now_unix());
                        state.audit(
                            "auth_accept",
                            &peer.to_string(),
                            &state.account.name,
                            "publickey",
                            &format!("identity={fingerprint} via=privsep-monitor"),
                        );
                        let token = random_hex(32).unwrap_or_default();
                        pending = Some(PendingSession {
                            token: token.clone(),
                            allow_pty,
                            forced_command: forced_command.clone(),
                            fingerprint: fingerprint.clone(),
                        });
                        let reply = IpcMessage::Decision {
                            approved: true,
                            reason: "ok".into(),
                            allow_pty,
                            forced_command,
                            session_token: Some(token),
                        };
                        if write_message(&mut ipc, &reply).is_err() {
                            break;
                        }
                    }
                    Err(reason) => {
                        signed_failures += 1;
                        record_penalty_failure(state, peer, "publickey");
                        state.audit(
                            "auth_reject",
                            &peer.to_string(),
                            &state.account.name,
                            "publickey",
                            &format!("reason={reason} via=privsep-monitor"),
                        );
                        let reply = IpcMessage::Decision {
                            approved: false,
                            reason,
                            allow_pty: false,
                            forced_command: None,
                            session_token: None,
                        };
                        if write_message(&mut ipc, &reply).is_err() {
                            break;
                        }
                    }
                }
            }
            IpcMessage::AuthFailure { signed } => {
                attempts += 1;
                if signed {
                    signed_failures += 1;
                    record_penalty_failure(state, peer, "auth");
                } else {
                    probe_failed = true;
                }
            }
            IpcMessage::SessionRequest {
                session_token,
                kind,
                command,
                term,
                cols,
                rows,
                env,
            } => {
                let Some(session) = pending.take() else {
                    let _ = write_message(
                        &mut ipc,
                        &IpcMessage::SessionReply {
                            approved: false,
                            reason: "no approved session pending".into(),
                        },
                    );
                    continue;
                };
                if !ct_eq(&session.token, &session_token) {
                    log(
                        "privsep_session_token_mismatch",
                        &format!("peer={peer} conn={conn_id}"),
                    );
                    let _ = write_message(
                        &mut ipc,
                        &IpcMessage::SessionReply {
                            approved: false,
                            reason: "session token mismatch".into(),
                        },
                    );
                    break;
                }
                match spawn_session_helper(
                    state, &session, kind, command, term, cols, rows, &env, peer,
                ) {
                    Ok((child, data_socket)) => {
                        helper_child = Some(child);
                        state.audit(
                            "session_start",
                            &peer.to_string(),
                            &state.account.name,
                            kind.as_str(),
                            &format!(
                                "identity={} session_uid={}",
                                session.fingerprint, state.account.uid
                            ),
                        );
                        if write_message(
                            &mut ipc,
                            &IpcMessage::SessionReply {
                                approved: true,
                                reason: "ok".into(),
                            },
                        )
                        .is_err()
                            || send_fd(&ipc, data_socket.as_fd()).is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        log(
                            "privsep_session_spawn_failed",
                            &format!("peer={peer} error={error}"),
                        );
                        let _ = write_message(
                            &mut ipc,
                            &IpcMessage::SessionReply {
                                approved: false,
                                reason: error,
                            },
                        );
                    }
                }
            }
            other => {
                // Wrong-direction message: a worker sending a
                // Decision/SessionReply/Init is trying to approve
                // itself. Kill the connection, audit it.
                state.audit(
                    "session_reject",
                    &peer.to_string(),
                    "",
                    "",
                    &format!("reason=privsep-forged-message verb={}", verb_of(&other)),
                );
                log(
                    "privsep_forged_message",
                    &format!("peer={peer} conn={conn_id} verb={}", verb_of(&other)),
                );
                break;
            }
        }
    }

    if !authed {
        if attempts == 0 {
            let outcome = state.penalties.record_pre_auth_drop(peer.ip(), now_unix());
            audit_ban(state, peer, outcome);
        } else if probe_failed && signed_failures == 0 {
            record_penalty_failure(state, peer, "session-failure");
        }
    }
    drop(ipc);
    let _ = worker_child.kill();
    let _ = worker_child.wait();
    if let Some(mut helper) = helper_child {
        let _ = helper.kill();
        let _ = helper.wait();
    }
    log(
        "privsep_session_end",
        &format!("peer={peer} conn={conn_id} authed={authed} attempts={attempts}"),
    );
}

fn verb_of(message: &IpcMessage) -> &'static str {
    match message {
        IpcMessage::Init { .. } => "init",
        IpcMessage::Probe { .. } => "probe",
        IpcMessage::ProbeReply { .. } => "probe-reply",
        IpcMessage::Evidence { .. } => "evidence",
        IpcMessage::Decision { .. } => "decision",
        IpcMessage::AuthFailure { .. } => "auth-failure",
        IpcMessage::SessionRequest { .. } => "session-request",
        IpcMessage::SessionReply { .. } => "session-reply",
        IpcMessage::SessionSpecMsg { .. } => "session-spec",
    }
}

fn audit_ban(state: &State, peer: SocketAddr, outcome: PenaltyOutcome) {
    if let PenaltyOutcome::IpBanned { secs } | PenaltyOutcome::SubnetBanned { secs } = outcome {
        state.audit(
            "penalty_ban",
            &peer.to_string(),
            "",
            "session-failure",
            &format!("ban_secs={secs}"),
        );
    }
}

fn record_penalty_failure(state: &State, peer: SocketAddr, method: &str) {
    let outcome = state.penalties.record_failure(peer.ip(), now_unix());
    if let PenaltyOutcome::IpBanned { secs } | PenaltyOutcome::SubnetBanned { secs } = outcome {
        state.audit(
            "penalty_ban",
            &peer.to_string(),
            "",
            method,
            &format!("ban_secs={secs}"),
        );
    }
}

fn decide_in_monitor(
    state: &State,
    auth: &Arc<Mutex<MonitorAuth>>,
    evidence: &IpcMessage,
    conn_id: u64,
    nonce: &str,
    peer: IpAddr,
    deadline: u64,
) -> Result<(bool, Option<String>), String> {
    let authorized = state
        .load_authorized_keys()
        .map_err(|error| format!("authorized-keys-unusable:{error}"))?;
    let mut auth = auth
        .lock()
        .map_err(|_| "monitor auth lock poisoned".to_string())?;
    auth.refresh(&authorized)?;
    let banned = state.penalties.check(peer, now_unix()).is_err();
    let (_spec, restrictions) = auth
        .decide_evidence(
            &authorized,
            evidence,
            conn_id,
            nonce,
            peer,
            banned,
            now_unix(),
            deadline,
        )
        .map_err(|reason| format!("{reason:?}"))?;
    Ok((restrictions.allow_pty, restrictions.forced_command))
}

/// Monitor-constructed session environment. Client values pass
/// only through the allowlist with bounded, control-free values;
/// everything else the worker sent is dropped here.
fn session_env_monitor(
    state: &State,
    client_env: &[(String, String)],
    peer: SocketAddr,
    original_command: Option<&str>,
) -> Vec<(String, String)> {
    let account = &state.account;
    let mut env = vec![
        ("HOME".into(), account.home.to_string_lossy().into_owned()),
        ("USER".into(), account.name.clone()),
        ("LOGNAME".into(), account.name.clone()),
        ("SHELL".into(), account.shell.to_string_lossy().into_owned()),
        ("PATH".into(), SAFE_PATH.into()),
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
    let port = super::profile_port(&state.config);
    env.push((
        "SSH_CLIENT".into(),
        format!("{} {} {}", peer.ip(), peer.port(), port),
    ));
    env.push((
        "SSH_CONNECTION".into(),
        format!("{} {} 0.0.0.0 {}", peer.ip(), peer.port(), port),
    ));
    if let Some(command) = original_command {
        env.push(("SSH_ORIGINAL_COMMAND".into(), command.to_string()));
    }
    env
}

#[allow(clippy::too_many_arguments)]
fn spawn_session_helper(
    state: &State,
    session: &PendingSession,
    kind: SessionKind,
    command: Option<String>,
    term: Option<String>,
    cols: u32,
    rows: u32,
    client_env: &[(String, String)],
    peer: SocketAddr,
) -> Result<(Child, UnixStream), String> {
    if term.is_some() && (!state.config.allow_pty || !session.allow_pty) {
        return Err("pty not permitted for this key".into());
    }
    if let Some(term) = &term {
        if !valid_term(term) {
            return Err("invalid terminal type".into());
        }
    }
    if kind == SessionKind::Sftp && !state.config.sftp_enabled {
        return Err("sftp disabled".into());
    }
    if kind == SessionKind::Sftp && session.forced_command.is_some() {
        return Err("forced-command keys get no subsystem".into());
    }
    let (effective_command, original) = match (&session.forced_command, &command) {
        (Some(forced), original) => (Some(forced.clone()), original.as_deref()),
        (None, command) => (command.clone(), None),
    };
    if kind == SessionKind::Exec {
        match &effective_command {
            Some(command)
                if !command.is_empty() && command.len() <= 32 * 1024 && !command.contains('\0') => {
            }
            _ => return Err("invalid exec command".into()),
        }
    }
    let env = session_env_monitor(state, client_env, peer, original);
    let (data_socket, helper_socket) =
        UnixStream::pair().map_err(|error| format!("session socketpair: {error}"))?;
    let helper_stdin = helper_socket
        .try_clone()
        .map_err(|error| format!("session socket clone: {error}"))?;
    let child = spawn_child(
        &["--privsep-session"],
        Stdio::from(std::os::fd::OwnedFd::from(helper_stdin)),
        Stdio::from(std::os::fd::OwnedFd::from(helper_socket)),
        &env,
        &state.account.home,
        Some(&state.account),
        SESSION_CONTEXT,
    )?;
    let spec = IpcMessage::SessionSpecMsg {
        kind,
        command: effective_command,
        user: state.account.name.clone(),
        uid: state.account.uid,
        gid: state.account.gid,
        home: state.account.home.clone(),
        shell: state.account.shell.clone(),
        term,
        cols,
        rows,
        env,
    };
    let mut writer = data_socket
        .try_clone()
        .map_err(|error| format!("session socket clone: {error}"))?;
    write_message(&mut writer, &spec).map_err(|error| format!("session spec write: {error}"))?;
    Ok((child, data_socket))
}

// -------------------------------------------------------------- worker

pub(crate) fn run_worker(config_path: &Path) -> Result<(), String> {
    // IPC is stdout (socketpair to the monitor); the client socket
    // is stdin. Logs go to stderr, inherited from the monitor.
    let ipc_stream = UnixStream::from(
        std::io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|error| format!("cannot dup IPC fd: {error}"))?,
    );
    let _ = ipc_stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut ipc_reader = ipc_stream
        .try_clone()
        .map_err(|error| format!("cannot clone IPC socket: {error}"))?;
    let init = read_message(&mut ipc_reader)?
        .ok_or_else(|| "monitor closed IPC before Init".to_string())?;
    let IpcMessage::Init {
        conn_id,
        nonce,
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
        ..
    } = init
    else {
        return Err("first monitor message was not Init".into());
    };
    let euid = effective_uid()?;
    if euid != worker_uid {
        return Err(format!(
            "worker uid mismatch: euid={euid} expected={worker_uid} (refusing to serve)"
        ));
    }
    if euid == 0 {
        return Err("worker must never run as root".into());
    }
    // No setuid binary the worker might exec can regain privilege.
    let _ = rustix::thread::set_no_new_privs(true);
    let host_key_bytes = hex_decode(&host_key_hex)?;
    let host_key = PrivateKey::from_openssh(&host_key_bytes)
        .map_err(|error| format!("host key from monitor: {error}"))?;
    let host_fingerprint = host_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let config = BetaConfig {
        admin_user: admin_user.clone(),
        allow_pty,
        sftp_enabled,
        profile: if profile_pure {
            Profile::Pure
        } else {
            Profile::Beta
        },
        max_auth_attempts,
        auth_timeout_secs,
        idle_timeout_secs,
        max_session_secs,
        ..BetaConfig::default()
    };
    let state = Arc::new(State {
        config,
        account: Account {
            name: admin_user,
            uid: admin_uid,
            gid: admin_gid,
            home: admin_home,
            shell: admin_shell,
        },
        host_key,
        host_fingerprint,
        authorized_keys_path: PathBuf::from("/nonexistent/authorized_keys"),
        penalties: Arc::new(oxidation_ssh::penalty::Penalties::new(
            oxidation_ssh::penalty::PenaltyConfig::default(),
        )),
        audit: Arc::new(oxidation_ssh::audit::AuditChain::new()),
        audit_file: None,
        worker_account: None,
        host_key_bytes: Vec::new(),
        privsep: Some(Arc::new(WorkerIpc {
            stream: Mutex::new(ipc_stream),
            conn_id,
            nonce,
            session_token: Mutex::new(None),
        })),
        config_path: config_path.to_path_buf(),
    });
    // The russh config is built from state in run_connection; make
    // sure it is constructible before accepting the client socket.
    let _ = russh_config(&state);
    let client = socket_from_fd(std::io::stdin().as_fd())
        .map_err(|error| format!("stdin is not an accepted TCP socket: {error}"))?;
    let peer_addr: SocketAddr = peer
        .parse()
        .map_err(|_| format!("bad peer address from monitor: {peer}"))?;
    client
        .set_nonblocking(true)
        .map_err(|error| format!("cannot set client socket nonblocking: {error}"))?;
    let _ = client.set_nodelay(true);
    log(
        "privsep_worker",
        &format!("peer={peer_addr} conn={conn_id} worker_uid={euid}"),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start runtime: {error}"))?;
    // Sandbox after runtime construction (tokio driver setup
    // probes syscalls the allowlist rightly denies) but before
    // block_on and before any client byte is read: Landlock
    // deny-all + seccomp allowlist. Fail closed. Threads spawned
    // from here (bridge, blocking pool) inherit both layers.
    let sandbox = oxidation_ssh::sandbox::apply_worker_sandbox()
        .map_err(|error| format!("worker sandbox: {error} (refusing to serve)"))?;
    log(
        "privsep_worker_sandbox",
        &format!(
            "peer={peer_addr} conn={conn_id} landlock={} seccomp_syscalls={}",
            sandbox.landlock, sandbox.seccomp_syscalls
        ),
    );
    runtime.block_on(async move {
        let stream = match tokio::net::TcpStream::from_std(client) {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("oxidation-ssh-beta worker: cannot register client socket: {error}");
                return;
            }
        };
        run_connection(state, stream, Some(peer_addr)).await;
    });
    Ok(())
}

// -------------------------------------------------------- session helper

pub(crate) fn run_session_helper() -> Result<(), String> {
    let data = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|error| format!("cannot dup session fd: {error}"))?,
    );
    let mut reader = data
        .try_clone()
        .map_err(|error| format!("cannot clone session socket: {error}"))?;
    let spec = read_message(&mut reader)?
        .ok_or_else(|| "monitor closed session socket before spec".to_string())?;
    let IpcMessage::SessionSpecMsg {
        kind,
        command,
        user,
        uid,
        home,
        shell,
        term,
        cols,
        rows,
        env,
        ..
    } = spec
    else {
        return Err("first session message was not a spec".into());
    };
    let euid = effective_uid()?;
    if euid != uid {
        return Err(format!(
            "session uid mismatch: euid={euid} expected={uid} (refusing to serve)"
        ));
    }
    if euid == 0 {
        return Err("session must never run as root".into());
    }
    std::env::set_current_dir(&home).map_err(|error| format!("cannot chdir to home: {error}"))?;
    log(
        "privsep_session",
        &format!("user={user} uid={euid} kind={}", kind.as_str()),
    );
    match kind {
        SessionKind::Sftp => run_sftp_helper(&home, data),
        SessionKind::Shell | SessionKind::Exec => {
            let args: Vec<String> = match &command {
                Some(command) => vec!["-c".into(), command.clone()],
                None => vec!["-l".into()],
            };
            match term {
                Some(term) => run_pty_helper(&shell, &args, &env, &home, &term, cols, rows, data),
                None => run_piped_helper(&shell, &args, &env, &home, data),
            }
        }
    }
}

fn run_sftp_helper(home: &Path, mut data: UnixStream) -> Result<(), String> {
    let mut server = SftpServer::new(home).map_err(|error| format!("sftp root: {error}"))?;
    // Kernel confinement behind the server's own path checks,
    // before any client-controlled SFTP byte is read: Landlock
    // home-only (no execute) + SFTP file syscall allowlist.
    // Fail closed: no sandbox, no SFTP session.
    let sandbox = oxidation_ssh::sandbox::apply_sftp_sandbox(server.root())
        .map_err(|error| format!("sftp sandbox: {error} (refusing to serve)"))?;
    log(
        "privsep_session_sandbox",
        &format!(
            "kind=sftp profile={} landlock={} seccomp_syscalls={}",
            sandbox.profile, sandbox.landlock, sandbox.seccomp_syscalls
        ),
    );
    let mut buffer = [0u8; 8192];
    loop {
        match data.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => {
                let response = server.feed(&buffer[..read]);
                if !response.is_empty() && data.write_all(&response).is_err() {
                    return Ok(());
                }
                if server.broken {
                    return Ok(());
                }
            }
            Err(_) => return Ok(()),
        }
    }
}

fn framed_writer(data: &UnixStream) -> Result<Arc<Mutex<UnixStream>>, String> {
    Ok(Arc::new(Mutex::new(data.try_clone().map_err(|error| {
        format!("session socket clone: {error}")
    })?)))
}

fn send_frame(writer: &Arc<Mutex<UnixStream>>, frame: &SessionFrame) {
    if let Ok(mut stream) = writer.lock() {
        let _ = write_session_frame(&mut *stream, frame);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pty_helper(
    shell: &Path,
    args: &[String],
    env: &[(String, String)],
    home: &Path,
    term: &str,
    cols: u32,
    rows: u32,
    data: UnixStream,
) -> Result<(), String> {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: rows.clamp(1, 500) as u16,
            cols: cols.clamp(1, 1000) as u16,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| format!("openpty: {error}"))?;
    let mut builder = CommandBuilder::new(shell);
    builder.args(args);
    builder.env_clear();
    for (key, value) in env {
        builder.env(key, value);
    }
    builder.env("TERM", term);
    if let Some(tty_name) = pair.master.tty_name() {
        builder.env("SSH_TTY", tty_name.to_string_lossy().to_string());
    }
    builder.cwd(home);
    let mut child = pair
        .slave
        .spawn_command(builder)
        .map_err(|error| format!("spawn shell: {error}"))?;
    drop(pair.slave);
    // All fd plumbing before the sandbox; proxy threads after
    // it, so they inherit both layers. The shell child is
    // already exec'd and stays fully unconfined.
    let child_pid = match child.process_id() {
        Some(pid) if pid != 0 => pid,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("session child pid unavailable (refusing to serve)".into());
        }
    };
    let killer = Arc::new(Mutex::new(child.clone_killer()));
    let master = Arc::new(Mutex::new(pair.master));
    let writer = framed_writer(&data)?;
    let mut pty_reader = match master.lock() {
        Ok(master) => match master.try_clone_reader() {
            Ok(reader) => reader,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("pty reader: {error}"));
            }
        },
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("pty master lock poisoned".into());
        }
    };
    let pty_writer = master
        .lock()
        .ok()
        .and_then(|master| master.take_writer().ok());
    let mut input_reader = match data.try_clone() {
        Ok(reader) => reader,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("session socket clone: {error}"));
        }
    };
    let sandbox = match oxidation_ssh::sandbox::apply_helper_proxy_sandbox(child_pid) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            // Fail closed: never proxy a session unsandboxed.
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("helper sandbox: {error} (refusing to serve)"));
        }
    };
    log(
        "privsep_session_sandbox",
        &format!(
            "kind=pty profile={} landlock={} seccomp_syscalls={} child_pid={child_pid}",
            sandbox.profile, sandbox.landlock, sandbox.seccomp_syscalls
        ),
    );
    // Output: PTY -> framed Data.
    let output_writer = Arc::clone(&writer);
    let output_thread = std::thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        loop {
            match pty_reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    send_frame(&output_writer, &SessionFrame::Data(buffer[..read].to_vec()));
                }
            }
        }
    });
    // Input: framed Data/Resize/Signal/Eof -> PTY. Resize is
    // the TIOCSWINSZ ioctl the helper profile allows; Signal
    // goes through the pid-filtered kill.
    let input_master = Arc::clone(&master);
    let input_killer = Arc::clone(&killer);
    let input_thread = std::thread::spawn(move || {
        let mut pty_writer = pty_writer;
        loop {
            match read_session_frame(&mut input_reader) {
                Ok(Some(SessionFrame::Data(bytes))) => {
                    if let Some(writer) = &mut pty_writer {
                        if writer.write_all(&bytes).is_err() {
                            break;
                        }
                        let _ = writer.flush();
                    }
                }
                Ok(Some(SessionFrame::Resize { cols, rows })) => {
                    if let Ok(master) = input_master.lock() {
                        let _ = master.resize(PtySize {
                            rows: rows.clamp(1, 500) as u16,
                            cols: cols.clamp(1, 1000) as u16,
                            pixel_width: 0,
                            pixel_height: 0,
                        });
                    }
                }
                Ok(Some(SessionFrame::Signal(_))) => {
                    if let Ok(mut killer) = input_killer.lock() {
                        let _ = killer.kill();
                    }
                }
                Ok(Some(SessionFrame::Eof)) => {
                    pty_writer = None;
                }
                _ => break,
            }
        }
    });
    let status = child.wait().map(|status| status.exit_code()).unwrap_or(1);
    let _ = output_thread.join();
    send_frame(
        &writer,
        &SessionFrame::Exit(i32::try_from(status).unwrap_or(1)),
    );
    drop(data);
    let _ = input_thread.join();
    Ok(())
}

fn run_piped_helper(
    shell: &Path,
    args: &[String],
    env: &[(String, String)],
    home: &Path,
    data: UnixStream,
) -> Result<(), String> {
    let mut command = Command::new(shell);
    command
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir(home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", shell.display()))?;
    let child_pid = child.id();
    // All fd plumbing before the sandbox; proxy threads after
    // it, so they inherit both layers. The shell child is
    // already exec'd and stays fully unconfined.
    let (mut child_stdin, mut child_stdout, mut child_stderr, writer, mut input_reader) = match (
        child.stdin.take(),
        child.stdout.take(),
        child.stderr.take(),
        framed_writer(&data),
        data.try_clone(),
    ) {
        (Some(stdin), Some(stdout), Some(stderr), Ok(writer), Ok(reader)) => {
            (stdin, stdout, stderr, writer, reader)
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("session child pipes unavailable (refusing to serve)".into());
        }
    };
    let sandbox = match oxidation_ssh::sandbox::apply_helper_proxy_sandbox(child_pid) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            // Fail closed: never proxy a session unsandboxed.
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("helper sandbox: {error} (refusing to serve)"));
        }
    };
    log(
        "privsep_session_sandbox",
        &format!(
            "kind=piped profile={} landlock={} seccomp_syscalls={} child_pid={child_pid}",
            sandbox.profile, sandbox.landlock, sandbox.seccomp_syscalls
        ),
    );
    let stdout_writer = Arc::clone(&writer);
    let stdout_thread = std::thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        loop {
            match child_stdout.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    send_frame(&stdout_writer, &SessionFrame::Data(buffer[..read].to_vec()))
                }
            }
        }
    });
    let stderr_writer = Arc::clone(&writer);
    let stderr_thread = std::thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        loop {
            match child_stderr.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => send_frame(
                    &stderr_writer,
                    &SessionFrame::Stderr(buffer[..read].to_vec()),
                ),
            }
        }
    });
    let input_thread = std::thread::spawn(move || {
        loop {
            match read_session_frame(&mut input_reader) {
                Ok(Some(SessionFrame::Data(bytes))) => {
                    if child_stdin.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = child_stdin.flush();
                }
                Ok(Some(SessionFrame::Signal(_))) => {
                    // INT/TERM/HUP terminate the child (same
                    // policy as the single-process daemon), via
                    // the pid-filtered kill the sandbox allows —
                    // no /bin/kill exec, which the sandbox
                    // rightly denies.
                    if let Some(pid) = i32::try_from(child_pid)
                        .ok()
                        .and_then(rustix::process::Pid::from_raw)
                    {
                        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
                    }
                }
                Ok(Some(SessionFrame::Eof)) => {
                    // Child stdin EOF; control frames after this
                    // are not expected, so stop reading.
                    drop(child_stdin);
                    break;
                }
                _ => break,
            }
        }
    });
    let status = child
        .wait()
        .map(|status| status.code().unwrap_or(1))
        .unwrap_or(1);
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    send_frame(&writer, &SessionFrame::Exit(status));
    drop(data);
    let _ = input_thread.join();
    Ok(())
}

#[cfg(test)]
mod penalty_accounting_tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::Handler as RusshHandler;

    use super::*;
    use crate::{Account, Handler, State};

    fn make_handler(privsep: Option<Arc<WorkerIpc>>) -> Handler {
        let config = BetaConfig {
            admin_user: "oxadmin".into(),
            ..BetaConfig::default()
        };
        Handler {
            state: Arc::new(State {
                config,
                account: Account {
                    name: "oxadmin".into(),
                    uid: 1001,
                    gid: 1001,
                    home: PathBuf::from("/nonexistent"),
                    shell: PathBuf::from("/bin/bash"),
                },
                host_key: PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32])),
                host_fingerprint: String::new(),
                authorized_keys_path: PathBuf::from("/nonexistent/authorized_keys"),
                penalties: Arc::new(oxidation_ssh::penalty::Penalties::default()),
                audit: Arc::new(oxidation_ssh::audit::AuditChain::new()),
                audit_file: None,
                worker_account: None,
                host_key_bytes: Vec::new(),
                privsep,
                config_path: PathBuf::from("/nonexistent/config"),
            }),
            peer: Some("127.0.0.1:12345".parse().unwrap()),
            auth: None,
            authed: Arc::new(AtomicBool::new(false)),
            auth_attempts: Arc::new(AtomicUsize::new(0)),
            signed_failures_shared: Arc::new(AtomicUsize::new(0)),
            channel: None,
            channel_handle: None,
            pty: None,
            env: HashMap::new(),
            signed_failures: 0,
            probe_failures: 0,
        }
    }

    fn ipc_pair() -> (Arc<WorkerIpc>, UnixStream) {
        let (worker, monitor) = UnixStream::pair().unwrap();
        (
            Arc::new(WorkerIpc {
                stream: Mutex::new(worker),
                conn_id: 1,
                nonce: "test-nonce".into(),
                session_token: Mutex::new(None),
            }),
            monitor,
        )
    }

    fn auth_none(handler: &mut Handler) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(<Handler as RusshHandler>::auth_none(handler, "oxadmin"))
            .unwrap();
    }

    /// The none-auth reject every client receives first must
    /// register as an unsigned attempt, so a session ending there
    /// is one session failure, not a double-weight pre-auth drop.
    #[test]
    fn none_auth_registers_unsigned_attempt() {
        let mut handler = make_handler(None);
        auth_none(&mut handler);
        assert_eq!(handler.auth_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(handler.probe_failures, 1);
        assert_eq!(handler.signed_failures, 0);
    }

    /// In privsep mode the monitor learns about the none-auth
    /// interaction as an unsigned failure, so its session-end
    /// accounting classifies a none-only session the same way.
    #[test]
    fn none_auth_reports_unsigned_failure_to_monitor() {
        let (ipc, mut monitor) = ipc_pair();
        let mut handler = make_handler(Some(ipc));
        auth_none(&mut handler);
        assert_eq!(
            read_message(&mut monitor).unwrap(),
            Some(IpcMessage::AuthFailure { signed: false })
        );
    }

    /// A signed failure the monitor already recorded (rejected
    /// evidence) must not be reported over IPC again: one failure
    /// counts once toward the threshold. A worker-observed signed
    /// failure (password, certificate) is still reported.
    #[test]
    fn monitor_recorded_signed_failure_is_not_reported_twice() {
        let (ipc, mut monitor) = ipc_pair();
        monitor
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut handler = make_handler(Some(ipc));
        handler
            .reject_signed_recorded_by_monitor("oxadmin", "publickey", "monitor-rejected")
            .unwrap();
        assert_eq!(handler.signed_failures, 1);
        assert!(
            read_message(&mut monitor).is_err(),
            "monitor-recorded failure was reported over IPC again"
        );
        handler
            .reject_signed("oxadmin", "password", "password-auth-disabled")
            .unwrap();
        assert_eq!(handler.signed_failures, 2);
        assert_eq!(
            read_message(&mut monitor).unwrap(),
            Some(IpcMessage::AuthFailure { signed: true })
        );
    }
}
