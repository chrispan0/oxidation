//! Authenticated, opt-in mutations for oxidation-web.
//!
//! Fail-closed by construction: mutations are disabled unless the
//! operator explicitly enables them, enabling requires a configured
//! auth token plus a non-empty exact-match unit allowlist (or the
//! separate update-check opt-in), every request is a dry run unless
//! it carries `dry_run:false` and an exact confirmation phrase, and
//! an audit record must be written before anything executes. There
//! is no shell anywhere in this path: the executor runs a trusted
//! absolute `systemctl`/`bootc` path with a fixed argument vector.

use crate::json_escape;
use crate::probes::valid_unit;
use crate::runner::run;
use std::collections::BTreeSet;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_ALLOWLIST: usize = 64;
pub const MAX_BODY: usize = 4096;
const EXECUTE_MIN_INTERVAL: Duration = Duration::from_secs(2);
/// Pre-authentication denial audit cap: at most this many records per
/// window, process-wide (one fixed-size counter, no per-peer state).
const PREAUTH_AUDIT_MAX: u32 = 20;
const PREAUTH_AUDIT_WINDOW_SECS: u64 = 60;
const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(60);
const OUTPUT_CAP: usize = 16 * 1024;

/// Units that may never be allowlisted, even explicitly. Exact
/// allowlisting is the primary control; this denylist stops an
/// operator from accidentally authorising the dashboard itself or
/// core systemd plumbing whose restart can take the host (or the
/// audit trail) down. Template instances (`foo@bar.service`) and
/// escaped names (containing `:`) are rejected separately: their
/// canonical identity is too easy to misread in an allowlist.
const DENIED_UNITS: &[&str] = &[
    "oxidation-web.service",
    "dbus.service",
    "dbus-helper.service",
    "dbus-broker.service",
    "systemd-journald.service",
    "systemd-logind.service",
    "systemd-udevd.service",
    "systemd-networkd.service",
    "systemd-resolved.service",
    "systemd-timesyncd.service",
    "systemd-tmpfiles-setup.service",
    "polkit.service",
    "init.scope",
];

pub fn unit_allowlistable(unit: &str) -> Result<(), String> {
    if !valid_unit(unit) {
        return Err(format!("invalid service unit {unit:?}"));
    }
    // valid_unit accepts systemd \xHH escapes for read-only queries;
    // mutations stay stricter and refuse them here.
    if unit.contains('@') || unit.contains(':') || unit.contains('\\') {
        return Err(format!(
            "unit {unit:?} is a template instance or escaped name; \
             allowlist only plain canonical .service units"
        ));
    }
    if DENIED_UNITS.contains(&unit)
        || unit.starts_with("systemd-")
        || unit.starts_with("dbus-")
        || unit.starts_with("user@")
    {
        return Err(format!("unit {unit:?} may not be mutated from the web UI"));
    }
    Ok(())
}

/// Parse an allowlist file body: one unit per line, `#` comments and
/// blank lines ignored, commas also separate entries. Any invalid
/// entry is a hard error: a typo must fail startup, not silently
/// shrink (or, worse, be misread as widening) the allowlist.
pub fn parse_allowlist(text: &str) -> Result<BTreeSet<String>, String> {
    let mut units = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("");
        for entry in line.split(',') {
            let unit = entry.trim();
            if unit.is_empty() {
                continue;
            }
            unit_allowlistable(unit)?;
            units.insert(unit.to_string());
            if units.len() > MAX_ALLOWLIST {
                return Err(format!("allowlist exceeds {MAX_ALLOWLIST} units"));
            }
        }
    }
    Ok(units)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    UpdateCheck,
}

impl Action {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::UpdateCheck => "update-check",
        }
    }

    /// Exact phrase an execute request must carry in `confirm`.
    /// Derived from the validated route, never from free-form input.
    pub fn confirm_phrase(self, unit: Option<&str>) -> String {
        match (self, unit) {
            (Self::UpdateCheck, _) => "update check".to_string(),
            (action, Some(unit)) => format!("{} {unit}", action.label()),
            (action, None) => action.label().to_string(),
        }
    }

    /// Argument vector an execute would run, for dry-run previews.
    /// The program is the trusted absolute path resolved at execute
    /// time; previews show the canonical location.
    pub fn command_preview(self, unit: Option<&str>) -> Vec<String> {
        match self {
            Self::UpdateCheck => vec!["/usr/bin/bootc".into(), "upgrade".into(), "--check".into()],
            action => vec![
                "/usr/bin/systemctl".into(),
                "--no-ask-password".into(),
                "--no-pager".into(),
                action.label().into(),
                unit.unwrap_or_default().into(),
            ],
        }
    }
}

/// One parsed mutation request body. `dry_run` defaults to true;
/// executing requires both `dry_run:false` and the exact phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationRequest {
    pub dry_run: bool,
    pub confirm: Option<String>,
}

impl Default for MutationRequest {
    fn default() -> Self {
        Self {
            dry_run: true,
            confirm: None,
        }
    }
}

/// Strict parser for the only accepted body shape:
/// `{}` or `{"dry_run":bool,"confirm":"..."}` in any key order.
/// Unknown or duplicate keys, wrong types, trailing data, and any
/// other JSON shape are rejected. An empty body is a dry run.
pub fn parse_mutation_body(body: &[u8]) -> Result<MutationRequest, String> {
    let mut request = MutationRequest {
        dry_run: true,
        confirm: None,
    };
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(request);
    }
    let text = std::str::from_utf8(body).map_err(|_| "body must be UTF-8 JSON")?;
    let mut parser = Parser { text, pos: 0 };
    parser.ws();
    parser.expect('{')?;
    let mut seen_dry_run = false;
    let mut seen_confirm = false;
    parser.ws();
    if !parser.eat('}') {
        loop {
            parser.ws();
            let key = parser.string()?;
            parser.ws();
            parser.expect(':')?;
            parser.ws();
            match key.as_str() {
                "dry_run" if !seen_dry_run => {
                    seen_dry_run = true;
                    request.dry_run = parser.boolean()?;
                }
                "confirm" if !seen_confirm => {
                    seen_confirm = true;
                    request.confirm = Some(parser.string()?);
                }
                "dry_run" | "confirm" => return Err(format!("duplicate key {key:?}")),
                other => return Err(format!("unknown key {other:?}")),
            }
            parser.ws();
            if parser.eat(',') {
                continue;
            }
            parser.expect('}')?;
            break;
        }
    }
    parser.ws();
    if parser.pos != text.len() {
        return Err("trailing data after JSON object".into());
    }
    Ok(request)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.text[self.pos..].starts_with([' ', '\t', '\n', '\r']) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, c: char) -> bool {
        if self.text[self.pos..].starts_with(c) {
            self.pos += c.len_utf8();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(format!("expected {c:?} in JSON body"))
        }
    }

    fn boolean(&mut self) -> Result<bool, String> {
        if self.text[self.pos..].starts_with("true") {
            self.pos += 4;
            Ok(true)
        } else if self.text[self.pos..].starts_with("false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err("dry_run must be a boolean".into())
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.pos..];
            let mut chars = rest.chars();
            let c = chars.next().ok_or("unterminated JSON string")?;
            self.pos += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or("unterminated JSON escape")?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        // \u escapes are unnecessary for confirm phrases
                        // (plain unit names); rejecting them keeps the
                        // comparison surface exact.
                        _ => return Err("unsupported JSON string escape".into()),
                    }
                }
                c if (c as u32) < 0x20 => return Err("control character in JSON string".into()),
                c => out.push(c),
            }
            if out.len() > 512 {
                return Err("JSON string too long".into());
            }
        }
    }
}

/// Runs one validated mutation. Injected so dispatch is testable
/// without touching systemd; the production implementation is
/// [`SystemExecutor`].
pub trait Executor: Send + Sync {
    fn service(&self, action: Action, unit: &str) -> Result<String, String>;
    fn update_check(&self) -> Result<String, String>;
}

fn trusted_program(name: &str) -> Result<PathBuf, String> {
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let path = Path::new(dir).join(name);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(format!("{name} not found in a trusted system directory"))
}

/// Production executor. No shell, fixed argv, bounded time/output
/// via the same runner the read-only probes use. Before a service
/// action it verifies the unit's canonical `Id` is exactly the
/// allowlisted name, so an alias cannot smuggle a different unit
/// past the allowlist.
pub struct SystemExecutor;

impl Executor for SystemExecutor {
    fn service(&self, action: Action, unit: &str) -> Result<String, String> {
        unit_allowlistable(unit)?;
        let systemctl = trusted_program("systemctl")?;
        let program = systemctl.to_string_lossy().into_owned();
        let shown = run(
            &program,
            &[
                "--no-ask-password",
                "--no-pager",
                "show",
                unit,
                "--property=Id",
                "--value",
            ],
            SERVICE_TIMEOUT,
            4096,
        )?;
        let canonical = shown.text().trim().to_string();
        if canonical != unit {
            return Err(format!(
                "refusing: {unit} resolves to canonical unit {canonical:?}, \
                 which is not the allowlisted name"
            ));
        }
        let output = run(
            &program,
            &["--no-ask-password", "--no-pager", action.label(), unit],
            SERVICE_TIMEOUT,
            OUTPUT_CAP,
        )?;
        Ok(output.text())
    }

    fn update_check(&self) -> Result<String, String> {
        let bootc = trusted_program("bootc")?;
        let output = run(
            &bootc.to_string_lossy(),
            &["upgrade", "--check"],
            UPDATE_TIMEOUT,
            OUTPUT_CAP,
        )?;
        Ok(output.text())
    }
}

/// Shared mutable gate state: single-flight execution, a minimum
/// interval between executes, audit sequence numbers, and a poison
/// flag set when an outcome audit record cannot be written (after
/// which further executes are refused until restart).
#[derive(Debug, Default)]
struct Gate {
    busy: AtomicBool,
    poisoned: AtomicBool,
    sequence: AtomicU64,
    last_execute: Mutex<Option<Instant>>,
    preauth: Mutex<PreauthCap>,
}

/// Fixed-window counter for unauthenticated denial audit records.
#[derive(Debug, Default)]
struct PreauthCap {
    window_start: Option<u64>,
    written: u32,
    suppressed: u64,
}

#[derive(Debug)]
pub struct ExecutePermit<'a> {
    gate: &'a Gate,
}

impl Drop for ExecutePermit<'_> {
    fn drop(&mut self) {
        self.gate.busy.store(false, Ordering::SeqCst);
    }
}

/// Operator configuration for mutations. The default is disabled
/// with an empty allowlist; every field must be opted into.
#[derive(Clone, Default)]
pub struct MutationConfig {
    pub enabled: bool,
    /// Even when enabled, refuse `dry_run:false` (preview-only mode
    /// for staging an allowlist before trusting it).
    pub dry_run_only: bool,
    pub allowlist: BTreeSet<String>,
    /// Separate opt-in for POST /api/update/check; enabling service
    /// mutations does not imply it.
    pub allow_update_check: bool,
    /// Optional append-only audit file (mode 0600, no symlinks).
    /// Audit records always also go to stderr/journal.
    pub audit_path: Option<PathBuf>,
    gate: Arc<Gate>,
}

impl std::fmt::Debug for MutationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutationConfig")
            .field("enabled", &self.enabled)
            .field("dry_run_only", &self.dry_run_only)
            .field("allowlist", &self.allowlist)
            .field("allow_update_check", &self.allow_update_check)
            .field("audit_path", &self.audit_path)
            .finish_non_exhaustive()
    }
}

impl MutationConfig {
    /// Validate the whole configuration. Called at startup (refusing
    /// to serve on error) and again in dispatch, so a config built
    /// programmatically cannot bypass the token requirement.
    pub fn validate(&self, token_configured: bool) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !token_configured {
            return Err("mutations are enabled but no auth token is configured; \
                 refusing to serve unauthenticated mutations"
                .into());
        }
        if self.allowlist.is_empty() && !self.allow_update_check {
            return Err("mutations are enabled but the allowlist is empty and \
                 update-check is not allowed; nothing would be permitted"
                .into());
        }
        if self.allowlist.len() > MAX_ALLOWLIST {
            return Err(format!("allowlist exceeds {MAX_ALLOWLIST} units"));
        }
        for unit in &self.allowlist {
            unit_allowlistable(unit)?;
        }
        if let Some(path) = &self.audit_path {
            check_audit_path(path)?;
        }
        Ok(())
    }

    pub fn unit_allowed(&self, unit: &str) -> bool {
        self.enabled && self.allowlist.contains(unit)
    }

    /// Claim the single execute slot. Excess work is rejected
    /// immediately (409/429/503), never queued behind a running
    /// mutation.
    pub fn begin_execute(&self) -> Result<ExecutePermit<'_>, (u16, String)> {
        if self.gate.poisoned.load(Ordering::SeqCst) {
            return Err((
                503,
                "mutations are suspended: an earlier audit outcome could not \
                 be recorded; restart oxidation-web after checking the audit log"
                    .into(),
            ));
        }
        if self
            .gate
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err((409, "another mutation is already executing".into()));
        }
        let permit = ExecutePermit { gate: &self.gate };
        // Re-check after acquiring the slot: the previous execute
        // may have poisoned the gate while this request waited to
        // be scheduled between the first check and the CAS.
        if self.gate.poisoned.load(Ordering::SeqCst) {
            return Err((
                503,
                "mutations are suspended: an earlier audit outcome could not \
                 be recorded; restart oxidation-web after checking the audit log"
                    .into(),
            ));
        }
        let mut last = self
            .gate
            .last_execute
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = *last {
            if previous.elapsed() < EXECUTE_MIN_INTERVAL {
                return Err((429, "mutations are rate limited; retry shortly".into()));
            }
        }
        *last = Some(Instant::now());
        drop(last);
        Ok(permit)
    }

    pub fn poison(&self) {
        self.gate.poisoned.store(true, Ordering::SeqCst);
    }

    /// Write one audit record (JSON line) to stderr and, when
    /// configured, the audit file. Never contains credentials or
    /// request headers. `peer` is the TCP peer (never a forwarded
    /// header). `dry_run` is true unless the record is an execute's
    /// intent/outcome, i.e. it states whether anything ran. Callers
    /// must treat an error before execution as a refusal to execute.
    pub fn audit(
        &self,
        event: &str,
        peer: Option<IpAddr>,
        action: Action,
        unit: Option<&str>,
        outcome: &str,
        detail: &str,
    ) -> Result<(), String> {
        let (sequence, ts) = self.stamp();
        let detail: String = detail.chars().take(500).collect();
        let dry_run = !matches!(event, "intent" | "outcome");
        let line = format!(
            "{{\"ts_unix\":{ts},\"seq\":{sequence},\"event\":\"{}\",\"peer\":{},\"action\":\"{}\",\
             \"unit\":{},\"dry_run\":{dry_run},\"outcome\":\"{}\",\"detail\":\"{}\"}}",
            json_escape(event),
            peer_json(peer),
            action.label(),
            unit.map_or_else(|| "null".into(), |u| format!("\"{}\"", json_escape(u))),
            json_escape(outcome),
            json_escape(&detail),
        );
        let logged = crate::stderr_line(&format!("oxidation-web audit {line}"));
        self.persist(&line, logged)
    }

    /// Durable half of [`Self::audit`]: the audit file when configured;
    /// otherwise stderr (the journal under systemd) was the only record,
    /// so a failed stderr write is an audit failure, not a shrug.
    fn persist(&self, line: &str, logged_to_stderr: bool) -> Result<(), String> {
        match &self.audit_path {
            Some(path) => append_audit(path, line),
            None if logged_to_stderr => Ok(()),
            None => Err("cannot write audit record to stderr".into()),
        }
    }

    fn stamp(&self) -> (u64, u64) {
        let sequence = self.gate.sequence.fetch_add(1, Ordering::SeqCst) + 1;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        (sequence, ts)
    }

    /// Admit one pre-authentication record under the process-wide cap
    /// (PREAUTH_AUDIT_MAX per PREAUTH_AUDIT_WINDOW_SECS; one fixed-size
    /// counter, no per-peer state). Returns how many records the
    /// previous window dropped (reported once), or `None` to drop this
    /// one.
    fn preauth_admit(&self, now_unix: u64) -> Option<u64> {
        let mut cap = self.gate.preauth.lock().unwrap_or_else(|e| e.into_inner());
        let expired = cap
            .window_start
            .is_none_or(|start| now_unix < start || now_unix - start >= PREAUTH_AUDIT_WINDOW_SECS);
        let mut carried = 0;
        if expired {
            carried = std::mem::take(&mut cap.suppressed);
            cap.window_start = Some(now_unix);
            cap.written = 0;
        }
        if cap.written >= PREAUTH_AUDIT_MAX {
            cap.suppressed = cap.suppressed.saturating_add(1);
            return None;
        }
        cap.written += 1;
        Some(carried)
    }

    /// Audit a mutation denied before any credential was verified.
    /// Unauthenticated clients can send these without limit, so they
    /// share the global pre-auth cap (see [`Self::preauth_admit`]).
    /// Never use this for authenticated denials or intent/outcome
    /// records: those gate execution and are never capped.
    pub fn audit_preauth_denied(
        &self,
        now_unix: u64,
        peer: Option<IpAddr>,
        action: Action,
        unit: Option<&str>,
        detail: &str,
    ) {
        let Some(carried) = self.preauth_admit(now_unix) else {
            return;
        };
        let detail = with_suppressed(detail, carried);
        let _ = self.audit("denied", peer, action, unit, "denied", &detail);
    }

    /// Audit a failed authentication attempt (bad bearer, lockout).
    /// Any client can trigger these, and every audit-file write is an
    /// fsync, so they share the global pre-auth cap: rotating source
    /// addresses cannot flood the log or the disk.
    pub fn audit_auth_failure(
        &self,
        now_unix: u64,
        outcome: &str,
        peer: Option<IpAddr>,
        detail: &str,
    ) {
        if let Some(carried) = self.preauth_admit(now_unix) {
            self.audit_auth(outcome, peer, &with_suppressed(detail, carried));
        }
    }

    /// Best-effort audit record for an authenticated event (login,
    /// logout); failures go through [`Self::audit_auth_failure`].
    /// `peer` is the socket address; `detail` is operator-facing text
    /// and is escaped and capped. Never takes credentials. This cannot
    /// gate anything, so a write failure is reported to stderr only.
    pub fn audit_auth(&self, outcome: &str, peer: Option<IpAddr>, detail: &str) {
        let line = self.auth_line(outcome, peer, detail);
        crate::stderr_line(&format!("oxidation-web audit {line}"));
        if let Some(path) = &self.audit_path {
            if let Err(error) = append_audit(path, &line) {
                crate::stderr_line(&format!("oxidation-web: auth audit write failed: {error}"));
            }
        }
    }

    fn auth_line(&self, outcome: &str, peer: Option<IpAddr>, detail: &str) -> String {
        let (sequence, ts) = self.stamp();
        let detail: String = detail.chars().take(200).collect();
        format!(
            "{{\"ts_unix\":{ts},\"seq\":{sequence},\"event\":\"auth\",\"peer\":{},\
             \"outcome\":\"{}\",\"detail\":\"{}\"}}",
            peer_json(peer),
            json_escape(outcome),
            json_escape(&detail),
        )
    }
}

fn peer_json(peer: Option<IpAddr>) -> String {
    peer.map_or_else(|| "null".into(), |ip| format!("\"{ip}\""))
}

fn with_suppressed(detail: &str, carried: u64) -> String {
    if carried > 0 {
        format!("{detail} (+{carried} pre-auth audit records suppressed in the previous window)")
    } else {
        detail.to_string()
    }
}

/// The audit file must be a plain regular file with restrictive
/// permissions, or not exist yet (it is then created 0600). Symlinks
/// are refused so a swapped link cannot redirect the audit trail.
pub fn check_audit_path(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "audit log {} is a symlink; refusing",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "audit log {} is not a regular file",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "audit log {} is group/world accessible (mode {mode:o}); chmod 600 it",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat audit log {}: {e}", path.display())),
    }
}

/// Serializes every audit-file append in this process, including
/// previews, auth records and pre-auth denials that never take the
/// execute gate. Without it, concurrent `writeln!` calls can split a
/// record around another writer's, leaving concatenated JSON objects
/// and empty lines in the JSONL file while both writes report
/// success. oxidation-web is a single process per audit file, so a
/// process-wide lock is the whole contention domain.
static AUDIT_APPEND_LOCK: Mutex<()> = Mutex::new(());

fn append_audit(path: &Path, line: &str) -> Result<(), String> {
    let _guard = AUDIT_APPEND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    check_audit_path(path)?;
    // Identity of the validated file, when it already exists, so a
    // swap between validation and open is detected.
    #[cfg(unix)]
    let expected_identity = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()))
    };
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (Linux): refuse to follow a symlink swapped in
        // after validation. No libc dependency in this crate, so the
        // stable Linux value is spelled out.
        const O_NOFOLLOW: i32 = 0o400_000;
        options.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?;
    // Re-check the opened descriptor: regular file, restrictive
    // mode, and the same identity we validated.
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat audit log {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "audit log {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "audit log {} is group/world accessible; refusing",
                path.display()
            ));
        }
        if let Some(identity) = expected_identity {
            if identity != (meta.dev(), meta.ino()) {
                return Err(format!(
                    "audit log {} changed during open; refusing",
                    path.display()
                ));
            }
        }
    }
    // One buffer, one write: the newline cannot be split from the
    // record even by a writer outside this process.
    let mut record = Vec::with_capacity(line.len() + 1);
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');
    file.write_all(&record)
        .and_then(|()| file.sync_data())
        .map_err(|e| format!("cannot write audit log {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled(units: &[&str]) -> MutationConfig {
        MutationConfig {
            enabled: true,
            allowlist: units.iter().map(|u| u.to_string()).collect(),
            ..MutationConfig::default()
        }
    }

    #[test]
    fn auth_audit_lines_are_escaped_capped_and_sequenced() {
        let config = MutationConfig::default();
        let peer = Some("192.0.2.7".parse().unwrap());
        let evil = format!("x\"}}\n{{\"event\":\"forged\"}}\r{}", "A".repeat(500));
        let first = config.auth_line("login-fail", peer, &evil);
        assert!(!first.contains('\n') && !first.contains('\r'), "{first}");
        assert!(first.contains(r#""event":"auth""#));
        assert!(first.contains(r#""outcome":"login-fail""#));
        assert!(first.contains(r#""peer":"192.0.2.7""#));
        assert!(first.contains(r#"x\"}\n{\"event\":\"forged\"}"#));
        assert!(first.len() < 400, "detail is capped: {}", first.len());
        let second = config.auth_line("logout", None, "");
        assert!(second.contains(r#""peer":null"#));
        assert!(first.contains(r#""seq":1,"#) && second.contains(r#""seq":2,"#));
    }

    #[test]
    fn mutation_records_share_auth_record_shape_and_mark_execution() {
        let config = MutationConfig::default();
        let peer = Some("2001:db8::1".parse().unwrap());
        // No audit file: stderr is the only sink and works in tests.
        config
            .audit(
                "intent",
                peer,
                Action::Stop,
                Some("a.service"),
                "executing",
                "",
            )
            .unwrap();
        let line = config.auth_line("login-ok", peer, "");
        assert!(line.contains(r#""event":"auth","peer":"2001:db8::1","outcome""#));
        // dry_run is derived: only intent/outcome records mean "ran".
        let dir = std::env::temp_dir().join(format!("oxweb-shape-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let config = MutationConfig {
            audit_path: Some(path.clone()),
            ..MutationConfig::default()
        };
        for event in ["denied", "preview", "intent", "outcome"] {
            config
                .audit(event, None, Action::Start, Some("a.service"), "x", "")
                .unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let flags: Vec<bool> = text
            .lines()
            .map(|l| l.contains(r#""dry_run":true"#))
            .collect();
        assert_eq!(flags, [true, true, false, false]);
        assert!(text
            .lines()
            .all(|l| l.contains(r#""peer":null,"action":"start""#)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stderr_only_audit_failure_refuses_instead_of_shrugging() {
        let stderr_only = MutationConfig::default();
        assert!(stderr_only.persist("{}", true).is_ok());
        // Regression: a failed stderr write with no audit file used to
        // be ignored, so a mutation could run with no record anywhere.
        assert!(stderr_only.persist("{}", false).is_err());
        // With an audit file, the file is the durable record.
        let dir = std::env::temp_dir().join(format!("oxweb-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let with_file = MutationConfig {
            audit_path: Some(path.clone()),
            ..MutationConfig::default()
        };
        assert!(with_file.persist(r#"{"x":1}"#, false).is_ok());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"x\":1}\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn auth_failures_share_the_global_preauth_cap() {
        let dir = std::env::temp_dir().join(format!("oxweb-authcap-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let config = MutationConfig {
            audit_path: Some(path.clone()),
            ..MutationConfig::default()
        };
        // 500 failures from 500 distinct peers in one window.
        for n in 0..500u32 {
            let peer = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n));
            config.audit_auth_failure(7_000, "bearer-fail", Some(peer), "invalid bearer");
        }
        // Pre-auth mutation denials draw from the same budget.
        config.audit_preauth_denied(7_000, None, Action::Start, None, "unauthenticated");
        let read = || std::fs::read_to_string(&path).unwrap();
        assert_eq!(read().lines().count(), PREAUTH_AUDIT_MAX as usize);
        // Authenticated events are never capped.
        config.audit_auth("login-ok", None, "session issued");
        assert_eq!(read().lines().count(), PREAUTH_AUDIT_MAX as usize + 1);
        // Next window reports the loss once: 501 sent - 20 written.
        config.audit_auth_failure(7_000 + PREAUTH_AUDIT_WINDOW_SECS, "bearer-fail", None, "x");
        let text = read();
        let last = text.lines().last().unwrap();
        assert!(
            last.contains("+481 pre-auth audit records suppressed"),
            "{last}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn disabled_by_default_and_enable_requires_token_and_scope() {
        let config = MutationConfig::default();
        assert!(!config.enabled);
        assert!(config.validate(false).is_ok());
        assert!(!config.unit_allowed("example.service"));

        let config = enabled(&["example.service"]);
        assert!(config.validate(false).is_err(), "no token, no mutations");
        assert!(config.validate(true).is_ok());
        assert!(config.unit_allowed("example.service"));
        assert!(!config.unit_allowed("other.service"));

        let empty = enabled(&[]);
        assert!(
            empty.validate(true).is_err(),
            "empty scope is a config error"
        );
        let update_only = MutationConfig {
            allow_update_check: true,
            ..enabled(&[])
        };
        assert!(update_only.validate(true).is_ok());
    }

    #[test]
    fn allowlist_rejects_dangerous_and_malformed_units() {
        for unit in [
            "oxidation-web.service",
            "dbus.service",
            "dbus-helper.service",
            "systemd-journald.service",
            "systemd-anything.service",
            "polkit.service",
            "foo@bar.service",
            "foo\\x2dbar.service",
            "example@a\\x20b.service",
            "a:b.service",
            "../a.service",
            "-a.service",
            "a.socket",
            "a.service;rm",
            "",
        ] {
            assert!(unit_allowlistable(unit).is_err(), "{unit}");
            assert!(parse_allowlist(unit).is_err() || unit.is_empty(), "{unit}");
        }
        let parsed =
            parse_allowlist("# comment\nexample.service, other.service\n\nexample.service\n")
                .unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parse_allowlist("ok.service\nbad unit.service").is_err());
    }

    #[test]
    fn body_parser_is_strict_and_dry_run_by_default() {
        assert_eq!(
            parse_mutation_body(b"").unwrap(),
            MutationRequest::default()
        );
        assert!(parse_mutation_body(b"").unwrap().dry_run);
        assert!(parse_mutation_body(b"{}").unwrap().dry_run);
        let req =
            parse_mutation_body(br#"{"confirm":"restart a.service","dry_run":false}"#).unwrap();
        assert!(!req.dry_run);
        assert_eq!(req.confirm.as_deref(), Some("restart a.service"));
        for bad in [
            &br#"{"dry_run":"false"}"#[..],
            br#"{"dry_run":false,"dry_run":true}"#,
            br#"{"confirm":"x","confirm":"y"}"#,
            br#"{"force":true}"#,
            br#"{"dry_run":false} trailing"#,
            br#"{"dry_run":false,}"#,
            br#"[]"#,
            br#"{"confirm":"\u0072estart"}"#,
            br#"{"confirm":123}"#,
            b"not json",
        ] {
            assert!(
                parse_mutation_body(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn confirm_phrases_and_previews_are_route_derived() {
        assert_eq!(
            Action::Restart.confirm_phrase(Some("a.service")),
            "restart a.service"
        );
        assert_eq!(Action::UpdateCheck.confirm_phrase(None), "update check");
        assert_eq!(
            Action::Stop.command_preview(Some("a.service")),
            [
                "/usr/bin/systemctl",
                "--no-ask-password",
                "--no-pager",
                "stop",
                "a.service"
            ]
        );
        assert_eq!(
            Action::UpdateCheck.command_preview(None),
            ["/usr/bin/bootc", "upgrade", "--check"]
        );
    }

    #[test]
    fn execute_gate_is_single_flight_rate_limited_and_poisonable() {
        let config = enabled(&["example.service"]);
        let permit = config.begin_execute().unwrap();
        assert_eq!(config.begin_execute().unwrap_err().0, 409);
        drop(permit);
        assert_eq!(config.begin_execute().unwrap_err().0, 429);
        config.poison();
        // Poison is checked before rate limiting so the operator
        // sees the real reason mutations stopped.
        assert_eq!(config.begin_execute().unwrap_err().0, 503);
    }

    #[test]
    fn concurrent_audit_appends_never_interleave_records() {
        // Regression: writeln! could write the JSON and its newline
        // separately, so concurrent appenders (previews, auth,
        // pre-auth denials: none take the execute gate) produced
        // concatenated objects and empty lines in the JSONL file.
        let dir = std::env::temp_dir().join(format!("oxweb-audit-race-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let writers: Vec<_> = (0..8)
            .map(|writer| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for n in 0..50 {
                        append_audit(
                            &path,
                            &format!(
                                r#"{{"writer":{writer},"n":{n},"pad":"{}"}}"#,
                                "x".repeat(200)
                            ),
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400);
        for line in lines {
            assert!(
                line.starts_with(r#"{"writer":"#) && line.ends_with(r#""}"#),
                "malformed audit record: {line}"
            );
            assert_eq!(line.matches(r#""writer":"#).count(), 1, "{line}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn audit_file_is_appended_0600_and_symlinks_refused() {
        let dir = std::env::temp_dir().join(format!("oxweb-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let config = MutationConfig {
            audit_path: Some(path.clone()),
            ..enabled(&["example.service"])
        };
        config
            .audit(
                "preview",
                Some("192.0.2.8".parse().unwrap()),
                Action::Restart,
                Some("example.service"),
                "ok",
                "test",
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""action":"restart""#));
        assert!(text.contains(r#""dry_run":true"#));
        assert!(text.contains(r#""peer":"192.0.2.8""#), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let link = dir.join("link.log");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(check_audit_path(&link).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                check_audit_path(&path).is_err(),
                "world-readable audit refused"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
