//! First-boot identity on the persistent var partition.
//!
//! The contract this module owns (docs/pure-installer.md):
//!
//! - No SSH host key exists at image-build or install time. The
//!   installer writes only the admin *public* key and hostname into
//!   the var partition; the host key is generated here, on first
//!   boot, from `/dev/urandom`, and never regenerated while a valid
//!   one exists. An invalid existing host key is a hard error, not
//!   a silent identity rotation.
//! - Admin `authorized_keys` lives in the admin home on var
//!   (`home/<admin>/.ssh/authorized_keys`), so it survives A/B slot
//!   updates and rollback. A seed file (installer media / proof
//!   bundle) is copied in only when var has no keys yet; existing
//!   keys are never overwritten by a seed.
//! - The web UI token (`lib/oxidation/web-token`, 0600) is generated
//!   here once, like the host key: the Pure web UI binds loopback
//!   only and still requires this token, so a forwarded or proxied
//!   port is never an unauthenticated dashboard. An existing token
//!   is kept; an invalid one is a hard error, never a silent
//!   rotation (rotation is an operator action: replace the file and
//!   restart oxidation-web, which also kills session cookies).
//! - The russh daemon config is system-managed and rewritten when it
//!   drifts: Pure profile, port 22, host key + authorized_keys +
//!   audit log all on var.
//! - Ownership and modes are enforced every boot (the daemon's
//!   StrictModes checks require admin-owned 0600 key files), and
//!   symlinks at managed paths are refused: var is operator-writable
//!   storage, firstboot runs as root, so it must not follow a planted
//!   link when writing key material.
//!
//! Zero `unsafe`; key encoding is the `ssh-key` crate (already in the
//! tree via russh), not hand-rolled OpenSSH format code.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{chown, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// Guest path of the persistent var mount.
pub const GUEST_VAR: &str = "/var";
/// Seed file the image builder may place in the rootfs (public keys
/// only). Copied into var on first boot if var has no admin keys.
pub const SEED_AUTHORIZED_KEYS: &str = "/etc/oxidation/admin-authorized-keys";
/// Seed console shadow (Argon2id hashes only) a proof/installer
/// image may carry. Copied to var only when var has no shadow;
/// the installer strips this seed from installed roots so a proof
/// credential can never become an installed credential.
pub const SEED_CONSOLE_SHADOW: &str = "/etc/oxidation/console-shadow.seed";
/// Guest path of the web UI token on var. The Pure service line is
/// `oxidation-web --bind 127.0.0.1:9091 --token-file <this path>`:
/// loopback default *and* authenticated, both, not either/or.
pub const GUEST_WEB_TOKEN: &str = "/var/lib/oxidation/web-token";

#[derive(Debug, Clone)]
pub struct FirstbootConfig {
    /// Host-side path of the var tree (`/var` in the guest; a temp
    /// dir in tests and in the installer's staging area).
    pub var_dir: PathBuf,
    /// Path prefix written into the daemon config. `/var` in the
    /// guest even when `var_dir` is a staging directory.
    pub guest_var_prefix: PathBuf,
    pub admin_user: String,
    pub admin_uid: u32,
    pub admin_gid: u32,
    pub seed_authorized_keys: Option<PathBuf>,
    pub seed_console_shadow: Option<PathBuf>,
}

impl FirstbootConfig {
    pub fn guest(admin_user: &str, admin_uid: u32, admin_gid: u32) -> Self {
        Self {
            var_dir: PathBuf::from(GUEST_VAR),
            guest_var_prefix: PathBuf::from(GUEST_VAR),
            admin_user: admin_user.to_string(),
            admin_uid,
            admin_gid,
            seed_authorized_keys: Some(PathBuf::from(SEED_AUTHORIZED_KEYS)),
            seed_console_shadow: Some(PathBuf::from(SEED_CONSOLE_SHADOW)),
        }
    }

    fn home(&self) -> PathBuf {
        self.var_dir.join("home").join(&self.admin_user)
    }
    fn ssh_dir(&self) -> PathBuf {
        self.var_dir.join("lib/oxidation/ssh")
    }
    fn host_key(&self) -> PathBuf {
        self.ssh_dir().join("host_key")
    }
    fn authorized_keys(&self) -> PathBuf {
        self.home().join(".ssh/authorized_keys")
    }
    fn console_shadow(&self) -> PathBuf {
        self.var_dir.join("lib/oxidation/console/shadow")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstbootReport {
    pub host_key_generated: bool,
    pub host_fingerprint: String,
    pub authorized_keys: usize,
    pub seeded_authorized_keys: bool,
    /// Admin has a console password hash on var.
    pub console_password: bool,
    pub seeded_console_shadow: bool,
    /// True only when this run generated the web token. The token
    /// value itself is never reported or logged.
    pub web_token_generated: bool,
    pub hostname: Option<String>,
    /// Effective admin user (var record wins over the image
    /// default when a seed/wizard chose a different name).
    pub admin_user: String,
    /// Seed source applied by this run (`oxseed`, `nocloud`,
    /// `wizard`, `image-seed`), or `None` when var identity
    /// already existed and every seed was ignored.
    pub seed_source: Option<String>,
}

/// Admin username rule shared by seed, NoCloud, wizard and
/// shadow validation: lowercase, starts with a letter or
/// underscore, never `root`.
pub fn valid_admin_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "root"
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Validate authorized_keys text: plain `ssh-ed25519` lines only
/// (the russh daemon's usable key type), no options prefix, no
/// private key material, duplicates removed. Returns normalized
/// lines. Used by firstboot, the installer, and the seed path so a
/// bad key fails at install time, not at first login attempt.
/// Cap on distinct admin keys staged from any seed/installer
/// input. One admin needs a handful; an unbounded list bloats
/// `authorized_keys` and the dedup scan at first boot.
pub const MAX_AUTHORIZED_KEYS: usize = 32;
/// Byte cap on authorized_keys text from any seed/installer/
/// wizard input, and on one key line (an Ed25519 line is ~120
/// bytes plus comment; the SSH daemon refuses lines over
/// 8192). Bounds parse work before any trust is established.
pub const MAX_AUTHORIZED_KEYS_BYTES: usize = 64 * 1024;
pub const MAX_AUTHORIZED_KEY_LINE_BYTES: usize = 2048;

pub fn validate_authorized_keys(text: &str) -> Result<Vec<String>, String> {
    if text.len() > MAX_AUTHORIZED_KEYS_BYTES {
        return Err(format!(
            "authorized_keys is {} bytes, over the {MAX_AUTHORIZED_KEYS_BYTES} byte cap; refusing",
            text.len()
        ));
    }
    if text.contains("PRIVATE KEY") {
        return Err("authorized_keys contains private key material; refusing".to_string());
    }
    let mut lines = Vec::new();
    let mut seen = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_AUTHORIZED_KEY_LINE_BYTES {
            return Err(format!(
                "authorized_keys line {}: over the {MAX_AUTHORIZED_KEY_LINE_BYTES} byte cap",
                index + 1
            ));
        }
        // No control characters anywhere in the line, comment
        // included: the stored line is later printed by admin
        // tooling, and an ESC/CR in a key comment is terminal
        // escape injection staged from seed media. Tabs are
        // refused too; conforming keys are space-separated.
        if line.chars().any(char::is_control) {
            return Err(format!(
                "authorized_keys line {}: control character in key line",
                index + 1
            ));
        }
        if !line.starts_with("ssh-ed25519 ") {
            return Err(format!(
                "authorized_keys line {}: only plain ssh-ed25519 keys are accepted",
                index + 1
            ));
        }
        // The ssh-key error Display echoes decoded label
        // bytes from the key material (including CR/ESC), so
        // it must never reach wizard output or logs: static
        // reason only.
        let key = ssh_key::PublicKey::from_openssh(line).map_err(|_| {
            format!(
                "authorized_keys line {}: not a valid ssh-ed25519 key",
                index + 1
            )
        })?;
        if key.algorithm() != ssh_key::Algorithm::Ed25519 {
            return Err(format!(
                "authorized_keys line {}: not an Ed25519 key",
                index + 1
            ));
        }
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        if !seen.contains(&fingerprint) {
            if lines.len() >= MAX_AUTHORIZED_KEYS {
                return Err(format!(
                    "authorized_keys names more than {MAX_AUTHORIZED_KEYS} distinct keys"
                ));
            }
            seen.push(fingerprint);
            // Store the canonical rendering, not the raw
            // paste: one spelling per key, no doubled spaces
            // or trailing junk for the daemon to reinterpret.
            lines.push(key.to_openssh().map_err(|_| {
                format!(
                    "authorized_keys line {}: not a valid ssh-ed25519 key",
                    index + 1
                )
            })?);
        }
    }
    if lines.is_empty() {
        return Err("authorized_keys has no usable ssh-ed25519 keys".to_string());
    }
    Ok(lines)
}

/// Validate console shadow text: `user:$argon2id$...` lines, or
/// explicit locks (`user:!` / `user:*`). Plaintext and other hash
/// formats are refused so a weak credential can never be staged.
/// Returns true when the admin user has a usable password.
pub const MAX_CONSOLE_SHADOW_BYTES: usize = 64 * 1024;
/// Cap on shadow accounts: one admin plus locked root is the
/// shipped shape; a seed naming hundreds of users is not a
/// shadow, it is bloat staged for the pre-auth getty.
pub const MAX_CONSOLE_SHADOW_USERS: usize = 32;

/// Strict Argon2id PHC shape with bounded cost parameters,
/// kept in sync with oxidation-init's `valid_argon2id_phc`
/// (the getty's parser): firstboot must not stage a hash the
/// getty will refuse (a bricked console login that firstboot
/// reported as a password identity) or one whose `m=` claims
/// gigabytes in the pre-auth login path.
fn valid_argon2id_phc(hash: &str) -> bool {
    let parts: Vec<&str> = hash.split('$').collect();
    if parts.len() != 6
        || !parts[0].is_empty()
        || parts[1] != "argon2id"
        || parts[2] != "v=19"
        || parts[4].is_empty()
        || parts[4].len() > 64
        || parts[5].is_empty()
        || parts[5].len() > 128
        || !hash.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '$' | '=' | ',' | '+' | '/' | '.' | '-' | '_')
        })
    {
        return false;
    }
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for param in parts[3].split(',') {
        let Some((key, value)) = param.split_once('=') else {
            return false;
        };
        let Ok(value) = value.parse::<u32>() else {
            return false;
        };
        match key {
            "m" if m.is_none() => m = Some(value),
            "t" if t.is_none() => t = Some(value),
            "p" if p.is_none() => p = Some(value),
            _ => return false,
        }
    }
    matches!(m, Some(1024..=131_072)) && matches!(t, Some(1..=10)) && matches!(p, Some(1..=8))
}

pub fn validate_console_shadow(text: &str, admin_user: &str) -> Result<bool, String> {
    if text.len() > MAX_CONSOLE_SHADOW_BYTES {
        return Err(format!(
            "console shadow is {} bytes, over the {MAX_CONSOLE_SHADOW_BYTES} byte cap; refusing",
            text.len()
        ));
    }
    if text.contains("PRIVATE KEY") {
        return Err("console shadow contains private key material; refusing".to_string());
    }
    let mut admin_has_password = false;
    let mut seen: Vec<String> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (user, hash) = line
            .split_once(':')
            .ok_or_else(|| format!("console shadow line {}: expected user:hash", index + 1))?;
        // Usernames are the admin rule or locked root only.
        // Anything else (spaces, escapes, system accounts) is
        // refused here rather than echoed into logs or staged
        // for the getty to interpret; root may never carry a
        // hash, so no seed can enable a root console login.
        if user != "root" && !valid_admin_user(user) {
            return Err(format!(
                "console shadow line {}: invalid user name",
                index + 1
            ));
        }
        if seen.iter().any(|s| s == user) {
            return Err(format!("console shadow: duplicate user {user}"));
        }
        if seen.len() >= MAX_CONSOLE_SHADOW_USERS {
            return Err(format!(
                "console shadow names more than {MAX_CONSOLE_SHADOW_USERS} users"
            ));
        }
        seen.push(user.to_string());
        if hash == "!" || hash == "*" {
            continue;
        }
        if user == "root" {
            return Err(
                "console shadow: root must stay locked (! or *), refusing a root password"
                    .to_string(),
            );
        }
        if !valid_argon2id_phc(hash) {
            return Err(format!(
                "console shadow line {}: hash for {user} is not Argon2id PHC",
                index + 1
            ));
        }
        if user == admin_user {
            admin_has_password = true;
        }
    }
    Ok(admin_has_password)
}

/// Hash an operator console password (Argon2id) for staging into
/// var. Plaintext is never written to disk by the installer.
pub fn hash_console_password(password: &str) -> Result<String, String> {
    use argon2::{
        password_hash::{PasswordHasher as _, SaltString},
        Argon2,
    };
    if password.len() < 8 {
        return Err("console password must be at least 8 characters".to_string());
    }
    // Bound the Argon2 input and refuse controls (a password
    // file with an embedded newline is two passwords, not
    // one; the getty cannot reproduce control bytes either).
    if password.len() > 1024 {
        return Err("console password is over 1024 bytes".to_string());
    }
    if password.chars().any(char::is_control) {
        return Err("console password contains control characters".to_string());
    }
    let mut salt_bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut salt_bytes))
        .map_err(|e| format!("read /dev/urandom for salt: {e}"))?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("encode salt: {e}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| format!("argon2id hash: {e}"))
}

pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{} is a symlink; refusing", path.display()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Read a var-side identity file with a byte cap. `Ok(None)`
/// only when the file is absent: a present but oversize or
/// non-UTF-8 file is a hard error, never "no identity", so a
/// corrupt var file cannot be silently replaced by seed
/// material and a planted huge file cannot exhaust memory in
/// the root firstboot.
pub(crate) fn read_capped_text(
    path: &Path,
    what: &str,
    cap: usize,
) -> Result<Option<String>, String> {
    let bytes = match read_capped_bytes(path, what, cap)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("{what} {} is not valid UTF-8; refusing", path.display()))
}

pub(crate) fn read_capped_bytes(
    path: &Path,
    what: &str,
    cap: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {what} {}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {what} {}: {e}", path.display()))?;
    if bytes.len() > cap {
        return Err(format!(
            "{what} {} is over the {cap} byte cap; refusing",
            path.display()
        ));
    }
    Ok(Some(bytes))
}

pub(crate) fn ensure_dir(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
    refuse_symlink(path)?;
    fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    refuse_symlink(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    if let Some((uid, gid)) = owner {
        enforce_owner(path, uid, gid)?;
    }
    Ok(())
}

fn enforce_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    match chown(path, Some(uid), Some(gid)) {
        Ok(()) => Ok(()),
        // Host-side tests and rootless staging cannot chown; the
        // guest firstboot runs as root and must not silently skip.
        Err(e) if !is_root() => {
            let _ = e;
            Ok(())
        }
        Err(e) => Err(format!("chown {} to {uid}:{gid}: {e}", path.display())),
    }
}

fn is_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().nth(1).map(str::to_string))
            })
        })
        .is_some_and(|euid| euid == "0")
}

/// Atomic write: create_new temp file in the same directory, fsync,
/// rename, fsync the directory. A crash mid-firstboot leaves either
/// the old file or the new one, never a truncated host key.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    refuse_symlink(path)?;
    let parent = path.parent().ok_or("path has no parent")?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(crate) fn write_if_drifted(path: &Path, bytes: &[u8], mode: u32) -> Result<bool, String> {
    refuse_symlink(path)?;
    match fs::read(path) {
        Ok(existing) if existing == bytes => {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod {}: {e}", path.display()))?;
            Ok(false)
        }
        _ => {
            write_atomic(path, bytes, mode)?;
            Ok(true)
        }
    }
}

fn generate_host_key() -> Result<ssh_key::PrivateKey, String> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom for host key: {e}"))?;
    if seed.iter().all(|b| *b == 0) {
        return Err("/dev/urandom returned a zero seed; refusing host key".to_string());
    }
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from(signing));
    key.set_comment("oxidation-pure-host");
    Ok(key)
}

fn load_host_key(path: &Path) -> Result<ssh_key::PrivateKey, String> {
    refuse_symlink(path)?;
    let bytes = read_capped_bytes(path, "host key", 64 * 1024)?
        .ok_or_else(|| format!("read host key {}: vanished", path.display()))?;
    // Static reason: the ssh-key error echoes decoded bytes
    // from the (possibly planted) key file into the log.
    let key = ssh_key::PrivateKey::from_openssh(&bytes)
        .map_err(|_| "existing host key is invalid; refusing to rotate identity".to_string())?;
    if key.is_encrypted() || key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(
            "existing host key is encrypted or not Ed25519; refusing to rotate identity"
                .to_string(),
        );
    }
    Ok(key)
}

/// The var skeleton the installer stages into the data partition:
/// admin home with the injected public key, hostname identity, log
/// and tmp dirs. Deliberately no host key and no daemon config —
/// those are first-boot products. Returns the validated key count.
pub fn stage_var_identity(
    var_dir: &Path,
    admin_user: &str,
    hostname: &str,
    authorized_keys_text: Option<&str>,
    console_shadow_text: Option<&str>,
) -> Result<usize, String> {
    if !valid_admin_user(admin_user) {
        return Err(format!("invalid admin user {admin_user:?}"));
    }
    // The hostname is rendered into the hostname file, the
    // seed-applied marker and the firstboot report line; an
    // unvalidated one is newline/escape injection into all
    // three. Every constructor path validates already; this
    // is the staging gate that cannot be bypassed.
    if !crate::seed::valid_hostname(hostname) {
        return Err(format!("invalid hostname {hostname:?}"));
    }
    let home = var_dir.join("home").join(admin_user);
    ensure_dir(&home.join(".ssh"), 0o700, None)?;
    ensure_dir(&home, 0o700, None)?;
    ensure_dir(&var_dir.join("lib/oxidation"), 0o755, None)?;
    ensure_dir(&var_dir.join("log"), 0o755, None)?;
    ensure_dir(&var_dir.join("tmp"), 0o1777, None)?;
    if let Some(shadow) = console_shadow_text {
        validate_console_shadow(shadow, admin_user)?;
        ensure_dir(&var_dir.join("lib/oxidation/console"), 0o700, None)?;
        write_if_drifted(
            &var_dir.join("lib/oxidation/console/shadow"),
            format!("{}\n", shadow.trim()).as_bytes(),
            0o600,
        )?;
    }
    write_if_drifted(
        &var_dir.join("lib/oxidation/hostname"),
        format!("{hostname}\n").as_bytes(),
        0o644,
    )?;
    // Record which admin this identity belongs to, so firstboot
    // and PID 1 adopt a seed/wizard/installer-chosen name over
    // the image default on every later boot.
    write_if_drifted(
        &var_dir.join("lib/oxidation/admin-user"),
        format!("{admin_user}\n").as_bytes(),
        0o644,
    )?;
    match authorized_keys_text {
        Some(text) => {
            let keys = validate_authorized_keys(text)?;
            let count = keys.len();
            write_if_drifted(
                &home.join(".ssh/authorized_keys"),
                format!("{}\n", keys.join("\n")).as_bytes(),
                0o600,
            )?;
            Ok(count)
        }
        None => Ok(0),
    }
}

/// Web token shape, matching oxidation-web's own rule (16-512 chars,
/// no whitespace). Kept in sync by the tests below, not by a shared
/// crate: firstboot must not depend on the web crate.
fn valid_web_token(text: &str) -> bool {
    let token = text.trim();
    (16..=512).contains(&token.len()) && !token.bytes().any(|b| b.is_ascii_whitespace())
}

/// Ensure `lib/oxidation/web-token` exists with a valid token.
/// Generate-once semantics identical to the host key: existing valid
/// token is kept byte-for-byte, invalid existing token is a hard
/// error, symlink is refused, mode/owner enforced every boot.
fn ensure_web_token(config: &FirstbootConfig) -> Result<bool, String> {
    let path = config.var_dir.join("lib/oxidation/web-token");
    refuse_symlink(&path)?;
    let generated = if path.exists() {
        let existing = read_capped_text(&path, "web token", 4096)?
            .ok_or_else(|| format!("read web token {}: vanished", path.display()))?;
        if !valid_web_token(&existing) {
            return Err(
                "existing web token is invalid; refusing to silently rotate it                  (the admin shell cannot replace /var/lib/oxidation/web-token under the SELinux policy; fix it from a rescue/offline var edit, then reboot)"
                    .to_string(),
            );
        }
        false
    } else {
        let mut bytes = [0u8; 32];
        fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|e| format!("read /dev/urandom for web token: {e}"))?;
        if bytes.iter().all(|b| *b == 0) {
            return Err("/dev/urandom returned zero bytes; refusing web token".to_string());
        }
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        write_atomic(&path, format!("{token}\n").as_bytes(), 0o600)?;
        true
    };
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod web token: {e}"))?;
    enforce_owner(&path, config.admin_uid, config.admin_gid)?;
    Ok(generated)
}

/// Run first-boot identity setup against a mounted var tree.
pub fn run(config: &FirstbootConfig) -> Result<FirstbootReport, String> {
    if !valid_admin_user(&config.admin_user) {
        return Err(format!("invalid admin user {:?}", config.admin_user));
    }
    let admin = Some((config.admin_uid, config.admin_gid));
    ensure_dir(&config.var_dir.join("log"), 0o755, None)?;
    ensure_dir(&config.var_dir.join("tmp"), 0o1777, None)?;
    ensure_dir(&config.var_dir.join("lib/oxidation"), 0o755, None)?;
    ensure_dir(&config.ssh_dir(), 0o700, admin)?;
    ensure_dir(&config.home().join(".ssh"), 0o700, admin)?;
    ensure_dir(&config.home(), 0o700, admin)?;

    // Host key: generate once, on this machine, never at build time.
    let host_key_path = config.host_key();
    let (host_key, generated) = if host_key_path.exists() {
        (load_host_key(&host_key_path)?, false)
    } else {
        let key = generate_host_key()?;
        let encoded = key
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| format!("encode host key: {e}"))?;
        write_atomic(&host_key_path, encoded.as_bytes(), 0o600)?;
        (key, true)
    };
    fs::set_permissions(&host_key_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod host key: {e}"))?;
    enforce_owner(&host_key_path, config.admin_uid, config.admin_gid)?;
    let fingerprint = host_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let public_line = host_key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("encode host public key: {e}"))?;
    write_if_drifted(
        &config.ssh_dir().join("host_key.pub"),
        format!("{public_line}\n").as_bytes(),
        0o644,
    )?;
    enforce_owner(
        &config.ssh_dir().join("host_key.pub"),
        config.admin_uid,
        config.admin_gid,
    )?;

    // Console shadow first: a console-password-only identity
    // (wizard or seed hash, no SSH key) is a valid first login,
    // so the key decision below needs to know about it. Var wins
    // over the image seed, same rule as SSH keys.
    ensure_dir(&config.var_dir.join("lib/oxidation/console"), 0o700, None)?;
    let shadow_path = config.console_shadow();
    refuse_symlink(&shadow_path)?;
    let existing_shadow =
        read_capped_text(&shadow_path, "console shadow", MAX_CONSOLE_SHADOW_BYTES)?
            .unwrap_or_default();
    let (console_password, seeded_console_shadow) = if !existing_shadow.trim().is_empty() {
        (
            validate_console_shadow(&existing_shadow, &config.admin_user)?,
            false,
        )
    } else if let Some(seed) = &config.seed_console_shadow {
        match read_capped_text(seed, "seed console shadow", MAX_CONSOLE_SHADOW_BYTES) {
            Ok(Some(text)) if !text.trim().is_empty() => {
                let has = validate_console_shadow(&text, &config.admin_user)?;
                write_if_drifted(&shadow_path, format!("{}\n", text.trim()).as_bytes(), 0o600)?;
                (has, true)
            }
            _ => (false, false),
        }
    } else {
        (false, false)
    };
    if shadow_path.exists() {
        fs::set_permissions(&shadow_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod console shadow: {e}"))?;
        enforce_owner(&shadow_path, 0, 0)?;
    }

    // Admin keys: var wins over seed, always. No keys is only
    // acceptable when a console password exists; with neither,
    // nobody could log in and firstboot fails closed.
    let authorized_path = config.authorized_keys();
    refuse_symlink(&authorized_path)?;
    let existing = read_capped_text(
        &authorized_path,
        "authorized_keys",
        MAX_AUTHORIZED_KEYS_BYTES,
    )?
    .unwrap_or_default();
    let (keys, seeded) = if !existing.trim().is_empty() {
        (validate_authorized_keys(&existing)?, false)
    } else if let Some(seed) = &config.seed_authorized_keys {
        match read_capped_text(seed, "seed authorized_keys", MAX_AUTHORIZED_KEYS_BYTES) {
            Ok(Some(text)) if !text.trim().is_empty() => {
                (validate_authorized_keys(&text)?, true)
            }
            _ if console_password => (Vec::new(), false),
            _ => {
                return Err(
                    "no admin authorized_keys on var, no seed key and no console password; nobody could log in"
                        .to_string(),
                )
            }
        }
    } else if console_password {
        (Vec::new(), false)
    } else {
        return Err(
            "no admin authorized_keys on var and no console password; nobody could log in"
                .to_string(),
        );
    };
    let keys_text = if keys.is_empty() {
        String::new()
    } else {
        format!("{}\n", keys.join("\n"))
    };
    write_if_drifted(&authorized_path, keys_text.as_bytes(), 0o600)?;
    enforce_owner(&authorized_path, config.admin_uid, config.admin_gid)?;

    // Key-only identity (wizard/seed SSH key, no console
    // password): write the locked shadow explicitly. Without
    // this file the getty cannot distinguish "setup never
    // finished" (offer rerun) from "console locked, SSH only",
    // and its rerun offer loops forever: rerun finds the key
    // identity, exits successfully, getty respawns, repeat
    // (E490 UX audit, 2026-12-25). A locked line is not a
    // credential: identity_exists still requires a real hash
    // or keys, so a later wizard/seed is unaffected.
    if existing_shadow.trim().is_empty() && !seeded_console_shadow && !keys.is_empty() {
        let locked = format!("{}:!\nroot:!\n", config.admin_user);
        write_if_drifted(&shadow_path, locked.as_bytes(), 0o600)?;
        fs::set_permissions(&shadow_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod console shadow: {e}"))?;
        enforce_owner(&shadow_path, 0, 0)?;
    }

    // Daemon config: system-managed, Pure profile on port 22.
    let guest = &config.guest_var_prefix;
    let daemon_config = format!(
        "profile=pure\nadmin_user={}\nhost_key={}\nauthorized_keys={}\naudit_log={}\n",
        config.admin_user,
        guest.join("lib/oxidation/ssh/host_key").display(),
        guest
            .join("home")
            .join(&config.admin_user)
            .join(".ssh/authorized_keys")
            .display(),
        guest.join("log/oxidation-ssh-audit.log").display(),
    );
    let config_path = config.ssh_dir().join("config");
    write_if_drifted(&config_path, daemon_config.as_bytes(), 0o600)?;
    enforce_owner(&config_path, config.admin_uid, config.admin_gid)?;

    // Audit log must exist admin-owned before the daemon appends.
    let audit_path = config.var_dir.join("log/oxidation-ssh-audit.log");
    refuse_symlink(&audit_path)?;
    if !audit_path.exists() {
        write_atomic(&audit_path, b"", 0o600)?;
    }
    fs::set_permissions(&audit_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod audit log: {e}"))?;
    enforce_owner(&audit_path, config.admin_uid, config.admin_gid)?;

    let web_token_generated = ensure_web_token(config)?;

    // Only a valid hostname is reported: the value lands in
    // the machine-readable OXIDATION_FIRSTBOOT_OK line, and a
    // planted hostname file must not inject fields or
    // newlines into it.
    let hostname = read_capped_text(
        &config.var_dir.join("lib/oxidation/hostname"),
        "hostname",
        1024,
    )?
    .map(|text| text.trim().to_string())
    .filter(|text| crate::seed::valid_hostname(text));

    Ok(FirstbootReport {
        host_key_generated: generated,
        host_fingerprint: fingerprint,
        authorized_keys: keys.len(),
        seeded_authorized_keys: seeded,
        console_password,
        seeded_console_shadow,
        web_token_generated,
        hostname,
        admin_user: config.admin_user.clone(),
        seed_source: None,
    })
}

/// Seed sources available to a firstboot run, in precedence
/// order. Directories are already-mounted seed volumes (the
/// binary mounts `OXSEED`/`cidata` by label; tests pass temp
/// dirs). The wizard closure is `Some` only when a local console
/// TTY is present; it returns a validated identity or an error
/// that leaves the machine fail-closed.
pub struct SeedOptions<'a> {
    pub oxseed_dir: Option<PathBuf>,
    pub nocloud_dir: Option<PathBuf>,
    pub wizard: Option<&'a mut dyn FnMut() -> Result<crate::seed::SeedConfig, String>>,
}

impl SeedOptions<'_> {
    pub fn none() -> Self {
        Self {
            oxseed_dir: None,
            nocloud_dir: None,
            wizard: None,
        }
    }
}

/// Firstboot with first-credential seeding. Precedence when var
/// has no credential yet:
///
/// 1. `OXSEED` volume `oxidation-seed.toml`
/// 2. NoCloud `cidata` volume (`meta-data`/`user-data`)
/// 3. image seed files (proof bundles; keyless images have none)
/// 4. console wizard (local TTY only, supplied by the caller)
/// 5. fail closed, exactly as a keyless image did before seeding
///
/// Existing var identity wins over every seed and seeds are not
/// even parsed then, so a stale or malformed seed volume left
/// attached cannot brick a configured machine. A seed that was
/// already applied (marker on var) is ignored on later boots. A
/// present-but-invalid seed is a hard error, not a silent fall
/// through to the wizard: the operator fixes or removes it and
/// reboots, and the boot log says why. A present-but-unreadable
/// seed is the same hard error (see `seed_file_present`).
/// Whether a seed file is there, distinguishing "absent" from
/// "present but cannot be checked". `Path::exists` conflates
/// the two (it returns false on any error), which silently
/// ignored a mislabelled ext4 OXSEED volume under SELinux
/// enforcing: the mount succeeded, firstboot was denied
/// `search` on the unlabeled_t seed root, the seed looked
/// absent, and the wizard was offered with no seed message
/// (run-1955 gate proof, 2026-12-26). Only `NotFound` means
/// absent (an empty seed volume, or no volume at that path);
/// any other error is a hard, plain-English failure, exactly
/// like a present-but-invalid seed, so the operator fixes or
/// removes the volume instead of unknowingly setting the
/// machine up by hand. The error names only our own mount
/// path and the OS error: no seed contents are read, so no
/// seed values can appear in it. A broken symlink counts as
/// present and then fails the read, also loudly.
fn seed_file_present(path: &Path, source: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "{source} seed volume is present but its seed file {} \
             could not be checked: {error}. This happens when the \
             volume's files carry an SELinux label first boot may \
             not read (a mislabelled seed volume under SELinux \
             enforcing; an unlabelled ext4 volume defaults to \
             var_t and is readable); refusing to ignore the seed. \
             Re-create \
             the seed volume as FAT (vfat), or remove it and \
             reboot for console setup.",
            path.display()
        )),
    }
}

pub fn run_with_options(
    config: &FirstbootConfig,
    options: &mut SeedOptions<'_>,
) -> Result<FirstbootReport, String> {
    // A recorded admin (seed/wizard/installer) wins over the
    // image default, so identity checks look in the right home.
    let mut effective = config.clone();
    if let Some(recorded) = crate::seed::recorded_admin_user(&config.var_dir) {
        effective.admin_user = recorded;
    }
    if crate::seed::identity_exists(&effective.var_dir, &effective.admin_user) {
        return run(&effective);
    }

    let mut applied_source: Option<String> = None;
    if !crate::seed::seed_already_applied(&effective.var_dir) {
        if let Some(dir) = &options.oxseed_dir {
            let seed_file = dir.join(crate::seed::SEED_FILE);
            if seed_file_present(&seed_file, "OXSEED")? {
                let bytes = fs::read(&seed_file)
                    .map_err(|e| format!("read {}: {e}", seed_file.display()))?;
                if bytes.len() > crate::seed::MAX_SEED_BYTES {
                    return Err(format!(
                        "OXSEED seed is {} bytes, over the {} byte cap; refusing",
                        bytes.len(),
                        crate::seed::MAX_SEED_BYTES
                    ));
                }
                let text = String::from_utf8(bytes.clone())
                    .map_err(|_| "OXSEED seed is not valid UTF-8; refusing".to_string())?;
                let seed = crate::seed::parse_seed_toml(&text)
                    .map_err(|e| format!("OXSEED seed invalid: {e}"))?;
                let digest = crate::sha256_hex(&bytes);
                let applied = crate::seed::apply_seed_to_var(
                    &effective.var_dir,
                    &seed,
                    &effective.admin_user,
                    Some(&digest),
                )?;
                effective.admin_user = applied.admin_user;
                applied_source = Some(seed.source.as_str().to_string());
            }
        }
        if applied_source.is_none() {
            if let Some(dir) = &options.nocloud_dir {
                let has_seed_files = seed_file_present(&dir.join("meta-data"), "NoCloud cidata")?
                    || seed_file_present(&dir.join("user-data"), "NoCloud cidata")?;
                if has_seed_files {
                    let cloud = crate::cloudinit::load_nocloud_seed(dir)
                        .map_err(|e| format!("NoCloud seed invalid: {e}"))?;
                    if let Some(seed) =
                        crate::seed::seed_from_cloud_config(&cloud, &effective.admin_user)
                            .map_err(|e| format!("NoCloud seed invalid: {e}"))?
                    {
                        let applied = crate::seed::apply_seed_to_var(
                            &effective.var_dir,
                            &seed,
                            &effective.admin_user,
                            cloud.instance_id.as_deref(),
                        )?;
                        effective.admin_user = applied.admin_user;
                        applied_source = Some(seed.source.as_str().to_string());
                    }
                }
            }
        }
    }

    if applied_source.is_none() {
        // Image seed files (proof bundles) count as a seed only
        // when they actually carry a credential; keyless release
        // images have neither file and fall through to the wizard.
        let image_key = effective.seed_authorized_keys.as_ref().is_some_and(|path| {
            read_capped_text(path, "seed authorized_keys", MAX_AUTHORIZED_KEYS_BYTES)
                .is_ok_and(|text| text.is_some_and(|text| !text.trim().is_empty()))
        });
        let image_shadow = effective.seed_console_shadow.as_ref().is_some_and(|path| {
            read_capped_text(path, "seed console shadow", MAX_CONSOLE_SHADOW_BYTES).is_ok_and(
                |text| {
                    text.is_some_and(|text| {
                        validate_console_shadow(&text, &effective.admin_user).unwrap_or(false)
                    })
                },
            )
        });
        if image_key || image_shadow {
            applied_source = Some(crate::seed::SeedSource::ImageSeed.as_str().to_string());
        }
    }

    if applied_source.is_none() {
        if let Some(wizard) = options.wizard.as_deref_mut() {
            let seed = wizard()?;
            let applied = crate::seed::apply_seed_to_var(
                &effective.var_dir,
                &seed,
                &effective.admin_user,
                None,
            )?;
            effective.admin_user = applied.admin_user;
            applied_source = Some(seed.source.as_str().to_string());
        }
    }

    let mut report = run(&effective)?;
    report.seed_source = applied_source;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    // Throwaway test key (generated for this test, never deployed).
    const TEST_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example";

    fn temp_var(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oxpure-firstboot-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(var_dir: PathBuf) -> FirstbootConfig {
        let meta = fs::metadata(".").unwrap();
        FirstbootConfig {
            var_dir,
            guest_var_prefix: PathBuf::from("/var"),
            admin_user: "oxidation".to_string(),
            admin_uid: meta.uid(),
            admin_gid: meta.gid(),
            seed_authorized_keys: None,
            seed_console_shadow: None,
        }
    }

    #[test]
    fn first_boot_generates_host_key_and_second_boot_keeps_it() {
        let var = temp_var("gen");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        assert!(
            !var.join("lib/oxidation/ssh/host_key").exists(),
            "installer staging must not create a host key"
        );
        let first = run(&config(var.clone())).unwrap();
        assert!(first.host_key_generated);
        assert_eq!(first.authorized_keys, 1);
        assert_eq!(first.hostname.as_deref(), Some("pure-01"));
        let key_bytes = fs::read(var.join("lib/oxidation/ssh/host_key")).unwrap();
        let mode = fs::metadata(var.join("lib/oxidation/ssh/host_key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let second = run(&config(var.clone())).unwrap();
        assert!(
            !second.host_key_generated,
            "reboot must not rotate host key"
        );
        assert_eq!(first.host_fingerprint, second.host_fingerprint);
        assert_eq!(
            fs::read(var.join("lib/oxidation/ssh/host_key")).unwrap(),
            key_bytes
        );
        let daemon = fs::read_to_string(var.join("lib/oxidation/ssh/config")).unwrap();
        assert!(daemon.contains("profile=pure"));
        assert!(daemon.contains("host_key=/var/lib/oxidation/ssh/host_key"));
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn key_only_identity_writes_locked_console_shadow() {
        // Regression (E490 UX audit, 2026-12-25): a wizard/seed
        // SSH-key-only identity wrote no shadow file at all, so
        // the getty could not tell "setup never finished" from
        // "console locked, SSH only" and looped its
        // press-Enter-to-rerun-setup offer forever (rerun finds
        // the key identity and exits, getty respawns, repeat).
        // firstboot must materialise the locked state explicitly.
        let var = temp_var("key-only-shadow");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        let report = run(&config(var.clone())).unwrap();
        assert!(!report.console_password);
        let shadow = var.join("lib/oxidation/console/shadow");
        let text = fs::read_to_string(&shadow)
            .expect("key-only identity must still write a locked shadow");
        assert!(text.contains("oxidation:!"), "{text}");
        assert!(text.contains("root:!"), "{text}");
        assert!(!validate_console_shadow(&text, "oxidation").unwrap());
        // Idempotent: second boot keeps the same locked shadow.
        run(&config(var.clone())).unwrap();
        assert_eq!(fs::read_to_string(&shadow).unwrap(), text);
        let _ = fs::remove_dir_all(var);
    }

    #[test]
    fn seed_keys_are_copied_once_and_never_overwrite_var() {
        let var = temp_var("seed");
        let seed = var.join("seed.pub");
        fs::write(&seed, format!("{TEST_PUB}\n")).unwrap();
        let mut cfg = config(var.clone());
        cfg.seed_authorized_keys = Some(seed.clone());
        let report = run(&cfg).unwrap();
        assert!(report.seeded_authorized_keys);
        // Operator rotates keys on var; a stale seed must not win.
        let rotated = format!("{TEST_PUB}\n{TEST_PUB}\n");
        fs::write(var.join("home/oxidation/.ssh/authorized_keys"), &rotated).unwrap();
        fs::write(&seed, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl other\n").unwrap();
        let report = run(&cfg).unwrap();
        assert!(!report.seeded_authorized_keys);
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn missing_admin_key_and_bad_keys_fail_closed() {
        let var = temp_var("nokey");
        assert!(run(&config(var.clone())).is_err());
        assert!(validate_authorized_keys("ssh-rsa AAAA x\n").is_err());
        assert!(
            validate_authorized_keys(concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n")).is_err()
        );
        assert!(validate_authorized_keys("ssh-ed25519 not-base64!! x\n").is_err());
        assert!(validate_authorized_keys("").is_err());
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn authorized_keys_distinct_key_cap() {
        // Regression (run-0055 fuzz slice): no cap on distinct
        // admin keys from seed/installer input.
        let line = |i: u8| {
            let signing = ed25519_dalek::SigningKey::from_bytes(&[i; 32]);
            let key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from(signing));
            key.public_key().to_openssh().unwrap()
        };
        let at_cap: Vec<String> = (0..MAX_AUTHORIZED_KEYS as u8).map(line).collect();
        assert_eq!(
            validate_authorized_keys(&at_cap.join("\n")).unwrap().len(),
            MAX_AUTHORIZED_KEYS
        );
        let mut over = at_cap;
        over.push(line(200));
        assert!(validate_authorized_keys(&over.join("\n")).is_err());
    }

    #[test]
    fn seed_file_present_distinguishes_absent_from_uncheckable() {
        let dir = temp_var("seed-probe");
        // Absent file in a readable dir: no seed, fall through.
        assert!(!seed_file_present(&dir.join("oxidation-seed.toml"), "OXSEED").unwrap());
        // Present file: seed attempted.
        fs::write(dir.join("oxidation-seed.toml"), "# seed\n").unwrap();
        assert!(seed_file_present(&dir.join("oxidation-seed.toml"), "OXSEED").unwrap());
        // Seed path under a regular file: metadata fails with
        // NotADirectory, standing in for the EACCES an
        // unlabelled ext4 seed root gives under SELinux
        // enforcing (root in the test container bypasses DAC,
        // so chmod cannot reproduce EACCES here). That must be
        // a loud error, never "absent".
        let not_a_dir = dir.join("volume");
        fs::write(&not_a_dir, "not a directory").unwrap();
        let error =
            seed_file_present(&not_a_dir.join("oxidation-seed.toml"), "OXSEED").unwrap_err();
        assert!(error.contains("present but its seed file"), "{error}");
        assert!(error.contains("refusing to ignore the seed"), "{error}");
        assert!(error.contains("FAT (vfat)"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_seed_volume_fails_closed_not_wizard() {
        // Regression (run-1955): an unlabelled ext4 OXSEED
        // volume mounted fine but was unreadable under SELinux
        // enforcing, and firstboot silently offered the wizard
        // as if no seed existed. A seed path that cannot be
        // checked must hard-fail before the wizard is reached,
        // for both seed sources.
        for (label, oxseed) in [("oxseed-unreadable", true), ("cidata-unreadable", false)] {
            let var = temp_var(label);
            let not_a_dir = var.join("volume");
            fs::write(&not_a_dir, "not a directory").unwrap();
            let mut wizard = || -> Result<crate::seed::SeedConfig, String> {
                Err("wizard must not run for an unreadable seed".to_string())
            };
            let mut options = SeedOptions {
                oxseed_dir: oxseed.then(|| not_a_dir.clone()),
                nocloud_dir: (!oxseed).then(|| not_a_dir.clone()),
                wizard: Some(&mut wizard),
            };
            let error = run_with_options(&config(var.clone()), &mut options).unwrap_err();
            assert!(error.contains("present but its seed file"), "{error}");
            assert!(error.contains("refusing to ignore the seed"), "{error}");
            let _ = fs::remove_dir_all(&var);
        }
    }

    #[test]
    fn corrupt_existing_host_key_is_not_silently_rotated() {
        let var = temp_var("corrupt");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        fs::create_dir_all(var.join("lib/oxidation/ssh")).unwrap();
        fs::write(var.join("lib/oxidation/ssh/host_key"), "garbage\n").unwrap();
        assert!(run(&config(var.clone())).is_err());
        assert_eq!(
            fs::read_to_string(var.join("lib/oxidation/ssh/host_key")).unwrap(),
            "garbage\n",
            "corrupt key must be left in place for the operator"
        );
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn console_shadow_seed_var_wins_and_plaintext_refused() {
        let var = temp_var("console");
        let hash = hash_console_password("a long console password").unwrap();
        let shadow = format!("oxidation:{hash}\nroot:!\n");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), Some(&shadow)).unwrap();
        let report = run(&config(var.clone())).unwrap();
        assert!(report.console_password);
        assert!(!report.seeded_console_shadow);
        let mode = fs::metadata(var.join("lib/oxidation/console/shadow"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(validate_console_shadow("oxidation:hunter2\n", "oxidation").is_err());
        assert!(hash_console_password("short").is_err());
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn symlinked_key_paths_are_refused() {
        let var = temp_var("symlink");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        fs::create_dir_all(var.join("lib/oxidation/ssh")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", var.join("lib/oxidation/ssh/host_key")).unwrap();
        assert!(run(&config(var.clone())).is_err());
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn web_token_generated_once_kept_and_never_reported() {
        let var = temp_var("webtoken");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        assert!(
            !var.join("lib/oxidation/web-token").exists(),
            "installer staging must not create a web token"
        );
        let first = run(&config(var.clone())).unwrap();
        assert!(first.web_token_generated);
        let token = fs::read_to_string(var.join("lib/oxidation/web-token")).unwrap();
        assert!(valid_web_token(&token));
        assert_eq!(token.trim().len(), 64, "32 random bytes as hex");
        let mode = fs::metadata(var.join("lib/oxidation/web-token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let second = run(&config(var.clone())).unwrap();
        assert!(
            !second.web_token_generated,
            "reboot must not rotate web token"
        );
        assert_eq!(
            fs::read_to_string(var.join("lib/oxidation/web-token")).unwrap(),
            token
        );
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn invalid_existing_web_token_fails_closed() {
        let var = temp_var("webtoken-bad");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        fs::create_dir_all(var.join("lib/oxidation")).unwrap();
        fs::write(var.join("lib/oxidation/web-token"), "short\n").unwrap();
        assert!(run(&config(var.clone())).is_err());
        assert_eq!(
            fs::read_to_string(var.join("lib/oxidation/web-token")).unwrap(),
            "short\n",
            "invalid token left for the operator, not silently rotated"
        );
        assert!(!valid_web_token("has space in it padding padding"));
        assert!(valid_web_token(&"a".repeat(64)));
        let _ = fs::remove_dir_all(&var);
    }
    #[test]
    fn oxseed_applies_once_then_existing_identity_wins() {
        let var = temp_var("oxseed");
        let seed_dir = temp_var("oxseed-vol");
        fs::write(
            seed_dir.join("oxidation-seed.toml"),
            format!(
                "admin_user = \"chris\"\nhostname = \"seed-01\"\nssh_authorized_keys = [\"{TEST_PUB}\"]\n"
            ),
        )
        .unwrap();
        let mut options = SeedOptions {
            oxseed_dir: Some(seed_dir.clone()),
            nocloud_dir: None,
            wizard: None,
        };
        let report = run_with_options(&config(var.clone()), &mut options).unwrap();
        assert_eq!(report.seed_source.as_deref(), Some("oxseed"));
        assert_eq!(report.admin_user, "chris");
        assert_eq!(report.hostname.as_deref(), Some("seed-01"));
        assert_eq!(report.authorized_keys, 1);
        // Second boot with a different (even invalid) seed left
        // attached: existing identity wins, seed is not parsed.
        fs::write(seed_dir.join("oxidation-seed.toml"), "not toml at all").unwrap();
        let report = run_with_options(&config(var.clone()), &mut options).unwrap();
        assert_eq!(report.seed_source, None);
        assert_eq!(report.admin_user, "chris");
        assert!(!report.host_key_generated);
        let _ = fs::remove_dir_all(&var);
        let _ = fs::remove_dir_all(&seed_dir);
    }

    #[test]
    fn invalid_seed_fails_closed_without_wizard_fallthrough() {
        let var = temp_var("badseed");
        let seed_dir = temp_var("badseed-vol");
        fs::write(
            seed_dir.join("oxidation-seed.toml"),
            "console_password = \"plaintext\"\n",
        )
        .unwrap();
        let mut wizard_called = false;
        let mut wizard = || {
            wizard_called = true;
            Err("wizard should not run".to_string())
        };
        let mut options = SeedOptions {
            oxseed_dir: Some(seed_dir.clone()),
            nocloud_dir: None,
            wizard: Some(&mut wizard),
        };
        let err = run_with_options(&config(var.clone()), &mut options).unwrap_err();
        assert!(err.contains("OXSEED seed invalid"), "{err}");
        assert!(!wizard_called);
        assert!(!crate::seed::identity_exists(&var, "oxidation"));
        let _ = fs::remove_dir_all(&var);
        let _ = fs::remove_dir_all(&seed_dir);
    }

    #[test]
    fn nocloud_seed_applies_and_marker_ignores_replay() {
        let var = temp_var("nocloud");
        let seed_dir = temp_var("nocloud-vol");
        fs::write(
            seed_dir.join("meta-data"),
            "instance-id: iid-42\nlocal-hostname: cloud-01\n",
        )
        .unwrap();
        fs::write(
            seed_dir.join("user-data"),
            format!("#cloud-config\nssh_authorized_keys:\n  - {TEST_PUB}\n"),
        )
        .unwrap();
        let mut options = SeedOptions {
            oxseed_dir: None,
            nocloud_dir: Some(seed_dir.clone()),
            wizard: None,
        };
        let report = run_with_options(&config(var.clone()), &mut options).unwrap();
        assert_eq!(report.seed_source.as_deref(), Some("nocloud"));
        assert_eq!(report.hostname.as_deref(), Some("cloud-01"));
        assert!(crate::seed::seed_already_applied(&var));
        let _ = fs::remove_dir_all(&var);
        let _ = fs::remove_dir_all(&seed_dir);
    }

    #[test]
    fn wizard_password_only_identity_boots() {
        let var = temp_var("wizard");
        let hash = hash_console_password("a long console password").unwrap();
        let mut wizard = || {
            Ok(crate::seed::SeedConfig {
                admin_user: Some("chris".to_string()),
                hostname: Some("wizard-01".to_string()),
                authorized_keys: Vec::new(),
                console_password_hash: Some(hash.clone()),
                static_ipv4: None,
                wifi: None,
                source: crate::seed::SeedSource::Wizard,
            })
        };
        let mut options = SeedOptions {
            oxseed_dir: None,
            nocloud_dir: None,
            wizard: Some(&mut wizard),
        };
        let report = run_with_options(&config(var.clone()), &mut options).unwrap();
        assert_eq!(report.seed_source.as_deref(), Some("wizard"));
        assert_eq!(report.admin_user, "chris");
        assert_eq!(report.authorized_keys, 0);
        assert!(report.console_password);
        // Reboot: identity exists, wizard not needed again.
        let mut options = SeedOptions::none();
        let report = run_with_options(&config(var.clone()), &mut options).unwrap();
        assert_eq!(report.seed_source, None);
        assert!(report.console_password);
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn no_seed_no_wizard_still_fails_closed() {
        let var = temp_var("failclosed");
        let mut options = SeedOptions::none();
        assert!(run_with_options(&config(var.clone()), &mut options).is_err());
        // Wizard timeout also fails closed and writes no identity.
        let mut wizard = || Err("wizard timed out with no completed setup".to_string());
        let mut options = SeedOptions {
            oxseed_dir: None,
            nocloud_dir: None,
            wizard: Some(&mut wizard),
        };
        assert!(run_with_options(&config(var.clone()), &mut options).is_err());
        assert!(!crate::seed::identity_exists(&var, "oxidation"));
        let _ = fs::remove_dir_all(&var);
    }
    #[test]
    fn authorized_keys_refuse_control_injection_and_store_canonical() {
        // Regression (run-0155 fuzz slice): a key comment
        // carrying ESC/CR was stored verbatim in
        // authorized_keys, terminal escape injection staged
        // from seed media for whoever later cats the file.
        for bad in [
            format!("{TEST_PUB}\x1b[31mred"),
            format!("{TEST_PUB}\rroot"),
            format!("ssh-ed25519\t{}", TEST_PUB.split(' ').nth(1).unwrap()),
            format!("{TEST_PUB} {}", "x".repeat(MAX_AUTHORIZED_KEY_LINE_BYTES)),
        ] {
            assert!(validate_authorized_keys(&bad).is_err(), "{bad:?}");
        }
        assert!(validate_authorized_keys(&"x".repeat(MAX_AUTHORIZED_KEYS_BYTES + 1)).is_err());
        // Stored form is the canonical rendering (comment
        // preserved, exactly one spelling per key).
        let keys = validate_authorized_keys(TEST_PUB).unwrap();
        assert_eq!(keys, vec![TEST_PUB.to_string()]);
    }

    #[test]
    fn console_shadow_strictness_matches_the_getty() {
        // Regression: firstboot staged hashes the getty's
        // strict parser refuses (absurd Argon2 costs, v!=19,
        // extra colon fields), reporting a password identity
        // whose console login could never work; a root hash
        // or escape-carrying user was staged verbatim.
        let hash = hash_console_password("a long console password").unwrap();
        assert!(
            validate_console_shadow(&format!("oxidation:{hash}\nroot:!\n"), "oxidation").unwrap()
        );
        for bad in [
            format!("root:{hash}\n"),
            "oxidation:$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG\n".to_string(),
            "oxidation:$argon2id$v=16$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG\n".to_string(),
            format!("oxidation:{hash}:extra:fields\n"),
            format!("Bad\x1b[31mUser:{hash}\n"),
        ] {
            assert!(validate_console_shadow(&bad, "oxidation").is_err(), "{bad:?}");
        }
        // User cap.
        let many: Vec<String> = (0..MAX_CONSOLE_SHADOW_USERS + 1)
            .map(|i| format!("user{i}:!"))
            .collect();
        assert!(validate_console_shadow(&many.join("\n"), "oxidation").is_err());
        assert!(hash_console_password("long enough\npassword").is_err());
        assert!(hash_console_password(&"x".repeat(1025)).is_err());
    }

    #[test]
    fn stage_refuses_hostname_injection() {
        let var = temp_var("hostname-inject");
        for bad in ["pure-01\nadmin_user=root", "pure 01", "\x1b[31mpure", ""] {
            assert!(
                stage_var_identity(&var, "oxidation", bad, Some(TEST_PUB), None).is_err(),
                "{bad:?}"
            );
        }
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn corrupt_existing_identity_is_not_replaced_by_seed() {
        // Regression: non-UTF-8 existing authorized_keys /
        // shadow read as "absent" (unwrap_or_default), so a
        // seed silently overwrote the var credential.
        let var = temp_var("corrupt-identity");
        stage_var_identity(&var, "oxidation", "pure-01", Some(TEST_PUB), None).unwrap();
        fs::write(
            var.join("home/oxidation/.ssh/authorized_keys"),
            [0xff, 0xfe, b'\n'],
        )
        .unwrap();
        let seed = var.join("seed.pub");
        fs::write(&seed, format!("{TEST_PUB}\n")).unwrap();
        let mut cfg = config(var.clone());
        cfg.seed_authorized_keys = Some(seed);
        assert!(run(&cfg).is_err());
        assert_eq!(
            fs::read(var.join("home/oxidation/.ssh/authorized_keys")).unwrap(),
            vec![0xff, 0xfe, b'\n'],
            "corrupt var keys left in place, not seed-replaced"
        );
        let _ = fs::remove_dir_all(&var);
    }
    #[test]
    fn authorized_keys_errors_never_echo_key_material() {
        // Regression (run-0155 smoke): the ssh-key error for
        // a mutated key body echoed decoded label bytes
        // including CR into wizard output/logs.
        let err =
            validate_authorized_keys("ssh-ed25519 AAAAC3NzaC1lZDINTE5AAAAIOMqqnkVzrnot a key")
                .unwrap_err();
        assert!(!err.chars().any(char::is_control), "{err:?}");
        assert!(err.contains("not a valid ssh-ed25519 key"), "{err}");
    }
}
