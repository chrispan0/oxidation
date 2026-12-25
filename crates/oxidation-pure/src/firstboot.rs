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
}

fn valid_admin_user(name: &str) -> bool {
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
pub fn validate_authorized_keys(text: &str) -> Result<Vec<String>, String> {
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
        if !line.starts_with("ssh-ed25519 ") {
            return Err(format!(
                "authorized_keys line {}: only plain ssh-ed25519 keys are accepted",
                index + 1
            ));
        }
        let key = ssh_key::PublicKey::from_openssh(line)
            .map_err(|e| format!("authorized_keys line {}: {e}", index + 1))?;
        if key.algorithm() != ssh_key::Algorithm::Ed25519 {
            return Err(format!(
                "authorized_keys line {}: not an Ed25519 key",
                index + 1
            ));
        }
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        if !seen.contains(&fingerprint) {
            seen.push(fingerprint);
            lines.push(line.to_string());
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
pub fn validate_console_shadow(text: &str, admin_user: &str) -> Result<bool, String> {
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
        if seen.iter().any(|s| s == user) {
            return Err(format!("console shadow: duplicate user {user}"));
        }
        seen.push(user.to_string());
        if hash == "!" || hash == "*" {
            continue;
        }
        let parts: Vec<&str> = hash.split('$').collect();
        let phc = parts.len() == 6
            && parts[1] == "argon2id"
            && parts[2].starts_with("v=")
            && parts[3].contains("m=")
            && !parts[4].is_empty()
            && !parts[5].is_empty();
        if !phc {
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

fn refuse_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{} is a symlink; refusing", path.display()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn ensure_dir(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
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
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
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

fn write_if_drifted(path: &Path, bytes: &[u8], mode: u32) -> Result<bool, String> {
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
    let bytes = fs::read(path).map_err(|e| format!("read host key {}: {e}", path.display()))?;
    let key = ssh_key::PrivateKey::from_openssh(&bytes)
        .map_err(|e| format!("existing host key is invalid ({e}); refusing to rotate identity"))?;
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
        format!("{}\n", hostname.trim()).as_bytes(),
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
        let existing = fs::read_to_string(&path)
            .map_err(|e| format!("read web token {}: {e}", path.display()))?;
        if !valid_web_token(&existing) {
            return Err(
                "existing web token is invalid; refusing to silently rotate it                  (replace /var/lib/oxidation/web-token and restart oxidation-web)"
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

    // Admin keys: var wins over seed, always.
    let authorized_path = config.authorized_keys();
    refuse_symlink(&authorized_path)?;
    let existing = fs::read_to_string(&authorized_path).unwrap_or_default();
    let (keys, seeded) = if !existing.trim().is_empty() {
        (validate_authorized_keys(&existing)?, false)
    } else if let Some(seed) = &config.seed_authorized_keys {
        match fs::read_to_string(seed) {
            Ok(text) if !text.trim().is_empty() => (validate_authorized_keys(&text)?, true),
            _ => {
                return Err(
                    "no admin authorized_keys on var and no seed key; nobody could log in"
                        .to_string(),
                )
            }
        }
    } else {
        return Err("no admin authorized_keys on var; nobody could log in".to_string());
    };
    write_if_drifted(
        &authorized_path,
        format!("{}\n", keys.join("\n")).as_bytes(),
        0o600,
    )?;
    enforce_owner(&authorized_path, config.admin_uid, config.admin_gid)?;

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

    // Console shadow: var wins over seed, same rule as SSH keys.
    // Absence is not a firstboot failure (SSH key login remains),
    // but it is reported so the boot log shows console=locked
    // instead of silently offering no console.
    ensure_dir(&config.var_dir.join("lib/oxidation/console"), 0o700, None)?;
    let shadow_path = config.console_shadow();
    refuse_symlink(&shadow_path)?;
    let existing_shadow = fs::read_to_string(&shadow_path).unwrap_or_default();
    let (console_password, seeded_console_shadow) = if !existing_shadow.trim().is_empty() {
        (
            validate_console_shadow(&existing_shadow, &config.admin_user)?,
            false,
        )
    } else if let Some(seed) = &config.seed_console_shadow {
        match fs::read_to_string(seed) {
            Ok(text) if !text.trim().is_empty() => {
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
    let web_token_generated = ensure_web_token(config)?;

    let hostname = fs::read_to_string(config.var_dir.join("lib/oxidation/hostname"))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());

    Ok(FirstbootReport {
        host_key_generated: generated,
        host_fingerprint: fingerprint,
        authorized_keys: keys.len(),
        seeded_authorized_keys: seeded,
        console_password,
        seeded_console_shadow,
        web_token_generated,
        hostname,
    })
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
}
