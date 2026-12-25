//! Console authentication for Oxidation Pure: passwordless root is
//! dead.
//!
//! Contract (alpha):
//! - The console getty authenticates the **admin user** (the same
//!   account SSH keys belong to, uid >= 1000) with a password whose
//!   Argon2id PHC hash lives on the persistent var partition at
//!   `/var/lib/oxidation/console/shadow` (root-owned, 0600, one
//!   `user:$argon2id$...` line per account).
//! - `root` is locked unless an explicit `root:` hash line exists;
//!   there is no empty-password, no passwordless, and no
//!   press-enter path. A missing/unreadable shadow file fails
//!   closed: the getty says so and offers no shell (SSH key login
//!   remains the recovery path; `ox.getty=0` disables the console).
//! - The installer hashes the operator's console password at
//!   install time and injects only the hash into var
//!   (`oxidation-pure-install --console-password-file`, plaintext
//!   never written to the disk image). Proof bundles may seed a
//!   hash the same way SSH seed keys work: firstboot copies
//!   `/etc/oxidation/console-shadow.seed` into var only when var
//!   has none, and var always wins afterwards.
//! - After a successful login the shell runs **as the admin uid**,
//!   not root. Reboot/poweroff from the console shell are allowed
//!   for the authenticated admin (physical console presence is the
//!   authorization, as on any server OS); everything else the
//!   shell does is unprivileged.
//! - Failed attempts are delayed and, after 3 in a row, locked out
//!   with a growing delay. Attempts are appended to
//!   `/var/log/oxidation-console.log` (user + outcome, never the
//!   password).
//!
//! Zero `unsafe`: Argon2id is the pure-Rust `argon2` crate, echo
//! suppression is rustix termios. No C shim, no PAM.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Guest path of the console shadow file on persistent var.
pub const CONSOLE_SHADOW_PATH: &str = "/var/lib/oxidation/console/shadow";
/// Seed hash a proof/installer image may carry; firstboot copies
/// it to var only if var has no shadow yet.
pub const CONSOLE_SHADOW_SEED: &str = "/etc/oxidation/console-shadow.seed";
/// Append-only console login audit log on var.
pub const CONSOLE_AUDIT_LOG: &str = "/var/log/oxidation-console.log";

/// Parsed console shadow: user -> Argon2id PHC string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsoleShadow {
    hashes: BTreeMap<String, String>,
}

impl ConsoleShadow {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut hashes = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (user, hash) = line
                .split_once(':')
                .ok_or_else(|| format!("console shadow line {}: expected user:hash", index + 1))?;
            let user = user.trim();
            let hash = hash.trim();
            if user.is_empty()
                || !user
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
            {
                return Err(format!(
                    "console shadow line {}: bad user {user:?}",
                    index + 1
                ));
            }
            // Locked accounts are explicit: `user:!` or `user:*`.
            if hash != "!" && hash != "*" && !valid_argon2id_phc(hash) {
                return Err(format!(
                    "console shadow line {}: hash for {user} is not Argon2id PHC (refusing plaintext/weak format)",
                    index + 1
                ));
            }
            if hashes.insert(user.to_string(), hash.to_string()).is_some() {
                return Err(format!("console shadow: duplicate user {user}"));
            }
        }
        Ok(Self { hashes })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        // Refuse a symlinked shadow: var is operator-writable and
        // the getty runs as root before authentication.
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("{} is a symlink; refusing", path.display()))
            }
            Ok(_) => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    /// True when `user` has a usable (non-locked) hash.
    pub fn has_password(&self, user: &str) -> bool {
        self.hashes
            .get(user)
            .is_some_and(|hash| hash != "!" && hash != "*")
    }

    pub fn users(&self) -> Vec<&str> {
        self.hashes.keys().map(String::as_str).collect()
    }

    /// Verify a password. Unknown/locked users run a dummy verify
    /// against a fixed hash so timing does not enumerate accounts,
    /// and always fail.
    pub fn verify(&self, user: &str, password: &str) -> bool {
        match self.hashes.get(user) {
            Some(hash) if hash != "!" && hash != "*" => verify_argon2id(hash, password),
            _ => {
                let _ = verify_argon2id(DUMMY_HASH, password);
                false
            }
        }
    }
}

/// A real Argon2id PHC hash of a throwaway password, used only to
/// spend the same time on unknown/locked users as on real ones.
const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";

/// Structural PHC check (the argon2 crate does full parsing at
/// verify time): `$argon2id$v=19$m=...,t=...,p=...$salt$hash`.
pub fn valid_argon2id_phc(hash: &str) -> bool {
    let parts: Vec<&str> = hash.split('$').collect();
    parts.len() == 6
        && parts[0].is_empty()
        && parts[1] == "argon2id"
        && parts[2].starts_with("v=")
        && parts[3].contains("m=")
        && parts[3].contains("t=")
        && parts[3].contains("p=")
        && !parts[4].is_empty()
        && !parts[5].is_empty()
        && hash.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '$' | '=' | ',' | '+' | '/' | '.' | '-' | '_')
        })
}

/// Hash a console password for the shadow file (installer and
/// proof-bundle tooling; the getty itself only verifies).
pub fn hash_password(password: &str) -> Result<String, String> {
    use argon2::{
        password_hash::{PasswordHasher as _, SaltString},
        Argon2,
    };
    if password.len() < 8 {
        return Err("console password must be at least 8 characters".to_string());
    }
    // Salt from the kernel RNG; no userspace RNG state to seed.
    let mut salt_bytes = [0u8; 16];
    {
        use std::io::Read as _;
        fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut salt_bytes))
            .map_err(|e| format!("read /dev/urandom for salt: {e}"))?;
    }
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("encode salt: {e}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| format!("argon2id hash: {e}"))
}

fn verify_argon2id(phc: &str, password: &str) -> bool {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier as _},
        Argon2,
    };
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Lockout policy: first two failures are a flat 2 s delay; from
/// the third, delay doubles per failure up to 60 s. Pure function
/// so the policy is unit-tested, not just described.
pub fn failure_delay(consecutive_failures: u32) -> Duration {
    match consecutive_failures {
        0 => Duration::ZERO,
        1 | 2 => Duration::from_secs(2),
        n => Duration::from_secs((1u64 << (n - 1).min(6)).min(60)),
    }
}

/// Append one audit line. Best-effort: a full var must not turn
/// into a login bypass or a getty crash.
pub fn audit(user: &str, outcome: &str) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(CONSOLE_AUDIT_LOG)
    {
        let _ = writeln!(file, "{stamp} console user={user} outcome={outcome}");
    }
}

/// Read a password line with terminal echo disabled when stdin is
/// a tty (serial console in QEMU proofs is a tty; a pipe keeps
/// echo state untouched). The newline is echoed by us so the next
/// prompt starts on a fresh line.
pub fn read_password(prompt: &str) -> io::Result<String> {
    use std::io::BufRead as _;
    print!("{prompt}");
    io::stdout().flush()?;
    let stdin = io::stdin();
    let restore = disable_echo(&stdin);
    let mut line = String::new();
    let result = stdin.lock().read_line(&mut line);
    if let Some(termios) = restore {
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &termios);
        println!();
    }
    result?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn disable_echo(stdin: &io::Stdin) -> Option<rustix::termios::Termios> {
    let original = rustix::termios::tcgetattr(stdin).ok()?;
    let mut quiet = original.clone();
    quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
    rustix::termios::tcsetattr(stdin, rustix::termios::OptionalActions::Now, &quiet).ok()?;
    Some(original)
}

/// Where the getty looks for the shadow, overridable for tests.
pub fn shadow_path() -> PathBuf {
    std::env::var_os("OX_CONSOLE_SHADOW")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONSOLE_SHADOW_PATH))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verify_roundtrip_and_wrong_password() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(valid_argon2id_phc(&hash), "{hash}");
        let shadow = ConsoleShadow::parse(&format!("oxidation:{hash}\nroot:!\n")).unwrap();
        assert!(shadow.has_password("oxidation"));
        assert!(!shadow.has_password("root"), "root locked by default");
        assert!(shadow.verify("oxidation", "correct horse battery"));
        assert!(!shadow.verify("oxidation", "wrong password"));
        assert!(!shadow.verify("root", "correct horse battery"));
        assert!(!shadow.verify("nosuchuser", "correct horse battery"));
        assert!(hash_password("short").is_err());
    }

    #[test]
    fn shadow_rejects_plaintext_and_duplicates() {
        assert!(ConsoleShadow::parse("oxidation:hunter2\n").is_err());
        assert!(ConsoleShadow::parse("oxidation:$6$salt$sha512crypt\n").is_err());
        let hash = hash_password("long enough password").unwrap();
        assert!(ConsoleShadow::parse(&format!("a:{hash}\na:{hash}\n")).is_err());
        assert!(ConsoleShadow::parse("Bad User:!\n").is_err());
        assert!(ConsoleShadow::parse("# comment\n\nroot:*\n").is_ok());
    }

    #[test]
    fn lockout_delay_grows_and_caps() {
        assert_eq!(failure_delay(0), Duration::ZERO);
        assert_eq!(failure_delay(1), Duration::from_secs(2));
        assert_eq!(failure_delay(3), Duration::from_secs(4));
        assert_eq!(failure_delay(5), Duration::from_secs(16));
        assert_eq!(failure_delay(20), Duration::from_secs(60));
    }
}
