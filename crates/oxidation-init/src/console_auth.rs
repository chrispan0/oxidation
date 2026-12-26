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
//! - Getty input lines (username, password, press-Enter) are read
//!   with a hard byte cap and strict UTF-8: an over-long or
//!   non-UTF-8 line is refused whole and counted as a failed
//!   attempt, never truncated or lossy-decoded into a different
//!   credential that then gets verified (the same rule the
//!   first-boot wizard applies when the password is set). The
//!   remainder of a refused line is discarded up to its newline
//!   so it cannot spill into the next prompt as a second attempt.
//!
//! Zero `unsafe`: Argon2id is the pure-Rust `argon2` crate, echo
//! suppression is rustix termios. No C shim, no PAM.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read as _, Write as _},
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

/// Hard cap on one getty input line (username, password, or a
/// press-Enter answer), in content bytes excluding the line
/// terminator. Generous next to anything the wizard can set
/// (256 characters, at most 1024 bytes) or an operator can
/// provision through `hash_password`, and the same 8192 the
/// wizard's line editor uses; the point is that the pre-auth
/// root getty never allocates without bound on console input
/// and never verifies a truncated prefix of a longer line.
pub const MAX_CONSOLE_LINE_BYTES: usize = 8192;

/// Cap on a password `hash_password` will hash, matching
/// oxidation-pure's `hash_console_password`: a longer plaintext
/// is a provisioning error, not a credential the getty should
/// be expected to reproduce.
pub const MAX_CONSOLE_PASSWORD_BYTES: usize = 1024;

/// Caps on the shadow the pre-auth getty parses, kept in sync
/// with oxidation-pure firstboot's `MAX_CONSOLE_SHADOW_BYTES` /
/// `MAX_CONSOLE_SHADOW_USERS`: var is operator-writable, so an
/// unbounded shadow file is a login-path memory claim.
pub const MAX_CONSOLE_SHADOW_BYTES: usize = 64 * 1024;
pub const MAX_CONSOLE_SHADOW_USERS: usize = 32;

/// Parsed console shadow: user -> Argon2id PHC string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsoleShadow {
    hashes: BTreeMap<String, String>,
}

impl ConsoleShadow {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_CONSOLE_SHADOW_BYTES {
            return Err(format!(
                "console shadow is {} bytes, over the {MAX_CONSOLE_SHADOW_BYTES} byte cap; refusing",
                text.len()
            ));
        }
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
                || user.len() > 32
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
            if hashes.len() > MAX_CONSOLE_SHADOW_USERS {
                return Err(format!(
                    "console shadow names more than {MAX_CONSOLE_SHADOW_USERS} users"
                ));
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
        // Capped read, not read_to_string: the cap is enforced
        // while reading so a planted oversize shadow cannot be
        // loaded whole into the pre-auth getty first.
        let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        io::Read::by_ref(&mut file)
            .take(MAX_CONSOLE_SHADOW_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() > MAX_CONSOLE_SHADOW_BYTES {
            return Err(format!(
                "{} is over the {MAX_CONSOLE_SHADOW_BYTES} byte cap; refusing",
                path.display()
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("{} is not valid UTF-8; refusing", path.display()))?;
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
        // No empty-password path, whatever a shadow line claims,
        // and no unbounded Argon2 input from a caller that did
        // not come through the capped line reader. Both spend a
        // dummy verify so failure timing stays uniform.
        if password.is_empty() || password.len() > MAX_CONSOLE_LINE_BYTES {
            let _ = verify_argon2id(DUMMY_HASH, "oxidation-dummy-password");
            return false;
        }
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
///
/// The cost parameters are bounded, not just present: verify
/// allocates `m` KiB and runs `t` passes in the pre-auth getty,
/// so a shadow line claiming `m=4294967295` is a memory-exhaustion
/// kill of the login path, not a hash. Bounds are generous around
/// `hash_password`'s defaults (m=19456 KiB, t=2, p=1) so a
/// stronger operator-provisioned hash still parses, while an
/// absurd one fails closed at parse time like plaintext does.
pub fn valid_argon2id_phc(hash: &str) -> bool {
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

/// Hash a console password for the shadow file (installer and
/// proof-bundle tooling; the getty itself only verifies).
pub fn hash_password(password: &str) -> Result<String, String> {
    use argon2::{
        password_hash::{PasswordHasher as _, SaltString},
        Argon2,
    };
    // Characters, as the message says: a 4-character multibyte
    // password is not 8. The ceiling and control refusal match
    // oxidation-pure's hash_console_password, so a password
    // hashed here is one the getty can reproduce at login.
    if password.chars().count() < 8 {
        return Err("console password must be at least 8 characters".to_string());
    }
    if password.len() > MAX_CONSOLE_PASSWORD_BYTES {
        return Err("console password is over 1024 bytes".to_string());
    }
    if password.chars().any(char::is_control) {
        return Err("console password contains control characters".to_string());
    }
    // Salt from the kernel RNG; no userspace RNG state to seed.
    let mut salt_bytes = [0u8; 16];
    {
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

/// One audit-log field, made safe to write: control and bidi
/// format characters (a typed username can carry ESC/CR/tab)
/// become `?`, and the field is capped, so a login attempt
/// cannot inject terminal escapes or extra fields into the log
/// whoever later reads it. Empty becomes `-`.
fn audit_field(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars().take(64) {
        let hostile = c.is_control()
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            );
        out.push(if hostile { '?' } else { c });
    }
    if out.is_empty() {
        "-".to_string()
    } else {
        out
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
        let _ = writeln!(
            file,
            "{stamp} console user={} outcome={}",
            audit_field(user),
            audit_field(outcome)
        );
    }
}

/// One getty input line, read under a hard cap with strict
/// UTF-8. `TooLong` and `InvalidUtf8` are whole-line refusals:
/// the line was consumed up to and including its newline (or
/// EOF), nothing of it is handed back, and the caller counts
/// it as a failed attempt. That is the fail-closed opposite
/// of truncating to the cap or lossy-decoding, either of
/// which would verify a different credential than the one
/// typed. `Eof` is a clean end of input with no partial line;
/// a partial line at EOF is returned as `Line` (or refused),
/// matching what `BufRead::read_line` used to deliver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleLine {
    Line(String),
    TooLong,
    InvalidUtf8,
    Eof,
}

/// Best-effort wipe of a plaintext password copy before it is
/// freed. Safe Rust cannot promise the compiler keeps the
/// fill, but the buffer is overwritten rather than returned
/// to the allocator intact (same stance as the wizard).
pub(crate) fn wipe_secret(secret: String) {
    let mut bytes = secret.into_bytes();
    bytes.fill(0);
}

/// Read one console line from `reader`, storing at most
/// `max_bytes` content bytes (plus one, so a trailing CR of a
/// CRLF terminator does not count against the cap). Bytes
/// past the cap are counted and discarded up to the newline,
/// so memory stays bounded however long the line is, and the
/// remainder cannot be reinterpreted as the next answer.
/// EINTR is retried with the partial line intact: Ctrl-C at
/// the prompt is guarded in the getty, so an interrupted read
/// means "retype", not EOF. Exactly one trailing CR before
/// the newline (or at EOF) is stripped; other trailing
/// whitespace, including spaces in a password, is preserved.
pub fn read_console_line<R: io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<ConsoleLine> {
    let mut stored: Vec<u8> = Vec::new();
    // Content bytes seen, excluding the newline but including
    // a possible trailing CR. Saturating: the count only has
    // to stay above the cap once it passes it.
    let mut total: usize = 0;
    let mut saw_any = false;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                stored.fill(0);
                return Err(error);
            }
        };
        if chunk.is_empty() {
            // EOF: clean only when no partial line is pending.
            if !saw_any {
                return Ok(ConsoleLine::Eof);
            }
            break;
        }
        saw_any = true;
        let (take, terminated) = match chunk.iter().position(|&byte| byte == b'\n') {
            Some(index) => (index, true),
            None => (chunk.len(), false),
        };
        // Keep at most max_bytes + 1 bytes: enough to decide
        // the cap after stripping one trailing CR, never the
        // whole of an over-long line.
        let room = max_bytes.saturating_add(1).saturating_sub(stored.len());
        let copy = take.min(room);
        stored.extend_from_slice(&chunk[..copy]);
        total = total.saturating_add(take);
        reader.consume(take + usize::from(terminated));
        if terminated {
            break;
        }
    }
    if stored.last() == Some(&b'\r') && total <= max_bytes.saturating_add(1) {
        // One CR of a CRLF terminator is not content. When the
        // line overflowed storage the last stored byte is not
        // the line's last byte, so this only runs when the
        // whole line fit in `stored`.
        stored.pop();
        total -= 1;
    }
    if total > max_bytes {
        stored.fill(0);
        return Ok(ConsoleLine::TooLong);
    }
    match String::from_utf8(stored) {
        Ok(line) => Ok(ConsoleLine::Line(line)),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            Ok(ConsoleLine::InvalidUtf8)
        }
    }
}

/// Read a password line with terminal echo disabled when stdin is
/// a tty (serial console in QEMU proofs is a tty; a pipe keeps
/// echo state untouched). The newline is echoed by us so the next
/// prompt starts on a fresh line. Over-long and non-UTF-8 lines
/// come back as whole-line refusals (see `ConsoleLine`), never
/// as a truncated or lossy password to verify; echo is restored
/// on every path, including a read error.
pub fn read_password(prompt: &str) -> io::Result<ConsoleLine> {
    print!("{prompt}");
    io::stdout().flush()?;
    let stdin = io::stdin();
    let restore = disable_echo(&stdin);
    let result = read_console_line(&mut stdin.lock(), MAX_CONSOLE_LINE_BYTES);
    if let Some(termios) = restore {
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &termios);
        println!();
    }
    result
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
    fn shadow_rejects_absurd_argon2_cost_parameters() {
        // Verify allocates m KiB in the pre-auth getty: unbounded
        // cost parameters in a shadow line are a login-path OOM.
        for hash in [
            "$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            "$argon2id$v=19$m=1048576,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            "$argon2id$v=19$m=19456,t=4294967295,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            "$argon2id$v=19$m=19456,t=2,p=255$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            "$argon2id$v=999$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            "$argon2id$v=19$m=8,t=1,p=1$QQ$QQ",
        ] {
            assert!(!valid_argon2id_phc(hash), "{hash}");
            assert!(ConsoleShadow::parse(&format!("oxidation:{hash}\n")).is_err());
        }
        // The dummy-hash shape hash_password emits still parses.
        assert!(valid_argon2id_phc(DUMMY_HASH));
    }

    #[test]
    fn lockout_delay_grows_and_caps() {
        assert_eq!(failure_delay(0), Duration::ZERO);
        assert_eq!(failure_delay(1), Duration::from_secs(2));
        assert_eq!(failure_delay(3), Duration::from_secs(4));
        assert_eq!(failure_delay(5), Duration::from_secs(16));
        assert_eq!(failure_delay(20), Duration::from_secs(60));
    }

    fn read_all(input: &[u8], cap: usize) -> Vec<ConsoleLine> {
        let mut reader = io::Cursor::new(input.to_vec());
        let mut lines = Vec::new();
        loop {
            let line = read_console_line(&mut reader, cap).unwrap();
            let done = line == ConsoleLine::Eof;
            lines.push(line);
            if done {
                return lines;
            }
        }
    }

    #[test]
    fn console_line_basic_crlf_spaces_and_eof() {
        assert_eq!(read_all(b"", 8), vec![ConsoleLine::Eof]);
        assert_eq!(
            read_all(b"\n", 8),
            vec![ConsoleLine::Line(String::new()), ConsoleLine::Eof]
        );
        assert_eq!(
            read_all(b"oxidation\r\n", 64),
            vec![ConsoleLine::Line("oxidation".into()), ConsoleLine::Eof]
        );
        // Password spaces and tabs are content, not trimming.
        assert_eq!(
            read_all(b"  pass word\t \nnext\n", 64),
            vec![
                ConsoleLine::Line("  pass word\t ".into()),
                ConsoleLine::Line("next".into()),
                ConsoleLine::Eof
            ]
        );
        // Partial line at EOF is delivered, then clean EOF.
        assert_eq!(
            read_all(b"partial", 64),
            vec![ConsoleLine::Line("partial".into()), ConsoleLine::Eof]
        );
        assert_eq!(
            read_all(b"partial\r", 64),
            vec![ConsoleLine::Line("partial".into()), ConsoleLine::Eof]
        );
        // Only one CR is terminator; a second is content (and
        // will simply fail password verification, as a control
        // character the wizard never lets a password contain).
        assert_eq!(
            read_all(b"abc\r\r\n", 64),
            vec![ConsoleLine::Line("abc\r".into()), ConsoleLine::Eof]
        );
    }

    #[test]
    fn console_line_cap_is_exact_and_refusal_consumes_the_line() {
        let cap = MAX_CONSOLE_LINE_BYTES;
        let exact = vec![b'x'; cap];
        let mut input = exact.clone();
        input.extend_from_slice(b"\r\n");
        assert_eq!(
            read_all(&input, cap),
            vec![
                ConsoleLine::Line(String::from_utf8(exact).unwrap()),
                ConsoleLine::Eof
            ],
            "cap-sized line plus CRLF fits"
        );
        // One byte over: refused whole, and the remainder does
        // not spill into the next prompt as a second attempt.
        let mut input = vec![b'x'; cap + 1];
        input.extend_from_slice(b"\nsecond\n");
        assert_eq!(
            read_all(&input, cap),
            vec![
                ConsoleLine::TooLong,
                ConsoleLine::Line("second".into()),
                ConsoleLine::Eof
            ]
        );
        // Far over, no newline at all: still one refusal at
        // EOF, bounded storage, then clean EOF.
        let input = vec![b'y'; cap * 4];
        assert_eq!(
            read_all(&input, cap),
            vec![ConsoleLine::TooLong, ConsoleLine::Eof]
        );
        // Small-cap boundary, including CR accounting.
        assert_eq!(
            read_all(b"abcd\r\nabcde\nabcde\r\n", 4),
            vec![
                ConsoleLine::Line("abcd".into()),
                ConsoleLine::TooLong,
                ConsoleLine::TooLong,
                ConsoleLine::Eof
            ]
        );
    }

    #[test]
    fn console_line_non_utf8_refused_whole_never_lossy() {
        assert_eq!(
            read_all(b"\xff\xfe\nsecond\n", 64),
            vec![
                ConsoleLine::InvalidUtf8,
                ConsoleLine::Line("second".into()),
                ConsoleLine::Eof
            ]
        );
        // Valid prefix, invalid tail: no partial line handed back.
        assert_eq!(
            read_all(b"correct horse \xc3\x28\n", 64),
            vec![ConsoleLine::InvalidUtf8, ConsoleLine::Eof]
        );
        // Truncated multibyte at EOF, and an over-long line
        // that is also non-UTF-8 (either refusal is fail-closed;
        // length is reported first).
        assert_eq!(
            read_all(&"caf\u{e9}".as_bytes()[..4], 64),
            vec![ConsoleLine::InvalidUtf8, ConsoleLine::Eof]
        );
        assert_eq!(
            read_all(b"\xff\xff\xff\xff\xff\n", 4),
            vec![ConsoleLine::TooLong, ConsoleLine::Eof]
        );
        // Multibyte UTF-8 within the byte cap is fine.
        assert_eq!(
            read_all("p\u{e4}ssw\u{f6}rd \u{1f510}\n".as_bytes(), 64),
            vec![
                ConsoleLine::Line("p\u{e4}ssw\u{f6}rd \u{1f510}".into()),
                ConsoleLine::Eof
            ]
        );
    }

    /// BufRead that dribbles one byte per fill_buf and injects
    /// EINTR, proving chunk boundaries and interrupted reads
    /// neither lose nor duplicate bytes.
    struct Dribble {
        data: Vec<u8>,
        pos: usize,
        interrupts_left: usize,
    }
    impl io::Read for Dribble {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let chunk = io::BufRead::fill_buf(self)?;
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            io::BufRead::consume(self, n);
            Ok(n)
        }
    }
    impl io::BufRead for Dribble {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.interrupts_left > 0 {
                self.interrupts_left -= 1;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let end = (self.pos + 1).min(self.data.len());
            Ok(&self.data[self.pos..end])
        }
        fn consume(&mut self, amt: usize) {
            self.pos = (self.pos + amt).min(self.data.len());
            // Re-arm an interrupt after every consumed byte.
            self.interrupts_left = 1;
        }
    }

    #[test]
    fn console_line_survives_dribble_and_eintr() {
        let mut reader = Dribble {
            data: b"user\r\npass word\n\xff\nlast".to_vec(),
            pos: 0,
            interrupts_left: 2,
        };
        assert_eq!(
            read_console_line(&mut reader, 64).unwrap(),
            ConsoleLine::Line("user".into())
        );
        assert_eq!(
            read_console_line(&mut reader, 64).unwrap(),
            ConsoleLine::Line("pass word".into())
        );
        assert_eq!(
            read_console_line(&mut reader, 64).unwrap(),
            ConsoleLine::InvalidUtf8
        );
        assert_eq!(
            read_console_line(&mut reader, 64).unwrap(),
            ConsoleLine::Line("last".into())
        );
        assert_eq!(
            read_console_line(&mut reader, 64).unwrap(),
            ConsoleLine::Eof
        );
    }

    #[test]
    fn console_line_matches_oracle_on_generated_input() {
        // Deterministic xorshift property slice (no new deps):
        // random byte soup from an alphabet with terminators,
        // CR, and invalid UTF-8, read at a small cap, must
        // match an independent segment oracle exactly, line
        // for line, and end in a repeatable EOF.
        let alphabet: &[u8] = b"ab \t\r\n\xff\xc3\xa9\x00\x1b";
        let mut state: u64 = 0x243f_6a88_85a3_08d3;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let len = (next() % 65) as usize;
            let input: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let cap = 8;
            // Oracle: split on \n; a trailing \n does not make
            // an extra empty line, empty input makes none.
            let mut segments: Vec<&[u8]> = input.split(|&b| b == b'\n').collect();
            if input.is_empty() || input.last() == Some(&b'\n') {
                segments.pop();
            }
            let mut expected: Vec<ConsoleLine> = segments
                .iter()
                .map(|segment| {
                    let content = segment.strip_suffix(b"\r").unwrap_or(segment);
                    if content.len() > cap {
                        ConsoleLine::TooLong
                    } else if let Ok(text) = std::str::from_utf8(content) {
                        ConsoleLine::Line(text.to_string())
                    } else {
                        ConsoleLine::InvalidUtf8
                    }
                })
                .collect();
            expected.push(ConsoleLine::Eof);
            let got = read_all(&input, cap);
            assert_eq!(got, expected, "input {input:?}");
            for line in &got {
                if let ConsoleLine::Line(text) = line {
                    assert!(text.len() <= cap && !text.contains('\n'));
                }
            }
        }
    }

    #[test]
    fn hash_password_bounds_match_firstboot() {
        // 4 multibyte characters are 8 bytes, not 8 characters.
        assert!(hash_password("\u{e9}\u{e9}\u{e9}\u{e9}").is_err());
        assert!(hash_password("long enough\tpassword").is_err());
        assert!(hash_password(&"x".repeat(MAX_CONSOLE_PASSWORD_BYTES + 1)).is_err());
        assert!(hash_password(&"x".repeat(MAX_CONSOLE_PASSWORD_BYTES)).is_ok());
    }

    #[test]
    fn verify_refuses_empty_and_overlong_passwords() {
        let hash = hash_password("correct horse battery").unwrap();
        let shadow = ConsoleShadow::parse(&format!("oxidation:{hash}\n")).unwrap();
        assert!(!shadow.verify("oxidation", ""));
        assert!(!shadow.verify("oxidation", &"x".repeat(MAX_CONSOLE_LINE_BYTES + 1)));
        assert!(shadow.verify("oxidation", "correct horse battery"));
    }

    #[test]
    fn shadow_caps_users_name_length_and_size() {
        let many: String = (0..=MAX_CONSOLE_SHADOW_USERS)
            .map(|i| format!("user{i}:!\n"))
            .collect();
        assert!(ConsoleShadow::parse(&many).is_err());
        let at_cap: String = (0..MAX_CONSOLE_SHADOW_USERS)
            .map(|i| format!("user{i}:!\n"))
            .collect();
        assert!(ConsoleShadow::parse(&at_cap).is_ok());
        assert!(ConsoleShadow::parse(&format!("{}:!\n", "a".repeat(33))).is_err());
        assert!(ConsoleShadow::parse(&format!("{}:!\n", "a".repeat(32))).is_ok());
        let oversize = format!("#{}\nroot:!\n", "x".repeat(MAX_CONSOLE_SHADOW_BYTES));
        assert!(ConsoleShadow::parse(&oversize).is_err());
    }

    #[test]
    fn shadow_load_is_capped_and_strict_utf8() {
        let dir = crate::test_support::TempDir::new();
        let path = dir.0.join("shadow");
        fs::write(&path, vec![b'x'; MAX_CONSOLE_SHADOW_BYTES + 1]).unwrap();
        assert!(ConsoleShadow::load(&path).is_err());
        fs::write(&path, b"oxidation:!\n\xff\n").unwrap();
        assert!(ConsoleShadow::load(&path).is_err());
        fs::write(&path, b"oxidation:!\nroot:!\n").unwrap();
        assert!(ConsoleShadow::load(&path).is_ok());
    }

    #[test]
    fn audit_field_neutralizes_controls_and_caps() {
        assert_eq!(audit_field("oxidation"), "oxidation");
        assert_eq!(audit_field("a\x1b[31m\r\nb\tc"), "a?[31m??b?c");
        assert_eq!(audit_field(""), "-");
        assert_eq!(audit_field(&"u".repeat(200)).len(), 64);
        assert_eq!(audit_field("x\u{202e}y"), "x?y");
    }
}
