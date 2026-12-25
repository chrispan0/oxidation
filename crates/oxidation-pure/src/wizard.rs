//! Console first-boot wizard: the local-TTY path to a first
//! credential when a keyless image boots with no seed volume.
//!
//! Contract (docs/pure-installer.md):
//!
//! - Runs only when var has no credential and no seed volume
//!   supplied one, and only on a local console TTY (the caller
//!   checks `is_terminal` on `/dev/console`; there is no network
//!   path into this code, networking is still withheld).
//! - Prompts for the admin username and hostname, then one
//!   credential: paste an SSH public key, set a console password
//!   (echo off, typed twice), or generate a console password
//!   (shown once, retyped to prove it was recorded). Passwords
//!   are Argon2id-hashed in memory; plaintext is never written.
//! - Nothing is written until the operator confirms the summary
//!   with `YES`. Timeout, EOF, Ctrl-C, too many bad answers, or a
//!   non-`YES` confirmation all abort with nothing written, and
//!   firstboot then fails closed exactly as before this wizard
//!   existed: no network services, console rescue only.
//! - The state machine is IO-agnostic ([`WizardIo`]) so tests
//!   drive it with scripted answers, including timeout/EOF at
//!   every stage. The real console implementation (deadline,
//!   echo suppression) lives in the firstboot binary.

use crate::firstboot::{hash_console_password, valid_admin_user, validate_authorized_keys};
use crate::seed::{valid_hostname, SeedConfig, SeedSource};

/// Why the wizard did not produce an identity. Every variant
/// leaves var untouched and firstboot fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardError {
    /// No input before the overall deadline.
    Timeout,
    /// Console closed / EOF (serial disconnect, Ctrl-D).
    Eof,
    /// Operator declined the confirmation or exhausted retries.
    Aborted(String),
    /// Console IO failure.
    Io(String),
}

impl std::fmt::Display for WizardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WizardError::Timeout => write!(f, "wizard timed out with no completed setup"),
            WizardError::Eof => write!(f, "wizard console closed before setup completed"),
            WizardError::Aborted(why) => write!(f, "wizard aborted: {why}"),
            WizardError::Io(why) => write!(f, "wizard console IO failed: {why}"),
        }
    }
}

/// Console IO for the wizard. `prompt_secret` must not echo on a
/// real terminal; mock implementations just return scripted text.
pub trait WizardIo {
    fn say(&mut self, text: &str);
    fn prompt(&mut self, text: &str) -> Result<String, WizardError>;
    fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError>;
}

const MAX_ATTEMPTS: usize = 3;
const MAX_KEYS: usize = 4;
/// Wizard-set console passwords are the only credential on the
/// password path, so the floor is higher than the installer's
/// historical 8.
pub const MIN_WIZARD_PASSWORD: usize = 12;

fn prompt_validated<F>(
    io: &mut dyn WizardIo,
    label: &str,
    default: &str,
    validate: F,
) -> Result<String, WizardError>
where
    F: Fn(&str) -> Result<String, String>,
{
    for _ in 0..MAX_ATTEMPTS {
        let answer = io.prompt(&format!("{label} [{default}]: "))?;
        let answer = answer.trim();
        let candidate = if answer.is_empty() {
            default.to_string()
        } else {
            answer.to_string()
        };
        match validate(&candidate) {
            Ok(value) => return Ok(value),
            Err(why) => io.say(&format!("  {why}; try again.\n")),
        }
    }
    Err(WizardError::Aborted(format!(
        "too many invalid {label} answers"
    )))
}

fn prompt_keys(io: &mut dyn WizardIo) -> Result<Vec<String>, WizardError> {
    let mut keys = Vec::new();
    for attempt in 0..MAX_ATTEMPTS {
        let _ = attempt;
        let answer = io.prompt("Paste SSH public key (ssh-ed25519 ...): ")?;
        match validate_authorized_keys(answer.trim()) {
            Ok(validated) => {
                keys.extend(validated);
                break;
            }
            Err(why) => io.say(&format!("  {why}; try again.\n")),
        }
        if attempt == MAX_ATTEMPTS - 1 {
            return Err(WizardError::Aborted(
                "too many invalid SSH key answers".to_string(),
            ));
        }
    }
    while keys.len() < MAX_KEYS {
        let answer = io.prompt("Another key, or Enter to finish: ")?;
        if answer.trim().is_empty() {
            break;
        }
        match validate_authorized_keys(answer.trim()) {
            Ok(validated) => {
                for key in validated {
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
            Err(why) => io.say(&format!("  {why}; that key was not added.\n")),
        }
    }
    Ok(keys)
}

fn prompt_set_password(io: &mut dyn WizardIo) -> Result<String, WizardError> {
    for _ in 0..MAX_ATTEMPTS {
        let first = io.prompt_secret(&format!(
            "Console password (at least {MIN_WIZARD_PASSWORD} characters): "
        ))?;
        if first.len() < MIN_WIZARD_PASSWORD {
            io.say("  Too short; try again.\n");
            continue;
        }
        let second = io.prompt_secret("Repeat console password: ")?;
        if first == second {
            return Ok(first);
        }
        io.say("  Passwords did not match; try again.\n");
    }
    Err(WizardError::Aborted(
        "console password was not confirmed".to_string(),
    ))
}

fn prompt_generated_password(
    io: &mut dyn WizardIo,
    generate: &dyn Fn() -> Result<String, String>,
) -> Result<String, WizardError> {
    let password = generate().map_err(WizardError::Io)?;
    io.say(&format!(
        "\nGenerated console password (shown once, write it down now):\n\n    {password}\n\n"
    ));
    for _ in 0..MAX_ATTEMPTS {
        let typed = io.prompt("Retype the generated password to confirm: ")?;
        if typed.trim() == password {
            return Ok(password);
        }
        io.say("  That did not match the generated password.\n");
    }
    Err(WizardError::Aborted(
        "generated password was not confirmed; nothing was written".to_string(),
    ))
}

/// Run the wizard state machine. On `Ok` the caller writes the
/// identity to var; on any `Err` nothing has been written.
/// `generate_password` supplies the generated-password path
/// (kernel RNG in the binary, fixed text in tests).
pub fn run_wizard(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    generate_password: &dyn Fn() -> Result<String, String>,
) -> Result<SeedConfig, WizardError> {
    io.say(
        "\nOxidation Pure first-boot setup\n\
         ===============================\n\
         No admin credential exists yet, so network services are\n\
         withheld. Set up the first admin here, or attach an OXSEED /\n\
         cidata seed volume and reboot. Doing nothing (timeout) or\n\
         aborting leaves the machine fail-closed: no network login.\n\n",
    );
    let admin_user = prompt_validated(io, "Admin username", default_admin, |candidate| {
        if valid_admin_user(candidate) {
            Ok(candidate.to_string())
        } else {
            Err("username must be lowercase letters/digits/_/-, not root".to_string())
        }
    })?;
    let hostname = prompt_validated(io, "Hostname", default_hostname, |candidate| {
        if valid_hostname(candidate) {
            Ok(candidate.to_string())
        } else {
            Err("hostname must be lowercase DNS labels".to_string())
        }
    })?;

    let mut authorized_keys = Vec::new();
    let mut console_password_hash = None;
    let mut credential_summary = String::new();
    for attempt in 0..MAX_ATTEMPTS {
        io.say(
            "\nFirst credential:\n\
             \x20 1) Paste an SSH public key (recommended)\n\
             \x20 2) Set a console password\n\
             \x20 3) Generate a console password\n",
        );
        let choice = io.prompt("Choose 1, 2 or 3 [1]: ")?;
        match choice.trim() {
            "" | "1" => {
                authorized_keys = prompt_keys(io)?;
                credential_summary = format!("{} SSH key(s)", authorized_keys.len());
                break;
            }
            "2" => {
                let password = prompt_set_password(io)?;
                console_password_hash =
                    Some(hash_console_password(&password).map_err(WizardError::Io)?);
                credential_summary = "console password (set)".to_string();
                break;
            }
            "3" => {
                let password = prompt_generated_password(io, generate_password)?;
                console_password_hash =
                    Some(hash_console_password(&password).map_err(WizardError::Io)?);
                credential_summary = "console password (generated)".to_string();
                break;
            }
            _ => {
                io.say("  Enter 1, 2 or 3.\n");
                if attempt == MAX_ATTEMPTS - 1 {
                    return Err(WizardError::Aborted(
                        "no credential type was chosen".to_string(),
                    ));
                }
            }
        }
    }

    io.say(&format!(
        "\nAbout to write first-boot identity:\n\
         \x20 admin user: {admin_user}\n\
         \x20 hostname:   {hostname}\n\
         \x20 credential: {credential_summary}\n\
         Network services start after this is written.\n"
    ));
    let confirm = io.prompt("Type YES to write this identity: ")?;
    if confirm.trim() != "YES" {
        return Err(WizardError::Aborted(
            "confirmation was not YES; nothing was written".to_string(),
        ));
    }
    Ok(SeedConfig {
        admin_user: Some(admin_user),
        hostname: Some(hostname),
        authorized_keys,
        console_password_hash,
        static_ipv4: None,
        wifi: None,
        source: SeedSource::Wizard,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const TEST_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example";

    struct MockIo {
        answers: VecDeque<Result<String, WizardError>>,
        secrets: VecDeque<Result<String, WizardError>>,
        said: String,
    }

    impl MockIo {
        fn new(answers: &[&str], secrets: &[&str]) -> Self {
            Self {
                answers: answers.iter().map(|s| Ok(s.to_string())).collect(),
                secrets: secrets.iter().map(|s| Ok(s.to_string())).collect(),
                said: String::new(),
            }
        }
    }

    impl WizardIo for MockIo {
        fn say(&mut self, text: &str) {
            self.said.push_str(text);
        }
        fn prompt(&mut self, text: &str) -> Result<String, WizardError> {
            self.said.push_str(text);
            self.answers.pop_front().unwrap_or(Err(WizardError::Eof))
        }
        fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError> {
            self.said.push_str(text);
            self.secrets.pop_front().unwrap_or(Err(WizardError::Eof))
        }
    }

    fn fixed_password() -> Result<String, String> {
        Ok("generated-password-123".to_string())
    }

    #[test]
    fn ssh_key_path_with_defaults() {
        let mut io = MockIo::new(&["", "", "", TEST_PUB, "", "YES"], &[]);
        let seed = run_wizard(&mut io, "oxidation", "oxidation", &fixed_password).unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("oxidation"));
        assert_eq!(seed.authorized_keys.len(), 1);
        assert_eq!(seed.source, SeedSource::Wizard);
        assert!(io.said.contains("fail-closed"));
    }

    #[test]
    fn set_password_path_hashes_and_never_echoes() {
        let mut io = MockIo::new(
            &["chris", "pure-01", "2", "YES"],
            &["correct horse battery", "correct horse battery"],
        );
        let seed = run_wizard(&mut io, "oxidation", "oxidation", &fixed_password).unwrap();
        let hash = seed.console_password_hash.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!io.said.contains("correct horse"));
        assert!(seed.authorized_keys.is_empty());
    }

    #[test]
    fn generated_password_must_be_retyped() {
        let mut io = MockIo::new(
            &[
                "chris",
                "pure-01",
                "3",
                "wrong",
                "generated-password-123",
                "YES",
            ],
            &[],
        );
        let seed = run_wizard(&mut io, "oxidation", "oxidation", &fixed_password).unwrap();
        assert!(seed.console_password_hash.is_some());
        assert!(io.said.contains("shown once"));

        let mut io = MockIo::new(&["chris", "pure-01", "3", "no", "no", "no"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation", &fixed_password),
            Err(WizardError::Aborted(_))
        ));
    }

    #[test]
    fn timeout_eof_and_declined_confirmation_abort() {
        // Timeout on the first prompt.
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Timeout));
        assert_eq!(
            run_wizard(&mut io, "oxidation", "oxidation", &fixed_password),
            Err(WizardError::Timeout)
        );
        // EOF mid-flow.
        let mut io = MockIo::new(&["chris"], &[]);
        assert_eq!(
            run_wizard(&mut io, "oxidation", "oxidation", &fixed_password),
            Err(WizardError::Eof)
        );
        // Declined confirmation.
        let mut io = MockIo::new(&["", "", "1", TEST_PUB, "", "no"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation", &fixed_password),
            Err(WizardError::Aborted(_))
        ));
    }

    #[test]
    fn invalid_answers_retry_then_abort() {
        // Bad username twice, then good; bad key, then good.
        let mut io = MockIo::new(
            &[
                "root",
                "Bad Name",
                "chris",
                "",
                "1",
                "not a key",
                TEST_PUB,
                "",
                "YES",
            ],
            &[],
        );
        let seed = run_wizard(&mut io, "oxidation", "oxidation", &fixed_password).unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("chris"));

        let mut io = MockIo::new(&["root", "root", "root"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation", &fixed_password),
            Err(WizardError::Aborted(_))
        ));

        // Short / mismatched passwords retry, then succeed.
        let mut io = MockIo::new(
            &["", "", "2", "YES"],
            &[
                "short",
                "long enough password",
                "different password",
                "long enough password",
                "long enough password",
            ],
        );
        // First attempt: short. Second: mismatch. Third succeeds
        // only if attempts allow; MAX_ATTEMPTS=3 covers it.
        let seed = run_wizard(&mut io, "oxidation", "oxidation", &fixed_password).unwrap();
        assert!(seed.console_password_hash.is_some());
    }
}
