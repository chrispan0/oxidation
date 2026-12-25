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
//!   credential: paste an SSH public key, or set your own
//!   console password (echo off, typed twice). Passwords are
//!   Argon2id-hashed in memory; plaintext is never written.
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

/// Run the wizard state machine. On `Ok` the caller writes the
/// identity to var; on any `Err` nothing has been written.
pub fn run_wizard(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
) -> Result<SeedConfig, WizardError> {
    io.say(
        "\nOxidation Pure first-boot setup\n\
         ===============================\n\
         No admin credential exists yet, so network services are\n\
         withheld. Set up the first admin here, or attach an OXSEED /\n\
         cidata seed volume and reboot. Doing nothing (timeout) or\n\
         aborting leaves the machine fail-closed: no network login.\n\n",
    );
    // Live vs install, stated up front: this ISO is live media,
    // there is no Anaconda-style install yet. Offering a fake
    // install would be worse than saying so (E490, 2026-12-25).
    for attempt in 0..MAX_ATTEMPTS {
        io.say(
            "How do you want to run Oxidation Pure?\n\
             \x20 1) Live / trial: set up now, nothing is installed\n\
             \x20    to disk; identity lives on ephemeral var and\n\
             \x20    is gone on reboot\n\
             \x20 2) Install to disk\n",
        );
        let choice = io.prompt("Choose 1 or 2 [1]: ")?;
        match choice.trim() {
            "" | "1" => break,
            "2" => {
                io.say(
                    "\nInstall to a real disk is not enabled in this\n\
                     alpha yet. The installer currently writes disk\n\
                     images only; installing onto a physical disk\n\
                     (disk picker, erase warnings, payload) is a\n\
                     beta gate. Your disks have not been touched.\n\n",
                );
                let cont = io.prompt("Continue with live / trial setup? [Y/n]: ")?;
                if matches!(cont.trim(), "" | "y" | "Y" | "yes" | "YES") {
                    break;
                }
                return Err(WizardError::Aborted(
                    "install to disk not available in alpha; live setup declined".to_string(),
                ));
            }
            _ => {
                io.say("  Enter 1 or 2.\n");
                if attempt == MAX_ATTEMPTS - 1 {
                    return Err(WizardError::Aborted(
                        "no live/install choice was made".to_string(),
                    ));
                }
            }
        }
    }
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
             \x20 1) Paste an SSH public key (recommended;\n\
             \x20    console login stays locked, SSH only)\n\
             \x20 2) Set a console password (SSH key login\n\
             \x20    stays locked until a key is added)\n",
        );
        let choice = io.prompt("Choose 1 or 2 [1]: ")?;
        match choice.trim() {
            "" | "1" => {
                authorized_keys = prompt_keys(io)?;
                credential_summary = format!(
                    "{} SSH key(s); console login locked (SSH only)",
                    authorized_keys.len()
                );
                break;
            }
            "2" => {
                let password = prompt_set_password(io)?;
                console_password_hash =
                    Some(hash_console_password(&password).map_err(WizardError::Io)?);
                credential_summary = "console password (set); SSH key login locked".to_string();
                break;
            }
            _ => {
                io.say("  Enter 1 or 2.\n");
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

    #[test]
    fn ssh_key_path_with_defaults() {
        let mut io = MockIo::new(&["", "", "", "", TEST_PUB, "", "YES"], &[]);
        let seed = run_wizard(&mut io, "oxidation", "oxidation").unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("oxidation"));
        assert_eq!(seed.authorized_keys.len(), 1);
        assert_eq!(seed.source, SeedSource::Wizard);
        assert!(io.said.contains("fail-closed"));
        assert!(io.said.contains("console login stays locked"));
        assert!(io.said.contains("console login locked (SSH only)"));
    }

    #[test]
    fn set_password_path_hashes_and_never_echoes() {
        let mut io = MockIo::new(
            &["1", "chris", "pure-01", "2", "YES"],
            &["correct horse battery", "correct horse battery"],
        );
        let seed = run_wizard(&mut io, "oxidation", "oxidation").unwrap();
        let hash = seed.console_password_hash.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!io.said.contains("correct horse"));
        assert!(seed.authorized_keys.is_empty());
        assert!(io.said.contains("SSH key login locked"));
    }

    #[test]
    fn install_choice_states_alpha_gap_then_live() {
        let mut io = MockIo::new(
            &["2", "", "", "", "2", "YES"],
            &["correct horse battery", "correct horse battery"],
        );
        let seed = run_wizard(&mut io, "oxidation", "oxidation").unwrap();
        assert!(seed.console_password_hash.is_some());
        assert!(io.said.contains("Live / trial"));
        assert!(io.said.contains("not enabled in this"));
        assert!(io.said.contains("disks have not been touched"));

        let mut io = MockIo::new(&["2", "n"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation"),
            Err(WizardError::Aborted(_))
        ));
    }

    #[test]
    fn timeout_eof_and_declined_confirmation_abort() {
        // Timeout on the first prompt.
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Timeout));
        assert_eq!(
            run_wizard(&mut io, "oxidation", "oxidation"),
            Err(WizardError::Timeout)
        );
        // EOF mid-flow.
        let mut io = MockIo::new(&["1", "chris"], &[]);
        assert_eq!(
            run_wizard(&mut io, "oxidation", "oxidation"),
            Err(WizardError::Eof)
        );
        // Declined confirmation.
        let mut io = MockIo::new(&["", "", "", "1", TEST_PUB, "", "no"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation"),
            Err(WizardError::Aborted(_))
        ));
    }

    #[test]
    fn invalid_answers_retry_then_abort() {
        // Bad username twice, then good; bad key, then good.
        let mut io = MockIo::new(
            &[
                "1",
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
        let seed = run_wizard(&mut io, "oxidation", "oxidation").unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("chris"));

        let mut io = MockIo::new(&["1", "root", "root", "root"], &[]);
        assert!(matches!(
            run_wizard(&mut io, "oxidation", "oxidation"),
            Err(WizardError::Aborted(_))
        ));

        // Short / mismatched passwords retry, then succeed.
        let mut io = MockIo::new(
            &["", "", "", "2", "YES"],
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
        let seed = run_wizard(&mut io, "oxidation", "oxidation").unwrap();
        assert!(seed.console_password_hash.is_some());
    }
}
