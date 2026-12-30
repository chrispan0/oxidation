//! Console first-boot wizard: the local-TTY path to a first
//! credential when a keyless image boots with no seed volume.
//!
//! Contract (docs/pure-installer.md):
//!
//! - Runs only when var has no credential and no seed volume
//!   supplied one, and only on a local console TTY (the caller
//!   checks `is_terminal` on `/dev/console`; there is no network
//!   path into this code, networking is still withheld).
//! - Offers Live / trial vs Install to disk first when the
//!   live installer payload is present (the hub installer in
//!   [`crate::installer_hub`]); without the payload (installed
//!   root) Install honestly says to boot the live media.
//! - Prompts for the admin username and hostname, then one
//!   credential: paste an SSH public key, or set your own
//!   console password (echo off, typed twice). Passwords are
//!   Argon2id-hashed in memory; plaintext is never written.
//! - Nothing is written until the operator confirms the summary
//!   with `YES`. A mistyped confirmation (`yes`, empty, a typo)
//!   retries in place, bounded, so answers already entered are
//!   not thrown away; an explicit `NO` aborts at once. Timeout,
//!   EOF, Ctrl-C, too many bad answers, or an explicit decline
//!   all abort with nothing written, and
//!   firstboot then fails closed exactly as before this wizard
//!   existed: no network services, console rescue only.
//! - The state machine is IO-agnostic ([`WizardIo`]) so tests
//!   drive it with scripted answers, including timeout/EOF at
//!   every stage. The real console implementation (per-answer
//!   idle deadline, Ctrl-C byte handling, echo suppression)
//!   lives in the firstboot binary; the intro states the idle
//!   limit the caller passed in and that Ctrl-C aborts.

use crate::firstboot::{hash_console_password, valid_admin_user, validate_authorized_keys};
use crate::seed::{valid_hostname, SeedConfig, SeedSource};
use std::time::Duration;

/// Why the wizard did not produce an identity. Every variant
/// leaves var untouched and firstboot fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardError {
    /// No answer before the per-answer idle deadline.
    Timeout,
    /// Console closed / EOF (serial disconnect).
    Eof,
    /// Operator pressed Ctrl-C, declined the confirmation, or
    /// exhausted retries.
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
/// Bound on "Another key" prompts, invalid answers included:
/// without it a console that keeps answering garbage (or a
/// stuck paste source) loops forever, each answer resetting
/// the idle deadline, and setup never aborts or completes.
const MAX_KEY_PROMPTS: usize = 8;
/// Wizard-set console passwords are the only credential on the
/// password path, so the floor is higher than the installer's
/// historical 8. Counted in characters, as the prompt says,
/// not bytes: a 4-character multibyte password is not 12.
pub const MIN_WIZARD_PASSWORD: usize = 12;
/// Ceiling on a wizard-set password, in characters. Generous
/// for a passphrase; bounds the Argon2 input and keeps the
/// password typeable at the getty, whose line discipline is
/// not the wizard's editor.
pub const MAX_WIZARD_PASSWORD: usize = 256;

/// Best-effort wipe of a plaintext password copy. Safe Rust
/// cannot promise the compiler keeps the fill, but the buffer
/// is overwritten before it is freed rather than returned to
/// the allocator intact.
pub(crate) fn wipe(secret: String) {
    let mut bytes = secret.into_bytes();
    bytes.fill(0);
}

/// Retry wording that stays true on the last try: "try again"
/// with no tries left reads as a dead end on a bare console,
/// so the final failure names the rerun instead (the recovery
/// line in `run_wizard` then says how).
fn retry_hint(attempt: usize) -> String {
    let left = MAX_ATTEMPTS - attempt - 1;
    match left {
        0 => "no tries left in this run; setup will stop, nothing written".to_string(),
        1 => "try again (1 try left)".to_string(),
        _ => format!("try again ({left} tries left)"),
    }
}

pub(crate) fn prompt_validated<F>(
    io: &mut dyn WizardIo,
    label: &str,
    default: &str,
    validate: F,
) -> Result<String, WizardError>
where
    F: Fn(&str) -> Result<String, String>,
{
    for attempt in 0..MAX_ATTEMPTS {
        let answer = io.prompt(&format!("{label} [{default}]: "))?;
        let answer = answer.trim();
        let candidate = if answer.is_empty() {
            default.to_string()
        } else {
            answer.to_string()
        };
        match validate(&candidate) {
            Ok(value) => return Ok(value),
            Err(why) => io.say(&format!("  {why}; {}.\n", retry_hint(attempt))),
        }
    }
    Err(WizardError::Aborted(format!(
        "too many invalid {label} answers"
    )))
}

fn prompt_keys(io: &mut dyn WizardIo) -> Result<Vec<String>, WizardError> {
    io.say(
        "Paste one SSH *public* key line (starts with ssh-ed25519,\n\
         ssh-rsa, or ecdsa-...; never a private key). Next you can\n\
         add more keys, then review and confirm.\n",
    );
    let mut keys = Vec::new();
    for attempt in 0..MAX_ATTEMPTS {
        let answer = io.prompt("Paste SSH public key (ssh-ed25519 ...): ")?;
        match validate_authorized_keys(answer.trim()) {
            // One answer may carry several keys (multi-line
            // paste through a non-console WizardIo); the
            // wizard cap applies to the total, not per paste.
            Ok(validated) if validated.len() <= MAX_KEYS => {
                keys = validated;
                break;
            }
            Ok(_) => io.say(&format!(
                "  Too many keys in one answer (at most {MAX_KEYS}); {}.\n",
                retry_hint(attempt)
            )),
            Err(why) => io.say(&format!("  {why}; {}.\n", retry_hint(attempt))),
        }
        if attempt == MAX_ATTEMPTS - 1 {
            return Err(WizardError::Aborted(
                "too many invalid SSH key answers".to_string(),
            ));
        }
    }
    let mut prompts = 0;
    while keys.len() < MAX_KEYS && prompts < MAX_KEY_PROMPTS {
        prompts += 1;
        let answer = io.prompt("Another key, or Enter to finish: ")?;
        if answer.trim().is_empty() {
            break;
        }
        match validate_authorized_keys(answer.trim()) {
            Ok(validated) => {
                for key in validated {
                    if keys.len() >= MAX_KEYS {
                        io.say(&format!(
                            "  At most {MAX_KEYS} keys; extra keys were not added.\n"
                        ));
                        break;
                    }
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
            Err(why) => io.say(&format!("  {why}; that key was not added.\n")),
        }
        if prompts == MAX_KEY_PROMPTS && keys.len() < MAX_KEYS {
            io.say(&format!(
                "  Continuing with the {} key(s) already added.\n",
                keys.len()
            ));
        }
    }
    Ok(keys)
}

pub(crate) fn prompt_set_password(io: &mut dyn WizardIo) -> Result<String, WizardError> {
    // Rules before entry, not after a refusal: on tty0 the
    // operator cannot scroll back to a doc, and a hidden-input
    // prompt with no stated floor/max reads as broken when a
    // short password is silently bounced (E490, 2026-12-25).
    io.say(&format!(
        "Choose the console password for the admin user. Rules:\n\
         \x20 {MIN_WIZARD_PASSWORD}-{MAX_WIZARD_PASSWORD} characters; spaces are fine,\
         \x20 control characters are not. Typing is hidden: nothing\
         \x20 appears on screen as you type. You will type it twice;\
         \x20 a short or mismatched password is not set, you just\
         \x20 retry ({MAX_ATTEMPTS} tries, then setup stops with nothing\
         \x20 written and can be rerun). Next: review and confirm.\n"
    ));
    for attempt in 0..MAX_ATTEMPTS {
        let first = io.prompt_secret(&format!(
            "Console password ({MIN_WIZARD_PASSWORD}-{MAX_WIZARD_PASSWORD} characters, hidden): "
        ))?;
        // Character count, as prompted; byte length would let
        // a short multibyte password under the floor. Control
        // characters are refused: the getty line discipline
        // cannot reliably reproduce them at login, so a
        // password containing one is a lockout being set up.
        let chars = first.chars().count();
        if chars < MIN_WIZARD_PASSWORD {
            wipe(first);
            io.say(&format!(
                "  Too short: need at least {MIN_WIZARD_PASSWORD} characters; {}.\n",
                retry_hint(attempt)
            ));
            continue;
        }
        if chars > MAX_WIZARD_PASSWORD {
            wipe(first);
            io.say(&format!(
                "  Too long: at most {MAX_WIZARD_PASSWORD} characters; {}.\n",
                retry_hint(attempt)
            ));
            continue;
        }
        if first.chars().any(char::is_control) {
            wipe(first);
            io.say(&format!(
                "  Control characters are not allowed; {}.\n",
                retry_hint(attempt)
            ));
            continue;
        }
        let second = io.prompt_secret("Repeat console password (hidden): ")?;
        if first == second {
            wipe(second);
            io.say("  Password accepted; it is set only if you confirm below.\n");
            return Ok(first);
        }
        wipe(first);
        wipe(second);
        io.say(&format!(
            "  Passwords did not match; nothing is set yet, {}.\n",
            retry_hint(attempt)
        ));
    }
    Err(WizardError::Aborted(
        "console password was not confirmed".to_string(),
    ))
}

/// Human form of the per-answer idle limit for the intro:
/// seconds always (the configured unit), plus whole minutes
/// when that is exact and reads better than a bare count.
fn format_idle_limit(idle_timeout: Duration) -> String {
    let secs = idle_timeout.as_secs();
    if secs >= 120 && secs.is_multiple_of(60) {
        format!("{secs} seconds ({} minutes)", secs / 60)
    } else {
        format!("{secs} seconds")
    }
}

/// Run the wizard state machine. `idle_timeout` is the
/// per-answer idle deadline the console IO enforces (reset
/// after every answer); it is stated in the intro so the
/// operator knows how long a prompt may sit unanswered. On
/// `Ok` the caller writes the identity to var; on any `Err`
/// nothing has been written.
/// What the operator chose at step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardResult {
    /// Live / trial identity to write to (ephemeral) var.
    Identity(SeedConfig),
    /// Install to disk: caller runs the hub installer on the
    /// same console IO, then either reboots or comes back for
    /// live setup with [`run_wizard_live_only`].
    Install,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardMode {
    /// Ask live vs install; install only when payload present.
    Ask { install_available: bool },
    /// Step 1 already decided (after the hub): live only.
    LiveOnly,
}

pub fn run_wizard(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    idle_timeout: Duration,
) -> Result<SeedConfig, WizardError> {
    match run_wizard_mode(
        io,
        default_admin,
        default_hostname,
        idle_timeout,
        WizardMode::Ask {
            install_available: false,
        },
    )? {
        WizardResult::Identity(seed) => Ok(seed),
        WizardResult::Install => Err(WizardError::Aborted(
            "install chosen but no installer payload in this boot".to_string(),
        )),
    }
}

/// Wizard with the install choice enabled when
/// `install_available` (live payload present in this rootfs).
pub fn run_wizard_choice(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    idle_timeout: Duration,
    install_available: bool,
) -> Result<WizardResult, WizardError> {
    run_wizard_mode(
        io,
        default_admin,
        default_hostname,
        idle_timeout,
        WizardMode::Ask { install_available },
    )
}

/// Live-only wizard after the hub installer (installed and
/// continuing live, or backed out): step 1 is not asked again.
pub fn run_wizard_live_only(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    idle_timeout: Duration,
) -> Result<SeedConfig, WizardError> {
    match run_wizard_mode(
        io,
        default_admin,
        default_hostname,
        idle_timeout,
        WizardMode::LiveOnly,
    )? {
        WizardResult::Identity(seed) => Ok(seed),
        WizardResult::Install => Err(WizardError::Aborted(
            "install is not offered in live-only setup".to_string(),
        )),
    }
}

fn run_wizard_mode(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    idle_timeout: Duration,
    mode: WizardMode,
) -> Result<WizardResult, WizardError> {
    // Defaults are rendered into prompts and accepted on an
    // empty answer, so they must pass the same validation as
    // typed answers before either happens: an unvalidated
    // default (e.g. from a firstboot --admin-user argument)
    // could otherwise inject terminal escapes into the
    // prompt or smuggle `root` past the username rule, only
    // failing later when the identity is applied.
    if !valid_admin_user(default_admin) || !valid_hostname(default_hostname) {
        return Err(WizardError::Aborted(
            "invalid default admin user or hostname; nothing was written".to_string(),
        ));
    }
    match run_wizard_steps(io, default_admin, default_hostname, idle_timeout, mode) {
        Ok(result) => Ok(result),
        Err(error) => {
            // The caller only logs OXIDATION_FIRSTBOOT_FAIL; on
            // a bare tty0 that is not a recovery path. State it
            // here, on the console the operator is looking at:
            // the getty offers Enter-to-rerun, a seed + reboot
            // also works, and nothing was written either way.
            io.say(&format!(
                "\nSetup did not finish ({error}). Nothing was written;\n\
                 network login stays off. Recovery: at the console prompt\n\
                 press Enter to run first-boot setup again, or attach an\n\
                 OXSEED / cidata seed volume and reboot.\n"
            ));
            Err(error)
        }
    }
}

fn run_wizard_steps(
    io: &mut dyn WizardIo,
    default_admin: &str,
    default_hostname: &str,
    idle_timeout: Duration,
    mode: WizardMode,
) -> Result<WizardResult, WizardError> {
    io.say(&format!(
        "\nOxidation Pure first-boot setup\n\
         ===============================\n\
         No admin credential exists yet, so network services are\n\
         withheld. Set up the first admin here, or attach an OXSEED /\n\
         cidata seed volume and reboot. Press Ctrl-C at any prompt\n\
         to abort; aborting or doing nothing leaves the machine\n\
         fail-closed: no network login, nothing written.\n\
         Each answer has a {} idle limit; the\n\
         timer resets after every answer.\n\
         Steps: 1) live or install, 2) admin name + hostname,\n\
         3) first credential, 4) review and confirm. Nothing is\n\
         written until step 4.\n\n",
        format_idle_limit(idle_timeout)
    ));
    // Live vs install, stated up front. With the live payload
    // present, Install runs the hub installer (destination,
    // network, admin, summary, typed disk-name confirmation);
    // without it (installed root, payload stripped) Install
    // honestly says to boot the live media instead of offering
    // a fake install (E490, 2026-12-25).
    if let WizardMode::Ask { install_available } = mode {
        for attempt in 0..MAX_ATTEMPTS {
            io.say(if install_available {
                "Step 1 of 4: how do you want to run Oxidation Pure?\n\
                 \x20 1) Live / trial: set up now and use it until\n\
                 \x20    reboot -- console/SSH login and network services\n\
                 \x20    for this boot only. Nothing is installed to disk,\n\
                 \x20    your disks are not touched, and the identity is\n\
                 \x20    gone on reboot (setup runs again next boot)\n\
                 \x20 2) Install to disk: erase a disk you choose and\n\
                 \x20    install Oxidation Pure permanently. The hub\n\
                 \x20    installer asks destination, network and admin,\n\
                 \x20    and nothing is written until you type the disk\n\
                 \x20    name at the summary\n"
            } else {
                "Step 1 of 4: how do you want to run Oxidation Pure?\n\
                 \x20 1) Live / trial: set up now and use it until\n\
                 \x20    reboot -- console/SSH login and network services\n\
                 \x20    for this boot only. Nothing is installed to disk,\n\
                 \x20    your disks are not touched, and the identity is\n\
                 \x20    gone on reboot (setup runs again next boot)\n\
                 \x20 2) Install to disk (not available in this boot)\n"
            });
            let choice = io.prompt("Choose 1 or 2 [1]: ")?;
            match choice.trim() {
                "" | "1" => break,
                "2" if install_available => return Ok(WizardResult::Install),
                "2" => {
                    io.say(
                        "\nInstall to disk is not available in this boot:\n\
                         this rootfs carries no installer payload (it is\n\
                         stripped from installed systems). Boot the\n\
                         Oxidation Pure live ISO / USB and choose Install\n\
                         there. Your disks have not been touched.\n\
                         Live / trial still gives you a full login and\n\
                         network services until reboot.\n\n",
                    );
                    // A typo here ("live", "ok") is not a decline:
                    // retry in place, bounded, instead of aborting
                    // the whole setup. Only an explicit no declines.
                    let mut continued = false;
                    for cont_attempt in 0..MAX_ATTEMPTS {
                        let cont = io.prompt("Continue with live / trial setup? [Y/n]: ")?;
                        match cont.trim().to_ascii_lowercase().as_str() {
                            "" | "y" | "yes" => {
                                continued = true;
                                break;
                            }
                            "n" | "no" => break,
                            _ => io.say(&format!(
                                "  Answer y to continue live, or n to stop; {}.\n",
                                retry_hint(cont_attempt)
                            )),
                        }
                    }
                    if continued {
                        break;
                    }
                    return Err(WizardError::Aborted(
                        "install not available in this boot; live setup declined".to_string(),
                    ));
                }
                _ => {
                    io.say(&format!("  Enter 1 or 2; {}.\n", retry_hint(attempt)));
                    if attempt == MAX_ATTEMPTS - 1 {
                        return Err(WizardError::Aborted(
                            "no live/install choice was made".to_string(),
                        ));
                    }
                }
            }
        }
    }
    io.say(
        "\nStep 2 of 4: names. Press Enter to accept the [default].\n\
         Next: choose the first credential.\n",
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
            "\nStep 3 of 4: first credential. Next: review and confirm;\n\
             nothing is written until you confirm.\n\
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
                let hashed = hash_console_password(&password);
                wipe(password);
                console_password_hash = Some(hashed.map_err(WizardError::Io)?);
                credential_summary = "console password (set); SSH key login locked".to_string();
                break;
            }
            _ => {
                io.say(&format!("  Enter 1 or 2; {}.\n", retry_hint(attempt)));
                if attempt == MAX_ATTEMPTS - 1 {
                    return Err(WizardError::Aborted(
                        "no credential type was chosen".to_string(),
                    ));
                }
            }
        }
    }

    io.say(&format!(
        "\nStep 4 of 4: review. About to write first-boot identity:\n\
         \x20 admin user: {admin_user}\n\
         \x20 hostname:   {hostname}\n\
         \x20 credential: {credential_summary}\n\
         Type YES (capitals) and this identity is written for\n\
         this boot, network services start, and\n\
         a login prompt follows. Type NO to abort, nothing\n\
         written. A\n\
         mistyped answer just asks again; the names and\n\
         credential above are kept.\n"
    ));
    // The costliest typo in the wizard used to be here: every
    // answer (including a pasted key or a twice-typed password)
    // was discarded because "yes" is not "YES". Retry in place,
    // bounded like every other prompt; only an explicit NO, or
    // exhausting the tries, aborts -- still nothing written.
    let mut confirmed = false;
    for attempt in 0..MAX_ATTEMPTS {
        let confirm = io.prompt("Type YES to write this identity, or NO to abort: ")?;
        let confirm = confirm.trim();
        if confirm == "YES" {
            confirmed = true;
            break;
        }
        if confirm.eq_ignore_ascii_case("no") || confirm.eq_ignore_ascii_case("n") {
            return Err(WizardError::Aborted(
                "confirmation declined (NO); nothing was written".to_string(),
            ));
        }
        let why = if confirm.eq_ignore_ascii_case("yes") || confirm.eq_ignore_ascii_case("y") {
            "That was not YES in capitals; nothing is written yet"
        } else if confirm.is_empty() {
            "Empty answer; nothing is written yet"
        } else {
            "Not YES or NO; nothing is written yet"
        };
        io.say(&format!(
            "  {why}; your answers above are kept, {}.\n",
            retry_hint(attempt)
        ));
    }
    if !confirmed {
        return Err(WizardError::Aborted(
            "confirmation was not YES; nothing was written".to_string(),
        ));
    }
    Ok(WizardResult::Identity(SeedConfig {
        admin_user: Some(admin_user),
        hostname: Some(hostname),
        authorized_keys,
        console_password_hash,
        static_ipv4: None,
        wifi: None,
        source: SeedSource::Wizard,
    }))
}

// ---- Console line editor -------------------------------------------
//
// Byte-level line editor for one wizard console, shared by the
// firstboot binary's reader threads and the fuzz target. The
// binary owns termios (ISIG/ICANON/ECHO off, VMIN=1); this
// editor owns byte interpretation: 0x03 aborts immediately
// (canonical mode would not deliver it until Enter),
// backspace/Ctrl-U/Ctrl-W edit, Ctrl-D is ignored, escape
// sequences are swallowed, and echo bytes are returned for the
// caller to write to that console (empty when echo is
// suppressed for a secret prompt, so a password is never
// echoed by either layer).

/// One thing a console reader reports to the wizard.
#[derive(Debug, PartialEq, Eq)]
pub enum ConsoleEvent {
    /// A submitted answer line (newline stripped), valid
    /// UTF-8 and within the line cap.
    Line(String),
    /// This console is gone (disconnect / persistent zero
    /// reads / read error). Produced by the reader thread,
    /// never by the editor.
    Eof,
    /// Ctrl-C (0x03) on this console: abort the whole wizard.
    Abort,
    /// A submitted line was refused rather than silently
    /// mangled: over the byte cap (truncation would set a
    /// password different from the one typed, and the repeat
    /// would truncate identically and match) or not valid
    /// UTF-8 (lossy replacement would do the same). The
    /// caller tells the operator and keeps waiting; the
    /// reason is a fixed string, never the input.
    InvalidLine(&'static str),
}

#[derive(Debug, Default, PartialEq, Eq)]
enum EscapeState {
    #[default]
    None,
    /// Saw ESC; next byte decides CSI (`[`) vs SS3 (`O`) vs
    /// a bare Alt-key combination to swallow.
    Esc,
    /// Inside `ESC [ ...`, until a final byte (0x40..=0x7e).
    Csi,
    /// Inside `ESC O x` (function/arrow keys), one byte.
    Ss3,
}

/// Cap on one wizard answer line, well above any key. Bytes
/// past the cap are dropped and the line is refused on
/// submit (see [`ConsoleEvent::InvalidLine`]) instead of
/// being truncated into a different answer.
pub const MAX_WIZARD_LINE_BYTES: usize = 8192;
const ERASE: &[u8] = b"\x08 \x08";

/// Byte-level line editor for one wizard console. Pure and
/// scripted-reader tested: feed one byte, get back an optional
/// event plus the echo bytes to write to that console (empty
/// when echo is suppressed for a secret prompt).
#[derive(Debug, Default)]
pub struct LineEditor {
    line: Vec<u8>,
    /// A `\r` just submitted; swallow one immediately following
    /// `\n` so a CRLF terminal does not submit a phantom empty
    /// next answer.
    swallow_lf: bool,
    escape: EscapeState,
    /// A byte was dropped at the line cap; refuse on submit.
    overflowed: bool,
}

impl LineEditor {
    pub fn feed(&mut self, byte: u8, echo: bool) -> (Option<ConsoleEvent>, Vec<u8>) {
        // Ctrl-C aborts from any state, mid-line included; the
        // partial line is discarded and nothing is written.
        if byte == 0x03 {
            self.line.clear();
            self.swallow_lf = false;
            self.escape = EscapeState::None;
            self.overflowed = false;
            let echo = if echo { b"^C\n".to_vec() } else { Vec::new() };
            return (Some(ConsoleEvent::Abort), echo);
        }
        if self.swallow_lf {
            self.swallow_lf = false;
            if byte == b'\n' {
                return (None, Vec::new());
            }
        }
        if self.escape != EscapeState::None && byte != b'\n' && byte != b'\r' {
            self.escape = match self.escape {
                EscapeState::Esc => match byte {
                    b'[' => EscapeState::Csi,
                    b'O' => EscapeState::Ss3,
                    _ => EscapeState::None,
                },
                EscapeState::Csi => {
                    if (0x40..=0x7e).contains(&byte) {
                        EscapeState::None
                    } else {
                        EscapeState::Csi
                    }
                }
                EscapeState::Ss3 | EscapeState::None => EscapeState::None,
            };
            return (None, Vec::new());
        }
        self.escape = EscapeState::None;
        match byte {
            b'\n' | b'\r' => {
                self.swallow_lf = byte == b'\r';
                let overflowed = std::mem::take(&mut self.overflowed);
                let bytes = std::mem::take(&mut self.line);
                let echo = if echo { b"\n".to_vec() } else { Vec::new() };
                let event = if overflowed {
                    ConsoleEvent::InvalidLine("answer is too long; it was not used")
                } else {
                    match String::from_utf8(bytes) {
                        // Multibyte C1 controls are valid UTF-8
                        // but still controls: refuse the line
                        // rather than hand them to a parser or
                        // a password hash.
                        Ok(text) if text.chars().any(|c| c.is_control() && c != '\t') => {
                            ConsoleEvent::InvalidLine(
                                "answer contains control characters; it was not used",
                            )
                        }
                        Ok(text) => ConsoleEvent::Line(text),
                        Err(_) => {
                            ConsoleEvent::InvalidLine("answer is not valid UTF-8; it was not used")
                        }
                    }
                };
                (Some(event), echo)
            }
            // Backspace / DEL: erase one character (all bytes
            // of a multi-byte UTF-8 character). Erasing also
            // clears the overflow flag: the operator is
            // editing the line back into shape deliberately.
            0x08 | 0x7f => {
                let popped = self.pop_char();
                if popped {
                    self.overflowed = false;
                }
                let echo = if echo && popped {
                    ERASE.to_vec()
                } else {
                    Vec::new()
                };
                (None, echo)
            }
            // Ctrl-U: kill the whole line.
            0x15 => {
                let chars = self.char_count();
                self.line.clear();
                self.overflowed = false;
                (None, erase_echo(echo, chars))
            }
            // Ctrl-W: kill trailing blanks, then the last word.
            0x17 => {
                let mut chars = 0;
                while matches!(self.line.last(), Some(b' ' | b'\t')) {
                    self.pop_char();
                    chars += 1;
                }
                while self.line.last().is_some_and(|b| *b != b' ' && *b != b'\t') {
                    self.pop_char();
                    chars += 1;
                }
                if chars > 0 {
                    self.overflowed = false;
                }
                (None, erase_echo(echo, chars))
            }
            // Ctrl-D is ignored, never EOF and never a submit:
            // one stray Ctrl-D must not drop or freeze a console
            // (the canonical-mode zero-read tolerance this
            // replaces, b2106da).
            0x04 => (None, Vec::new()),
            0x1b => {
                self.escape = EscapeState::Esc;
                (None, Vec::new())
            }
            // Other C0 controls (Ctrl-Z, Ctrl-\\, Ctrl-S, ...)
            // are not answer text and are not echoed; with ISIG
            // off they would otherwise land in the line.
            0x00..=0x08 | 0x0b..=0x1f => (None, Vec::new()),
            _ => {
                // Printable bytes, tab, and UTF-8 continuation.
                if self.line.len() >= MAX_WIZARD_LINE_BYTES {
                    self.overflowed = true;
                    return (None, Vec::new());
                }
                self.line.push(byte);
                // Echo only while the line stays a valid UTF-8
                // prefix: raw C1 controls and other invalid
                // bytes must not reach the terminal, where
                // some emulators interpret them. The byte is
                // still stored, so submit refuses the line
                // instead of silently changing it.
                let echo = if echo && utf8_prefix(&self.line) && !decoded_control(&self.line) {
                    vec![byte]
                } else {
                    Vec::new()
                };
                (None, echo)
            }
        }
    }

    fn pop_char(&mut self) -> bool {
        let Some(last) = self.line.pop() else {
            return false;
        };
        if last >= 0x80 {
            // Continuation bytes (0x80..=0xbf) belong to the
            // character whose lead byte precedes them.
            while matches!(self.line.last(), Some(0x80..=0xbf)) {
                self.line.pop();
            }
            if matches!(self.line.last(), Some(0xc0..=0xff)) {
                self.line.pop();
            }
        }
        true
    }

    fn char_count(&self) -> usize {
        self.line
            .iter()
            .filter(|b| !(0x80..=0xbf).contains(*b))
            .count()
    }
}

/// True when `bytes` is valid UTF-8 or a prefix of a valid
/// UTF-8 string (ends mid-character).
fn utf8_prefix(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none(),
    }
}

/// True when the decodable prefix of `bytes` contains a
/// control character other than tab (multibyte C1 controls
/// pass the UTF-8 prefix check but must not be echoed raw).
fn decoded_control(bytes: &[u8]) -> bool {
    let valid = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap_or(""),
    };
    valid.chars().any(|c| c.is_control() && c != '\t')
}

fn erase_echo(echo: bool, chars: usize) -> Vec<u8> {
    if echo {
        ERASE.repeat(chars)
    } else {
        Vec::new()
    }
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

    fn run(io: &mut MockIo) -> Result<SeedConfig, WizardError> {
        run_wizard(io, "oxidation", "oxidation", Duration::from_secs(600))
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
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("oxidation"));
        assert_eq!(seed.authorized_keys.len(), 1);
        assert_eq!(seed.source, SeedSource::Wizard);
        assert!(io.said.contains("fail-closed"));
        assert!(io.said.contains("Press Ctrl-C at any prompt"));
        assert!(io.said.contains("600 seconds (10 minutes) idle limit"));
        assert!(io.said.contains("console login stays locked"));
        assert!(io.said.contains("console login locked (SSH only)"));
    }

    #[test]
    fn set_password_path_hashes_and_never_echoes() {
        let mut io = MockIo::new(
            &["1", "chris", "pure-01", "2", "YES"],
            &["correct horse battery", "correct horse battery"],
        );
        let seed = run(&mut io).unwrap();
        let hash = seed.console_password_hash.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!io.said.contains("correct horse"));
        assert!(seed.authorized_keys.is_empty());
        assert!(io.said.contains("SSH key login locked"));
    }

    #[test]
    fn install_choice_without_payload_states_gap_then_live() {
        let mut io = MockIo::new(
            &["2", "", "", "", "2", "YES"],
            &["correct horse battery", "correct horse battery"],
        );
        let seed = run(&mut io).unwrap();
        assert!(seed.console_password_hash.is_some());
        assert!(io.said.contains("Live / trial"));
        assert!(io.said.contains("not available in this boot"));
        assert!(io.said.contains("disks have not been touched"));

        let mut io = MockIo::new(&["2", "n"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
    }

    #[test]
    fn install_choice_with_payload_returns_install() {
        let mut io = MockIo::new(&["2"], &[]);
        let result = run_wizard_choice(
            &mut io,
            "oxidation",
            "oxidation",
            Duration::from_secs(600),
            true,
        )
        .unwrap();
        assert_eq!(result, WizardResult::Install);
        assert!(io.said.contains("Install to disk: erase a disk you choose"));
        // Live-only after the hub never asks step 1 again.
        let mut io = MockIo::new(&["", "", "", TEST_PUB, "", "YES"], &[]);
        let seed =
            run_wizard_live_only(&mut io, "oxidation", "oxidation", Duration::from_secs(600))
                .unwrap();
        assert_eq!(seed.authorized_keys.len(), 1);
        assert!(!io.said.contains("Step 1 of 4"));
    }

    #[test]
    fn timeout_eof_and_declined_confirmation_abort() {
        // Timeout on the first prompt.
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Timeout));
        assert_eq!(run(&mut io), Err(WizardError::Timeout));
        // EOF mid-flow.
        let mut io = MockIo::new(&["1", "chris"], &[]);
        assert_eq!(run(&mut io), Err(WizardError::Eof));
        // Declined confirmation.
        let mut io = MockIo::new(&["", "", "", "1", TEST_PUB, "", "no"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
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
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("chris"));

        let mut io = MockIo::new(&["1", "root", "root", "root"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));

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
        let seed = run(&mut io).unwrap();
        assert!(seed.console_password_hash.is_some());
    }

    #[test]
    fn intro_states_the_configured_idle_limit() {
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Timeout));
        let _ = run_wizard(&mut io, "oxidation", "oxidation", Duration::from_secs(45));
        assert!(io.said.contains("45 seconds idle limit"), "{}", io.said);
        assert!(!io.said.contains("minutes) idle limit"));
        assert_eq!(
            format_idle_limit(Duration::from_secs(3600)),
            "3600 seconds (60 minutes)"
        );
        assert_eq!(format_idle_limit(Duration::from_secs(90)), "90 seconds");
    }

    #[test]
    fn ctrl_c_abort_propagates_from_any_prompt() {
        // Ctrl-C at the first prompt (the console reader turns
        // the 0x03 byte into this error; see firstboot tests).
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Aborted(
            "Ctrl-C pressed; nothing was written".to_string(),
        )));
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(why)) if why.contains("Ctrl-C")));
        // Ctrl-C at the secret prompt aborts the same way and
        // no identity is produced.
        let mut io = MockIo::new(&["1", "chris", "pure-01", "2"], &[]);
        io.secrets.push_front(Err(WizardError::Aborted(
            "Ctrl-C pressed; nothing was written".to_string(),
        )));
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
    }
    #[test]
    fn invalid_defaults_abort_before_any_prompt() {
        // Regression (run-0155 fuzz slice): defaults were
        // rendered into prompts and accepted on Enter without
        // validation, so a hostile --admin-user could inject
        // terminal escapes or smuggle `root` past the rule.
        for (admin, host) in [
            ("root", "oxidation"),
            ("Bad\x1b[31mName", "oxidation"),
            ("oxidation", "bad host"),
            ("oxidation", "-bad-"),
        ] {
            let mut io = MockIo::new(&[], &[]);
            let err = run_wizard(&mut io, admin, host, Duration::from_secs(600)).unwrap_err();
            assert!(matches!(err, WizardError::Aborted(_)), "{admin} {host}");
            assert!(io.said.is_empty(), "nothing rendered: {:?}", io.said);
        }
    }

    #[test]
    fn additional_key_prompts_are_bounded() {
        // Regression: the "Another key" loop had no attempt
        // bound; garbage answers looped forever, each one
        // resetting the idle deadline.
        let mut answers = vec!["1", "", "", "1", TEST_PUB];
        answers.extend(std::iter::repeat_n("not a key", MAX_KEY_PROMPTS));
        answers.push("YES");
        let mut io = MockIo::new(&answers, &[]);
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.authorized_keys.len(), 1);
        assert!(io.said.contains("Continuing with the 1 key(s)"));
    }

    #[test]
    fn multi_key_paste_cannot_exceed_the_wizard_cap() {
        // A multi-line answer carrying more than MAX_KEYS
        // distinct keys is refused as an answer, not silently
        // accepted past the cap (or truncated).
        let line = |i: u8| {
            let signing = ed25519_dalek::SigningKey::from_bytes(&[i; 32]);
            let key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from(signing));
            key.public_key().to_openssh().unwrap()
        };
        let many: Vec<String> = (0..MAX_KEYS as u8 + 1).map(line).collect();
        let paste = many.join("\n");
        let mut io = MockIo::new(&["1", "", "", "1", &paste, TEST_PUB, "", "YES"], &[]);
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.authorized_keys.len(), 1);
        assert!(io.said.contains("Too many keys in one answer"));
    }

    #[test]
    fn password_floor_counts_characters_and_refuses_controls() {
        // 4 multibyte characters = 12 bytes: under the
        // 12-character floor even though the byte length is
        // not. Then a control character, then a good one.
        let mut io = MockIo::new(
            &["", "", "", "2", "YES"],
            &[
                "\u{1f510}\u{1f510}\u{1f510}\u{1f510}",
                "long enough\tpassword",
                "correct horse battery",
                "correct horse battery",
            ],
        );
        let seed = run(&mut io).unwrap();
        assert!(seed.console_password_hash.is_some());
        assert!(io.said.contains("Too short"));
        assert!(io.said.contains("Control characters are not allowed"));
        // Over the character ceiling is refused, not hashed.
        let long = "x".repeat(MAX_WIZARD_PASSWORD + 1);
        let mut io = MockIo::new(
            &["", "", "", "2", "YES"],
            &[&long, "correct horse battery", "correct horse battery"],
        );
        let seed = run(&mut io).unwrap();
        assert!(seed.console_password_hash.is_some());
        assert!(io.said.contains("Too long"));
    }

    #[test]
    fn password_rules_stated_before_entry_and_retries_count_down() {
        // Short, then mismatch, then good: rules precede the
        // first secret prompt, errors restate the rule and the
        // tries left instead of a bare "try again".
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
        let seed = run(&mut io).unwrap();
        assert!(seed.console_password_hash.is_some());
        let rules = io.said.find("Rules:").unwrap();
        let first_prompt = io.said.find("Console password (").unwrap();
        assert!(rules < first_prompt, "{}", io.said);
        assert!(io.said.contains(&format!(
            "{MIN_WIZARD_PASSWORD}-{MAX_WIZARD_PASSWORD} characters; spaces are fine"
        )));
        assert!(io.said.contains("Typing is hidden"));
        assert!(io.said.contains(&format!(
            "Too short: need at least {MIN_WIZARD_PASSWORD} characters; try again (2 tries left)"
        )));
        assert!(io
            .said
            .contains("did not match; nothing is set yet, try again (1 try left)"));
        assert!(io
            .said
            .contains("Password accepted; it is set only if you confirm"));
    }

    #[test]
    fn exhausted_password_tries_state_recovery_not_try_again() {
        let mut io = MockIo::new(&["", "", "", "2"], &["short", "short", "short"]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
        assert!(io.said.contains("no tries left in this run"), "{}", io.said);
        assert!(io.said.contains("Setup did not finish"));
        assert!(io
            .said
            .contains("press Enter to run first-boot setup again"));
        assert!(io.said.contains("OXSEED / cidata seed volume and reboot"));
    }

    #[test]
    fn every_failure_states_recovery_and_steps_are_framed() {
        // Timeout at the first prompt still gets the recovery line.
        let mut io = MockIo::new(&[], &[]);
        io.answers.push_front(Err(WizardError::Timeout));
        assert_eq!(run(&mut io), Err(WizardError::Timeout));
        assert!(io.said.contains("Setup did not finish"));
        assert!(io.said.contains("Nothing was written"));
        // Declining live after install: recovery, not a dead end.
        let mut io = MockIo::new(&["2", "n"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
        assert!(io
            .said
            .contains("Install to disk (not available in this boot)"));
        assert!(io
            .said
            .contains("press Enter to run first-boot setup again"));
        // Happy path frames each step and what Live gives.
        let mut io = MockIo::new(&["", "", "", "", TEST_PUB, "", "YES"], &[]);
        run(&mut io).unwrap();
        for needle in [
            "Step 1 of 4",
            "Step 2 of 4: names. Press Enter to accept the [default]",
            "Step 3 of 4: first credential",
            "Step 4 of 4: review",
            "console/SSH login and network services",
            "gone on reboot (setup runs again next boot)",
            "never a private key",
            "a login prompt follows",
        ] {
            assert!(io.said.contains(needle), "missing {needle}: {}", io.said);
        }
    }

    #[test]
    fn mistyped_confirmation_retries_without_losing_answers() {
        // Regression: "yes" (or an empty/typo answer) at the
        // final prompt aborted the wizard and discarded the
        // username, hostname and credential already entered.
        let mut io = MockIo::new(
            &["1", "chris", "pure-01", "1", TEST_PUB, "", "yes", "", "YES"],
            &[],
        );
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.admin_user.as_deref(), Some("chris"));
        assert_eq!(seed.hostname.as_deref(), Some("pure-01"));
        assert_eq!(seed.authorized_keys.len(), 1);
        assert!(io.said.contains("not YES in capitals"), "{}", io.said);
        assert!(io.said.contains("Empty answer"), "{}", io.said);
        assert!(
            io.said.contains("your answers above are kept"),
            "{}",
            io.said
        );
        assert!(io.said.contains("Type YES (capitals)"), "{}", io.said);
        // Explicit NO still aborts at once, nothing produced.
        let mut io = MockIo::new(&["", "", "", "1", TEST_PUB, "", "NO"], &[]);
        assert!(matches!(
            run(&mut io),
            Err(WizardError::Aborted(why)) if why.contains("declined (NO)")
        ));
        // Bounded: three mistypes exhaust and abort, with the
        // recovery line, rather than looping forever.
        let mut io = MockIo::new(&["", "", "", "1", TEST_PUB, "", "maybe", "ok", "sure"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
        assert!(io.said.contains("no tries left in this run"), "{}", io.said);
        assert!(io.said.contains("Setup did not finish"), "{}", io.said);
    }

    #[test]
    fn mistyped_live_continue_retries_instead_of_declining() {
        // "live"/"ok" at Continue-live is a typo, not a decline.
        let mut io = MockIo::new(&["2", "live", "y", "", "", "1", TEST_PUB, "", "YES"], &[]);
        let seed = run(&mut io).unwrap();
        assert_eq!(seed.authorized_keys.len(), 1);
        assert!(
            io.said.contains("Answer y to continue live, or n to stop"),
            "{}",
            io.said
        );
        // Explicit n still declines immediately.
        let mut io = MockIo::new(&["2", "no"], &[]);
        assert!(matches!(run(&mut io), Err(WizardError::Aborted(_))));
    }

    #[test]
    fn editor_normal_input_editing_is_unaffected() {
        let mut editor = LineEditor::default();
        let feed = |editor: &mut LineEditor, bytes: &[u8]| {
            let mut events = Vec::new();
            let mut echo = Vec::new();
            for &byte in bytes {
                let (event, bytes) = editor.feed(byte, true);
                echo.extend(bytes);
                if let Some(event) = event {
                    events.push(event);
                }
            }
            (events, echo)
        };
        let (events, echo) = feed(&mut editor, b"chrsi\x7f\x7fis admin\x17pure-01\x15chris\n");
        assert_eq!(events, vec![ConsoleEvent::Line("chris".to_string())]);
        assert!(echo.windows(3).any(|w| w == ERASE));
        let (events, _) = feed(&mut editor, b"one\r\ntwo\rtree\n");
        assert_eq!(
            events,
            vec![
                ConsoleEvent::Line("one".to_string()),
                ConsoleEvent::Line("two".to_string()),
                ConsoleEvent::Line("tree".to_string()),
            ]
        );
        let (events, _) = feed(&mut editor, b"ab\x04c\n");
        assert_eq!(events, vec![ConsoleEvent::Line("abc".to_string())]);
        let (events, _) = feed(&mut editor, b"\x1b[A\x1bOBok\n");
        assert_eq!(events, vec![ConsoleEvent::Line("ok".to_string())]);
        let (events, _) = feed(&mut editor, "a\x1a\x13b\tcaf\u{e9}\n".as_bytes());
        assert_eq!(
            events,
            vec![ConsoleEvent::Line("ab\tcaf\u{e9}".to_string())]
        );
        let (events, _) = feed(&mut editor, "\x7fcaf\u{e9}\x7f\n".as_bytes());
        assert_eq!(events, vec![ConsoleEvent::Line("caf".to_string())]);
    }

    #[test]
    fn editor_refuses_overlong_and_non_utf8_lines() {
        // Regression: over-cap input was silently truncated
        // (a long password and its repeat truncate identically
        // and match, then never match at the getty) and
        // non-UTF-8 was lossy-replaced the same way.
        let mut editor = LineEditor::default();
        let mut event = None;
        for &byte in vec![b'x'; MAX_WIZARD_LINE_BYTES + 1].iter().chain(b"\n") {
            let (e, _) = editor.feed(byte, false);
            if e.is_some() {
                event = e;
            }
        }
        assert!(matches!(event, Some(ConsoleEvent::InvalidLine(_))));
        // Exactly at the cap is still a line.
        let mut editor = LineEditor::default();
        let mut event = None;
        for &byte in vec![b'x'; MAX_WIZARD_LINE_BYTES].iter().chain(b"\n") {
            let (e, _) = editor.feed(byte, false);
            if e.is_some() {
                event = e;
            }
        }
        assert!(
            matches!(event, Some(ConsoleEvent::Line(ref s)) if s.len() == MAX_WIZARD_LINE_BYTES)
        );
        // Backspacing after overflow edits deliberately and
        // the shortened line is accepted.
        let mut editor = LineEditor::default();
        let mut event = None;
        for &byte in vec![b'x'; MAX_WIZARD_LINE_BYTES + 5]
            .iter()
            .chain(b"\x7f\n")
        {
            let (e, _) = editor.feed(byte, false);
            if e.is_some() {
                event = e;
            }
        }
        assert!(matches!(event, Some(ConsoleEvent::Line(_))));
        // Invalid UTF-8 is refused, and its bytes are not
        // echoed raw to the terminal.
        let mut editor = LineEditor::default();
        let mut event = None;
        let mut echo = Vec::new();
        for &byte in b"bad\xff\x9bname\n" {
            let (e, bytes) = editor.feed(byte, true);
            echo.extend(bytes);
            if e.is_some() {
                event = e;
            }
        }
        assert!(matches!(event, Some(ConsoleEvent::InvalidLine(_))));
        assert!(!echo.contains(&0xff) && !echo.contains(&0x9b), "{echo:?}");
        // Multibyte C1 controls are valid UTF-8 but still
        // refused, and not echoed.
        let mut editor = LineEditor::default();
        let mut event = None;
        let mut echo = Vec::new();
        for &byte in "bad\u{99}name\n".as_bytes() {
            let (e, bytes) = editor.feed(byte, true);
            echo.extend(bytes);
            if e.is_some() {
                event = e;
            }
        }
        assert!(matches!(event, Some(ConsoleEvent::InvalidLine(_))));
        assert!(!echo.windows(2).any(|w| w == [0xc2, 0x99]), "{echo:?}");
        // The next line after a refusal is clean.
        let mut event = None;
        for &byte in b"ok\n" {
            let (e, _) = editor.feed(byte, true);
            if e.is_some() {
                event = e;
            }
        }
        assert_eq!(event, Some(ConsoleEvent::Line("ok".to_string())));
    }
}
