//! Oxidation Pure first-boot oneshot, run by oxidation-init before
//! networking and services: persistent-var identity (host key
//! generation, admin key seeding, daemon config). See
//! `oxidation_pure::firstboot` for the contract.
//!
//! First-credential seeding for keyless images, in precedence
//! order (existing var identity always wins and seeds are then
//! ignored): an `OXSEED`-labelled volume carrying
//! `oxidation-seed.toml`, a NoCloud `cidata` volume, image seed
//! files (proof bundles), then the local-console wizard. The
//! wizard is offered on every `--wizard-console` TTY (PID 1
//! passes both the VGA and serial consoles; prompts mirror to
//! each, answers are accepted from any) and gives up at
//! `--wizard-timeout-secs`; timeout/no-input leaves the machine
//! fail-closed. After a successful OXSEED apply the seed file is
//! best-effort wiped (the var marker is authoritative either way).
//!
//! Exit 0 prints one machine-readable line:
//! `OXIDATION_FIRSTBOOT_OK host_key=generated|existing
//! fingerprint=SHA256:... authorized_keys=N seeded=yes|no
//! console=password|locked hostname=NAME|-
//! web_token=generated|existing admin=NAME seed=SOURCE|-`
//! Any failure exits 1; init then refuses to start network
//! services (fail closed) rather than booting with an ephemeral
//! or missing identity.

use oxidation_pure::firstboot::{run_with_options, FirstbootConfig, SeedOptions};
use oxidation_pure::seed;
use oxidation_pure::wizard::{run_wizard, WizardError, WizardIo};
use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

struct Args {
    var_dir: PathBuf,
    admin_user: String,
    admin_uid: u32,
    admin_gid: u32,
    seed_authorized_keys: Option<PathBuf>,
    oxseed_dir: Option<PathBuf>,
    nocloud_dir: Option<PathBuf>,
    seed_discovery: bool,
    seed_wait_secs: u64,
    seed_wipe: bool,
    wizard: bool,
    /// Repeatable `--wizard-console`; empty means the shipped
    /// pair (/dev/tty0 + /dev/ttyS0, falling back to
    /// /dev/console when neither opens as a TTY).
    wizard_consoles: Vec<PathBuf>,
    wizard_timeout_secs: u64,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            var_dir: PathBuf::from("/var"),
            admin_user: "oxidation".to_string(),
            admin_uid: 1000,
            admin_gid: 1000,
            seed_authorized_keys: Some(PathBuf::from(
                oxidation_pure::firstboot::SEED_AUTHORIZED_KEYS,
            )),
            oxseed_dir: None,
            nocloud_dir: None,
            seed_discovery: true,
            seed_wait_secs: 5,
            seed_wipe: true,
            wizard: true,
            wizard_consoles: Vec::new(),
            wizard_timeout_secs: 600,
        }
    }
}

fn parse_args() -> Args {
    let mut args = Args::default();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next().unwrap_or_else(|| {
                eprintln!("oxidation-pure-firstboot: {name} needs a value");
                std::process::exit(2);
            })
        };
        let number = |name: &str, raw: String| {
            raw.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("oxidation-pure-firstboot: bad {name}");
                std::process::exit(2);
            })
        };
        match arg.as_str() {
            "--var" => args.var_dir = PathBuf::from(value("--var")),
            "--admin-user" => args.admin_user = value("--admin-user"),
            "--admin-uid" => {
                args.admin_uid = number("--admin-uid", value("--admin-uid")) as u32;
            }
            "--admin-gid" => {
                args.admin_gid = number("--admin-gid", value("--admin-gid")) as u32;
            }
            "--seed-authorized-keys" => {
                args.seed_authorized_keys = Some(PathBuf::from(value("--seed-authorized-keys")));
            }
            "--no-seed" => args.seed_authorized_keys = None,
            "--oxseed-dir" => args.oxseed_dir = Some(PathBuf::from(value("--oxseed-dir"))),
            "--nocloud-dir" => args.nocloud_dir = Some(PathBuf::from(value("--nocloud-dir"))),
            "--no-seed-discovery" => args.seed_discovery = false,
            "--seed-wait-secs" => {
                args.seed_wait_secs = number("--seed-wait-secs", value("--seed-wait-secs"));
            }
            "--no-seed-wipe" => args.seed_wipe = false,
            "--wizard" => args.wizard = true,
            "--no-wizard" => args.wizard = false,
            "--wizard-console" => {
                args.wizard_consoles
                    .push(PathBuf::from(value("--wizard-console")));
            }
            "--wizard-timeout-secs" => {
                args.wizard_timeout_secs =
                    number("--wizard-timeout-secs", value("--wizard-timeout-secs"));
            }
            "--help" | "-h" => {
                println!(
                    "usage: oxidation-pure-firstboot [--var DIR] [--admin-user NAME] \
                     [--admin-uid N] [--admin-gid N] \
                     [--seed-authorized-keys FILE | --no-seed] \
                     [--oxseed-dir DIR] [--nocloud-dir DIR] \
                     [--no-seed-discovery] [--seed-wait-secs N] [--no-seed-wipe] \
                     [--wizard | --no-wizard] [--wizard-console PATH]... \
                     [--wizard-timeout-secs N]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("oxidation-pure-firstboot: unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    if !(5..=3600).contains(&args.wizard_timeout_secs) {
        eprintln!("oxidation-pure-firstboot: --wizard-timeout-secs must be 5..=3600");
        std::process::exit(2);
    }
    args
}

// ---- Seed volume discovery/mounting -------------------------------

/// A seed volume this process mounted; unmounted on drop so the
/// operator can pull the USB stick as soon as first boot ends.
struct MountedSeed {
    dir: PathBuf,
    label: String,
}

impl Drop for MountedSeed {
    fn drop(&mut self) {
        let _ = rustix::mount::unmount(&self.dir, rustix::mount::UnmountFlags::empty());
    }
}

fn by_label(label: &str) -> Option<PathBuf> {
    let link = Path::new("/dev/disk/by-label").join(label);
    // The link target is the real device; mounting through the
    // symlink is fine, but resolve it for honest logging.
    fs::canonicalize(&link).ok().filter(|p| p.exists())
}

/// Wait briefly for a seed volume to enumerate (USB storage can
/// lag the static module load), then mount it read-only.
/// Returns `None` when no such volume exists; a present volume
/// that cannot be mounted is logged loudly and also returns
/// `None` (the wizard/fail-closed path then decides, with the
/// operator at the console able to see what happened).
fn mount_seed_volume(label: &str, wait: Duration) -> Option<MountedSeed> {
    let deadline = Instant::now() + wait;
    let device = loop {
        if let Some(device) = by_label(label) {
            break device;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let dir = PathBuf::from(format!("/run/oxidation/seed-{label}"));
    if let Err(error) = fs::create_dir_all(&dir) {
        eprintln!(
            "OXIDATION_SEED_MOUNT_FAIL label={label} mkdir {}: {error}",
            dir.display()
        );
        return None;
    }
    // Filesystem type is not known from the label alone; try the
    // seed formats in order. All mounts are ro,nosuid,nodev,noexec:
    // seed media is data, never code.
    let flags = rustix::mount::MountFlags::RDONLY
        | rustix::mount::MountFlags::NOSUID
        | rustix::mount::MountFlags::NODEV
        | rustix::mount::MountFlags::NOEXEC;
    for fstype in ["ext4", "vfat", "iso9660"] {
        match rustix::mount::mount(&device, &dir, fstype, flags, None::<&std::ffi::CStr>) {
            Ok(()) => {
                eprintln!(
                    "OXIDATION_SEED_VOLUME label={label} device={} fstype={fstype} mount={}",
                    device.display(),
                    dir.display()
                );
                return Some(MountedSeed {
                    dir,
                    label: label.to_string(),
                });
            }
            Err(_) => continue,
        }
    }
    eprintln!(
        "OXIDATION_SEED_MOUNT_FAIL label={label} device={} (tried ext4,vfat,iso9660)",
        device.display()
    );
    None
}

/// Best-effort wipe of the OXSEED seed file after a successful
/// apply: remount read-write, zero the file, remove it, sync.
/// Failure is logged, never fatal: the var marker already makes
/// the seed ignored, and the file holds only public material
/// (plus optionally a password hash).
fn wipe_seed_file(mounted: &MountedSeed) {
    let seed_file = mounted.dir.join(seed::SEED_FILE);
    let result = (|| -> Result<(), String> {
        rustix::mount::mount_remount(
            &mounted.dir,
            rustix::mount::MountFlags::NOSUID
                | rustix::mount::MountFlags::NODEV
                | rustix::mount::MountFlags::NOEXEC,
            "",
        )
        .map_err(|e| format!("remount rw: {e}"))?;
        let len = fs::metadata(&seed_file).map(|m| m.len()).unwrap_or(0);
        if len > 0 {
            let mut file = OpenOptions::new()
                .write(true)
                .open(&seed_file)
                .map_err(|e| format!("open for wipe: {e}"))?;
            file.write_all(&vec![0u8; len as usize])
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("zero seed file: {e}"))?;
        }
        fs::remove_file(&seed_file).map_err(|e| format!("remove seed file: {e}"))?;
        if let Ok(dir) = File::open(&mounted.dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    match result {
        Ok(()) => eprintln!(
            "OXIDATION_SEED_WIPED label={} file={}",
            mounted.label,
            seed::SEED_FILE
        ),
        Err(error) => eprintln!(
            "OXIDATION_SEED_WIPE_FAIL label={} {error}; seed is ignored via var marker, remove the volume",
            mounted.label
        ),
    }
}

// ---- Console wizard IO --------------------------------------------

// Real console IO: prompts mirrored to every wizard console
// (VGA tty0 and serial ttyS0 under the shipped config),
// answers read by one thread per console into a shared channel
// so the idle deadline can fire while reads block and an
// answer from either console counts. The deadline is
// per-answer idle time, reset after every answer: a human
// reading, photographing, or thinking between prompts must not
// lose the whole setup (E490, 2026-12-25, the old overall
// 120 s deadline aborted mid-password and left a getty with no
// shadow to log in against). Timeout, EOF, or Ctrl-C abort
// with nothing written; firstboot then fails closed.
//
// Ctrl-C: the consoles are opened `O_NOCTTY` and this process
// has no controlling tty or foreground process group on either
// console, so the line discipline has nobody to deliver SIGINT
// to -- with stock termios Ctrl-C was silently swallowed (and
// the same gap still applies to the getty/shell, whose job
// control is a separate, documented gap; this fix is wizard
// only). Acquiring a ctty could cover only one of the two
// consoles, so instead the wizard takes over the line
// discipline for its session on every console: `ISIG`,
// `ICANON`, `ECHO`, and `IEXTEN` off, `VMIN=1`/`VTIME=0`, and
// the reader thread interprets bytes itself -- 0x03 aborts
// immediately (canonical mode would not deliver it until
// Enter), backspace/Ctrl-U/Ctrl-W edit, Ctrl-D is ignored,
// escape sequences are swallowed, and the reader echoes typed
// input to its own console except while a secret prompt is
// active (kernel echo is off for the whole session, so a
// password is never echoed by either layer). Original termios
// is restored when the wizard IO is dropped, on success,
// abort, and timeout alike, so the getty that follows inherits
// the console as it was found.
//
// Both consoles are local-console trust, the same principal as
// before: whoever can type on VGA or serial could already run
// the wizard when it was single-console. A console that EOFs
// or errors (serial node with no UART) is dropped from the
// live set; only when every console is gone does the wizard
// see EOF. Opens are O_NONBLOCK|O_NOCTTY so a carrier-less
// serial device can never hang first boot; writers stay
// non-blocking (a full serial buffer drops prompt/echo bytes
// rather than stalling setup), readers are cleared back to
// blocking for their threads.

/// One thing a console reader thread reports.
#[derive(Debug, PartialEq, Eq)]
enum ConsoleEvent {
    /// A submitted answer line (newline stripped).
    Line(String),
    /// This console is gone (disconnect / persistent zero
    /// reads / read error).
    Eof,
    /// Ctrl-C (0x03) on this console: abort the whole wizard.
    Abort,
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

/// Byte-level line editor for one wizard console. Pure and
/// scripted-reader tested: feed one byte, get back an optional
/// event plus the echo bytes to write to that console (empty
/// when echo is suppressed for a secret prompt).
#[derive(Debug, Default)]
struct LineEditor {
    line: Vec<u8>,
    /// A `\r` just submitted; swallow one immediately following
    /// `\n` so a CRLF terminal does not submit a phantom empty
    /// next answer.
    swallow_lf: bool,
    escape: EscapeState,
}

const MAX_LINE_BYTES: usize = 8192;
const ERASE: &[u8] = b"\x08 \x08";

impl LineEditor {
    fn feed(&mut self, byte: u8, echo: bool) -> (Option<ConsoleEvent>, Vec<u8>) {
        // Ctrl-C aborts from any state, mid-line included; the
        // partial line is discarded and nothing is written.
        if byte == 0x03 {
            self.line.clear();
            self.swallow_lf = false;
            self.escape = EscapeState::None;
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
                let text = String::from_utf8_lossy(&self.line).into_owned();
                self.line.clear();
                let echo = if echo { b"\n".to_vec() } else { Vec::new() };
                (Some(ConsoleEvent::Line(text)), echo)
            }
            // Backspace / DEL: erase one character (all bytes
            // of a multi-byte UTF-8 character).
            0x08 | 0x7f => {
                let popped = self.pop_char();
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
                // Cap a pasted line well above any key.
                if self.line.len() >= MAX_LINE_BYTES {
                    return (None, Vec::new());
                }
                self.line.push(byte);
                let echo = if echo { vec![byte] } else { Vec::new() };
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

fn erase_echo(echo: bool, chars: usize) -> Vec<u8> {
    if echo {
        ERASE.repeat(chars)
    } else {
        Vec::new()
    }
}

/// Local modes for the wizard session: no signal generation,
/// no canonical buffering, no kernel echo, no implementation
/// extensions -- the reader thread owns all of it (see above).
fn wizard_local_modes(modes: rustix::termios::LocalModes) -> rustix::termios::LocalModes {
    use rustix::termios::LocalModes;
    modes - (LocalModes::ISIG | LocalModes::ICANON | LocalModes::ECHO | LocalModes::IEXTEN)
}

/// Input modes for the wizard session: CR and LF both reach
/// the reader as-is (it submits on either and coalesces CRLF),
/// and XON/XOFF flow control cannot freeze the console or eat
/// bytes.
fn wizard_input_modes(modes: rustix::termios::InputModes) -> rustix::termios::InputModes {
    use rustix::termios::InputModes;
    modes - (InputModes::ICRNL | InputModes::INLCR | InputModes::IGNCR | InputModes::IXON)
}

/// Per-console wizard reader thread body. A zero-length read
/// is not by itself a disconnect (it is what Ctrl-D produced
/// in canonical mode, and a carrier-less serial node can
/// produce it transiently): only a run of consecutive zero
/// reads declares EOF, so one stray zero never drops a console
/// whose prompts keep mirroring to it.
fn console_reader<R: std::io::Read, W: std::io::Write>(
    mut reader: R,
    mut echo_writer: W,
    secret: Arc<AtomicBool>,
    index: usize,
    tx: mpsc::Sender<(usize, ConsoleEvent)>,
    zero_delay: Duration,
) {
    const MAX_ZERO_READS: u32 = 20;
    let mut editor = LineEditor::default();
    let mut byte = [0u8; 1];
    let mut zero_reads = 0u32;
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                zero_reads += 1;
                if zero_reads >= MAX_ZERO_READS {
                    let _ = tx.send((index, ConsoleEvent::Eof));
                    return;
                }
                std::thread::sleep(zero_delay);
            }
            Ok(_) => {
                zero_reads = 0;
                let (event, echo) = editor.feed(byte[0], !secret.load(Ordering::Relaxed));
                if !echo.is_empty() {
                    // Best effort: the writer is non-blocking, a
                    // full serial buffer drops echo, never setup.
                    let _ = echo_writer.write_all(&echo);
                    let _ = echo_writer.flush();
                }
                if let Some(event) = event {
                    let abort = event == ConsoleEvent::Abort;
                    if tx.send((index, event)).is_err() || abort {
                        return;
                    }
                }
            }
            Err(_) => {
                let _ = tx.send((index, ConsoleEvent::Eof));
                return;
            }
        }
    }
}

struct ConsoleIo {
    writers: Vec<File>,
    answers: mpsc::Receiver<(usize, ConsoleEvent)>,
    /// Console indexes whose reader thread has not EOF'd.
    live: std::collections::BTreeSet<usize>,
    timeout: Duration,
    deadline: Instant,
    /// One fd per console for termios, with the original state
    /// to restore on drop.
    consoles: Vec<File>,
    original_termios: Vec<Option<rustix::termios::Termios>>,
    /// True while a secret prompt is active: reader threads
    /// suppress echo (kernel echo is already off session-wide).
    secret: Arc<AtomicBool>,
}

impl Drop for ConsoleIo {
    fn drop(&mut self) {
        // Reverse order: if two paths named the same device,
        // the earliest saved state is the true original and
        // must be the last one restored.
        for (console, original) in self.consoles.iter().zip(&self.original_termios).rev() {
            if let Some(termios) = original {
                let _ = rustix::termios::tcsetattr(
                    console,
                    rustix::termios::OptionalActions::Now,
                    termios,
                );
            }
        }
    }
}

impl ConsoleIo {
    fn open(paths: &[PathBuf], timeout: Duration) -> Option<Self> {
        let mut writers = Vec::new();
        let mut consoles = Vec::new();
        let mut original_termios = Vec::new();
        let mut live = std::collections::BTreeSet::new();
        let secret = Arc::new(AtomicBool::new(false));
        let (tx, answers) = mpsc::channel::<(usize, ConsoleEvent)>();
        // Exact duplicates would split input between two
        // readers on one device; offer each path once.
        let mut seen = std::collections::BTreeSet::new();
        for path in paths.iter().filter(|path| seen.insert((*path).clone())) {
            let write_flags = rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOCTTY
                | rustix::fs::OFlags::CLOEXEC;
            let read_flags = rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOCTTY
                | rustix::fs::OFlags::CLOEXEC;
            let Ok(writer_fd) = rustix::fs::open(path, write_flags, rustix::fs::Mode::empty())
            else {
                continue;
            };
            let Ok(reader_fd) = rustix::fs::open(path, read_flags, rustix::fs::Mode::empty())
            else {
                continue;
            };
            let writer = File::from(writer_fd);
            let reader = File::from(reader_fd);
            if !reader.is_terminal() || !writer.is_terminal() {
                continue;
            }
            if rustix::fs::fcntl_setfl(&reader, rustix::fs::OFlags::empty()).is_err() {
                continue;
            }
            let Ok(console) = reader.try_clone() else {
                continue;
            };
            // Take over the line discipline (see the type
            // comment). A console whose termios cannot be read
            // or set is not offered: a wizard prompt there
            // would have no working Ctrl-C.
            let Ok(original) = rustix::termios::tcgetattr(&console) else {
                continue;
            };
            let mut session = original.clone();
            session.local_modes = wizard_local_modes(session.local_modes);
            session.input_modes = wizard_input_modes(session.input_modes);
            session.special_codes[rustix::termios::SpecialCodeIndex::VMIN] = 1;
            session.special_codes[rustix::termios::SpecialCodeIndex::VTIME] = 0;
            if rustix::termios::tcsetattr(&console, rustix::termios::OptionalActions::Now, &session)
                .is_err()
            {
                continue;
            }
            let Ok(echo_writer) = writer.try_clone() else {
                let _ = rustix::termios::tcsetattr(
                    &console,
                    rustix::termios::OptionalActions::Now,
                    &original,
                );
                continue;
            };
            let index = writers.len();
            let tx = tx.clone();
            let secret = Arc::clone(&secret);
            std::thread::spawn(move || {
                console_reader(
                    reader,
                    echo_writer,
                    secret,
                    index,
                    tx,
                    Duration::from_millis(50),
                );
            });
            writers.push(writer);
            consoles.push(console);
            original_termios.push(Some(original));
            live.insert(index);
        }
        if writers.is_empty() {
            return None;
        }
        Some(Self {
            writers,
            answers,
            live,
            timeout,
            deadline: Instant::now() + timeout,
            consoles,
            original_termios,
            secret,
        })
    }

    fn read_answer(&mut self) -> Result<String, WizardError> {
        loop {
            if self.live.is_empty() {
                return Err(WizardError::Eof);
            }
            let remaining = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or(WizardError::Timeout)?;
            match self.answers.recv_timeout(remaining) {
                Ok((_, ConsoleEvent::Line(line))) => {
                    self.deadline = Instant::now() + self.timeout;
                    return Ok(line);
                }
                Ok((_, ConsoleEvent::Abort)) => {
                    return Err(WizardError::Aborted(
                        "Ctrl-C pressed; nothing was written".to_string(),
                    ));
                }
                Ok((index, ConsoleEvent::Eof)) => {
                    // One console went away (dead serial node);
                    // keep waiting on the rest with the same
                    // deadline, never reset by an EOF.
                    self.live.remove(&index);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(WizardError::Timeout),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(WizardError::Eof),
            }
        }
    }
}

impl WizardIo for ConsoleIo {
    fn say(&mut self, text: &str) {
        for writer in &mut self.writers {
            let _ = writer.write_all(text.as_bytes());
            let _ = writer.flush();
        }
    }

    fn prompt(&mut self, text: &str) -> Result<String, WizardError> {
        self.say(text);
        self.read_answer()
    }

    fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError> {
        // Kernel echo is off for the whole wizard session; the
        // flag additionally stops the reader threads echoing
        // typed bytes on either console. Set before the prompt
        // is shown, cleared on every outcome (answer, Ctrl-C,
        // timeout, EOF). The newline the operator's Enter would
        // have echoed is printed here.
        self.secret.store(true, Ordering::Relaxed);
        self.say(text);
        let result = self.read_answer();
        self.secret.store(false, Ordering::Relaxed);
        self.say("\n");
        result
    }
}

fn main() {
    let args = parse_args();
    let config = FirstbootConfig {
        var_dir: args.var_dir.clone(),
        guest_var_prefix: PathBuf::from("/var"),
        admin_user: args.admin_user.clone(),
        admin_uid: args.admin_uid,
        admin_gid: args.admin_gid,
        seed_authorized_keys: args.seed_authorized_keys.clone(),
        seed_console_shadow: Some(PathBuf::from(
            oxidation_pure::firstboot::SEED_CONSOLE_SHADOW,
        )),
    };

    // Seed discovery only when var has no identity yet: configured
    // machines never wait for USB enumeration and never mount
    // seed media. Explicit --oxseed-dir/--nocloud-dir (tests,
    // proofs) skip discovery for that source.
    let recorded = seed::recorded_admin_user(&args.var_dir);
    let identity_admin = recorded.as_deref().unwrap_or(&args.admin_user);
    let needs_seed = !seed::identity_exists(&args.var_dir, identity_admin);
    let mut mounted_oxseed: Option<MountedSeed> = None;
    let mut mounted_cidata: Option<MountedSeed> = None;
    let mut oxseed_dir = args.oxseed_dir.clone();
    let mut nocloud_dir = args.nocloud_dir.clone();
    if needs_seed && args.seed_discovery {
        // Poll for either label during one shared wait window so
        // a cidata-only boot does not sit out the OXSEED timeout
        // (and vice versa). OXSEED wins when both are present.
        let deadline = Instant::now() + Duration::from_secs(args.seed_wait_secs);
        loop {
            if oxseed_dir.is_none() && by_label(seed::OXSEED_LABEL).is_some() {
                mounted_oxseed = mount_seed_volume(seed::OXSEED_LABEL, Duration::ZERO);
                oxseed_dir = mounted_oxseed.as_ref().map(|m| m.dir.clone());
            }
            if nocloud_dir.is_none() {
                // cidata is the NoCloud label; some tooling
                // writes CIDATA.
                for label in [seed::CIDATA_LABEL, "CIDATA"] {
                    if by_label(label).is_some() {
                        mounted_cidata = mount_seed_volume(label, Duration::ZERO);
                        nocloud_dir = mounted_cidata.as_ref().map(|m| m.dir.clone());
                        break;
                    }
                }
            }
            let oxseed_done = oxseed_dir.is_some() || args.oxseed_dir.is_some();
            let nocloud_done = nocloud_dir.is_some() || args.nocloud_dir.is_some();
            if (oxseed_done && nocloud_done) || Instant::now() >= deadline {
                break;
            }
            // One source found is enough to proceed; the other
            // would only matter if the first proves invalid, and
            // an invalid seed is a hard error by design.
            if oxseed_done || nocloud_done {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    let wizard_timeout = Duration::from_secs(args.wizard_timeout_secs);
    let wizard_consoles = if args.wizard_consoles.is_empty() {
        vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
    } else {
        args.wizard_consoles.clone()
    };
    let default_admin = args.admin_user.clone();
    let mut wizard = move || -> Result<seed::SeedConfig, String> {
        let mut io = ConsoleIo::open(&wizard_consoles, wizard_timeout)
            .or_else(|| ConsoleIo::open(&[PathBuf::from("/dev/console")], wizard_timeout))
            .ok_or_else(|| {
                format!(
                    "no seed found and none of {} is a local console TTY; \
                     attach an OXSEED/cidata seed volume or use the console",
                    wizard_consoles
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })?;
        run_wizard(&mut io, &default_admin, "oxidation", wizard_timeout).map_err(|e| e.to_string())
    };

    let mut options = SeedOptions {
        oxseed_dir,
        nocloud_dir,
        wizard: if args.wizard && needs_seed {
            Some(&mut wizard)
        } else {
            None
        },
    };
    let result = run_with_options(&config, &mut options);

    if let Ok(report) = &result {
        if report.seed_source.as_deref() == Some("oxseed") && args.seed_wipe {
            if let Some(mounted) = &mounted_oxseed {
                wipe_seed_file(mounted);
            }
        }
    }
    // Unmount seed volumes before exiting either way.
    drop(mounted_oxseed);
    drop(mounted_cidata);

    match result {
        Ok(report) => {
            println!(
                "OXIDATION_FIRSTBOOT_OK host_key={} fingerprint={} authorized_keys={} seeded={} console={} hostname={} web_token={} admin={} seed={}",
                if report.host_key_generated {
                    "generated"
                } else {
                    "existing"
                },
                report.host_fingerprint,
                report.authorized_keys,
                if report.seeded_authorized_keys {
                    "yes"
                } else {
                    "no"
                },
                if report.console_password {
                    "password"
                } else {
                    "locked"
                },
                report.hostname.as_deref().unwrap_or("-"),
                if report.web_token_generated {
                    "generated"
                } else {
                    "existing"
                },
                report.admin_user,
                report.seed_source.as_deref().unwrap_or("-"),
            );
        }
        Err(error) => {
            eprintln!("OXIDATION_FIRSTBOOT_FAIL {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_with_live(live: &[usize]) -> (mpsc::Sender<(usize, ConsoleEvent)>, ConsoleIo) {
        let (tx, answers) = mpsc::channel();
        (
            tx,
            ConsoleIo {
                writers: Vec::new(),
                answers,
                live: live.iter().copied().collect(),
                timeout: Duration::from_secs(60),
                deadline: Instant::now() + Duration::from_secs(60),
                consoles: Vec::new(),
                original_termios: Vec::new(),
                secret: Arc::new(AtomicBool::new(false)),
            },
        )
    }

    #[test]
    fn wizard_answer_from_either_console_counts() {
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((1, ConsoleEvent::Line("serial-answer".into())))
            .unwrap();
        assert_eq!(io.read_answer().unwrap(), "serial-answer");
    }

    #[test]
    fn dead_console_eof_does_not_abort_wizard() {
        // ttyS0 node with no UART EOFs at once; the VGA answer
        // that follows must still be accepted.
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((1, ConsoleEvent::Eof)).unwrap();
        tx.send((0, ConsoleEvent::Line("vga-answer".into())))
            .unwrap();
        assert_eq!(io.read_answer().unwrap(), "vga-answer");
        assert_eq!(io.live.len(), 1);
    }

    #[test]
    fn all_consoles_gone_is_eof() {
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((0, ConsoleEvent::Eof)).unwrap();
        tx.send((1, ConsoleEvent::Eof)).unwrap();
        assert!(matches!(io.read_answer(), Err(WizardError::Eof)));
    }

    #[test]
    fn ctrl_c_event_aborts_immediately() {
        // Ctrl-C on either console aborts even though the other
        // console is still live; it is not an EOF to wait past.
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((1, ConsoleEvent::Abort)).unwrap();
        assert!(matches!(
            io.read_answer(),
            Err(WizardError::Aborted(why)) if why.contains("Ctrl-C")
        ));
    }

    /// Scripted byte source: each step is one read() result
    /// (empty step = zero-length read, as Ctrl-D produced in
    /// canonical mode / a transient carrier-less serial node).
    struct ScriptedReader(std::collections::VecDeque<Vec<u8>>);

    impl std::io::Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                Some(step) if !step.is_empty() => {
                    buf[0] = step[0];
                    if step.len() > 1 {
                        self.0.push_front(step[1..].to_vec());
                    }
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    fn scripted(steps: Vec<Vec<u8>>) -> ScriptedReader {
        ScriptedReader(steps.into_iter().collect())
    }

    #[test]
    fn ctrl_d_zero_reads_do_not_drop_the_console() {
        let (tx, rx) = mpsc::channel();
        let reader = scripted(vec![Vec::new(), Vec::new(), b"chris\n".to_vec()]);
        let secret = Arc::new(AtomicBool::new(false));
        let handle = std::thread::spawn(move || {
            let mut echo = Vec::new();
            console_reader(reader, &mut echo, secret, 0, tx, Duration::ZERO);
            echo
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (0, ConsoleEvent::Line("chris".to_string()))
        );
        // After the line the scripted source is all zeros: EOF.
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (0, ConsoleEvent::Eof)
        );
        let echo = handle.join().unwrap();
        assert_eq!(echo, b"chris\n");
    }

    #[test]
    fn persistent_zero_reads_are_eof() {
        let (tx, rx) = mpsc::channel();
        let reader = scripted(Vec::new());
        let mut echo = Vec::new();
        console_reader(
            reader,
            &mut echo,
            Arc::new(AtomicBool::new(false)),
            1,
            tx,
            Duration::ZERO,
        );
        assert_eq!(rx.recv().unwrap(), (1, ConsoleEvent::Eof));
        assert!(echo.is_empty());
    }

    #[test]
    fn ctrl_c_byte_aborts_mid_line_without_submit() {
        // Partial answer, then Ctrl-C: Abort, no Line, and the
        // reader thread ends (the wizard is over).
        let (tx, rx) = mpsc::channel();
        let reader = scripted(vec![b"chr\x03is\n".to_vec()]);
        let mut echo = Vec::new();
        console_reader(
            reader,
            &mut echo,
            Arc::new(AtomicBool::new(false)),
            0,
            tx,
            Duration::ZERO,
        );
        assert_eq!(rx.recv().unwrap(), (0, ConsoleEvent::Abort));
        assert!(rx.try_recv().is_err());
        assert_eq!(echo, b"chr^C\n");
    }

    #[test]
    fn secret_input_is_never_echoed() {
        // Secret flag on: the password line is delivered, but
        // not one byte (not even the newline) is echoed; a
        // Ctrl-C during a secret also echoes nothing.
        let (tx, rx) = mpsc::channel();
        let reader = scripted(vec![b"correct horse\n".to_vec(), vec![0x03]]);
        let mut echo = Vec::new();
        console_reader(
            reader,
            &mut echo,
            Arc::new(AtomicBool::new(true)),
            0,
            tx,
            Duration::ZERO,
        );
        assert_eq!(
            rx.recv().unwrap(),
            (0, ConsoleEvent::Line("correct horse".to_string()))
        );
        assert_eq!(rx.recv().unwrap(), (0, ConsoleEvent::Abort));
        assert!(echo.is_empty(), "secret echo leaked: {echo:?}");
    }

    #[test]
    fn normal_input_editing_is_unaffected() {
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
        // Typo + backspace, Ctrl-W, Ctrl-U, then the answer.
        let (events, echo) = feed(&mut editor, b"chrsi\x7f\x7fis admin\x17pure-01\x15chris\n");
        assert_eq!(events, vec![ConsoleEvent::Line("chris".to_string())]);
        assert!(echo.windows(3).any(|w| w == ERASE));
        // CRLF submits once; CR alone submits; LF alone submits.
        let (events, _) = feed(&mut editor, b"one\r\ntwo\rtree\n");
        assert_eq!(
            events,
            vec![
                ConsoleEvent::Line("one".to_string()),
                ConsoleEvent::Line("two".to_string()),
                ConsoleEvent::Line("tree".to_string()),
            ]
        );
        // Ctrl-D neither submits nor drops the partial line.
        let (events, _) = feed(&mut editor, b"ab\x04c\n");
        assert_eq!(events, vec![ConsoleEvent::Line("abc".to_string())]);
        // Arrow/function escape sequences are swallowed, not
        // inserted into the answer.
        let (events, _) = feed(&mut editor, b"\x1b[A\x1bOBok\n");
        assert_eq!(events, vec![ConsoleEvent::Line("ok".to_string())]);
        // Other control bytes are filtered, tab and UTF-8 kept.
        let (events, _) = feed(&mut editor, "a\x1a\x13b\tcaf\u{e9}\n".as_bytes());
        assert_eq!(
            events,
            vec![ConsoleEvent::Line("ab\tcaf\u{e9}".to_string())]
        );
        // Backspace on an empty line and after UTF-8 is safe.
        let (events, _) = feed(&mut editor, "\x7fcaf\u{e9}\x7f\n".as_bytes());
        assert_eq!(events, vec![ConsoleEvent::Line("caf".to_string())]);
    }

    #[test]
    fn prompt_secret_toggles_echo_flag_and_restores_it() {
        let (tx, mut io) = io_with_live(&[0]);
        tx.send((0, ConsoleEvent::Line("hunter2-hunter2".into())))
            .unwrap();
        assert_eq!(io.prompt_secret("Password: ").unwrap(), "hunter2-hunter2");
        assert!(!io.secret.load(Ordering::Relaxed));
        // Also on abort: the flag must not stick for later
        // prompts (or the getty's own prompts).
        tx.send((0, ConsoleEvent::Abort)).unwrap();
        assert!(matches!(
            io.prompt_secret("Password: "),
            Err(WizardError::Aborted(_))
        ));
        assert!(!io.secret.load(Ordering::Relaxed));
    }

    #[test]
    fn wizard_termios_modes_drop_signal_canonical_echo() {
        use rustix::termios::{InputModes, LocalModes};
        let local = wizard_local_modes(LocalModes::all());
        assert!(!local.contains(LocalModes::ISIG));
        assert!(!local.contains(LocalModes::ICANON));
        assert!(!local.contains(LocalModes::ECHO));
        assert!(!local.contains(LocalModes::IEXTEN));
        let input = wizard_input_modes(InputModes::all());
        assert!(!input.contains(InputModes::ICRNL));
        assert!(!input.contains(InputModes::INLCR));
        assert!(!input.contains(InputModes::IGNCR));
        assert!(!input.contains(InputModes::IXON));
        // Unrelated modes are preserved, not blanket-cleared.
        assert!(input.contains(InputModes::BRKINT));
    }

    #[test]
    fn non_tty_consoles_open_as_none() {
        assert!(ConsoleIo::open(&[PathBuf::from("/dev/null")], Duration::from_secs(5)).is_none());
    }
}
