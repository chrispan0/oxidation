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
//! or missing identity. A wizard confirmed with `YES` also gets
//! its outcome on the wizard consoles themselves: how to reach
//! the box on success, or what failed, what state remains, and
//! the reboot recovery on an identity-write failure. A seed
//! (OXSEED/cidata) failure gets the same plain-English treatment
//! on the consoles and in the log, since no operator need be
//! watching a console for a seed boot to fail. A seed volume
//! that is present but cannot be mounted gets the same plain-
//! English treatment when setup then fails, instead of only
//! the `OXIDATION_SEED_MOUNT_FAIL` log line, and so does a
//! mounted seed volume whose seed file cannot be checked or
//! read (a mislabelled seed volume under SELinux enforcing):
//! that is a hard failure with the seed recovery message,
//! never a silent fall-through to the wizard.

use oxidation_pure::firstboot::{run_with_options, FirstbootConfig, SeedOptions};
use oxidation_pure::installer_hub::{run_installer_hub, HubOutcome};
use oxidation_pure::seed;
use oxidation_pure::wizard::{
    run_wizard_choice, run_wizard_live_only, ConsoleEvent, LineEditor, WizardError, WizardIo,
    WizardResult,
};
use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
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
    /// `--install-first` (GRUB Install entry, ox.install=1):
    /// go straight to the hub installer when the live payload
    /// is present; backing out continues to live setup.
    install_first: bool,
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
            install_first: false,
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
        // uid/gid parse as u32 directly: parsing u64 and
        // casting truncated 4294967296 to 0, silently making
        // the admin files root-owned. Zero is refused too:
        // the admin is never root.
        let id_number = |name: &str, raw: String| {
            raw.parse::<u32>()
                .ok()
                .filter(|id| *id != 0)
                .unwrap_or_else(|| {
                    eprintln!("oxidation-pure-firstboot: bad {name}");
                    std::process::exit(2);
                })
        };
        match arg.as_str() {
            "--var" => args.var_dir = PathBuf::from(value("--var")),
            "--admin-user" => args.admin_user = value("--admin-user"),
            "--admin-uid" => {
                args.admin_uid = id_number("--admin-uid", value("--admin-uid"));
            }
            "--admin-gid" => {
                args.admin_gid = id_number("--admin-gid", value("--admin-gid"));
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
            "--install-first" => args.install_first = true,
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
                     [--wizard-timeout-secs N] [--install-first]"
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
    // Bounded like the wizard timeout: an unbounded wait
    // overflows the Instant deadline arithmetic and panics
    // first boot instead of failing closed.
    if args.seed_wait_secs > 3600 {
        eprintln!("oxidation-pure-firstboot: --seed-wait-secs must be 0..=3600");
        std::process::exit(2);
    }
    if args.wizard_consoles.len() > 8 {
        eprintln!("oxidation-pure-firstboot: at most 8 --wizard-console paths");
        std::process::exit(2);
    }
    if !oxidation_pure::firstboot::valid_admin_user(&args.admin_user) {
        eprintln!("oxidation-pure-firstboot: bad --admin-user");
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

/// Sleep between seed-enumeration polls on attempt `attempt`
/// (0-based): 100us doubling to the previous flat 200 ms poll, so
/// a seed volume enumerating just after the wait starts is mounted
/// promptly while a slow USB stick still gets the full window.
/// Callers clamp to the remaining window, so it ends on (never
/// before) the same deadline. Measured 2026-12-27 on BITSoc,
/// interleaved loop-shape harness, n=51: a label appearing 5 ms
/// into the wait was seen at 200.19 ms median (flat) vs 6.88 ms;
/// at 50 ms, 200.20 vs 52.01 ms.
fn seed_poll_delay(attempt: u32) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(200))
}

fn by_label(label: &str) -> Option<PathBuf> {
    let link = Path::new("/dev/disk/by-label").join(label);
    // The link target is the real device; mounting through the
    // symlink is fine, but resolve it for honest logging.
    fs::canonicalize(&link).ok().filter(|p| p.exists())
}

/// A present seed volume that could not be mounted. Label,
/// device, and a plain detail only: nothing on the volume was
/// read, so no seed contents or secrets can appear here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeedMountFailure {
    label: String,
    device: PathBuf,
    detail: String,
}

/// Record a mount failure once per label. Discovery retries a
/// failed mount while it waits out the shared enumeration
/// window for the other label, and the machine-readable log
/// line repeats with it (unchanged); the plain-English outcome
/// must not, so the first failure per label wins.
fn record_mount_failure(failures: &mut Vec<SeedMountFailure>, failure: SeedMountFailure) {
    if !failures.iter().any(|known| known.label == failure.label) {
        failures.push(failure);
    }
}

/// Wait briefly for a seed volume to enumerate (USB storage can
/// lag the static module load), then mount it read-only.
/// `Ok(None)` when no such volume exists; a present volume that
/// cannot be mounted is logged loudly and returned as `Err`
/// (the wizard/fail-closed path then decides, and `main` adds
/// the plain-English outcome if setup then fails).
fn mount_seed_volume(label: &str, wait: Duration) -> Result<Option<MountedSeed>, SeedMountFailure> {
    let deadline = Instant::now() + wait;
    let mut poll_attempt = 0u32;
    let device = loop {
        if let Some(device) = by_label(label) {
            break device;
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(
            seed_poll_delay(poll_attempt).min(deadline.saturating_duration_since(Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    };
    let dir = PathBuf::from(format!("/run/oxidation/seed-{label}"));
    if let Err(error) = fs::create_dir_all(&dir) {
        eprintln!(
            "OXIDATION_SEED_MOUNT_FAIL label={label} mkdir {}: {error}",
            dir.display()
        );
        return Err(SeedMountFailure {
            label: label.to_string(),
            device,
            detail: format!(
                "its mount directory {} could not be\n\
                 created: {error}",
                dir.display()
            ),
        });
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
                return Ok(Some(MountedSeed {
                    dir,
                    label: label.to_string(),
                }));
            }
            Err(_) => continue,
        }
    }
    eprintln!(
        "OXIDATION_SEED_MOUNT_FAIL label={label} device={} (tried ext4,vfat,iso9660)",
        device.display()
    );
    Err(SeedMountFailure {
        label: label.to_string(),
        device,
        detail: "no supported filesystem could be\n\
                 mounted read-only (tried ext4, vfat, iso9660)"
            .to_string(),
    })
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
                Ok((_, ConsoleEvent::InvalidLine(reason))) => {
                    // Refused line (too long / non-UTF-8): tell
                    // the operator on every console and keep
                    // waiting with a fresh idle deadline; the
                    // prompt itself is not re-printed, the
                    // reason plus the still-open prompt is the
                    // cue to retype. Never echoes the input.
                    self.say(&format!("\n  {reason}; try again.\n"));
                    self.deadline = Instant::now() + self.timeout;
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

// ---- Post-wizard console outcome ----------------------------------
//
// The wizard itself only collects answers; the identity write
// happens afterwards in `run_with_options`, after the wizard
// console IO has been dropped. Without this, a write failure
// after the operator typed YES surfaced only as the
// OXIDATION_FIRSTBOOT_FAIL log line, and a success said nothing
// about how to reach the box. The closure records a confirmed
// wizard outcome (never the credential itself); `main` then
// prints the matching plain-English outcome back on the wizard
// consoles. A wizard that aborted/timed out already printed its
// own recovery line and records nothing here.

/// What a confirmed wizard asked to write. No secret material:
/// the key/password choice is a bool, names are the ones the
/// operator just reviewed on screen.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WizardOutcome {
    admin_user: String,
    hostname: String,
    key_login: bool,
}

/// Identity-write failure after YES. `credential_written` is the
/// caller's `identity_exists` re-check, so the state wording is
/// measured, not assumed: the write is a sequence of files and
/// can stop part-way. Either way the machine stays fail-closed
/// (init withholds network services on a firstboot failure) and
/// the one recovery step is fix-the-cause plus reboot, when
/// firstboot runs again and either finishes the remaining steps
/// or offers setup again. No persistence is promised: on live
/// media the identity is gone on reboot by design.
fn format_identity_write_failure(error: &str, credential_written: bool) -> String {
    let state = if credential_written {
        "Your login credential was written, but a later setup\n\
         step failed, so setup did not finish."
    } else {
        "No usable login credential was written. Some setup\n\
         files may exist, but they do not let anyone log in."
    };
    format!(
        "\nSetup could not finish writing this machine's identity.\n\
         What failed: {error}\n\
         {state}\n\
         Network login stays off; nothing is half-open.\n\
         Recovery: fix the cause above (for example free disk\n\
         space or make /var writable), then reboot. First-boot\n\
         setup runs again and finishes, or asks again if no\n\
         credential survived. On live / trial media, rebooting\n\
         starts setup from scratch either way.\n"
    )
}

/// Success hint after a confirmed wizard, worded to match
/// `oxhelp`/the login banner. Firstboot runs before networking,
/// so no address exists yet to print: name the hostname, say
/// where the address will appear, and never print a secret
/// (the web token stays in its 0600 file). A password identity
/// gets no SSH/tunnel instruction it cannot use: SSH key login
/// is locked until a key is added.
fn format_setup_success(outcome: &WizardOutcome) -> String {
    let admin = &outcome.admin_user;
    let hostname = &outcome.hostname;
    if outcome.key_login {
        format!(
            "\nSetup complete: {hostname} is configured for {admin}.\n\
             Network services start next; the address appears in\n\
             the boot log and login banner (run oxhelp or ip\n\
             after login if you miss it). Then, from another\n\
             machine:\n\
             \x20 SSH:    ssh {admin}@<address>  (or {admin}@{hostname}\n\
             \x20         if your network resolves that name)\n\
             \x20 Web UI: loopback only by default; tunnel with\n\
             \x20         ssh -L 9091:127.0.0.1:9091 {admin}@<address>,\n\
             \x20         then open http://127.0.0.1:9091\n\
             Console login is locked for this key-only identity.\n"
        )
    } else {
        format!(
            "\nSetup complete: {hostname} is configured for {admin}.\n\
             Network services start next. Log in at this console\n\
             as {admin} with the password you just set; SSH key\n\
             login stays locked until a key is added. After\n\
             login, oxhelp shows the address and commands, and\n\
             the web UI is at http://127.0.0.1:9091 on this\n\
             machine (loopback only by default).\n"
        )
    }
}

// ---- Seed failure console/log outcome ---------------------------
//
// A seed boot has no operator at a console by design, so an
// OXSEED/cidata failure used to surface only as the
// OXIDATION_FIRSTBOOT_FAIL log line: correct, fail-closed, and
// useless to whoever later reads the serial log or walks up to
// the VGA console. `main` labels the seed source that was about
// to be attempted (before the run, while the mounted dirs are
// known) and, on failure with no wizard run in between, prints
// the plain-English outcome below on the consoles and to stderr
// (init logs stderr line by line). The wizard-ran gate matters:
// a cidata volume with no credential in it falls through to the
// wizard by design, and that failure is the wizard's to report,
// not the seed's. No seed contents are ever printed; the error
// string is the same path/key-named one the FAIL line carries
// (seed parsers name keys and lines, never values).

/// Which seed source `run_with_options` will attempt first, by
/// the same precedence and file-presence checks it uses. Label
/// only; the caller additionally gates on an identity actually
/// being needed and no applied marker existing yet, matching
/// when the library reads seed media at all.
fn seed_attempt_label(
    oxseed_dir: Option<&Path>,
    nocloud_dir: Option<&Path>,
) -> Option<&'static str> {
    if oxseed_dir.is_some_and(|dir| seed_file_attempted(&dir.join(seed::SEED_FILE))) {
        Some("OXSEED")
    } else if nocloud_dir.is_some_and(|dir| {
        seed_file_attempted(&dir.join("meta-data")) || seed_file_attempted(&dir.join("user-data"))
    }) {
        Some("NoCloud cidata")
    } else {
        None
    }
}

/// Mirror of the library's seed presence probe
/// (`seed_file_present` in `oxidation_pure::firstboot`): a
/// seed file that cannot even be checked (EACCES on an
/// mislabelled seed root under SELinux enforcing) counts
/// as an attempted seed, so `main` labels the failure with
/// the plain-English seed outcome instead of reporting a
/// bare firstboot failure. Only `NotFound` means no seed.
fn seed_file_attempted(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Seed failure outcome. `credential_written` and `seed_applied`
/// are the caller's post-failure re-checks (`identity_exists`,
/// which also looks under any recorded admin, and the applied
/// marker), so the state and re-apply wording is measured, not
/// assumed. The apply order in `apply_seed_to_var` is credential
/// first and marker last, and next boot decides from exactly
/// these two facts: existing credential wins and the seed is
/// ignored; a marker without a credential blocks the seed and
/// offers the wizard; neither means the seed is read again.
/// Either way init withholds network services (fail closed).
fn format_seed_failure(
    source: &str,
    error: &str,
    credential_written: bool,
    seed_applied: bool,
) -> String {
    let (state, recovery) = match (credential_written, seed_applied) {
        (true, true) => (
            "The seed was applied and the login credential was\n\
             written, but a later setup step failed, so setup\n\
             did not finish.",
            "Recovery: fix the cause above (for example free disk\n\
             space or make /var writable), then reboot. On a\n\
             persistent /var the seed will not be applied again\n\
             (its applied marker is written); first-boot setup\n\
             retries the remaining steps against the credential\n\
             already there, so the seed volume can be removed.",
        ),
        (true, false) => (
            "The login credential was written, but the seed apply\n\
             did not finish (no applied marker yet), so setup\n\
             did not finish.",
            "Recovery: fix the cause above (for example free disk\n\
             space or make /var writable), then reboot. The\n\
             existing credential wins on the next boot, so the\n\
             seed is not applied again while it remains;\n\
             seed-only settings that had not landed yet (static\n\
             network / Wi-Fi) are not re-applied either.",
        ),
        (false, true) => (
            "The seed applied marker is on /var, but no usable\n\
             login credential was found, so setup did not finish.",
            "Recovery: fix the cause above, then reboot. The seed\n\
             will not be applied again while its marker remains;\n\
             console setup is offered instead where a console\n\
             is attached.",
        ),
        (false, false) => (
            "No usable login credential was written. Some setup\n\
             files may exist, but they do not let anyone log in.",
            "Recovery: fix the seed or the cause above (correct\n\
             the seed file, free disk space, or make /var\n\
             writable), then reboot: no applied marker was\n\
             written, so the seed is read and applied again. Or\n\
             remove the seed volume and reboot for console\n\
             setup instead, where a console is attached.",
        ),
    };
    format!(
        "\nSeed setup could not finish ({source} seed).\n\
         What failed: {error}\n\
         {state}\n\
         Network login stays off; nothing is half-open.\n\
         {recovery}\n\
         On live / trial media, rebooting starts setup from\n\
         scratch either way, so keep the seed volume attached.\n"
    )
}

/// Seed mount failure outcome, printed only when setup then
/// fails and neither a confirmed wizard outcome nor the seed
/// failure above already reported that failure: a mount failure
/// that another seed source or the wizard then resolved needs
/// no recovery message, and the machine-readable
/// `OXIDATION_SEED_MOUNT_FAIL` line stays in the log either way.
/// `credential_written` and `seed_applied` are the caller's
/// post-failure re-checks, as in `format_seed_failure`, and
/// decide the re-apply wording: discovery mounts seed media
/// whenever no identity exists yet, including when an applied
/// marker already blocks re-applying it. `wizard_ran` /
/// `wizard_enabled` are likewise measured, so the message says
/// whether console setup was offered instead, was not reached,
/// or is disabled for this boot. Init withholds network
/// services on any firstboot failure (fail closed).
fn format_seed_mount_failure(
    failures: &[SeedMountFailure],
    credential_written: bool,
    seed_applied: bool,
    wizard_ran: bool,
    wizard_enabled: bool,
) -> String {
    let mut what = String::new();
    for failure in failures {
        what.push_str(&format!(
            "What failed: the seed volume labelled {} on\n\
             {} could not be read: {}. Nothing on it\n\
             was read, so none of its seed settings were\n\
             applied.\n",
            failure.label,
            failure.device.display(),
            failure.detail
        ));
    }
    let (state, recovery) = match (credential_written, seed_applied) {
        (true, _) => (
            "A login credential is on /var, but setup did not\n\
             finish.",
            "Recovery: fix the cause in the boot log, then\n\
             reboot. The credential already on /var wins, so\n\
             this seed volume can be removed; fixing it will\n\
             not re-apply the seed while that credential\n\
             remains.",
        ),
        (false, true) => (
            "No usable login credential was written, and the\n\
             seed applied marker is already on /var.",
            "Recovery: remove the seed volume and reboot for\n\
             console setup, where a console is attached.\n\
             Fixing the volume alone will not re-apply the\n\
             seed while its applied marker remains on /var.",
        ),
        (false, false) => (
            "No usable login credential was written. Some\n\
             setup files may exist, but they do not let\n\
             anyone log in.",
            "Recovery: fix or re-create the seed volume\n\
             (ext4, vfat, or iso9660, labelled OXSEED or\n\
             cidata), reattach it, and reboot: no applied\n\
             marker was written, so the seed is read again.\n\
             Or remove the seed volume and reboot for\n\
             console setup instead, where a console is\n\
             attached.",
        ),
    };
    let wizard = if wizard_ran && !credential_written {
        "Console setup was tried instead and did not\n\
         finish.\n"
    } else if wizard_ran {
        "Console setup was tried instead.\n"
    } else if wizard_enabled {
        "Console setup was not reached this boot.\n"
    } else {
        "Console setup is disabled for this boot, so it\n\
         was not offered instead.\n"
    };
    format!(
        "\nSeed volume could not be read.\n\
         {what}\
         {state}\n\
         {wizard}\
         Network login stays off; nothing is half-open.\n\
         {recovery}\n\
         On live / trial media, rebooting starts setup\n\
         from scratch either way, so keep a fixed seed\n\
         volume attached until setup finishes.\n"
    )
}

/// Best-effort write to every wizard console (the operator may
/// be on VGA or serial), falling back to /dev/console when none
/// of the named paths opens. Console output must never fail
/// firstboot, so errors are ignored exactly like wizard `say`.
fn say_on_consoles(paths: &[PathBuf], text: &str) {
    let mut seen = std::collections::BTreeSet::new();
    let mut wrote = false;
    for path in paths.iter().filter(|path| seen.insert((*path).clone())) {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            if file.write_all(text.as_bytes()).is_ok() {
                let _ = file.flush();
                wrote = true;
            }
        }
    }
    if !wrote {
        if let Ok(mut file) = OpenOptions::new().write(true).open("/dev/console") {
            let _ = file.write_all(text.as_bytes());
            let _ = file.flush();
        }
    }
}

/// First-boot console setup: live wizard, or the hub
/// installer when the operator chooses Install (or booted the
/// GRUB Install entry). The hub runs on the same mirrored
/// console IO; installed-and-reboot never returns (direct
/// reboot syscall: no services or networking exist yet at
/// firstboot stage, so there is nothing for PID 1 to stop, and
/// the shutdown-request channel is only polled after firstboot
/// exits). Backing out of the hub, or continuing live after a
/// finished install, falls through to live-only setup.
fn run_setup(
    io: &mut ConsoleIo,
    default_admin: &str,
    wizard_timeout: Duration,
    install_first: bool,
) -> Result<seed::SeedConfig, WizardError> {
    let payload = oxidation_pure::install::live_payload_present(Path::new("/"));
    if install_first && !payload {
        io.say(
            "\nInstall was requested (ox.install=1) but this boot carries\n\
             no installer payload; boot the Oxidation Pure live ISO / USB\n\
             to install. Continuing with live / trial setup.\n",
        );
    }
    let choice = if install_first && payload {
        WizardResult::Install
    } else {
        run_wizard_choice(io, default_admin, "oxidation", wizard_timeout, payload)?
    };
    match choice {
        WizardResult::Identity(config) => Ok(config),
        WizardResult::Install => {
            let disks = oxidation_pure::install::enumerate_disks();
            let outcome = run_installer_hub(io, &disks, &mut |answers, progress| {
                let plan = answers.live_plan(Path::new("/"));
                println!(
                    "OXIDATION_INSTALL_START target={} hostname={} admin_user={}",
                    plan.target.display(),
                    plan.hostname,
                    plan.admin_user
                );
                let report = oxidation_pure::install::run_install(&plan, progress)?;
                println!(
                    "OXIDATION_PURE_INSTALL_OK disk={} hostname={} slot=a admin_user={} \
                     admin_keys={} host_key=firstboot console=password var=ext4",
                    report.target.display(),
                    report.hostname,
                    report.admin_user,
                    report.admin_keys
                );
                Ok(report)
            })?;
            match outcome {
                HubOutcome::InstalledReboot(_) => {
                    io.say(
                        "\nRebooting into the installed system. Remove the\n\
                         install media if you have not already.\n",
                    );
                    rustix::fs::sync();
                    match rustix::system::reboot(rustix::system::RebootCommand::Restart) {
                        Ok(()) => loop {
                            std::thread::sleep(Duration::from_secs(3600));
                        },
                        Err(error) => Err(WizardError::Io(format!(
                            "install finished but reboot failed: {error}; \
                             remove the install media and reboot manually"
                        ))),
                    }
                }
                HubOutcome::InstalledContinueLive(_) | HubOutcome::BackToLive => {
                    run_wizard_live_only(io, default_admin, "oxidation", wizard_timeout)
                }
            }
        }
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
    // Present-but-unmountable seed volumes, for the plain-
    // English outcome if setup then fails (see
    // format_seed_mount_failure).
    let mut mount_failures: Vec<SeedMountFailure> = Vec::new();
    let mut oxseed_dir = args.oxseed_dir.clone();
    let mut nocloud_dir = args.nocloud_dir.clone();
    if needs_seed && args.seed_discovery {
        // Poll for either label during one shared wait window so
        // a cidata-only boot does not sit out the OXSEED timeout
        // (and vice versa). OXSEED wins when both are present.
        let deadline = Instant::now() + Duration::from_secs(args.seed_wait_secs);
        let mut poll_attempt = 0u32;
        loop {
            if oxseed_dir.is_none() && by_label(seed::OXSEED_LABEL).is_some() {
                match mount_seed_volume(seed::OXSEED_LABEL, Duration::ZERO) {
                    Ok(mounted) => {
                        mounted_oxseed = mounted;
                        oxseed_dir = mounted_oxseed.as_ref().map(|m| m.dir.clone());
                    }
                    Err(failure) => record_mount_failure(&mut mount_failures, failure),
                }
            }
            if nocloud_dir.is_none() {
                // cidata is the NoCloud label; some tooling
                // writes CIDATA.
                for label in [seed::CIDATA_LABEL, "CIDATA"] {
                    if by_label(label).is_some() {
                        match mount_seed_volume(label, Duration::ZERO) {
                            Ok(mounted) => {
                                mounted_cidata = mounted;
                                nocloud_dir = mounted_cidata.as_ref().map(|m| m.dir.clone());
                            }
                            Err(failure) => record_mount_failure(&mut mount_failures, failure),
                        }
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
            // Adaptive to the old flat 200 ms (see seed_poll_delay),
            // clamped to the shared window. A present-but-
            // unmountable volume is retried on the same schedule
            // as before once the ramp settles; the ramp only adds
            // retries inside the first 200 ms.
            std::thread::sleep(
                seed_poll_delay(poll_attempt)
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
            poll_attempt = poll_attempt.saturating_add(1);
        }
    }

    // Label the seed source about to be attempted, for the
    // plain-English failure outcome below. Only when the library
    // will actually read seed media: an existing identity or an
    // already-applied marker means seeds are ignored, and a
    // later failure is not the seed's to report.
    let seed_attempt = if needs_seed && !seed::seed_already_applied(&args.var_dir) {
        seed_attempt_label(oxseed_dir.as_deref(), nocloud_dir.as_deref())
    } else {
        None
    };

    let wizard_timeout = Duration::from_secs(args.wizard_timeout_secs);
    let wizard_consoles = if args.wizard_consoles.is_empty() {
        vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
    } else {
        args.wizard_consoles.clone()
    };
    let default_admin = args.admin_user.clone();
    let outcome_consoles = wizard_consoles.clone();
    let wizard_outcome: Arc<Mutex<Option<WizardOutcome>>> = Arc::new(Mutex::new(None));
    let outcome_slot = Arc::clone(&wizard_outcome);
    // Set the moment the wizard is invoked at all (even if it
    // then aborts/times out): a credential-less cidata seed
    // falls through to the wizard, and that failure must not be
    // reported as a seed failure.
    let wizard_ran = Arc::new(AtomicBool::new(false));
    let wizard_ran_flag = Arc::clone(&wizard_ran);
    let install_first = args.install_first;
    let mut wizard = move || -> Result<seed::SeedConfig, String> {
        wizard_ran_flag.store(true, Ordering::Relaxed);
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
        let config = run_setup(&mut io, &default_admin, wizard_timeout, install_first)
            .map_err(|e| e.to_string())?;
        // Confirmed with YES: record what was asked for (names
        // and credential kind only) so main can report the
        // identity-write outcome on these consoles afterwards.
        if let Ok(mut slot) = outcome_slot.lock() {
            *slot = Some(WizardOutcome {
                admin_user: config
                    .admin_user
                    .clone()
                    .unwrap_or_else(|| default_admin.clone()),
                hostname: config
                    .hostname
                    .clone()
                    .unwrap_or_else(|| "oxidation".to_string()),
                key_login: !config.authorized_keys.is_empty(),
            });
        }
        Ok(config)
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

    // A confirmed wizard gets its outcome on the consoles it
    // ran on, not only in the init log: the reach-the-box hint
    // on success, the plain-English recovery on a write
    // failure. A seed failure with no wizard run in between
    // gets the same treatment on the consoles and in the log
    // (stderr, which init captures line by line), because a
    // seed boot may have nobody watching a console. Existing-
    // identity boots and seed successes print neither. The
    // machine-readable OK/FAIL line and exit codes below are
    // unchanged either way.
    let confirmed = wizard_outcome.lock().ok().and_then(|slot| slot.clone());
    if let Some(outcome) = &confirmed {
        match &result {
            Ok(_) => say_on_consoles(&outcome_consoles, &format_setup_success(outcome)),
            Err(error) => {
                let credential_written = seed::identity_exists(&args.var_dir, &outcome.admin_user);
                say_on_consoles(
                    &outcome_consoles,
                    &format_identity_write_failure(error, credential_written),
                );
            }
        }
    } else if let (Some(source), Err(error)) = (seed_attempt, &result) {
        if !wizard_ran.load(Ordering::Relaxed) {
            // Measured state, re-checked after the failure:
            // identity_exists also looks under any admin the
            // seed recorded on var, and the marker is written
            // last in the apply, so these two facts decide what
            // the next boot does with the seed.
            let credential_written = seed::identity_exists(&args.var_dir, &args.admin_user);
            let seed_applied = seed::seed_already_applied(&args.var_dir);
            let text = format_seed_failure(source, error, credential_written, seed_applied);
            say_on_consoles(&outcome_consoles, &text);
            eprint!("{}", text.trim_start_matches('\n'));
        }
    }
    // A seed volume that could not be mounted gets the same
    // treatment when setup then failed and nothing above
    // already reported that failure: a confirmed wizard outcome
    // or the seed failure message covers its own failure, and a
    // successful setup (another seed source, image seed, or the
    // wizard) resolved the mount failure without recovery.
    let seed_failure_reported = confirmed.is_none()
        && seed_attempt.is_some()
        && result.is_err()
        && !wizard_ran.load(Ordering::Relaxed);
    if confirmed.is_none()
        && !seed_failure_reported
        && !mount_failures.is_empty()
        && result.is_err()
    {
        let credential_written = seed::identity_exists(&args.var_dir, &args.admin_user);
        let seed_applied = seed::seed_already_applied(&args.var_dir);
        let text = format_seed_mount_failure(
            &mount_failures,
            credential_written,
            seed_applied,
            wizard_ran.load(Ordering::Relaxed),
            args.wizard,
        );
        say_on_consoles(&outcome_consoles, &text);
        eprint!("{}", text.trim_start_matches('\n'));
    }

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
    fn seed_poll_delay_backs_off_to_the_old_flat_poll() {
        assert_eq!(seed_poll_delay(0), Duration::from_micros(100));
        assert!(seed_poll_delay(3) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(seed_poll_delay(attempt) <= seed_poll_delay(attempt + 1));
            assert!(seed_poll_delay(attempt) <= Duration::from_millis(200));
        }
        assert_eq!(seed_poll_delay(11), Duration::from_millis(200));
        assert_eq!(seed_poll_delay(u32::MAX), Duration::from_millis(200));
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
    #[test]
    fn invalid_line_is_refused_and_reprompted_not_submitted() {
        // Overlong / non-UTF-8 answers are refused with a
        // reason and the wizard keeps waiting on the same
        // prompt; the next valid line is the answer.
        let (tx, mut io) = io_with_live(&[0]);
        tx.send((
            0,
            ConsoleEvent::InvalidLine("answer is too long; it was not used"),
        ))
        .unwrap();
        tx.send((0, ConsoleEvent::Line("chris".into()))).unwrap();
        assert_eq!(io.read_answer().unwrap(), "chris");
    }

    #[test]
    fn identity_write_failure_says_state_and_recovery() {
        // No credential landed: say so exactly, without
        // claiming nothing at all was written (the write is a
        // sequence of files and may have stopped part-way).
        let text = format_identity_write_failure(
            "write /var/home/chris/.ssh/authorized_keys: No space left on device",
            false,
        );
        assert!(text.contains("could not finish writing"));
        assert!(text.contains("No space left on device"));
        assert!(text.contains("No usable login credential was written"));
        assert!(text.contains("do not let anyone log in"));
        assert!(text.contains("Network login stays off"));
        assert!(text.contains("free disk"));
        assert!(text.contains("then reboot"));
        // Credential landed, later step failed: different state,
        // same fail-closed recovery, no persistence promise
        // (live media loses the identity on reboot by design).
        let text = format_identity_write_failure("chmod web token: Read-only file system", true);
        assert!(text.contains("Your login credential was written"));
        assert!(text.contains("a later setup"));
        assert!(!text.contains("No usable login credential"));
        assert!(text.contains("then reboot"));
        assert!(text.contains("live / trial media"));
    }

    #[test]
    fn setup_success_hint_matches_credential_kind() {
        let key = format_setup_success(&WizardOutcome {
            admin_user: "chris".into(),
            hostname: "pure-01".into(),
            key_login: true,
        });
        assert!(key.contains("Setup complete: pure-01 is configured for chris"));
        assert!(key.contains("ssh chris@<address>"));
        assert!(key.contains("chris@pure-01"));
        assert!(key.contains("ssh -L 9091:127.0.0.1:9091 chris@<address>"));
        assert!(key.contains("http://127.0.0.1:9091"));
        assert!(key.contains("Console login is locked"));
        // Password identity: console login, and no SSH/tunnel
        // instruction it cannot use while key login is locked.
        let password = format_setup_success(&WizardOutcome {
            admin_user: "chris".into(),
            hostname: "pure-01".into(),
            key_login: false,
        });
        assert!(password.contains("Log in at this console"));
        assert!(password.contains("SSH key"));
        assert!(password.contains("oxhelp"));
        assert!(!password.contains("ssh -L"));
        assert!(!password.contains("ssh chris@"));
    }

    #[test]
    fn seed_failure_says_state_recovery_and_reapply_rule() {
        // Nothing landed (invalid seed / early write failure):
        // no credential, no marker, so the seed is read again
        // after a fix, and removing it offers console setup.
        let text = format_seed_failure(
            "OXSEED",
            "OXSEED seed invalid: seed line 3: unknown key",
            false,
            false,
        );
        assert!(text.contains("Seed setup could not finish (OXSEED seed)"));
        assert!(text.contains("seed line 3"));
        assert!(text.contains("No usable login credential was written"));
        assert!(text.contains("Network login stays off"));
        assert!(text.contains("seed is read and applied again"));
        assert!(text.contains("remove the seed volume"));
        assert!(text.contains("keep the seed volume attached"));

        // Credential landed, marker did not: existing identity
        // wins next boot, seed (and its unlanded settings) is
        // not re-applied while the credential remains.
        let text = format_seed_failure(
            "NoCloud cidata",
            "write /var/lib/oxidation/network.conf: No space left on device",
            true,
            false,
        );
        assert!(text.contains("(NoCloud cidata seed)"));
        assert!(text.contains("network.conf"));
        assert!(text.contains("no applied marker yet"));
        assert!(text.contains("existing credential wins"));
        assert!(text.contains("not re-applied either"));
        assert!(!text.contains("read and applied again"));

        // Applied, later step failed: marker blocks re-apply,
        // remaining steps retry against the written credential.
        let text = format_seed_failure(
            "OXSEED",
            "chmod web token: Read-only file system",
            true,
            true,
        );
        assert!(text.contains("seed was applied"));
        assert!(text.contains("will not be applied again"));
        assert!(text.contains("retries the remaining steps"));
        assert!(!text.contains("No usable login credential"));

        // Marker without a credential: seed stays blocked,
        // console setup is the way back.
        let text = format_seed_failure("OXSEED", "host key: io error", false, true);
        assert!(text.contains("applied marker is on /var"));
        assert!(text.contains("no usable"));
        assert!(text.contains("console setup is offered instead"));
        assert!(text.contains("Network login stays off"));
    }

    #[test]
    fn seed_attempt_label_matches_precedence_and_presence() {
        let dir = std::env::temp_dir().join(format!("oxpure-seedlabel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let oxseed = dir.join("oxseed");
        let cidata = dir.join("cidata");
        fs::create_dir_all(&oxseed).unwrap();
        fs::create_dir_all(&cidata).unwrap();
        // Empty dirs: nothing will be attempted.
        assert_eq!(seed_attempt_label(Some(&oxseed), Some(&cidata)), None);
        assert_eq!(seed_attempt_label(None, None), None);
        // cidata files only.
        fs::write(cidata.join("meta-data"), "instance-id: x\n").unwrap();
        assert_eq!(
            seed_attempt_label(Some(&oxseed), Some(&cidata)),
            Some("NoCloud cidata")
        );
        // OXSEED file wins over cidata, matching the library.
        fs::write(oxseed.join(seed::SEED_FILE), "# seed\n").unwrap();
        assert_eq!(
            seed_attempt_label(Some(&oxseed), Some(&cidata)),
            Some("OXSEED")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_attempt_label_counts_uncheckable_seed_file() {
        // Regression (run-1955): unlabelled ext4 OXSEED under
        // SELinux enforcing denied `search` on the seed root,
        // `exists()` read that as "no seed", and no seed
        // message was printed. A seed path that cannot be
        // checked (here: under a regular file, NotADirectory,
        // standing in for EACCES) must still label the attempt
        // so the plain-English seed failure is printed.
        let dir = std::env::temp_dir().join(format!(
            "oxpure-seedlabel-uncheckable-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let not_a_dir = dir.join("volume");
        fs::write(&not_a_dir, "not a directory").unwrap();
        assert_eq!(seed_attempt_label(Some(&not_a_dir), None), Some("OXSEED"));
        assert_eq!(
            seed_attempt_label(None, Some(&not_a_dir)),
            Some("NoCloud cidata")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_mount_failure_says_state_wizard_and_recovery() {
        let fstype = [SeedMountFailure {
            label: "OXSEED".to_string(),
            device: PathBuf::from("/dev/sdb1"),
            detail: "no supported filesystem could be\n\
                     mounted read-only (tried ext4, vfat, iso9660)"
                .to_string(),
        }];
        // Nothing landed and the wizard was offered instead but
        // did not finish: name the volume, say nothing was read,
        // and give the fix/relabel/reattach recovery.
        let text = format_seed_mount_failure(&fstype, false, false, true, true);
        assert!(text.contains("Seed volume could not be read"));
        assert!(text.contains("labelled OXSEED on"));
        assert!(text.contains("/dev/sdb1 could not be read"));
        assert!(text.contains("tried ext4, vfat, iso9660"));
        assert!(text.contains("Nothing on it"));
        assert!(text.contains("No usable login credential was written"));
        assert!(text.contains("Console setup was tried instead and did not"));
        assert!(text.contains("Network login stays off"));
        assert!(text.contains("labelled OXSEED or"));
        assert!(text.contains("seed is read again"));
        assert!(text.contains("remove the"));
        assert!(text.contains("live / trial media"));

        // Wizard disabled: say it was not offered, never imply a
        // console fallback that this boot does not have.
        let mkdir = [SeedMountFailure {
            label: "cidata".to_string(),
            device: PathBuf::from("/dev/sdc1"),
            detail: "its mount directory /run/oxidation/seed-cidata\n\
                     could not be created: Read-only file system"
                .to_string(),
        }];
        let text = format_seed_mount_failure(&mkdir, false, false, false, false);
        assert!(text.contains("labelled cidata on"));
        assert!(text.contains("/dev/sdc1 could not be read"));
        assert!(text.contains("Read-only file system"));
        assert!(text.contains("Console setup is disabled for this boot"));
        assert!(!text.contains("was tried instead"));

        // Marker already on /var: fixing the volume alone does
        // not re-apply the seed; console setup is the way back.
        let text = format_seed_mount_failure(&fstype, false, true, true, true);
        assert!(text.contains("applied marker is already on /var"));
        assert!(text.contains("will not re-apply the"));
        assert!(!text.contains("seed is read again"));

        // Credential landed via another path, later step failed:
        // the volume is moot and can be removed.
        let text = format_seed_mount_failure(&fstype, true, false, false, true);
        assert!(text.contains("A login credential is on /var"));
        assert!(text.contains("seed volume can be removed"));
        assert!(text.contains("Console setup was not reached"));
        assert!(!text.contains("No usable login credential"));
    }

    #[test]
    fn mount_failures_record_once_per_label() {
        // Discovery retries a failed mount during the shared
        // wait window; the plain outcome lists each label once,
        // first failure wins, distinct labels both appear.
        let mut failures = Vec::new();
        let failure = |label: &str, device: &str| SeedMountFailure {
            label: label.to_string(),
            device: PathBuf::from(device),
            detail: "detail".to_string(),
        };
        record_mount_failure(&mut failures, failure("OXSEED", "/dev/sdb1"));
        record_mount_failure(&mut failures, failure("OXSEED", "/dev/sdb1"));
        record_mount_failure(&mut failures, failure("cidata", "/dev/sdc1"));
        record_mount_failure(&mut failures, failure("cidata", "/dev/sdc1"));
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].label, "OXSEED");
        assert_eq!(failures[1].label, "cidata");
    }

    #[test]
    fn outcome_is_written_to_each_console_once() {
        let dir = std::env::temp_dir().join(format!("oxpure-outcome-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("tty0");
        let b = dir.join("ttyS0");
        fs::write(&a, "").unwrap();
        fs::write(&b, "").unwrap();
        // Duplicate path (same console named twice) writes once;
        // a missing path is skipped, not fatal.
        say_on_consoles(
            &[a.clone(), a.clone(), dir.join("missing"), b.clone()],
            "outcome text\n",
        );
        assert_eq!(fs::read_to_string(&a).unwrap(), "outcome text\n");
        assert_eq!(fs::read_to_string(&b).unwrap(), "outcome text\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
