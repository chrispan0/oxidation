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
use std::sync::mpsc;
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

/// Real console IO: prompts mirrored to every wizard console
/// (VGA tty0 and serial ttyS0 under the shipped config),
/// answers read by one thread per console into a shared channel
/// so the idle deadline can fire while reads block and an
/// answer from either console counts. The deadline is
/// per-answer idle time, reset after every answer: a human
/// reading, photographing, or thinking between prompts must not
/// lose the whole setup (E490, 2026-12-25, the old overall
/// 120 s deadline aborted mid-password and left a getty with no
/// shadow to log in against). On timeout this process exits
/// (fail closed), which also ends the blocked reader threads;
/// nothing was written.
///
/// Both consoles are local-console trust, the same principal as
/// before: whoever can type on VGA or serial could already run
/// the wizard when it was single-console. A console that EOFs
/// or errors (serial node with no UART) is dropped from the
/// live set; only when every console is gone does the wizard
/// see EOF. Opens are O_NONBLOCK|O_NOCTTY so a carrier-less
/// serial device can never hang first boot; writers stay
/// non-blocking (a full serial buffer drops prompt bytes
/// rather than stalling setup), readers are cleared back to
/// blocking for their threads.
/// Per-console wizard reader thread body. A zero-length read
/// on a canonical TTY is Ctrl-D on an empty line, not a
/// disconnect: the next read blocks for fresh input. Treating
/// the first zero as EOF silently dropped that console from
/// the wizard (prompts kept mirroring to it, answers were
/// never read again) -- on bare metal, one stray Ctrl-D froze
/// setup until the idle timeout. A real disconnect returns
/// zero (or EIO) repeatedly, so only a run of consecutive
/// zero reads declares EOF.
fn console_reader<R: std::io::Read>(
    mut reader: R,
    index: usize,
    tx: mpsc::Sender<(usize, Option<String>)>,
    zero_delay: Duration,
) {
    const MAX_ZERO_READS: u32 = 20;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut zero_reads = 0u32;
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                zero_reads += 1;
                if zero_reads >= MAX_ZERO_READS {
                    let _ = tx.send((index, None));
                    return;
                }
                std::thread::sleep(zero_delay);
            }
            Ok(_) => {
                zero_reads = 0;
                if byte[0] == b'\n' {
                    let text = String::from_utf8_lossy(&line).into_owned();
                    line.clear();
                    if tx.send((index, Some(text))).is_err() {
                        return;
                    }
                } else if byte[0] != b'\r' {
                    // Cap a pasted line well above any key.
                    if line.len() < 8192 {
                        line.push(byte[0]);
                    }
                }
            }
            Err(_) => {
                let _ = tx.send((index, None));
                return;
            }
        }
    }
}

struct ConsoleIo {
    writers: Vec<File>,
    answers: mpsc::Receiver<(usize, Option<String>)>,
    /// Console indexes whose reader thread has not EOF'd.
    live: std::collections::BTreeSet<usize>,
    timeout: Duration,
    deadline: Instant,
    /// One fd per console for termios (echo off for secrets on
    /// every console, so a password typed on either is hidden).
    consoles: Vec<File>,
}

impl ConsoleIo {
    fn open(paths: &[PathBuf], timeout: Duration) -> Option<Self> {
        let mut writers = Vec::new();
        let mut consoles = Vec::new();
        let mut live = std::collections::BTreeSet::new();
        let (tx, answers) = mpsc::channel::<(usize, Option<String>)>();
        for path in paths {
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
            let index = writers.len();
            let tx = tx.clone();
            std::thread::spawn(move || {
                console_reader(reader, index, tx, Duration::from_millis(50));
            });
            writers.push(writer);
            consoles.push(console);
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
                Ok((_, Some(line))) => {
                    self.deadline = Instant::now() + self.timeout;
                    return Ok(line);
                }
                Ok((index, None)) => {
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
        self.say(text);
        // Echo off on every console for the secret, restored
        // afterwards (and on timeout the process exits; the
        // getty that follows sets its own termios state when it
        // prompts for login).
        let originals: Vec<Option<rustix::termios::Termios>> = self
            .consoles
            .iter()
            .map(|console| rustix::termios::tcgetattr(console).ok())
            .collect();
        for (console, original) in self.consoles.iter().zip(&originals) {
            if let Some(termios) = original {
                let mut quiet = termios.clone();
                quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
                let _ = rustix::termios::tcsetattr(
                    console,
                    rustix::termios::OptionalActions::Now,
                    &quiet,
                );
            }
        }
        let result = self.read_answer();
        for (console, original) in self.consoles.iter().zip(&originals) {
            if let Some(termios) = original {
                let _ = rustix::termios::tcsetattr(
                    console,
                    rustix::termios::OptionalActions::Now,
                    termios,
                );
            }
        }
        if originals.iter().any(Option::is_some) {
            self.say("\n");
        }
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
        run_wizard(&mut io, &default_admin, "oxidation").map_err(|e| e.to_string())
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

    fn io_with_live(live: &[usize]) -> (mpsc::Sender<(usize, Option<String>)>, ConsoleIo) {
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
            },
        )
    }

    #[test]
    fn wizard_answer_from_either_console_counts() {
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((1, Some("serial-answer".into()))).unwrap();
        assert_eq!(io.read_answer().unwrap(), "serial-answer");
    }

    #[test]
    fn dead_console_eof_does_not_abort_wizard() {
        // ttyS0 node with no UART EOFs at once; the VGA answer
        // that follows must still be accepted.
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((1, None)).unwrap();
        tx.send((0, Some("vga-answer".into()))).unwrap();
        assert_eq!(io.read_answer().unwrap(), "vga-answer");
        assert_eq!(io.live.len(), 1);
    }

    #[test]
    fn all_consoles_gone_is_eof() {
        let (tx, mut io) = io_with_live(&[0, 1]);
        tx.send((0, None)).unwrap();
        tx.send((1, None)).unwrap();
        assert!(matches!(io.read_answer(), Err(WizardError::Eof)));
    }

    /// Scripted byte source: each step is one read() result
    /// (empty step = zero-length read, as Ctrl-D produces).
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

    #[test]
    fn ctrl_d_zero_reads_do_not_drop_the_console() {
        let (tx, rx) = mpsc::channel();
        let reader = ScriptedReader(
            vec![Vec::new(), Vec::new(), b"chris\n".to_vec()]
                .into_iter()
                .collect(),
        );
        let handle = std::thread::spawn(move || {
            console_reader(reader, 0, tx, Duration::ZERO);
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (0, Some("chris".to_string()))
        );
        // After the line the scripted source is all zeros: EOF.
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), (0, None));
        handle.join().unwrap();
    }

    #[test]
    fn persistent_zero_reads_are_eof() {
        let (tx, rx) = mpsc::channel();
        let reader = ScriptedReader(std::collections::VecDeque::new());
        console_reader(reader, 1, tx, Duration::ZERO);
        assert_eq!(rx.recv().unwrap(), (1, None));
    }

    #[test]
    fn non_tty_consoles_open_as_none() {
        assert!(ConsoleIo::open(&[PathBuf::from("/dev/null")], Duration::from_secs(5)).is_none());
    }
}
