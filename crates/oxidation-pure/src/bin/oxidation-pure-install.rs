//! Oxidation Pure installer CLI (scriptable + hub TUI).
//!
//! Thin wrapper over `oxidation_pure::install` (the shared
//! install core) and `oxidation_pure::installer_hub` (the
//! Anaconda-style hub the live-media wizard offers). See those
//! modules for the disk layout, the documented mke2fs C
//! exception (live-initramfs/build-host only, stripped from
//! the installed root), and the block-device safety story.
//!
//! Modes:
//! - Scriptable: `--out DISK.img --bootloader BOOTX64.EFI
//!   --kernel vmlinuz --initrd-a initrd.img --rootfs-a DIR`
//!   (image file; `--initrd-a` may be omitted to generate the
//!   slot initrd from the staged root).
//! - Block device: `--out /dev/vda --erase-block-device ...`
//!   (whole disk only, mounted/boot/seed media refused).
//! - Live root: `--live-root --out /dev/vda
//!   --erase-block-device` takes kernel/bootloader from the
//!   live payload and stages the running root.
//! - Hub: `--hub` (or `--interactive`) runs the hub-and-spoke
//!   TUI on stdin/stdout against the live payload.

use oxidation_pure::install::{enumerate_disks, live_payload_present, run_install, InstallPlan};
use oxidation_pure::installer_hub::{run_installer_hub, HubOutcome};
use oxidation_pure::wizard::{WizardError, WizardIo};
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

#[derive(Default)]
struct Args {
    hub: bool,
    live_root: bool,
    erase_block_device: bool,
    out: Option<PathBuf>,
    bootloader: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd_a: Option<PathBuf>,
    rootfs_a: Option<PathBuf>,
    size_mib: u64,
    esp_mib: u64,
    root_mib: u64,
    hostname: String,
    admin_user: String,
    ssh_key_file: Option<PathBuf>,
    console_password_file: Option<PathBuf>,
    update_pubkey: Option<String>,
    deterministic_guids: bool,
    shim: Option<PathBuf>,
    mokmanager: Option<PathBuf>,
    sb_cert: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        size_mib: 4096,
        esp_mib: 512,
        root_mib: 1024,
        hostname: "oxidation".to_string(),
        admin_user: "oxidation".to_string(),
        ..Args::default()
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--hub" | "--interactive" => args.hub = true,
            "--live-root" => args.live_root = true,
            "--erase-block-device" => args.erase_block_device = true,
            "--out" => args.out = Some(PathBuf::from(value("--out")?)),
            "--bootloader" => args.bootloader = Some(PathBuf::from(value("--bootloader")?)),
            "--kernel" => args.kernel = Some(PathBuf::from(value("--kernel")?)),
            "--initrd-a" => args.initrd_a = Some(PathBuf::from(value("--initrd-a")?)),
            "--rootfs-a" => args.rootfs_a = Some(PathBuf::from(value("--rootfs-a")?)),
            "--size-mib" => {
                let raw = value("--size-mib")?;
                args.size_mib = raw.parse().map_err(|_| {
                    format!("bad --size-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--esp-mib" => {
                let raw = value("--esp-mib")?;
                args.esp_mib = raw.parse().map_err(|_| {
                    format!("bad --esp-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--root-mib" => {
                let raw = value("--root-mib")?;
                args.root_mib = raw.parse().map_err(|_| {
                    format!("bad --root-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--hostname" => args.hostname = value("--hostname")?,
            "--admin-user" => args.admin_user = value("--admin-user")?,
            "--deterministic-guids" => args.deterministic_guids = true,
            "--ssh-key-file" => args.ssh_key_file = Some(PathBuf::from(value("--ssh-key-file")?)),
            "--console-password-file" => {
                args.console_password_file = Some(PathBuf::from(value("--console-password-file")?))
            }
            "--update-pubkey" => args.update_pubkey = Some(value("--update-pubkey")?),
            "--shim" => args.shim = Some(PathBuf::from(value("--shim")?)),
            "--mokmanager" => args.mokmanager = Some(PathBuf::from(value("--mokmanager")?)),
            "--sb-cert" => args.sb_cert = Some(PathBuf::from(value("--sb-cert")?)),
            "--help" | "-h" => {
                println!(
                    "usage: oxidation-pure-install --out DISK.img --bootloader BOOTX64.EFI \
                     --kernel vmlinuz [--initrd-a initrd.img] --rootfs-a DIR \
                     [--size-mib N] [--esp-mib N] [--root-mib N] [--hostname NAME] \
                     [--admin-user NAME] [--ssh-key-file KEY.pub] \
                     [--console-password-file FILE] [--update-pubkey HEX] \
                     [--deterministic-guids] \
                     [--shim shimx64.efi --mokmanager mmx64.efi --sb-cert oxidation-sb.der]\n\
                     \x20      oxidation-pure-install --live-root --out /dev/vda \
                     --erase-block-device [--hostname NAME] [--admin-user NAME] \
                     [--console-password-file FILE] [--ssh-key-file KEY.pub]\n\
                     \x20      oxidation-pure-install --hub   (live-media hub TUI)"
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!(
                    "unknown argument {other}; run with --help for usage"
                ))
            }
        }
    }
    Ok(args)
}

/// stdin/stdout hub IO. Secret prompts disable terminal echo
/// when stdin is a TTY (best effort restore afterwards); on a
/// pipe there is no echo to disable.
struct StdioIo;

impl StdioIo {
    fn read_line(&mut self, text: &str) -> Result<String, WizardError> {
        print!("{text}");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) => Err(WizardError::Eof),
            Ok(_) => Ok(line.trim_end_matches(['\r', '\n']).to_string()),
            Err(e) => Err(WizardError::Io(e.to_string())),
        }
    }
}

impl WizardIo for StdioIo {
    fn say(&mut self, text: &str) {
        print!("{text}");
        std::io::stdout().flush().ok();
    }
    fn prompt(&mut self, text: &str) -> Result<String, WizardError> {
        self.read_line(text)
    }
    fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError> {
        let stdin = std::io::stdin();
        let original = if stdin.is_terminal() {
            rustix::termios::tcgetattr(&stdin).ok()
        } else {
            None
        };
        if let Some(original) = &original {
            let mut quiet = original.clone();
            quiet.local_modes -= rustix::termios::LocalModes::ECHO;
            let _ =
                rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &quiet);
        }
        let result = self.read_line(text);
        if let Some(original) = &original {
            let _ =
                rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, original);
            println!();
        }
        result
    }
}

fn run_hub() -> Result<(), String> {
    if !live_payload_present(Path::new("/")) {
        return Err(
            "no live installer payload in this rootfs (kernel/bootloader/mke2fs); \
             boot the Oxidation Pure live ISO / USB and choose Install there"
                .to_string(),
        );
    }
    let disks = enumerate_disks();
    let mut io = StdioIo;
    let outcome = run_installer_hub(&mut io, &disks, &mut |answers, progress| {
        let plan = answers.live_plan(Path::new("/"));
        run_install(&plan, progress)
    })
    .map_err(|e| e.to_string())?;
    match outcome {
        HubOutcome::BackToLive => {
            println!("installer closed; nothing was written");
            Ok(())
        }
        HubOutcome::InstalledReboot(report) | HubOutcome::InstalledContinueLive(report) => {
            println!(
                "OXIDATION_PURE_INSTALL_OK disk={} hostname={} slot=a admin_user={} \
                 admin_keys={} host_key=firstboot console=password var=ext4",
                report.target.display(),
                report.hostname,
                report.admin_user,
                report.admin_keys
            );
            Ok(())
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let out = args.out.clone().ok_or("--out is required")?;
    let (bootloader, kernel, rootfs_a, rootfs_is_live_root) = if args.live_root {
        if !live_payload_present(Path::new("/")) {
            return Err("--live-root but no live installer payload in this rootfs; \
                 boot the Oxidation Pure live ISO / USB"
                .to_string());
        }
        let payload = Path::new(oxidation_pure::install::INSTALLER_PAYLOAD_DIR);
        (
            args.bootloader
                .clone()
                .unwrap_or_else(|| payload.join("oxidation-boot.efi")),
            args.kernel
                .clone()
                .unwrap_or_else(|| payload.join("vmlinuz")),
            args.rootfs_a.clone().unwrap_or_else(|| PathBuf::from("/")),
            true,
        )
    } else {
        (
            args.bootloader.clone().ok_or("--bootloader is required")?,
            args.kernel.clone().ok_or("--kernel is required")?,
            args.rootfs_a.clone().ok_or("--rootfs-a is required")?,
            false,
        )
    };
    let ssh_keys_text = match &args.ssh_key_file {
        Some(key_file) => Some(
            std::fs::read_to_string(key_file)
                .map_err(|e| format!("read ssh key file {}: {e}", key_file.display()))?,
        ),
        None => None,
    };
    // Console password: hashed here, only the Argon2id hash is
    // staged into var. Plaintext never touches the target.
    let console_shadow_text = match &args.console_password_file {
        Some(password_file) => {
            let password = std::fs::read_to_string(password_file).map_err(|e| {
                format!(
                    "read console password file {}: {e}",
                    password_file.display()
                )
            })?;
            let hash = oxidation_pure::firstboot::hash_console_password(
                password.trim_end_matches(['\r', '\n']),
            )
            .map_err(|e| format!("console password file {}: {e}", password_file.display()))?;
            Some(format!("{}:{hash}\nroot:!\n", args.admin_user))
        }
        None => None,
    };
    let plan = InstallPlan {
        target: out,
        erase_block_device: args.erase_block_device,
        bootloader,
        kernel,
        initrd_a: args.initrd_a.clone(),
        rootfs_a,
        rootfs_is_live_root,
        size_mib: args.size_mib,
        esp_mib: args.esp_mib,
        root_mib: args.root_mib,
        hostname: args.hostname.clone(),
        admin_user: args.admin_user.clone(),
        ssh_keys_text,
        console_shadow_text: console_shadow_text.clone(),
        static_ipv4: None,
        update_pubkey: args.update_pubkey.clone(),
        deterministic_guids: args.deterministic_guids,
        shim: args.shim.clone(),
        mokmanager: args.mokmanager.clone(),
        sb_cert: args.sb_cert.clone(),
    };
    let report = run_install(&plan, &mut |line| println!("{line}"))?;
    println!(
        "OXIDATION_PURE_INSTALL_OK disk={} hostname={} slot=a admin_user={} \
         admin_keys={} host_key=firstboot console={} var=ext4 secure_boot={}",
        report.target.display(),
        report.hostname,
        report.admin_user,
        report.admin_keys,
        if report.console_password {
            "password"
        } else {
            "locked"
        },
        if report.secure_boot { "shim" } else { "none" }
    );
    if report.admin_keys == 0 && !report.console_password {
        println!(
            "WARNING: no SSH key and no console password staged; first boot \
             needs an OXSEED/cidata seed volume or the console wizard, \
             otherwise it stays fail-closed with no network login"
        );
    } else if !report.console_password {
        println!(
            "WARNING: no --console-password-file; console login is locked \
             (SSH key only) until a shadow is staged on var"
        );
    }
    Ok(())
}

/// Every failure prints what went wrong plus one plain next
/// step, worded for the phase it failed in.
fn format_failure(error: &str, next_step: &str) -> String {
    format!("oxidation-pure-install: {error}\n  next step: {next_step}")
}

const PARSE_NEXT_STEP: &str =
    "nothing was written; fix the argument and re-run, or run with --help for usage";
const RUN_NEXT_STEP: &str = "the install did not finish; if the target was written it may \
                             be incomplete, so do not boot from it -- fix the cause above \
                             and re-run; the temporary staging dir is removed \
                             automatically";

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{}", format_failure(&e, PARSE_NEXT_STEP));
            std::process::exit(2);
        }
    };
    let result = if args.hub { run_hub() } else { run(args) };
    if let Err(e) = result {
        eprintln!("{}", format_failure(&e, RUN_NEXT_STEP));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_wording_gives_a_next_step() {
        let parse = format_failure("unknown argument --bogus", PARSE_NEXT_STEP);
        assert!(parse.contains("nothing was written"), "{parse}");
        assert!(parse.contains("--help"), "{parse}");
        let run = format_failure("create disk image /x.img: denied", RUN_NEXT_STEP);
        assert!(run.contains("did not finish"), "{run}");
        assert!(run.contains("do not boot"), "{run}");
        assert!(!run.contains("safe to boot"), "{run}");
    }
}
