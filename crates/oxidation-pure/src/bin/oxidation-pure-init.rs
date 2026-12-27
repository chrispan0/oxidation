//! Oxidation Pure initramfs init (PID 1 proof binary).
//!
//! This is the first userspace code on the Pure path: no systemd, no
//! shell, no coreutils. It mounts proc/sys/devtmpfs, mounts the A/B
//! slot's root partition read-only, applies any NoCloud seed baked
//! into the initramfs (cloud-init subset), reports the slot identity,
//! and powers off (proof mode) or reboots (fail-marker mode, used to
//! prove bootloader rollback).
//!
//! The full Pure PID 1 / service manager is the init track's crate
//! (`oxidation-init` donor); this binary proves the boot/update/
//! cloud-init contract that PID 1 will inherit: `oxidation.slot=`
//! cmdline from the bootloader, slot root partition, seed application,
//! health marker semantics.
//!
//! Report lines go to stdout (`/dev/console`) and are mirrored to
//! every other kernel `console=` device, the same contract the
//! real PID 1 (`oxidation-init`) implements. The shipped
//! bootloader puts `console=tty0` last so `/dev/console` is the
//! VGA console an operator is looking at; without mirroring, the
//! `OXIDATION_PURE_BOOT_OK` / `OXIDATION_CLOUDINIT_OK` /
//! `OXIDATION_PURE_BOOT_FAIL` markers never reach the serial log
//! the boot/update proof asserts on.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Sleep between root-partition enumeration polls on attempt
/// `attempt` (0-based): 100us doubling to the previous flat
/// 100 ms poll. The caller clamps to the 5 s window, so the
/// window still ends on the same deadline; a partition that
/// enumerates just after devtmpfs mounts is mounted promptly
/// instead of up to 100 ms later.
fn root_poll_delay(attempt: u32) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(100))
}

/// Kernel `console=` devices other than the last one. The last
/// `console=` device is `/dev/console`, which stdout already
/// reaches, so mirroring targets the rest (with the shipped
/// `console=ttyS0,115200 console=tty0` order: serial). Only plain
/// alphanumeric device names are accepted, so a hostile or
/// malformed token can never turn into a path outside `/dev`.
fn mirror_consoles(cmdline: &str) -> Vec<PathBuf> {
    let mut consoles: Vec<&str> = Vec::new();
    for part in cmdline.split_whitespace() {
        let Some(value) = part.strip_prefix("console=") else {
            continue;
        };
        // `console=ttyS0,115200` names ttyS0; the rest is options.
        let name = value.split(',').next().unwrap_or_default();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if !consoles.contains(&name) {
            consoles.push(name);
        }
    }
    consoles.pop();
    consoles
        .into_iter()
        .map(|name| PathBuf::from(format!("/dev/{name}")))
        .collect()
}

/// Print one report line to stdout and mirror it to the other
/// consoles, best-effort. Mirror opens are non-blocking with no
/// controlling tty, so an absent or full serial port drops the
/// copy instead of stalling boot. Parsed per line rather than
/// cached: the first line prints before proc/devtmpfs are
/// mounted, when neither `/proc/cmdline` nor `/dev/ttyS0` exists
/// yet, and caching that empty result would silence every later
/// marker. In `--test` mode stdout is the captured channel, so
/// no mirroring happens.
fn report_line(line: &str) {
    println!("{line}");
    if std::env::args().any(|a| a == "--test") {
        return;
    }
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    for device in mirror_consoles(&cmdline) {
        let flags = rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY
            | rustix::fs::OFlags::CLOEXEC;
        if let Ok(fd) = rustix::fs::open(&device, flags, rustix::fs::Mode::empty()) {
            let mut file = std::fs::File::from(fd);
            let _ = writeln!(file, "{line}");
        }
    }
}

macro_rules! report {
    ($($arg:tt)*) => {
        report_line(&format!($($arg)*))
    };
}

fn mount(source: &str, target: &str, fstype: &str, readonly: bool) {
    let flags = if readonly {
        rustix::mount::MountFlags::RDONLY
    } else {
        rustix::mount::MountFlags::empty()
    };
    match rustix::mount::mount(source, target, fstype, flags, None::<&std::ffi::CStr>) {
        Ok(()) => report!("pure-init: mounted {fstype} on {target}"),
        Err(e) => report!("pure-init: mount {fstype} on {target} failed: {e}"),
    }
}

fn cmdline_value(key: &str) -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    cmdline
        .split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{key}=")))
        .map(str::to_string)
}

fn main() {
    let test_mode = std::env::args().any(|a| a == "--test");
    report!("OXIDATION_PURE_INIT_START pid={}", std::process::id());

    if !test_mode {
        mount("proc", "/proc", "proc", false);
        mount("sysfs", "/sys", "sysfs", false);
        mount("devtmpfs", "/dev", "devtmpfs", false);
    }

    let slot = cmdline_value("oxidation.slot").unwrap_or_else(|| "a".to_string());
    let version = std::fs::read_to_string("/etc/oxidation/slot-release")
        .unwrap_or_else(|_| "unknown\n".to_string());
    report!("pure-init: slot={} release={}", slot, version.trim());

    // Mount this slot's root partition (p2 = root-a, p3 = root-b).
    let root_partition = if slot == "b" { 3 } else { 2 };
    if !test_mode {
        // devtmpfs may need a moment for virtio-blk partitions.
        // Same 5 s window as the old 50x100 ms poll, adaptive
        // (see root_poll_delay) and clamped to the deadline.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut poll_attempt = 0u32;
        loop {
            if Path::new(&format!("/dev/vda{root_partition}")).exists()
                || Instant::now() >= deadline
            {
                break;
            }
            std::thread::sleep(
                root_poll_delay(poll_attempt)
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
            poll_attempt = poll_attempt.saturating_add(1);
        }
        mount(
            &format!("/dev/vda{root_partition}"),
            "/sysroot",
            "ext4",
            true,
        );
        let root_release =
            std::fs::read_to_string("/sysroot/etc/oxidation/slot-release").unwrap_or_default();
        if !root_release.is_empty() {
            report!("pure-init: root partition release={}", root_release.trim());
        }
    }

    // Cloud-init subset: apply a seed baked into the initramfs (the
    // cidata-volume and OCI-metadata paths run the same library code
    // from the installed system; see oxidation-cloudinit).
    if Path::new("/seed").exists() {
        match oxidation_pure::cloudinit::load_nocloud_seed(Path::new("/seed")) {
            Ok(config) => {
                let target = if test_mode {
                    "/tmp/pure-init-root"
                } else {
                    "/sysroot"
                };
                // /sysroot is mounted read-only in this proof; apply to
                // a tmpfs overlay dir to prove key injection end to end.
                let apply_root = if test_mode {
                    std::path::PathBuf::from(target)
                } else {
                    let dir = std::path::PathBuf::from("/tmp-root");
                    std::fs::create_dir_all(&dir).ok();
                    mount("tmpfs", "/tmp-root", "tmpfs", false);
                    dir
                };
                match oxidation_pure::cloudinit::apply(&config, &apply_root) {
                    Ok(report) => {
                        let mut fingerprint = String::new();
                        if let Some(keys) = config.ssh_keys.values().next() {
                            if let Some(key) = keys.first() {
                                fingerprint =
                                    oxidation_pure::sha256_hex(key.as_bytes())[..16].to_string();
                            }
                        }
                        report!(
                            "OXIDATION_CLOUDINIT_OK hostname={} keys_injected={} key_sha256_prefix={}",
                            report.hostname.as_deref().unwrap_or("-"),
                            report.keys_injected,
                            fingerprint
                        );
                    }
                    Err(e) => report!("pure-init: cloud-init apply failed: {e}"),
                }
            }
            Err(e) => report!("pure-init: seed parse failed: {e}"),
        }
    }

    if Path::new("/etc/oxidation/fail").exists() {
        report!(
            "OXIDATION_PURE_BOOT_FAIL slot={} (simulated bad update)",
            slot
        );
        if test_mode {
            std::process::exit(3);
        }
        // Reboot so the bootloader try-count machinery engages.
        let _ = rustix::system::reboot(rustix::system::RebootCommand::Restart);
        std::thread::sleep(std::time::Duration::from_secs(5));
        return;
    }

    report!(
        "OXIDATION_PURE_BOOT_OK slot={} version={}",
        slot,
        version.trim().rsplit(' ').next().unwrap_or("unknown")
    );
    if test_mode {
        return;
    }
    let _ = rustix::system::reboot(rustix::system::RebootCommand::PowerOff);
    std::thread::sleep(std::time::Duration::from_secs(5));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_poll_delay_backs_off_to_the_old_flat_poll() {
        assert_eq!(root_poll_delay(0), Duration::from_micros(100));
        assert!(root_poll_delay(3) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(root_poll_delay(attempt) <= root_poll_delay(attempt + 1));
            assert!(root_poll_delay(attempt) <= Duration::from_millis(100));
        }
        assert_eq!(root_poll_delay(10), Duration::from_millis(100));
        assert_eq!(root_poll_delay(u32::MAX), Duration::from_millis(100));
    }

    #[test]
    fn mirrors_to_serial_when_tty0_is_preferred() {
        // The shipped bootloader order: /dev/console is tty0, so
        // the serial console is the mirror target.
        assert_eq!(
            mirror_consoles(
                "console=ttyS0,115200 console=tty0 earlyprintk=serial oxidation.slot=a"
            ),
            vec![PathBuf::from("/dev/ttyS0")]
        );
    }

    #[test]
    fn no_mirror_to_the_preferred_console_itself() {
        assert_eq!(
            mirror_consoles("console=tty0 console=ttyS0,115200"),
            vec![PathBuf::from("/dev/tty0")]
        );
        assert!(mirror_consoles("console=ttyS0,115200").is_empty());
        assert!(mirror_consoles("oxidation.slot=b").is_empty());
    }

    #[test]
    fn dedupes_and_ignores_hostile_tokens() {
        assert_eq!(
            mirror_consoles(
                "console=ttyS0 console=../../etc/passwd console=ttyS0,115200 console=tty0"
            ),
            vec![PathBuf::from("/dev/ttyS0")]
        );
        assert!(mirror_consoles("console= console=tty0").is_empty());
    }
}
