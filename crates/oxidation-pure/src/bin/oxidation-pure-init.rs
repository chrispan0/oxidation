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

use std::path::Path;

fn mount(source: &str, target: &str, fstype: &str, readonly: bool) {
    let flags = if readonly {
        rustix::mount::MountFlags::RDONLY
    } else {
        rustix::mount::MountFlags::empty()
    };
    match rustix::mount::mount(source, target, fstype, flags, None::<&std::ffi::CStr>) {
        Ok(()) => println!("pure-init: mounted {fstype} on {target}"),
        Err(e) => println!("pure-init: mount {fstype} on {target} failed: {e}"),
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
    println!("OXIDATION_PURE_INIT_START pid={}", std::process::id());

    if !test_mode {
        mount("proc", "/proc", "proc", false);
        mount("sysfs", "/sys", "sysfs", false);
        mount("devtmpfs", "/dev", "devtmpfs", false);
    }

    let slot = cmdline_value("oxidation.slot").unwrap_or_else(|| "a".to_string());
    let version = std::fs::read_to_string("/etc/oxidation/slot-release")
        .unwrap_or_else(|_| "unknown\n".to_string());
    println!("pure-init: slot={} release={}", slot, version.trim());

    // Mount this slot's root partition (p2 = root-a, p3 = root-b).
    let root_partition = if slot == "b" { 3 } else { 2 };
    if !test_mode {
        // devtmpfs may need a moment for virtio-blk partitions.
        for _ in 0..50 {
            if Path::new(&format!("/dev/vda{root_partition}")).exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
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
            println!("pure-init: root partition release={}", root_release.trim());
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
                        println!(
                            "OXIDATION_CLOUDINIT_OK hostname={} keys_injected={} key_sha256_prefix={}",
                            report.hostname.as_deref().unwrap_or("-"),
                            report.keys_injected,
                            fingerprint
                        );
                    }
                    Err(e) => println!("pure-init: cloud-init apply failed: {e}"),
                }
            }
            Err(e) => println!("pure-init: seed parse failed: {e}"),
        }
    }

    if Path::new("/etc/oxidation/fail").exists() {
        println!(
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

    println!(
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
