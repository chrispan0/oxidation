//! Oxidation Pure A/B atomic updater. Replaces bootc/OSTree.
//!
//! ```text
//! oxidation-abupdate keygen --out-prefix release
//! oxidation-abupdate make-bundle --version 1.2.0 --kernel vmlinuz \
//!     --initrd initrd.img [--rootfs-img rootfs.img] \
//!     --signing-key release.key --out bundle/
//! oxidation-abupdate apply --disk disk.img --bundle bundle/ \
//!     --pubkey release.pub [--esp-mib 512] [--root-mib 1024] [--tries 3]
//! oxidation-abupdate status|mark-good|rollback --disk disk.img
//!     [--esp-mib 512] [--root-mib 1024]
//! ```
//!
//! Apply order is the atomicity story: verify signature + every payload
//! hash first, write payloads into the *inactive* slot, fsync, and only
//! then flip `slot.conf` to pending. A crash before the flip leaves the
//! old slot booting; a crash after it is covered by the bootloader's
//! try-count rollback. Today apply/mark-good/rollback run host-side
//! against a disk image or from installer/rescue media: they are not
//! yet available to the admin account in-guest (no disk write, no
//! sudo/root shell), and an init-owned staging path is the planned
//! design, under which the running system would call `mark-good`
//! once its health checks pass. `rollback` drops a pending slot; with nothing
//! pending it stages the previous slot for the next boot with a fresh
//! try budget (refusing if that slot holds no installed system), so a
//! promoted update can still be undone and a bad previous slot falls
//! back to the current one.

use oxidation_pure::esp::{open_esp_region, read_esp_file_capped, write_esp_file};
use oxidation_pure::manifest::{
    build_manifest, signing_key_from_hex, verifying_key_from_hex, Manifest,
};
use oxidation_pure::slot::{
    ext4_label_field, ext4_volume_label, Slot, SlotState, EXT4_CHECKSUM_OFFSET, EXT4_LABEL_LEN,
    EXT4_LABEL_OFFSET, SLOT_CONF_LEN,
};
use oxidation_pure::{hex_encode, sha256_hex};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

const ESP_OFFSET: u64 = 1024 * 1024; // GPT first usable at 1 MiB

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn esp_region(disk: &Path, esp_mib: u64) -> Result<oxidation_pure::esp::RegionFile, String> {
    // --esp-mib is operator input: checked, so a huge value is an
    // error instead of a wrapped (tiny) region over the GPT.
    let len = esp_mib
        .checked_mul(1024 * 1024)
        .ok_or("--esp-mib too large")?;
    open_esp_region(disk, ESP_OFFSET, len).map_err(|e| e.to_string())
}

fn read_state(disk: &Path, esp_mib: u64) -> Result<SlotState, String> {
    // slot.conf has one exact 27-byte form; cap the read there
    // so a corrupt ESP cannot make us allocate the whole region
    // before the parser rejects the length.
    let bytes = read_esp_file_capped(
        esp_region(disk, esp_mib)?,
        "EFI/oxidation/slot.conf",
        SLOT_CONF_LEN as u64,
    )
    .map_err(|e| e.to_string())?;
    SlotState::parse(std::str::from_utf8(&bytes).map_err(|_| "slot.conf not UTF-8")?).ok_or_else(
        || {
            "slot.conf is malformed (expected the exact 27-byte form: \
             active=<a|b>, pending=<-|a|b>, tries=<0-9>, one per line)"
                .to_string()
        },
    )
}

fn write_state(disk: &Path, esp_mib: u64, state: &SlotState) -> Result<(), String> {
    write_esp_file(
        esp_region(disk, esp_mib)?,
        "EFI/oxidation/slot.conf",
        state.render().as_bytes(),
    )
    .map_err(|e| e.to_string())
}

/// Byte offset of a slot's root partition in the Pure layout
/// (p1 ESP, p2 root-a, p3 root-b, p4 var). Checked arithmetic:
/// operator-supplied sizes must error, not wrap.
fn root_offset(esp_mib: u64, root_mib: u64, slot: Slot) -> Result<u64, String> {
    esp_mib
        .checked_mul(1024 * 1024)
        .and_then(|esp| {
            root_mib
                .checked_mul(1024 * 1024)
                .and_then(|root| root.checked_mul(slot.root_partition() as u64 - 2))
                .and_then(|roots| ESP_OFFSET.checked_add(esp)?.checked_add(roots))
        })
        .ok_or_else(|| "--esp-mib/--root-mib too large".to_string())
}

/// Refuse a post-promotion rollback to a slot that was never
/// populated (fresh install: the other root partition is formatted
/// but its ESP slot dir holds no kernel/initrd). Slot state alone
/// cannot express this, so check the disk: ESP kernel + initrd
/// present and non-empty, root partition labelled for the slot
/// (the label PID 1 requires before it will mount it).
fn check_slot_populated(
    disk: &Path,
    esp_mib: u64,
    root_mib: u64,
    slot: Slot,
) -> Result<(), String> {
    for name in ["vmlinuz", "initrd.img"] {
        let path = format!("{}/{name}", slot.esp_dir());
        let bytes = read_esp_file_capped(esp_region(disk, esp_mib)?, &path, 128 * 1024 * 1024)
            .map_err(|e| {
                format!(
                    "cannot roll back: slot {slot} has no installed system \
                         to roll back to (reading {path} on the ESP failed: {e}); \
                         slot state left unchanged"
                )
            })?;
        if bytes.is_empty() {
            return Err(format!(
                "cannot roll back: slot {slot} has no installed system to \
                 roll back to ({path} on the ESP is empty); slot state \
                 left unchanged"
            ));
        }
    }
    let mut file = std::fs::File::open(disk).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(
        root_offset(esp_mib, root_mib, slot)? + EXT4_LABEL_OFFSET as u64,
    ))
    .map_err(|e| e.to_string())?;
    let mut label = [0_u8; EXT4_LABEL_LEN];
    file.read_exact(&mut label).map_err(|e| {
        format!(
            "cannot roll back: could not read slot {slot} root partition \
             label ({e}); slot state left unchanged"
        )
    })?;
    if label != ext4_label_field(slot) {
        return Err(format!(
            "cannot roll back: slot {slot} root partition is not labelled \
             {} (it was never populated by an install or update); slot \
             state left unchanged",
            slot.root_label()
        ));
    }
    Ok(())
}

fn keygen(args: &[String]) -> Result<(), String> {
    let prefix = arg_value(args, "--out-prefix").ok_or("--out-prefix required")?;
    // Proof/dev key generation from OS randomness. Production release
    // keys are generated offline under the key-custody runbook and
    // never on a build machine; this command exists for tests and for
    // operators running their own Pure fork.
    let mut seed = [0u8; 32];
    let mut urandom = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    std::io::Read::read_exact(&mut urandom, &mut seed).map_err(|e| e.to_string())?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let key_path = format!("{prefix}.key");
    std::fs::write(&key_path, format!("{}\n", hex_encode(&seed))).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(
        format!("{prefix}.pub"),
        format!("{}\n", hex_encode(&key.verifying_key().to_bytes())),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "OXIDATION_ABUPDATE_KEYGEN_OK pub={}",
        hex_encode(&key.verifying_key().to_bytes())
    );
    Ok(())
}

fn make_bundle(args: &[String]) -> Result<(), String> {
    let version = arg_value(args, "--version").ok_or("--version required")?;
    let kernel = arg_value(args, "--kernel").ok_or("--kernel required")?;
    let initrd = arg_value(args, "--initrd").ok_or("--initrd required")?;
    let signing = arg_value(args, "--signing-key").ok_or("--signing-key required")?;
    let out = PathBuf::from(arg_value(args, "--out").ok_or("--out required")?);
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;

    let kernel_bytes = std::fs::read(&kernel).map_err(|e| e.to_string())?;
    let initrd_bytes = std::fs::read(&initrd).map_err(|e| e.to_string())?;
    let mut payloads: Vec<(&str, Vec<u8>)> =
        vec![("vmlinuz", kernel_bytes), ("initrd.img", initrd_bytes)];
    if let Some(rootfs) = arg_value(args, "--rootfs-img") {
        payloads.push((
            "rootfs.img",
            std::fs::read(&rootfs).map_err(|e| e.to_string())?,
        ));
    }
    let manifest = build_manifest(
        &version,
        &payloads
            .iter()
            .map(|(n, b)| (*n, b.as_slice()))
            .collect::<Vec<_>>(),
    );
    let key_hex = std::fs::read_to_string(&signing).map_err(|e| e.to_string())?;
    let key = signing_key_from_hex(key_hex.trim())?;
    for (name, bytes) in &payloads {
        std::fs::write(out.join(name), bytes).map_err(|e| e.to_string())?;
    }
    std::fs::write(out.join("manifest.txt"), manifest.sign(&key)).map_err(|e| e.to_string())?;
    println!(
        "OXIDATION_ABUPDATE_BUNDLE_OK version={} files={} manifest_sha256={}",
        version,
        payloads.len(),
        sha256_hex(manifest.canonical().as_bytes())
    );
    Ok(())
}

fn apply(args: &[String]) -> Result<(), String> {
    let disk = PathBuf::from(arg_value(args, "--disk").ok_or("--disk required")?);
    let bundle = PathBuf::from(arg_value(args, "--bundle").ok_or("--bundle required")?);
    let pubkey_file = arg_value(args, "--pubkey").ok_or("--pubkey required")?;
    let esp_mib: u64 = arg_value(args, "--esp-mib")
        .and_then(|v| v.parse().ok())
        .unwrap_or(512);
    let root_mib: u64 = arg_value(args, "--root-mib")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    let tries: u8 = arg_value(args, "--tries")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);

    // 1. Verify before touching anything.
    let pubkey_hex = std::fs::read_to_string(&pubkey_file).map_err(|e| e.to_string())?;
    let pubkey = verifying_key_from_hex(pubkey_hex.trim())?;
    let manifest_text =
        std::fs::read_to_string(bundle.join("manifest.txt")).map_err(|e| e.to_string())?;
    let manifest = Manifest::parse_and_verify(&manifest_text, &pubkey)?;
    let mut payloads = Vec::new();
    for file in &manifest.files {
        let bytes = std::fs::read(bundle.join(&file.name)).map_err(|e| e.to_string())?;
        manifest.check_payload(&file.name, &bytes)?;
        if file.name == "rootfs.img" {
            // Fail closed before touching the disk: the slot root
            // must be ext4 PID 1 will accept (see slot::ext4_volume_label).
            ext4_volume_label(&bytes)?;
        }
        payloads.push((file.name.clone(), bytes));
    }
    println!(
        "verified signed manifest version={} files={}",
        manifest.version,
        payloads.len()
    );

    // 2. Write payloads into the inactive slot.
    let state = read_state(&disk, esp_mib)?;
    let (target, staged) = state.stage_update(tries);
    for (name, bytes) in &payloads {
        match name.as_str() {
            "vmlinuz" | "initrd.img" => {
                let path = format!("{}/{}", target.esp_dir(), name);
                write_esp_file(esp_region(&disk, esp_mib)?, &path, bytes)
                    .map_err(|e| e.to_string())?;
                println!("wrote ESP {path} ({} bytes)", bytes.len());
            }
            "rootfs.img" => {
                let root_offset = root_offset(esp_mib, root_mib, target)?;
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&disk)
                    .map_err(|e| e.to_string())?;
                file.seek(SeekFrom::Start(root_offset))
                    .map_err(|e| e.to_string())?;
                // Sparse-aware: skip all-zero chunks (rootfs images
                // are mostly empty ext4 space).
                for chunk in bytes.chunks(1024 * 1024) {
                    if chunk.iter().all(|b| *b == 0) {
                        file.seek(SeekFrom::Current(chunk.len() as i64))
                            .map_err(|e| e.to_string())?;
                    } else {
                        file.write_all(chunk).map_err(|e| e.to_string())?;
                    }
                }
                // One bundle serves both slots: the image was
                // labelled once at build time, but PID 1 requires
                // the target slot's label (root-a/root-b) and fails
                // closed otherwise. Rewrite the label in place on
                // the partition (superblock + 0x78), recomputing
                // the superblock checksum the same way, then fsync
                // and read it back before flipping slot state.
                let mut image = bytes[..2048].to_vec();
                let previous = oxidation_pure::slot::relabel_ext4_image(&mut image, target)?;
                for (offset, len) in [
                    (EXT4_LABEL_OFFSET, EXT4_LABEL_LEN),
                    (EXT4_CHECKSUM_OFFSET, 4),
                ] {
                    file.seek(SeekFrom::Start(root_offset + offset as u64))
                        .map_err(|e| e.to_string())?;
                    file.write_all(&image[offset..offset + len])
                        .map_err(|e| e.to_string())?;
                }
                file.sync_all().map_err(|e| e.to_string())?;
                let mut readback = [0_u8; EXT4_LABEL_LEN];
                file.seek(SeekFrom::Start(root_offset + EXT4_LABEL_OFFSET as u64))
                    .map_err(|e| e.to_string())?;
                file.read_exact(&mut readback).map_err(|e| e.to_string())?;
                if readback != ext4_label_field(target) {
                    return Err(format!(
                        "rootfs label readback after relabel is not {} \
                         for slot {target}; slot state left unchanged",
                        target.root_label()
                    ));
                }
                println!(
                    "wrote rootfs.img to slot {target} root partition \
                     (ext4 label {previous} -> {})",
                    target.root_label()
                );
            }
            other => return Err(format!("unknown payload {other} in bundle")),
        }
    }

    // 3. Flip slot state last: this is the atomic commit point.
    write_state(&disk, esp_mib, &staged)?;
    println!(
        "OXIDATION_ABUPDATE_APPLY_OK version={} pending={} tries={}",
        manifest.version, target, tries
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().cloned().unwrap_or_default();
    let esp_mib: u64 = arg_value(&args, "--esp-mib")
        .and_then(|v| v.parse().ok())
        .unwrap_or(512);
    let result = match command.as_str() {
        "keygen" => keygen(&args),
        "make-bundle" => make_bundle(&args),
        "apply" => apply(&args),
        "status" | "mark-good" | "rollback" => (|| {
            let disk = PathBuf::from(arg_value(&args, "--disk").ok_or("--disk required")?);
            let state = read_state(&disk, esp_mib)?;
            match command.as_str() {
                "status" => println!(
                    "OXIDATION_ABUPDATE_STATUS active={} pending={} tries={}",
                    state.active,
                    state.pending.map(|s| s.as_char()).unwrap_or('-'),
                    state.tries
                ),
                "mark-good" => {
                    let next = state.mark_good();
                    write_state(&disk, esp_mib, &next)?;
                    println!("OXIDATION_ABUPDATE_MARK_GOOD_OK active={}", next.active);
                }
                _ => {
                    let root_mib: u64 = arg_value(&args, "--root-mib")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(1024);
                    // Nothing pending means the update was already
                    // promoted: rollback stages the previous slot,
                    // but only if it holds an installed system.
                    if state.pending.is_none() {
                        check_slot_populated(&disk, esp_mib, root_mib, state.active.other())?;
                    }
                    let next = state.rollback();
                    write_state(&disk, esp_mib, &next)?;
                    println!(
                        "OXIDATION_ABUPDATE_ROLLBACK_OK active={} pending={} tries={}",
                        next.active,
                        next.pending.map(|s| s.as_char()).unwrap_or('-'),
                        next.tries
                    );
                }
            }
            Ok(())
        })(),
        _ => Err(
            "usage: oxidation-abupdate keygen|make-bundle|apply|status|mark-good|rollback ..."
                .to_string(),
        ),
    };
    if let Err(e) = result {
        eprintln!("oxidation-abupdate: {e}");
        std::process::exit(1);
    }
}
