//! Oxidation Pure installer (TUI + scriptable).
//!
//! Replaces Anaconda on the Pure path. Partitions (pure-Rust GPT),
//! formats the ESP (pure-Rust FAT32 via fatfs) and ext4 root/data
//! partitions, installs the Rust UEFI bootloader + slot A kernel/
//! initramfs/rootfs, and writes the initial A/B slot state.
//!
//! Documented C gap: ext4 formatting/population rootlessly uses
//! `mke2fs -d` (e2fsprogs). There is no mature pure-Rust ext4
//! formatter; options evaluated in docs/pure-boot-update.md (own
//! formatter, erofs/squashfs root, fatfs-style crate). Everything
//! else in this binary is Rust, zero unsafe.
//!
//! VM-first: the target is a disk image file. Writing to a real block
//! device uses the same layout code but needs the installer's
//! privilege/destructive-action story (alpha gate, see docs).

use oxidation_pure::esp::{format_esp, open_esp_region, write_esp_file};
use oxidation_pure::gpt::{GptLayout, SECTOR};
use oxidation_pure::slot::SlotState;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Default)]
struct Args {
    interactive: bool,
    out: Option<PathBuf>,
    bootloader: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd_a: Option<PathBuf>,
    rootfs_a: Option<PathBuf>,
    size_mib: u64,
    esp_mib: u64,
    root_mib: u64,
    hostname: String,
    ssh_key_file: Option<PathBuf>,
    update_pubkey: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        size_mib: 4096,
        esp_mib: 512,
        root_mib: 1024,
        hostname: "oxidation".to_string(),
        ..Args::default()
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--interactive" => args.interactive = true,
            "--out" => args.out = Some(PathBuf::from(value("--out")?)),
            "--bootloader" => args.bootloader = Some(PathBuf::from(value("--bootloader")?)),
            "--kernel" => args.kernel = Some(PathBuf::from(value("--kernel")?)),
            "--initrd-a" => args.initrd_a = Some(PathBuf::from(value("--initrd-a")?)),
            "--rootfs-a" => args.rootfs_a = Some(PathBuf::from(value("--rootfs-a")?)),
            "--size-mib" => {
                args.size_mib = value("--size-mib")?.parse().map_err(|_| "bad --size-mib")?
            }
            "--esp-mib" => {
                args.esp_mib = value("--esp-mib")?.parse().map_err(|_| "bad --esp-mib")?
            }
            "--root-mib" => {
                args.root_mib = value("--root-mib")?.parse().map_err(|_| "bad --root-mib")?
            }
            "--hostname" => args.hostname = value("--hostname")?,
            "--ssh-key-file" => args.ssh_key_file = Some(PathBuf::from(value("--ssh-key-file")?)),
            "--update-pubkey" => args.update_pubkey = Some(value("--update-pubkey")?),
            "--help" | "-h" => {
                println!(
                    "usage: oxidation-pure-install --out DISK.img --bootloader BOOTX64.EFI \
                     --kernel vmlinuz --initrd-a initrd.img --rootfs-a DIR \
                     [--size-mib N] [--esp-mib N] [--root-mib N] [--hostname NAME] \
                     [--ssh-key-file KEY.pub] [--update-pubkey HEX] [--interactive]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

fn prompt(label: &str, default: &str) -> String {
    print!("{label} [{default}]: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() || line.trim().is_empty() {
        default.to_string()
    } else {
        line.trim().to_string()
    }
}

fn tui(args: &mut Args) -> Result<(), String> {
    println!("Oxidation Pure installer");
    println!("Layout: ESP + root-a + root-b + data (A/B atomic updates, no bootc)");
    let out = prompt("Target disk image", "oxidation-pure.img");
    args.out = Some(PathBuf::from(out));
    args.size_mib = prompt("Disk size MiB", "4096")
        .parse()
        .map_err(|_| "bad size")?;
    args.hostname = prompt("Hostname", "oxidation");
    let key = prompt("SSH public key file (blank for none)", "");
    if !key.is_empty() {
        args.ssh_key_file = Some(PathBuf::from(key));
    }
    println!(
        "Will partition {} ({} MiB): ESP {} MiB, root-a/root-b {} MiB each, data = rest.",
        args.out.as_ref().unwrap().display(),
        args.size_mib,
        args.esp_mib,
        args.root_mib
    );
    let confirm = prompt("Type INSTALL to erase and install", "");
    if confirm != "INSTALL" {
        return Err("installation aborted by operator".to_string());
    }
    Ok(())
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = dst.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Sparse-aware copy of a partition image into the disk image at offset.
fn write_region(disk: &Path, offset: u64, image: &Path) -> Result<(), String> {
    let mut src = std::fs::File::open(image).map_err(|e| e.to_string())?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .open(disk)
        .map_err(|e| e.to_string())?;
    dst.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = src.read(&mut buf).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        if buf[..read].iter().all(|b| *b == 0) {
            dst.seek(SeekFrom::Current(read as i64))
                .map_err(|e| e.to_string())?;
        } else {
            dst.write_all(&buf[..read]).map_err(|e| e.to_string())?;
        }
    }
    dst.sync_all().map_err(|e| e.to_string())
}

/// Format an ext4 partition image, optionally populated from a directory.
/// C GAP: mke2fs (e2fsprogs). See module docs.
fn make_ext4(
    path: &Path,
    size_bytes: u64,
    label: &str,
    populate: Option<&Path>,
) -> Result<(), String> {
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    file.set_len(size_bytes).map_err(|e| e.to_string())?;
    drop(file);
    let mut cmd = Command::new("mke2fs");
    cmd.args(["-q", "-t", "ext4", "-F", "-L", label]);
    if let Some(dir) = populate {
        cmd.arg("-d").arg(dir);
    }
    cmd.arg(path);
    let status = cmd.status().map_err(|e| format!("run mke2fs: {e}"))?;
    if !status.success() {
        return Err(format!("mke2fs failed for {label}"));
    }
    Ok(())
}

fn run(args: Args) -> Result<(), String> {
    let out = args.out.clone().ok_or("--out is required")?;
    let bootloader = args.bootloader.clone().ok_or("--bootloader is required")?;
    let kernel = args.kernel.clone().ok_or("--kernel is required")?;
    let initrd_a = args.initrd_a.clone().ok_or("--initrd-a is required")?;
    let rootfs_a = args.rootfs_a.clone().ok_or("--rootfs-a is required")?;

    let total_bytes = args.size_mib * 1024 * 1024;
    // Deterministic GUIDs for reproducible VM images; hardware installs
    // must pass random seed material (alpha gate).
    let layout = GptLayout::pure_layout(total_bytes, args.esp_mib, args.root_mib, &[0x4F; 16])?;
    for part in &layout.partitions {
        println!(
            "partition {}: {} MiB at LBA {}",
            part.name,
            part.size_bytes(SECTOR) / (1024 * 1024),
            part.first_lba
        );
    }

    // Stage rootfs with installer-injected identity.
    let staging = std::env::temp_dir().join(format!("oxpure-install-{}", std::process::id()));
    let staged_root = staging.join("root-a");
    copy_dir(&rootfs_a, &staged_root)?;
    std::fs::create_dir_all(staged_root.join("etc/oxidation")).map_err(|e| e.to_string())?;
    std::fs::write(
        staged_root.join("etc/hostname"),
        format!("{}\n", args.hostname),
    )
    .map_err(|e| e.to_string())?;
    if let Some(pubkey) = &args.update_pubkey {
        std::fs::write(
            staged_root.join("etc/oxidation/update.pub"),
            format!("{}\n", pubkey.trim()),
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(key_file) = &args.ssh_key_file {
        let key = std::fs::read_to_string(key_file).map_err(|e| e.to_string())?;
        let ssh_dir = staged_root.join("home/admin/.ssh");
        std::fs::create_dir_all(&ssh_dir).map_err(|e| e.to_string())?;
        std::fs::write(ssh_dir.join("authorized_keys"), key).map_err(|e| e.to_string())?;
    }

    // Create disk image + GPT.
    {
        let file = std::fs::File::create(&out).map_err(|e| e.to_string())?;
        file.set_len(total_bytes).map_err(|e| e.to_string())?;
    }
    {
        let mut disk = std::fs::OpenOptions::new()
            .write(true)
            .open(&out)
            .map_err(|e| e.to_string())?;
        disk.write_all(&layout.head_bytes([0x4F; 16]))
            .map_err(|e| e.to_string())?;
        let (tail_offset, tail) = layout.tail_bytes([0x4F; 16]);
        disk.seek(SeekFrom::Start(tail_offset))
            .map_err(|e| e.to_string())?;
        disk.write_all(&tail).map_err(|e| e.to_string())?;
        disk.sync_all().map_err(|e| e.to_string())?;
    }
    println!("GPT written (pure Rust)");

    // ESP: format + populate, pure Rust.
    let esp = &layout.partitions[0];
    format_esp(
        open_esp_region(&out, esp.offset_bytes(SECTOR), esp.size_bytes(SECTOR))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let esp_write = |path: &str, bytes: &[u8]| -> Result<(), String> {
        write_esp_file(
            open_esp_region(&out, esp.offset_bytes(SECTOR), esp.size_bytes(SECTOR))
                .map_err(|e| e.to_string())?,
            path,
            bytes,
        )
        .map_err(|e| e.to_string())
    };
    esp_write(
        "EFI/BOOT/BOOTX64.EFI",
        &std::fs::read(&bootloader).map_err(|e| e.to_string())?,
    )?;
    esp_write(
        "EFI/oxidation/slot-a/vmlinuz",
        &std::fs::read(&kernel).map_err(|e| e.to_string())?,
    )?;
    esp_write(
        "EFI/oxidation/slot-a/initrd.img",
        &std::fs::read(&initrd_a).map_err(|e| e.to_string())?,
    )?;
    esp_write(
        "EFI/oxidation/slot.conf",
        SlotState::default().render().as_bytes(),
    )?;
    println!("ESP formatted FAT32 and populated (pure Rust fatfs)");

    // Root A (populated), root B (empty ext4 awaiting first update),
    // data (empty ext4). C GAP: mke2fs.
    let root_a_img = staging.join("root-a.img");
    make_ext4(
        &root_a_img,
        layout.partitions[1].size_bytes(SECTOR),
        "root-a",
        Some(&staged_root),
    )?;
    write_region(&out, layout.partitions[1].offset_bytes(SECTOR), &root_a_img)?;
    let root_b_img = staging.join("root-b.img");
    make_ext4(
        &root_b_img,
        layout.partitions[2].size_bytes(SECTOR),
        "root-b",
        None,
    )?;
    write_region(&out, layout.partitions[2].offset_bytes(SECTOR), &root_b_img)?;
    let data_img = staging.join("data.img");
    make_ext4(
        &data_img,
        layout.partitions[3].size_bytes(SECTOR),
        "oxidation-data",
        None,
    )?;
    write_region(&out, layout.partitions[3].offset_bytes(SECTOR), &data_img)?;
    println!("ext4 root-a/root-b/data written (C GAP: mke2fs -d, see docs)");

    std::fs::remove_dir_all(&staging).ok();
    println!(
        "OXIDATION_PURE_INSTALL_OK disk={} hostname={} slot=a",
        out.display(),
        args.hostname
    );
    Ok(())
}

fn main() {
    let mut args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("oxidation-pure-install: {e}");
            std::process::exit(2);
        }
    };
    if args.interactive {
        if let Err(e) = tui(&mut args) {
            eprintln!("oxidation-pure-install: {e}");
            std::process::exit(2);
        }
    }
    if let Err(e) = run(args) {
        eprintln!("oxidation-pure-install: {e}");
        std::process::exit(1);
    }
}
