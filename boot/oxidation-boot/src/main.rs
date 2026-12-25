//! Oxidation Pure UEFI bootloader.
//!
//! Replaces systemd-boot/GRUB on the Pure product path. It is deliberately
//! small: read the A/B slot state from the ESP, apply the boot-count
//! fallback rule, then chainload the selected slot's Linux kernel (EFI
//! stub) with an `initrd=` command line pointing at the slot's initramfs.
//!
//! ESP layout (written by `oxidation-pure-install` / `oxidation-abupdate`):
//!
//! ```text
//! \EFI\BOOT\BOOTX64.EFI            this bootloader
//! \EFI\oxidation\slot.conf         fixed-width A/B state (see below)
//! \EFI\oxidation\slot-a\vmlinuz    kernel (EFI stub PE image)
//! \EFI\oxidation\slot-a\initrd.img initramfs (cpio)
//! \EFI\oxidation\slot-b\...        same for slot B
//! ```
//!
//! `slot.conf` is fixed width so the bootloader can update it in place
//! with a single same-length overwrite (no delete/recreate window):
//!
//! ```text
//! active=a
//! pending=b
//! tries=2
//! ```
//!
//! `pending=-` means no update is awaiting health confirmation. When a
//! pending slot is booted, `tries` is decremented *before* chainloading;
//! if it reaches zero without the running system marking the slot good
//! (which clears `pending` and promotes it to `active`), the next boot
//! falls back to `active` and clears `pending`. If the pending slot's
//! kernel cannot even be loaded/started, the bootloader falls back to the
//! active slot in the same boot.
//!
//! # Unsafe confinement (explicit exception, audited)
//!
//! The workspace rule is zero `unsafe` in Oxidation code. This crate has
//! exactly one unsafe call site: `LoadedImage::set_load_options`, which
//! the `uefi` crate exposes only as an `unsafe fn` because the caller
//! must guarantee the options buffer outlives the started image. The
//! buffer here is a `Vec<u16>` that is leaked intentionally (never
//! freed) before `start_image`, so the pointer stays valid for the
//! kernel's lifetime; the size is the exact byte length of that buffer.
//! Everything else, including all file I/O and image loading, uses safe
//! `uefi` crate APIs. The `#[entry]` macro and the global allocator are
//! provided by the `uefi` crate; their internal unsafe is upstream, not
//! Oxidation code, and is part of the audit surface noted in
//! `docs/pure-boot-update.md`.
#![no_main]
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use uefi::boot::{self, LoadImageSource};
use uefi::fs::FileSystem;
use uefi::prelude::*;
use uefi::proto::device_path::{build, DevicePath};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::BootPolicy;
use uefi::{cstr16, CString16};

/// Best-effort console log line.
///
/// `uefi::println!` panics when the firmware console write fails
/// (headless boot, or a QEMU serial socket with no client connected
/// yet), which would strand an otherwise bootable machine over a log
/// line. Booting must never depend on a console being present or
/// drained, so write errors are deliberately ignored.
macro_rules! logln {
    ($($arg:tt)*) => {
        uefi::system::with_stdout(|stdout| {
            let _ = writeln!(stdout, $($arg)*);
        })
    };
}

/// Parsed `slot.conf`. Slots are `b'a'` / `b'b'`; `pending` may be `b'-'`.
#[derive(Clone, Copy, Debug)]
struct SlotState {
    active: u8,
    pending: u8,
    tries: u8,
}

impl Default for SlotState {
    fn default() -> Self {
        SlotState {
            active: b'a',
            pending: b'-',
            tries: 0,
        }
    }
}

impl SlotState {
    fn parse(text: &str) -> Option<SlotState> {
        let mut state = SlotState::default();
        let mut seen_active = false;
        for line in text.lines() {
            let (key, value) = line.split_once('=')?;
            let byte = *value.as_bytes().first()?;
            match key {
                "active" if byte == b'a' || byte == b'b' => {
                    state.active = byte;
                    seen_active = true;
                }
                "pending" if byte == b'a' || byte == b'b' || byte == b'-' => {
                    state.pending = byte;
                }
                "tries" if byte.is_ascii_digit() => {
                    state.tries = byte - b'0';
                }
                _ => return None,
            }
        }
        if seen_active {
            Some(state)
        } else {
            None
        }
    }

    /// Fixed-width rendering: always 27 bytes, so an in-place overwrite
    /// never changes the file length.
    fn render(&self) -> String {
        format!(
            "active={}\npending={}\ntries={}\n",
            self.active as char,
            self.pending as char,
            self.tries.min(9)
        )
    }

    /// Decide which slot to boot and the state to persist before booting.
    /// Returns `(slot_to_boot, new_state)`.
    fn decide(&self) -> (u8, SlotState) {
        let mut next = *self;
        if self.pending == b'a' || self.pending == b'b' {
            if self.tries == 0 {
                // Pending slot never proved healthy: roll back.
                next.pending = b'-';
                return (self.active, next);
            }
            next.tries = self.tries - 1;
            return (self.pending, next);
        }
        (self.active, next)
    }
}

fn slot_dir(slot: u8) -> &'static str {
    if slot == b'b' {
        "slot-b"
    } else {
        "slot-a"
    }
}

fn read_slot_state(fs: &mut FileSystem) -> SlotState {
    match fs.read(cstr16!("\\EFI\\oxidation\\slot.conf")) {
        Ok(bytes) => core::str::from_utf8(&bytes)
            .ok()
            .and_then(SlotState::parse)
            .unwrap_or_default(),
        Err(_) => SlotState::default(),
    }
}

/// Persist state with the high-level fs API. Note: `FileSystem::write`
/// deletes and recreates the file; the fixed-width format keeps the
/// content identical in length, but the delete window is a known gap
/// (see docs) to close with a same-length in-place overwrite via the
/// low-level `RegularFile` API before beta.
fn write_slot_state(fs: &mut FileSystem, state: &SlotState) {
    let _ = fs.write(
        cstr16!("\\EFI\\oxidation\\slot.conf"),
        state.render().as_bytes(),
    );
}

fn boot_slot(fs: &mut FileSystem, slot: u8) -> Result<(), Status> {
    let dir = slot_dir(slot);
    let kernel_path = CString16::try_from(format!("\\EFI\\oxidation\\{dir}\\vmlinuz").as_str())
        .map_err(|_| Status::INVALID_PARAMETER)?;
    let kernel_meta = fs.metadata(&*kernel_path).map_err(|_| Status::NOT_FOUND)?;
    logln!(
        "oxidation-boot: slot {} kernel {} bytes",
        slot as char,
        kernel_meta.file_size()
    );

    // The Linux EFI stub resolves `initrd=` relative to the volume the
    // kernel image was loaded from (handle_cmdline_files in the stub).
    // `oxidation.slot=` tells the Pure init which root partition to mount.
    // Dual console, same order as the ISO GRUB entry: serial
    // for headless/proofs, tty0 last so /dev/console is the VGA
    // console a bare-metal operator is looking at. Serial-only
    // here left installed-disk kernel output invisible on VGA
    // until PID 1 log mirroring started.
    let cmdline = format!(
        "console=ttyS0,115200 console=tty0 earlyprintk=serial loglevel=7 \
         initrd=\\EFI\\oxidation\\{dir}\\initrd.img oxidation.slot={}",
        slot as char
    );
    let mut cmdline_utf16: Vec<u16> = cmdline.encode_utf16().collect();
    cmdline_utf16.push(0);

    // Load the kernel by full device path (ESP device path + file path
    // node), not from a buffer: the Linux EFI stub resolves `initrd=`
    // relative to the volume in the loaded image's device path, and
    // firmware Secure Boot verification applies to the on-disk image.
    let own_image = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
        .map_err(|e| e.status())?;
    let device = own_image.device().ok_or(Status::NOT_FOUND)?;
    drop(own_image);
    let device_path_proto =
        boot::open_protocol_exclusive::<DevicePath>(device).map_err(|e| e.status())?;
    let mut path_buf: Vec<u8> = Vec::new();
    let mut builder = build::DevicePathBuilder::with_vec(&mut path_buf);
    for node in device_path_proto.node_iter() {
        if !node.is_end_entire() {
            builder = builder.push(&node).map_err(|_| Status::BUFFER_TOO_SMALL)?;
        }
    }
    let kernel_device_path = builder
        .push(&build::media::FilePath {
            path_name: &kernel_path,
        })
        .map_err(|_| Status::BUFFER_TOO_SMALL)?
        .finalize()
        .map_err(|_| Status::BUFFER_TOO_SMALL)?;
    let image = boot::load_image(
        boot::image_handle(),
        LoadImageSource::FromDevicePath {
            device_path: kernel_device_path,
            boot_policy: BootPolicy::BootSelection,
        },
    )
    .map_err(|e| e.status())?;
    drop(device_path_proto);

    {
        let mut loaded =
            boot::open_protocol_exclusive::<LoadedImage>(image).map_err(|e| e.status())?;
        // SAFETY (sole unsafe call site in Oxidation Pure boot code):
        // `cmdline_utf16` is leaked below, so the pointer remains valid
        // and unaliased for the whole lifetime of the started kernel
        // image; `size` is the exact byte length of the leaked buffer
        // including the NUL terminator, as LoadOptions expects.
        #[allow(unsafe_code)]
        unsafe {
            loaded.set_load_options(
                cmdline_utf16.as_ptr().cast::<u8>(),
                (cmdline_utf16.len() * 2) as u32,
            );
        }
    }
    // Intentionally leak: the kernel reads load options after we hand
    // over control; freeing would be a use-after-free.
    core::mem::forget(cmdline_utf16);

    logln!("oxidation-boot: starting slot {} kernel", slot as char);
    boot::start_image(image).map_err(|e| e.status())?;
    // start_image only returns if the kernel exits back to firmware.
    Err(Status::ABORTED)
}

#[entry]
fn main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }
    // Firmware watchdog would otherwise reset a slow first boot.
    let _ = boot::set_watchdog_timer(0, 0, None);

    logln!("oxidation-boot: Oxidation Pure UEFI bootloader");

    let sfs = match boot::get_image_file_system(boot::image_handle()) {
        Ok(sfs) => sfs,
        Err(e) => {
            logln!("oxidation-boot: no ESP file system: {:?}", e.status());
            return e.status();
        }
    };
    let mut fs = FileSystem::new(sfs);

    let state = read_slot_state(&mut fs);
    let (slot, next) = state.decide();
    logln!(
        "oxidation-boot: active={} pending={} tries={} -> booting {}",
        state.active as char, state.pending as char, state.tries, slot as char
    );
    if next.render() != state.render() {
        write_slot_state(&mut fs, &next);
    }

    match boot_slot(&mut fs, slot) {
        Ok(()) => Status::SUCCESS,
        Err(status) => {
            // Same-boot fallback: a pending slot that cannot even start
            // must not strand the machine when the active slot is fine.
            if slot != state.active {
                logln!(
                    "oxidation-boot: slot {} failed ({status:?}), falling back to {}",
                    slot as char, state.active as char
                );
                let mut cleared = next;
                cleared.pending = b'-';
                cleared.tries = 0;
                write_slot_state(&mut fs, &cleared);
                match boot_slot(&mut fs, state.active) {
                    Ok(()) => return Status::SUCCESS,
                    Err(s) => return s,
                }
            }
            logln!("oxidation-boot: boot failed: {status:?}");
            status
        }
    }
}
