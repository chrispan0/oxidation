# Secure Boot QEMU/OVMF boot test

Status: **test harness, plus a recorded disposable-key end-to-end
run.** `scripts/secure-boot-qemu-test.sh` boots a disk, ESP directory,
UKI, or shim under OVMF Secure Boot firmware settings and watches the
serial log. It signs nothing, enrolls nothing, and holds no keys. The
Oxidation production certificate has not been used in any test
(`docs/secure-boot.md`). The signing/enrollment half lives in
`scripts/secure-boot-signed-uki-test.sh`, which generates a throwaway
key, enrolls its cert only into a VARS copy, and drives this harness
through six pass/fail cases; the 2026-12-21 run (all six PASS) is
recorded in `docs/secure-boot.md` and summarized below. That proves
chain mechanics with a disposable key, not a shipped signed artifact.

## What it does

Dry-run by default. It prints the plan and the exact QEMU command and
writes nothing:

```sh
scripts/secure-boot-qemu-test.sh --uki oxidation.efi
scripts/secure-boot-qemu-test.sh --shim shimx64.efi --grub grubx64.efi
scripts/secure-boot-qemu-test.sh --esp-dir ./esp
scripts/secure-boot-qemu-test.sh --disk output/qcow2/disk.qcow2
```

Add `--run` to boot. Exactly one input mode per run; every option
may be given at most once and `--run`/`--dry-run` conflict (both
refused, exit 2, instead of last-one-wins). A success under
`--secure-boot off` or `--allow-non-secboot-code` prints that Secure
Boot enforcement is NOT proven by the run.

| Mode | How firmware sees it |
|---|---|
| `--disk IMG` | virtio disk (qcow2 by extension, else raw; `--disk-format` overrides), attached `snapshot=on` so guest writes are discarded and IMG is not modified; `--disk-writable` opts into persistent writes with a loud warning (use a disposable copy) |
| `--esp-dir DIR` | read-only vvfat ESP over virtio-blk (IDE vvfat is rejected by QEMU as a read-only block node); needs `EFI/BOOT/BOOTX64.EFI` fallback or a `shimx64.efi` (fallback is what firmware auto-boots without an NVRAM entry) |
| `--uki FILE.efi` | copied to `EFI/BOOT/BOOTX64.EFI` in a temporary ESP (rename only; PE signature unchanged) |
| `--shim FILE.efi [--grub FILE.efi]` | shim as `EFI/BOOT/BOOTX64.EFI`, GRUB beside it as `grubx64.efi`, where shim looks for it |

Firmware wiring (the parts that silently break Secure Boot if wrong):

- OVMF CODE is pflash unit 0, `readonly=on`; a **per-run copy** of
  the VARS template is pflash unit 1. The template itself is never
  written: the script copies it (mode 0600), refuses `--vars-out`
  paths that resolve to the template or the CODE image, refuses to
  clobber an existing VARS copy without `--force-vars-overwrite`,
  and verifies the template checksum after the run. `--run` refuses
  to start if `sha256sum` is unavailable, so that check is never
  silently skipped.
- Secure Boot on (default) uses `-machine q35,smm=on` plus
  `-global driver=cfi.pflash01,property=secure,value=on`. Secboot
  OVMF needs SMM to protect PK/KEK/db; without it, firmware may boot
  happily while enforcing nothing.
- The CODE filename must contain `secboot` in `--run` mode. A plain
  `OVMF_CODE.fd` build cannot enforce Secure Boot;
  `--allow-non-secboot-code` exists only to downgrade the claim
  explicitly, never silently.
- CODE and VARS pflash sizes legitimately differ (Fedora ships
  roughly 1.9 MiB CODE and 128 KiB VARS). The script does not demand
  equality. Qcow2 OVMF builds are refused; use the raw `.fd` builds.
- Auto-discovery covers Fedora (`/usr/share/edk2/ovmf/…`), Arch
  (`/usr/share/edk2/x64/…`), and Debian/Ubuntu (`/usr/share/OVMF/…`)
  layouts; `--ovmf-code` / `--ovmf-vars-template` (env
  `OX_OVMF_CODE` / `OX_OVMF_VARS_TEMPLATE`) always win.
- No network (`-nic none`), no display, serial to a log file
  (default `output/secure-boot-qemu/serial.log`, `--log` to move it).

## Run control and exit codes

The script polls the serial log every 2 seconds until a marker or
the timeout (`--timeout`, default 180 s; raise it a lot under TCG
emulation when `/dev/kvm` is absent. The script warns which
accelerator it picked):

| Exit | Meaning |
|---|---|
| 0 | success marker matched (default: `login:`, `multi-user.target`, …) or dry-run OK |
| 1 | failure marker matched (default includes `Access Denied`, `Security Violation`, `BdsDxe: failed`, …) or QEMU exited early |
| 2 | usage/guard refusal (bad flags, key-like input, VARS-template alias, non-secboot CODE, non-PE UKI/shim, empty ESP, …) |
| 3 | timeout with no marker |
| 4 | missing prerequisite in `--run` mode (input, OVMF, or QEMU not found) |

`--success-regex` / `--failure-regex` (env `OX_SB_SUCCESS_REGEX` /
`OX_SB_FAILURE_REGEX`) override the markers, case-insensitively.
On exit the script prints the serial-log tail and keeps the per-run
VARS copy (delete it to reset firmware state between runs; keep it
to test persistence, e.g. a staged MOK enrollment across reboots,
enrollment itself is still a manual guest action, never scripted
here).

## Guards: no keys, no signing

- `--sign`, `--key`, `--cert`, `--mok*`, and `--enroll*` flags are
  refused with an explanation, in dry-run too.
- Any input path ending `.key`, `.pem`, `.p12`, `.pfx`, or `.der`
  is refused. Public-certificate enrollment is a deliberate manual
  step (`docs/secure-boot.md`, MOK guide), not a test-script side
  effect.
- UKI/shim/GRUB inputs must start with the PE `MZ` magic in `--run`
  mode, so a text file or truncated download fails before QEMU does.
- The ESP source directory is exposed read-only (vvfat `fat:ro:`);
  the guest cannot write back into it.

## Honest claim limits

- **A success marker is not proof Secure Boot enforced anything.**
  It proves the guest reached that marker under this firmware and
  this VARS copy. Confirm inside the guest: `mokutil --sb-state`
  (and `scripts/verify-secure-boot.sh`). The script prints this
  reminder on success.
- **Trust comes from the VARS copy's db/MOK, full stop.** Stock
  templates trust Microsoft/vendor keys, so an upstream shim boots
  and an Oxidation UKI signed by a future Oxidation key would be
  rejected until that cert is enrolled in the VARS copy. That
  rejection (`Access Denied` / failure marker) is itself a useful
  negative test: boot the unsigned/unknown-signed artifact first and
  watch it fail, then enroll and watch it pass. Record both logs.
- **Release OVMF is quiet on serial.** Firmware/bootloader messages
  mostly go to the graphical console; the serial log only fills once
  the kernel/userspace uses the serial console. A timeout with an
  empty log usually means "no serial console in the guest", not
  "Secure Boot rejected it": check with a display-attached boot
  before concluding anything.
- `--secure-boot off` is a negative control (same artifact, no
  enforcement) to prove the harness can tell the difference. It
  proves nothing about Secure Boot by itself. **Measured caveat
  (2026-12-21):** `--secure-boot off` alone does not disable
  enforcement, with a stock VARS copy (`SecureBootEnable` on, PK
  enrolled) the unsigned UKI was still `Access Denied`. The control
  only boots with a VARS copy whose `SecureBootEnable` is false
  (`virt-fw-vars --set-false SecureBootEnable`), confirmed in-guest by
  SecureBoot efivar `… 0`. Treat "SB off" as a firmware-state claim
  to verify in-guest, not a harness flag.
- CI (`.github/workflows/secure-boot-qemu.yml`) runs shellcheck,
  the guard/fake-QEMU suite (`tests/secure-boot-qemu-test-check.sh`),
  and dry-run plans only. **No real guest boots in CI**, and a green
  workflow must not be reported as a Secure Boot boot test passing.

## Recorded smoke (harness only, not a boot success)

2026-12-21, ptasvr (Fedora, QEMU 10.1.5, `/dev/kvm` present),
auto-discovered `/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd` +
`OVMF_VARS.secboot.fd`, input a deliberately fake MZ-prefixed shim
stand-in, `--memory 1024 --cpus 1 --timeout 25 --run`:

- Firmware started under q35/SMM/secure-pflash and wrote state into
  the per-run VARS copy (copy differed from the template
  afterwards); the template checksum was verified unchanged.
- Serial log captured `BdsDxe: No bootable option or device was
  found.`; the failure regex matched and the script exited 1 in
  seconds instead of burning the timeout.
- This proves the harness plumbing (argv, pflash, VARS copy, serial
  capture, marker/exit handling) against real secboot OVMF. It does
  **not** prove a real shim/UKI boots, that the vvfat ESP is
  enumerated as a bootable filesystem by BDS, or that Secure Boot
  rejected the fake binary specifically (an invalid PE and an
  untrusted PE look similar from the serial log). A real signed
  shim/UKI run, plus the negative control, was still owed at that
  point (done later the same day; see "Recorded real run" below).

Wave 9 guard hardening (2026-12-21): every written file (per-run
VARS copy, serial log, QEMU stderr log) is refused if it aliases a
protected input by canonical path, final-component symlink, or
hard link, or sits inside the source ESP; key-like log paths are
refused; marker regexes must compile and be non-empty up front
(an invalid regex used to burn the whole timeout); a failure
marker beats a success marker in the final scan too
(`tests/secure-boot-qemu-test-check.sh`, 66 checks).

Second recorded smoke, same limits as above: 2026-12-21, Fedora
laptop (`fedora`, Fedora 45, `edk2-ovmf-20261117-3.fc45`,
`qemu-system-x86-11.1.3-1.fc45`, `/dev/kvm`, KVM accel), explicit
`/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd` +
`OVMF_VARS.secboot.fd`, fake MZ-prefixed shim stand-in
(SHA-256 `67431c72…`, not a PE, not signed),
`--memory 1024 --cpus 1 --timeout 30 --run`:

- Exit 1 in seconds: serial log captured
  `BdsDxe: failed to load Boot0002 "UEFI Misc Device" …: Not Found`
  and `BdsDxe: No bootable option or device was found.`; the
  failure regex matched and QEMU was stopped, no timeout burned.
- VARS template SHA-256 `63c76c84…` identical before/after; the
  per-run VARS copy differed (firmware wrote state into the copy).
- Live guard checks on the same host: `--sign` and `--key` refused
  (exit 2, "never signs or enrolls"), and `--log` pointing at the
  shim input refused (exit 2, aliasing); shim bytes unchanged.
- Still harness-only: no real shim/UKI booted, vvfat ESP not shown
  bootable by BDS, Secure Boot rejection of the fake binary not
  isolated from "invalid PE / no bootable device". A real signed
  shim/UKI run plus the `--secure-boot off` negative control was
  still owed at that point (done later the same day with a disposable
  key; see "Recorded real run" below).

## Recorded real run (disposable key, 2026-12-21)

`scripts/secure-boot-signed-uki-test.sh --run` (Fedora laptop,
`edk2-ovmf-20261117-3.fc45`, QEMU 11.1.3, KVM; tools extracted from
downloaded RPMs, not installed, full provenance, hashes, and limits
in `docs/secure-boot.md`): signed UKI + disposable cert enrolled as
PK/KEK/db in a VARS copy booted with in-guest SecureBoot efivar `1`;
unsigned UKI under the same VARS and signed UKI under stock VARS were
both `Access Denied -- rejected probably by Secure Boot`; unsigned
UKI booted only under the SB-off VARS control (efivar `0`);
Microsoft-signed shim + Fedora GRUB reached `GRUB version 2.12` under
stock VARS; shim rejected the disposable-signed UKI as `grubx64.efi`
with `Verification failed: (0x1A) Security Violation`. The vvfat ESP
is therefore shown bootable by BDS, and Secure Boot rejection is now
isolated from "invalid PE / no bootable device": the two gaps the
harness-only smokes below could not close. Still not proven: MOK
enrollment (QEMU or hardware), a production key, or an Oxidation
image booting.

## Recording a real result

When a real artifact exists, record in `docs/secure-boot.md`: host
distro + `edk2-ovmf`/`qemu` versions, exact CODE/VARS filenames,
artifact name + SHA-256, the command line (the script prints it),
exit code, serial-log excerpt, in-guest `mokutil --sb-state`
output, and the negative-control result. Anything less is an
anecdote, not a test result.
