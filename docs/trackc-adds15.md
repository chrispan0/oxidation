# Track C: approved adds (15) and Rust swaps

Chris approved all 15 adds and the Rust-swap set on 2026-12-23.
Scope: **server / enterprise only**. No desktop, no consumer features.
Status words are exact: **landed** = in tree and tested; **staged** =
in tree as doc/script/unit, not wired into the image or a release;
**later** = approved, deliberately deferred.

## The 15 adds

| # | Add | Status | Where / note |
|---|-----|--------|--------------|
| 1 | Ventoy support | staged | `docs/ventoy-offline-rescue.md`; ISO must boot from a Ventoy stick unchanged; proof needs a real stick boot |
| 2 | Rust GUI installer | staged, next beta | `installer/gui/` exists; live-ISO integration is the next-beta gate, not this one |
| 3 | First-boot wizard | landed | `crates/oxidation-firstboot`, `docs/first-boot.md` |
| 4 | Rust web UI | landed | `crates/oxidation-web`; replaces Cockpit eventually, Cockpit stays until parity |
| 5 | Auto updates, background, reboot user chooses | landed (safe defaults) | `crates/oxidation-update`, `docs/update.md`; staged download, reboot only on explicit opt-in/window |
| 6 | Watchdog rollback | staged | `scripts/watchdog-rollback-check.sh` dry-run verdict; wiring to bootc rollback + health marker is next |
| 7 | cloud-init / answer file | staged | `examples/cloud-init*.yaml` landed earlier; `examples/answer-file.yaml` + `scripts/answer-file-check.sh` added here |
| 8 | Podman + Distrobox | staged | Podman already in image; Distrobox is an optional layer recipe in `docs/ventoy-offline-rescue.md` sibling note below, not in base image |
| 9 | Backup | landed | `crates/oxidation-backup`, `docs/backup.md` |
| 10 | Hardening | landed | CIS mapping/checker, `docs/security.md`, `docs/compliance-cis.md`; no certification claim |
| 11 | Rescue image/mode | staged | `docs/ventoy-offline-rescue.md`; rescue entry boots live env, never auto-writes disks |
| 12 | Hardware report | staged | `scripts/hardware-report.sh`, read-only |
| 13 | ARM64 | later | Approved, deferred behind x86_64 release; ARM scripts exist, no release claim |
| 14 | Offline install/update | staged | `scripts/offline-bundle-manifest.sh` (sha256 manifest create/verify) + doc |
| 15 | Optional Tailscale / WireGuard | staged, off by default | `docs/optional-tailscale-wireguard.md`; never in base image, never auto-enabled |

Distrobox note: server use is admin tooling containers only
(`distrobox create --image quay.io/toolbx-images/almalinux-toolbox:10`),
installed as an optional package layer by the operator; it must not
become a desktop-app path.

## Rust swaps (branch `rust-swaps-20261223`)

Approved direction, staged in that branch, **not merged to main here**:

- musl static builds for Oxidation's own Rust binaries where glibc
  compat is not required; glibc stays for the EL10 base.
- uutils coreutils already in image; GNU coreutils remains fallback
  until parity tests pass per-tool.
- sudo-rs already self-built in image; C sudo fallback until tests pass.
- Rust NTP (Statime) prototype config with chrony fallback verdict.
- Lean network config prototype rendering NetworkManager and
  systemd-networkd forms; neither is forced yet.
- Rust SSH (russh) investigate-only; **OpenSSH stays shipped** as the
  supported server. No russh listener in production images.
- Keep: systemd (PID 1), Plymouth, RPM, DNF. No replacements.
- Kernel Rust only if real: stock Alma kernel has no CONFIG_RUST, so
  no Rust module claim until the custom kernel builds and loads one.

## Rules

- Zero `unsafe` in Oxidation Rust, even if a component stays incomplete.
- Nothing above auto-reboots, auto-enables a VPN, or writes a disk
  without an explicit operator choice.
- Enterprise/server only: if an add only makes sense on a desktop,
  it does not ship.
