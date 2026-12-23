# Testing Oxidation OS

Three layers, cheapest first. CI runs layers 1-2 on changes. Layer 3 runs
locally, or in CI by manual dispatch (`iso-proof.yml` and
`qcow2-proof.yml`). Nothing here claims a gate passes until it has actually run.

## 1. Rust + shell (CI: `.github/workflows/ci.yml`)

Every push to `main`, every PR, and manual dispatch:

| Check | Command | Gate |
|---|---|---|
| Format | `cargo fmt --all -- --check` | Hard |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Hard |
| Build | `cargo build --workspace --locked` | Hard |
| Unit tests | `cargo test --workspace --locked` | Hard |
| Binary smoke | `tests/smoke.sh target/debug` | Hard |
| Shell lint | `shellcheck scripts/*.sh tests/*.sh` | Hard |
| Builder guards (106 checks) | `tests/qcow2-guards.sh` | Hard |
| Boot-test arguments and snapshot checks (65 checks) | `tests/boot-test-check.sh` | Hard |
| Boot-proof orchestration (206 checks) | `tests/boot-proof-check.sh` | Hard |
| ISO readiness (16 checks) | `scripts/iso-readiness-check.sh` | Hard |
| Rechunk guards | `tests/rechunk-image.sh` | Hard |
| Secure Boot QEMU guards | `tests/secure-boot-qemu-test-check.sh` | Hard |
| Telemetry TLS feature | `cargo clippy -p oxidation-telemetry --all-targets --features rustls --locked -- -D warnings` and the matching `cargo test` | Hard |
| SBOM verifier | `tests/sbom-verify.sh` | Hard |
| Reproducibility audit | `tests/reproducibility-check.sh` | Hard |
| Upgrade/rollback harness, mock guest only (110 checks) | `tests/upgrade-rollback-check.sh` | Hard |
| Docs checker | `tests/docs-check.sh` and `scripts/docs-check.sh` | Hard |

CI also runs `tests/security-config.sh`, `tests/rechunk-publish-check.sh`,
`tests/publish-gate-check.sh`, `tests/action-pins.sh`,
`tests/action-pins-negative.sh`, `tests/qcow2-guards.sh`,
`tests/kernel-ci-readiness.sh`, `tests/build-uki.sh`,
`tests/web-proxy-config.sh`, and `tests/verify-secure-boot-check.sh`
(all Hard). The authoritative list is `.github/workflows/ci.yml`.
`tests/bench-smoke.sh` and `tests/avc-sweep.sh` are local-only.

Local equivalent (needs `rustfmt`/`clippy` components and `shellcheck`
installed; a stock Fedora cargo may not ship them):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
tests/smoke.sh target/debug        # or target/release
shellcheck scripts/*.sh tests/*.sh
tests/qcow2-guards.sh
tests/boot-test-check.sh
tests/boot-proof-check.sh
scripts/iso-readiness-check.sh
tests/rechunk-image.sh
tests/secure-boot-qemu-test-check.sh
tests/sbom-verify.sh
tests/reproducibility-check.sh
tests/upgrade-rollback-check.sh
tests/docs-check.sh
scripts/docs-check.sh
```

`tests/smoke.sh` checks host status, package probes, fish completions,
the agent's `oxidation_load5` metric, init and installer checks, and the
installer dry run. It parses the JSON output from `oxctl disk`, `net`,
`user`, and `metrics` with Python 3 and reports a skip if Python 3 is
unavailable. It accepts the expected package-probe fallback on hosts
without RPM packages and checks for a firewall export header or the
expected diagnostic when `firewall-cmd` or firewalld is unavailable.

The smoke script also creates a small backup snapshot with `--apply`
and checks that comparing it with itself exits 0. It checks that
`oxidation-init --check-timers` accepts a valid timer and rejects an
invalid one. The only files the script creates are in a temporary
directory it removes on exit.

## 2. Bootc image (CI: `.github/workflows/image.yml`)

Path-filtered (Containerfile, `crates/`, `rootfs/`, Cargo files,
`scripts/build-image.sh`) plus manual dispatch. The job:

1. `podman build -t localhost/oxidation:ci -f Containerfile .`
2. Asserts the `containers.bootc=1` label.
3. `podman run --rm localhost/oxidation:ci bootc container lint`
   (the Containerfile also lints at build time, so a lint regression
   fails the build itself).
4. Smokes `/usr/bin/oxctl status` and `/usr/bin/oxpkg list` inside the
   image and prints `/usr/lib/os-release`.
5. Writes image size/ID to the job summary.

**No push, no registry login, read-only token.** Publishing is a
separate deliberate step (signed image + SBOM, see
`docs/architecture.md`); CI only proves the image builds and lints.
Local equivalent: `scripts/build-image.sh`.

## 3. QEMU boot test (local, or manual CI dispatch)

This section covers the local scripts. CI results are in
[release-gates.md](release-gates.md).

Prerequisites: a qcow2 from `sudo scripts/build-qcow2.sh`
(rootful podman, privileged bootc-image-builder, at least 20 GB free; see
`docs/build.md`), `qemu-system-x86_64`, and ideally `/dev/kvm` access
and OVMF firmware for UEFI boot.

Interactive boot (serial console on stdio, Ctrl-A x quits QEMU;
SSH forwarded to localhost:2222, Cockpit to localhost:9090):

```sh
scripts/boot-test.sh                      # output/qcow2/disk.qcow2
scripts/boot-test.sh path/to/disk.qcow2
OX_SSH_PORT=2223 OX_QEMU_MEMORY=8192 scripts/boot-test.sh
```

Headless automation boots the VM, polls every 5 s, succeeds on the
first of (a) a serial-log success marker or (b) a real SSH banner via
`ssh-keyscan` on the forwarded port, then stops the VM. Exits 1 on
timeout or early QEMU exit, printing the serial log tail:

```sh
scripts/boot-test.sh --check                          # 180 s timeout
scripts/boot-test.sh --check --timeout 300 --log /tmp/boot.log
OX_BOOT_SUCCESS_REGEX='login:' scripts/boot-test.sh --check
```

Headless mode uses `snapshot=on`, so guest writes do not change the
qcow2. Interactive mode opens the disk read-write and guest writes
invalidate its recorded checksum. Use `--verify-manifest` to check
the sibling checksum and manifest before boot. Verification refuses
an incomplete build, a mismatched checksum or size, inconsistent
key metadata, and stale or future timestamps. The default freshness
window is 24 hours and `--max-age-hours` can widen it.
`--expect-fingerprint` implies verification. With `--check`,
`--then COMMAND [ARG...]` must come last. The command runs after the
readiness signal while QEMU is up, and its exit status becomes the
result. Add `--dry-run` to see the plan without writing a log or
starting QEMU.

Use `scripts/boot-proof.sh` for the full local build and authenticated
bootc check described in [Building Oxidation OS](build.md).
`tests/boot-proof-check.sh` exercises that orchestration with fake
Podman, sudo, SSH and QEMU. `scripts/iso-readiness-check.sh` checks
installer assets, live GUI wiring and the rendered ISO configurations.
Real guest boot and installation require separate evidence.

If the headless check fails

- The serial marker (`login:`, `multi-user.target`, …) only appears if
  the image enables a serial console/getty. If it does not, the check
  relies on the SSH banner, which needs sshd enabled and first-boot
  provisioning (cloud-init user/keys) finished. If neither fires, read
  `output/boot-test-serial.log`. Firmware/bootloader output there
  means the VM started but userspace success was not observed.
- Without `/dev/kvm` the script falls back to TCG emulation with a
  warning; EL10 under TCG is slow, so raise `--timeout` a lot.
- Without OVMF it warns and tries legacy BIOS, which a UEFI-only
  qcow2 will not boot from. Set `OX_OVMF_CODE` to the firmware path.
- Ports 2222/9090 must be free, or override `OX_SSH_PORT` /
  `OX_COCKPIT_PORT`.

All overrides: `OX_BOOT_DISK`, `OX_BOOT_TIMEOUT`, `OX_BOOT_LOG`,
`OX_BOOT_SUCCESS_REGEX`, `OX_QEMU_BIN`, `OX_QEMU_MEMORY` (MiB),
`OX_QEMU_CPUS`, `OX_SSH_PORT`, `OX_COCKPIT_PORT`, `OX_OVMF_CODE`.
`scripts/boot-test.sh --help` is the source of truth.

Secure Boot variant (secboot OVMF, SMM, per-run VARS copy, dry-run
by default; guard tests run in CI, a real signed-shim/UKI boot is
local evidence still owed): `scripts/secure-boot-qemu-test.sh`,
guide in `docs/secure-boot-qemu-test.md`.

## Upgrade and rollback harness

`scripts/upgrade-rollback-test.sh` upgrades a booted guest over SSH,
reboots, verifies the new deployment, rolls back, reboots, and verifies the
baseline. It checks health (systemd `running`, no failed units, SELinux
Enforcing) on every boot. The default is a dry run. `--mock` runs the same
logic against stub commands and is what CI exercises; it says nothing about
a real host. `--check` is a read-only preflight and `--apply` is the real
run. **No `--apply` run has been done on a real host.** Commands, guest
requirements, and exit codes are in the
[beta runbook](beta-runbook.md#8-update-and-rollback-what-exists-and-what-is-proven).

## SELinux AVC sweep

`tests/avc-sweep.sh [--boot | --since WHEN]` is a read-only sweep for a
booted system: it prints the SELinux mode, counts AVC denials in the
window, and groups them by comm, permission, and target class. Exit 0
is clean, 1 is denials found, 2 is usage or an unreadable journal. In
permissive mode denials are logged without enforcing, so a clean
permissive sweep is evidence toward enforcing, not an enforcing pass.
First run (2026-12-21, plain-ext4 virt-manager VM, permissive): 41
denials this boot, mostly systemd/fwupd/podman/cockpit against
kernel_t contexts. That VM rootfs is not the bootc image, so this is
a baseline of the sweep working, not an image AVC verdict. The
enforcing-mode gate on a bootc-booted system remains open (P1-4).

## Not yet automated

Planned, not implemented. Do not report these as passing: QEMU boot
on every change (the CI boot proofs are manual dispatches),
upgrade/rollback between two image digests on a real host (the harness
above exists, but it has only passed against its mock guest), SELinux AVC gate in
enforcing mode on a bootc boot, cloud-init/Ignition smoke, boot-time
budget, ARM64 boot test.
