# Image variants

All variants come from the same Containerfile and the same pinned EL10
base digest; architecture and disk format are build-time choices, not
forks. Once image signing exists, every variant is built from the same
signed digest and published with its SBOM (see `docs/security.md`).

## Matrix

| Variant | Arch | Script | Output | Status |
| --- | --- | --- | --- | --- |
| bootc OCI image | x86_64 | `scripts/build-image.sh` | `localhost/oxidation:dev` | Built, lint + smoke pass (phase 2) |
| qcow2 | x86_64 | `sudo scripts/build-qcow2.sh` | `output/qcow2/disk.qcow2` | Blocked on rootful podman (sudo password) |
| bootc OCI image | ARM64 | `scripts/build-arm64.sh` | `localhost/oxidation:dev-arm64` | Scripted, untested; needs qemu binfmt on x86_64 or native ARM64 |
| qcow2 | ARM64 | `sudo scripts/build-qcow2-arm64.sh` | `output-arm64/qcow2/disk.qcow2` | Scripted, untested; rootful podman required |
| Installer ISO | x86_64 / ARM64 | `sudo scripts/build-iso.sh [image]` | `output/bootiso/install.iso` (`output-arm64/` for ARM64) | Scripted, untested; rootful podman required |
| raw, AMI, VHD, GCE, VMDK | both | bootc-image-builder `--type` | varies | Planned (alpha), same builder |

## Rules for every variant

- Disk budget: scripts refuse to start with under 20 GB free. No variant
  build may exceed the 20 GB budget on the build host.
- No sudo inside scripts: disk/ISO conversion needs rootful podman, so
  those scripts check and tell the operator to re-run under `sudo`
  instead of escalating themselves.
- No baked-in credentials: the generated `config.toml` creates an
  `oxidation` user with no password or key. Provision SSH keys via
  cloud-init/Ignition or the first-boot wizard. Never publish an image
  or ISO with a known password.
- Architecture is verified from the image itself (`podman image inspect`)
  before conversion, so an x86_64 image cannot silently become an
  "ARM64" qcow2.
- x86_64 note: EL10 defaults to x86-64-v3; the AlmaLinux base also
  publishes an amd64_v2 variant for older/cheap VPS CPUs
  (`docs/base-image.md`). Choosing v2 is a deliberate, documented change,
  not a silent default.
- ARM64 note: cross-building on x86_64 uses qemu-user binfmt and is
  slow, especially the Rust builder stage. Prefer a native ARM64 host
  or CI runner for release builds; use emulation for smoke checks
  (`SMOKE=1 scripts/build-arm64.sh`).

## Typical flows

x86_64 VPS image:

```sh
scripts/build-image.sh
sudo scripts/build-qcow2.sh
scripts/boot-test.sh
```

ARM64 (native host, or x86_64 with qemu-aarch64 binfmt):

```sh
scripts/build-arm64.sh
sudo scripts/build-qcow2-arm64.sh
# boot test: qemu-system-aarch64 + AAVMF, not scripted yet
```

Installer ISO:

```sh
scripts/build-image.sh            # or build-arm64.sh
sudo scripts/build-iso.sh         # or: sudo scripts/build-iso.sh localhost/oxidation:dev-arm64
```
