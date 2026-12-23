# Ventoy, offline bundles, and rescue mode (staged)

Server/enterprise only. All three are staged: documented and scripted,
not yet release-gated. Nothing here writes a disk automatically.

## Ventoy

Goal: the Oxidation ISO boots unchanged when copied onto a Ventoy USB
stick, alongside other ISOs, for datacenter/lab installs.

- Layout: `Ventoy` partition holds `oxidation-<ver>-x86_64.iso` plus a
  sidecar `oxidation-<ver>-x86_64.iso.sha256`; verify the checksum
  after copying, before first boot.
- The ISO must not assume it owns the stick: no partition-table writes,
  no persistence partition requirement, answer file read from a
  labelled path (`/ventoy/oxidation/answer-file.yaml`) if present.
- Proof gate (not yet done): boot the release ISO from a real Ventoy
  stick in QEMU with the stick image attached, then on one physical
  server. Until then this is staged, not landed.

## Offline install / update

Air-gapped sites install and update from a carried bundle:

- Bundle = ISO or bootc image tar + `MANIFEST.sha256` + release notes.
- Create/verify with `scripts/offline-bundle-manifest.sh`:
  `create <dir>` writes `MANIFEST.sha256`; `verify <dir>` fails closed
  on any mismatch or missing file.
- Updates apply from the local image (`bootc switch` to the local
  reference); signature verification still required, offline is not a
  reason to skip it. Reboot remains the operator's choice.

## Rescue mode

- A rescue boot entry starts the live environment with disks mounted
  read-only by default; writes need an explicit remount command.
- Rescue tooling: `scripts/hardware-report.sh` for triage,
  `scripts/watchdog-rollback-check.sh` for rollback verdict,
  oxidation-backup restore in dry-run first.
- Rescue never auto-repairs, auto-rolls-back, or auto-reboots.
