# Tests

Fast, no-VM checks (also run in CI, see docs/testing.md):

- `cargo test --workspace --locked` — unit tests (currently none in the
  stub crates; add them next to the code they cover).
- `tests/smoke.sh [bin-dir]` — runs every built binary's safe read-only
  probe (`oxctl status`, `oxpkg list`, `oxidation-agent --once`, …).
  Default bin dir is `target/debug`; use `target/release` after a
  release build.
- `tests/boot-test-check.sh` — `scripts/boot-test.sh` argument handling
  (help, unknown flag, missing disk). Starts no VM.
- `shellcheck scripts/*.sh tests/*.sh` — shell lint gate in CI.

Slow, local-only checks (need a built qcow2, see docs/build.md):

- `scripts/boot-test.sh` — interactive QEMU boot, serial on stdio.
- `scripts/boot-test.sh --check` — headless boot gate: succeeds on a
  serial success marker or an SSH banner, then stops the VM.

Planned gates, not yet implemented (do not claim these pass):
QEMU UEFI/BIOS boot in CI, upgrade/rollback, SELinux AVC gate,
cloud-init smoke, boot-time budget.
