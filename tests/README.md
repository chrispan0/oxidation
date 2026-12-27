# Tests

Fast, no-VM checks (also run in CI, see docs/testing.md):

- `cargo test --workspace --locked` — unit tests, in each crate next to
  the code they cover.
- `tests/smoke.sh [bin-dir]` — runs every built binary's safe read-only
  probe (`oxctl status`, `oxpkg list`, `oxidation-agent --once`, …).
  Default bin dir is `target/debug`; use `target/release` after a
  release build.
- `tests/boot-test-check.sh` — `scripts/boot-test.sh` argument handling
  (help, unknown flag, missing disk). Starts no VM.
- `tests/sbom-verify.sh` — fixture tests for `scripts/verify-sbom.sh`
  (SPDX shape checks). No podman, syft, or network.
- `tests/reproducibility-check.sh` — fixture tests for
  `scripts/reproducibility-check.sh` (input-pinning audit, SBOM and
  image comparison with a stub podman). See docs/reproducibility.md.
- `tests/cockpit-plugin-check.sh`: Cockpit manifest shape, doctor
  report on non-zero exit, and stale refresh handling. Needs `node`;
  uses a stub Cockpit, no live host.
- `tests/docs-check.sh` — fixture tests for `scripts/docs-check.sh`
  (broken links, missing script references, overclaim phrases); it also
  runs the checker on the real tree.
- `tests/pure-tools-conformance-check.sh [tools-dir]` — fixture
  tests for the case accounting in
  `scripts/pure-tools-conformance.sh` (deleted/duplicated case
  and skip-without-reason must fail the gate). Runs in the
  pure-alpha workflow against the pinned tools build; default
  tools dir is `/bin`.
- `shellcheck scripts/*.sh tests/*.sh` — shell lint gate in CI.

Slow, local-only checks (need a built qcow2, see docs/build.md):

- `scripts/boot-test.sh` — interactive QEMU boot, serial on stdio.
- `scripts/boot-test.sh --check` — headless boot gate: succeeds on a
  serial success marker or an SSH banner, then stops the VM.

Planned gates, not yet implemented (do not claim these pass):
QEMU UEFI/BIOS boot in CI, upgrade/rollback, SELinux AVC gate,
cloud-init smoke, boot-time budget.
