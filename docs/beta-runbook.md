# Beta runbook

How a maintainer works through the open gates in
[beta-readiness.md](beta-readiness.md), in order, and what evidence to
record at each step. It is a procedure, not a status report. Current gate
status is in [release-gates.md](release-gates.md). Nothing here has been run
on a published image, and no release exists. When a step passes, record the
evidence in the commit or PR that ticks the checkbox in
[beta-readiness.md](beta-readiness.md); do not tick it from memory.

Sections 0 to 5 are the maintainer gate procedure; sections 6 to 10 cover
what a tester can do today (install, health checks, update and
rollback, troubleshooting, support).

Rules for the whole run:

- Stop at the first failing command and fix the cause. Do not skip a
  step because the next one looks independent.
- Record failures as faithfully as successes. A failed attempt is
  evidence too.
- Nothing here publishes, signs, or announces anything by itself.
  Steps that do (tag push, `dry_run=false` dispatch, key generation) are
  marked **deliberate**: they need a human decision first.
- Never put credentials, private keys, or tokens in logs you attach.

## 0. Preflight (offline, no VM, no network)

Run from the repository root. These are the same checks CI runs, plus
the documentation and supply-chain helpers:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
shellcheck scripts/*.sh tests/*.sh
tests/docs-check.sh
tests/sbom-verify.sh
tests/reproducibility-check.sh
scripts/docs-check.sh
scripts/reproducibility-check.sh
```

`scripts/docs-check.sh` fails on broken relative links, bad heading
fragments, references to `scripts/*.sh` or `tests/*.sh` files that do not
exist, and unqualified overclaim phrases. It checks that references
resolve, not that prose is true. `scripts/reproducibility-check.sh`
audits build-input pinning and prints known gaps as warnings; see
[reproducibility.md](reproducibility.md). Neither proves anything about a
booted host.

## 1. bootc qcow2 / ISO proof (phase 1)

Needs rootful Podman, at least 20 GB free, and QEMU. The full command
sequence, with a throwaway SSH key and an authenticated guest check, is
in [release-gates.md](release-gates.md#qcow2-boot-proof); follow it
verbatim rather than a paraphrase here. Summary of what must be recorded:

- `scripts/build-image.sh` finished, `bootc container lint` passed.
- `output/qcow2/disk.qcow2.sha256` verified and `manifest.txt` kept
  (it records `boot_tested=no` until a human changes the claim).
- The guest log from the SSH step: login as `oxidation`, `bootc status`,
  `getenforce`, failed units.
- Headless gate result: `scripts/boot-test.sh --check` (see
  [testing.md](testing.md)) with its serial log if it failed.

ISO: `scripts/build-iso.sh --dry-run --live-gui` and
`scripts/iso-readiness-check.sh` render and verify wiring.
`scripts/iso-boot-test.sh` offers a structural check and a QEMU boot
check. A QEMU timeout without a boot marker is inconclusive (exit 3).
The check leaves `boot_tested=no`. The full install-and-boot proof is the
CI ISO proof workflow, which passed on `c217443` and must pass again on the
release commit ([gate record](release-gates.md#ci-iso-proof)).

Upgrade and rollback: `scripts/upgrade-rollback-test.sh` scripts the
sequence (upgrade, reboot, verify, rollback, reboot, verify) over SSH.
It has **not completed on a real host**; only its `--mock` mode passes.
Phase 1 stays open even after a clean first boot, until an `--apply` run
ends in `result=pass`. How to run it is in
[section 8](#8-update-and-rollback-what-exists-and-what-is-proven).

SELinux: on the booted bootc host run `tests/avc-sweep.sh --boot` (read
only). A clean sweep in permissive mode is evidence toward enforcing, not
an enforcing pass.

## 2. SBOM and supply chain (phase 3)

Local SBOM for a built image, verified structurally on creation:

```sh
scripts/build-image.sh localhost/oxidation:dev
scripts/sbom.sh localhost/oxidation:dev sbom.spdx.json   # needs podman, syft, python3
scripts/verify-sbom.sh --strict sbom.spdx.json           # warnings become failures
```

`--strict` turns the missing-version and missing-checksum-or-purl
warnings into failures. Syft may emit some such entries (no SBOM from a
real image has been run through this check yet), so read the warnings
rather than assuming either way. A valid SBOM is an inventory of what a scanner found, not proof
of provenance.

Dry-run dispatch (nothing pushed or signed): Actions, "Publish image
(GHCR, Docker Hub, cosign, SBOM)", Run workflow on `main`, leave `dry_run` checked.
Dispatch is a human action in the Actions UI; an agent does not run it.
[supply-chain.md](supply-chain.md) records the local readiness checks
and the expected result (green run, "Dry run" summary, SBOM artifact, no
GHCR package or Docker Hub repository) and what to do on any other result. It records no
outcome of a dispatch, so record yours.

Publish the signed `v1.0.0` tag to GHCR and Docker Hub after the
[pre-publish proofs](publish-readiness.md#pre-publish-checks) pass and
the reviewer approves deployment. Announce the release after
verification in both registries and the published-image upgrade and
rollback test. After
a publish, verify it as a stranger would, with the `cosign` and `gh
attestation verify` commands in [supply-chain.md](supply-chain.md).

## 3. Secure Boot / UKI (phase 4)

See [secure-boot-qemu-test.md](secure-boot-qemu-test.md) for the guard tests
and disposable-key QEMU test. The [key custody runbook](key-custody-runbook.md)
and [ceremony checklist](key-ceremony-checklist.md) document the custody
and revocation design. A production public certificate exists and nothing is
signed with it. A backup restore test and a MokManager enrollment rehearsal
with a disposable key come before any use of it.
Do not generate keys as a step in this beta runbook.

## 4. Reproducibility evidence

Two builds of the same commit are not expected to produce identical
image IDs today (unpinned package installs, build timestamps). To
collect the evidence anyway:

```sh
scripts/build-image.sh localhost/oxidation:a
scripts/build-image.sh localhost/oxidation:b
scripts/reproducibility-check.sh --image localhost/oxidation:a localhost/oxidation:b
scripts/sbom.sh localhost/oxidation:a a.spdx.json
scripts/sbom.sh localhost/oxidation:b b.spdx.json
scripts/reproducibility-check.sh --sbom a.spdx.json b.spdx.json
```

Record the result as found. A differing image ID with an identical
package set is the expected outcome; a differing package set means the
base repositories moved between the two builds.

## 5. Docs and support (phase 6)

- `scripts/docs-check.sh` is clean.
- Install, upgrade, rollback, and recovery steps exist only after they
  have been run on a real beta image. Write them from the guest logs in
  step 1, not from dry-runs.
- Record the first supported stream and its EOL date in
  [SECURITY.md](../SECURITY.md) before announcing the release. See the
  [approved end-of-life policy](eol-policy.md).
- Re-read [SUPPORT.md](../SUPPORT.md) and the README current-state table
  against what steps 1 to 4 actually proved.

## 6. Install paths that exist today

Nothing here is a supported install. Environments used below:
**source** (a checkout), **container** (`localhost/oxidation:dev` run
with podman), **VM** (the maintainer's plain-ext4 virt-manager VM),
**booted host** (a bootc/OSTree deployment; so far only the two QEMU
proof runs described below the table).

| Path | Command | State |
|---|---|---|
| Build the tools from source | `cargo build --workspace --locked` then `./target/debug/oxctl status` | Works; CI-gated. |
| Build the bootc container image | `scripts/build-image.sh` (produces `localhost/oxidation:dev`) | Works rootless; builds, lints, and `oxctl status` smokes. Not published. |
| Inspect the image without booting | `podman run --rm localhost/oxidation:dev oxctl status` | Works. |
| Plan a first-boot config | `cargo run -p oxidation-firstboot -- --dry-run --hostname oxidation-01 --user admin` (more flags in [first-boot.md](first-boot.md)) | Prints a plan; `--apply --root DIR` stages files into a scratch directory only. |
| Preview an install | `oxidation-installer --print-example`, then `oxidation-installer --answer-file FILE --dry-run` ([installer.md](installer.md)) | Dry run only. |
| Rootless proof qcow2 (no sudo) | `scripts/build-qcow2-rootless.sh --dry-run`, then without `--dry-run` | Installed and booted in QEMU on 2026-12-22. Test artifact, not BIB. |
| Rootless proof ISO (no sudo) | `scripts/build-iso-rootless-proof.sh --ssh-pubkey-file KEY.pub --dry-run`, then without `--dry-run`; install and boot it with `scripts/iso-install-test.sh --key KEY ISO` | Installed and booted in QEMU on 2026-12-22. Test artifact, not BIB. |
| BIB qcow2 and QEMU boot | `OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh` | Passed in CI on `4250336`; needs rootful Podman. Steps in [build.md](build.md) and [release-gates.md](release-gates.md#qcow2-boot-proof). |
| BIB ISO with your own Kickstart | [Operator guide, option C](operator-guide.md#option-c-installer-iso-with-your-own-settings) | The builder passed the CI install proof on `c217443` with the workflow's Kickstart. A Kickstart from `oxidation-installer` has no recorded install. |
| Plain-ext4 VM | none documented | The maintainer's VM exists (SSH and Cockpit verified, SELinux permissive, not bootc/OSTree), but no reproducible procedure for it is in the tree, so none is given here. |

**What the rootless runs prove.** Two runs on 2026-12-22 installed the
image unattended and booted the resulting OSTree deployment in QEMU:
key-only SSH, systemd `running` with 0 failed units, SELinux Enforcing.
The ISO install took 115s; the qcow2 install took 135s and that disk also
booted standalone
([evidence](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)).

**What they do not prove.**

- They are installer-produced test artifacts with a throwaway SSH key,
  not bootc-image-builder (BIB) output. The BIB ISO and qcow2
  have their own CI proofs ([release-gates.md](release-gates.md)).
- `bootc status` was not read in these runs: it needs root and the proof user's
  password is locked. The deployment came from `rpm-ostree status`.
- A separate [local unsigned upgrade/rollback lab](release-gates.md#local-upgrade-and-rollback-proof)
  has passed, not the signed release path.
- No AVC comparison against the base image is recorded.

**Does not exist:** a published GHCR or Docker Hub image or any signed release, a destructive installer (the Kickstart output
can erase a disk when fed to Anaconda; `oxidation-installer` itself
cannot), a signed release upgrade-and-rollback proof (the unsigned local
lab passed, see [section 8](#8-update-and-rollback-what-exists-and-what-is-proven)),
and any telemetry endpoint.

The default qcow2 build creates `oxidation` in `wheel` with no password
or SSH key. Reaching a shell needs the opt-in test key described in
[release-gates.md](release-gates.md#qcow2-boot-proof)
(`OX_QCOW2_SSH_PUBKEY_FILE`), which makes the image a test artifact.

## 7. First-boot and health checks

Run only what applies to your environment. Probes report "not found"
rather than faking state where a tool is absent.

| Check | Command | Where it applies |
|---|---|---|
| Host summary | `oxctl status` (`--json`) | source, container, VM, booted host |
| Health checks with hints | `oxctl doctor` (`--json`, `--strict` fails on warnings too) | all; image-mode checks only report meaningfully on a booted host |
| Deployments | `oxctl rollback-list`, `oxpkg status` | booted host (needs `bootc`; falls back to `ostree admin status`) |
| Staged-update decision | `/usr/libexec/oxidation-update status` and `check-config` (not on `PATH`) | image contents; reads `/etc/oxidation/update.conf` |
| Package inventory | `oxpkg list`, `oxpkg verify` (`rpm --verifydb`) | anywhere with `rpm` |
| Failed units | `systemctl --failed --no-pager` | VM, booted host (not a plain container) |
| Journal | `oxctl log [unit]` or `journalctl -b -p warning --no-pager` | VM, booted host |
| SELinux mode | `getenforce` | VM, booted host. The VM is permissive; the image was Enforcing on the 2026-12-22 rootless proof boots. |
| Bootc state | `sudo bootc status` | booted host only |
| AVC denials | `tests/avc-sweep.sh --boot` | VM, booted host; read-only. Permissive results are not an enforcing pass. |
| Agent endpoints | `curl -s http://127.0.0.1:9109/healthz` | where `oxidation-agent` runs (default `127.0.0.1:9109`; `/readyz`, `/metrics`, `/version` also served) |

`oxctl` subcommands that exist: `status`, `doctor`, `tui`,
`update-check`, `update`, `rollback-list`, `rollback`, `service`,
`log`, `metrics`, `disk`, `net`, `user`, `completions`.

## 8. Update and rollback: what exists and what is proven

**Mechanism.** Updates are bootc image deployments. `bootc upgrade`
stages a new deployment; it takes effect only on reboot, and
`bootc rollback` queues the previous deployment for the next reboot.
Oxidation wraps this two ways:

- `oxctl update --apply` / `oxctl rollback --apply`: thin wrappers
  (root and `bootc` required). Without `--apply` they only check or
  list. `oxctl update-check` runs `bootc upgrade --check`.
- `oxpkg update` / `oxpkg rollback`: **preview by default**;
  `--apply` needs root. Apply takes a lock, writes a transaction marker
  under `/var/lib/oxidation` before changing anything, checks that no
  systemd units have failed before and after, and, if the post-stage
  check fails on a newly staged image, runs a compensating
  `bootc rollback` and records that digest so it is not re-applied.
  A leftover marker, a corrupt state file, a held lock, or an
  unverifiable result makes later runs refuse until you inspect state.
  Reboot is manual unless `--reboot` is passed, and `--reboot` is
  withheld if the checks or the reboot ledger fail. Rollback without an
  existing rollback deployment is refused, even with `--force`. The
  failed-unit check also gates rollback, so `oxpkg rollback --apply`
  refuses while the booted deployment has failed units, and `--force`
  does not override that.
  Exit codes: 0 ok, 1 refused or failed cleanly, 2 usage, **3 the
  compensating rollback failed or could not be verified: a human must
  look**.
- `oxpkg auto-update` + `oxpkg reboot-window`: automatic updates are
  on by default. `oxidation-update-stage.timer` stages daily and
  `oxidation-reboot-window.timer` reboots into a staged deployment in
  the configured window, gated by shipped `auto_update=true` /
  `auto_reboot=true` in `/etc/oxidation/update.conf`. Missing/invalid
  config fails closed, a local image origin (local-ISO install) stages
  nothing, and there is no post-boot watchdog. Opt out per half in
  that file ([update.md](update.md)). `oxidation-agent` only reports
  the reboot decision.

**What tests prove it** (all against fake `bootc`/`systemctl`
executables and scratch state directories, not a real host):
`crates/oxpkg/src/deployment/tests.rs` (apply/rollback flow, health
gates, compensation, quarantine, marker and lock refusal, hung
commands, reboot ledger), `crates/oxpkg/src/state.rs` and
`crates/oxpkg/src/reboot_window.rs` (state files, window policy), and
`crates/oxidation-update/src/tests.rs` (config parsing, window and
decision logic, deferral files). Run them with
`cargo test -p oxpkg -p oxidation-update --locked`.

**Proven locally, not on the release path.** The
[unsigned KVM lab](release-gates.md#local-upgrade-and-rollback-proof)
switched to a new image, rebooted, ran `oxpkg rollback --apply`, and
rebooted to the baseline with SELinux Enforcing and healthy units.
`oxpkg update --apply`, a signed public-registry update, a BIB disk,
and the release commit remain unproven. There is no rollback mechanism beyond
bootc deployments plus the compensation above; there is no supported
way to force a rollback that those commands refuse. Do not hand-edit
`/var/lib/oxidation` files or ostree state to get past a refusal.

**The test harness.** `scripts/upgrade-rollback-test.sh` runs the checks.
Work through the modes in order:

```sh
scripts/upgrade-rollback-test.sh                  # dry run: print the plan
scripts/upgrade-rollback-test.sh --mock           # stub guest, offline
scripts/upgrade-rollback-test.sh --check \
  --host 127.0.0.1 --port 2223 --user oxidation --identity KEY
scripts/upgrade-rollback-test.sh --apply \
  --host 127.0.0.1 --port 2223 --user oxidation --identity KEY \
  --target IMAGE --i-understand-this-reboots-the-guest
```

`--check` only reads. `--apply` stages `IMAGE` with `bootc switch`, or with
`oxpkg update --apply` under `--stage-with upgrade`, and reboots the guest
twice. Use a disposable guest. It rolls back with `oxpkg rollback --apply`,
or with `bootc rollback` if the upgraded deployment is unhealthy.

- The guest needs a root login or passwordless sudo. The rootless proof
  images have neither: on 2026-12-22 `--check` read the proof qcow2's
  deployment correctly and then refused it for that reason (exit 2).
- No image is published, so `IMAGE` must be one the guest can already
  reach, for example with `--transport containers-storage`.
- A host that is not loopback also needs `--allow-remote`.
- Exit codes: 0 pass, 1 failed but on the baseline, 2 usage or refused, 3 a
  human must look. Attach the evidence directory
  (`output/upgrade-rollback/<UTC time>/`) to the PR. Only `result=pass` with
  `mode=apply` in `result.txt` counts.

**Stop and file a bug** (see section 10) if you see exit code 3, a
refusal about a leftover transaction marker you did not cause, a
staged deployment you cannot clear, or `bootc status` disagreeing with
`oxpkg status`. Do not retry with `--force` until you have collected
the output.

## 9. Troubleshooting

| Symptom | Likely cause | Diagnostic | Report |
|---|---|---|---|
| `cargo build` fails | Old toolchain, or `Cargo.lock` out of sync with a `--locked` build | `rustc --version`; `cargo build --workspace --locked 2>&1 \| tail -40` | Issue with commit and the error |
| Image build fails | Disk full, registry unreachable, or a package moved (dnf installs are unpinned, see [reproducibility.md](reproducibility.md)) | `df -h .`; `scripts/build-image.sh 2>&1 \| tail -60`; `podman info` | Issue with the failing `RUN` step |
| qcow2 build refused | Rootless podman, stale image, wrong arch | `scripts/build-qcow2.sh --help`; read the error from `sudo scripts/build-qcow2.sh` ([build.md](build.md)) | Issue |
| VM or qcow2 does not boot | No KVM or OVMF, corrupt disk, UEFI-only image on BIOS | `scripts/boot-test.sh --check --timeout 300 --log /tmp/boot.log`; `(cd output/qcow2 && sha256sum -c disk.qcow2.sha256)`; set `OX_OVMF_CODE` | Issue with the serial log tail |
| SSH unreachable | Default image has no key or password; port in use; sshd or first-boot not finished | `ssh-keyscan -p 2222 127.0.0.1`; `OX_SSH_PORT=2223 scripts/boot-test.sh`; in the guest `systemctl status sshd` | Issue |
| AVC denials, or "is SELinux enforcing?" | The verified VM is permissive; denials are logged, not enforced | `getenforce`; `tests/avc-sweep.sh --boot`; `oxctl doctor` | Issue with the sweep output; a clean permissive sweep is not an enforcing result |
| Update staged but not applied | Staged deployments apply only on reboot; auto-reboot is on by default but only inside the configured window (default 02:00-04:00), and defers on failed units/deferral/opt-out | `sudo bootc status`; `oxpkg status`; `oxpkg reboot-window` (preview); `systemctl list-timers oxidation-reboot-window.timer` | Only if a manual reboot does not boot the staged image |
| Rollback unavailable or fails | No rollback deployment, leftover marker, held lock, or failed units | `oxctl rollback-list`; `oxpkg rollback --dry-run`; `oxpkg status`; `systemctl --failed --no-pager` | Issue; exit 3 is always a report |
| SBOM generation or verify fails | `syft`, `podman`, or `python3` missing, or a structurally invalid SBOM | `command -v syft podman python3`; `scripts/verify-sbom.sh sbom.spdx.json` (`--strict` for warnings) | Issue with the FAIL lines |
| Secure Boot verification fails | Secure Boot off, key not enrolled, wrong cert, or a disposable-key test artifact | `scripts/verify-secure-boot.sh`; `scripts/verify-secure-boot.sh --cert CERT.crt FILE.efi`; [secure-boot.md](secure-boot.md) | Issue; never post key material |
| `docs-check` fails | Broken link, bad heading fragment, missing script reference, or an unqualified overclaim phrase | `scripts/docs-check.sh` (prints `file:line`) | Fix the doc or file an issue |
| `reproducibility-check` fails | A pinning regression (unpinned base image, `cargo install` without `--locked`, tag-pinned Action) | `scripts/reproducibility-check.sh` | Fix the pin or file an issue; WARN lines are known gaps |

## 10. Support escalation

Channels are exactly those in [SUPPORT.md](../SUPPORT.md): GitHub
issues for bugs and questions, and private reporting for security
issues per [SECURITY.md](../SECURITY.md). There is no other channel,
no support contract, and no response-time promise. Collect:

- Commit (`git rev-parse HEAD`) or image digest. "Latest" is not a
  version.
- Architecture (x86_64 or ARM64) and environment: source, container,
  plain-ext4 VM, QEMU, or real hardware.
- The exact command and its full output, including the exit code.
- Relevant logs: `oxctl doctor --json`, `oxpkg status`, `sudo bootc
  status`, `journalctl -b --no-pager` (trimmed to the failure), the QEMU
  serial log.

**Redact before posting:** tokens, private keys, SSH private keys,
passwords, answer files containing credentials, public hostnames, and
IP addresses you do not want public. Logs can contain all of these.
Suspected vulnerabilities do not go in a public issue; follow
[SECURITY.md](../SECURITY.md).

## What this runbook does not cover

Nothing here covers hardware testing, ARM64 boot proof, the telemetry
endpoint (none exists), promoting `oxidation-init` to PID 1, or any
production signing key. Those stay tracked in
[beta-readiness.md](beta-readiness.md) and [release-gates.md](release-gates.md).
