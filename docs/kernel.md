# Custom kernel pipeline

Status: **pipeline scaffolding only.** Oxidation ships AlmaLinux 10's
stock kernel today. That kernel has no `CONFIG_RUST`, is GCC-built, and
enforces module signatures, so no Rust module can build or load against
it (verified details in `kernel/README.md`). The direction is a custom
kernel eventually; until one boots in CI/VM tests and replaces the stock
kernel in the image, nothing here is shipped and no module has been
built or loaded. Do not describe artifacts from this pipeline as a
release kernel.

## Pieces

| Piece | Role |
| --- | --- |
| `kernel/pin.env` | Single source of truth: kernel series/version, tarball base, pinned rustc/bindgen, arch, artifact prefix, signing state |
| `kernel/config.fragment` | Config delta merged onto a full kernel tree |
| `scripts/kernel-config-audit.sh` | Core (Rust/SELinux/LSM) audit; `--strict` adds the hardening gate; `--fragment` audits the delta itself |
| `scripts/kernel-rust-check.sh` | Cheap syntax gate; with `KDIR` set, `rustavailable` + out-of-tree module build |
| `scripts/kernel-artifacts.sh` | Deterministic artifact names, `SHA256SUMS` + manifest (unsigned, see below) |
| `scripts/kernel-dispatch-check.sh` | Dry-run dispatch validation: inputs vs pin, toolchain pairing, artifact/manifest preview; no network/build/keys |
| `scripts/kernel-ci-readiness.sh` | Static CI readiness audit of `kernel.yml` + pin before a manual dispatch; no dispatch/build/sign |
| `tests/kernel-pipeline.sh` | Fake-fixture tests for the above; no kernel download or build |
| `.github/workflows/kernel.yml` | Syntax/fragment gate on push; manual prototype build |

## Build flow (manual prototype)

First prototype dispatch succeeded 2026-12-21: run 50848003965
(https://github.com/chrispan0/oxidation/actions/runs/50848003965),
prototype only, no full build, nothing shipped or signed.

The prototype job is `workflow_dispatch` only, with `prototype=true`.
It never runs on push: a kernel download plus toolchain install is too
slow and too unproven to gate ordinary changes.

1. Read `kernel/pin.env`; a `kernel_version` input may override the
   version but is validated against a strict pattern before it reaches
   any URL or path, and rustc/bindgen always come from the pin.
2. Install LLVM/Clang and the pinned rustc (+ `rust-src`) and
   `bindgen-cli`. The kernel uses unstable rustc features, so "latest
   stable" is not a substitute for the pin.
3. Fetch the upstream tarball from kernel.org and verify it against the
   published `sha256sums.asc` before extracting. (The checksum file
   itself is not signature-verified in CI yet; that is a known gap, not
   a verified supply chain.)
4. `make LLVM=1 rustavailable`, `defconfig`, merge
   `kernel/config.fragment` with `scripts/kconfig/merge_config.sh`,
   `olddefconfig`, then `scripts/kernel-config-audit.sh` on the result.
   The audit exists because `olddefconfig` silently drops options with
   unmet dependencies (the SAMPLES chain, `GENDWARFKSYMS` needing
   pahole/`DEBUG_INFO`, and so on).
5. `modules_prepare` by default; a full kernel build only with
   `full_build=true` (which requires `prototype=true`). Without a full
   build the `kernel` crate artifacts do not exist, so the
   `oxidation-hello` module build is expected to fail and is reported
   as such, not hidden.
6. Upload artifacts named by `scripts/kernel-artifacts.sh`
   (`oxidation-kernel-<version>-<arch>-<config-hash8>-<git-short>`):
   merged `.config`, audit output, manifest, `SHA256SUMS`, and the
   `.ko` if one was actually built. Retention is short (14 days);
   these are experiment outputs, not releases.

This proves toolchain and module shape against upstream + `defconfig`.
It does not prove an EL10-source rebuild, bootability, module signing,
or Secure Boot. Those need the EL10 tree, the Alma base config, a VM
boot test, and keys that do not exist yet.

## Dispatching the prototype

Validate locally first — no download, build, or keys involved:

```sh
scripts/kernel-dispatch-check.sh --prototype            # recommended first run
scripts/kernel-dispatch-check.sh --prototype --full-build
```

It resolves the inputs against `kernel/pin.env` (linux-6.12,
rustc 1.78.0 + `rust-src`, bindgen-cli 0.65.1, `LLVM=1`, x86_64),
previews the artifact name/manifest, and prints the exact dispatch
command. The workflow `guard` job runs the same script, and the
`prototype` job needs it, so CI and local validation cannot drift.

Inputs: `prototype` (bool, required true), `full_build` (bool,
requires `prototype`), `kernel_version` (blank = pin; an override
must stay inside the pinned series, e.g. `6.12.4` — rustc/bindgen
are pinned per series, so a series jump is a `kernel/pin.env`
change, not a dispatch input).

Recommended sequence: dispatch `prototype=true, full_build=false`
first (proves tarball fetch/checksum, pinned toolchain install,
`rustavailable`, fragment merge, config audit; the module step is
expected to fail without kernel crate artifacts and is reported,
not gated), then `full_build=true` for the actual `.ko` attempt.
Download the artifact and check its manifest says
`signing=disabled-unsigned`, `secure_boot=not-enrolled`,
`module_loaded=not-tested`, and `sha256sum -c SHA256SUMS` passes.
None of this touches the shipped stock AlmaLinux kernel, which has
no `CONFIG_RUST` and cannot build or load Rust modules.

Wave 9 validator hardening (2026-12-21): strict `X.Y[.Z]` regexes
(a glob let `6.12.3.4` through to a nonexistent tarball URL),
series must be exactly `X.Y`, duplicate pin keys and unsafe artifact
prefixes are refused, and the `prototype` job re-runs the same
validator with the exact dispatch inputs before downloading
anything (the `guard` job alone is no longer the only check).
Local prep verified: defaults, `--prototype`,
`--prototype --full-build`, and an in-series override all pass;
out-of-series, 4-segment, path-injection, duplicate-key, and
signing-claim pins all fail (`tests/kernel-pipeline.sh`, 30 checks at
the time; 40 checks as of wave 25, which adds duplicate-flag and
empty-value refusals).

Wave 10 CI readiness audit (2026-12-21):
`scripts/kernel-ci-readiness.sh` statically audits the workflow and
pin (permissions/secrets, dispatch gating, guard dependency,
validator wiring, checkout credentials, timeouts, pinned
rustc/bindgen, checksum step, artifact retention) and runs in the
syntax job plus `tests/kernel-ci-readiness.sh` mutated-fixture
tests. Wave 10 verdict was READY-WITH-WARNINGS with three warnings
(including tag-pinned actions); the actions have since been
SHA-pinned. Current verdict: **READY-WITH-WARNINGS**
(61 pass, 2 warn, 0 fail) for a manual prototype dispatch. The two
remaining warnings are blockers for any release/signed claim, not for
the prototype experiment: `sha256sums.asc` is checksum-checked but not
GPG-signature-verified, and apt build deps are unpinned (LLVM can
drift with the runner image). Concurrency no longer cancels manual
dispatches, and the config-audit step sets `pipefail` so `| tee`
cannot mask an audit failure (both Claude-review findings, wave 10).
`--strict` fails on warnings, so it currently exits 1; that is
expected until both gaps are closed. The audit refuses
`--dispatch/--build/--sign/--publish`; it proves workflow shape
only, not that the prototype passes.

## full_build readiness checklist

Run this before dispatching with `full_build=true` (the slow run that
attempts a `.ko`). Everything here is static or dry-run; none of it
dispatches, downloads, builds, or signs.

1. `scripts/kernel-dispatch-check.sh --prototype --full-build`
   resolves the inputs against `kernel/pin.env`, previews the artifact
   name, and prints the exact `gh workflow run` command. It refuses
   `full_build` without `prototype` (exit 1), duplicate flags, and an
   empty `--kernel-version=` or `--pin=` value (exit 2); a
   `kernel_version` outside the pinned series is still refused.
2. `scripts/kernel-ci-readiness.sh` exits 0 with zero FAIL. It checks
   the dispatch inputs and relevant job and step blocks with full-line
   YAML comments stripped.
   `prototype` and `full_build` inputs are boolean with
   `default: false`; the full kernel build step is gated exactly on
   `inputs.full_build` and runs the real `make`; `modules_prepare` is
   gated on `!inputs.full_build`; `continue-on-error` appears exactly
   once, on the module step, as `${{ !inputs.full_build }}` (so a
   module failure is tolerated only without a full build); the job
   timeout is between 60 and 360 minutes (now 120); the guard and
   prototype validation steps append `--full-build` when
   `INPUT_FULL_BUILD` is `true` and pass the assembled arguments to the
   validator; the collect, upload and summary steps run under `always()`;
   the summary still says
   signing disabled, Secure Boot not enrolled, module load not tested,
   unsigned manifest, and makes no signed or enforced claim.
   `tests/kernel-ci-readiness.sh` proves these checks fail on mutated
   copies (default flipped to true, dropped `--full-build` forwarding,
   unconditional `continue-on-error`, comment-only spoofs).
3. `scripts/kernel-ci-readiness.sh --strict` is expected to fail today
   because of the two warnings above. Do not treat that as a regression
   and do not loosen `--strict`; a release-kernel claim needs both gaps
   closed first.
4. Run `scripts/kernel-dispatch-check.sh --prototype` first and
   dispatch `full_build=false` once; only then `full_build=true`.
   Dispatch is Chris's call.

Honest limits: this checklist proves the workflow shape and the
unsigned bookkeeping. It does not prove the full build succeeds within
120 minutes, that a `.ko` is produced, that it loads, or anything about
signing or Secure Boot. The stock AlmaLinux kernel has no `CONFIG_RUST`
and cannot load Rust modules; a custom kernel exists only as this
prototype. With `full_build=true` a module-step failure fails the job
(no `continue-on-error`), which is intended.

Dispatch itself is Chris's call; agents do not dispatch. The first
run (above) used exactly:

```sh
gh workflow run kernel.yml -f prototype=true -f full_build=false
```

Expected: guard + syntax green; prototype proves fetch/checksum,
pinned rustc 1.78.0/bindgen 0.65.1 install, `rustavailable`,
fragment merge, and the config audit (hardening warnings are
expected on upstream `defconfig`); the module step is expected to
fail without kernel crate artifacts and is reported, not gated.
Only after that, `full_build=true` is the real `.ko` attempt
(slow, 120-minute job timeout). Either way the artifact is
unsigned experiment output: no signing key, no Secure Boot
enrollment, no module load test, shipped Alma kernel unchanged.

## Config audit policy

- Core, always failing: `CONFIG_RUST=y`, modules, the
  `SAMPLES`/`SAMPLES_RUST`/`SAMPLE_RUST_MINIMAL` chain,
  `CONFIG_SECURITY_SELINUX=y` with develop mode off, `lockdown` before
  `selinux` in `CONFIG_LSM` (fragment: exact stock order), and
  `CONFIG_GENDWARFKSYMS=y` whenever `CONFIG_MODVERSIONS=y`.
- Hardening, warning by default and failing under `--strict`: module
  signatures, lockdown/Yama/Landlock/BPF LSMs, strong stack protector,
  strict kernel RWX, KASLR, page-table isolation, init-on-alloc,
  hardened slab freelist, fortify source. Upstream `defconfig`
  legitimately lacks some of these, so the prototype warns; a config
  proposed as the shipped EL10-based kernel must pass `--strict`.
- The fragment must never weaken the base config: the audit rejects
  duplicates and lines disabling SELinux, module signatures, or Rust.

## Bumping the pin

1. Pick the new kernel version from the same series first (a series
   jump re-opens the rustc/bindgen pairing and the EL10 divergence
   question; treat it as a separate change).
2. Read `Documentation/rust/quick-start.rst` and
   `scripts/min-tool-version.sh` in the new tree; update rustc/bindgen
   in `kernel/pin.env` to match, in the same commit as the version.
3. Run `tests/kernel-pipeline.sh` and the fragment audit locally.
4. Dispatch the prototype workflow manually; only merge the bump after
   `rustavailable`, the config audit, and (for a release candidate) a
   full build plus module build pass. Record the run outcome honestly,
   including failures, in the commit/PR description.

## Update cadence and security ownership

Owning a custom kernel means owning its update stream. Minimum bar
before it ships in the image:

- Track AlmaLinux 10 kernel updates and upstream stable releases for
  the pinned series at least weekly; security fixes get a rebuild
  within days, not at the next convenient release.
- Every rebuild: fragment merge, `--strict` config audit, full build,
  module build, VM boot test, and a rollback path (previous kernel
  kept bootable) before promotion.
- Never ship a kernel whose config audit was skipped or whose
  hardening warnings were waived without a written reason.
- Kernel CVEs are triaged like image CVEs (see `docs/cve-process.md`); "Alma will patch it" stops being true the moment the
  custom kernel ships.
- If the cadence cannot be staffed, the correct move is staying on
  the stock kernel, not shipping a stale custom one.

## Signing

`OXIDATION_KERNEL_SIGNING=disabled` in `kernel/pin.env`, and the
manifest says `signing=disabled-unsigned`, `secure_boot=not-enrolled`,
`module_loaded=not-tested`. `SHA256SUMS` detects corruption; it is not
a signature and proves nothing about origin.

The Secure Boot design (shim/UKI/TPM, key rules, MOK) lives in`docs/secure-boot.md`; this pipeline only records the unsigned state
until that design is implemented with real keys. Real signing needs,
in order: a module-signing key the custom kernel
trusts (`CONFIG_MODULE_SIG` with an enrolled key, replacing the
build-time autogenerated one), a Secure Boot story (shim/MOK enrollment
or a signed unified kernel image), key storage outside CI variables
that any workflow can read, and a revocation/rotation plan. Until
those exist, `scripts/kernel-artifacts.sh` refuses a non-`disabled`
signing setting rather than emitting something that looks signed, and
no artifact from this pipeline may be presented as signed or
Secure-Boot-ready.
