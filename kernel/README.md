# Oxidation kernel track: Rust module prototype

Status: **CI prototype.** CI built `oxidation-hello` against upstream
6.12, not the stock AlmaLinux 10 kernel. The module is unsigned, has
never been loaded, and is not shipped. Oxidation still ships AlmaLinux's
kernel unchanged. This track provides the scaffolding for a future custom
kernel (pin, fragment, config audit, artifact naming, manual CI prototype).
Pipeline policy, update cadence, and signing blockers: `docs/kernel.md`.

## Verified blocker: stock AlmaLinux 10 kernel has no Rust support

Checked 2026-12-21 inside the locally built `localhost/oxidation:dev`
image, `/usr/lib/modules/6.12.0-264.28.1.el10_3.x86_64/config`:

- No `CONFIG_RUST` line at all; `CONFIG_RUSTC_VERSION=0`,
  `CONFIG_RUSTC_LLVM_VERSION=0`, `CONFIG_CLANG_VERSION=0`.
- Built with GCC: `CONFIG_CC_VERSION_TEXT="gcc (GCC) 14.4.1 ... (Red Hat
  14.4.1-5)"`.
- `CONFIG_MODVERSIONS=y` with no `CONFIG_GENDWARFKSYMS`.
- `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_ALL=y` (SHA512): even a
  successfully built out-of-tree module would be refused at load time
  unless signed with a key the kernel trusts.
- `CONFIG_SAMPLES=y` but no Rust samples; no `kernel-devel` in the image.

An out-of-tree Rust module needs a kernel tree built with
`CONFIG_RUST=y`: the `kernel` crate's `.rmeta` artifacts, generated
bindings, and Kbuild Rust rules come from that build, and the module
must be compiled with the same rustc version as the kernel. Installing
`kernel-devel` for the stock kernel therefore does not help. The only
route is rebuilding the EL10 kernel (or an upstream 6.12 tree) with
`config.fragment` applied, which also means owning kernel updates,
signing, and Secure Boot enrollment for that kernel. That ownership
cost is accepted in principle (custom kernel eventually) but none of
the signing/Secure Boot pieces exist yet, so no custom kernel ships
until they do; see `docs/kernel.md`.

## Toolchain for the 6.12 series

Pinned in `kernel/pin.env` (single source of truth for CI and scripts);
bump procedure in `docs/kernel.md`.

Per the upstream Rust quick-start
(https://docs.kernel.org/rust/quick-start.html) and
`scripts/min-tool-version.sh` in the 6.12 tree:

- rustc **1.78.0** (the minimum; the kernel uses unstable rustc
  features, so a much newer rustc may or may not work - pin the exact
  version with rustup rather than using a rolling distro toolset).
- `rust-src` component for that exact rustc (the build cross-compiles
  `core`).
- bindgen **0.65.1**: `cargo install --locked --version 0.65.1 bindgen-cli`.
- libclang + a full LLVM/Clang toolchain; build with `make LLVM=1`
  (GCC + Rust is the less-supported path, and the stock kernel is
  GCC-built, so this is another reason a rebuild diverges from Alma).
- `make LLVM=1 rustavailable` in the kernel tree is the authoritative
  check; it explains exactly which requirement is unmet.

AlmaLinux 10's own Rust is a rolling AppStream toolset (1.84.1 at
RHEL 10.0 per Red Hat's adopting guide,
https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-compilers_and_development_tools,
and far newer since), and its CRB `bindgen-cli` is likewise newer than
0.65.1. Neither is pinned to what 6.12 expects, so the prototype uses
rustup + a pinned `bindgen-cli` instead of distro packages.

## Config fragment

`config.fragment` is applied to a full kernel source tree:

```sh
scripts/kconfig/merge_config.sh -m .config /path/to/config.fragment
make LLVM=1 olddefconfig
grep -E '^CONFIG_(RUST|SAMPLES_RUST|SAMPLE_RUST_MINIMAL|GENDWARFKSYMS)=' .config
```

The grep matters: `olddefconfig` silently drops options with unmet
dependencies. Known traps:

- `CONFIG_SAMPLE_RUST_MINIMAL` needs `CONFIG_SAMPLES_RUST`, which needs
  `CONFIG_SAMPLES` and `CONFIG_RUST`.
- Upstream 6.12 `CONFIG_RUST` depends on `!MODVERSIONS`, and that tree
  has no `CONFIG_GENDWARFKSYMS` symbol, so the fragment's
  `CONFIG_GENDWARFKSYMS=y` line does nothing there. Rust on the pinned
  upstream tree needs `CONFIG_MODVERSIONS` off.
- Stock Alma sets `CONFIG_MODVERSIONS=y`. Keeping it alongside
  `CONFIG_RUST` needs a kernel tree that backports GENDWARFKSYMS and the
  `!MODVERSIONS || GENDWARFKSYMS` dependency, plus `DEBUG_INFO` in the
  base config. Whether the EL10 source carries that is unverified; if it
  does not, MODVERSIONS has to go off. Check that `CONFIG_RUST=y`
  survives `olddefconfig` on the real EL10 config (not yet done).
- defconfig's `MITIGATION_CALL_DEPTH_TRACKING` selects
  `CALL_THUNKS` -> `CALL_PADDING`, which blocks `CONFIG_RUST`
  with rustc < 1.81 in 6.12 (`!CALL_PADDING || RUSTC >= 108100`).
  The CI prototype disables call-depth tracking after defconfig;
  the fragment deliberately does not, so an EL10 release config
  keeps the mitigation unless rustc >= 1.81 is validated or the
  tradeoff is explicitly accepted (audit `--strict` enforces it).
- The `CONFIG_LSM` line matches the verified stock order
  (`lockdown,yama,integrity,selinux,bpf,landlock`); an earlier draft
  dropped `integrity` and reordered the list.

## What CI does (`.github/workflows/kernel.yml`)

- On pushes/PRs touching `kernel/**`: cheap gate only -
  `scripts/kernel-rust-check.sh` validates the fragment, the Kbuild
  file, and `rustfmt` formatting of the module;
  `scripts/kernel-config-audit.sh --fragment` audits the fragment
  (core Rust/SELinux/LSM lines, no duplicates, nothing weakening the
  base config); `tests/kernel-pipeline.sh` runs fake-fixture tests.
  No kernel download.
- Manual `workflow_dispatch` with `prototype=true`: downloads the
  upstream tarball pinned in `kernel/pin.env` from kernel.org
  (~140 MB, SHA256 checked against plaintext from the GPG-verified
  `sha256sums.asc`). The pinned kernel.org autosigner authenticates
  mirror-vs-master checksums. A developer tarball signature is a separate
  check. Ubuntu 24.04 installs the pinned LLVM 18 major and checks the
  compiler and linker versions. Non-LLVM apt packages float within the
  signed archive. The job installs the pinned Rust toolchain, runs
  `rustavailable`, merges the fragment into `defconfig`, and audits it with
  `scripts/kernel-config-audit.sh`, and attempts `modules_prepare`
  plus an out-of-tree build of `oxidation-hello`. Artifacts (merged
  config, audit output, unsigned manifest + `SHA256SUMS`, `.ko` if
  built) upload under a deterministic
  `oxidation-kernel-<version>-<arch>-<config-hash8>-<git-short>` name.
  With `full_build=true` it requires 24 GiB free on the workspace
  filesystem, builds the whole kernel to produce the `kernel` crate
  artifacts the module links against, and then requires the module build to
  pass. Run 50848101882 on 2026-12-21 was prototype only.

The first full build (run 51229997537 on `35a0386`, 2026-12-23 UTC)
passed the config audit and built upstream 6.12 and `oxidation-hello`
within the 120-minute limit. The artifacts were unsigned. CI did not
boot the kernel or load the module.

Note the prototype uses upstream 6.12 + `defconfig`, not the EL10
kernel source + Alma config. It proves the toolchain and module shape;
it does not prove an EL10 rebuild, module signing, or bootability.

## Local check

`scripts/kernel-ci-readiness.sh --strict` checks static readiness only.
Boot testing, module loading, signing, and Secure Boot enrollment remain pending.

```sh
scripts/kernel-rust-check.sh            # syntax/fragment gate
scripts/kernel-config-audit.sh --fragment
tests/kernel-pipeline.sh                # fake-fixture pipeline tests
KDIR=/path/to/built/kernel-tree scripts/kernel-rust-check.sh
                                        # also rustavailable + module build;
                                        # exits 3 if KDIR lacks CONFIG_RUST=y
```
