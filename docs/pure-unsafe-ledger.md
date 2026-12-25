# Oxidation Pure upstream unsafe ledger

Measured 2026-12-25 against the pins that ship in the Pure alpha
rootfs (main `45943be`). This closes the "upstream unsafe ledger
still owed" notes in [pure-tools.md](pure-tools.md),
[pure-shell-brush.md](pure-shell-brush.md) and
[pure-libc.md](pure-libc.md). It is an inventory, not an audit:
nobody has read these unsafe blocks line by line, and the beta gate
is still a real review of the exposed ones (SSH, sudo, container
runtime). What this ledger does is make the size and location of
upstream unsafe a recorded number per pin, so a pin bump that grows
it is a reviewed change.

## The rule it does not change

Zero `unsafe` in Oxidation's own Rust stays the rule, enforced by
the workspace lint `unsafe_code = "deny"`, not by counting.
Measured the same way as below: `crates/` (18 crates, 92,733 lines)
has **0 unsafe blocks** (one `unsafe trait` hit is a doc comment).
The single exception in the tree is the UEFI bootloader:
`boot/oxidation-boot` has exactly **1** unsafe block
(`LoadedImage::set_load_options`, `#[allow(unsafe_code)]` at the
call site, rationale in the crate docs and
[pure-boot-update.md](pure-boot-update.md)). Everything below is
upstream dependency code, which was never claimed to be zero.

## How counted

`scripts/pure-unsafe-ledger.py` (lexical, not cargo-geiger). For
each component: resolve the normal-dependency tree for
`x86_64-unknown-linux-musl` with `cargo tree --locked --edges
normal` using the same feature set as the packaging script that
builds it, then count in every package's published source:

- **unsafe blocks**: occurrences of `unsafe {`
- **unsafe decls**: `unsafe fn|impl|trait|extern`
- **C lines**: lines of `*.c/*.h/*.S/*.s/*.asm/*.cc/*.cpp/*.hpp`
  in the package — the named-C-exception meter
- tests/, benches/, examples/, fuzz/, target/ are excluded;
  `#[cfg(test)]` modules inside src/ are not, comments and string
  literals can inflate counts, and macro-generated unsafe is
  invisible. Treat counts as ±small, comparisons across pins as
  the signal.

Two readings matter and they are very different numbers:

- **Own** = the component's own crates (what its authors wrote).
- **Tree** = own + every normal dependency in its lockfile. Tree
  totals are dominated by generated syscall bindings
  (`linux-raw-sys` alone is 4,541 blocks / 2,389 decls of generated
  constants and wrappers, almost none of which compile into any
  given binary) and by `rustix`/`nix`/`libc` boundary wrappers.
  A tree total is an upper bound on source present at build time,
  not unsafe code in the shipped binary. Feature/cfg gating means
  the compiled subset is much smaller; this ledger does not claim
  to measure the compiled subset.

C-line counts have the same caveat: a `-sys` crate ships the full
upstream C source for every platform; only a slice compiles.

## Ledger (Pure alpha pins, 2026-12-25)

| Component (pin, source) | Own blocks/decls | Own Rust lines | Tree pkgs | Tree blocks | Tree C lines | Named exceptions / notes |
|---|---|---|---|---|---|---|
| findutils 0.11.0 (crates.io; find, xargs) | 4 / 0 | 14,665 | 70 | 8,379 | 103,283 | **oniguruma C** via onig_sys 69.9.3 (103,206 C lines in crate), unconditional upstream |
| uu_grep 0.2.0 (crates.io; grep) | 11 / 2 | 3,177 | 50 | 7,087 | 103,257 | **oniguruma C**, same as above |
| sed 0.3.0 (crates.io, uutils) | 19 / 1 | 12,137 | 92 | 7,692 | 26 | no C exception; tree is bindings/wrappers |
| awk 0.1.2 (crates.io, hakuxyz) | 2 / 2 | 5,390 | 9 | 326 | 0 | smallest tree in the set; regex/memchr SIMD unsafe is the bulk |
| uutils tar git `c7d45d2` (tarapp) | 0 / 0 | 1,760 | 60 | 7,900 | 82,325 | **zstd C** via zstd-sys 2.2.1+zstd.1.6.0 (82,299 C lines); gzip is zlib-rs (354 blocks, Rust) |
| brush 0.5.0 git `c10a4238` (/bin/sh) | 14 / 1 | 61,765 | 223 | 11,862 | 180 | all 14 blocks in brush-core; parser/builtins/interactive/shell are 0. Largest tree by package count (tokio, clap, completions) |
| coreutils 0.13.0 `feat_os_unix_musl` | 220 / 25 | 151,237 | 333 | 12,679 | 34,199 | uucore alone 127 blocks; **blake3 ships 33,757 lines of C/asm SIMD** in-crate (compiled subset is arch-gated) — previously unnamed, now flagged here |
| youki 0.9.0 `v2,seccomp` | 141 / 3 | 57,881 | 105 | 8,374 | 2,824 | libcontainer 69, libseccomp 48, youki 16, libcgroups 8; **libseccomp C** is external (Alpine static lib, named in packaging/youki); pathrs carries 2,652 C lines in-crate |
| russh 0.67.1, shipped features `ring,kex-mlkem,cipher-aes-gcm` | 0 / 0 | 33,159 | 83 | 3,219 | 187,542 | russh itself is zero-unsafe; **ring** is the C/asm exception (187,516 lines in crate, 182 blocks Rust side). Default-feature russh would pull aws-lc-sys (1.6M C lines) — the shipped minimal profile exists precisely to avoid that; do not widen features without updating this ledger |

Donor-only (in the 1.1 appliance, **not** in the Pure image;
counted because they are the named candidates when Pure grows
sudo/NTP):

| Component (pin, source) | Own blocks/decls | Own Rust lines | Tree pkgs | Tree blocks | Tree C lines | Notes |
|---|---|---|---|---|---|---|
| sudo-rs 0.2.16 `pam-login` (crates.io) | 213 / 42 | 23,348 | 3 | 374 | 1 | highest own-unsafe density in the set — it is a setuid binary doing PAM/session plumbing; plus **Linux-PAM C** at runtime (dlopen'ed modules), the blocker recorded in pure-libc.md |
| ntpd-rs 1.9.0 (`ntpd`+`ntp-proto`, git tag v1.9.0) | 0 / 0 | 32,909 | 152 | 13,795 | 1,559,985 | own code zero-unsafe with `forbid` in 5 places; tree is dominated by aws-lc-sys (NTS crypto) — feature choice will decide whether Pure carries that |

Boundary crates Oxidation's own code sits on (from the trees
above, for scale): rustix 1.1.x ~1,049–1,068 blocks, nix 0.31.x
907, tokio 1.54/1.55 ~734, memchr 113, libc ~161 blocks / ~634
decls. These are the syscall/runtime boundary; they are shared by
nearly every component, so tree totals double-count them across
rows. Do not sum the Tree column.

## Exceptions flagged by this pass

1. **oniguruma** (find, grep) and **zstd** (tar): already named in
   pure-tools.md; now sized.
2. **blake3 C/asm in coreutils**: not previously named anywhere.
   It is arch-gated SIMD for b2sum/cksum hashing; whether the musl
   build compiles the C path or the Rust portable path needs a
   build-log check before beta. Flagged, not yet decided.
3. **ring C/asm** (SSH): known, sized here; the alternative
   (aws-lc) is ~8.5× the C lines and is excluded by feature pin.
4. **libseccomp C** (youki): named in packaging; pathrs in-crate
   C is new information.
5. **musl** (~100k lines C/asm) under every static binary, and
   the **EL10 donor kernel** (C) under everything: unchanged,
   recorded in pure-libc.md / pure-kernel-donor.md.
6. **shim** (Secure Boot) and **mke2fs** (installer/build-host):
   named C exceptions, unchanged.

## Keeping it current

Re-run on every pin bump of a component above and update its row
in the same change. A row that grows own-blocks or adds a C
exception needs a sentence in the commit saying why.

The growth gate landed 2026-12-25, split by what CI can honestly
check:

- **CI, every run** (`scripts/pure-unsafe-ledger.py --check` in
  the Rust job, fixture-tested by
  `tests/pure-unsafe-ledger-check.sh`): recounts Oxidation's own
  trees (`crates/`, `boot/`) against the checked-in baseline
  `scripts/pure-unsafe-ledger-baseline.json` and fails on any
  growth in unsafe blocks, decls, `allow(unsafe_code)` or C
  lines. Hard caps in the script cannot be raised by editing the
  baseline: `crates/` stays at 0 blocks / 0 allows (the one
  recorded decl is a doc comment in oxidation-wpa), `boot/`
  stays at its single documented exception. The baseline file
  itself is validated, so gutting it fails instead of passing.
- **Manual, on a pin bump** (`--check-upstream NAME=DIR`):
  recounts a component's resolved dependency tree from a local
  directory and fails if tree unsafe blocks or C lines grew past
  the baseline row for its recorded pin. CI does not run this:
  the pinned upstream sources are not in this repo, and fetching
  nine dependency trees per run to recount mostly-generated
  bindings is not a sane cost. What CI therefore does **not**
  check: that upstream rows still match their pins between
  bumps, or that a pin bump updated its row -- that stays a
  review duty on the bump change, now with a command that makes
  the recount one step instead of a manual tally.
