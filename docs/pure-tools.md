# Oxidation Pure alpha tools: find, grep, sed, awk, tar

Decision (Chris, 2026-12-25): **all five tool families ship in
alpha** — findutils, grep, sed, awk and tar are Rust implementations
in the rootfs by default, not scope-only and not GNU. This closes
the "findutils/grep/sed/awk/tar still gaps" line that coreutils
shipping left open on 2026-12-24. Alpha means the gaps below are
named in the same doc that ships them; it does not mean GNU parity
is claimed.

## Pins, sizes, budgets

Built by `packaging/tools/build-tools.sh` (exact pins, `--locked`,
static-pie musl, stripped on install by both rootfs builders).
Measured 2026-12-25 on the laptop (find/grep/tar in a `rust:alpine`
builder for the musl C compiler; sed/awk on the host musl target;
builds capped at 4 cargo jobs, nice 15):

| Binary | Implementation | Pin | Stripped size | Budget |
|---|---|---|---|---|
| `find` | uutils findutils | 0.11.0 (crates.io) | 3,543,800 B | 4,500,000 B |
| `xargs` | uutils findutils | 0.11.0 (crates.io) | 815,864 B | 1,000,000 B |
| `grep` | uutils grep (`uu_grep`) | 0.2.0 (crates.io) | 2,060,896 B | 2,750,000 B |
| `sed` | uutils sed | 0.3.0 (crates.io) | 2,905,176 B | 3,500,000 B |
| `awk` | hakuxyz/awk | 0.1.2 (crates.io) | 2,569,096 B | 3,250,000 B |
| `tar` | uutils tar (`tarapp`) | git `c7d45d2cbb35cacf0efd16e9a746579463bc37ab` | 2,085,848 B | 2,500,000 B |
| **total** | | | **13,980,680 B** | **16,000,000 B** |

Budgets are enforced by both rootfs builders
(`scripts/pure-build-rootfs.sh --tools-dir`, required, and
`scripts/pure-build-vm.sh` via `OX_PURE_TOOLS_DIR` or the pinned
build; `OX_PURE_ALLOW_NO_TOOLS=1` is the labelled proof-only
fallback, not a shipped image). A breach fails the build: size
growth is a reviewed decision, same rule as brush/coreutils/youki.
Per-tool budget env overrides follow the existing pattern
(`OX_PURE_FIND_BUDGET_BYTES`, …, `OX_PURE_TOOLS_TOTAL_BUDGET_BYTES`).

Why these implementations:

- **find/xargs, grep, sed** are the uutils projects: GNU-compat
  goals, upstream test suites, crates.io releases to pin. Upstream
  status at pin time: findutils and grep beta, sed alpha.
- **awk is not uutils awk.** uutils awk has no release (0.1.0,
  git-only); at the evaluated rev
  `3cda9290296987a7292d847390c0ce0dae783020` (2026-12-24) it
  panicked (`not yet implemented`) on `printf`, `split`, `gsub`
  and `getline` — script-critical surface. hakuxyz/awk 0.1.2
  (POSIX awk, crates.io, Nov 2026) passed every awk case in the
  differential below, including those four. It is young and small
  (that is stated, not hidden); the exit is uutils awk once it
  stops panicking on the conformance gate, re-evaluated per pin
  bump. frawk was not chosen: last release 2023, LLVM/jemalloc
  feature baggage.
- **tar is uutils tar at an exact git rev** because no crates.io
  release exists (`uu_tar` does not exist on crates.io; the repo
  version is 0.0.1 and its lockfile pins the uucore git dep). The
  build script clones, checks out the rev, verifies HEAD equals
  the pin, and builds `--locked`. A pin bump moves the rev and
  re-runs conformance; there is no floating main.

## Named C exceptions in this set

Pure is a fully Rust userspace *with named exceptions*. This set
adds two, statically linked, no dynamic library in the rootfs:

- **oniguruma** (C regex engine) inside `find` and `grep`. It is an
  unconditional upstream dependency at the pinned versions — there
  is no feature flag to turn it off (checked in both Cargo.tomls).
  It is why these builds need a musl C compiler
  (`x86_64-linux-musl-gcc`, or a `rust:alpine` builder); the build
  script fails closed without one rather than falling back to
  glibc. Exit: upstream pure-Rust regex for BRE/ERE, or a fork
  decision — either is a reviewed change, not drift.
- **zstd** (C, via zstd-sys) inside `tar` for `--zstd`. gzip goes
  through flate2/zlib-rs (Rust). Exit: a pure-Rust zstd when one is
  credible, or dropping `--zstd` from alpha scope by decision.

`tests/pure-c-exceptions.sh` gates that this doc keeps naming both.

## Conformance evidence

Two layers, both recorded, neither overstated:

1. **GNU differential (2026-12-25, laptop, host GNU vs candidates):**
   55 cases across the five families; 51 byte-identical stdout+exit
   code with the shipped awk. The 4 differences: `find`/`grep`
   error-message wording on missing file / binary match (exit codes
   identical), `sed` `\U` case conversion broken (below), and
   `tar -C` unsupported (below). With uutils awk instead, 4 more
   cases panicked — that is the awk pin decision above.
2. **Shipped gate:** `scripts/pure-tools-conformance.sh` (34 core
   cases: find/xargs predicates and `-exec`/`-printf`, grep
   BRE/-E/-F/-r/-c/-n/-v/-A/-w, sed s///groups/-i, awk
   fields/printf/split/gsub/functions/assoc, tar
   create/list/extract/gzip/zstd) ships in the rootfs
   (`/etc/oxidation/` in the VM image, `/usr/share/oxidation/` in
   the tarball), runs in CI after the pinned build, in the chroot
   rootfs proof, and in the booted VM boot proof. Known gaps run
   as NOTE cases in the same script: reported every run, not
   gated, and a NOTE turning into a pass says to close the gap
   here.

## Known alpha gaps (named, not hidden)

- **tar is a subset.** Supported: `-c/-t/-x`, `-f`, `-v`, `-z`
  gzip, `--zstd`, `-P`, `-T`, `--no-recursion`. Missing and
  measured: `-C` (change directory — the biggest one; extract into
  a directory by `cd` first), `-J` xz, `-j` bzip2,
  `--strip-components`, `--exclude`, `-O`, append/update modes,
  old-style key syntax beyond the basics. Archives it writes are
  readable by GNU tar and vice versa (differential-proven both
  ways for plain/gzip/zstd).
- **sed `\U`/`\L` case conversion is broken** at 0.3.0
  (`s/hello/\U&/` prints `Uhello`). Common s///, addressing,
  hold space, `-z`, `-i`, `-E` groups all matched GNU.
- **No `egrep`/`fgrep` symlinks.** The pinned grep does not honour
  argv0 for them (measured: `fgrep 'f.o'` matched `foo` as a
  regex), so a symlink would silently run the wrong matcher.
  Scripts use `grep -E` / `grep -F`. Same for `gawk`: the binary
  is `awk`, and no gawk-extension claim is made (POSIX surface is
  the contract; `ENVIRON`, `match`/`RSTART`, `sprintf`, `getline`
  happened to match GNU in the differential).
- **No `locate`/`updatedb`.** findutils ships `find` + `xargs`
  only. locate/updatedb measured 1,393,176 B + 4,080,376 B
  stripped — 5.5 MB for a filename index an alpha server image
  does not need, plus a database-refresh service nobody has
  designed. Revisit as an optional package, not base image.
- **Error messages differ from GNU** in wording (find missing
  path, grep binary match). Exit codes matched in every
  differential case; scripts must key on exit codes, not message
  text — true with GNU too, stated here because it will bite
  someone diffing output.
- **Upstream unsafe is inventoried, not audited.**
  [pure-unsafe-ledger.md](pure-unsafe-ledger.md) records own/tree
  unsafe counts and C lines per pin for this set (oniguruma and
  zstd sized). Oxidation code stays zero-unsafe regardless; a
  line-by-line review of the exposed dependency unsafe is a beta
  gate, not an alpha claim.
