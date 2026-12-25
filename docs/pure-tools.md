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
static-pie musl, fat LTO + one codegen unit by default, stripped on
install by both rootfs builders). Measured 2026-12-25 in a
`rust:alpine` builder on BITSoc (audit rebuild of the pinned set;
total matches the laptop LTO measurement in
[benchmarks.md](benchmarks.md)):

| Binary | Implementation | Pin | Stripped size | Budget |
|---|---|---|---|---|
| `find` | uutils findutils | 0.11.0 (crates.io) | 3,543,800 B | 4,500,000 B |
| `xargs` | uutils findutils | 0.11.0 (crates.io) | 815,864 B | 1,000,000 B |
| `grep` | uutils grep (`uu_grep`) | 0.2.0 (crates.io) | 1,851,992 B | 2,750,000 B |
| `sed` | uutils sed | 0.3.0 (crates.io) | 2,827,352 B | 3,500,000 B |
| `awk` | hakuxyz/awk | 0.1.2 (crates.io) | 2,483,080 B | 3,250,000 B |
| `tar` | uutils tar (`tarapp`) | git `c7d45d2cbb35cacf0efd16e9a746579463bc37ab` | 2,085,848 B | 2,500,000 B |
| **total** | | | **13,607,936 B** | **16,000,000 B** |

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

Three layers, all recorded, none overstated:

1. **GNU differential (2026-12-25, laptop, host GNU vs candidates):**
   55 cases across the five families; 51 byte-identical stdout+exit
   code with the shipped awk. The 4 differences: `find`/`grep`
   error-message wording on missing file / binary match (exit codes
   identical), `sed` `\U` case conversion broken (below), and
   `tar -C` unsupported (below). With uutils awk instead, 4 more
   cases panicked — that is the awk pin decision above.
2. **Wider GNU differential (2026-12-25 06:55 run, laptop, host
   GNU findutils 4.11/grep 3.12/sed 4.10/gawk 5.4.1/tar 1.35 vs the
   pinned musl binaries built by `packaging/tools/build-tools.sh`):**
   177 cases on a fixture tree (symlinks incl. dangling, binary,
   empty, spaces in names, old mtime), stdout+exit code compared
   exactly, stderr compared separately. 158/177 identical:
   find 28/29, xargs 13/13, grep 35/36, sed 33/36, awk 34/36,
   tar 15/27. The 19 differences: 12 unsupported tar flags (named
   below, all fail loudly with exit 64, none silently ignored),
   sed `\U`/`\L` and missing-file handling (below), grep `-R`
   dangling-symlink handling (below), `find -ls` differing only in
   the inode column (separate fixture copies; format identical),
   awk accepting an unparenthesized ternary GNU rejects (the
   parenthesized form matches), and awk `rand()` after `srand(42)`
   producing a different sequence (implementation-defined; do not
   depend on seeded values matching gawk). Cross-reads proven both
   ways for plain/gzip/zstd, plus long (>100 char) paths and
   hardlink/symlink members written by the Rust tar and listed by
   GNU tar. Stderr wording was identical in 150/177 cases; the
   rest are the wording differences below.
3. **Shipped gate:** `scripts/pure-tools-conformance.sh` (36 core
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

- **tar is a subset, and member selection on list/extract is
  silently ignored** (audit-measured 2026-12-25, the worst gap in
  this set): `tar -tf in.tar tree/a.txt` lists every member, and
  `tar -xf in.tar tree/a.txt` — or even a member name that does
  not exist — extracts the whole archive, exit 0. A script that
  extracts one named file gets all of them. Extract into a scratch
  directory and pick the file, or list first and check. Supported:
  `-c/-t/-x`, `-f`, `-v`, `-z` gzip, `--zstd`, `-P`, `-T`,
  `--no-recursion`, old-style `tar cf/tf/xf`, `-` for stdin/stdout.
  Missing flags, all measured exiting 64 with a usage error (loud,
  never a silently wrong archive): `-C` (change directory;
  extract into a directory by `cd` first), `-J` xz, `-j` bzip2,
  `-a` auto-compress, `--strip-components`, `--exclude`, `-O`,
  append/update modes (`-r`/`-u`), `--transform`,
  `--owner`/`--group`/`--numeric-owner`, `--mode`, `--mtime`,
  `--sort`, `-h` dereference, `--format`, `-S` sparse, `--acls`,
  `--xattrs`, `--wildcards`, `--totals`, `-k`/`--skip-old-files`,
  `-m`, `--no-same-owner`, `--no-same-permissions`, `-d`/`--diff`,
  `--delete`, `--occurrence`. Archives it writes are readable by
  GNU tar and vice versa (differential-proven both ways for
  plain/gzip/zstd).
- **sed case conversion is broken** at 0.3.0: `\U`/`\L`/`\u`/`\l`
  and the `\E` terminator all misbehave (`s/hello/\U&/` prints
  `Uhello`; `s/HELLO/\L&/` prints `\LHELLO`;
  `s/\(hello\)/\u\1/` prints `uhello`; `s/hello/\U&\E/` prints
  `Uhello\E`). Common s///, addressing (incl. `a`/`i`/`c`
  one-line forms, `r`, `e`), hold space, `-z`, `-i` (incl.
  suffix backup and `--follow-symlinks`), `-E` groups all matched
  GNU in the wider differential and the 2026-12-25 audit probe.
- **sed stops at a missing input file.** `sed s/hello/HI/ a.txt
  no-such.txt b.txt` prints the first file, then errors and never
  processes `b.txt`, exit 1. GNU processes both files and exits 2.
  Scripts feeding sed a file list that may contain a missing path
  will silently lose the tail of the list — filter first.
- **grep `-R` silently skips dangling symlinks.** GNU reports
  `tree/broken.txt: No such file or directory` and exits 2; the
  pinned grep prints nothing for it and the exit code reflects
  matches only (0 with a match elsewhere, 1 without). `-r` matches
  GNU (no follow, no error). A script using `-R` exit 2 to detect
  a broken tree will not see it.
- **No `egrep`/`fgrep` symlinks.** The pinned grep does not honour
  argv0 for them (measured: `fgrep 'f.o'` matched `foo` as a
  regex), so a symlink would silently run the wrong matcher.
  Scripts use `grep -E` / `grep -F`. Same for `gawk`: the binary
  is `awk`, and no gawk-extension claim is made (POSIX surface is
  the contract; `ENVIRON`, `match`/`RSTART`, `sprintf`, `getline`,
  `gensub`, `asort`, `systime`/`strftime`/`mktime`, `IGNORECASE`,
  `nextfile`, `length(array)` happened to match GNU in the
  differential and audit probe). Two gawk extensions fail
  *silently*, audit-measured 2026-12-25: `BEGINFILE`/`ENDFILE`
  blocks never run (exit 0, no diagnostic), and three-argument
  `match(s, re, array)` returns the match position but leaves the
  capture array empty. Four-argument `split` and `--csv` at least
  error loudly. Do not port gawk scripts on the assumption that
  an unsupported extension will announce itself.
- **No `locate`/`updatedb`.** findutils ships `find` + `xargs`
  only. locate/updatedb measured 1,393,176 B + 4,080,376 B
  stripped — 5.5 MB for a filename index an alpha server image
  does not need, plus a database-refresh service nobody has
  designed. Revisit as an optional package, not base image.
- **Error messages differ from GNU** in wording (find missing
  path, grep binary match, bad regex/script diagnostics). Exit
  codes matched in the first differential and in 158/177 wider
  cases, with the measured exceptions named above (sed missing
  file 1 vs 2, grep `-R` dangling symlink, tar unsupported flag
  64). Scripts must key on exit codes, not message text — true
  with GNU too, stated here because it will bite someone diffing
  output.
- **Upstream unsafe is inventoried, not audited.**
  [pure-unsafe-ledger.md](pure-unsafe-ledger.md) records own/tree
  unsafe counts and C lines per pin for this set (oniguruma and
  zstd sized). Oxidation code stays zero-unsafe regardless; a
  line-by-line review of the exposed dependency unsafe is a beta
  gate, not an alpha claim.
