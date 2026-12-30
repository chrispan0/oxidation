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
| `find` | uutils findutils | 0.11.0 (crates.io, + local patch below) | 3,543,800 B | 4,500,000 B |
| `xargs` | uutils findutils | 0.11.0 (crates.io, + local patch below) | 815,864 B | 1,000,000 B |
| `grep` | uutils grep (`uu_grep`) | 0.2.0 (crates.io, + local patches below) | 1,851,992 B | 2,750,000 B |
| `sed` | uutils sed | 0.3.0 (crates.io, + local patch below) | 2,827,352 B | 3,500,000 B |
| `awk` | hakuxyz/awk | 0.1.2 (crates.io, + local patch below) | 2,483,080 B | 3,250,000 B |
| `tar` | uutils tar (`tarapp`) | git `c7d45d2cbb35cacf0efd16e9a746579463bc37ab` (+ local patch below) | 2,085,848 B | 2,500,000 B |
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

Six layers, all recorded, none overstated:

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
   dangling-symlink handling (since fixed by local patch, below),
   `find -ls` differing only in
   the inode column (separate fixture copies; format identical),
   awk accepting an unparenthesized ternary GNU rejects (the
   parenthesized form matches), and awk `rand()` after `srand(42)`
   producing a different sequence (implementation-defined; do not
   depend on seeded values matching gawk). Cross-reads proven both
   ways for plain/gzip/zstd, plus long (>100 char) paths and
   hardlink/symlink members written by the Rust tar and listed by
   GNU tar. Stderr wording was identical in 150/177 cases; the
   rest are the wording differences below.
3. **grep/find differential (2026-12-26, BITSoc, host GNU grep
   3.11/findutils 4.10 vs the pinned binaries):** 326 cases over a
   fixture tree (symlinks incl. dangling and loop, binary, empty,
   unreadable file/dir, old mtime/atime, CRLF, no trailing newline),
   stdout (sorted where traversal order is unspecified) and exit
   code compared exactly (312/326 identical with the patched grep
   below; the `-anewer`/`-cnewer` pair differed only by atime
   mutation between the two runs and matched on isolated retest).
   grep: `-r/-R/-i/-n/-v/-l/-L/-c/-E/-F/-G/
   -P/-w/-x/-o/-q/-s/-h/-H/-b/-a/-I/-z/-U/-m/-e/-f`, `-A/-B/-C`,
   `--include/--exclude/--exclude-dir`, long forms, stdin, binary,
   missing file, bad regex, unknown flag, 0/1/2 exit codes. find:
   `-name/-iname/-path/-ipath/-wholename/-lname/-type/-empty/-size/
   -mtime/-mmin/-atime/-amin/-ctime/-cmin/-newer/-newerXY/-perm/
   -links/-samefile/-regex/-iregex/-regextype/-uid/-gid/-user/
   -group/-nouser/-nogroup/-readable/-writable/-executable/
   -maxdepth/-mindepth/-depth/-prune/-mount/-xdev/-daystart/-L/-H/
   -P/-follow/-xtype`, `-exec/-execdir/-ok/-okdir` (`;` and `+`),
   `-print/-print0/-printf/-ls/-fls/-fprint/-fprint0/-fprintf/
   -quit/-true/-false`, operators (`-o/-a/-and/-or/-not/!`/parens/
   comma), missing path, unknown predicate. 310/326 identical
   before the fix below. The differences: grep recursive traversal
   errors silently swallowed (fixed, below — that was also the
   `-R` dangling-symlink difference in layer 2), `find -ls`/`-fls`
   leading-space difference in the inode column, `--help`/
   `--version` text (expected; not GNU), and the loud unsupported
   find predicates below. No silently-wrong grep/find result
   remains in this corpus; that is a measured statement about
   these 326 cases, not a GNU-parity claim.
4. **grep/find expanded differential (2026-12-26, BITSoc, host GNU
   grep 3.11/findutils 4.10 vs the pinned binaries):** 208 further
   cases aimed at surface layer 3 did not cover — grep
   `--label`/`-Z`/`-T`/`--binary-files`/`--color`/`-d`/`-D`/
   `--exclude-from`/`--group-separator`, `-m`/`-A` argument errors,
   BRE/ERE GNU escapes (`\s \S \w \W \b \B \< \> \d \A \z \G`),
   interval forms, `-o` with context, directory/unreadable/`-q`/`-l`
   exit-code ordering, stdin reuse; find `-noleaf`/`-O`/
   `-files0-from`, `-printf` `%A@ %T@ %C@ %a %c %t %D %H %S %Y %Z`
   and field widths, `-newermt`/`-newerXY`/`-anewer`/`-cnewer` with
   controlled atime/mtime, `-size` block/word units, symbolic
   `-perm`, `-type p`, `-inum`, `-fstype`, multiple/duplicate/
   symlinked starting points, `-regextype` variants, `-ok` yes/no,
   `-delete` on separate fixture copies, SIGPIPE. 191/208
   identical stdout+exit code after the two local patches below
   (188/208 before them). The silently-wrong results found and
   fixed: grep BRE `\s`/`\S` matched nothing, ERE `\d` was a digit
   class and `\A`/`\z`/`\G` buffer anchors where GNU treats them
   as literal letters, `a{2,1}`/`a\{2,1\}` compiled and matched
   instead of exiting 2, `{,}`/`\{,\}` did not mean `{0,}`, and
   find `-newerXY`/`-anewer`/`-cnewer` compared the wrong pair of
   timestamps (below). Remaining differences are the loud/cosmetic
   set: find `-used`/`-context`/`-D` and `-regextype posix-awk`/
   `gnu-awk` exit 1 unknown/invalid (NOTE-gated), `find -ls`/`-fls`
   leading space, `-printf %S` prints `64.0` for GNU `64` and `%Z`
   warns and prints literally, grep `-T` column alignment, `-o`
   with `-A` omits the `--` group separator, grep argument errors
   exit 1 where GNU exits 2 (`--binary-files=bogus`, missing `-e`/
   `-m` argument; `--color=bogus` prints GNU usage with exit 0),
   `grep -m -1` is rejected where GNU treats it as unlimited, and
   `grep -c` on a binary file counts matching lines where GNU
   counts differently (below), and `grep -R` with no file argument
   over a symlink loop, where GNU keeps descending past the
   harness timeout and the pinned grep reports the loop and
   exits 2. No other silently-wrong grep/find
   result remains in this corpus; that is a measured statement
   about these 208 cases, not a GNU-parity claim.
5. **sed/awk/tar differential (2026-12-26, BITSoc, host GNU sed
   4.9/gawk 5.3.1/tar 1.35 vs the pinned binaries):** 219 cases —
   sed s/// flags/groups/case operators/word escapes, addresses,
   ranges, hold space, branching, `a`/`i`/`c`/`r`/`e`/`w`, `-i`
   (incl. backup suffix), multiple/missing files, binary/CRLF/
   no-trailing-newline, `-z`, script errors; awk fields, `FS`/`OFS`/
   `RS`, printf, string/array functions, `getline`, `exit`, operand
   assignment, gawk extensions, binary/CRLF; tar create/list/extract
   round-trips (symlinks, hardlinks, permissions, spaces, empty
   dirs), gzip/bzip2/xz/zstd, member selection, `--exclude`/
   `--transform`/`--strip-components`, append/update/diff/delete,
   formats, corrupt/truncated/empty archives, `..` members —
   stdout (tar listings sorted; traversal order is unspecified),
   exit code, stderr class, and the resulting file tree (archive
   contents compared through GNU tar's listing) compared exactly.
   165/219 identical after the three local patches below (154/219
   before). The silently-wrong results found and fixed: sed
   `\U`/`\L`/`\u`/`\l`/`\E` case conversion, sed regex `\b`/`\<`
   decoded as backspace/literal and never matching, awk skipping
   `END` after `exit`, awk ignoring `RS` and stripping CR from CRLF
   records/fields, tar member selection on list/extract silently
   ignored, and a zero-byte file listing as an empty tar archive.
   Remaining differences are loud or cosmetic: tar unsupported
   flags exit 64 (named below; `-C` among them, so member-extract
   cases that also used `-C` still differ loudly while member
   selection itself now matches), tar verbose listings show
   numeric owner/group where GNU shows names when the archive
   carries none, tar create stores hardlinks as regular files
   (contents identical, link identity lost), truncated archives
   exit 2 where GNU exits 0, `--help`/`--version` text; sed `{ }`
   command groups and `s///2g` exit 1, `v` aborts, missing-file
   handling below, `N` at a no-trailing-newline EOF adds the
   newline; awk gawk-extension gaps below, `switch`/`fflush`/
   four-argument `split` error loudly, division by zero exits 2
   vs GNU 1, invalid-UTF-8 input exits 2 after partial output,
   octal constants are decimal (POSIX; gawk reads `010` as 8),
   `rand()` sequence differs. No other silently-wrong sed/awk/tar
   result remains in this corpus; that is a measured statement
   about these 219 cases, not a GNU-parity claim.
6. **xargs differential (2026-12-26, BITSoc, host GNU findutils
   4.10 vs the pinned binary):** 152 cases — default quoting/
   backslash, `-0`/`-d` (incl. empty items, escapes), `-I`/`-i`,
   `-L`/`-l`, `-n`, `-s`/`-x`, `-E`/`-e`, `-r`, `-a`, `-P`, `-t`,
   `-o`, `--process-slot-var`, `--show-limits`, exit codes
   0/1/123/124/125/126/127, non-UTF-8 and NUL input — stdout and
   exit code compared exactly, stderr empty/non-empty class.
   143/152 identical after the local patch below (118/152
   before). The silently-wrong results found and fixed
   (`packaging/tools/patches/findutils-0.11.0-xargs-gnu.patch`):
   empty `-0`/`-d` items dropped, non-UTF-8 items mangled to
   U+FFFD (also in `-I` substitution and the default echo), bare
   `-l`/`-e`/`--eof` consuming the command word as their
   argument (and bare `-e` defaulting the EOF string to `{}`),
   `-iXX` rejected, `-d '\0'` and `-d '\'` rejected, an `-L`
   line over the `-s` limit split across invocations at exit 0
   instead of GNU's exit-1 error, a NUL byte in non-`-0` input
   failing the exec (126) instead of GNU's warn-and-truncate,
   and `-I ''` substituting between every character instead of
   erroring. Remaining differences are loud or cosmetic:
   `--show-limits` and `--process-slot-var` exit 1 unknown
   (NOTE-gated), `-P` runs serially (help says NOT IMPLEMENTED;
   corpus output matches but there is no parallelism or slot
   variable), `-o`/`-p` exit 1 where GNU exits 125 without a
   tty, huge `-n`/`-s` values exit 1 where GNU clamps,
   `--help`/`--version` text, and a NUL warning GNU suppresses
   when `-0` preceded `-d`. No other silently-wrong xargs
   result remains in this corpus; that is a measured statement
   about these 152 cases, not a GNU-parity claim.
7. **Shipped gate:** `scripts/pure-tools-conformance.sh` (core
   cases: find/xargs predicates, `-exec`/`-printf` and error exit
   codes, grep BRE/-E/-F/-r/-R/-c/-n/-v/-l/-L/-A/-B/-C/-w/
   `--include`, stdin, binary notice, 0/1/2 exit codes and
   recursive-traversal errors, BRE `\s`, interval errors,
   find `-anewer`/`-cnewer`/`-newerXY`, sed s///groups/-i, awk
   fields/printf/split/gsub/functions/assoc, tar
   create/list/extract/gzip/zstd) ships in the rootfs
   (`/etc/oxidation/` in the VM image, `/usr/share/oxidation/` in
   the tarball), runs in CI after the pinned build, in the chroot
   rootfs proof, and in the booted VM boot proof. Known gaps run
   as NOTE cases in the same script: reported every run, not
   gated, and a NOTE turning into a pass says to close the gap
   here. Case accounting is gated too: the summary line reports
   ok/fail/skip/note against the expected totals (131 gated,
   10 note) and any drift FAILs the gate, so a case that
   disappears or is skipped without a recorded reason cannot
   pass silently. The one environment-dependent case (grep -r
   into an unreadable directory, which root reads straight
   through) is a recorded skip as root, accounting for all 131
   gated cases either way. Eight of the gated cases cover
   `sort` and four cover `cp`/`mv` backup and cross-device
   preservation (coreutils applets, linked into the tools dir
   in CI and `/bin/sort`, `/bin/cp`, `/bin/mv` in the VM; a
   tools dir without them records skips). `tests/pure-tools-conformance-check.sh` covers the
   accounting (deleted/duplicated case, skip without reason).

## clear, ping, nslookup, host, ss, free, dmesg, lsblk, lscpu: oxidation-net-tools (in-tree)

The five families above are upstream Rust tools. `clear`,
`ping` and `nslookup` are not: clear is ncurses, ping is
iputils and nslookup is BIND, none of which Pure carries, and
the 2026-12-29 VM test of the signed alpha found a login shell
with no way to clear the screen, test reachability or query
DNS. They are implemented in-tree as one multicall binary,
`crates/oxidation-net-tools` (argv0 symlinks `clear`, `ping`,
`nslookup`, the oxctl getenforce pattern), zero `unsafe` under
the workspace deny. Both rootfs builders fail closed without
it; budget 1,000,000 B installed/stripped
(`OX_PURE_NET_TOOLS_BUDGET_BYTES`), measured 934,680 B
2026-12-29 with all nine tools (rust:alpine, workspace
release profile).

- **clear** writes the ANSI sequences directly — the guest
  ships no terminfo database. Bytes measured against
  util-linux clear (Ubuntu 24.04): xterm family
  `ESC[H ESC[2J ESC[3J`, linux console `ESC[H ESC[J ESC[3J`,
  vt100 `ESC[H ESC[J`; `-x` drops the scrollback sequence.
  `TERM` unset, `dumb` and unknown types exit 1 the way
  util-linux does. Terminals outside the ANSI/VT family are
  refused by name rather than sprayed with escapes.
- **ping** uses the kernel's unprivileged ICMP datagram
  (ping) socket, never a raw socket: no setuid binary, no
  file capabilities. The kernel allows that socket only to
  groups in `net.ipv4.ping_group_range` (default `1 0`,
  nobody), so PID 1 writes the admin group there at boot
  (`crates/oxidation-init/src/pure.rs`); the SELinux policy
  already grants `admin_t` the `icmp_socket` class. Surface:
  `-c`, `-i`, `-W`, `-s`, `-4`, `-6`, `-q`, iputils output
  shape including `ttl=` from ancillary data and the Ctrl-C
  summary. Names resolve via `/etc/hosts` then the in-tree
  DNS stub resolver. Named divergences: reply lines print
  the address, not a reverse name; ICMP error messages
  (destination unreachable) are not read from the error
  queue, so an unreachable host shows as packet loss.
- **nslookup** queries DNS directly through the same in-tree
  stub resolver DHCP handling uses (`oxidation_net::dns`):
  CNAME following, TCP fallback on truncation, search domains
  from `/etc/resolv.conf`; `/etc/hosts` is never consulted.
  Default A+AAAA, an IP literal queries PTR, `-type=` covers
  A/AAAA/CNAME/NS/MX/TXT/SOA/PTR/SRV, optional server argument
  as an IP literal (`ip#port` accepted). Named divergences:
  no interactive mode, and failures exit 1 where BIND often
  exits 0, so scripts see a failed lookup.
- **host, ss, free** joined the same multicall 2026-12-29
  after a first-hour audit of the shipped command surface
  (coreutils/brush/find/grep/sed/awk/tar plus the three above):
  `host` is BIND, `ss` is iproute2 and `free` is procps, none
  of which Pure carries, so "what is listening", "how much RAM
  is free" and one-line DNS had no in-guest answer. Same
  fail-closed symlink wiring in both builders, same
  1,000,000 B budget. `host` reuses the stub resolver (default
  A+AAAA+MX, IP literal is PTR, `-t TYPE`, server IP literal
  with optional `ip#port`; `-a`/`-v` refused by name).
  `ss` reads `/proc/net/{tcp,tcp6,udp,udp6,unix}` (no netlink,
  no privilege): `-t/-u/-x/-l/-a/-n/-p/-4/-6/-s`, always
  numeric (no service-name database in the guest), `-p`
  process names only where `/proc` visibility allows, filter
  expressions refused by name, and the LISTEN Send-Q backlog
  iproute2 shows is not in the proc tables so it prints 0.
  `free` reads `/proc/meminfo` with current procps arithmetic
  (used = total - available; buff/cache = buffers + cached +
  SReclaimable): default KiB, `-h/-b/-k/-m/-g/-t`; `-w`
  refused by name.
- **dmesg, lsblk, lscpu** joined the same multicall
  2026-12-29, closing the util-linux part of that audit:
  "what did the kernel say", "which disk is which" and "what
  CPU is this" had no in-guest answer either. Same fail-closed
  symlink wiring in both builders, same 1,000,000 B budget.
  `dmesg` streams `/dev/kmsg` records non-blocking (default
  boot timestamps, `-t` none, `-T` wall-clock in UTC — the
  guest ships no timezone database, a named divergence from
  util-linux local time — `-l`/`-f` level/facility filters,
  `-k`/`-u`, `-x` decode, `-r` raw, `-w` follow). There is
  no `/proc/kmsg` fallback, because reading it consumes
  records belonging to the system logger; clearing the
  buffer and console-level changes are refused by name.
  With the Pure CIS baseline `kernel.dmesg_restrict=1` the
  unprivileged admin cannot read the buffer (no setuid, no
  file capabilities anywhere in Pure), so `dmesg` refuses
  precisely, naming the restriction and the way out
  (root/sudo, or an operator decision to relax the sysctl);
  the SELinux policy already allows `admin_t` to read the
  `dev_t` character device `/dev/kmsg` carries, so SELinux
  is not the gate. `lsblk` builds the disk/partition/
  device-mapper tree from `/sys/block` holder topology with
  mountpoints from `/proc/self/mountinfo` (bind mounts of
  subdirectories not listed, `[SWAP]` from `/proc/swaps`):
  default `NAME MAJ:MIN RM SIZE RO TYPE MOUNTPOINTS`, `-o`
  column selection from that set, `-d/-l/-n/-b/-p/-i/-a`,
  device operands. `-f` is refused by name: filesystem
  type/UUID/label needs a blkid probe of every device and
  no reusable probe exists in-tree. `lscpu` reads
  `/proc/cpuinfo` plus sysfs topology/cpufreq/cache/NUMA/
  vulnerability data in util-linux field order, with `-J`
  JSON in the same shape; DMI/BIOS fields and the hypervisor
  vendor name are named gaps (root-only data and a CPUID
  leaf respectively), and the per-CPU `-e`/`-p` table is
  refused by name. Still missing after this batch, named:
  an editor (`vi`/`nano`; helix is the candidate in
  pure-libc.md, size decides), a pager (`less`/`more`),
  `watch`, `traceroute`, `dig`, `last`. `uptime`/`who`/
  `users` are coreutils applets and `ps`/`ip` are
  oxidation-init argv0 modes, so those are present already.

## Known alpha gaps (named, not hidden)

- **tar is a subset; member selection and GNU compatibility
  (local patches).** Upstream at the pinned rev silently ignored
  member operands on list/extract — `tar -tf in.tar tree/a.txt`
  listed every member and `tar -xf in.tar tree/nope.txt` extracted
  the whole archive, exit 0, measured 2026-12-25/26 — and listed a
  zero-byte file as an empty archive.
  `packaging/tools/patches/tar-member-selection.patch` (applied
  only at the exact pinned rev; any other `TAR_GIT_REV` fails the
  build closed until the patches are re-checked) selects named
  members and named-directory contents on `-t`/`-x`, reports each
  missing member and exits 2, and exits 2 for a zero-byte archive
  file. A second patch, `tar-gnu-compat.patch`, came from a wider
  differential against GNU tar 1.35 (2026-12-29, BITSoc, 156 cases
  covering create/list/extract, ustar/gnu/pax/oldgnu/v7 archives,
  gzip/zstd/bzip2/xz, member selection, ownership/mode/mtime,
  sparse, hard/symlinks, fifo/device members, corrupt/truncated/
  empty archives, stdin/stdout and exit codes; stdout, stderr,
  exit code and the resulting tree or archive listing compared):
  42/156 cases matched GNU before, 118/156 after, 0 regressions.
  The silently-wrong gaps it fixes: directory members stored
  without the trailing slash; a leading `./` stripped from member
  names (so `--strip-components` counted differently); the archive
  archiving itself when it sat inside the tree being archived; a
  symlink-to-directory operand with a trailing slash dereferenced
  instead of stored as a symlink; hardlinks (and a repeated
  operand) stored as full copies; member operands treated as
  literal names where GNU tar matches them as wildcards by
  default (and `./tree/a.txt` matching `tree/a.txt`, which GNU
  reports not found); extract ignoring the umask (files came out
  wider than GNU) and fifo members extracted as regular empty
  files; one unreadable file or directory aborting the whole
  create and leaving a truncated archive; a socket operand
  failing the create instead of being ignored; owner/group names
  missing from created headers; zstd archives not auto-detected
  on list/extract; and an empty stdin archive exiting 0. Fifo
  and device members are now refused loudly (exit 2, member
  skipped) rather than extracted as regular files: creating them
  needs `mknod(2)`, which has no safe wrapper available to this
  build. Supported: `-c/-t/-x`, `-f` (default `$TAPE`, else
  stdin/stdout), `-v`/`-vv`, `-z` gzip, `--zstd`, `-a`
  auto-compress by suffix, `-P`, `-T` (including `-C` lines),
  `-C` on create (interleaved), extract and list,
  `--exclude`/`-X`, `--strip-components`, `-O`, `-h`, `-p`/`-o`,
  `-k`, `-m`, `--wildcards`/`--no-wildcards`, `--numeric-owner`,
  `--same-owner`/`--no-same-owner` (ownership is also preserved
  when extracting as root), `--one-file-system`, `--sort=name/
  inode`, `--format=gnu`, `--mtime`, `--owner`, `--group`,
  `--mode`, `--no-recursion`, old-style `tar cf/tf/xf`, `-` for
  stdin/stdout, member operands on list/extract. Archives are
  padded to GNU tar's 10240-byte record size and are readable by
  GNU tar and vice versa (differential-proven both ways for
  plain/gzip/zstd). Missing, all loud (exit 64 or a clear
  not-included message, never a silently wrong archive): `-J`
  xz, `-j` bzip2 (including auto-detected bzip2/xz archives on
  list/extract), `--format=ustar/pax`, `--transform`, `-S`
  sparse (sparse files archive as regular files, contents
  identical), `--acls`, `--xattrs`, `--totals`, append/update/
  diff/delete modes (`-r`/`-u`/`-d`/`--delete`), `--occurrence`,
  A third patch, `tar-root-extract.patch` (2026-12-29), came
  from proving extraction as root against GNU tar 1.35:
  ownership, setuid/setgid/sticky modes, hard/symlinks,
  `--strip-components` and traversal refusal matched, but a
  member extracted through a dir symlink (`bin -> usr/bin`,
  then `bin/sh`) silently replaced the symlink with a real
  directory because directory creation was deferred, and
  `--no-same-permissions` was a no-op as root; both fixed,
  0 regressions in the 30-case root differential. Extract
  ownership uses the numeric uid/gid even when the header
  carries owner names (GNU resolves names first);
  `--numeric-owner` is therefore a no-op on extract.
  `--checkpoint`. The remaining differential differences are
  those missing modes/formats/codecs, fifo/device extraction,
  truncated-archive exit status, and help/version/error wording.
  The conformance gate checks selection, `-C`, `--exclude`,
  `--strip-components`, `-O`, wildcards, hardlink members,
  trailing slashes, `./` prefix, self-exclusion, zstd
  auto-detection, `-h` and the empty-stdin exit code.
- **sed case conversion and word boundaries match GNU (local
  patch).** Upstream 0.3.0 silently mis-converted replacement
  case operators (`s/hello/\U&/` printed `Uhello`;
  `s/HELLO/\L&/` printed `\LHELLO`) and decoded regex `\b` as
  backspace, so `\bhello\b` and `\<hello\>` never matched,
  measured 2026-12-26. `build-tools.sh` now builds sed from the
  sha256-verified pinned .crate plus `packaging/tools/patches/
  sed-0.3.0-case-word-boundaries.patch`: `\U`/`\L`/`\u`/`\l`/`\E`
  in replacements (Unicode case conversion on UTF-8 chunks,
  ASCII-only on binary chunks; the operators win over
  `\uXXXX`/`\UXXXXXXXX` escapes in a replacement, as in GNU),
  and regex `\b`/`\B`/`\w`/`\W`/`\s`/`\S` passed to the RE
  engine with `\<`/`\>` as `\b` (exact when the adjacent pattern
  character is a word character, the usual case; the engine has
  no look-around). Inside a bracket expression `\b` stays
  backspace, as in GNU. The conformance gate checks each
  operator and both boundary forms. A `SED_VERSION` bump without
  updating the patch/sha256 pin fails the build closed; drop the
  patch when a pin bump carries the fix upstream. A second step
  (2026-12-29, same local patch) fixes the gaps a wider
  differential against GNU sed 4.9 found: `-z` now splits
  records on NUL and terminates output with NUL (it previously
  read the whole input as one record); a missing input file no
  longer stops the run (remaining files are processed, exit 2;
  a directory or other read error exits 4, as do an unopenable
  script file and an undefined label); `s///2g` and `s///g2`
  substitute from the nth occurrence, and a duplicated `p`
  flag is an error; a range `c` prints its text at the range
  end; the `v` command no longer aborts (it accepts addresses
  and compares versions as a tuple); `-b`/`--binary`,
  `-c`/`--copy` (copy back into the original inode under
  `-i`), `--file` and `--line-length` are accepted, and `-l`
  actually sets the `l` wrap width (default 70, 0 means no
  wrap); trailing `#` comments, duplicate labels (last wins),
  `1,+`, `1,2~3`, an empty regex with no previous regex
  (exit 1), and byte escapes (`\xff` is the byte 0xFF in a
  pattern, replacement and `y`, in any locale) match GNU, as
  does `--posix` disabling the GNU regex and case-conversion
  escapes. Differential: 514 cases against GNU sed 4.9
  (stdout, exit code and output files compared), 354 matching
  before, 505 after, 0 regressions; the 9 remaining
  differences are `--help`/`--version` text, `-h`/`-V` and
  no-argument help, `--debug` annotation, and the `-a`/
  `--all-output-files` and `--script-file` extensions GNU 4.9
  does not have. Crate tests 392 unit + 334 integration passed
  (2 ignored). Binary +21,880 B (3,212,232 -> 3,234,112, fat
  LTO). Remaining sed gaps are loud: `--debug` is accepted but
  not annotated, and `-h`/`-V` print help/version where GNU
  exits 1.
- **awk record-path speed (same local patch).** Upstream 0.1.2
  deep-cloned the whole rule AST for every record, allocated a
  String per field plus a formatted `"$n"` HashMap key per field
  slot, and re-parsed numbers through the general path. The
  patch holds rules in `Rc`, splits fields into slices, stores
  fields `$0..$NF` in a `Vec<Scalar>` instead of `"$n"` entries
  in the globals HashMap (slots above a shrunken NF cleared to
  uninit, buffers kept for reuse; the user-array hasher is
  unchanged, as `for (k in a)` order is semantic-adjacent),
  borrows `$0` for pattern match/print/`length`, reuses the
  line buffer, and adds literal field-index, plain-variable
  `+=`, and exact short-integer parse fast paths. A third step
  borrows numeric field/variable reads in arithmetic (no
  Scalar clone per read), borrows `print $n` field slots, and
  makes number-to-string lazy (a numeric result's string form
  is formatted on demand by the print/concat/compare paths
  instead of allocated per operation; mixed number/string
  ordering formats exactly the string that used to be stored).
  All steps preserve the existing semantics (82-case
  differential vs the previous build byte-identical in stdout
  and exit code, crate tests 39/39).
  Measured 2026-12-27 on the BITSoc host (400,000-line /
  12.36 MB corpus, `{s+=$2} END{print s}`, median of 18
  interleaved runs, host under parallel load): 1397 -> 449 ->
  394 -> 303 ms across the three steps (425 -> 303 ms, 1.40x,
  within the third step's own bench), gawk 5.3.1 ~113 ms on
  the same corpus — the gap narrows from ~10.8x to ~2.7x,
  still slower than gawk, no parity claim. In the third step
  `{print $1,$2}` improved 1.21x (495 -> 407 ms, gawk ~137 ms)
  and the regex-pattern count 1.26x (846 -> 673 ms, gawk
  ~77 ms, still regex-engine bound); pure BEGIN-loop
  arithmetic is interpreter-bound and barely moved. A fourth
  step attacks the pattern path itself: the compiled-regex
  cache returned a cloned `Regex` per record, and a clone does
  not share the DFA cache pool, so every search rebuilt the
  DFA (mmap-backed) from scratch; caching in `Rc` keeps one
  engine alive. Plain-literal, `^`/`$`-anchored literal, and
  literal-alternation patterns also take a substring-search
  path with the engine's leftmost-first span (IGNORECASE and
  every other pattern keep the engine), and `~`/`!~`/`match()`
  borrow pattern constants instead of cloning them. Measured
  2026-12-27, same corpus/host, median of 12 interleaved runs,
  output byte-identical, 350-case differential vs the previous
  build clean: `/oxidation/ {c++}` 614 -> 319 ms (1.92x, gawk
  ~72 ms, gap 8.5x -> 4.4x), `/^oxidation/` 3309 -> 317 ms
  (10.4x), `/x y$/` 2600 -> 299 ms (8.7x), and general regex
  `/ox.*on/` 10921 -> 388 ms (28x, gawk ~89 ms). A fifth step
  makes field splitting lazy: $0 is stored unsplit and fields/NF
  materialize on first field/NF access (FS/IGNORECASE/NF/field
  assignment materializes first, so a mid-record FS change still
  splits with the FS in effect when the record was read);
  materialization writes field slots directly during the scan
  for default, single-char, and empty FS instead of collecting
  a Vec of slices (ERE FS keeps the Vec path). Ablation showed
  the eager split plus field writes were ~170 ms of the ~230 ms
  empty-action floor on this corpus. Measured 2026-12-27, same
  corpus/host under heavy parallel load, median of 12
  interleaved runs, output sha256 identical, 504-case
  differential vs the previous build clean: `/oxidation/
  {c++}` 326 -> 163 ms (2.01x, gawk ~77 ms, gap 4.4x -> 2.1x),
  `{s+=$2}` 303 -> 221 ms (1.37x, gawk ~113 ms), `{print $0}`
  332 -> 160 ms, `{}` 229 -> 54 ms (gawk ~48 ms). awk remains
  slower than gawk on every workload measured, no parity
  claim; the remaining floor is record reading, $0 storage,
  and interpreter dispatch. A sixth step updates a
  plain-variable `c++`/`c--`/`++c`/`--c` in place (one globals
  lookup and `set_num` on the existing slot, instead of
  eval_num's read plus assign's remove+get_mut replacing the
  whole Scalar; special variables, arrays, and field/index
  targets keep the general path), and drops a duplicate
  globals lookup from plain-variable `+=`. Measured
  2026-12-27, same corpus/host under heavy parallel load,
  median of 15 interleaved runs, output sha256 identical,
  386-case differential vs the previous build clean (376 of
  them also byte-identical to gawk; the other 10 are
  pre-existing divergences, unchanged): `{c++}` 109 -> 84 ms
  (1.30x, gawk ~56 ms, gap 1.9x -> 1.5x), `/oxidation/ {c++}`
  154 -> 131 ms (1.18x, gawk ~79 ms, gap 1.65x), `{s+=$2}`
  229 -> 217 ms, `{}` unchanged ~53 ms (gawk ~47 ms). Binary
  size unchanged at 2,483,080 B. awk remains slower than gawk
  on every workload measured, no parity claim. The same patch
  also fixes three gawk divergences measured 2026-12-27:
  `$2++`/`$i++`/`$NF++`/`$a[1]++` increment the field, not its
  index (previously `$(2++)` errored and `$i++`/`$NF++`
  incremented i/NF); compound assignment evaluates the RHS
  before the target subscript/index and value (`c += c++` is
  11 from c=5, was 10; all of `+= -= *= /= %= ^=`), evaluating
  the target index/subscript once (`a[i++]++` touches element
  1 only); and `do stmt; while (...)` parses (previously a
  parse error). Differential vs gawk 5.3.1: 300 generated
  inc/dec cases identical before/after/gawk; 86 targeted
  cases 36 -> 85 matching gawk (remaining: a `gsub` assignment
  argument, pre-existing). Bench sanity on the same
  corpus/host under heavy parallel load showed counter and
  `{s+=$2}` medians within load noise of the sixth step,
  output sha256 identical; still slower than gawk, no parity
  claim. A further correctness fix (2026-12-27) rejects a
  non-changeable `sub`/`gsub` third argument at parse time, as
  gawk does (`gsub(/o/, "0", s = "foo")`, `x++`, `(s)`, `+s`,
  `s "x"`; previously evaluated and silently not written back),
  while keeping gawk's constant-folded forms (`"foo"`,
  `"foo" "bar"`, `1 + 2`, `-42`, `!"foo"` return the count and
  drop the result); parentheses and unary plus now survive
  parsing (`(s) = 1`/`(s)++` are syntax errors, `+s` is the
  numeric conversion), assignment/`++`/`--` to a non-lvalue
  and a subscript of a non-array are parse errors, `-!1`
  parses, and `match(s, /re/, a = "x")` is a fatal error.
  Differential vs gawk 5.3.1 (stdout+exit code): 202 targeted
  sub/gsub cases 85 -> 202 matching, 14 similar-builtin cases
  4 -> 14, 42 regression cases 37 -> 40 (2 pre-existing
  divergences unchanged), no regressions. Bench sanity on a
  400,000-line corpus, median of 15 interleaved runs under
  heavy parallel load, output sha256 identical: gsub-heavy
  medians within load noise of before, still slower than
  gawk on every workload, no parity claim. Two further
  correctness fixes (2026-12-27): exponentiation binds
  tighter than unary minus (`-2^2` is -4, previously 4;
  `2^-2^2` is `2^(-(2^2))`), and an untyped variable passed
  to a function binds by deferred alias, so array use of
  the parameter materializes the caller's array
  (`function f(a){a[1]=99} BEGIN{f(b); print b[1]}` prints
  99, previously empty; `delete`/`split` into the
  parameter, forwarding, extra locals, and same-name or
  shadowed array parameters likewise), while scalar use
  types the caller as a scalar and array use of a typed
  scalar (including a scalar parameter) is fatal, as in
  gawk. Differential vs gawk 5.3.1 (stdout+exit code): 266
  cases 132 -> 259 matching (pow 35 -> 112/112,
  array-parameter 11 -> 50/51, typing 7 -> 18/18,
  regression 79/80 unchanged), no regressions; remaining
  divergences are pre-existing (scalar-read typing state,
  array-as-scalar not fatal, `exit` inside a function).
  Bench sanity on a 400,000-line corpus, median of 15
  interleaved runs under heavy parallel load, output
  sha256 identical to gawk/before except the two fixed
  programs: record workloads within load noise, scalar
  user-function calls ~5% slower, still slower than gawk
  on every workload, no parity claim. Further correctness
  fixes (2026-12-27): a scalar read types a still-untyped
  variable as an unassigned scalar (`print b; print
  typeof(b)` prints `unassigned`, and array use after a
  scalar read is fatal, as in gawk; `typeof`/`isarray` and
  passing the variable on still do not type it); using an
  array in a scalar context is fatal (`print b`, `b = 5`,
  `b = a`, `b++`, `b += 1`, assigning to `ARGV`/`ENVIRON`,
  an array parameter read as a scalar; previously empty
  output or a panic; `length(array)` stays the element
  count); array use of a parameter already read as a
  scalar in the same or a forwarding frame is fatal;
  `exit`/`next`/`nextfile` inside a function unwind to
  the calling rule (`exit` runs `END` with its code,
  `next` skips the record; `next` from `BEGIN`/`END` is
  fatal, and direct `next`/`nextfile` in `BEGIN`/`END`
  is a parse error). Differential vs gawk 5.3.1
  (stdout+exit code): 294 cases 191 -> 293 matching, no
  regressions; the 1 remaining case is an unassigned
  element passed as an array parameter (`f(b[1])`,
  nested-array semantics, pre-existing). Bench sanity on
  a 400,000-line corpus, median of 9 interleaved runs
  under heavy parallel load (loadavg ~25-29), output
  sha256 identical to gawk/before/after: medians within
  load noise of before, still slower than gawk on every
  workload except the empty action, no parity claim.
  A seventh step borrows the string form in
  `substr`/`length` instead of cloning the whole string
  and slices ASCII `substr` input by bytes instead of
  collecting a `Vec<char>` per call (non-ASCII keeps the
  char path): a substr/concat/length record workload
  755 -> 644 ms and a BEGIN substr/concat loop
  224 -> 161 ms, median of 11 interleaved runs on a
  400,000-line corpus under heavy parallel load, gawk
  ~203/44 ms, output sha256 identical on 13 workloads;
  other workloads within load noise, still slower than
  gawk overall, no parity claim. A reconstructed
  493-case differential vs gawk 5.3.1 is 490 matching
  before and after with 0 regressions (3 pre-existing
  mismatches: `f(b[1])` nested arrays, `RLENGTH` -1 on
  no match, `ENVIRON` count). An eighth step makes
  `printf`/`sprintf` formatting append in place (borrowed
  format string and `%s` arguments, literal runs copied in
  one slice, `%d`/`%u`/`%x`/`%o`/`%c` into stack buffers,
  padding appended directly instead of a `String` per
  conversion and per pad), byte-identical semantics
  including pre-existing divergences (`%.0d` of 0,
  `%#08x` padding): on the 400,000-line corpus under heavy
  parallel load, median of 11 interleaved runs, output
  sha256 identical on 11 workloads, `printf "%s %d %.2f"`
  945 -> 602 ms (gawk 594), `"%s %s %s"` 844 -> 517
  (gawk 167, still ~3x slower), `"%d %d %d"` 837 -> 458
  (gawk 700), `"%.2f %.4f"` 952 -> 768 (gawk 633), a
  width/precision mix 1310 -> 638 (gawk 786),
  `sprintf`+`length` 1005 -> 759 (gawk 612); ahead of gawk
  only on the two measured integer/width workloads, no
  general parity claim. A 1341-case differential vs
  gawk 5.3.1 (printf grid, star width/prec, substr/length
  grid, general families) is 1231 matching before and
  after with 0 regressions and before/after identical on
  every case; the 110 mismatches are pre-existing
  (mostly `%a` flag/precision handling). Binary +8192 B.
  A ninth step removes per-call allocation from
  user-function frames (definitions in `Rc` instead of
  cloned per call, reused argument/saved-slot buffers,
  argument values moved not cloned, saved slots by
  parameter index, in-place globals slot swap for a
  parameter already present; extra-local alias cells and
  a parameter absent from globals still allocate):
  400,000-line corpus / 400,000-call `BEGIN` loops under
  heavy parallel load (loadavg ~29), median of 9
  interleaved runs, output sha256 identical to
  gawk/before/after, `{s+=f($5)}` 621 -> 450 ms (gawk
  187), `BEGIN` `f(i)` loop 482 -> 303 ms (gawk 73,
  still ~4x slower), two-parameter 675 -> 402 ms (gawk
  88), extra-local 928 -> 730 ms (gawk 85);
  empty/sum/assoc/printf/substr within load noise, still
  slower than gawk overall, no parity claim. A 167-case
  differential vs gawk 5.3.1 (function bodies, arity,
  shadowing, extra locals, array parameters, aliasing,
  recursion, exit/next, general grid) is 164 matching
  before and after with 0 regressions and before/after
  identical on every case; the 3 mismatches are
  pre-existing (`f(b[1])` nested arrays,
  printf-as-expression exit code). Crate tests 39/39.
  Binary size unchanged. A tenth step removes
  per-lookup allocation and double hashing from
  associative-array access (reusable subscript key
  buffer filled in place, field/variable/literal/
  multi-subscript forms borrowing their string form
  instead of two clones per lookup, array name no
  longer cloned per access, one `get_mut` lookup on a
  hit instead of get+insert or contains+get, the
  buffer moved into the map only on a miss, numeric
  element reads borrowing the slot; evaluation order,
  element creation, subscript-variable typing and
  errors unchanged): 400,000-line corpus /
  400,000-iteration `BEGIN` loops under heavy parallel
  load (loadavg rising to ~19), median of 7 interleaved
  runs, output sha256 identical to gawk/before/after,
  `{c[$2]++}` 325 -> 248 ms (gawk 102, still ~2.4x
  slower), `{c[$2]++; s+=c[$2]}` 487 -> 353 ms (gawk
  145), `BEGIN` `a["k"]++` loop 215 -> 130 ms (gawk
  52), `s+=a["k"]` 292 -> 165 ms (gawk 54), variable
  subscript `a[k]++` 263 -> 165 ms (gawk 55), numeric
  `a[i%997]++` 336 -> 313 ms (gawk 61,
  formatting-bound); sum/empty controls within load
  noise, still slower than gawk overall, no parity
  claim. A 159-case differential vs gawk 5.3.1 (assoc
  insert/update/delete, iteration, SUBSEP, numeric/
  string/field/variable subscripts, split/asort/asorti,
  `in`, `length(array)`, typeof, array parameters,
  subscript side effects/errors, general grid) is 158
  matching before and after with 0 regressions and
  before/after identical on every case; the 1 mismatch
  is pre-existing (typeof of a just-created element).
  Crate tests 39/39. Binary +4096 B. An eleventh step
  removes per-call allocation for extra-local parameters
  (the locals-by-convention parameters past the arguments):
  they bind to a still-untyped globals slot instead of an
  eagerly allocated deferred-alias cell, callers Vec,
  alias-map entry and active_params name clone on every
  call, parameter-name Strings are recycled through a
  bounded pool instead of cloned per bind/restore, and the
  alias is created only when an extra local is forwarded
  to another function still untyped; typeof, scalar-read
  typing, array materialization, delete, split and
  shadowing semantics are unchanged. 400,000-line corpus /
  400,000-iteration `BEGIN` loops, BITSoc host at loadavg
  ~0.7-1.3, median of 7 interleaved runs, output sha256
  identical to gawk/before/after: two extra locals
  1089 -> 634 ms (gawk 220), four extra locals
  1569 -> 850 ms (gawk 235), unused extra locals in a
  `BEGIN` loop 843 -> 386 ms (gawk 96), assigned extra
  locals 992 -> 484 ms (gawk 112), extra-local array
  1102 -> 751 ms (gawk 219); one/two-parameter, printf,
  assoc, sum and empty controls within load noise, still
  slower than gawk overall, no parity claim. A 99-case
  differential vs gawk 5.3.1 (extra-local typeof/typing/
  array/delete/split/forwarding/recursion/shadowing,
  general grid) has 0 regressions and before/after
  identical on every case; the 2 mismatches vs gawk are
  pre-existing (nested-array element assignment, typeof
  after match() array argument). Crate tests 39/39.
  Binary size unchanged (2,532,232 B). A twelfth step
  flattens string concatenation into one buffer with
  borrowed operands: a concat chain recurses into a single
  String, field/variable/literal/array-element operands
  append their string form in place instead of cloning
  their Scalar per operand, and intermediate concat levels
  no longer allocate a fresh String and re-parse its
  numeric value per level (other operands keep the general
  eval path, so evaluation order, side effects, scalar
  typing and errors are unchanged). 400,000-line corpus /
  400,000-iteration `BEGIN` loops, BITSoc host at loadavg
  ~2.0-2.5, median of 7 interleaved runs, output sha256
  identical to gawk/before/after: `{x=$1 "-" $3 "-" $4}`
  705 -> 357 ms (gawk 161), concat+length 634 -> 454 ms
  (gawk 215), print concat 699 -> 391 ms (gawk 191),
  element concat 369 -> 253 ms (gawk 135), `BEGIN`
  variable concat loop 402 -> 263 ms (gawk 51), numeric
  concat loop 599 -> 440 ms (gawk 101); printf/sum/assoc/
  function/empty controls within load noise, still slower
  than gawk overall, no parity claim. A 188-case
  differential vs gawk 5.3.1 (concat operand forms,
  chains, CONVFMT, untyped/extra-local typing, array and
  element operands, side-effect order, general grid) has
  0 regressions and before/after identical on every case;
  the 3 mismatches vs gawk are pre-existing (division by
  zero exit code x2, typeof of a just-created element).
  Crate tests 39/39. Binary +4096 B (2,532,232 ->
  2,536,328 B, fat LTO).
 A thirteenth step borrows simple printf/sprintf
  arguments instead of cloning them: when every argument is
  a string/number literal, a `$n` with a literal index, or a
  plain existing scalar variable, the formatter reads the
  literal, field slot or variable in place (no Scalar clone
  per argument), and the argument Vec and output String are
  reused buffers instead of fresh allocations per call.
  Anything else (calls, assignments, subscripts, specials,
  arrays, aliases, untyped extra locals, missing variables,
  negative fields) keeps the general eval path, so
  evaluation order, side effects, scalar typing and errors
  are unchanged; simple arguments cannot mutate anything,
  so borrowed slots hold exactly the values evaluation
  would have captured. 400,000-line corpus /
  400,000-iteration `BEGIN` loops, BITSoc host at loadavg
  ~3.4, median of 7 interleaved runs, output sha256
  identical to gawk/before/after: printf `"%s %s %s"` fields
  517 -> 339 ms (gawk 190), `"%s"` one field 374 -> 303 ms
  (gawk 114), `"%d %d %d"` fields 555 -> 384 ms (gawk 763),
  mixed `"%s %d %.2f"` 676 -> 550 ms (gawk 642), `BEGIN`
  printf `"%s %s %s"` constants 348 -> 173 ms (gawk 95),
  `BEGIN` literal-only printf 288 -> 140 ms (gawk 70),
  `BEGIN` printf variables 335 -> 234 ms (gawk 84),
  sprintf+length 463 -> 327 ms (gawk 116); print/sum/empty
  controls within load noise, still slower than gawk
  overall, no parity claim. A 1,184-case differential vs
  gawk 5.3.1 (format/argument grid, fields, specials,
  mutation order, typing, errors, redirection) has 0
  regressions and before/after identical on every case; the
  61 mismatches vs gawk are pre-existing and identical
  before/after. Crate tests 39/39. Binary +20,480 B
  (2,536,328 -> 2,556,808 B, fat LTO).
  A fourteenth step replaces SipHash with a fast
  deterministic FxHash-style hasher on the interpreter's
  internal name maps (globals, arrays, aliases, funcs):
  every variable read/write, array reference and function
  call hashes a short identifier, and SipHash dominated
  those paths after the allocation work above. The name
  maps are never iterated, so their order is unobservable;
  user array element maps keep the default hasher, so
  `for (k in a)` order is unchanged (verified identical
  before/after), and keys are program identifiers, not
  input data. 400,000-line corpus / 400,000-iteration
  `BEGIN` loops, BITSoc host at loadavg ~1.1-1.7, median
  of 7 interleaved runs, output sha256 identical to
  gawk/before/after on 43 workloads: `BEGIN` sum loop
  116 -> 69 ms (gawk 30), variable read 122 -> 70 (30),
  empty loop 67 -> 48 (25), one-parameter call 243 -> 156
  (64), two-extra-local call 477 -> 300 (91), concat loop
  173 -> 143 (27), `index` loop 224 -> 180 (48), sprintf
  loop 257 -> 182 (gawk 235), record printf fields
  306 -> 295 (173), print fields 378 -> 348 (174);
  empty-record/count controls flat, still slower than
  gawk overall, no parity claim. A 187-case differential
  vs gawk 5.3.1 (arithmetic/comparison grid, many-name
  globals/arrays/functions, arity/extra-local/alias grid,
  string builtins, records, errors, `for (k in a)` order)
  has 0 regressions and before/after identical on every
  case; the 11 mismatches vs gawk are pre-existing and
  identical before/after. Crate tests 39/39. Binary size
  unchanged (2,556,808 B, fat LTO).
  A fifteenth step formats integral values through the
  integer path instead of f64 `{:.0}`: that conversion runs
  per numeric subscript, numeric concat operand and printed
  integer, and f64 precision formatting costs ~230 ns
  against ~27 ns for the i64 form (measured on BITSoc),
  which made numeric-subscript access several times slower
  than the same access with a string subscript. An integral
  f64 in [-2^63, 2^63) converts to i64 exactly with a
  byte-identical decimal form; outside that range the f64
  form is kept exactly, full-length digits included.
  400,000-iteration `BEGIN` loops, BITSoc host at loadavg
  ~1.4-1.5, median of 7 interleaved runs, output sha256
  identical to gawk/before/after on 11 workloads: numeric
  subscript assign/read (`a[i%997]`) 499 -> 290 ms (gawk
  103), numeric delete loop 506 -> 302 (157), numeric
  concat loop 225 -> 155 (91); string-subscript, concat,
  gsub, function-call and empty/sum controls within load
  noise, still slower than gawk on every workload except
  sprintf `%d`, no parity claim. A 147-case differential
  vs gawk 5.3.1 (numeric subscript/concat/print/sprintf
  forms across 0, -0, 2^53, the i64 boundary, 1e21,
  fractions, CONVFMT/OFMT, delete, `for (k in a)` order,
  records) has 0 regressions and before/after identical
  on every case; the 10 mismatches vs gawk are
  pre-existing and identical before/after. Crate tests
  39/39. Binary size unchanged (2,556,808 B, fat LTO).
  A sixteenth step makes `sub`/`gsub` allocation-light: a
  constant pattern and a literal replacement borrow from the
  AST, a plain variable or literal field target borrows its
  string form in place, the result builds into a reusable
  buffer with the replacement expanded in place (no String
  per match), and a plain-literal pattern takes the
  substring path used for matching instead of the regex
  engine. The old path cloned the pattern, replacement,
  target expression, target value and its string form on
  every call, so even a no-match `gsub` cost several
  allocations; evaluation order, scalar typing, errors and
  the count-0-no-assign rule are unchanged, and non-literal
  patterns keep the regex engine iterated exactly as
  `replace_all` did, empty matches included. 400,000-
  iteration `BEGIN` loops / 400,000-line corpus, BITSoc
  host at loadavg ~1.2-1.6, median of 7 interleaved runs,
  output sha256 identical to gawk/before/after on 15
  workloads: `gsub(/foo/,"qux",t)` 684 -> 434 ms (gawk
  290), no-match `gsub` 367 -> 201 (99), constant-target
  `gsub` 456 -> 194 (gawk 247), `sub` 483 -> 297 (157),
  regex `gsub(/[0-9]+/,...)` 745 -> 554 (gawk 622),
  `&`-replacement `gsub` 580 -> 350 (257), field-target
  `gsub` 699 -> 490 (300), record `gsub` 579 -> 329 (266);
  gensub/match/function/concat/subscript/sum/empty controls
  within load noise, still slower than gawk on the literal
  workloads above, no parity claim. A 577-case differential
  vs gawk 5.3.1 (pattern/string/replacement grids incl.
  empty matches and `&`/backslash forms, field/record/
  subscript/special targets, IGNORECASE, alias/extra-local
  targets, errors, general grid) has 0 regressions and
  before/after identical on every case; the 12 mismatches
  vs gawk are pre-existing and identical before/after.
  Crate tests 39/39. Binary size unchanged (2,556,808 B,
  fat LTO).
  A seventeenth step makes `gensub` allocation-light the
  same way: a constant pattern, a literal replacement and a
  literal how borrow from the AST, a plain variable or
  literal field target borrows its string form in place,
  and the result builds directly into its one returned
  String with the replacement expanded in place (no String
  per match, `\0` the whole match and `\1`..`\9` empty on
  the plain-literal substring path, which has no groups).
  The old path cloned the pattern, the replacement, how,
  the target expression, the target value and its string
  form, then let `replace_all` allocate its own result
  plus one String per match (the n-th form cloned the
  target too), so even a no-match `gensub` paid several
  allocations; evaluation order (pattern, replacement,
  how, target, then pattern compile), scalar typing and
  errors are unchanged, and non-literal patterns keep the
  regex engine iterated exactly as `replace_all` did,
  empty matches included. 400,000-iteration `BEGIN` loops
  / 400,000-line corpus, BITSoc host at loadavg ~1.1,
  median of 7 interleaved runs, output sha256 identical
  to gawk/before/after on 16 workloads:
  `gensub(/foo/,"qux","g",t)` 635 -> 306 ms (gawk 284),
  no-match `gensub` 441 -> 228 (104), n-th `gensub`
  555 -> 329 (236), regex `gensub(/[0-9]+/,...)` 786 ->
  516 (gawk 647), group-swap `gensub` 786 -> 531 (gawk
  1560), `&`-replacement `gensub` 652 -> 332 (303),
  constant-target `gensub` 583 -> 314 (288), field-target
  `gensub` 644 -> 348 (290), record `gensub` 615 -> 349
  (323); gsub/function/concat/subscript/match/sum/empty
  controls within load noise, still slower than gawk on
  the literal workloads above, no parity claim. A
  1048-case differential vs gawk 5.3.1 (pattern/string/
  replacement/how grids incl. empty matches and
  `&`/backslash/group forms, dynamic arguments and
  side-effect order, field/record/subscript/special/
  alias/extra-local targets, IGNORECASE, errors, sub/gsub
  spot grid) has 0 regressions and before/after identical
  (stdout+exit+stderr) on every case; the 50 mismatches
  vs gawk are pre-existing and identical before/after.
  Crate tests 39/39. Binary size unchanged (2,556,808 B,
  fat LTO).
  An eighteenth step makes function parameters resident:
  restoring a frame no longer removes each parameter entry
  from globals (and the next call re-inserts it with a
  pooled key); it leaves the slot in place as a still-untyped
  resident value, exactly the state a never-touched variable
  is in (typeof "untyped", a scalar read types it
  "unassigned", array use materializes it, delete makes it
  an empty array, passing it on aliases it, error wording
  included), so steady-state calls swap each parameter slot
  in place with one lookup per side. Special variables keep
  the removal, and one slot per distinct parameter name in
  the program text is retained. A variable read also skips
  the arrays-map probe when no array exists. Isolation:
  binding/restoring 8 unused parameters cost ~293 ms of the
  400k-call loop over a zero-parameter call. 400,000-iteration
  `BEGIN` loops, BITSoc host at loadavg ~1.0, median of 7
  interleaved runs, output sha256 identical to
  gawk/before/after on 11 workloads: extra-local call
  `f(1,2,3,4,5)` with three extra locals 545 -> 437 ms
  (gawk 159, still ~2.7x slower), plain one-parameter call
  152 -> 141 (65); concat/subscript/gensub/gsub/match/sum/
  empty controls within load noise, still slower than gawk
  on every workload except match, no parity claim. A
  152-case differential vs gawk 5.3.1 (resident-slot
  lifecycle, typeof/isarray/delete/array materialization
  after calls, alias forwarding, recursion, special-variable
  parameters, parameter-count grid, errors): 0 regressions,
  before/after identical (stdout+exit+stderr) on every
  case; the 17 mismatches vs gawk are pre-existing
  (special-variable parameters and a leading-comma
  parameter list, both rejected by gawk at parse time)
  and identical before/after. Crate tests 39/39. Binary
  size unchanged (2,556,808 B, fat LTO).
  A nineteenth step shares scalar strings: the string part
  of a Scalar is now an `Rc<String>` (None for the empty
  form, so numvals still allocate nothing) instead of an
  owned String, so cloning a string-valued scalar on every
  variable read, assignment, argument pass and return bumps
  a refcount instead of allocating and copying the buffer.
  In-place field rewrites reuse the buffer only when the Rc
  is uniquely owned, so a shared string is never mutated.
  Isolation: assigning one string variable to another cost
  ~132 ms of a 400k loop vs gawk's ~26. 400,000-iteration
  `BEGIN` loops plus 200k-record inputs, BITSoc host at
  loadavg ~2.8, median of 7 interleaved runs, output sha256
  identical to gawk/before/after on 18 workloads: string
  assign 132 -> 71 ms (gawk 26), concat of two variables
  150 -> 140 (46), string concat with a number 163 -> 147
  (96), gensub no-match 152 -> 139 (76), match 130 -> 102
  (141 for gawk on that workload), record string field
  176 -> 163 (55); extra-local call, plain call, gsub,
  sum, empty and record controls within load noise, still
  slower than gawk on every workload except match and
  gensub, no parity claim. A 135-case differential vs gawk
  5.3.1 (shared-string mutation hazards: gsub/sub/concat/
  inc-dec on copies, string parameters, array elements,
  field and $0 copies, NF/FS changes, value/typeof matrix):
  0 regressions, before/after identical (stdout+exit+
  stderr) on every case; the 1 mismatch vs gawk is
  pre-existing (rand sequence) and identical before/after.
  Crate tests 39/39. Binary 2,556,808 -> 2,552,712 B
  (fat LTO).
  A twentieth step fixes spaced concatenation: the parser
  read any `name (` as a call, so the split-join idiom
  `out=out (i>1?"-":"") parts[i]` failed with "unknown
  function out". The lexer now records whether a token had
  whitespace (or a comment / line continuation) before it,
  and a spaced `name (` is a call only for a built-in
  (`length (s)` still calls, as in gawk), a parse error
  for a user function (gawk rejects `f (x)`), and
  concatenation otherwise. The `for` init now parses as a
  full expression (only `for (k in a)` is special), so
  concat in the init works too; the two dead for-init
  helper parsers are removed. A 90-case differential vs
  gawk 5.3.1 (split-join, concat/ternary, spaced and
  unspaced built-in/user/variable/unknown names, tab and
  line-continuation spacing, function bodies, for loops):
  88 cases match gawk on stdout+exit, 31 previously
  failing cases now match, 0 regressions; the 2 remaining
  mismatches are pre-existing and unchanged (exit code
  for calling a variable, atan2 argument order). Crate
  tests 39/39. Binary 2,552,712 -> 2,548,616 B (fat LTO).
  A twenty-first step fixes the two remaining mismatches
  from the twentieth step's differential. `atan2(y, x)`
  computed the arguments swapped (`atan2(1, 0)` printed 0,
  not 1.5708); it now passes them in gawk's order. Calling
  a variable as a function (`x = 3; x(1)`) exited 2 at
  runtime after earlier output; the parser now records
  names used as a variable or array in source order
  (parameters seed their function body, special variables
  count too) and rejects the call at parse time, exit 1
  with nothing run, as in gawk. A name only ever called
  stays a runtime fatal, exit 2, and a spaced `x (1)` is
  still concatenation. The math built-ins also get gawk's
  fixed-arity parse check (`sin()` panicked, `atan2(1)`
  silently used 0). A 108-case differential vs gawk 5.3.1
  (atan2 grid, math arity, variable/array/parameter/
  special-variable calls, spaced calls, general sample):
  106 cases match gawk on stdout+exit, 56 previously
  failing cases now match, 0 regressions; the 2 remaining
  mismatches are a last-digit `%.17g` atan2 difference
  and a variable assigned inside one function body called
  in a later rule. Crate tests 39/39. Binary
  2,548,616 -> 2,552,712 B (fat LTO).
  A twenty-second step closes the two symbol-order gaps the
  twenty-first step left. A `-v x=3` variable called in the
  program (`x(1)`) exited 2 at runtime; `-v` names now seed
  the parser as variables defined before the program text,
  so the call is a parse error, exit 1, as in gawk. Rule and
  function-body units were parsed separately, so a variable
  assigned inside an earlier function body and called in a
  later rule also exited 2; units now parse in textual
  order sharing one variable list (parameters seed only
  their body and do not leak, other body names are globals
  and do), so call-before-assign stays a runtime fatal,
  exit 2, in either unit order. The same symbol table now
  rejects defining a function whose name is already a
  variable, a `-v` name, a built-in or an earlier function,
  using a defined function as a variable/array, a parameter
  named after its own function, and duplicate parameters,
  all parse errors as in gawk; a parameter may still shadow
  another function or a global. An 81-case differential vs
  gawk 5.3.1 (`-v` calls/definitions, cross-unit order in
  both directions, parameter leakage/shadowing, definition
  collisions, interleaved rules/functions, general sample):
  79 cases match gawk on stdout+exit, 30 previously failing
  cases now match, 0 regressions; the 2 remaining
  mismatches are pre-existing and unchanged (a last-digit
  `%.17g` atan2 difference -- the musl libm result is 1 ulp
  above the correctly rounded value gawk's glibc returns,
  verified against MPFR -- and a pattern-only rule on the
  same line before a function definition). Crate tests
  39/39. Binary 2,552,712 -> 2,560,904 B (fat LTO).
  A twenty-third step closes the two awk gaps the
  twenty-second step left. A pattern-only rule on the same
  line before a function definition (`NR==1 function
  f(){...}`) was read as a complete rule; it is now a
  syntax error, exit 1, as in gawk (a newline or `;`
  before `function` still makes it a rule, a
  backslash-newline continuation does not). And `-v`
  names were accepted unchecked: an illegal name
  (`-v 1x=3`), a keyword or built-in (`-v length=3`,
  `-v BEGIN=3`, `-v fflush=3`) and an array name
  (`-v ENVIRON=3`, `-v PROCINFO=3`) are now fatal,
  exit 2, with gawk's wording, before the program is
  parsed (a missing `-f` source file is still reported
  first); operand assignments (`length=3` after the
  program) are fatal the same way when reached, after
  BEGIN. `-v ARGV=3` stays silently ignored, as in
  gawk, while an `ARGV=3` operand is fatal. The same
  top-level rule-form family: BEGIN/END without an
  action, a pattern followed by a bare statement
  (`NR==1 print`; `print`/`printf` no longer continue a
  concatenation), and stray `;` empty rules are parse
  errors, while a function body brace or a parameter
  after a comma may sit on a later line, and a function
  whose `{` is not on line 1 parses again (the
  twenty-second step's line-number newlines broke it).
  Redefining `fflush`/`patsplit` and the gettext
  built-ins is also rejected now. A 173-case
  differential vs gawk 5.3.1 (pattern/function layout,
  rule termination, `-v` and operand name validation,
  general sample): 170 cases match gawk on stdout+exit,
  98 previously failing cases now match, 0 regressions;
  the 3 remaining mismatches are pre-existing and
  unchanged (chained comparisons `1==1==1`, juxtaposed
  statements `print 1 print 2`, and BEGINFILE/ENDFILE
  not implemented). Crate tests 39/39. Binary
  2,560,904 -> 2,569,096 B (fat LTO).
  A twenty-fourth step closes the three awk gaps the twenty-
  third step left. Chained comparisons (`1 == 1 == 1`, `1 < 2
  < 3`) are now a syntax error, exit 1, as in gawk: the
  relational operators are non-associative and bind tighter
  than `~`/`!~`/`in`, so `"a" ~ /a/ == 1` is `"a" ~ (/a/ ==
  1)`, `1 in a == 1` is `(1 in a) == 1`, a leading `!` is a
  unary operator (`!NR == 1` is `(!NR) == 1`), and an
  assignment may be a comparison operand (`1 == x = 2`).
  Juxtaposed simple statements in a block (`print 1 print 2`,
  `x = 1 print x`) are a syntax error too; a statement ending
  in a block, an empty body or a do-while needs no terminator,
  and `else` needs one before it unless the then-branch ends
  in a block. The print redirection target is a concatenation,
  so `print 1 > 2 > 3` is a syntax error, and `getline print`
  no longer reads `print` as its target. BEGINFILE/ENDFILE are
  implemented: they run around every input source (files, `-`,
  and the implicit standard input, whose ARGIND is one past
  the last operand), with FNR 0 and $0/NF cleared in BEGINFILE
  and the last record in ENDFILE; an unopenable file runs
  BEGINFILE with ERRNO set, `nextfile` there skips it with no
  ENDFILE, a directory is skipped with a warning, and anything
  else is fatal after BEGINFILE with no ENDFILE or END. `next`
  in BEGINFILE, `next`/`nextfile` in ENDFILE and a non-
  redirected `getline` in either are parse errors directly and
  fatal inside a called function, as in gawk; break/continue
  outside a loop and return outside a function are parse
  errors anywhere now. A 224-case differential vs gawk 5.3.1
  (comparison chaining and precedence, statement termination,
  BEGINFILE/ENDFILE over files, stdin, missing files and
  directories, general sample): all 224 cases match gawk on
  stdout+exit, 116 previously failing cases now match, 0
  regressions. Crate tests 39/39. Binary 2,569,096 ->
  2,573,192 B (fat LTO).
  A twenty-fifth step implements the last reserved-only awk
  built-ins and closes the gaps earlier steps left.
  `fflush()` flushes standard output, `fflush("")` every
  open output file and pipe, and `fflush(name)` that file
  or pipe (`/dev/stdout` and `/dev/stderr` are always
  flushable), returning 0, or -1 with a warning when the
  name is not open for output. `patsplit(string, array
  [, fieldpat [, seps]])` fills array with the successive
  matches of fieldpat -- FPAT when omitted, a new special
  variable defaulting to `[^[:space:]]+` -- and seps[0..n]
  with the text before, between and after them, including
  gawk's empty-match rules. `dcgettext`, `dcngettext` and
  `bindtextdomain`, with TEXTDOMAIN (default `messages`),
  consult no message catalogues: the msgid comes back
  untranslated, singular or plural by the count, as in
  gawk when no translation exists; a named locale category
  is validated and fatal when unknown, and
  `bindtextdomain` records and queries directory bindings
  (an unbound domain reports `/usr/share/locale`, an empty
  domain returns ""). The family's arity is checked at
  parse time, exit 1, except `dcngettext` with 1-2
  arguments, which parses and fails at runtime, exit 2. A
  built-in function name used as a variable, parameter or
  getline target is a syntax error now (`length` bare
  excepted). A constant division or modulo by zero
  (`1/0`, `1/-0`, `1/!1`, `1/0^2`) is a compile-time
  error, exit 1, even in dead code or an uncalled
  function, while a computed zero (`1/(2-2)`, `1/(0)`,
  `1/+0`, `1/"0"`) stays the runtime fatal, exit 2; the
  two crate tests that asserted exit 2 for the constant
  form now assert 1. And option ordering matches gawk: an
  unknown option first reports an earlier missing `-f`
  file, then an earlier bad `-v` name (both fatal, exit
  2), before the usage error, exit 1, a bad `-v` after the
  unknown option is never reached, and `--version` is
  deferred so a bad `-v` or missing `-f` file is fatal
  before it prints, in either order. A 231-case
  differential vs gawk 5.3.1 (fflush/patsplit/gettext,
  FPAT/TEXTDOMAIN, constant division by zero, `-v`/`-f`/
  unknown-option ordering, general sample): all 231 cases
  match gawk on stdout+exit, 136 previously failing cases
  now match, 0 regressions. Crate tests 39/39. Binary
  2,573,192 -> 2,593,672 B (fat LTO).
- **awk `exit`/`RS`/CRLF match GNU (local patch).** Upstream
  0.1.2 silently skipped `END` rules after `exit` (in `BEGIN` or
  a main rule), ignored `RS` entirely (records always split on
  newline), and stripped CR from CRLF records and fields,
  measured 2026-12-26. `build-tools.sh` now builds awk from the
  sha256-verified pinned .crate plus `packaging/tools/patches/
  awk-0.1.2-exit-rs-crlf.patch`: `exit` still runs `END` and
  keeps its code (fatal errors — missing file, runtime error —
  still skip `END`, as in gawk), `RS` splits records (single
  character literal, `""` paragraph mode, longer values as a
  gawk-style ERE; the remaining input is read whole, so changing
  `RS` mid-stream, `getline` with a custom `RS`, and the `RT`
  variable are not honored), and only the newline is stripped
  from CRLF records with default `FS` splitting on space/tab/
  newline only, so the CR stays in the last field as in gawk.
  The conformance gate checks exit-in-main, exit-in-BEGIN with
  code, `RS` character and paragraph modes, and CRLF. An
  `AWK_VERSION` bump without updating the patch/sha256 pin fails
  the build closed; drop the patch when a pin bump carries the
  fix upstream.
- **grep recursive traversal errors are reported (local patch).**
  Upstream uu_grep 0.2.0 silently swallowed every walkdir error:
  `grep -R` over a dangling symlink, `grep -r` into an unreadable
  directory, and symlink loops all exited 0/1 with no diagnostic,
  where GNU reports the path and exits 2. `build-tools.sh` now
  builds grep from the sha256-verified pinned .crate plus
  `packaging/tools/patches/uu_grep-0.2.0-recursive-errors.patch`,
  which reports the path (suppressed by `-s`/`-q`, as GNU) and
  sets exit 2 while still printing matches elsewhere. The
  conformance gate checks `-R` dangling, `-s -R`, and (non-root)
  `-r` unreadable directory. Drop the patch when a pin bump
  carries the fix upstream; a `GREP_VERSION` bump without
  updating the patch/sha256 pin fails the build closed.
- **grep BRE/ERE escapes and intervals match GNU (local patch).**
  Upstream uu_grep 0.2.0 silently matched the wrong lines for
  common patterns, measured 2026-12-26: BRE `\s`/`\S` matched
  nothing (GNU whitespace classes), ERE `\d` was a digit class
  and `\A`/`\z`/`\G` buffer anchors where GNU treats them as
  the literal letters, an interval with lower bound above its
  upper bound (`a{2,1}`, `a\{2,1\}`) compiled and matched
  instead of exiting 2, and `{,}`/`\{,\}` did not mean `{0,}`.
  `packaging/tools/patches/uu_grep-0.2.0-gnu-escapes-intervals.patch`
  fixes all five in the matcher (syntax operators plus interval
  validation outside bracket expressions); the conformance gate
  checks each one. Same drop/fail-closed rule as the patch above.
- **grep alternations of literals take the substring fast path
  (local patch).** Upstream uu_grep 0.2.0 only used its
  buffer-at-a-time substring scan for a single metacharacter-free
  literal, so `grep -E 'timeout|rollback|canary'` ran one regex
  search per line. Measured 2026-12-27 on BITSoc over a 183 MB /
  1.5M-line log (interleaved medians of 5, GNU grep 3.11):
  `-Ec` 1703 ms before, 159 ms patched, GNU 383 ms; printing
  1934 -> 398 ms (GNU 503 ms); `-rEc` over a 2000-file tree
  629 -> 56 ms (GNU 190 ms). Plain literals already beat GNU
  (40 vs 111 ms sparse `-c`); non-literal regex shapes are
  unchanged and still trail GNU on this corpus (anchored
  `^2026-12-27T03:` 164 vs 118 ms, `ERROR.*timeout` 267 vs
  198 ms, `-Ec 'ms=[0-9]{3}$'` 644 vs 392 ms, `-ic error`
  1400 vs 341 ms — `-i` stays on the regex path because the
  engine folds non-ASCII code points a byte search cannot see).
  `packaging/tools/patches/uu_grep-0.2.0-literal-alternation.patch`
  accepts only provably-literal shapes (alternation branches,
  one optional group wrap, escaped literals, BRE-literal bytes;
  ASCII, case-sensitive, at most 64 needles); everything else
  keeps the regex path. A 2622-case differential against the
  unpatched binary showed zero stdout/exit-code differences.
  Same drop/fail-closed rule as the patches above.
- **grep case-insensitive literals take the substring fast path
  (local patch).** `-i` literal patterns still ran one regex
  search per line, the largest remaining grep gap. Measured
  2026-12-27 on BITSoc over a 156 MB / 1.5M-line synthetic log
  (interleaved medians of 5, GNU grep 3.11, output identical
  before/after/GNU on every row): `-ic error` 1400 ms before,
  68 ms patched, GNU 308 ms; `-i` print 1382 -> 89 ms (GNU
  339); `-iEc 'timeout|rollback|canary'` 1947 -> 93 ms (GNU
  396); `-ric error` over a 2000-file tree 373 -> 32 ms (GNU
  95). The driver lowercases each all-ASCII chunk and scans it
  with the lowercased needles; a chunk with any non-ASCII byte
  is tested line by line with the regex engine, because `-i`
  folds non-ASCII code points (long s for `s`, Kelvin sign for
  `k`) a byte search cannot see, so unicode/binary semantics
  are unchanged. Non-literal shapes are unchanged and still
  trail GNU on this corpus (anchored `^2026-12-27T03:` 478 vs
  96 ms, `ERROR.*timeout` 262 vs 138 ms, `-Ec 'ms=[0-9]{3}$'`
  604 vs 226 ms; `-v`/`-w` literals are covered by the next
  patch). `packaging/tools/patches/uu_grep-0.2.0-case-insensitive-literal.patch`
  reuses the alternation patch's literal parser; terminator/NUL
  needles and any regex syntax keep the regex path. A 7696-case
  differential against the before binary showed zero
  stdout/exit-code differences. Same drop/fail-closed rule as
  the patches above.
- **grep inverted and word-match literals take the substring
  fast path (local patch).** `-v` and `-w` were excluded from
  the literal fast path, so `grep -vc INFO` and `grep -wc error`
  ran one regex search per line. Measured 2026-12-27 on BITSoc
  over a 153 MB / 1.5M-line synthetic log (interleaved medians
  of 5, GNU grep 3.11, output identical before/after/GNU on
  every row; the corpus carries an `errors=` field on every
  line, so most `error` occurrences are non-word): `-vc INFO`
  364 ms before, 87 ms patched, GNU 112 ms; `-v` print
  505 -> 200 ms (GNU 214); `-vc ERROR` 280 -> 51 ms (GNU 78);
  `-v ERROR` print 633 -> 311 ms (GNU 303, still slightly
  slower); `-wc error` 1391 -> 97 ms (GNU 1274); `-w` print
  1433 -> 141 ms (GNU 1368); `-wc ERROR` 529 -> 43 ms (GNU
  101); `-wc timeout` 395 -> 38 ms (GNU 133); `-vwc error`
  1419 -> 106 ms (GNU 1281); `-ivc info` 701 -> 124 ms (GNU
  142); `-iwc error` 2371 -> 113 ms (GNU 5567); `-rvc` over a
  2000-file tree 40 -> 23 ms (GNU 21); `-rwc` 117 -> 24 ms
  (GNU 101). Matching lines are still found by substring scan;
  `-w` checks the bytes either side of each occurrence (every
  needle at the same position is tried), and `-v` selects the
  complement lines between matching lines. A chunk with any
  non-ASCII byte keeps the regex path under `-i`/`-w`, where
  folded code points and word-ness are the engine's table;
  plain `-v` needs no fallback. Anchored and `.*`-joined
  literals are covered by the next patch, and literal-plus-class
  shapes by the one after that.
  `packaging/tools/patches/uu_grep-0.2.0-invert-word-literal.patch`
  reuses the existing literal needles; terminator-bearing
  fixed-string needles and `-x`/`-o`/colour/context keep the
  ordinary path. A 24769-case differential against the before
  binary showed zero stdout/exit-code differences. Same
  drop/fail-closed rule as the patches above.
- **grep anchored and dotstar-joined literals take the
  substring fast path (local patch).** Anchored literals and
  required-literal sequences were excluded from the literal
  fast path, so `grep -c '^2026-12-27T03:'` and
  `grep -c 'ERROR.*timeout'` ran one regex search per line.
  Measured 2026-12-27 on BITSoc over a 126 MB / 1.5M-line
  synthetic log (interleaved medians of 5, GNU grep 3.11,
  output identical before/after/GNU on every row): anchored
  `-c` 182 ms before, 49 ms patched, GNU 87 ms; anchored print
  195 -> 70 ms (GNU 96); `-vc` anchored 228 -> 56 ms (GNU 90);
  `-ic` anchored 462 -> 75 ms (GNU 259); `-c 'ERROR.*timeout'`
  280 -> 39 ms (GNU 110); dotstar print 303 -> 51 ms (GNU
  120); `-vc` dotstar 327 -> 44 ms (GNU 118);
  `-ic 'error.*timeout'` 1438 -> 60 ms (GNU 312);
  `-c '^2026-12-27T03:.*ERROR'` 184 -> 50 ms (GNU 115);
  `-c 'ms=123$'` 185 -> 32 ms (GNU 138); `-rc` anchored over a
  2000-file tree 53 -> 23 ms (GNU 29); `-rc` dotstar 69 ->
  21 ms (GNU 19, still slightly slower). A pattern reducing to
  printable-ASCII literal segments joined by `.*`, with
  optional `^`/`$` anchors, is scanned by substring search on
  its longest segment and each candidate line verified exactly
  (segments in order, non-overlapping, anchors honoured); `-v`
  and `-i` reuse the existing complement/lowering machinery. A
  chunk with any non-ASCII byte keeps the regex path for
  multi-segment plans (the engine's `.` cannot consume a
  truncated UTF-8 lead byte) and under `-i`; anchored single
  segments are byte-exact on any input. `-w` with a sequence
  plan, alternation, classes, other quantifiers, empty
  segments and `-x`/`-o`/colour/context keep the ordinary
  path; class shapes are covered by the next patch.
  `packaging/tools/patches/uu_grep-0.2.0-anchored-dotstar-literal.patch`
  also fixes the non-ASCII fallback print driver dropping the
  line that reaches `-m`. A 44308-case differential against
  the before binary showed zero stdout/exit-code differences.
  Same drop/fail-closed rule as the patches above.
- **grep literal-plus-class shapes take the substring fast
  path (local patch).** Class shapes were excluded from the
  literal fast path, so `grep -Ec 'ms=[0-9]{3}$'` ran one regex
  search per line. Measured 2026-12-27 on BITSoc over a
  116 MB / 1.5M-line synthetic log (interleaved medians of 5,
  GNU grep 3.11, output identical before/after/GNU on every
  row; the corpus carries an `ms=NNN` suffix and an `errors=`
  field on every line, so a required-literal prefilter alone
  would candidate every line): `-Ec 'ms=[0-9]{3}$'` 521 ms
  before, 118 ms patched, GNU 284; print `ms=1[0-9]{2}$`
  283 -> 79 ms (GNU 195); `-vEc` 479 -> 119 ms (GNU 316);
  `-iEc 'MS=[0-9]{3}$'` 825 -> 144 ms (GNU 187);
  `-Ec 'ms=[0-9]+$'` 548 -> 106 ms (GNU 296);
  `-Ec 'errors=[0-9]+'` 453 -> 104 ms (GNU 269);
  `-Ec '^[0-9]{4}-[0-9]{2}-[0-9]{2}'` 436 -> 106 ms
  (GNU 159); `-Ec 'id=[0-9]{6}'` 536 -> 108 ms (GNU 230);
  `-Ec 'code=[A-Z]{2}[0-9]{2}'` 447 -> 101 ms (GNU 1814);
  `-Erc` over a 2000-file tree 47 -> 24 ms (GNU 32). A pattern
  reducing to printable-ASCII literal runs plus character-class
  atoms (bracket classes including POSIX names, Perl
  `\d`/`\s`/`\w`, BRE `\s`/`\S`; `{n}`/`{n,m}`/`{n,}`/`+`/`*`/`?`
  on class atoms only), with optional `^`/`$` anchors, is
  scanned by substring search on its longest literal run and
  each candidate line verified exactly atom by atom; `-v` and
  `-i` reuse the existing complement/lowering machinery. A
  chunk with any non-ASCII byte keeps the regex path for
  classes that can match non-ASCII code points (negated, most
  POSIX, `\d`/`\s`/`\w`) and under `-i`; positive explicit
  ASCII sets are byte-exact on any input. `-w` with a class
  plan, alternation, groups, dot, quantified literals, stacked
  or lazy quantifiers and `-x`/`-o`/colour/context keep the
  ordinary path; class shapes with no scanning literal were
  unchanged by this patch and are covered by the next one. No
  general faster-than-GNU claim beyond these measured
  workloads.
  `packaging/tools/patches/uu_grep-0.2.0-class-shape-literal.patch`.
  A 28394-case differential against the before binary showed
  zero stdout/stderr/exit-code differences, and zero
  stdout/exit-code differences against GNU grep 3.11 on the
  21382 GNU-compared cases. Same drop/fail-closed rule as the
  patches above.
- **grep no-literal and one-byte-literal class shapes take the
  fast path (local patch).** Class shapes with no scanning
  literal (`grep -Ec '[0-9]{3}$'`) or a one-byte literal
  (`grep -Ec 'x[0-9]+'`, `grep -Ec '[0-9]{4}-[0-9]{2}'`) still
  ran one regex search per line. Measured 2026-12-27 on BITSoc
  over a 143 MB / 1.5M-line synthetic log (interleaved medians
  of 5 under load, GNU grep 3.11, output identical
  before/after/GNU on every row): `-Ec '[0-9]{3}$'` 2176 ms
  before, 79 ms patched, GNU 344; `-vEc '[0-9]{3}$'` 2174 ->
  70 ms (GNU 347); `-Ec '[0-9]+$'` 2854 -> 78 ms (GNU 328);
  `-Ec '[A-Z]{4,5}'` 632 -> 114 ms (GNU 1609);
  `-Ec '[0-9]{3}'` 426 -> 68 ms (GNU 69);
  `-Ec '[A-Z]{2}[0-9]{2}'` 1856 -> 242 ms (GNU 2586);
  `-Ec '[0-9]{4}-[0-9]{2}'` 460 -> 92 ms (GNU 135);
  `-Ec 'x[0-9]+'` 474 -> 39 ms (GNU 93). A one-byte literal is
  scanned with `memchr` and each candidate verified as in the
  previous patch; with no literal, each line is verified
  directly, but only for fixed-length plans, a single class
  atom, and anchored multi-atom variable plans with disjoint
  adjacent class sets (greedy run counting from the anchor).
  Unanchored multi-atom variable shapes with no literal
  (`[A-Z]+[0-9]+`) are covered by a later patch, as are
  anchored ones with overlapping adjacent sets;
  `-w`/`-x`/`-o`/colour/context keep the ordinary path. Non-ASCII chunks keep the
  regex path for `-i`, for every POSIX class (the engine
  matches Arabic-Indic digits for `[[:digit:]]` and U+00A0
  for `[[:blank:]]`, probed), for negated and Perl classes,
  and for empty-matchable plans such as `[0-9]*$`. No general
  faster-than-GNU claim beyond these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-no-literal-class.patch`.
  A 12437-case differential against the before binary plus 184
  fuzz cases showed zero stdout/stderr/exit-code differences
  and zero new stdout/exit-code differences against GNU grep
  3.11 (843 pre-existing differences, all identical
  before/after, mostly binary/invalid-UTF-8 handling). Same
  drop/fail-closed rule as the patches above.
- **grep overlapping anchored class shapes take the fast path
  (local patch).** Anchored multi-atom class shapes whose
  adjacent sets overlap (`grep -Ec '[0-9]+[0-9]+$'`) still ran
  one regex search per line, and a literal primary with an
  overlapping variable side (`grep -Ec '=[0-9]+[0-9]+$'`)
  verified each candidate with an allocating DP. Measured
  2026-12-27 on BITSoc over a 149 MB / 1.5M-line synthetic log
  (interleaved medians under load, GNU grep 3.11, output
  identical before/after/GNU on every row): `-Ec
  '[0-9]+[0-9]+$'` 3669 ms before, 96 ms patched, GNU 303;
  `-vEc '[0-9]+[0-9]+$'` 3566 -> 96 ms (GNU 317); `-Ec
  '^[0-9]+[0-9]+$'` 1308 -> 69 ms (GNU 160); `-Ec
  '[0-9]*[0-9]+$'` 6796 -> 89 ms (GNU 330); `-Ec
  '=[0-9]+[0-9]+$'` 5908 -> 269 ms (GNU 289); `-iEc
  '[a-z]+[a-z]+$'` 10451 -> 84 ms (GNU 21923). An exact NFA
  subset simulation over per-atom repetition counts (u128
  mask, at most 127 states) scans from the anchored edge,
  stopping at accept under a single anchor or when the mask
  empties; either side of a literal primary with two or more
  variable atoms uses the same NFA instead of the DP.
  Unanchored multi-atom variable shapes (`[0-9]+[0-9]+` 481 ms
  vs GNU 68 at the time) are covered by the next patch;
  counts over the state bound (`[0-9]{200,}[0-9]+$` 2448 ms
  vs GNU 287, unchanged) keep the ordinary path, as do
  `-w`/`-x`/`-o`/colour/context; the
  non-ASCII chunk guards are unchanged. No general
  faster-than-GNU claim beyond these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-overlapping-anchored-class.patch`.
  A 12582-case differential against the before binary plus
  192 fuzz cases showed zero stdout/stderr/exit-code
  differences apart from 39 long-line cases where the before
  binary panicked on the regex retry limit and the patched
  binary answers as GNU does, and zero new stdout/exit-code
  differences against GNU grep 3.11 (698 pre-existing
  differences, identical before/after). Same drop/fail-closed
  rule as the patches above.
- **grep unanchored multi-atom class shapes take the fast path
  (local patch).** Unanchored multi-atom variable class shapes
  with no literal (`grep -Ec '[0-9]+[0-9]+'`,
  `grep -Ec '[A-Z]+[0-9]+'`) still ran one regex search per
  line. Measured 2026-12-27 on BITSoc over a 168 MB /
  1.5M-line synthetic log (interleaved medians of 5, GNU grep
  3.11, output identical before/after/GNU on every row):
  `-Ec '[0-9]+[0-9]+'` 503 ms before, 92 ms patched, GNU 80
  (near parity); `-vEc '[0-9]+[0-9]+'` 419 -> 81 ms (GNU 78);
  print 948 -> 499 ms (GNU 355, still trailing);
  `-Ec '[A-Z]+[0-9]+'` 527 -> 167 ms (GNU 988);
  `-Ec '[0-9]+[A-Z]+'` 876 -> 133 ms (GNU 2370); no-match
  `-Ec '[a-z]+[0-9]+'` 4716 -> 804 ms (GNU 16862);
  `-iEc '[a-z]+[a-z]+'` 1121 -> 270 ms (GNU 2364). The same
  exact NFA subset simulation as the previous patch (u128
  mask, at most 127 states) scans forwards with the initial
  state injected before each byte, so a match may start
  anywhere; overlapping and disjoint adjacent sets both take
  it, anchored disjoint shapes keep greedy run counting.
  Counts over the state bound (`[0-9]{200,}[0-9]+$` 2556 ms
  vs GNU 290 at the time) are covered by the next patch;
  `-w`/`-x`/`-o`/colour/context keep the ordinary path; the
  non-ASCII chunk guards
  are unchanged. No general faster-than-GNU claim beyond
  these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-unanchored-class-nfa.patch`.
  An 8910-case differential against the before binary plus
  80 fuzz cases and a 136717-check exhaustive oracle showed
  zero stdout/stderr/exit-code differences apart from 15
  chunk-boundary cases where the before binary timed out
  past 15 s on `-P '\w+\d+'` and the patched binary answers
  as GNU does, and zero new stdout/exit-code differences
  against GNU grep 3.11 (417 pre-existing differences,
  identical before/after). Same drop/fail-closed rule as the
  patches above.
- **grep large-count class shapes take the fast path (local
  patch).** Multi-atom variable class shapes whose repetition
  counts need more than 127 NFA states
  (`grep -Ec '[0-9]{200,}[0-9]+$'`,
  `grep -Ec '[A-Z]{200,}[0-9]+'`) still ran one regex search
  per line. Measured 2026-12-27 on BITSoc over a 123 MB /
  1.5M-line synthetic log (interleaved medians of 5, GNU grep
  3.11, output identical before/after/GNU on every row):
  `-Ec '[0-9]{200,}[0-9]+$'` 2207 ms before, 132 ms patched,
  GNU 235. The same exact NFA subset simulation as the
  previous patches now runs on a mask of one, two or four
  `u128` words (at most 127, 255 or 511 states, narrowest
  width that holds the plan), so anchored, unanchored and
  literal-primary-side shapes with large counts take it;
  counts over 511 states are covered by the next patch;
  `-w`/`-x`/`-o`/colour/context keep the ordinary path; the
  non-ASCII chunk guards are unchanged. No general
  faster-than-GNU claim beyond these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-large-count-class-nfa.patch`.
  A 6339-case differential against the before binary showed
  zero stdout/exit-code differences, and every difference
  against GNU grep 3.11 was already present before the patch.
  Same drop/fail-closed rule as the patches above.
- **grep unanchored large-count class shapes are prefiltered
  (local patch).** Unanchored multi-atom variable class
  shapes with a long minimum match
  (`grep -Ec '[0-9]{200,}[0-9]+'`) scanned every line byte
  by byte with NFA start-state injection, and counts over
  511 states (`[0-9]{600,}[0-9]+$`) still ran one regex
  search per line. Measured 2026-12-27 on BITSoc over a
  127 MB / 1.5M-line synthetic log (interleaved medians of
  5, GNU grep 3.11, output identical before/after/GNU on
  every row): `-Ec '[0-9]{200,}[0-9]+'` 1018 ms before,
  35 ms patched, GNU 247; `[0-9]{600,}[0-9]+` 2729 -> 36 ms
  (GNU 248); `[0-9]{600,}[0-9]+$` 2639 -> 369 ms (GNU 249,
  still trailing). A union-set run prefilter (every match
  byte belongs to some atom's set, so a match lies inside a
  maximal run of union bytes at least the minimum match
  length; only those runs reach the NFA) plus an eight-word
  NFA mask (at most 1023 states) decide these shapes
  exactly; counts over 1023 states keep the ordinary path
  except same-set shapes (next patch), as do
  `-w`/`-x`/`-o`/colour/context; the non-ASCII chunk
  guards are unchanged. No general faster-than-GNU claim
  beyond these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-unanchored-run-prefilter.patch`.
  A 35672-case differential against the before binary
  showed zero stdout/exit-code differences, and every
  difference against GNU grep 3.11 was already present
  before the patch. Same drop/fail-closed rule as the
  patches above.
- **grep same-set class shapes are decided by run length
  (local patch).** Multi-atom variable class shapes whose
  atoms all carry the identical byte set
  (`grep -Ec '[0-9]{600,}[0-9]+$'`, `'[0-9]{200,}[0-9]+'`)
  still ran the NFA step per byte from the anchored edge or
  over a qualifying run, and counts over 1023 states
  (`'[0-9]{1100,}[0-9]+$'`) kept one regex search per line.
  Measured 2026-12-27 on BITSoc over a 149 MB / 1.5M-line
  synthetic log and a 158 MB / 500k-line match corpus with
  a 220-digit run ending every line (interleaved medians
  of 5, GNU grep 3.11, output identical before/after/GNU
  on every row): `-Ec '[0-9]{600,}[0-9]+$'` 277 ms before,
  35 ms patched, GNU 263; match-corpus
  `'[0-9]{200,}[0-9]+'` 967 -> 254 ms, GNU 747;
  `'[0-9]{1100,}[0-9]+$'` 2819 -> 38 ms, GNU 268. The sum
  of identical-set atoms' count intervals is contiguous,
  so a match is exactly a run of set bytes reaching the
  total minimum at the anchored edge (or anywhere,
  unanchored), and a capped run-length count decides the
  line with no NFA at any repetition count; lines shorter
  than the minimum skip the scan. Sets are compared after
  `-i` folding and negation. Disjoint,
  overlapping-but-not-identical and literal-primary shapes
  keep their existing paths, non-identical counts over
  1023 states keep the ordinary path, as do
  `-w`/`-x`/`-o`/colour/context; the non-ASCII chunk
  guards are unchanged. No general faster-than-GNU claim
  beyond these measured workloads.
  `packaging/tools/patches/uu_grep-0.2.0-same-set-run-count.patch`.
  A 37440-case differential against the before binary
  showed zero stdout/exit-code differences apart from 12
  cases where the before binary timed out on the regex
  path and the patched binary answers as GNU does, and
  zero new differences against GNU grep 3.11. Same
  drop/fail-closed rule as the patches above.
- **grep option order matches GNU (local patch).** Competing
  spellings of one setting resolved by fixed priority instead of
  last occurrence: `grep -a -I` searched binary files as text,
  `grep -r -d skip` recursed, and `--no-group-separator
  --group-separator=XX` printed no separator. `--include`/
  `--exclude` were two sets applied only during recursive
  traversal, so `grep --exclude='*.txt' PATTERN file.txt` still
  searched the operand and a later `--include` could not
  re-include a file. They are now one ordered rule list (last
  matching rule decides; a file matching no rule is searched
  only when the first rule is an exclude), applied to
  command-line operands by base name or operand path and to
  traversed files by base name, with a missing or unreadable
  operand still an error; `-R` dereferencing stays set when a
  later `-r`/`-d` wins the directory mode, as in GNU. Measured
  2026-12-29 on BITSoc against GNU grep 3.11: 798-case
  differential (options, patterns, context, binary, `-z`,
  recursive, stdin, argument errors; stdout and exit code
  compared), 720 matching before, 765 after, 45 fixed, 0
  regressions. The 33 remaining differences are the
  `-P` engine (word-boundary classes, `hello**`, alternation
  order), BRE/ERE `[[:<:]]` not erroring, `-o` with context
  omitting the group separator and binary `-c` counting
  (both named above/below), invalid-UTF-8 files treated as
  binary, `-z` `$` matching before an embedded newline,
  long-option abbreviations and `-m -1` rejected, argument
  errors exiting 1 where GNU exits 2 (named below), and
  Unicode case folding of `ſ` under `LC_ALL=C`. Crate tests
  31 unit + 96 integration pass. Binary +20,304 B
  (2,240,784 -> 2,261,088, fat LTO).
  `packaging/tools/patches/uu_grep-0.2.0-option-order.patch`.
  Same drop/fail-closed rule as the patches above.
- **find `-newerXY`/`-anewer`/`-cnewer` compare the right times
  (local patch).** Upstream findutils 0.11.0 stored only the
  reference file's mtime and required both the candidate's X and
  Y times to beat it, so `-anewer`/`-cnewer` silently missed
  files accessed/changed after the reference was modified when
  their own mtime was older, and every `-newerXY` form with
  X != Y or Y != m compared the wrong pair; it also always
  followed a symlinked reference, where GNU stats the link under
  `-P` and its target under `-H`/`-L`, measured 2026-12-26 with
  controlled atime/mtime. `build-tools.sh` now builds findutils
  from the sha256-verified pinned .crate plus
  `packaging/tools/patches/findutils-0.11.0-newerxy.patch`
  (candidate X time strictly newer than reference Y time); the
  conformance gate checks `-anewer`/`-neweram`/`-cnewer`/
  `-newermm`. A `FINDUTILS_VERSION` bump without updating the
  patch/sha256 pin fails the build closed; drop the patch when
  a pin bump carries the fix upstream.
- **find output, glob and `-ls` speed (local patch).** Profiled
  2026-12-27 on BITSoc against GNU findutils 4.10 over a
  34,561-entry tree (medians of 15 interleaved runs, warm cache,
  output to /dev/null): traversal alone was at parity
  (`-false` 53 ms vs GNU 48 ms), but the printer flushed stdout
  after every entry (one write per matched file), `-name` globs
  ran through the oniguruma regex engine per entry, and `-ls`
  did uncached getpwuid/getgrgid plus strftime per line
  (884 ms vs GNU 235 ms).
  `packaging/tools/patches/findutils-0.11.0-find-speed.patch`
  buffers stdout in 64 KiB blocks off-terminal (line-buffered
  at a terminal, flushed before `-exec`/`-ok` and at the end of
  the walk; `-fprint`/`-fprintf`/`-fls` likewise), matches
  bracket-free globs natively (bracket and caseless non-ASCII
  patterns keep the regex path), and caches `-ls` owner names.
  After: `-name '*.txt'` 82 -> 62 ms (GNU 62 ms), default print
  85 -> 74 ms (GNU 52 ms), `-ls` 884 -> 189 ms (GNU 235 ms,
  faster on this workload), `-fprint` 96 -> 53 ms (GNU 46 ms).
  Still slower than GNU on plain print and metadata predicates
  (`-mtime` 130 ms vs GNU 92 ms; entries are lstat'ed by full
  path where GNU stats relative to the directory fd); no
  general faster-than-GNU claim. A 49-case differential against
  the unpatched binary was byte-identical in stdout and exit
  status; `-fprint` to a full device now reports once instead
  of once per entry, like GNU. Same drop/fail-closed rule as
  the patch above.
- **find time predicates, `-used`, `-warn`, `-printf %S` and
  `-ls` match GNU (local patch).** Measured 2026-12-29 on BITSoc
  against GNU findutils 4.10: `-daystart` ages were one day too
  small (yesterday's files matched `-daystart -mtime 0`, so a
  cleanup script keyed on it acts a day early), fractional time
  arguments (`-mtime 0.5`, `-mmin +60.5`) were rejected where GNU
  accepts them, the minute predicates used the day window instead
  of GNU's shifted one (a file modified 30 seconds ago matches
  `-mmin 1`), and `-used`, `-warn`/`-nowarn` and
  `-ignore_readdir_race`/`-noignore_readdir_race` were unknown
  predicates. `-printf %S` printed one decimal (`1365.3`) instead
  of C `%g` (`1365.33`, honouring precision and flags), `-ls` led
  every line with a space, printed character/block device sizes
  as `0` instead of major/minor, and left spaces, newlines and
  non-ASCII bytes in names unescaped where GNU backslash-escapes
  them; `-files0-from` reported an invalid zero-length name but
  exited 0. All fixed in
  `packaging/tools/patches/findutils-0.11.0-time-gnu.patch`,
  applied last by `build-tools.sh`; `-warn` emits the
  `-name`-pattern-with-`/` warning and `-ignore_readdir_race`
  ignores vanished non-starting-point entries. 438-case
  differential (predicates, actions, operators, symlink modes,
  errors; stdout and exit code compared, traversal sorted):
  341 matching before, 418 after, 77 fixed, 0 regressions. The
  20 remaining differences are `-regextype
  posix-egrep`/`posix-awk`/`gnu-awk` and `-printf %Z` (SELinux
  context) failing loudly, `--help`/`--version` text, and
  fixture inode/ctime columns that differ between the two
  fixture copies. No parity or speed claim. Same
  drop/fail-closed rule as the patches above.
- **`grep -c` on a binary file counts matching lines, not GNU's
  count.** Measured 2026-12-26: for a file whose one matching
  line holds two matches around a NUL, GNU `grep -c` prints 2
  and the pinned grep prints 1 (`-v -c` differs likewise);
  `grep -a -c` agrees with GNU and is the line count to use in
  scripts. Runs as a NOTE case in the conformance gate.
- **Some GNU find predicates are not implemented, and fail
  loudly.** Measured 2026-12-26 and 2026-12-29 against
  findutils 0.11.0: `-context` (SELinux) and `-D` (debug, before
  the paths) each exit 1 with `find: unknown predicate`,
  `-printf %Z` prints literally with a warning, and
  `-regextype posix-egrep`/`posix-awk`/`gnu-awk` exit 1 as an
  invalid regex type (the `emacs`, `grep`, `posix-basic` and
  `posix-extended` types match GNU) — never silently ignored, so
  a script using one fails visibly rather than searching wrong.
  The two awk regextypes run as NOTE cases in the conformance
  gate. `--help`/`--version` text is uutils', not GNU's.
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
  file 1 vs 2, tar unsupported flag 64; the grep `-R` exception
  is fixed by the local patch above). Scripts must key on exit
  codes, not message text — true
  with GNU too, stated here because it will bite someone diffing
  output.
- **Upstream unsafe is inventoried, not audited.**
  [pure-unsafe-ledger.md](pure-unsafe-ledger.md) records own/tree
  unsafe counts and C lines per pin for this set (oniguruma and
  zstd sized). Oxidation code stays zero-unsafe regardless; a
  line-by-line review of the exposed dependency unsafe is a beta
  gate, not an alpha claim.
