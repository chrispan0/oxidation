# Oxidation Pure: libc and base-system decision record

Canonical for the libc verdict and base-system inventory.
Direction and component status: [pure.md](pure.md). Docs map:
[README.md](README.md).

Status: 2.4.0-alpha Bronze, trunk-based. Pure replaces the appliance as
the final Oxidation: a fully Rust userspace on a well-kept Linux
kernel. The AlmaLinux/bootc appliance is a frozen donor of Rust
components only; no new appliance release prep. Incomplete Pure work
lands on main behind feature flags and main stays buildable.

This page is the libc/base-system decision record and inventory
(canonical Pure direction: [pure.md](pure.md)),
measured 2026-12-24 on the laptop (16 threads, builds capped at
4 cargo jobs, nice 15). Boot/init is Track A's; this track proves
the userspace that init will run.

## Verdict in one table

| Question | Answer |
|---|---|
| libc for Pure | **musl, static-pie binaries.** Proven below: every Oxidation crate, uutils coreutils, nushell and ntpd-rs build and run as static musl binaries today. |
| relibc (Redox Rust libc) | **Not now; re-evaluate on triggers, not hope.** It is the right long-term direction and the wrong foundation today (evidence below). |
| glibc | No. It is the appliance donor's libc; keeping it keeps NSS/dlopen plugin architecture and a C library the size of the rest of the base system combined. |
| Dynamic linking at all? | No for the base system. Static-pie everywhere removes the loader, library-path and ABI-skew failure classes. Third-party binaries are a package-format question for oxpkg, not a base-system one. |
| Is the userspace then 100% Rust? | No, and this page does not claim it. musl itself is C/asm, `ring` (under russh/rustls) contains C/asm, and PAM is still C. The inventory below names every remaining C component so the claim can be made precisely later. |

## Why musl wins today

Measured, not argued: the proof rootfs in this change is assembled
by `scripts/pure-build-rootfs.sh` from static-pie musl binaries and
smoke-tested standalone in a chroot by `scripts/pure-test-rootfs.sh`
(no host libc, no host `/usr`). Sizes from the 2026-12-24 build:

| Binary | Version / source | Stripped size | Linkage |
|---|---|---|---|
| oxidation-init | workspace | 967,448 B | static-pie musl |
| oxidation-ssh (russh) | workspace, russh 0.67.1 | 2,598,080 B | static-pie musl |
| oxidation-web | workspace | 1,045,248 B | static-pie musl |
| oxidation-agent | workspace | 803,776 B | static-pie musl |
| oxidation-log | workspace | 607,000 B | static-pie musl |
| oxctl / oxpkg | workspace | 832,256 / 787,168 B | static-pie musl |
| all 13 Oxidation binaries | workspace | about 11.2 MB total | static-pie musl |
| coreutils (uutils multicall, 105 applets + `[` alias) | 0.13.0, `feat_os_unix_musl` | 13,208,632 B | static-pie musl |
| brush (`/bin/sh`, login shell) | 0.5.0, commit `c10a4238` | 8,060,840 B | static-pie musl |
| nu (nushell, default features) | 0.118.0 | 83,625,648 B | static-pie musl |
| nu (trimmed: no dap/lsp/mcp/sqlite/plugin) | 0.118.0 | 60,571,424 B | static-pie musl |
| ntp-daemon (ntpd-rs) | 1.9.0 | 9,317,448 B | static-pie musl |
| sudo / su / visudo (sudo-rs) | 0.2.16, pam-login | 914,264 / 525,144 / 660,280 B | **dynamic** musl: needs libpam.so.0 (C), libgcc_s, ld-musl |

Proof rootfs (Oxidation + coreutils + trimmed nu + ntpd-rs):
91 MB on disk, 38,704,189 B tar.gz, chroot smoke tests pass
(nushell login command, structured pipeline, uutils cp/df,
oxidation-log, oxctl). Nushell is the size problem: default
features are 83.6 MB stripped (dap/lsp/mcp/sqlite/plugin/trash/ICU
data make it a platform, not a login shell) and even the trimmed
build is 60.6 MB, more than everything else in the rootfs
combined. That cost buys a structured-data shell; whether it is
worth it against a small POSIX shell (brush) plus nushell as an
optional package is decision 1 below. Nushell also panics without
/proc mounted (current_exe), so init must mount proc before any
login shell starts.

Build notes that matter for reproducibility:

- Oxidation crates build for `x86_64-unknown-linux-musl` with plain
  rustup std, except anything pulling in `ring` (oxidation-ssh,
  telemetry rustls feature): ring compiles C/asm and needs a musl
  C compiler (`x86_64-linux-musl-gcc`), absent on the Fedora
  laptop. The proof used a `rust:alpine` builder container; Pure
  CI needs the same pinned builder or a musl cross toolchain.
- uutils coreutils default features give only 78 applets (no df,
  stat, install, id, timeout...). The full Unix set is
  `--features feat_os_unix_musl` (105 applets listed by
  `coreutils --list`, plus the `[` test alias the builders link:
  106 applet names). The plain `unix` feature fails on static
  musl: stdbuf's cdylib cannot build for the target. stdbuf is
  therefore absent in Pure, same as the appliance's holdback,
  for a harder reason.
- **Coreutils scope decision (2026-12-24): ship the full
  feat_os_unix_musl set as one multicall binary, symlinked per
  applet.** The rest of the GNU-tool family (findutils, grep,
  sed, awk, tar) joined the base image on 2026-12-25 as its own
  pinned, budgeted set (docs/pure-tools.md). A reduced
  67-applet build (script/admin essentials: cp/mv/rm/df, ls, cat,
  chmod/chown, mkdir, test, sort, date, stat, sha256sum, ...)
  was measured on the BITSoc builder at 11,586,488 B stripped
  against 13,208,632 B for the full set: dropping 38 applets
  saves 1,622,144 B (12%), because clap/uucore dominate the
  multicall. That is not worth breaking scripts that call
  chgrp, cksum, expand, fold, link, mkfifo, nice, nohup,
  printenv, shred, stty, users, who and friends. Size budgets
  enforced by both rootfs builders (installed, stripped):
  coreutils 14,000,000 B, brush 10,000,000 B; a breach fails the
  build. Pinned builds: `packaging/coreutils/build-coreutils.sh`,
  `packaging/brush/build-brush.sh`; both builders build them by
  default when no prebuilt binary is supplied, and the CI
  alpha-artifacts workflow does the same.
- **sort GNU differential (2026-12-27, BITSoc, host GNU sort 9.6
  vs the pinned 0.13.0 multicall):** 271 cases (keys and key
  modifiers, numeric/human/general/month/version, `-c`/`-C`,
  `-m`, `-u`, `-s`, `-z`, `--files0-from`, `-o`, random,
  `--parallel`, buffer/compress, missing/unreadable/directory
  operands, binary/CRLF/non-UTF-8, obsolescent keys under every
  `_POSIX2_VERSION` form), stdout, exit code and resulting files
  compared exactly. 250/271 identical before the local patch
  below, 265/271 after it. The silently-wrong results found and
  fixed (`packaging/coreutils/patches/uu_sort-0.13.0-gnu-legacy-
  parallel-random.patch`, same pinned-.crate pattern as uu_id):
  a lone legacy `+POS` was always a key, so `sort +1n` sorted
  stdin and silently dropped a file named `+1n` where GNU reads
  it as a file operand in modern mode (unset/`200112`; the
  `+POS1 -POS2` pair is always a key, and a lone `+POS` is a key
  only for a set `_POSIX2_VERSION` outside `[200112, 200809)`);
  `--parallel=999999` hung spawning threads where GNU clamps
  (now clamped to the machine); `--random-source` gave a
  foldhash permutation instead of GNU's md5(salt||key) digest
  order, so a pinned seed did not reproduce GNU's shuffle (now
  exact, md-5 already in the tree for md5sum); and a write error
  (`-o /dev/full`) exited 1 instead of GNU's 2. The conformance
  gate checks each fix. Remaining differences are loud or
  cosmetic: `--help`/`--version` text, a missing `-k` value
  exits 1 where GNU exits 2, and `--compress-program` only
  engages once input actually spills past the buffer floor, so
  a failing program on small input is never run (output is
  still correct; on spilling input it errors like GNU). No
  other silently-wrong sort result remains in this corpus; that
  is a measured statement about these 271 cases, not a GNU
  parity claim. The other applets got their differential on
  2026-12-29 (next bullet).
- **coreutils common-tools GNU differential (2026-12-29,
  BITSoc, host GNU coreutils 9.6 vs the pinned 0.13.0
  multicall):** 798 cases across the script-common applets
  (ls/cp/mv/rm/mkdir/rmdir/cat/head/tail/wc/uniq/cut/tr/date/
  env/printf/echo/test/touch/ln/chmod/chown/readlink/basename/
  dirname/seq/tee/install/tac/nl/paste/join/comm/expand/fold/
  od/base64/expr/dd/truncate/mktemp/numfmt/factor/hashes/split/
  du/stat/df/id/uname/timeout/nice/link/unlink/mkfifo/fmt/pr/
  sort/sleep/yes and friends), stdout, stderr, exit code and
  the resulting tree (mode, old mtimes, contents, link targets,
  link counts) compared exactly, plus a cross-device probe
  (tmpfs to disk). 730/798 identical before the local patches
  below, 733/798 after, 0 regressions; most of the remaining
  65 are volatile by construction (inode numbers, dd timing,
  mktemp randomness, birth times, environment contents),
  help/error wording, the program-name prefix in messages, or
  applets Pure does not ship (`rev` is util-linux; `runcon`/
  `chcon`/`stdbuf` are the named exclusions above). The
  silently-wrong cluster found and fixed was preservation:
  cross-device `mv` reset every timestamp to the move time
  (file, directory tree, symlink, fifo -- the known issue
  below, now fixed by
  `packaging/coreutils/patches/uu_mv-0.13.0-cross-device-
  preserve.patch`, same pinned-.crate pattern), created fifos
  with a umask mode instead of the source mode, and expanded
  sparse files to full size (a 10 MiB sparse file landed as
  10 MiB of real blocks; GNU keeps the holes, and now so does
  the fallback, via SEEK_DATA/SEEK_HOLE extents); and
  `cp --backup` copied the destination to the backup path
  (backup mtime reset to the copy time) and overwrote the
  destination in place, keeping its old mode and inode -- so
  other hard links to the destination saw the new contents --
  where GNU renames the destination to the backup and creates
  the destination fresh with the source mode (backup hunks in
  the uu_cp patch). The conformance gate checks the cp backup
  and mv preservation cases. Remaining measured differences
  worth naming: `--strip-trailing-slashes` on a symlink to a
  directory (`cp -r` copies the link where GNU copies the
  contents; `mv` moves the link where GNU errors), `od -w 8`
  and `pr -s '|'` consume the next argument where GNU treats
  it as a file operand (short options with optional attached
  values), `nproc --all` reports the affinity count instead of
  installed processors, `uname -a` ends `Linux` where GNU
  prints `GNU/Linux`, `cp -rs` reports only the first
  relative-symlink error, `cp -v -r` traversal order differs,
  and `rm -rf linkdir/` exits 1 where GNU exits 0. No parity
  claim: this is a measured statement about these 798 cases
  plus the cross-device probe.
- sudo-rs static-musl link fails: Alpine ships no static libpam.
  The dynamic-musl build above is the proof of the PAM gap: sudo
  is the one base binary that cannot be static today.
- Parallel builder containers sharing one cargo-home volume via
  SELinux `:Z` relabeling break each other's access; run builders
  sequentially or give each its own volume.

What musl gives Pure as a final architecture, not a stopgap:

- **A stable, boring ABI.** musl's ABI is the Linux syscall ABI plus
  a POSIX C API that has been stable for over a decade; static
  binaries do not depend on it at runtime at all. A Pure binary built
  today runs on any future Pure kernel of the same architecture.
  There is no symbol-versioning treadmill (glibc) and no unstable
  ABI (relibc, below).
- **Static linking is the design center.** No NSS modules, no
  locale `.so` plugins, no gconv modules: nothing breaks when libc
  is linked in. That is what makes the rootfs a tarball of
  self-contained binaries instead of a library-dependency graph.
- **The Rust ecosystem already targets it.** `x86_64-unknown-linux-musl`
  is a tier-2 rustup target with prebuilt std (musl 1.2.5 since
  Rust 1.93); Alpine, Void-musl and postmarketOS prove a whole
  distribution can live on it; crates.io CI commonly tests musl.
  Pure inherits that ecosystem instead of forking it.
- **Small enough to audit the boundary.** musl is roughly 100k lines
  of C/asm against glibc's several million. It is still C, and the
  honest long-term goal is replacing it; it is a much smaller C
  surface to carry meanwhile.
- **Maintenance risk is known and bounded.** musl is maintained by
  Rich Felker plus a small community; the bus factor is openly
  discussed and unresolved. Mitigation for Pure: static linking
  means a musl stall does not strand installed systems, the codebase
  is small enough to fork if forced, and Alpine/Void share the
  maintenance load. This risk is real and is the main reason relibc
  stays on the re-evaluation list.

What musl costs, stated plainly:

- **No NSS.** User/group/host lookup is files plus the built-in DNS
  resolver only. LDAP/SSSD-style enterprise identity cannot be
  plugged in; if Pure needs it, it is a Rust identity service of our
  own, not a module. For a server appliance with local accounts and
  SSH keys this is acceptable; it is a real ceiling for enterprise
  directory integration and should be a conscious product decision.
- **Resolver behavior differs from glibc** (parallel queries, search
  domain handling, no `ndots` surprises are still possible in
  Kubernetes-style environments). Rust code using `std` gets musl's
  resolver via `getaddrinfo`; code that needs control should use a
  Rust resolver (hickory) instead of libc.
- **Locale is C/C.UTF-8 only** by default. Sorting, collation and
  messages in other locales need Rust-side i18n (fluent/ICU4X),
  which is where Pure wants that logic anyway.
- **No `libcrypt` extras, no iconv plugin set, smaller default
  thread stacks, mallocng performance profile differs from glibc.**
  Each has bitten real ports; none blocks the components below.
- **C remains in the TCB**: musl itself, `ring`'s C/asm primitives,
  and Linux-PAM until the auth gap below is closed.

## Why relibc is not the foundation yet

relibc is a Rust implementation of the C library from the Redox
project, with Linux and Redox backends. It is actively developed
(commits in December 2026) and it is where a fully Rust userspace
eventually wants to be. Measured against Pure's needs on
2026-12-24 (relibc master `2ba4bb1`, 2026-12-23):

- **No upstream Rust target.** `rustc --print target-list` has
  `x86_64-unknown-redox` (the Redox OS) and the musl targets, but
  no `x86_64-unknown-linux-relibc`. relibc's own build config
  expects a custom `x86_64-linux-relibc-gcc` cross toolchain and a
  pinned nightly (`nightly-2026-05-24`). Building Rust `std`
  against relibc on Linux means maintaining a forked/custom rustc
  or build-std pipeline ourselves. That is a compiler-team-sized
  commitment landing on a one-person project.
- **ABI explicitly unstable.** Redox's own documentation says
  relibc's ABI stays unstable while it is under heavy development,
  stabilizing with Redox 1.0. Pure would be building its final
  architecture on an ABI its authors tell us will move.
- **It is not unsafe-free either.** 65k lines of Rust with about
  2,400 `unsafe` blocks and 60 `unimplemented!`/`todo!` sites at
  the measured commit, plus a small amount of C. That is normal
  for a libc (the boundary is unsafe by nature), but it removes
  the "swap musl for relibc and the C/unsafe problem disappears"
  argument: the win is memory-safety of implementation, not
  elimination of the unsafe boundary, and it arrives with far less
  POSIX mileage than musl.
- **Ecosystem cost.** Every crate with a C dependency, every
  `build.rs` that probes libc, and every prebuilt artifact assumes
  glibc or musl. On relibc, Pure becomes the integration tester for
  the whole dependency tree, forever, alone.

Re-evaluation triggers (any one reopens the decision; checked
every six months, next check 2027-06):

1. `*-linux-relibc` (or equivalent) lands in upstream rustc with
   prebuilt or build-std-supported std.
2. Redox 1.0 ships and relibc declares a stable ABI.
3. relibc's Linux backend passes a POSIX conformance suite Pure
   can run in CI, and at least one other Linux distribution or
   major project ships on it.
4. musl maintenance actually stalls (no release/security response
   for 12+ months), forcing a fork-or-move decision.

Until then: musl static, with the libc boundary kept thin (rustix
and std APIs, no direct musl-isms in Oxidation code) so a future
relibc move is a target change, not a rewrite.

## Base-system inventory

Status key: **proven** = built static-musl and run in the proof
rootfs in this change; **exists** = upstream Rust implementation
available, not yet integrated/proven here; **gap** = no adequate
Rust implementation, own crate or upstream work needed.

| Component | Rust implementation | Status | Gap / note |
|---|---|---|---|
| PID 1 / service supervision | oxidation-init (donor) | exists | Track A owns boot, timers scheduling, device events. Timer units parse/validate today; scheduling is unimplemented. |
| Core utilities | uutils coreutils 0.13.0 | proven | Including cp/mv/rm/df; differential results below. Ubuntu 26.10 ships uutils for all 105 tools; upstream 0.13 passes ~97% of executed GNU tests. |
| find/xargs, grep | uutils findutils 0.11.0, uutils grep 0.2.0 | proven | Shipped in alpha rootfs by default (2026-12-25, docs/pure-tools.md). oniguruma (C) is an unconditional dependency at these pins: named exception, statically linked, needs a musl C compiler to build. diffutils still not shipped. |
| sed / awk | uutils sed 0.3.0, hakuxyz awk 0.1.2 | proven (alpha) | Shipped 2026-12-25 (docs/pure-tools.md). sed `\U` case conversion broken upstream; awk is hakuxyz, not uutils awk (panicked on printf/split/gsub/getline at the evaluated rev). POSIX surface is the contract, no gawk claim. |
| tar | uutils tar git `c7d45d2` (no crates.io release) | proven (alpha subset) | Shipped 2026-12-25 (docs/pure-tools.md). zstd (C, zstd-sys) is a named exception; gzip via flate2/zlib-rs (Rust). No `-C`/`-J`/bzip2 yet. |
| Login shell | brush 0.5.0 as `/bin/sh` | proven | Console (after oxsh password auth) and SSH login shell, boot-proof asserted. nushell 0.118.0 remains an optional interactive shell, not the login shell: it is not POSIX and costs 60+ MB trimmed. |
| `/bin/sh` (POSIX) | brush (Rust POSIX/bash-compatible shell) | proven | Chris chose brush as /bin/sh and login shell. Both builders ship it by default (pinned build when no prebuilt binary is supplied; tarball assembler requires `--brush` and fails closed); oxsh is the authenticator and explicit fallback only. Conformance gate PASS on build host, in chroot rootfs, and in the booted VM. Upstream unsafe inventoried in pure-unsafe-ledger.md; Oxidation code stays zero-unsafe. |
| sudo / su / visudo | sudo-rs 0.2.16 | proven with C caveat | Builds for musl but links Linux-PAM (C) and its modules are dlopen'ed C. See auth row. |
| Authentication (PAM) | none | **gap** | The biggest remaining C block after musl/ring. Options: (a) own Rust auth service: shadow verification (sha512crypt/yescrypt via RustCrypto), faillock-style rate limiting, session setup in init; patch sudo-rs/oxidation-ssh to call it instead of libpam. (b) Keep Linux-PAM musl build as a named exception. (a) is the Pure answer; it is a security-critical crate and needs its own design + audit. |
| User/group management | uutils shadow (beta: useradd/passwd/groupadd) | exists (beta) | passwd/shadow file handling must be atomic, locked, and audited. oxidation-firstboot currently shells out to useradd/passwd; Pure replaces that. Evaluate uutils shadow vs own crate in oxidation-agent. |
| Time sync | ntpd-rs 1.9.0 (`ntpd` crate) | proven | NTS support included. Needs CAP_SYS_TIME service setup from init. |
| TLS | rustls 0.23 + ring | proven | ring contains C/asm primitives; that is the crypto TCB exception. Pure-Rust provider (RustCrypto) exists via rustls provider API but with weaker audit/performance story; revisit yearly. CA roots: webpki-roots compiled in or a data bundle; no OpenSSL anywhere. |
| SSH server | oxidation-ssh (russh 0.67.1) | proven | Donor beta; PAM/password auth, privilege separation and audit logging are the known gaps (see ssh-russh-beta.md). Key-only auth avoids the PAM gap. |
| Logging | oxidation-log (viewer) + init journal sink | gap | Viewer reads journalctl formats; there is no journald replacement: storage, rotation, indexing, query and the `/dev/log` syslog socket are unimplemented. Own crate needed (append-only structured log + oxidation-log query is the natural shape). |
| Timers / cron | oxidation-init timer units | gap | Parsing/validation exists; scheduling, calendar expressions, persistent catch-up do not. Implement in init; no separate cron daemon. |
| Device management | devtmpfs (kernel) + own uevent listener | gap | devtmpfs gives nodes; permissions, symlinks (/dev/disk/by-*), module loading and hotplug policy need a small Rust uevent (NETLINK_KOBJECT_UEVENT) listener in init or its own crate. udev rules compatibility is explicitly not a goal; Pure ships its own policy. Firmware loading is kernel+files, fine. |
| util-linux (mount, lsblk, dmesg, agetty/login, fdisk) | uutils util-linux | exists (in progress) | mount/umount, login/getty are the critical ones. init can mount early filesystems itself via rustix; interactive login needs getty+login+auth (see PAM gap). |
| procps (ps, top, free) | uutils procps | exists (in progress) | bottom (btm) already proven in the appliance as a top replacement. |
| Networking (DHCP, DNS, link config) | none integrated | gap | Other track owns network stack; base needs DHCP client and resolver config in Rust (hickory for DNS; DHCP crate or own). NetworkManager/systemd-networkd are C and stay out. |
| Filesystem tools (mkfs/fsck) | per-filesystem | gap | ext4/xfs/btrfs tools are C and huge. Pure answer: pick filesystems whose tooling story is acceptable (e.g. btrfs/zfs send-receive model, or accept mkfs-only at install time from the installer environment, fsck in initramfs). Needs a filesystem decision, not just a tool port. |
| SELinux userspace | rsguard (pure-Rust libselinux reimplementation) | exists, unevaluated | See SELinux section. Policy compiler (checkpolicy), semanage/libsemanage and policycoreutils remain C/Python. |
| Audit | none | gap | auditd/auditctl are C. Kernel audit netlink can be consumed by a Rust daemon; rule loading is netlink too. Own crate if audit is a requirement. |
| Package management | oxpkg (donor) | exists | Static binaries make packages simple tarballs; signing/rollback model is oxpkg's existing design. |
| CA certificates / tzdata / locale data | data files | exists | Data, not code: ship Mozilla bundle + tzdata as versioned data packages. musl locale is C.UTF-8; app i18n via fluent/ICU4X. |
| Editor / pager / misc | helix, bat, ripgrep, fd (appliance-proven) | exists | All Rust, all musl-buildable; size budget decides what ships. |

## cp/mv/rm/df: the four the appliance held back

The appliance kept GNU cp/mv/rm/df (SELinux-context and edge-case
risk, following Ubuntu's earlier call). Ubuntu 26.10 (Oct 2026)
moved all four to uutils 0.12 after the Zellic audit rounds and
TOCTOU fixes; upstream is now 0.13.0. For Pure there is no GNU
fallback, so the question is what breaks. `scripts/pure-test-rootfs.sh`
runs a differential suite against host GNU; results from
2026-12-24:

26 of 27 cases identical (exit code, stdout/stderr, resulting
tree metadata): cp -a/-r/-aL/--reflink=auto/-n/-t, mv, mv -n,
rm -rf and error paths, df -P/-m/--output and nonexistent path,
install -D, date -d, timeout, md5sum -c, sort -n, stat -c.
Differences found:

- `cp --parents` to a non-directory: same exit code and message,
  GNU adds a "Try cp --help" line uutils omits. Cosmetic.
- **Cross-filesystem `mv` resets mtime** (tmpfs to disk: GNU
  preserves 2020-01-02, uutils stamps now). Reproduced here; this
  was the known upstream issue class from Ubuntu's rollout and it
  breaks `find -mtime` cleanup patterns. Fixed locally
  2026-12-29 (uu_mv patch above: timestamps, fifo mode and
  sparse holes preserved across devices); the workaround was
  `cp -a` + `rm`, which preserved mtime in this suite.
- `cp -Z` (SELinux context) behaved identically here only because
  neither side could set a context in the test environment. That
  reading was too kind: on an enforcing system the shipped build
  exited 0 having set nothing (see the SELinux gap update below);
  a bare `-Z` now fails closed, and explicit/preserved contexts
  work via the security.selinux xattr.
- In a chroot where `/` is not a mount-table entry, uutils `df /`
  reports "no file systems processed" (the June 2026 Ubuntu df
  regression class). The same happens on the initramfs root
  itself (reproduced in the 2026-12-24 QEMU boot proof: `df -P /`
  fails, `df -P /tmp` works) because uutils filters the dummy
  rootfs mount. On an installed ext4 slot root df works. Until
  upstream or init fixes the rootfs case, scripts should df a
  real mount (`/tmp`, `/var`, the slot root), not `/` on
  initramfs boots.

Known upstream issue classes to keep testing (from Ubuntu's
rollout): cross-filesystem `mv` resetting mtime, `cp -a` combined
with `-L` recursion, `df` on empty/odd mount tables, `df -m`
acceptance, TOCTOU races in tree-walking tools. SELinux context
preservation (`--preserve=context`) no longer depends on the
coreutils `selinux` feature: the local uu_cp patch copies the
security.selinux xattr directly (below). A bare `cp -Z` default
context still waits on the rsguard evaluation below and fails
closed until then.

## SELinux gap

The kernel LSM stays; SELinux enforcement itself is kernel code
and Pure keeps it. The gap is userspace:

- **libselinux** (C): context get/set, file labeling
  (file_contexts), restorecon, AVC, policy loading from init.
  `rsguard` is a new pure-Rust reimplementation tracking
  libselinux 3.12 (contexts, AVC, booleans, enforcing mode,
  policy load, file_contexts labeling + restorecon, via rustix,
  no PCRE2). It still uses libc for fnmatch/user/group lookup/
  syslog. Unevaluated by us: maturity, audit status and test
  coverage are unknown. The `selinux` crate is only bindings to
  the C library and does not close the gap.
- **Policy toolchain** (C/Python): checkpolicy (policy compiler),
  libsemanage/semanage, policycoreutils (restorecon/setfiles
  front-ends, semodule), setools (analysis). No Rust equivalents.
  Pure options: compile policy at build time on the build host
  (toolchain never ships in the rootfs; the shipped artifact is a
  binary policy + file_contexts), and write the small runtime
  tools (restorecon/setfiles/getenforce/setenforce/semodule-load)
  in Rust on top of rsguard or our own selinuxfs code. Runtime
  policy *management* (semanage fcontext edits on a live system)
  is the part that would need real work; an image-based Pure may
  not need it at all.
- **Policy content**: the appliance reuses EL10 targeted policy
  types (sudo_exec_t, chronyd_t, ...). Pure needs its own policy
  written for its own domains; that is a policy-authoring project,
  not a port, and it gates any enforcing-mode claim.

Update (2026-12-25): that paragraph is superseded. Pure now
has its own policy (`selinux/pure/policy.conf`), loaded by
PID 1 with own selinuxfs code and no libselinux in the image;
alpha tries enforcing with a documented permissive fallback,
and the zero-AVC enforcing soak is the beta gate. The claim
is "enforcing-try with permissive fallback", not unqualified
enforcing ([pure-selinux-gates.md](pure-selinux-gates.md)).
The timeline table below is the 2026-12-24 proposal and is
superseded where it disagrees with [pure.md](pure.md).

One piece of the gap is closed without libselinux (2026-12-26):
`id -Z` and plain `id`'s `context=` suffix. The shipped
feat_os_unix_musl coreutils build cannot link the C libselinux
the upstream `selinux` feature needs, so `id -Z` used to exit 1
with "--context (-Z) works only on an SELinux/SMACK-enabled
kernel" even on an enforcing Pure system. A local uu_id patch
(`packaging/coreutils/patches/uu_id-0.13.0-procfs-context.patch`,
applied by `packaging/coreutils/build-coreutils.sh`) reads the
process context from `/proc/self/attr/current` -- which is all
getcon(3) does -- gated on an selinuxfs/smackfs mount the way
libselinux's is_selinux_enabled() gates, so LSM-less systems
keep the honest error. The SELinux gate checks `id -Z` in the
guest.

More of the gap closed the same way (2026-12-27), because the
remaining options were not merely unavailable but silently
wrong on an enforcing system (measured against GNU on an
enforcing host): shipped `ls -Z` printed `?` for every file and
exited 0, `ls -l` never showed the `.` context marker, bare
`cp -Z` exited 0 having set nothing (the destination kept its
creation-time label, not the default-context label GNU sets),
and `cp --context=CTX` warned "ignoring --context" and copied
anyway, exit 0. (`cp --preserve=context` at least errored
honestly.) getfilecon/setfilecon are getxattr/setxattr of
`security.selinux`, so local uu_ls/uu_cp patches
(`packaging/coreutils/patches/uu_ls-*-selinux-xattr.patch`,
`uu_cp-*-selinux-xattr.patch`, helpers in the uucore patch)
read/write that xattr directly, gated on selinuxfs being
mounted like libselinux's is_selinux_enabled(): `ls -Z`/`ls -l`
show the real context, `cp --context=CTX` sets it
(kernel-validated), and `cp --preserve=context` / `-a` copy it.
A bare `cp -Z`/`--context` asks for the destination's *default*
context, which is a file_contexts/matchpathcon lookup -- real
libselinux/rsguard territory -- so it now fails closed with an
explicit error before copying, instead of silently leaving the
creation label. The SELinux gate checks `ls -Z` and the bare
`cp -Z` refusal in the guest.

stat/du got the same treatment (2026-12-27) after a GNU
differential of uniq/cut/stat/du/date (376 cases against GNU
coreutils 9.6 on an enforcing host; uniq 83/83 and cut 72/72
already identical): shipped `stat` printed "unsupported for
this operating system" for `%C`, omitted the `Context:` line
and the terse context field GNU prints when SELinux is
enabled, always claimed birth time unknown for `%w`/`%W`
(std `created()` is unsupported on Linux; statx `stx_btime`
is not), and quoted `%N`/terse/statfs names unlike GNU.
Local uu_stat patch
(`packaging/coreutils/patches/uu_stat-*-selinux-birth-quoting.patch`)
reads the context via the same `security.selinux` xattr
helper as ls/cp and birth time via statx; `du --time=birth`/
`creation`, which GNU rejects and uutils accepted while
printing `???` for every entry, is now rejected like GNU
(uu_du patch). After: stat 64/64, du 72/72 identical to GNU
in that corpus. The last two date cases closed the same day
(uu_date patch): `@253402300799` (9999-12-31 23:59:59 UTC) was
rejected because jiff's timestamp maximum is 9999-12-30 22:00 UTC
and the parser's extended-year fallback does not run for @-forms,
so pure @-inputs past that maximum now use the extended-year
formatter; and `TZ=Bogus/Zone` printed `UTC` for `%Z` where glibc
falls back to a POSIX rule keeping the leading name at a zero
offset (`Bogus +0000`), which uu_date now reproduces for any TZ
naming no zoneinfo file and no complete POSIX rule. Date is
85/85 in that corpus after the patch (376/376 overall). The
same uu_date patch also covers historical LMT offsets with a
seconds component (e.g. America/Toronto -05:17:32 before 1895):
jiff renders the seconds in every `%z` spelling (`-051732`),
where GNU truncates them except in `%::z`/`%:::z` (`-0517`,
`-05:17`, `-05:17:32`); uu_date now renders the `%z` family
itself, GNU padding flags included (which also zero-pads
`%+10z` like GNU instead of space-padding it).

Still waiting on libselinux/rsguard, and not shipped at all
(command not found, not silently wrong): `chcon`, `runcon`
(uutils applets exist but hard-depend on the C libselinux
bindings, so feat_os_unix_musl excludes them), `getenforce`,
`sestatus`, `setenforce`, restorecon and file labeling. For the
enforcing mode today: `oxctl status` or
`cat /sys/fs/selinux/enforce`.

## Unsafe audit (2026-12-24)

Method: grep counts of `unsafe` blocks/fns in source (not
cargo-geiger; geiger's dependency walk is the follow-up for CI).
Oxidation code is under workspace `unsafe_code = "deny"`.

| Component | `unsafe` blocks | `unsafe fn/impl/trait` | Note |
|---|---|---|---|
| Oxidation workspace crates | 0 | 0 | `unsafe_code = "deny"`, no exceptions; grep hits are strings/comments only |
| russh 0.67.1 | 0 | 0 | |
| rustls 0.23.49 | 0 | 0 | |
| uutils uu_* crates (108) + uucore | 114 + 127 | - + 6 | mostly syscall wrappers |
| ring 0.17.14 (Rust side) | 182 | 16 | plus about 151k lines of C/asm/headers in the crate |
| rustix 1.1.6 | 1,067 | 535 | the syscall boundary; most is per-syscall wrappers |
| tokio 1.55.0 | 771 | 342 | runtime internals |
| relibc (for comparison) | about 2,400 | 369 | 65k lines Rust, 60 unimplemented sites, small C residue |
| musl | n/a (C) | n/a | about 100k lines C/asm; the libc TCB Pure carries until relibc triggers fire |

Reading: Oxidation's own code is zero-unsafe and stays that way.
The unsafe that remains lives at syscall/crypto/libc boundaries in
dependencies (rustix, tokio, russh, ring's Rust side) and inside
musl/ring C. Pure's rule: no new unsafe in Oxidation crates;
dependency unsafe is inventoried per release and minimized by
feature selection (e.g. russh minimal profile already does this).

## Timeline (proposed, gated by criteria)

Dates are planning targets from 2026-12-24; the gate criteria are
the commitment, the dates move if criteria slip.

| Phase | Target | Gate criteria |
|---|---|---|
| Alpha rootfs (this change) | Dec 2026 | Static musl rootfs tarball; chroot proof; cp/mv/rm/df differential inventory; libc verdict recorded. Done when this lands on main. |
| Alpha VM | Jan-Feb 2027 | Track A init boots the Pure rootfs in QEMU to a nushell login on console; oxidation-ssh key login; ntpd-rs sync; uutils findutils/grep/diffutils added; /bin/sh decision made (brush or nushell-only). |
| Beta (2.0 Bronze) | Mar-Apr 2027 | Installer lays down Pure rootfs; user management + auth design implemented (Rust auth service or named PAM exception); logging storage/rotation; timer scheduling in init; uevent device policy; DHCP/DNS; update/rollback via oxpkg on Pure. |
| Beta hardening | May-Jun 2027 | SELinux: rsguard evaluated, Pure policy drafted, permissive soak in VM; unsafe inventory in CI; reproducible rootfs builds; security review of auth + setuid surface. |
| Final 2.0 | Late 2027 | Enforcing SELinux or an explicit documented decision not to; filesystem tooling story closed; upgrade path from beta proven; docs claim only what is measured. |
| relibc re-evaluation | 2027-06, then every 6 months | Check the four triggers above; a trigger firing starts a time-boxed spike (build oxidation-init + coreutils on linux-relibc), not an automatic switch. |

relibc risk dates, explicitly: betting on relibc before a trigger
fires risks (a) owning a rustc fork from day one, (b) an ABI break
at Redox 1.0 forcing a flag-day rebuild of every package, and
(c) discovering POSIX gaps (the 60 unimplemented sites are the
visible part) in production paths like pthread cancellation or
resolver behavior. The cost of waiting is bounded: musl static
binaries keep working, and the thin-libc-boundary rule keeps the
future switch cheap. The cost of switching early is unbounded.
That asymmetry is the whole decision.

## Decisions needed from Chris

1. `/bin/sh`: brush (POSIX compat, scripts keep working) or
   nushell-only (cleaner, breaks every #!/bin/sh script including
   third-party installers)?
2. Auth: fund the Rust auth service (replaces PAM, security
   critical, needs audit) or accept Linux-PAM as a named C
   exception in Pure 2.0?
3. Identity ceiling: local accounts + SSH keys only (musl/no-NSS
   consequence), or is LDAP/SSSD-class directory integration a
   Pure requirement? If yes, it is a Rust identity service project.
4. Filesystem choice, driven by the mkfs/fsck tooling gap.
5. SELinux: enforcing as a 2.0 gate, or permissive-with-policy
   acceptable for final?
