# Oxidation Pure shell: brush as /bin/sh

Decision (Chris, 2026-12-24): **brush is `/bin/sh` and the login
shell.** This closes the `/bin/sh` question in pure-libc.md
(brush vs nushell-only): POSIX scripts keep working, and the
break-nothing path wins for alpha. Nushell is an optional
interactive shell; oxsh is the console authenticator and the
documented fallback/rescue shell. Neither is `/bin/sh` in a
shipped image, and scripts must not assume them.

## Layout contract

- The brush binary (Rust, POSIX + bash compatible), built
  static-musl like every Pure binary: `/bin/brush` in the VM
  rootfs, `/usr/bin/brush` in the tarball rootfs (where
  `/bin -> usr/bin`).
- `/bin/sh` -> `brush` (symlink, created by the rootfs builder,
  never a copy, so there is one shell to patch).
- `/etc/shells` lists `/bin/sh`, the brush path, and the oxsh
  fallback path.
- `root` and the admin user have `/bin/sh` as their passwd login
  shell; service accounts get `/bin/false`. pure.conf
  `shell=/bin/sh` is the console login shell PID 1 execs after
  oxsh authenticates the admin password (the getty itself always
  runs oxsh; exec'ing brush before authentication would hand an
  unauthenticated root shell to anyone at the console). SSH
  sessions land in the same `/bin/sh` from the passwd entry.
- `poweroff`/`reboot` are argv0 modes of oxidation-init, since
  brush has no shutdown builtin; they ask PID 1 through the
  shutdown request file. Root or the configured admin uid may
  ask, from the console or over SSH (same principal either way;
  the alpha image's console-only env marker refused SSH poweroff
  and was spoofable by any admin process, fixed 2026-12-25).
  Refusal exits nonzero.
- `ps` is an argv0 mode of oxidation-init reading /proc, since
  brush + coreutils ship no procps. It honours `ps`, `ps aux`,
  `ps -ef`, `ps -p PID[,PID...]` and `ps --help` (one output
  format: PID, command, RSS); unknown flags exit nonzero with
  usage instead of being silently ignored. `/usr/bin`,
  `/usr/sbin` and `/sbin` symlink into `/bin` in the VM-builder
  rootfs (the tarball assembler already had the inverse layout),
  so scripts assuming `/usr/bin` work.
- `services` is an argv0 mode of oxidation-init too (no
  systemctl in Pure): it prints the `/run/oxidation/ready`
  marker line, then one row per service PID 1 started with its
  live state, PID and RSS from /proc, matched to the executable
  pure.conf names. A started service with no matching process
  reads `not running`, never a guess. The supervisor control
  socket stays root-only; this listing does not widen it. The
  oxsh `ps`/`services` builtins run the same code.
- **Login defaults and banner.** `packaging/pure/profile` is
  installed verbatim as `/etc/profile` by both rootfs builders
  (with `packaging/pure/motd` as `/etc/motd`). It sets the
  canonical PATH (`/usr/local/sbin:/usr/local/bin:/usr/sbin:
  /usr/bin:/sbin:/bin`, the same value SSH sessions and the
  console getty hand the shell), `PS1='\u@\h:\w\$ '`, umask,
  LANG and `ll`/`la` aliases, then -- interactive logins only,
  so `sh -l -c` and SSH exec output stay clean -- prints the
  hostname, the primary address PID 1 recorded in
  `/run/oxidation/address`, the SSH line, and the web UI
  address with its loopback-by-default SSH-tunnel form. Builtins
  only, no forks: login cost is two small file reads.
- **`ip` and `oxhelp` are argv0 modes** of oxidation-init, like
  `ps`/`services`: no iproute2 ships, so `ip` (also `ip addr`,
  `ip route`; mutating forms refused) runs the oxsh reader, and
  `oxhelp` prints the operator cheat sheet (host, address, web
  UI tunnel, service/process/package commands, and the honest
  note that services have no start/stop command yet -- edit
  pure.conf and reboot).
- **No `/bin/bash`.** Brush's bash compatibility is a bonus for
  scripts that happen to use it, not a contract: Pure scripts
  are POSIX `sh`, and shipping a bash symlink would invite
  third-party installers to assume a GNU bash that is not there.
  If a workload truly needs bash semantics, that is a recorded
  exception decision, not a symlink added quietly.
- **oxsh fallback, explicit only.** If brush cannot be exec'd at
  console login, oxsh spawns as the rescue shell (announced and
  audited, never silent). A builder only produces an oxsh
  `/bin/sh` image when the operator explicitly sets
  `OX_PURE_ALLOW_OXSH_SH=1` (VM builder; labelled in build
  output, not a shipped image) or `shell=/bin/oxsh` in pure.conf.
  The tarball assembler requires `--brush` and fails closed
  without it. Default builds build the pinned brush themselves
  (`packaging/brush/build-brush.sh`) when no prebuilt binary is
  supplied.

## Packaging

`packaging/brush/` holds the recipe. Rules, same as every Pure
component:

1. **Pinned source.** `BRUSH_VERSION` + `BRUSH_SHA256` (release
   tarball) or an exact git rev must be set by the integrator;
   the build script refuses to fetch unpinned `main`. The pin
   is recorded in the rootfs manifest with the resulting binary
   hash. (No version is asserted in this doc: the pin must be
   the version actually built and conformance-tested, recorded
   at integration time, not copied from memory.)
2. **Static musl, stripped**, size recorded in the manifest;
   size regression is a review item, shell is on every image.
3. **Unsafe ledger.** Done 2026-12-25: brush own 14 unsafe
   blocks (all brush-core), tree inventoried in
   [pure-unsafe-ledger.md](pure-unsafe-ledger.md); Oxidation code
   stays zero-unsafe regardless.
4. **POSIX mode behaviour is a test, not an assumption.**
   Whether brush enters POSIX mode from `argv[0]=sh`, a
   `--posix` flag, or `POSIXLY_CORRECT` must be verified for
   the pinned version; the conformance script runs through the
   `/bin/sh` symlink exactly as scripts will invoke it. If the
   pinned brush cannot be made POSIX-strict as `sh`, the
   fallback is a tiny Rust launcher at `/bin/sh` that execs
   brush with the right flag — recorded here so it is a plan,
   not a surprise.

## Conformance gate

`scripts/brush-sh-conformance.sh` is the alpha gate: it runs
under the candidate `/bin/sh` and checks the POSIX surface Pure
scripts rely on — `set -eu`, functions, `case`, arithmetic,
command/parameter substitution, here-docs, redirection, traps,
exit codes, `IFS` splitting, globbing, and that a failing
command in a pipeline position behaves as POSIX says. It is
not a full POSIX test suite and does not claim to be; upstream
brush test results for the pinned version are recorded beside
it at integration. Beta gate: run the conformance script in
the booted Pure VM (not only on the build host) and keep
Pure's own scripts POSIX-clean under it in CI.

## Risks stated plainly

Brush is younger and less battle-tested than dash/bash; obscure
script idioms will break first. Mitigation is the conformance
gate plus keeping Pure's own scripts simple POSIX, not a second
shell. If brush stalls upstream, the exit is another Rust POSIX
shell behind the same `/bin/sh` contract — the contract, not
the binary, is the commitment.

Pinned 2026-12-24: brush 0.5.0, commit c10a42388bced8949a905fb784040ca31eb1ae93 (tag brush-shell-v0.5.0). Static musl build 8,060,840 bytes (re-measured 2026-12-24 on the BITSoc builder, static-pie, already stripped by the release profile); scripts/brush-sh-conformance.sh PASS on the build host and in the booted VM (the gate script ships in the rootfs at /etc/oxidation/brush-sh-conformance.sh, resp. /usr/share/oxidation/ in the tarball). Size budget enforced by both rootfs builders: 10,000,000 bytes installed; a breach fails the build.
