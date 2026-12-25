# Oxidation Pure shell: brush as /bin/sh

Decision (Chris, 2026-12-24): **brush is `/bin/sh`.** This closes
the `/bin/sh` question in pure-libc.md (brush vs nushell-only):
POSIX scripts keep working, and the break-nothing path wins for
alpha. Nushell/oxsh remain the interactive-shell story; they are
not `/bin/sh` and scripts must not assume them.

## Layout contract

- `/usr/bin/brush` — the brush binary (Rust, POSIX + bash
  compatible), built static-musl like every Pure binary.
- `/bin/sh` -> `../usr/bin/brush` (symlink, created by the
  rootfs builder, never a copy, so there is one shell to patch).
- `/etc/shells` lists `/bin/sh` and `/usr/bin/brush`.
- **No `/bin/bash`.** Brush's bash compatibility is a bonus for
  scripts that happen to use it, not a contract: Pure scripts
  are POSIX `sh`, and shipping a bash symlink would invite
  third-party installers to assume a GNU bash that is not there.
  If a workload truly needs bash semantics, that is a recorded
  exception decision, not a symlink added quietly.
- Login shell for the admin user stays a separate choice
  (oxsh/nushell); `/bin/sh` existing does not make it the login
  shell.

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
3. **Unsafe ledger.** Brush and its dependency tree get the
   same unsafe inventory as other components before beta;
   Oxidation code stays zero-unsafe regardless.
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

Pinned 2026-12-24: brush 0.5.0, commit c10a42388bced8949a905fb784040ca31eb1ae93 (tag brush-shell-v0.5.0). Static musl build 8,060,840 bytes; scripts/brush-sh-conformance.sh PASS.
