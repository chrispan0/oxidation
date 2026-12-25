# oxpkg extra: signed extra-tool packages for Oxidation Pure

Status: alpha, 2026-12-25. Chris's decision that day: Pure gets an
`oxpkg` package manager **for extra tools**. The OS itself is still a
signed A/B image; `oxpkg extra` never touches the rootfs, never runs
install scripts, and never installs unsigned packages. The older
RPM/dnf wrapper verbs (`oxpkg list`, `oxpkg install`, ...) are
unchanged and still refuse mutation on immutable hosts.

## Model

A repository is a plain directory (transport is not trusted; the
signatures are):

```text
repo/
  index.txt                                  signed
  packages/<name>/<version>/manifest.txt     signed
  packages/<name>/<version>/bin/<tool>       payload
  packages/<name>/<version>/share/<name>/…   payload
```

Installed state (default root `/var/lib/oxpkg/extra`, on writable
`/var`, so it survives A/B OS updates and OS rollback):

```text
<root>/store/sha256/<xx>/<hash>.<mode>   immutable content-addressed objects
<root>/generations/<n>/profile.txt       package set of that generation
<root>/generations/<n>/manifests/<name>.txt
<root>/generations/<n>/bin/<tool>        relative symlink into the store
<root>/current -> generations/<n>
```

Put `<root>/current/bin` on `PATH` to use installed tools.

## Trust rules (no unsigned packages)

- Index and every package manifest are Ed25519-signed canonical line
  documents (same pattern as Pure update manifests: signature covers
  every byte before the `signature=` line, no JSON canonicalisation).
- The index pins each manifest by SHA-256; the manifest pins every
  payload file by SHA-256, size, and mode (644/755 only).
- Install verifies, in order: index signature → manifest hash →
  manifest signature → payload hashes. Any failure refuses the whole
  transaction and leaves `current` untouched.
- The trusted public key is `--pubkey`, `$OXPKG_EXTRA_PUBKEY`, or
  `/etc/oxidation/oxpkg.pub`. With no key, install/verify refuse.
  There is no trust-on-first-use and no `--allow-unsigned`.
- Payload paths are restricted to `bin/`, `share/`, `libexec/`; no
  traversal, no symlinks, no `etc/` or `lib/` payloads, no scripts.
- Signing keys are hex seeds, mode 600 enforced on use, kept offline
  (same custody spirit as the update/Secure Boot keys, separate
  purpose). No production oxpkg key exists yet; alpha ships no key,
  so a stock system refuses installs until `/etc/oxidation/oxpkg.pub`
  is provisioned by the installer/image.

## Commands

```text
oxpkg extra install [--repo DIR] [--root DIR] [--pubkey FILE] <name>[=<version>]...
oxpkg extra remove  [--root DIR] <name>...
oxpkg extra list    [--root DIR] | list --available [--repo DIR] [--pubkey FILE]
oxpkg extra verify  [--root DIR] [--pubkey FILE]
oxpkg extra rollback [--root DIR] [--to <generation>]
```

Defaults: `--root $OXPKG_EXTRA_ROOT` or `/var/lib/oxpkg/extra`,
`--repo $OXPKG_EXTRA_REPO` or `/var/lib/oxpkg/repo`.

Install resolves `depends=` transitively from the signed index
(newest version unless `name=version` is pinned; already-installed
dependencies are not silently upgraded). Remove refuses to break a
remaining package's dependency. File-path conflicts between packages
are refused.

Install/remove build a new generation and atomically swap the
`current` symlink. Rollback swaps back to the previous generation
(or `--to <n>`); generations and store objects are kept, so rollback
is itself reversible. Store garbage collection is deliberately not
in alpha: keeping every object is what makes rollback unconditional.

## Maintainer flow

```text
oxpkg extra keygen --out-prefix oxpkg-release     # .key (600) + .pub
oxpkg extra pack --src ./hello-ox --name hello-ox --version 1.0.0 \
    --signing-key oxpkg-release.key --repo ./repo
oxpkg extra index --repo ./repo --signing-key oxpkg-release.key
```

`pack` refuses symlinks and non-`bin|share|libexec` paths, preserves
the executable bit as mode 755 (else 644), and refuses to overwrite
an already-published version. `index` only lists manifests signed by
the same key. A sample tool lives in
`packaging/oxpkg-extra/hello-ox/`; `scripts/oxpkg-extra-proof.sh`
runs the whole flow end to end (keygen → pack v1/v2 → index →
install → run → upgrade → rollback → verify → tamper refusal →
remove) in a temp directory.

## Alpha limits, stated plainly

- No network fetching yet: the repo is a local directory (sync it by
  any means; signatures make the transport untrusted). HTTPS/OCI
  fetch is future work, not a trust shortcut.
- No store GC, no generation pruning, no per-package config/`etc`.
- Dependency versions are name-only (newest in index); no ranges.
- One lock file per root; a crash can leave a stale `.lock` that an
  operator removes by hand (the error says so).
- `arch=any|x86_64|aarch64`; mismatched-arch packages refuse.
