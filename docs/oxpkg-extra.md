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
  There is no trust-on-first-use and no `--allow-unsigned`. The
  file may list several keys (one hex key per line) for rotation
  overlap; the index and every manifest in one transaction must
  verify under the same listed key. Revocation is removing the
  line, delivered with the next signed OS image. See
  [oxpkg-key-ceremony.md](oxpkg-key-ceremony.md).
- Payload paths are restricted to `bin/`, `share/`, `libexec/`; no
  traversal, no symlinks, no `etc/` or `lib/` payloads, no scripts.
- Signing keys are hex seeds, mode 600 enforced on use, kept offline
  (same custody spirit as the update/Secure Boot keys, separate
  purpose). No production oxpkg key exists yet; alpha ships no key,
  so a stock system refuses installs until `/etc/oxidation/oxpkg.pub`
  is provisioned by the installer/image. The ceremony and signing
  runbook is [oxpkg-key-ceremony.md](oxpkg-key-ceremony.md);
  `scripts/oxpkg-signing-dry-run.sh` rehearses it with a throwaway
  key, and CI never holds the production key.

## Commands

```text
oxpkg extra install [--repo DIR | --repo-url URL] [--offline] [--cache DIR]
                    [--root DIR] [--pubkey FILE] <name>[=<version>]...
oxpkg extra remove  [--root DIR] <name>...
oxpkg extra list    [--root DIR]
oxpkg extra list --available [--repo DIR | --repo-url URL] [--offline]
                    [--cache DIR] [--pubkey FILE]
oxpkg extra verify  [--root DIR] [--pubkey FILE]
oxpkg extra rollback [--root DIR] [--to <generation>]
```

Defaults: `--root $OXPKG_EXTRA_ROOT` or `/var/lib/oxpkg/extra`,
`--repo $OXPKG_EXTRA_REPO` or `/var/lib/oxpkg/repo`,
`--repo-url $OXPKG_EXTRA_REPO_URL`, `--cache $OXPKG_EXTRA_CACHE`
or `<root>/cache`.

## Network fetch

With `--repo-url https://host/path` the repository is fetched
over HTTPS (rustls, native root store, TLS 1.2+; the `https`
Cargo feature, on by default — a build without it refuses
`--repo-url` instead of falling back to plain HTTP). The rules:

- HTTPS only. A base URL with userinfo (`user:pass@host`), a
  query string, or a fragment is refused, and the client sends no
  `Authorization`, no cookies, and no ambient credentials ever,
  so redirects have nothing to leak.
- Redirects: at most 5, only to another `https://` URL (relative,
  absolute-path, and cross-host CDN redirects are fine; a
  downgrade to `http://` is refused). Signed-CDN query strings on
  redirect targets are followed but redacted from errors.
- Verify before blobs, in wire order: the signed index is fetched
  and verified before any manifest or payload is requested; each
  manifest is hash-checked against the index and
  signature-verified before its payloads are requested; payloads
  are held to the exact size and SHA-256 in the manifest. Bodies
  are size-capped while reading (index 4 MiB, manifest 1 MiB,
  payload its declared size, 1 GiB ceiling), `Content-Encoding`
  other than `identity` is refused, and timeouts apply throughout.
- The index may carry `serial=` (the `index` command emits the
  publication time by default) and `expires=`. A fetched index
  with a lower serial than the cached one is refused, so a
  replayed old signed index cannot pin a client to old packages;
  once a serial is cached, an index with no serial at all is
  refused the same way (it would otherwise erase the cached pin).
  An expired index is refused.
- Verified bytes are cached under `--cache` in the repository
  layout (unverified bytes never enter the cache). `--offline`
  installs from that cache only, re-verifying index, manifests,
  and payloads, and never touches the network. An online fetch
  failure does **not** fall back to the cache silently — that
  would let a network attacker force stale packages — it fails
  and says to re-run with `--offline` if the last verified cache
  is what you want.
- `list --available` over the network fetches the index only.
- The repository URL is trusted configuration (like an apt
  source): signatures protect content, but a hostile URL can
  still make the client issue credential-free HTTPS GETs, so only
  configure repositories you mean to use.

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
the same key, and stamps a monotonic `serial=` (publication time,
or `--serial N` for rehearsals; never publish a lower serial over
a higher one). A sample tool lives in
`packaging/oxpkg-extra/hello-ox/`; `scripts/oxpkg-extra-proof.sh`
runs the whole flow end to end (keygen → pack v1/v2 → index →
install → run → upgrade → rollback → verify → tamper refusal →
remove) in a temp directory, and
`scripts/oxpkg-signing-dry-run.sh` rehearses the signing pipeline
with a labelled throwaway key. Production key generation,
storage, rotation, and revocation are in
[oxpkg-key-ceremony.md](oxpkg-key-ceremony.md).

## Alpha limits, stated plainly

- Network fetch is HTTPS GET of the plain repository tree (no OCI
  transport, no delta/resume; a failed payload fetch restarts that
  file). Payloads are buffered in memory up to the 1 GiB cap.
- No online revocation list: revoking a key means shipping an
  image without its line in `oxpkg.pub`. Clients that never
  update keep trusting it. Index `serial=`/`expires=` limit
  replay, not a compromised key.
- No production key or hosted repository exists yet (see the
  ceremony runbook); until Chris provisions both, installs refuse
  or use a maintainer-synced local directory.
- No store GC, no generation pruning, no per-package config/`etc`.
- Dependency versions are name-only (newest in index); no ranges.
- One lock file per root; a crash can leave a stale `.lock` that an
  operator removes by hand (the error says so).
- `arch=any|x86_64|aarch64`; mismatched-arch packages refuse.
