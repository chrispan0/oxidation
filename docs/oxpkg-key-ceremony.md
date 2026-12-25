# oxpkg production key ceremony and signing runbook

Status: **prepared, not executed.** No production oxpkg signing key
exists yet, and none was generated while writing this document.
Alpha images ship no `/etc/oxidation/oxpkg.pub`, so a stock system
refuses `oxpkg extra install` until Chris runs this ceremony and
the public key is provisioned. This runbook is the oxpkg-specific
companion to the general [key custody runbook](key-custody-runbook.md)
and [ceremony checklist](key-ceremony-checklist.md); where they
differ, the stricter rule wins.

The oxpkg key is its own key for its own purpose: it signs extra-tool
package manifests and the repository index
([oxpkg-extra.md](oxpkg-extra.md)). It is **not** the Secure Boot
key, not the A/B update-manifest key, not the cosign keyless
identity, and not a git/SSH key. Compromise of one must not imply
any other. Never reuse a key across those rows.

## Roles

| Role | Duty | Today |
|------|------|-------|
| Key owner | Approves the ceremony, owns revoke/rotate decisions | Chris |
| Operator | Runs the commands below, reads each step aloud | Chris (solo, see below) |
| Witness | Checks each step, co-signs the log | not assigned |
| Reviewer | Reads the signing log on a schedule | not assigned |

The general custody runbook wants a distinct operator and witness.
Chris ran the 2026-12-22 Secure Boot ceremony solo at his explicit
direction; if he does the same here, record that override in the
ceremony log the same way, and treat recruiting a witness/reviewer
as an open item rather than silently dropping the requirement.

## Before the ceremony (Chris decides)

1. **Repository location.** Pick the HTTPS base URL clients will
   use (`--repo-url` / `$OXPKG_EXTRA_REPO_URL`), for example a
   static directory on oxidation.me or a GitHub Pages/releases
   tree. The transport is not trusted (signatures are), but the
   URL is baked into client config, so changing it later is a
   config migration. No credentials in the URL: the client refuses
   userinfo and query strings in the base URL by design.
2. **pure-alpha environment reviewers.** In GitHub
   *Settings → Environments → `pure-alpha`*: add required
   reviewers, enable "prevent self-review" if a second reviewer
   exists, and restrict deployment branches to `main` and `v2*`
   tags. Until this is done the environment is a named placeholder
   with no protection, and
   `.github/workflows/oxpkg-signing.yml` says so in its summary.
   This setting cannot be made from the repository; only Chris
   (repo admin) can do it.
3. **Rehearse.** Run the dry-run pipeline first:
   `scripts/oxpkg-signing-dry-run.sh ./target/debug/oxpkg` (or
   dispatch the *oxpkg signing (dry run)* workflow). It generates
   a clearly labelled throwaway key in a temp directory, packs and
   indexes the sample tool, installs/verifies it, proves tamper
   refusal, and deletes the key. The ceremony below is the same
   commands with the real key and real storage.

## Ceremony: Chris generates the key himself

Run this on a machine Chris controls, ideally offline or at least
not a shared/build host (never CI, never the BITSoc server, never
a repo checkout that gets committed). An agent must not generate,
see, or transmit the private key.

```sh
# 1. Generate. Refuses to overwrite an existing key.
oxpkg extra keygen --out-prefix oxpkg-release
#    -> oxpkg-release.key  (hex seed, mode 600, keep offline)
#    -> oxpkg-release.pub  (hex public key, ships in the image)

# 2. Fingerprint the public key and record it in the ceremony log.
sha256sum oxpkg-release.pub
cat oxpkg-release.pub
```

3. **Verify the fingerprint through a second channel** before
   trusting any copy of the `.pub` that arrives later (compare the
   SHA-256 above against the file that lands in the image/repo).
4. **Store the private key, two copies, both encrypted at rest:**
   - 1Password: save `oxpkg-release.key` as a document/attachment
     in the restricted vault (same vault discipline as the Secure
     Boot backup), titled so its purpose is unambiguous, e.g.
     "Oxidation oxpkg extra signing key (prod)". Retrieve it once
     and compare its SHA-256 with the original before deleting
     any staging copy.
   - Local: one encrypted copy on Chris's own storage (encrypted
     disk/volume), mode 600, not in a synced plaintext folder,
     not in the git repo, not in chat/email/CI secrets.
   Record both locations (not the key) in the ceremony log.
5. **Restore test before first use:** retrieve the 1Password copy
   to a temp directory, confirm the SHA-256 matches, sign a
   throwaway index with it (`oxpkg extra index` on a scratch
   repo), verify with the `.pub`, then delete the retrieved copy.
   An untested backup is not a backup.
6. **Publish only the public half:** commit `oxpkg-release.pub`
   content as the image's `/etc/oxidation/oxpkg.pub` (one hex key
   per line) through the normal signed-image path, with the
   fingerprint from step 2 in the commit message. The private key
   and any backup blob never enter git, in any form.

## Routine signing (publishing packages)

Signing stays offline. CI never holds the production key; the
GitHub workflow is a dry-run rehearsal and verification gate only.

```sh
# On the signing machine, with the key retrieved for the session:
oxpkg extra pack --src ./hello-ox --name hello-ox --version 1.0.0 \
    --signing-key oxpkg-release.key --repo ./repo
oxpkg extra index --repo ./repo --signing-key oxpkg-release.key
# index serial defaults to publication time; clients refuse a
# serial lower than their cached one, so never publish an index
# built earlier over a newer one. --serial exists for rehearsals
# and must only ever move forward for the real repository.
```

Then upload `./repo` to the HTTPS location from the decisions
step, and verify from a clean client before announcing:

```sh
oxpkg extra list --available --repo-url https://<repo> \
    --pubkey oxpkg-release.pub --root /tmp/oxpkg-check --cache /tmp/oxpkg-check-cache
oxpkg extra install --repo-url https://<repo> \
    --pubkey oxpkg-release.pub --root /tmp/oxpkg-check --cache /tmp/oxpkg-check-cache \
    hello-ox
oxpkg extra verify --root /tmp/oxpkg-check --pubkey oxpkg-release.pub
```

Log every signing session (date, operator, key fingerprint,
packages/versions, index serial, verification result) in the
restricted signing log outside git. Unlogged signatures are
treated as compromise indicators. Delete the retrieved key copy
when the session ends.

Published versions are immutable: `pack` refuses to overwrite an
existing `name/version`. Fix mistakes with a new version, never
by re-signing different bytes under the same version.

## Rotation (planned)

The client trusts every key listed in `/etc/oxidation/oxpkg.pub`
(one per line), and pins one key per transaction: index and
manifests must verify under the same listed key. That makes
overlap rotation possible without a flag day:

1. Run the ceremony above for the new key (new prefix, e.g.
   `oxpkg-release-2027`), including backup and restore test.
2. Ship an OS image whose `oxpkg.pub` lists **both** keys.
   Existing repositories keep working under the old key.
3. Re-pack current packages from their audited sources into a
   fresh repository tree signed with the new key, index it
   (serial higher than anything published before), and publish.
   Clients accept it under the new key.
4. After the overlap window (pick a date at rotation start;
   suggested: one release cycle), ship an image listing only the
   new key. The old key is then revoked for updated clients.
5. Retire the old private key and its backups after the evidence
   retention period; keep the public key, fingerprint, and log.

Rotate on a schedule (suggested: yearly) and whenever a holder
or storage location changes, not only after incidents.

## Revocation and compromise

There is no online revocation list; revocation is removing the
key line from `oxpkg.pub`, delivered by the next signed OS image
(the image signing chain is the revocation channel). Clients
that never update keep trusting the old key, which is why the
overlap window and update cadence matter. The index `serial=`
check limits replay of old signed indexes, and an index may
carry `expires=` (unix seconds) after which clients refuse it;
neither helps against a compromised key signing a fresh index,
so treat key compromise as:

1. Freeze publishing immediately; preserve evidence and logs.
2. Generate a replacement key (full ceremony), re-pack from
   audited sources, publish under the new key with a higher
   serial.
3. Ship an image trusting only the new key as fast as the image
   pipeline allows; announce the old fingerprint as revoked
   through the release/security channel.
4. Audit the signing log against every published index/manifest;
   anything unlogged is assumed hostile. Clients that installed
   from a hostile index need their generations inspected
   (`oxpkg extra verify` under the new key will fail on
   old-key manifests, which is the detection signal) and rolled
   back or removed.

Loss of the key without compromise (both copies gone) is the
same flow minus the audit: rotate, re-pack, remove the old line.

## What CI does and does not do

- `.github/workflows/oxpkg-signing.yml` is dispatch-only,
  dry-run by default, `contents: read`, and its signing job sits
  behind the `pure-alpha` environment so reviewer approval is
  exercised once Chris configures it. It signs only with a
  throwaway key generated inside the runner, labels every output
  `THROWAWAY-DRY-RUN`, uploads no key material, and publishes
  nothing. A non-dry-run dispatch fails closed: production
  signing is offline by the steps above, and there is no CI
  secret to add.
- `scripts/oxpkg-signing-dry-run.sh` is the same rehearsal
  locally. Run it after any change to pack/index/install code.
