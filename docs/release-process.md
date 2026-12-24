# Release process

How an Oxidation release is cut, in the order that keeps a bad
artifact from ever becoming public. The worked example is
[release-1.1-checklist.md](release-1.1-checklist.md); the gates that
must pass before anything is called stable are in
[release-gates.md](release-gates.md). Beta releases are pre-releases
on GitHub and carry no support window
([eol-policy.md](eol-policy.md)).

## Rules that do not bend

- **Keyless public artifacts only.** A public ISO or qcow2 embeds no
  SSH key, password, hostname, or NIC profile. Proof builds embed a
  throwaway key and are test artifacts, never release assets. If a
  personal-key image is ever published by mistake, delete the asset,
  say so in the release notes, and rebuild keyless (this happened
  with the 1.0 qcow2; see the 1.1 notes).
- **No unproven claims.** No faster/smaller claim without published
  numbers, no production claim while it is a beta, kernel/glibc/
  systemd/OpenSSH never described as Rust. The README, FAQ, site and
  release notes must agree; fix the stale one in the same release.
- **Verify before announcing.** Hashes on the site and in the notes
  are copied from the published `.sha256` sidecars, not from a local
  build, and the container digest is verified by cosign identity
  ([supply-chain.md](supply-chain.md#verifying-a-published-image)).
- **Exact-text approval for any post.** Marketing copy is drafted in
  the repo and posted only after the maintainer approves the exact
  text per platform.

## Next-release checklist

Copy this list into a dated checklist file (like
`release-1.1-checklist.md`) and tick it with evidence: command, output,
run URL. "Script exists" is not a tick.

### Freeze

- [ ] Version and codename decided; version bumped everywhere in one
      signed commit (workspace version, os-release, site, notes).
- [ ] Changelog/release notes drafted with limits stated honestly.
- [ ] README current-state table, FAQ, SUPPORT.md and site copy swept
      for stale claims (`scripts/docs-check.sh` clean).
- [ ] Security scans green or triaged on the freeze commit
      ([security-scans.md](security-scans.md)); no new critical/high
      without a written triage note.

### Build and prove (on the release commit)

- [ ] CI, Bootc image and Security scans green on the freeze commit.
- [ ] ISO proof: unattended install in QEMU, installed disk boots,
      SSH and systemd checks pass, on the release commit.
- [ ] Keyless qcow2 built with no key in the environment, manifest
      proves `ssh_key_embedded=no`, boots, cloud-init injects a key.
- [ ] Upgrade and rollback exercised from the previous published
      image to this one, or the release notes say plainly that the
      signed path is still unproven.
- [ ] Secure Boot state stated as proven (QEMU / hardware / neither),
      matching [secure-boot.md](secure-boot.md).

### Publish

- [ ] Tag `vX.Y.Z` on the freeze commit; publish workflow pushes,
      cosign-signs and attests GHCR + Docker Hub; exact tag, minor
      tag and `latest` resolve to the same digest in both registries.
- [ ] GitHub release created (pre-release while beta) with ISO,
      qcow2 and `.sha256` sidecars; hashes read back from the
      published assets.
- [ ] Site download links and hashes updated from the published
      sidecars; oxidation.me checked live after deploy.
- [ ] Repo description/homepage/topics still accurate; no speed claim
      crept in.

### After

- [ ] Announcement drafted, exact text approved per platform, then
      posted. Nothing posted before the downloads verify.
- [ ] Known-limitations list carried into SUPPORT.md and the issue
      templates if it changed.
- [ ] Follow-up issues filed for every unchecked box, with the
      evidence that is missing.
