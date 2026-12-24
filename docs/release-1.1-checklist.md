# Oxidation 1.1 release checklist (released 2026-12-24)

Status: released 2026-12-24 as v1.1.0 (prerelease/beta) from freeze
commit 3d58150a9d7159b63530b4e49788d46b02f14937. ISO
oxidation-1.1.0-x86_64.iso, 2,054,881,280 bytes, SHA-256
a076fbffd4d367cd9f172c7af0f4d675dae8feb80a959535e01506e19769085a.
Keyless qcow2 oxidation-1.1.0-azure-x86_64.qcow2, 1,304,887,296
bytes, SHA-256
1c4b44e11454e8582bf45619143d1802dfd977c9540e25c3121729716eebcbe4,
manifest ssh_key_embedded=no. Nothing here authorizes posting
marketing copy; Chris approves the exact text per platform first.

Codename decision: 1.1 stays Azure, a point release of the same
stream (defect fixes plus the keyless qcow2). Bronze is reserved for
the next stream.

## Why 1.1 exists

The 1.0 Azure qcow2 uploaded for an Oracle import embedded Chris's
public SSH key for user `oxidation`
(`oxidation-1.0.0-azure-x86_64.qcow2`, 1,378,418,688 bytes,
SHA-256 `87bd8f3dfa1ea509168afca4292314cdd59288d870e9e07fb99dc29f81957e73`).
Anyone who ran it gave that key SSH access. It also predated the
BIOS/font/NTP ISO fixes. It must not be re-uploaded. A public
replacement must be keyless and built after the image fixes below.

The 1.0 ISO stays the public download until 1.1 passes every gate:
`oxidation-1.0.0-x86_64.iso`, 2,054,946,816 bytes, SHA-256
`06ac318afc3419c21a8f142a81ef43f3fb87d5534fcd2652cb82bf15798550dc`.

## Dependency gates (other tracks, must land first)

Do not build the release qcow2 or ISO until all of these are on
`main` and proven in a booted image, not just in source:

- [x] sudo: a cloud-init-provisioned `oxidation` user can actually
      administer the box. Today the account password is locked and
      cloud-init grants `PASSWD:ALL` sudo, so there is no working
      sudo path. Whatever fix lands (password set at provision
      time, or a documented NOPASSWD decision) must be stated
      plainly in the release notes; a key with NOPASSWD sudo is
      root-equivalent.
- [x] cloud-init: datasource list covers the providers we claim,
      including Oracle (`Oracle` datasource) if Oracle is claimed.
      Prove key injection from provider metadata or a NoCloud seed:
      SSH in with the injected key only, no baked key.
- [x] kdump: no failed unit at 1 GiB RAM (Oracle Always Free
      shape), or kdump is off by default with the reason
      documented. `systemctl --failed` must be empty on the proof
      boot at the smallest claimed RAM size.
- [x] chrony: qcow2 uses `server time.nrc.ca iburst`, no Alma pool.
- [x] No baked identity: hostname is not `oxidation-proof`, no
      baked NIC profile, no SSH host keys, machine-id reset,
      telemetry inert unless opted in.
- [x] CI green on the freeze commit: Rust job and ShellCheck job
      both pass. (CI was red in the ShellCheck job on
      `b890a64`, 2026-12-24, after a first fix attempt; a release does not ship on red CI.)
- [x] Bootc image and Beta ISO workflows green on the freeze
      commit.

## Version bump (do at freeze, in one signed commit)

Bump `1.0.0` to `1.1.0` everywhere it is the Oxidation version,
and nowhere it is the EL platform version:

- `Cargo.toml` workspace `version`, then refresh `Cargo.lock`
  (`cargo update --workspace` or a build) in the same commit.
- `Containerfile`: OCI `org.opencontainers.image.version` label,
  os-release `VERSION`, `PRETTY_NAME`, `CPE_NAME`,
  `/etc/almalinux-release`, `/etc/system-release-cpe`.
  Keep os-release `VERSION_ID="10"`: bootc-image-builder needs
  the EL platform version and `oxidation-1.1.0` has no distro
  definition. Telemetry reads `VERSION`, never `VERSION_ID`.
- Installer/ISO branding strings that name the release
  (GRUB title, volume label, Anaconda product overlay) and the
  rebrand script's expected strings, with its tests updated.
- `site/index.html` download ticket, title, and release-names
  section; README and release notes stop calling 1.0 current.
- New `docs/release-notes-v1.1.0.md`; reconcile the stale beta
  notes that still say the image is unpublished.
- Grep gate before tagging:
  `grep -rn "1\\.0\\.0" Containerfile Cargo.toml site docs README.md`
  returns only deliberate historical references.

## Keyless qcow2 build and proof

Build only from the freeze commit, with no key in the environment:

```sh
# On a rootful-podman host or via the qcow2-keyless workflow.
# OX_QCOW2_SSH_PUBKEY_FILE must be unset: a keyed build is a
# test artifact and must never be published.
scripts/build-image.sh
podman save localhost/oxidation:dev | sudo podman load
sudo scripts/build-qcow2.sh
```

`scripts/build-qcow2.sh` without `OX_QCOW2_SSH_PUBKEY_FILE`
creates user `oxidation` in `wheel` with no password, no SSH key,
and no test sudoers drop-in. The `.github/workflows/qcow2-keyless.yml`
dispatch workflow does the same on a runner and uploads the result
as a workflow artifact only; it never creates a release.

Release gates for the artifact:

- [x] `output/qcow2/manifest.txt` says `ssh_key_embedded=no` and
      an empty `ssh_key_fingerprint`, `git_rev` is the freeze
      commit, and `sha256`/`size_bytes` match the file.
- [x] `qemu-img check` clean; virtual size recorded.
- [x] Snapshot boot test passes (`boot-test.sh --check
      --verify-manifest`) so the artifact hash is unchanged.
- [x] Authenticated proof on a throwaway overlay or seed, never
      on the artifact itself: cloud-init injects a fresh key,
      SSH is key-only, sudo works by the documented path,
      SELinux Enforcing, firewall ssh+cockpit only,
      `systemctl --failed` empty, chrony on time.nrc.ca,
      telemetry off.
- [x] Rename to `oxidation-1.1.0-<codename>-x86_64.qcow2` only
      after the codename decision, write the `.sha256` sidecar,
      and record size + SHA-256 here and in the release notes.
- [x] A human uploads it to the v1.1.0 release. No workflow
      publishes it automatically.

## ISO and container image

- [x] Beta ISO workflow green on the freeze commit; ISO audit
      confirms no user, password, or SSH key embedded and no
      disk auto-selected.
- [x] BIOS and UEFI both reach the installer hub with the 1.1
      title; script fonts render; chrony uses time.nrc.ca.
- [x] Publish workflow run for the freeze commit: GHCR and
      Docker Hub digests match, cosign signature, SBOM, and
      provenance present; tags `v1.1.0`, `v1.1`, `latest`,
      `sha-<short>`. Note the SBOM has no Rekor entry
      (oversized); document the verify command accordingly.
- [ ] Upgrade proof: a 1.0 install stages the 1.1 image,
      reboots into it on the user's say-so, and rolls back.
      No surprise reboots.

## Release and site

- [x] Tag `v1.1.0` on the freeze commit (signed), prerelease
      while it is a beta, ISO + keyless qcow2 + `.sha256`
      sidecars attached, hashes in the release body match the
      asset digests GitHub reports.
- [x] Release body states the sudo model, cloud-init providers
      actually proven, minimum RAM actually tested, Secure Boot
      limits (QEMU-proven, physical hardware untested), and that
      the 1.0 qcow2 was withdrawn and must not be used.
- [x] oxidation.me download ticket points at 1.1 with the real
      SHA-256, verified live after the Pages deploy, and the
      "no public qcow2" note is removed only once the keyless
      qcow2 is actually attached.
- [ ] Marketing draft approved by Chris in final form, per
      platform, before anything is posted. One platform at a
      time.
