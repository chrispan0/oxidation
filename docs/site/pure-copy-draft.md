# oxidation.me Pure copy — DRAFT, not deployed

Status: draft only. Do not deploy, do not copy into
`site/index.html`, and do not announce from this text. The live
site stays the 1.1 Azure page until there is a Pure alpha artifact
a stranger can download, verify, and boot from disk
([../pure.md](../pure.md) transition plan, step 3). Every number
below must be re-measured on the alpha artifact before use; the
milestone-1 numbers are proof-scope and are marked as such.
Exact-text approval is required before any of this is published
anywhere, site included.

## Draft hero

Kicker: Oxidation Pure · 2.0 Bronze beta · servers only

H1: A Rust userspace on a Linux kernel.

Lede: Oxidation Pure is a server Linux where the userspace is
Rust: PID 1, SSH, network and firewall control, coreutils,
installer, and updates. The kernel is upstream Linux, kept
current and pinned. It is not a kernel rewrite, and no desktop
is coming.

Status line (until alpha ships): Alpha in progress. No download
yet. The previous system, 1.1 Azure, is the last appliance
release and stays available below as the legacy beta.

## Draft spec plate (re-measure at alpha; do not ship as-is)

| Cell | Draft value | Source / gate |
|---|---|---|
| Userspace | Rust, static musl | [../pure-libc.md](../pure-libc.md); musl and ring C/asm named on the page |
| Kernel | Upstream Linux, pinned | Version filled in from the alpha manifest |
| Boot to login | — | Alpha measurement on the release qcow2/ISO, method linked; milestone-1 proof was 1.08 s in QEMU with an initramfs root and is not the plate number |
| Idle RAM | — | Alpha measurement, same method as benchmarks/vm-compare |
| Rootfs size | — | Alpha artifact bytes from the signed manifest |
| Updates | A/B slots, signed manifests, try-count rollback | [../pure-boot-update.md](../pure-boot-update.md) |

## Draft sections

1. **What it is.** One system image, A/B slots. Updates write
   the inactive slot, verify signatures before touching disk,
   and roll back automatically if the new slot fails its health
   gate within the try budget. Data partition is never touched
   by updates.
2. **Rust, and the rest.** Two-column split like the current
   page. Rust: init/supervisor, SSH (russh, key-only), net and
   guard, uutils coreutils, installer, bootloader, web UI,
   agent. Not Rust, named plainly: Linux kernel, musl static
   runtime, ring C/asm under russh, firmware blobs. Zero
   `unsafe` in Oxidation code, one confined bootloader
   exception, linked.
3. **Download (alpha gate).** ISO + qcow2 + rootfs tarball,
   SHA-256 sidecars, cosign keyless bundles, SBOM, and build
   provenance, with verify commands from
   [../pure-signed-artifacts.md](../pure-signed-artifacts.md).
   Keyless means no SSH key or password baked in; host key is
   generated on first boot.
4. **Security scans, in public.** Carry the current section's
   honesty forward with alpha-date numbers. Cosign/SBOM/
   provenance prove CI built the artifacts; they do not prove
   every component is patched. No independent audit.
5. **Limits.** Beta, not for production. VM first; bare-metal
   coverage listed by what has actually booted. WiFi state,
   containers state, SELinux state, Secure Boot state: each
   one line, current at alpha, no adjectives.
6. **Legacy 1.1 Azure.** Last appliance release, frozen,
   download links and hashes stay until Pure beta, with the
   no-in-place-upgrade note and migration pointer.

## Claims checklist before deploy

- [ ] Alpha artifact exists, is keyless, and its signed manifest
      matches every number on the page.
- [ ] Boot/RAM/size numbers measured on the release artifact,
      method and raw data linked; no comparison claim without a
      same-method run against the named system.
- [ ] Download hashes copied from the release, not from a build
      log.
- [ ] AI-assistance disclosure stays on the page.
- [ ] Exact text approved; screenshot check desktop + mobile
      after deploy; live re-fetch verified.
