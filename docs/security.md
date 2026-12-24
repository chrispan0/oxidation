# Security architecture and hardening baseline

Status: beta. This document separates what the image does today from
what is planned, so nothing below should be read as a shipped guarantee
unless marked "today". Vulnerability and code scanning (CodeQL,
cargo-audit, Trivy, Grype, OpenSSF Scorecard) is documented in
[security-scans.md](security-scans.md), including what is report-first
and what is not claimed.

## Principles

1. Immutable, atomic system: bootc/OSTree image, read-only `/usr`, staged
   updates with rollback to the previous deployment. A bad update should
   be an inconvenience, not a reinstall.
2. Upstream-first: kernel, glibc, systemd, SELinux, firewalld,
   NetworkManager, and OpenSSH come from the EL10 base. Oxidation does not
   fork security-critical components; it configures them and adds Rust
   userspace tooling on top.
3. Least privilege by default: SELinux enforcing, firewall closed except
   SSH and Cockpit, key-only SSH as the intended default, no default
   passwords in shipped images.
4. Verifiable supply chain: pinned base digest, cosign-signed images
   with SBOM and provenance attested per digest today
   ([supply-chain.md](supply-chain.md)); host-side enforcement of
   update signatures is still planned (see below).
5. Honest status: stubs are labelled stubs (`oxctl update`, agent health
   checks). Security features are not claimed before they are tested.

## Today (in the image)

- Base image pinned by digest in `Containerfile`
  (`docs/base-image.md`); bumping the digest is a deliberate, signed
  commit with a boot-test result.
- SELinux enforcing with the targeted policy
  (`rootfs/etc/selinux/config`: `SELINUX=enforcing`). Do not ship
  permissive or disabled. The Oxidation policy module in `selinux/` is
  compiled and installed by the image build. One bounded exception:
  the staged `oxidation_web_t` / `oxidation_ntpd_t` domains are
  permissive until an enforcing-VM AVC sweep passes (see
  `selinux/README.md`); they are not claimed confined meanwhile, and
  no other domain may ship permissive.
- Key-only SSH shipped in the image
  (`rootfs/etc/ssh/sshd_config.d/01-oxidation.conf`, first-obtained
  value wins): no root login, no password or keyboard-interactive
  auth, `AuthenticationMethods publickey`, `MaxAuthTries 3`, no X11 or
  agent forwarding. Provision keys via cloud-init, kickstart, or the
  first-boot helper. A password-only install can still use the console
  or Cockpit, but not SSH, until a key is added. Verify the effective
  policy on a booted host with `sshd -T` and a fresh key login before
  relying on it remotely.
- cloud-init defaults (`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`):
  `disable_root`, `ssh_pwauth: false`, locked default user in `wheel`
  with passwordless sudo, host keys deleted and regenerated per
  instance. Passwordless is deliberate: with a locked password and
  root disabled, password-required sudo can never authenticate and
  the key-only admin has no path to root. The injected key is
  root-equivalent; set a password and flip `NOPASSWD` to `PASSWD`
  in `/etc/sudoers.d/90-cloud-init-users` if that is not acceptable. Trim
  `datasource_list` per deployment so only the metadata source you use
  can provision the host.
- kdump: `kexec-tools` is installed, but arming is off the boot
  critical path and the reservation is large-host only
  (`crashkernel=8G-64G:256M,64G-:512M`,
  `rootfs/usr/lib/bootc/kargs.d/20-oxidation-kdump.toml`): measured
  2026-12-24, kdump took 23.894s of a 33.7s boot at 4 GiB and the
  reservation hid 256 MiB from the guest. Below 8 GiB RAM nothing
  is reserved; `kdump.service` is disabled and
  `oxidation-kdump.timer` arms it 60s after boot, where a unit
  drop-in conditions on `/sys/kernel/kexec_crash_size` so it skips
  cleanly instead of failing. The installer kickstart appends the
  same range and disables Anaconda's kdump addon so
  `crashkernel=auto` cannot re-reserve memory on small installs.
  Opt-in and crash-dump proof plan: [perf-boot.md](perf-boot.md). ntpd-rs (Rust, replacing
  chrony) and NetworkManager are enabled explicitly in the
  preset/Containerfile, not inherited from base presets; time sync
  points at `time.nrc.ca` only (checked in
  `tests/security-config.sh`; installer env still uses chrony).
- Per-instance identity is purged at image build: SSH host keys,
  `/etc/machine-id` (emptied), and the systemd random seed are removed
  in `Containerfile`, so clones generate fresh identities on first
  boot (sshd-keygen / cloud-init / systemd). Updates keep the deployed
  identity; only fresh installs regenerate. NetworkManager
  connection profiles are purged at build too (a profile bound to a
  build/proof NIC is dead weight on any other hardware; NM
  auto-creates a DHCP wired profile and cloud-init renders its
  own), and no hostname is baked into the image (the builder masks
  `/etc/hostname`; verified in the built layers 2026-12-24): the
  booted name comes from kickstart/cloud-init/the operator, with
  `oxidation` as the installer-side default -- never a proof name.
- firewalld default zone `public` allows only the `ssh` service,
  with no intra-zone forwarding
  (`rootfs/etc/firewalld/zones/public.xml`). Cockpit is installed
  as a disabled backup with no firewall opening; enabling it is
  two explicit steps (`systemctl enable --now cockpit.socket`
  plus `firewall-cmd --permanent --add-service=cockpit` and a
  reload), and on untrusted networks it belongs behind a VPN or
  in a trusted zone. The Rust web UI is loopback-only. Keep SSH
  key-only.
- Wi-Fi: `wpa_supplicant` and `NetworkManager-wifi` ship (7.2 MiB
  installed with dependencies, measured 2026-12-24) so spare
  laptops/mini-PCs can associate after first boot. The
  supplicant is D-Bus activated by NetworkManager and preset
  disabled, so nothing Wi-Fi runs on wired/cloud installs. It
  carries the EL10 targeted-policy type `NetworkManager_exec_t`
  (verified with `matchpathcon`); no Oxidation SELinux module
  change was needed, and association adds no listening service,
  so the firewall zone is unchanged. Wi-Fi credentials live in
  NetworkManager system-connections (root-owned, purged from
  the image at build like wired profiles). Association on real
  hardware is untested.
- Kernel/network sysctl baseline
  (`rootfs/usr/lib/sysctl.d/50-oxidation.conf`): kptr/dmesg restrict,
  unprivileged BPF off, `ptrace_scope=1`, protected links/fifos, no
  ICMP redirects or source routing. Forwarding and rp_filter are
  deliberately untouched; Podman/cloud routing and firewalld own that.
- `oxidation-agent` runs sandboxed (`DynamicUser`, `ProtectSystem=
  strict`, no capabilities, loopback-only via `IPAddressAllow`).
  `oxidation-web` is the default admin UI: socket-activated,
  loopback-only (127.0.0.1:9091), sandboxed, exits after 600 s idle.
  Without a token it is open to local users; reach it via SSH tunnel
  or authenticating proxy, never by widening the bind unauthenticated.
  Cockpit stays installed as backup with `cockpit.socket` disabled
  and no firewall opening (docs/rust-swaps.md).
- Services enabled: `oxidation-agent`, `sshd`, `firewalld`,
  `oxidation-web.socket`, cloud-init (all stages), `qemu-guest-agent`, the
  rootful `podman.socket` (root-owned, socket-activated; Cockpit's
  Podman page uses it. Disable it if you do not run root containers),
  and the background staging timer (`oxidation-update-stage.timer`;
  gated by `/etc/oxidation/update.conf`, opt-out there). The
  reboot-window timer ships disabled: reboot is the user's choice.
  Justification: staging on by default so security fixes are ready
  to apply; the staging service
  runs as root because `bootc upgrade` must, and is gated by the
  root-owned config, local-origin no-op, and health checks in
  [update.md](update.md).
  Preset (`80-oxidation.preset`) and the Containerfile enable list are
  kept in sync. Anything added needs a justification in its commit.
- No baked-in credentials: the qcow2 build config creates an `oxidation`
  user with no password or key; provisioning (cloud-init/Ignition or
  first-boot wizard) must inject the operator's SSH key. Images with a
  known password must never be published.
- Build hygiene: `bootc container lint` fails the build on warnings;
  dnf/cloud state is cleared from `/var` so no build-host state ships.
- Signed git commits (SSH signing) for changes to this repo.

## Planned (release blockers, not yet implemented)

- Verification on update (`bootc` signature policy), so a host only
  stages updates signed by the Oxidation key. Signing itself ships:
  cosign keyless signatures, SPDX SBOM and SLSA-style provenance are
  attested to the signed digest in both registries
  ([supply-chain.md](supply-chain.md)).
- Background staging is on by default (staging timer, shipped
  `auto_update=true`/`auto_reboot=false`, reboot user-chosen), but two
  gaps remain release blockers: there is no post-boot watchdog, so a
  deployment that stages cleanly and breaks after boot is not rolled
  back automatically (health checks are pre/post-stage only), and
  update signature policy is not enforced on the host (above), so
  auto-staging trusts the registry reference the host follows.
- Secure Boot with Oxidation's own key and UKI, TPM measured boot and
  attestation. Until then, hosts rely on the base distro's Secure Boot
  chain where the firmware supports it. A production public certificate is
  published and a test UKI signed with the production key booted under
  QEMU/OVMF via shim with the cert in MokList on 2026-12-23 (unsigned
  and no-MOK cases rejected); interactive MokManager enrollment,
  physical hardware, and a signed shipped artifact remain untested.
  The earlier [recorded QEMU test](secure-boot.md#recorded-disposable-key-test-2026-12-21-wave-11)
  used a disposable key.
- Boot-test verification of the shipped sshd/firewall/sysctl policy on
  a booted host (config is in the image and `sshd -T` was verified
  inside a built image 2026-12-21; first-boot behaviour (host-key
  generation, cloud-init, firewalld applying the zone) still needs a
  booted VM).
- Reproducible builds: pinned digests, `SOURCE_DATE_EPOCH`, and a
  verification rebuild in CI.

## Threat model (summary)

Assets: operator SSH keys and credentials on the host, data in `/var` and
containers, integrity of the running system image, update channel.

In scope threats: network attacker against exposed SSH/Cockpit; malicious
or compromised update image; vulnerable base package (CVE in EL10
userland); a compromised Oxidation daemon (`oxidation-agent`) trying to
escalate; supply-chain tampering between build and host.

Out of scope for v1: physical attacker with disk access (use LUKS and
firmware passwords; measured boot is planned, not present), malicious
root operator, kernel zero-days beyond upstream response, FIPS or RHEL
certification claims (explicit non-goals).

Mitigations map: firewall + key-only SSH + SELinux enforcing against the
network attacker; signed images + pinned digests + rollback against bad
updates; CVE process (`docs/cve-process.md`) and rebuild cadence against
base CVEs; dedicated SELinux domain for `oxidation-agent` (`selinux/`)
against daemon compromise.

## Setuid inventory

`scripts/setuid-inventory.sh [root]` lists every setuid/setgid file
(mode, owner, group, path); `--write-baseline FILE` records one and
`--baseline FILE` fails if a new or changed entry appears. Run it
against a built image, for example:

```sh
podman run --rm -v "$PWD/scripts:/scripts:ro" --security-opt label=disable localhost/oxidation:dev \
  bash /scripts/setuid-inventory.sh /
```

Measured 2026-12-20/21 against a locally built image and committed as
`scripts/setuid-baseline.txt` (21 entries; re-capture it in the same
commit whenever the package list changes): `chage`, `chfn`, `chsh`, `fusermount3`, `gpasswd`,
`mount`, `newgrp`, `passwd`, `pkexec`, `su`, `sudo` (4111), `umount`,
`write` (setgid tty), `polkit-agent-helper-1`, `utempter` (setgid
utmp), `grub2-set-bootflag`, `mount.nfs`, `pam_timestamp_check`, and
`unix_chkpwd`, plus Oxidation's self-built `sudo-rs`/`su-rs` at 4755
(docs/rust-tools.md; `/usr/bin/sudo` stays the EL10 original until
SELinux/PAM promotion gates pass), all root-owned. `/sysroot` OSTree objects are pruned by the script: they
duplicate the deployed set under per-build hash paths.
That duplicate setuid surface is a known, tracked risk: check a built
image against the committed baseline
(`bash /scripts/setuid-inventory.sh --baseline /scripts/setuid-baseline.txt /`
with the scripts directory mounted) so it cannot grow silently. Never
re-capture the baseline from a workstation scan.

## Secrets hygiene

`tests/security-config.sh` (CI) scans the tree for private-key and
common token patterns and fails on matches, reporting paths only. The
scan is a tripwire, not a guarantee: it does not cover git history.
`.gitignore` blocks `.env*`, `*.pem`, `*.key`, and SSH private-key
names from being added casually.

## Operator guidance

- Keep SELinux enforcing; if something breaks, capture AVCs
  (`ausearch -m avc -ts recent`) and file an issue instead of disabling it.
- Expose Cockpit only on trusted networks or behind a VPN; it is an admin
  interface, not a public web app.
- Provision SSH keys via cloud-init/Ignition/first-boot; password SSH
  auth is already disabled in the image, so add a key before first
  remote login, and confirm `sshd -T` shows the key-only policy.
- Stage updates, reboot in a maintenance window, and keep the previous
  deployment until the new one passes your checks (`bootc rollback`).
- Report vulnerabilities per `SECURITY.md`, never in a public issue with
  exploit details.
