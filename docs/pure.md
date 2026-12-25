# Oxidation Pure: 2.0 Bronze

Decision (Chris, 2026-12-24): **Pure is Oxidation.** Version
**2.0.0-beta, codename Bronze**, is a fully Rust userspace on a
well-kept Linux kernel. It replaces the AlmaLinux/bootc/systemd
appliance (1.x Azure), which is frozen: donor code and reference
only, no new appliance release. Unstable is allowed in the beta;
the kernel is not rewritten and no such claim is made.

Work is trunk-based: Pure lands on `main` in small signed commits,
short-lived local worktrees are staging only, branches are deleted
after merge, `main` stays buildable, incomplete work is
feature-flagged or clearly marked experimental, and a breaking
change is reverted rather than left red. The tag `v2.0.0-beta`
marks the milestone-1 VM boot proof. There is no public
announcement and no published Pure release artifact yet.

## Milestone 1: VM boot proof (2026-12-24)

`scripts/pure-build-vm.sh` builds the bundle and
`scripts/pure-boot-test.py` boots and proves it in QEMU (KVM,
512 MiB, 2 vCPU, virtio-net, QEMU user networking):

- EL10 kernel 6.12.0-264.28.1.el10_3 extracted from the donor
  appliance image. Kernel donor only; no Alma userspace enters Pure.
- Initramfs rootfs (11 MiB uncompressed, 4.4 MiB gzipped) whose
  `/init` is `oxidation-init` running as host PID 1
  (`crates/oxidation-init/src/pure.rs`): mounts proc/sys/devtmpfs/
  devpts/tmpfs/cgroup2, sets hostname, loads the listed modules
  with `finit_module` (failover, net_failover, virtio_net, e1000e),
  brings up loopback and eth0 over RTNETLINK, takes a DHCP lease
  (minimal one-shot client; static fallback documented below),
  supervises the Rust services, respawns a console getty, reaps
  orphans, and powers off/reboots through the reboot syscall after
  stopping services.
- Services: `oxidation-agent` (127.0.0.1:9109), `oxidation-web`
  (127.0.0.1:9091 loopback-only **and** token-authenticated: the
  token is generated on var at first boot, 0600, never baked into
  the image; session cookies are HMAC-signed, 24 h, HttpOnly,
  SameSite=Strict — see [web-ui-auth-tls.md](web-ui-auth-tls.md)),
  `oxidation-ssh-beta`
  (russh, 0.0.0.0:2222, key-only, runs as uid 1000 admin, refuses
  root).
- Console: admin password login (Argon2id shadow on var, root
  locked by default; passwordless root is dead), into `oxsh`
  running as the admin uid. `oxsh` is the interim shell built
  into oxidation-init; brush is the decided `/bin/sh` target
  (Chris, 2026-12-24) and is not packaged yet. SSH exec/shell
  lands in the same `oxsh` as the admin user, key-only.

Measured on the development laptop under swarm load (noisy, not
marketing numbers; scope differs from the appliance, which boots a
full systemd target with far more services):

| | Pure milestone 1 | Appliance 1.1 (for scale) |
| --- | --- | --- |
| QEMU start to PID 1 ready | 1.08 s | boot-finished 14.9 s |
| PID 1 start to services spawned | 66 ms | n/a |
| Login prompt | 1.08 s | n/a |
| Image | kernel 16 MiB + initramfs 4.4 MiB; ESP qcow2 34 MiB | container image ~1.98 GB |
| Guest RAM | 512 MiB guest, ~408 MiB free after boot | idle 443 MiB used |

The ESP qcow2 (GRUB EFI, interim C bootloader, see inventory) was
also booted under OVMF to the login prompt with a DHCP lease.
Static addressing (`ox.ip=static`, or
`ox.ip=a.b.c.d/nn[,gateway[,dns]]` on the kernel command line) was
boot-proven as the fallback when DHCP does not answer. The proof
SSH key is ephemeral, generated under `output/pure/`, never
committed; it enters the image only as a public first-boot seed.
Installed systems get the operator key injected into the var
partition by the installer, and there is no host key in the image
at all: first boot generates it on var (docs/pure-installer.md).

Installed-disk alpha (proven by `scripts/pure-install-proof.py`):
ESP + root-a + root-b + ext4 var, admin key and console password
hash injected at install, host key generated at first boot and
kept across reboot, **switch_root into the persistent slot root**
(stage 1 initramfs moves var/dev/proc/sys/run/tmp, deletes the
initramfs, chroots, execs stage 2 PID 1 from the read-only root;
ready marker `root=persistent`, `/` is ext4 ro and `/var` ext4 rw
in `/proc/mounts`), guard default-deny (DHCP + SSH) applied
before networking, SSH on port 22, marker persistence across
reboot verified, root and wrong-password console logins rejected,
admin console shell at uid 1000. Device manager beyond devtmpfs
(`crates/oxidation-init/src/devmgr.rs`): modalias coldplug via
`modules.alias`/`modules.dep`/`modules.builtin`, kobject uevent
hotplug (QEMU `device_add` proof), `/dev/disk/by-label` links,
optional firmware bundle path. SELinux is pinned
permissive-alpha (enforcing is the beta gate; no policy loaded
yet).

Honest limits: direct-kernel boots without a slot still run
from the initramfs (ephemeral var, loudly logged); no SELinux
policy load (permissive-alpha only); coldplug can only load
modules actually shipped in the rootfs (the static list remains
the storage floor, unshipped drivers are logged not loaded); no
WiFi (Rust WPA2 supplicant is the decided path, no iwd; not
built yet), no containers in the rootfs (youki is proof-only, no
alpha commitment), brush `/bin/sh` not packaged yet, and
block-device install is still an alpha gate. Pure is not
installable on a machine you care about yet.

## Architecture

```
UEFI/BIOS -> bootloader (GRUB interim; Rust/UKI decision pending)
  -> Linux kernel (EL10 donor now; own kernel build/config track)
  -> initramfs: /init = oxidation-init (host PID 1)
       mounts, modules, hostname, RTNETLINK + DHCP/static, DNS file
       supervisor: agent, web, ssh (restart/backoff, cgroups,
                   notify, socket activation, orphan reaping)
       console getty -> admin password auth -> oxsh as admin uid
       devmgr: modalias coldplug + uevent hotplug + by-label
  -> switch_root (installed disks): stage 2 PID 1 from slot root
  -> persistent var (alpha: A/B slots + ext4 var; docs/pure-installer.md)
```

Configuration is `/etc/oxidation/pure.conf` (line-based
`key=value`, unknown keys are an error) with kernel command-line
overrides (`ox.hostname=`, `ox.ip=`, `ox.getty=`). Services are
declared in the same file, optionally privilege-dropped as
`service=name@uid:gid:argv...`.

Zero `unsafe` in Oxidation code remains a hard rule (workspace lint
`unsafe_code = "deny"`, no exceptions added for Pure). Syscalls go
through rustix's safe API. Dependencies (rustix, tokio, russh,
portable-pty, ring) contain their own unsafe internally; that is
not counted as Oxidation code and is not yet audited line by line.

## Component inventory

Status: **done** = working in the milestone-1 image or donor-proven
and carried over; **in-progress** = code exists, not yet Pure-host
proven; **gap** = missing or interim non-Rust. Unsafe counts are
Oxidation-code counts (all zero by lint); dependency unsafe is
unaudited everywhere.

| Component | Pure implementation | Language | Unsafe (ours) | Status | Owner |
| --- | --- | --- | --- | --- | --- |
| Kernel | EL10 6.12 donor kernel + modules | C (+ upstream Rust) | n/a | in-progress: own config/build, update cadence | kernel track |
| PID 1 / service manager | oxidation-init `--pure` host mode + supervisor | Rust | 0 | done (milestone 1); parity gaps in docs/init-parity.md | track A |
| libc | musl static-pie everywhere in the Pure rootfs (decision: [pure-libc.md](pure-libc.md)); build fails on any dynamic binary, no glibc fallback | C | n/a | done (alpha) for shipped binaries; sudo-rs/PAM dynamic gap remains | track B/C |
| Coreutils | oxsh builtins only in image; uutils in donor | Rust | 0 | gap: package uutils into Pure rootfs | unassigned |
| Shell | brush is /bin/sh (decided 2026-12-24); oxsh interim console, nushell optional | Rust | 0 | in-progress: package static-musl brush in rootfs builders | track A/B |
| Shell | oxsh built-in interim; decision (Chris, 2026-12-24): brush as `/bin/sh` | Rust | 0 | in-progress: package brush, keep oxsh until then | track A |
| sudo / privilege escalation | none in image; sudo-rs in donor | Rust (donor) | 0 | gap: sudo-rs + policy in Pure | unassigned |
| NTP / time sync | none in image; ntpd-rs in donor | Rust (donor) | 0 | gap | unassigned |
| SSH | oxidation-ssh-beta (russh), key-only, non-root; privsep/session contract in `oxidation-ssh::privsep` | Rust | 0 | done (milestone 1); monitor/worker split + PAM-equivalent gaps | track B/C |
| Network config | RTNETLINK link/addr/route in PID 1 | Rust | 0 | done (basic); no bonding/VLAN/IPv6 SLAAC | track B |
| DHCP client | oxidation-net DORA + renewal supervisor (T1 renew/T2 rebind/NAK+expiry re-acquire), static fallback; PID 1 one-shot is the boot bridge | Rust | 0 | done (alpha): netns renewal proof; broadcast-from-unconfigured socket gate remains | track B |
| DNS | resolv.conf written by PID 1; glibc resolver | Rust + C | 0 | gap: Rust resolver/cache decision | track B |
| WiFi | none in Pure | Rust (planned) | 0 | gap: Rust WPA2 supplicant decided (no iwd), in progress | track F |
| Firewall | oxidation-guard default-deny, direct nfnetlink apply (no `nft` binary), applied by PID 1 before networking | Rust | 0 | done (alpha): netns proof vs rendered ruleset + packet tests | track B |
| Containers | youki + oxidation-contain (alpha) | Rust | 0 | in-progress: seccomp enforced proof, pull/network/storage | containers track |
| WiFi | none yet; decision (Chris, 2026-12-24): Rust WPA2 supplicant, no wpa_supplicant/iwd C exception | Rust (planned) | 0 | gap: WPA2-PSK supplicant to write; wired-first until then | unassigned |
| Firewall | oxidation-fw CLI (firewalld-shaped, donor); no rules loaded in Pure | Rust | 0 | gap: nftables netlink loader in PID 1/agent | unassigned |
| Containers | youki + oxidation-contain, alpha scope (Chris, 2026-12-24: containers needed in alpha) | Rust | 0 | in-progress: seccomp enforced proof, pull/network/storage, oxctl compose subset | containers track |
| Package manager | oxpkg (RPM/dnf wrapper, donor-shaped) | Rust | 0 | gap: Pure-native package/update format | unassigned |
| OS update / rollback | oxidation-update policy + oxpkg staging (donor) | Rust | 0 | gap: A/B slots, signed images, health-gated rollback on Pure | unassigned |
| Installer | oxidation-pure-install (TUI + scriptable) | Rust | 0 | done (alpha): ESP+root-a+root-b+var disk image, admin key into var, no baked host key | installer track |
| Bootloader | Rust UEFI loader + UKI; decision (Chris, 2026-12-24): upstream Microsoft-signed shim is an accepted C exception | Rust + shim (C exception) | 0 | in-progress: shim/MOK hardware proof | unassigned |
| Web UI | oxidation-web, loopback + first-boot token + HMAC session cookie | Rust | 0 | done (alpha); TLS via proxy/SSH tunnel, no native TLS claim | web track |
| Agent / metrics | oxidation-agent | Rust | 0 | done (health/metrics); bootc probes to remove | agent track |
| Telemetry | oxidation-telemetry, opt-in, off by default | Rust | 0 | in-progress: not in milestone-1 image | telemetry track |
| Cloud-init / first boot | oxidation-pure-firstboot + cloud-init subset | Rust | 0 | done (alpha): first-boot host key on var, admin key seeding, hostname from var | installer track |
| Logging | PID 1 console + /var/log file; oxidation-log viewer (donor) | Rust | 0 | in-progress: structured journal, rotation, persistence | track A |
| Timers / cron | oxidation-init timer units (parser + supervisor) | Rust | 0 | in-progress: not exercised on Pure host yet | track A |
| User management | static /etc/passwd in image | n/a | 0 | gap: useradd/passwd, password hashing (argon2), PAM replacement | unassigned |
| Auth / PAM | key-only SSH; console admin Argon2id password, root locked, lockout + audit | Rust | 0 | done (alpha); sudo auth / user management still gap | track A |
| TLS / crypto | russh/ring for SSH; web is plain HTTP in proof | Rust | 0 | gap: rustls for web/agent, CA bundle management | web track |
| Device manager | devtmpfs + static list + devmgr coldplug/hotplug/by-label | Rust | 0 | done (alpha); no udev rules, no firmware user-helper | track A |
| SELinux | permissive-alpha pin, no policy loaded | policy | n/a | gap: policy load + relabel; enforcing is beta | unassigned |
| Firmware | optional bundle at `/lib/firmware`, absent by default | binary | n/a | Intel bundle optional (decided); licensing inventory gap | kernel track |
| Persistent rootfs | A/B ext4 slot root ro + ext4 var rw, switch_root stage 2 | Rust | 0 | done (alpha); encryption gap | track A |
| Device manager | devtmpfs + static module list in PID 1 | Rust | 0 | gap: modalias coldplug, firmware loading, hotplug events | track A |
| SELinux | decision (Chris, 2026-12-24): permissive in alpha, enforcing required for beta | policy | n/a | gap: policy load in PID 1, relabel, enforcing soak is a beta gate | unassigned |
| Firmware | decision (Chris, 2026-12-24): Intel firmware optional, not baked by default | binary | n/a | gap: optional package + licensing inventory | kernel track |
| Persistent rootfs | initramfs only | n/a | 0 | gap: disk layout, fs choice (ext4/xfs/btrfs), encryption | alpha blocker |
| Backup / restore | oxidation-backup prototype (donor) | Rust | 0 | in-progress | unassigned |
| Crash handling | kernel panic reboot only | n/a | n/a | gap: kdump equivalent, watchdog | unassigned |
| Entropy / RNG | kernel CRNG | C | n/a | done via kernel; seed persistence gap | track A |

## Transition plan

1. **Now (2.0.0-beta, milestone 1):** Pure lands on `main` trunk-
   based. Appliance code (Containerfile, bootc scripts, systemd
   units) stays in tree as donor/reference, frozen: bugfixes only
   if they unblock Pure, no appliance release prep.
2. **Archive point:** when the alpha boots from disk, tag the last
   appliance state (`appliance-final-1.1` or similar) and move
   appliance-only paths under `archive/appliance/` or a long-lived
   `appliance-1.x` branch, whichever keeps history readable.
   Containerfile/bootc removal from the build path happens then,
   not before, so donor extraction (kernel, modules) keeps working.
3. **README/website:** README is Pure-first (appliance marked
   legacy, 1.1 the last appliance release) with no Pure download
   claimed until one exists. oxidation.me stays the 1.1 page
   until alpha; Pure site copy is drafted in
   [site/pure-copy-draft.md](site/pure-copy-draft.md), not
   deployed. No public announcement before alpha evidence.
4. **Release artifacts:** alpha = rootfs + ISO + qcow2 (UEFI
   first, BIOS if cheap), sha256 sidecars, cosign keyless
   signing/SBOM/provenance per
   [pure-signed-artifacts.md](pure-signed-artifacts.md) (staged
   workflow, keyless gate, dry-run by default; qcow2/ISO
   builders still blocked there). Beta adds signed update
   images and a rollback proof. Nothing is published from a
   dirty tree, and public artifacts are keyless.
5. **Migration for 1.1 users:** there is no in-place upgrade from
   the appliance to Pure and none is promised. Path is: back up
   data and SSH host keys, install Pure fresh, restore. The 1.1
   qcow2/ISO stay downloadable; security fixes for 1.1 are
   best-effort only and stop at Pure beta. Anyone running 1.1 in
   anger should treat it as a beta that will be replaced, which is
   what its release notes already say.
6. **Integration queue:** track A owns main landing order during
   the transition. Tracks stage in short-lived worktrees, land
   small signed commits on `main` in the same pass, delete staging
   branches after merge, and keep CI fast and green before push.

## Decisions (Chris, 2026-12-24)

- **shim is an approved C exception** for the Secure Boot chain
  (MOK enrollment path), alongside mke2fs (installer/build-host
  only). Pure is a fully Rust userspace *with named exceptions*;
  the exceptions are listed wherever the claim is made, never
  hidden. The bootloader and kernel signing story is in
  [pure-boot-update.md](pure-boot-update.md).
- **Wi-Fi: Rust WPA2 supplicant.** No iwd/wpa_supplicant C
  exception. WPA2-PSK first (nl80211 + EAPOL 4-way handshake in
  oxidation-net), WPA3-SAE later. Alpha is wired-only until the
  supplicant is implemented and proven; see
  [pure-network-ssh.md](pure-network-ssh.md).
- **brush is `/bin/sh`.** Rootfs builders accept a static-musl
  brush binary and install it as `/bin/sh`; oxsh stays the interim
  console shell and is never presented as POSIX sh. Packaging a
  pinned brush build in CI is the remaining work.
- **SELinux permissive in alpha.** No policy load and no enforcing
  claim; `selinux=enforcing` in pure.conf is rejected by PID 1 so
  config cannot claim enforcement that does not exist. Enforcing
  soak is a beta gate.
- **Intel firmware is an optional bundle**, not in the base image
  by default. The VM builder copies an explicitly provided bundle
  with a manifest; licensing inventory is still required before
  any bundle ships.
- **youki is proof-only.** The rootless OCI proof stands, but youki
  is not shipped in the alpha rootfs and Pure makes no container
  runtime claim. Shipping it needs seccomp support and a fresh
  decision.

## Risks

- **Scope:** a userspace is dozens of subsystems (inventory above).
  The beta will be missing things people expect; saying so plainly
  is the mitigation, plus VM-first positioning.
- **Hardware diversity:** virtio and e1000e are proven; real NICs,
  WiFi, storage controllers, and firmware blobs are not. Bare-metal
  mileage is the long pole for beta.
- **Security posture:** unauthenticated web UI (loopback only in
  the alpha profile), no SELinux policy load (permissive-alpha).
  Console passwordless root is fixed: admin Argon2id password,
  root locked by default. Guard applies over direct nfnetlink,
  no `nft` binary.
  All are milestone-only and gated before alpha/beta, but a leaked
  proof image would be a bad look; proof keys are ephemeral and
  images are not published.
- **Kernel supply:** donor EL10 kernel extraction is a bridge, not
  a supply chain. Own kernel build/config/CVE cadence is required
  before beta, with module signing and Secure Boot.
- **Dependency unsafe and advisories:** russh had a heavy advisory
  cadence in 2026; pins are exact and bumps are deliberate.
  Dependency unsafe is unaudited.
- **Capacity:** one maintainer, graduation May 2027, NYC move June
  2027. Dates below assume swarm-assisted parallel tracks and slip
  if Chris's time does.
- **Data loss:** no persistent root yet means no upgrade story;
  alpha disk layout decisions (A/B, encryption) are hard to reverse
  and need care before anyone installs.

## Timeline (realistic, not fantasy)

Assumptions: parallel swarm tracks land on `main` daily, Chris
reviews and decides quickly, free/subscription compute only, VM
first, x86_64 UEFI first, no WiFi in alpha.

| Milestone | Target | What moves it |
| --- | --- | --- |
| M1 VM boot proof, 2.0.0-beta tag | done 2026-12-24 | - |
| Alpha ISO/qcow2: persistent var + installer + first-boot keys + firewall default-deny + console password + switch_root + device manager done (alpha proof); remaining signed artifacts, block-device install | 2-4 weeks: mid to late Jan 2027 | Secure Boot signing, user/auth model |
| Beta for ~10 diverse users: bare-metal + cloud boots, WiFi or documented wired-only, containers or documented none, SELinux enforcing, backup/restore, update + rollback proof, docs | 6-10 weeks after alpha: Mar-Apr 2027 | hardware diversity, WiFi, container runtime choice, support load from first users |
| Pure fully replaces appliance (archive complete, README/site Pure-only, 1.1 EOL notice) | at beta, Apr 2027 | alpha evidence quality |
| Stable 2.0 (not beta) | 4-7 months from now: Apr-Jul 2027 | beta bug rate, kernel supply chain, Chris's May/Jun 2027 capacity |

Anything faster than this is a demo, not a beta. The dates move
right if a track stalls on auth, storage, or bootloader work, and
left only if alpha scope is cut (for example wired-only, no
containers in beta).
