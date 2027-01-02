# Oxidation Pure: 2.4 Bronze

Decision (Chris, 2026-12-24): **Pure is Oxidation.** Version
**2.4.0-alpha, codename Bronze** (2.0.0-beta milestone 1, bumped 2.1, 2.2, then 2.3 on 2026-12-25 for the Ventoy ISO, bare-metal console, and first-boot wizard/login fixes, then 2.4 on 2026-12-25 for the bootable dist rootfs tarball, READY-on-fail-closed, sibling serial-marker, and docs-accuracy fixes), is a fully Rust userspace on a
well-kept Linux kernel. It replaces the AlmaLinux/bootc/systemd
appliance (1.x Azure), which is frozen: donor code and reference
only, no new appliance release. Unstable is allowed in the alpha;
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
  locked by default; passwordless root is dead). `oxsh` (built
  into oxidation-init) authenticates, then execs brush as
  `/bin/sh`, the login shell, running as the admin uid. brush is
  pinned at 0.5.0 (commit `c10a4238`, static-musl build
  8,060,840 bytes, `scripts/brush-sh-conformance.sh` PASS on the
  build host and in the booted VM; docs/pure-shell-brush.md) and
  is the default in both rootfs builders: they build the pinned
  brush/coreutils themselves when no prebuilt binary is supplied,
  and only an explicit `OX_PURE_ALLOW_OXSH_SH=1` produces the
  interim oxsh-`/bin/sh` image the benchmark below used. oxsh
  remains the announced exec-failure fallback. SSH exec/shell
  lands in the same brush `/bin/sh` as the admin user, key-only.
  uutils coreutils 0.13.0 (static-musl multicall, full
  feat_os_unix_musl applet set including cp/mv/rm/df) ships by
  default the same way; scope, size budget and the
  cross-filesystem `mv` mtime caveat are in docs/pure-libc.md.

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
initramfs, moves the slot root onto `/` with `MS_MOVE` and
`chroot(".")` so user namespaces work for rootless compose,
execs stage 2 PID 1 from the read-only root;
ready marker `root=persistent`, `/` is ext4 ro and `/var` ext4 rw
in `/proc/mounts`), guard default-deny (DHCP + SSH) applied
before networking, SSH on port 22, marker persistence across
reboot verified, root and wrong-password console logins rejected,
admin console shell at uid 1000. Device manager beyond devtmpfs
(`crates/oxidation-init/src/devmgr.rs`): modalias coldplug via
`modules.alias`/`modules.dep`/`modules.builtin`, kobject uevent
hotplug (QEMU `device_add` proof), `/dev/disk/by-label` links,
optional firmware bundle path. SELinux tries enforcing in alpha
with a documented permissive fallback (Pure's own policy loaded
by PID 1; docs/pure-selinux-gates.md).

Alpha progress landed later on 2026-12-24 (main, small signed
commits; each item's gaps stay listed):

- **First-boot seed identity:** OXSEED USB, NoCloud `cidata`, and
  a console wizard (600 s per-answer idle timeout, fail-closed
  with no seed; Live/trial vs Install menu, Install running
  the hub installer, and no generated password:
  paste an SSH key or set your own),
  wired into PID 1 firstboot with seed wipe after use
  (`crates/oxidation-pure/src/seed.rs`, `wizard.rs`;
  `scripts/pure-seed-proof.py` proves keyless ISO + OXSEED and
  keyless ISO + cidata to SSH login, no-seed fail-closed, and
  wizard runs; docs/pure-installer.md). The installer warns when
  no credential is seeded.
- **Privilege separation:** SSH runs the monitor / pre-auth
  worker (uid 999) / session-helper split behind `--privsep`,
  now the Pure init service line, with monitor-side auth
  verification (`crates/oxidation-ssh/src/privsep_main.rs`,
  `scripts/ssh-privsep-itest.sh`; docs/pure-network-ssh.md).
  Honest limit: russh has no remote-signer hook, so the monitor
  passes the host key to the worker in memory over IPC; the
  worker cannot read the key file, but a compromised worker
  could see the key. The web UI keeps its first-boot token +
  HMAC session auth and now drops uid after bind
  (`--drop-to-user`, Pure line drops to `nobody`;
  `scripts/web-privsep-itest.sh`).
- **Wi-Fi transport:** `oxidation-wpa` has a real nl80211
  AF_NETLINK transport (scan/connect, control-port EAPOL) and a
  scan/connect CLI (`crates/oxidation-wpa/src/transport.rs`,
  `nl80211.rs`; docs/pure-wifi-wpa2.md). Proof so far is
  unit/mock plus the hwsim run of 2026-12-24 (Debian 13 generic
  VM on BITSoc: association + 4-way + DHCP + SSH over simulated
  air, scripts/wpa-hwsim-proof.sh; `mac80211_hwsim` was not
  present on the laptop or BITSoc kernels checked 2026-12-24).
  Real AP + Intel card proof is still owed and Pure remains
  wired-only in its claims. No WPA3-SAE, roaming,
  or EAP/802.1X.
- **Containers (alpha scope):** `oxidation-contain` does OCI
  registry pull with cosign verify-before-unpack (zero-dependency
  core, rustls HTTPS transport, pull CLI; live busybox pull
  proven 2026-12-24, docs/pure-containers.md). Seccomp
  enforcement is proven in QEMU (rootful deny: `Seccomp: 2`,
  unshare blocked, with an unconfined control pair), but the
  default profile still allows nested user namespaces and ~479
  syscalls, there is no LSM profile, the shipped sigstore-crate
  verifier behind the cosign trait is not landed (cosign CLI is
  dev/donor proof only). The `oxctl compose` subset
  (up/down/ps/config) is implemented and measured rootless
  (two busybox services, seccomp deny profile mandatory, port
  publishing, service-name DNS and named volumes wired
  2026-12-25; rootless cgroup placement on systemd hosts is a
  recorded gap). Compose networking runs in a per-project
  holder user+net namespace (bridge with no external
  interface, publishes proxied, authoritative-only DNS) and
  `up` applies the nft guard forward/input chains inside
  that netns over direct nfnetlink, rootful and rootless
  alike, failing closed if the kernel rejects it (measured
  rootless and rootful 2026-12-25, 25/25 proof checks incl.
  live table counters, dual-stack: project ULA fd10:9977::/64
  beside 10.99.77.0/24, AAAA + `[::1]` publishes; no DNAT
  anywhere, publish source address seen by containers is the
  gateway). Containers now ship in the rootfs (2026-12-24 night):
  `oxidation-contain-pull` (2,167,536 bytes stripped, budget
  3,000,000), static-musl youki 0.9.0 (8,740,376 bytes stripped,
  budget 12,000,000), `oxctl compose`, `/etc/subuid`+`subgid` for
  the admin user, and a CA bundle slot for registry HTTPS. Both
  rootfs builders fail closed without the pull binary. Proven
  in-guest (QEMU, BITSoc): live busybox pull in 0.799 s with the
  expected digests, unsigned refusal, compose config. In-guest
  `compose up` is proven 2026-12-25 (QEMU, laptop, two busybox
  services): PID 1 delegates
  `oxidation.slice/user-1000.slice` to the admin with
  cpu/io/memory/pids enabled, the ssh/console sessions live
  inside that subtree (common-ancestor migration rule), and
  the setuid-root Rust `newuidmap`/`newgidmap` helpers
  (451,360 bytes each) authorize the subordinate range, so
  containers get the full uid/gid map. Caveats measured in
  that proof: initramfs/ephemeral-var boots need youki
  `--no-pivot` (pivot_root is EINVAL on ramfs; compose
  detects it and prints a note), and youki rootless denies
  in-container `setgroups`, so `su`-style group init fails.
  Containers are not in the benchmark image, and neither are
  the brush/coreutils defaults that landed after it; a
  re-benchmark of the current rootfs against Debian is owed
  before any of those numbers describe the shipped image.
- **Benchmarks vs Debian 13** (serial clean-host run on
  bitsoc-svr, 2026-12-24 evening, 2 vCPU / 4 GiB, 5 alternating
  boots per side; full method, samples, and losses in
  [benchmarks/pure-vs-debian/2026-12-24/REPORT.md](../benchmarks/pure-vs-debian/2026-12-24/REPORT.md)):
  Pure SSH banner median 4.178 s vs Debian 12.666 s, idle RAM
  used 193.7 MiB vs 281.7 MiB, SSH latency median 0.070 s vs
  0.190 s (guard-paced), CPU workloads at parity (SHA-256
  175.6 vs 181.7 MiB/s, zlib-6 97.6 vs 97.5 MiB/s), exec loop
  5043/s vs 4121/s, and a measured loss on 512 MiB
  write+fsync (24.7 vs 27.6 MiB/s, ~11%, noisy host pool).
  Scope differs and is stated in the report: Pure does far
  less (6 user processes vs 113, no package manager/coreutils,
  oxsh interim, SELinux permissive, no Wi-Fi/containers in that
  image), so these are measured ratios on one host, not a
  general faster-than-Debian claim. Findings from that run:
  SFTP large `put` truncated (705 KiB failed) and oxidation-boot
  panicked if the serial console client was absent; both were
  fixed after the run (SFTP reads the russh channel so the
  receive window throttles instead of disconnecting, 8 MiB and
  64 MiB privsep puts byte-identical; bootloader console logging
  is best-effort, and the headless QEMU proof landed 2026-12-25:
  installed disk via oxidation-boot with an absent serial client
  booted to SSH 3/3, scripts/pure-alpha-boot-proof.py). The same slow-consumer disconnect class for shell/exec
  stdin was fixed the same way later on 2026-12-24 (stdin reads
  the russh channel so the receive window throttles; 8 MiB to a
  slow consumer byte-identical, no flood disconnect). The guard
  SSH rate limit (60/min/source,
  burst 60) still drops sustained unpaced automation past that.

Honest limits: direct-kernel boots without a slot still run
from the initramfs (ephemeral var, loudly logged); SELinux
enforcing is alpha-try with permissive fallback, not yet the
beta gate soak; coldplug can only load
modules actually shipped in the rootfs (the static list remains
the storage floor, unshipped drivers are logged not loaded); no
Wi-Fi association on hardware (transport + hwsim proof landed,
live-AP proof owed; wired-only claim), containers ship in the
rootfs (pull + youki + compose; in-guest pull and two-service
compose up proven 2026-12-25 with PID 1 cgroup delegation and
setuid newuidmap/newgidmap helpers; sigstore verifier and LSM
profile are gaps), A/B update + rollback proven end to end
in QEMU (stage, reboot, mark-good, tampered payload/manifest rejected,
bad-slot rollback; docs/pure-boot-update.md) and
`oxidation-abupdate` ships in the image, but in-guest
apply/mark-good/rollback are not yet available to the admin
account (no disk write, no sudo/root shell): today those
verbs run host-side against the disk image or from
installer/rescue media, with an init-owned staging path
planned,
the SELinux zero-AVC enforcing soak is a beta gate, real-disk
install from the live ISO ships in alpha (hub-and-spoke TUI,
QEMU/OVMF-proven; docs/pure-installer.md), and bare-metal and
Ventoy mileage are still owed. The keyless
alpha ISO and qcow2 boot under QEMU/OVMF to a login prompt and,
with an OXSEED seed disk, to SSH (2026-12-25, bitsoc-svr, KVM q35:
ISO READY 10.1-23.2 s across runs under parallel load, qcow2
9.3-9.6 s, no-seed ISO fails closed; scripts/pure-alpha-boot-proof.py);
that is a VM proof, not bare-metal mileage. Pure is
not yet proven installable on a machine you care about:
bare-metal install mileage is still owed.

## Architecture

```
UEFI/BIOS -> bootloader (GRUB interim; Rust/UKI decision pending)
  -> Linux kernel (EL10 donor now; own kernel build/config track)
  -> initramfs: /init = oxidation-init (host PID 1)
       mounts, modules, hostname, RTNETLINK + DHCP/static, DNS file
       supervisor: agent, web, ssh (restart/backoff, cgroups,
                   notify, socket activation, orphan reaping)
       console getty (oxsh) -> admin password auth -> brush /bin/sh as admin uid
       devmgr: modalias coldplug + uevent hotplug + by-label
  -> switch_root (installed disks): stage 2 PID 1 from slot root
  -> persistent var (alpha: A/B slots + ext4 var; docs/pure-installer.md)
```

Configuration is `/etc/oxidation/pure.conf` (line-based
`key=value`, unknown keys are an error) with kernel command-line
overrides (`ox.hostname=`, `ox.ip=`, `ox.getty=`). Services are
declared in the same file, optionally privilege-dropped as
`service=name@uid:gid:argv...`.

Each console getty runs in its own session and acquires its
console as controlling tty (best-effort: if the kernel refuses,
e.g. an aliased console that is already another session's
controlling tty, the getty warns on that console and still
offers login, without job control there). The controlling tty
and foreground process group carry through the exec into the
login shell, so Ctrl-C interrupts a foreground job, Ctrl-Z
stops one, and brush background jobs / `jobs` / `fg` resume
work on the console (serial-console boot-proof leg;
`scripts/pure-alpha-boot-proof.py`). One pinned-brush gap,
measured 2026-12-25 on the serial console: at brush 0.5.0,
Ctrl-C/Ctrl-Z *after* `fg` do not interrupt the resumed job
(it runs to completion; `set -m`, `TERM=xterm`, and the basic
input backend do not change this), `$!` expands empty for a
background job, and `kill %1` on a running background job
fails ("failed to send signal to process"; killing a stopped
job works). Until a brush upgrade fixes these, ending a
resumed job means waiting for it or killing its pid from
another session. Ctrl-C at the login
prompt itself is caught by
the getty and only flushes the typed line. Getty username and
password lines are capped at 8192 bytes and must be valid
UTF-8: an over-long or non-UTF-8 line is refused whole and
counted as a failed attempt (with the usual delay), never
truncated or lossy-decoded into a different credential to
verify, and its remainder is discarded so it cannot spill
into the next prompt. Every getty prompt also has a
whole-line input deadline (600 s at the username and
press-Enter prompts, 180 s at the password prompt): a line
nobody finishes is discarded, the tty input queue is
flushed so a partial password cannot leak into the next
prompt, and the getty re-prompts without counting a failed
attempt or feeding the lockout delay. The deadlines are
fixed in shipped builds: no environment variable,
`pure.conf` key, seed field, or kernel-cmdline token can
move or disable them (a short-deadline override exists only
in non-shipped `getty-test-timeout` proof builds, and the
image builders refuse a binary carrying it). The shadow
file the getty authenticates against is likewise fixed at
`/var/lib/oxidation/console/shadow` on var: no environment
variable, `pure.conf` key, seed field, or kernel-cmdline
token can redirect it (provisioning is the installer hash
injection or the firstboot seed copy into that path, and
the builders refuse a binary carrying the removed override
name). PID 1 spawns each getty with a cleared environment
plus an explicit allowlist, so unknown cmdline parameters
the kernel hands init as environment never reach the
pre-auth login path.

Services get the same treatment. PID 1 spawns each
long-running service (agent, web, ssh, and any other
`service=` line) and the Wi-Fi supplicant with a cleared
environment plus an explicit allowlist: `HOME=/root`,
`PATH=/bin:/usr/bin`, any `env_file=` assignments, and the
supervisor protocol variables (`LISTEN_FDS`/`LISTEN_FDNAMES`,
`NOTIFY_SOCKET`, `WATCHDOG_USEC`). The privileged firstboot
and guard oneshots likewise spawn cleared, with only `PATH`.
Nothing is inherited from PID 1, so a kernel-cmdline token
cannot set service knobs such as `OXIDATION_WEB_ALLOW_LAN` or
`OX_AGENT_ADDR`. Documented `OXIDATION_WEB_*`/`OX_AGENT_*`
operator config remains available through argv flags on the
service line (a bare program name with no path separator is
resolved by PID 1 against `/bin` and `/usr/bin` only, never
through PID 1's own environment; shipped lines use absolute
paths) or an `env_file=` attribute naming an
operator-owned file (for example
`service=agent[env_file=/var/lib/oxidation/agent.env]:/bin/oxidation-agent`;
a leading `-` in the path makes a missing file non-fatal, and
assignments overlay the `HOME`/`PATH` defaults). PID 1 never
forwards its own environment to a service. The built-in
oxsh fallback shell has no job control: Ctrl-C interrupts its
foreground `run` child, Ctrl-Z is disabled for the oxsh
session so it cannot wedge the shell.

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
inventoried per pin in [pure-unsafe-ledger.md](pure-unsafe-ledger.md)
(2026-12-25), not yet line-by-line audited.

| Component | Pure implementation | Language | Unsafe (ours) | Status | Owner |
| --- | --- | --- | --- | --- | --- |
| Kernel | EL10 6.12 donor kernel + modules | C (+ upstream Rust) | n/a | in-progress: own config/build, update cadence | kernel track |
| PID 1 / service manager | oxidation-init `--pure` host mode + supervisor | Rust | 0 | done (milestone 1); parity gaps in docs/init-parity.md | track A |
| libc | musl static-pie everywhere in the Pure rootfs (decision: [pure-libc.md](pure-libc.md)); build fails on any dynamic binary, no glibc fallback | C | n/a | done (alpha) for shipped binaries; sudo-rs/PAM dynamic gap remains | track B/C |
| Coreutils | uutils coreutils 0.13.0 static-musl multicall in image, full feat_os_unix_musl applet set symlinked per applet | Rust | 0 | done (alpha): cp/mv/rm/df included, caveats in pure-libc.md | track A/B |
| Tools (find/grep/sed/awk/tar) | uutils findutils 0.11.0 (find/xargs), uutils grep 0.2.0, uutils sed 0.3.0, hakuxyz awk 0.1.2, uutils tar git `c7d45d2`; static-musl, shipped by default in both builders + CI, 13,607,936 B total stripped against a 16,000,000 B budget | Rust + oniguruma/zstd C exceptions (named) | 0 | done (alpha): conformance gate in CI/chroot/in-VM, GNU differential 158/177 identical; tar subset (no `-C`/`-J`, member selection on list/extract silently ignored), sed case conversion broken, awk `BEGINFILE`/`ENDFILE` silently ignored, no egrep/fgrep/locate — gaps in [pure-tools.md](pure-tools.md) | tools track |
| Shell | brush 0.5.0 pinned (`c10a4238`) as `/bin/sh` and login shell by default in both builders; oxsh authenticator + explicit fallback, nushell optional | Rust | 0 | done (alpha): conformance PASS build host + in-VM, boot proof asserts brush login; upstream unsafe in pure-unsafe-ledger.md | track A/B |
| sudo / privilege escalation | none in image; sudo-rs in donor | Rust (donor) | 0 | gap: sudo-rs + policy in Pure | unassigned |
| NTP / time sync | none in image; ntpd-rs in donor | Rust (donor) | 0 | gap | unassigned |
| SSH | oxidation-ssh-beta (russh), key-only, non-root; monitor/worker/session privsep split is the Pure init line | Rust | 0 | done (alpha); host key passed to worker in memory (no russh remote-signer), PAM-equivalent gap; SFTP large-put and shell/exec stdin slow-consumer truncation fixed 2026-12-24 (8/64 MiB puts and 8 MiB slow-consumer exec byte-identical) | track B/C |
| Network config | RTNETLINK link/addr/route in PID 1 | Rust | 0 | done (basic); no bonding/VLAN/IPv6 SLAAC | track B |
| DHCP client | oxidation-net DORA + renewal supervisor (T1 renew/T2 rebind/NAK+expiry re-acquire), static fallback; PID 1 one-shot is the boot bridge | Rust | 0 | done (alpha): netns renewal proof; broadcast-from-unconfigured socket gate remains | track B |
| DNS | resolv.conf written by PID 1; glibc resolver | Rust + C | 0 | gap: Rust resolver/cache decision | track B |
| WiFi | oxidation-wpa nl80211 transport + scan/connect/boot CLI, control-port EAPOL with AF_PACKET fallback, seed [wifi] SSID + PMK-hash provisioning, PID 1 boot gate + DHCP-after-association + bounded reconnect | Rust | 0 | in-progress: hwsim association + 4-way + DHCP + SSH proof done 2026-12-24, AF_PACKET fallback hwsim proof 2026-12-25, boot-time wiring landed 2026-12-25; live AP proof owed, wired-only claim | track F |
| Firewall | oxidation-guard default-deny, direct nfnetlink apply (no `nft` binary), applied by PID 1 before networking | Rust | 0 | done (alpha): netns proof vs rendered ruleset + packet tests | track B |
| Containers | youki 0.9.0 static-musl + oxidation-contain, alpha scope (Chris, 2026-12-24); OCI pull + cosign verify-before-unpack policy + rustls HTTPS, compose subset, all shipped in rootfs with size budgets | Rust | 0 | in-progress: seccomp enforced in QEMU proof; in-guest pull proven 2026-12-24, in-guest two-service compose up proven 2026-12-25 (PID 1 cgroup delegation + setuid newuidmap/newgidmap, range uid/gid map); sigstore verifier, LSM profile gaps | containers track |
| Package manager | oxpkg (RPM/dnf wrapper, donor-shaped) | Rust | 0 | gap: Pure-native package/update format | unassigned |
| OS update / rollback | A/B slots in installed layout; `oxidation-abupdate` in image; boot/update proof | Rust | 0 | in-progress: `oxidation-abupdate` ships in the image; signed stage/reboot/mark-good, tampered payload and tampered manifest rejected, bad-slot rollback proven end to end in QEMU; in-guest apply/mark-good/rollback not yet available to the admin account (host-side or installer/rescue media today, init-owned staging path planned) | unassigned |
| Installer | oxidation-pure-install (hub TUI + scriptable) | Rust | 0 | done (alpha, QEMU-proven): live ISO hub (destination/network/admin spokes, typed disk-name erase confirmation, boot/mounted/seed disks excluded) installs ESP+root-a+root-b+var to a real block device or image file, staged from the live root, admin key/password into var, no baked host key; static mke2fs C exception in live media only, stripped from the installed root; bare-metal install mileage owed | installer track |
| Bootloader | Rust UEFI loader + UKI; decision (Chris, 2026-12-24): upstream Microsoft-signed shim is an accepted C exception | Rust + shim (C exception) | 0 | in-progress: shim/MOK hardware proof; serial-absent panic fixed 2026-12-24 (console logging best-effort, UEFI build verified), absent-serial headless QEMU proof 3/3 2026-12-25 | unassigned |
| Web UI | oxidation-web, loopback + first-boot token + HMAC session cookie + uid drop after bind (`nobody` in Pure) | Rust | 0 | done (alpha); TLS via proxy/SSH tunnel, no native TLS claim | web track |
| Agent / metrics | oxidation-agent | Rust | 0 | done (health/metrics); bootc probes to remove | agent track |
| Telemetry | oxidation-telemetry, opt-in, off by default | Rust | 0 | in-progress: not in milestone-1 image | telemetry track |
| Cloud-init / first boot | oxidation-pure-firstboot seed identity: OXSEED + NoCloud cidata + console wizard, seed wipe | Rust | 0 | done (alpha): seed proof script to SSH login, fail-closed no-seed, host key on var | installer track |
| Logging | PID 1 console + /var/log file; oxidation-log viewer (donor) | Rust | 0 | in-progress: structured journal, rotation, persistence | track A |
| Timers / cron | oxidation-init timer units (parser + supervisor) | Rust | 0 | in-progress: not exercised on Pure host yet | track A |
| User management | static /etc/passwd in image | n/a | 0 | gap: useradd/passwd, password hashing (argon2), PAM replacement | unassigned |
| Auth / PAM | key-only SSH; console admin Argon2id password, root locked, lockout + audit | Rust | 0 | done (alpha); sudo auth / user management still gap | track A |
| TLS / crypto | russh/ring for SSH; rustls HTTPS in oxidation-contain pull; web is plain HTTP loopback in proof | Rust | 0 | gap: rustls for web/agent, CA bundle management | web track |
| Device manager | devtmpfs + static list + devmgr coldplug/hotplug/by-label | Rust | 0 | done (alpha); no udev rules, no firmware user-helper | track A |
| SELinux | own monolithic policy (selinux/pure), PID 1 load + service domains + known-path relabel; alpha tries enforcing, permissive fallback documented | policy + Rust | 0 | gap: enforcing soak/AVC-clean beta gate, contain/netd/wpa/installer transition wiring | selinux track |
| Firmware | optional Intel bundle at `/lib/firmware`, absent by default (decided 2026-12-24) | binary | n/a | gap: optional package + licensing inventory | kernel track |
| Persistent rootfs | A/B ext4 slot root ro + ext4 var rw, switch_root stage 2 (install-proof proven) | Rust | 0 | done (alpha); encryption gap, in-guest A/B apply/mark-good/rollback gap (tool ships; host-side/rescue proof passes) | track A |
| Backup / restore | oxidation-backup (ships in Pure rootfs as `/bin/oxidation-backup`) | Rust | 0 | in-progress: user-files-only snapshot/wipe/restore drill proven 2026-12-25 as uid 1000, defaults aligned to user files (home directory into `$HOME/backups`) and whole-`/var` refused for non-root with a root-only message; identity-file (host key/web token) restore still owed and unproven, whole-`/var` is root-shell only by decision, no sudo/doas | unassigned |
| Crash handling | kernel panic reboot only | n/a | n/a | gap: kdump equivalent, watchdog | unassigned |
| Entropy / RNG | kernel CRNG | C | n/a | done via kernel; seed persistence gap | track A |

## Transition plan

1. **Now (2.4.0-alpha Bronze):** Pure lands on `main` trunk-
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
   claimed until one exists. The Pure site is live at
   oxidation.me (`site/index.html`, neutral project voice, no
   Pure download claimed, alpha targeted mid-to-late Jan 2027).
   No public announcement beyond the site before alpha evidence.
4. **Release artifacts:** alpha = rootfs + ISO + qcow2 (UEFI
   first, BIOS if cheap), sha256 sidecars, cosign keyless
   signing/SBOM/provenance per
   [pure-signed-artifacts.md](pure-signed-artifacts.md) (staged
   workflow, keyless gate, dry-run by default; keyless qcow2
   mode and the UEFI ISO builder have landed, signed/published
   alpha artifacts have not). Beta adds signed update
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
  oxidation-wpa; transport and CLI landed 2026-12-24),
  WPA3-SAE later. Alpha claims wired-only until the live-AP
  proof passes (hwsim proof done 2026-12-24); see
  [pure-wifi-wpa2.md](pure-wifi-wpa2.md).
- **brush is `/bin/sh` and the login shell.** brush 0.5.0 is
  pinned, conformance-tested on the build host and in-VM, and
  shipped by default: both rootfs builders and the CI
  alpha-artifacts workflow build the pinned brush (and uutils
  coreutils) when no prebuilt binary is supplied. oxsh is the
  console authenticator and explicit fallback only, never
  presented as POSIX sh.
- **find/grep/sed/awk/tar ship in alpha** (Chris, 2026-12-25; all
  five families, not scope-only). Rust implementations, pinned,
  static-musl, size-budgeted, conformance-gated in CI, chroot and
  the booted VM. oniguruma (find/grep) and zstd (tar) are named C
  exceptions, statically linked. tar is an alpha subset (no
  `-C`/`-J` yet), sed `\U` is broken upstream, awk is hakuxyz/awk
  because uutils awk panicked on printf/split/gsub/getline at the
  evaluated rev. Full record: [pure-tools.md](pure-tools.md).
- **SELinux enforcing-try in alpha.** Pure's own policy
  (`selinux/pure/policy.conf`) is compiled on the build host,
  loaded by PID 1, and services transition to confined domains
  (agent/web/SSH monitor+worker/guard/firstboot/getty/admin).
  `selinux=enforcing` is the shipped default; the documented
  fallback is `ox.selinux=permissive` on the kernel command line
  or `selinux=permissive` in pure.conf, and a policy-load failure
  falls back permissive loudly in alpha. The zero-AVC enforcing
  soak remains the beta gate (docs/pure-selinux-gates.md).
- **Intel firmware is an optional bundle**, not in the base image
  by default. The VM builder copies an explicitly provided bundle
  with a manifest; licensing inventory is still required before
  any bundle ships.
- **Containers are in alpha scope** (Chris, 2026-12-24; this
  supersedes the earlier same-day youki proof-only decision).
  youki + oxidation-contain ship in the rootfs: OCI pull with
  cosign verify-before-unpack policy and rustls HTTPS, compose
  subset, seccomp enforcement proven in QEMU, in-guest pull
  proven, in-guest two-service `compose up` proven 2026-12-25
  (PID 1 cgroup delegation, setuid `newuidmap`/`newgidmap`).
  Still gaps: the sigstore-crate verifier (cosign CLI is donor
  proof only), source-IP preservation, and an LSM profile for
  containers. See [pure-containers.md](pure-containers.md).

## Risks

- **Scope:** a userspace is dozens of subsystems (inventory above).
  The beta will be missing things people expect; saying so plainly
  is the mitigation, plus VM-first positioning.
- **Hardware diversity:** virtio and e1000e are proven; real NICs,
  WiFi, storage controllers, and firmware blobs are not. Bare-metal
  mileage is the long pole for beta.
- **Security posture:** web UI is loopback-only, token-
  authenticated, and uid-dropped after bind; SSH is key-only
  with the privsep split (host key still passes to the worker
  in memory). SELinux tries enforcing in alpha with permissive
  fallback; the beta soak is still owed.
  Console passwordless root is fixed: admin Argon2id password,
  root locked by default. Guard applies over direct nfnetlink,
  no `nft` binary.
  All are milestone-only and gated before alpha/beta, but a leaked
  proof image would be a bad look; proof keys are ephemeral and
  images are not published.
- **Kernel supply:** the EL10 donor kernel is now a pinned,
  SHA256+GPG-verified, cached fetch of exactly two RPMs
  (`kernel-core` + `kernel-modules-core`, no Alma userspace),
  wired into the alpha-artifacts CI dry-run; provenance and
  bump procedure in [pure-kernel-donor.md](pure-kernel-donor.md).
  It is still a bridge: own kernel build/config/CVE cadence is
  required before beta, with module signing and Secure Boot.
- **Dependency unsafe and advisories:** russh had a heavy advisory
  cadence in 2026; pins are exact and bumps are deliberate.
  Dependency unsafe is inventoried in pure-unsafe-ledger.md;
  the line-by-line review of exposed unsafe is a beta gate.
- **Capacity:** one maintainer, graduation May 2027, NYC move June
  2027. Dates below assume swarm-assisted parallel tracks and slip
  if Chris's time does.
- **Data loss:** the persistent A/B + var layout is proven in
  the install proof, and signed A/B stage/reboot/mark-good,
  tampered payload/manifest rejection, and bad-slot rollback
  are proven end to end in QEMU and `oxidation-abupdate`
  ships in the image, but in-guest apply/mark-good/rollback
  are not yet available to the admin account and there is
  no encryption; alpha disk layout decisions are
  hard to reverse and need care before anyone installs. The
  benchmark findings (SFTP large-put truncation, shell/exec
  stdin slow-consumer disconnect, bootloader serial-absent
  panic) were fixed on 2026-12-24; the absent-serial headless
  QEMU proof passed 3/3 on 2026-12-25
  (scripts/pure-alpha-boot-proof.py).

## Timeline (realistic, not fantasy)

Assumptions: parallel swarm tracks land on `main` daily, Chris
reviews and decides quickly, free/subscription compute only, VM
first, x86_64 UEFI first, no WiFi in alpha.

| Milestone | Target | What moves it |
| --- | --- | --- |
| M1 VM boot proof, 2.0.0-beta tag | done 2026-12-24 | - |
| Alpha ISO/qcow2: persistent var + installer + seed first-boot + firewall default-deny + console password + switch_root + device manager + privsep SSH/web + brush/coreutils + containers in rootfs (in-guest pull and two-service compose up proven 2026-12-25) done (alpha proof); remaining signed/published artifacts, in-guest A/B apply/mark-good/rollback for the admin account, bare-metal/Ventoy retest (real-disk install from the live ISO shipped in alpha, QEMU-proven) | 2-4 weeks: mid to late Jan 2027 | Secure Boot signing, user/auth model |
| Beta for ~10 diverse users: bare-metal + cloud boots, WiFi or documented wired-only, containers or documented none, SELinux enforcing, backup/restore, update + rollback proof, docs | 6-10 weeks after alpha: Mar-Apr 2027 | hardware diversity, WiFi, container runtime choice, support load from first users |
| Pure fully replaces appliance (archive complete, README/site Pure-only, 1.1 EOL notice) | at beta, Apr 2027 | alpha evidence quality |
| Stable 2.0 (not beta) | 4-7 months from now: Apr-Jul 2027 | beta bug rate, kernel supply chain, Chris's May/Jun 2027 capacity |

Anything faster than this is a demo, not a beta. The dates move
right if a track stalls on auth, storage, or bootloader work, and
left only if alpha scope is cut (for example wired-only, no
containers in beta).
