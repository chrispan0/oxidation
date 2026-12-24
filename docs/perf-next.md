# Speed round 3: boot transaction and idle set trim

Branch `perf/speed-next`, rebased on main `a68e83e` (Rust swaps,
russh beta, Wi-Fi, CA/host-key repair, and the perf-strip round:
sssd/irqbalance/bootc-fetch timer off, NM wait-online capped at
20 s, cloud-init off on ISO installs - [perf-strip.md](perf-strip.md)). Baseline measured 2026-12-24:
boot-finished 14.9 s (kernel 1.2 s + initrd 3.2 s + userspace
10.5 s, `benchmarks/vm-compare/results/2026-12-24-perf-slim/` and
the integrated remeasure), SSH works at about 15.1 s median, idle
454-462 MiB used / 260-265 MiB RSS sum, 16 services running.
Debian 13 in the same VM shape finishes in 9.8 s and idles at
272 MiB. Round 1-2 removed kdump (23.9 s) and cockpit-issue
(3.8 s) from the boot path ([perf-boot.md](perf-boot.md),
[perf-slim.md](perf-slim.md)); this round removes the next set of
units that sit in the boot transaction or the idle set without
earning it. Raw numbers below, win or lose; no claim is made from
a number that is not shown.

## What the blame actually says now

Full blame top entries are serial-device activation (~3.7 s,
same on AlmaLinux on this q35 shape) and the cloud-init chain:
`cloud-init-local` 1.571 s before `network-pre.target`, then
NetworkManager + `NetworkManager-wait-online`, then
`cloud-init` (network stage) 782 ms, `cloud-config`, and
`cloud-final` after `multi-user.target`. SSH still only starts
after the cloud-init network stage in the serial log even though
the early-sshd drop-in removed `Before=sshd.service`: host keys
are cloud-init's to generate on first boot
(`sshd-keygen@.service` is condition-skipped while cloud-init is
active), and authentication needs the provisioned user anyway.
That ordering is kept; the banner is not the bottleneck worth
breaking host-key correctness for.

Kept after checking, with reasons: cloud-init stages and module
list (provisioning compatibility; per-module blame is now captured
by `benchmarks/vm-compare/probe.sh` via `cloud-init analyze show`
so a future trim is measured, not guessed), NetworkManager and
firewalld (RHEL compatibility surface), Plymouth in the 94 MB
generic initramfs (branded splash, [boot-splash.md](boot-splash.md)),
firmware/locale/doc/font payload and the Rust shell tools
(product calls already recorded in [perf-slim.md](perf-slim.md)
and [image-size.md](image-size.md); none run at boot or idle),
lvm2-monitor (bare-metal feature) and mdmonitor
(condition-skipped when unconfigured, so it costs a job, not a
daemon). sssd/irqbalance were already stripped by perf-strip.

## Changes

1. **NFS client stack off by default.** The base image enables
   `nfs-client.target` in `multi-user.target`, pulling
   `rpc-statd-notify.service` (`Wants=network-online.target`) and
   `gssproxy.service` (idle Kerberos proxy daemon) into every
   boot. Disabled in preset and image. fstab NFS mounts still
   pull `remote-fs.target`; Kerberized NFS operators run
   `systemctl enable --now nfs-client.target gssproxy.service`.
2. **ntpd-rs off `network-online.target`.** Upstream
   `ntpd-rs.service` is `After=`/`Wants=network-online.target`,
   adding a second wait-online guarantee on top of cloud-init's.
   The daemon polls its sources continuously and disciplines the
   clock once one answers, so a drop-in orders it after
   `network.target` only (chronyd's upstream ordering).
3. **oxidation-agent off `network.target`.** The agent binds
   loopback only (`IPAddressAllow=localhost`); ordering it after
   NetworkManager startup serialized a host-local socket behind
   network bring-up for nothing.
4. **Bootloader update deferred.** `bootloader-update.service`
   (bootc `bootupctl update` oneshot in `multi-user.target`) is
   disabled in the boot transaction and run by
   `oxidation-bootloader-update.timer` 120 s after boot, the
   same pattern as kdump and cockpit-issue. It still runs every
   boot; a crash inside the window runs it next boot with the
   previous bootloader, as a crash during the boot-time run
   would. Opt back in: `systemctl enable bootloader-update.service`.

Existing installs: the `/usr` drop-ins and preset apply on
update, but enablement symlinks live in `/etc`, so an installed
host keeps `nfs-client.target`/`gssproxy`/`bootloader-update`
enabled until the operator disables them (the timer ships
enabled in the image; check
`systemctl is-enabled oxidation-bootloader-update.timer`).

## A/B verification

Not run yet, and no speed or RAM claim is made for this round
until it is. On 2026-12-24 the laptop was saturated by sibling
work (three concurrent `podman build`s including the integrated
main remeasure, plus QEMU bench guests; load average 40-53 on
16 threads), so a build/boot A/B from this branch would have
measured host contention, not the change - the parity rule in
`benchmarks/vm-compare/ab.py` would call anything under 10%
noise anyway. Serialize it after that work clears:

1. Build the candidate image and a keyless qcow2 the same route
   as the baseline, plus the main-62c303a baseline qcow2.
2. `benchmarks/vm-compare/ab.py --change "nfs/gssproxy off, ntpd-rs off network-online, agent off network.target, bootloader-update deferred" --out results/ab-perf-next-2026-12-24 baseline=<main.qcow2> candidate=<perf-next.qcow2>`
3. Fill this section with the AB.md table, full blame and
   critical-chain, idle RSS by command, and `cloud-init analyze
   show` from the probe log; revert any change the numbers do
   not support.

What is verified without a boot: `tests/perf-next-check.sh`,
`tests/bench-ab-check.sh` and `tests/docs-check.sh` pass, and
the preset/Containerfile enable-disable lists stay in sync.
