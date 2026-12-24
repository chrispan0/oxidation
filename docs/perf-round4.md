# Speed round 4: early sshd fixed for real, CA bundle at install, NFS off, rechunk wired opt-in

Branch `perf/speed-round4`, stacked on `perf/speed-slim`
(boot-finished 33.710 s to 14.929 s, SSH median unchanged ~15.1 s,
idle available +236 MiB; perf-slim.md). Measured 2026-12-24 on the
laptop. Host load was high and variable during the A/B (other swarm
builds; load recorded per boot in the raw JSON), so wall-clock
medians are reported with their loads and guest-internal monotonic
timestamps carry the ordering evidence. No claim is made from a
number that is not shown. Debian 13 still boots faster and idles
lighter (9.781 s / 272 MiB, results/2026-12-24); nothing here
changes that ranking.

## Profile: where SSH time actually goes (perf-slim guest)

Critical chain (2 vCPU / 4 GiB, q35, OVMF, NoCloud seed):
cloud-init-local @4.26 s userspace +1.66 s -> network-pre ->
NetworkManager @5.93 s -> wait-online +0.27 s -> cloud-init
(network stage) @6.27 s +1.13 s -> systemd-user-sessions ->
plymouth-quit-wait -> serial-getty -> multi-user @7.58 s.
sshd became active only after the cloud-init network stage
finished (monotonic 12.06 s in that boot), despite the
perf/boot-speed "early sshd" drop-in.

Root cause 1: the drop-in tried to reset cloud-init's `Before=`
list with an empty assignment. systemd does not reset ordering
dependencies that way (systemd.unit(5) documents the empty-string
reset for Documentation=/Wants=/conditions, not Before=/After=).
Verified in-guest: `systemctl show cloud-init.service -p Before`
still listed sshd.service. The early-sshd change never took
effect; that is why SSH did not move in perf-slim.

Root cause 2 (found by A/B round 1 below): ungating sshd alone
makes SSH *slower*. pam_nologin blocks sshd auth until
systemd-user-sessions removes /run/nologin, and cloud-init also
orders Before=systemd-user-sessions.service. Early auth attempts
fail in PAM account checks ("Access denied for user oxidation by
PAM account configuration [preauth]"), and after ~3 failures
OpenSSH PerSourcePenalties (authfail:5, min:15) drops the
client's connections for ~16 s (journal: "activating ipv4 penalty
of 16 seconds"). Any client that retries aggressively during
boot -- provisioning tools, health checks, this harness -- hits
this. Both orderings must go together.

## Changes

1. **Full cloud-init.service override** in
   rootfs/usr/lib/systemd/system/cloud-init.service: upstream EL10
   cloud-init 24.4 unit, identical except the Before ordering on
   sshd.service and systemd-user-sessions.service is removed.
   The ineffective drop-in is deleted. sshd and user-sessions now
   start at network.target (sshd keeps After=network.target
   sshd-keygen.target and the Oxidation After=firewalld.service
   drop-in); auth succeeds while the cloud-init network stage is
   still running. Trade-offs, deliberate: logins are permitted
   before cloud-init config/final; on first boot the user/key may
   not exist yet, so provisioning clients must retry with backoff
   (repeated failed attempts can still trigger the penalty). If a
   cloud-init package update changes the upstream unit, this copy
   will not pick it up; tests/security-config.sh pins
   ExecStart/Wants/conditions and forbids the removed orderings,
   and the file header says to re-diff on version bumps.
2. **CA bundle restored by copy, not regenerated.** Anaconda
   ostreecontainer installs ship a 0-byte tls-ca-bundle.pem; the
   perf-slim self-heal regenerated it in sysinit on first boot,
   measured 2.09-2.40 s wall / 2.31 s CPU on a quiet host and
   8.37 s wall under load, blocking cloud-init-local ->
   network-pre -> NetworkManager -> SSH on every fresh ISO
   install. Installer %post regeneration (kickstart template and
   both rootless-proof variants, kept) was measured NOT effective
   on the rootless ISO route: the integrated disk still booted
   with a 0-byte bundle and paid the full extract. The fix that
   counts: the image ships a pre-generated copy of the extracted
   tree in /usr/share/oxidation/ca-trust-extracted (2.7 MB,
   copied from /etc at build time) and oxidation-ca-trust
   restores it by file copy -- measured 0.184 s in-container
   including restorecon -- with update-ca-trust extract as
   fallback. It now orders only before cloud-init-local, not
   sysinit/sshd.
3. **nfs-client.target + gssproxy off by default** (preset +
   Containerfile disable list). The base preset enabled
   nfs-client.target, pulling rpc_pipefs + gssproxy resident with
   no NFS mount configured. Measured below: one fewer running
   service, gssproxy 2.3 MiB cgroup / 7.6 MiB RSS gone. Operators
   who add NFS mounts enable nfs-client.target. Existing installs
   keep /etc enable symlinks until disabled there (same caveat as
   kdump/bluetooth). Note perf/boot-strip-a (parallel branch)
   separately disables sssd/irqbalance/bootc-fetch-apply timer;
   not duplicated here.
4. **Rechunk publish wiring, opt-in.** publish.yml gains a
   `rechunk_apply` dispatch input (default off; tag pushes never
   set it, so tags stay plain until deliberately enabled). When a
   publish run sets it, the build phase rechunks
   (--apply --in-image) and retags LOCAL_IMAGE before SBOM
   generation, so SBOM/cosign/provenance/push bind the rechunked
   digest. Checker state is now WIRED-APPLY
   (scripts/rechunk-publish-check.sh, tests pass): apply step
   gated publish=true in-step, one local retag allowed, audit
   guard checked in every state. Re-measured 2026-12-24 on the
   integrated speed4 image (local only, not published):
   2,004,134,737 -> 1,833,740,655 bytes uncompressed
   (-170.4 MB, -8.5%), oci-dir gzip 1,141,296,760 ->
   1,004,701,093 bytes (-136.6 MB, -12.0%), 129 layers,
   rpm -qa identical (569 packages), bootc container lint
   14 passed / 1 skipped. Still owed before any tag ships
   rechunked: the bootc upgrade-from-non-rechunked + rollback
   test (image-size.md blocker 4). First use must be a
   deliberate dispatch publish.
5. **Cloud firmware variant build-arg** (default full, not
   published): OX_FIRMWARE_VARIANT=cloud removes GPU + Wi-Fi
   firmware packages in the dnf layer. Measured in the perf-slim
   image: nvidia-gpu-firmware 106.0 MB, atheros 54.1, amd-gpu
   38.7, mt7xxx 35.1, brcmfmac 10.0, intel-gpu 9.5, realtek 8.1,
   tiwilink 4.8, nxpwireless 2.2; `dnf remove --assumeno` of the
   nine frees 256 MiB with no dependency fallout. linux-firmware
   (74.8 MB, wired NICs) stays. Honest limit: removing files in a
   later layer does not shrink the plain OCI download (base
   layers carry them); the saving is deployed disk immediately
   and OCI download only after a rechunked publish. Bare-metal
   GPU/Wi-Fi support is why full stays default.

## A/B round 1: sshd ungated only (the penalty trap)

Same perf-slim disk, fresh overlays, interleaved boots, 2 vCPU /
4 GiB, NoCloud seed, banner/ssh-true from qemu start, 5 boots per
arm after a provision boot. New arm = cloud-init override without
the sshd ordering (user-sessions still gated) + nfs/gssproxy off,
injected at /etc/systemd/system/ (identical ordering effect to
the shipped /usr/lib override). Raw:
benchmarks/vm-compare/results/2026-12-24-speed-round4/ab-round1.json,
harness benchmarks/vm-compare/ab-early-sshd.py. Host load1 at boot
start ranged 25.2 down to 2.8 across the run.

| Metric (median of 5) | base | new (sshd only) |
|---|---|---|
| sshd banner | 15.996 s | 15.582 s |
| SSH true | 16.472 s | 17.121 s (penalty outliers 36.3/31.4 s) |
| sshd active (guest monotonic) | 11.490 s | 10.410 s |
| multi-user (guest userspace) | 6.312 s | 6.716 s (load noise) |
| MemAvailable at probe | 3374 MiB | 3388 MiB |
| MemUsed at probe | 530 MiB | 516 MiB |
| Running services | 18 | 17 |
| Failed units | 0 | 0 |

Read: sshd itself starts 1.08 s earlier (the cloud-init network
stage), banner 0.41 s earlier, but SSH-true median is worse
because of the pam_nologin/penalty interaction above. That is
the measured reason change 1 removes both orderings.

## Idle RAM per component (round 1 probe, median MemoryCurrent)

Probe runs right after boot-finished over SSH, so totals include
the probe session and are not the 5-minute idle numbers in
perf-slim.md (462 MiB used / 3442 MiB available). Per-service
cgroup MemoryCurrent, base arm:

| Service | MiB |
|---|---|
| firewalld.service (Python) | 41.1 |
| systemd-udevd.service | 24.0 |
| systemd-journald.service | 18.1 |
| NetworkManager.service | 7.3 |
| chronyd.service | 6.4 |
| sshd.service | 6.4 |
| polkit.service | 5.3 |
| user@1000.service | 5.2 |
| systemd-userdbd.service | 5.2 |
| systemd-logind.service | 3.3 |
| dbus-broker.service | 2.7 |
| systemd-hostnamed.service | 2.6 |
| gssproxy.service (removed by change 3) | 2.3 |
| oxidation-agent.service | 1.1 |
| irqbalance.service | 0.9 |

firewalld is the largest resident component by a wide margin;
a Rust nftables replacement is the only idle-RAM lever bigger
than ~5 MiB left, and it is medium-risk work of its own (zone
semantics, Cockpit firewall page, podman/netavark coexistence),
not smuggled into this round. Python stays while cloud-init,
firewalld, cockpit-bridge, dnf and semanage are features
(perf-strip.md inventory: python3 84.0 MiB installed).

## Same-hardware comparison (existing measured baseline)

From benchmarks/vm-compare/results/2026-12-24 (2 vCPU / 4 GiB,
same host, medians of 5; raw JSON/logs there, harness run.py).
Oxidation 1.1.0 is the shipped candidate before perf/speed-slim
and this round; perf-slim boot-finished is 14.929 s and idle
available 3442 MiB on the same shape.

| | Oxidation 1.1 | AlmaLinux 10 (base) | Debian 13 |
|---|---|---|---|
| SSH true median | 15.026 s | 13.040 s | 13.555 s |
| Boot finished | 33.710 s | 13.583 s | 9.781 s |
| Idle RAM used | 442 MiB | 402 MiB | 272 MiB |
| Idle available | 3206 MiB | 3502 MiB | 3644 MiB |
| RSS sum / processes / services | 259 MiB / 145 / 16 | 238 MiB / 142 / 18 | 161 MiB / 113 / 12 |
| Image file | 1.22 GiB | 0.48 GiB | 0.32 GiB |
| Packages | 569 | 380 | 322 |

Oxidation idles heavier than its Alma base (+40 MiB used in 1.1;
the delta is firewalld/Cockpit-adjacent/agent scope Alma
GenericCloud does not run by default) and much heavier than
Debian. No lighter/faster claim is made against either.

## systemd / PID 1 replacement: evaluated, not swapped

systemd remains PID 1 in the shipped image (docs/architecture.md,
docs/init-parity.md). Numbers from the perf-slim guest: PID 1 RSS
37.4 MiB, journald 16.1 MiB RSS / 18.1 MiB cgroup, udevd
11.7 / 24.0, logind 10.3 / 3.3, userdbd 6.1 / 5.2. The
oxidation-init prototype binary is 886,344 bytes vs systemd's
143,744 (both link shared libraries; binary size is not RSS).
Even if a Rust PID 1 idled at oxidation-agent's 1.1 MiB, the
ceiling saving is ~36 MiB of PID 1 RSS, and journald/udevd/
logind/userdbd/dbus would still be needed or reimplemented.

Consequences of swapping, from the parity table: journal
storage/rotation/query missing, timers validation-only (update
staging, telemetry, kdump/cockpit-issue timers depend on them),
mount/automount missing, logind/user sessions missing, SELinux
context transitions missing, no D-Bus manager API (Cockpit,
NetworkManager, firewalld, polkit all speak it), no generators
or drop-ins (cloud-init, sshd-keygen, fstab, crypttab all use
them), no tmpfiles/sysusers/credentials machinery bootc/ostree
assume. Boot-time share: systemd itself is not on the measured
critical chain; cloud-init Python (1.66 + 1.13 s), device settle
(~3.5 s serial/disk blame, same as Alma on this q35 shape) and
firmware/initrd (~5 s) dominate. A PID 1 swap is therefore a
multi-month compatibility project for at most ~36 MiB and no
measured boot win. Prototype/measure only; do not ship.

## A/B round 2: both orderings removed

Same overlays/harness, interleaved 5 boots per arm, new arm with
the final override (the stale perf-slim drop-in masked in-guest;
the shipped image deletes it from rootfs). Raw:
benchmarks/vm-compare/results/2026-12-24-speed-round4/ab-round2.json.

Validity warning: host load1 at boot start was 10.0-30.2 (swarm
builds on a 16-thread laptop; one serial QEMU from this track,
no renice applied to the guest). Wall-clock medians (base banner
81.826 s / SSH 83.365 s, new banner 45.895 s / SSH 54.573 s) are
host-scheduling luck and are NOT claimed as a speed result. A
clean serial rerun on a quiet host (or off-laptop) is owed before
any SSH seconds are quoted externally.

What round 2 does prove, guest-internal monotonic timestamps:
in the new arm systemd-user-sessions and sshd became active
before the cloud-init network stage finished in 5/5 boots
(ci_done minus sshd_active: +23.0, +4.4, +2.6, +5.0, +2.6 s
under load; the quiet-host stage duration measured in the
profile is ~1.13 s). In the base arm sshd became active after
cloud-init finished in 5/5 boots (+0.16 to +0.30 s). Banner to
SSH-true gap: base median 1.248 s, new median 1.333 s, with no
16 s penalty outliers in the new arm (round 1 had 36.3/31.4 s
SSH-true outliers; round 2 worst gap 11.1 s on the most loaded
boot). MemAvailable at probe median 3441 MiB base / 3453 MiB
new; running services 17 / 16; failed units 0 / 0.

Combined with round 1 (quiet-er host, sshd active median
11.490 s base vs 10.410 s new), the measured claim is narrow:
sshd + user-sessions start at network.target instead of after
the cloud-init network stage (~1.1 s of guest time on a quiet
host), auth succeeds during that stage, and the penalty trap is
gone. External SSH wall-clock seconds await a clean rerun.

## Integrated image + install-route disk (shipped candidate)

Built localhost/oxidation:speed4 from this branch (throttled:
nice 15 / ionice idle, serial, per swarm throttle; image
2,004,134,737 bytes vs perf-slim 2,001,940,397, +2.19 MB for the
CA copy; bootc container lint 14 passed / 1 skipped; cloud-init
override present, stale drop-in absent, nfs/gssproxy disabled).
Rootless ISO install to qcow2 passed (install + standalone boot
check, SELinux enforcing; test artifact with embedded throwaway
key, not publishable). 5 boots of a fresh overlay, 2 vCPU /
4 GiB, NoCloud seed, raw:
benchmarks/vm-compare/results/2026-12-24-speed-round4/integrated-5boot.json.

Validity: QEMU ran nice 15 / ionice idle under host load1
3.9-6.1, so wall medians (banner 26.771 s, SSH 27.687 s,
boot-finished median 29.366 s) are throttled-host numbers, NOT
comparable to perf-slim's 15.126 s SSH / 14.929 s boot-finished
and not quotable externally. Guest-internal evidence: sshd and
user-sessions active before cloud-init network stage finished
in 5/5 boots; failed units 0; gssproxy inactive; running
services 16-17; MemAvailable at probe median 3419 MiB,
MemUsed 485 MiB. First overlay boot: bundle was 0 bytes in the
installed disk, fast restore ran in 0.746 s wall / 347 ms CPU
(throttled guest) and restored 182,304 bytes; second boot
skipped by ExecCondition (16 ms CPU).

## Still owed

- Clean-host serial A/B rerun (no renice, quiet host or
  off-laptop) for quotable SSH/boot wall seconds.
- bootc upgrade-from-non-rechunked + rollback test before any
  tag ships rechunked.
- Cloud firmware variant build + rechunked size measurement
  before any variant is published.
