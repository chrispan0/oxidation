# Speed round 2: agent latency, CA-bundle self-heal, size inventory

Branch `perf/speed-slim`, on top of `perf/boot-speed` (kdump /
cockpit-issue off the boot critical path, crashkernel >= 8 GiB,
early sshd; see [perf-boot.md](perf-boot.md)). Measured
2026-12-24 on the laptop. Raw numbers below, win or lose; no
claim is made from a number that is not shown.

## oxidation-agent probe cache (measured)

`/healthz`, `/readyz` and `/metrics` forked subprocesses on
every request (`systemctl --failed`, `bootc status --json`,
`df`). docs/benchmarks.md measured /healthz at 130-400 ms for
exactly this reason. Probes are now TTL-cached in-process
(bootc 30 s, failed-units 2 s, df 5 s; failures cached too so a
broken systemctl cannot turn polling into a fork storm; the
lock is held across the probe so concurrent requests share one
subprocess). Readiness can lag a unit failure/recovery by at
most the 2 s failed-units TTL.

A/B on the laptop host, 21 sequential GETs, median of the last
20 (old binary from `localhost/oxidation:perf-boot`, new binary
a debug build, so the new side is handicapped; `bootc` is absent
on the laptop, so the old side is systemctl-only and a guest
with bootc present pays more):

| Route | Before | After |
|---|---|---|
| GET /healthz | 132.2 ms | 0.45 ms |
| GET /readyz | 132.0 ms | 0.42 ms |
| GET /metrics | 142.5 ms | 0.63 ms |

First request after start still pays the probe (~133 ms both).

## Empty CA bundle on Anaconda installs (measured, fixed)

The `perf/boot-speed` A/B run hung: its rootless-proof ISO
install disk booted, but cloud-init died in every stage with
`ssl.SSLError: NO_CERTIFICATE_OR_CRL_FOUND` (requests import),
the NoCloud seed never provisioned a key, and SSH never came
up (harness 900 s timeout, no result JSON). Root cause, read
off the disk with guestfish: deployed
`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` was **0
bytes**; the image and the BIB-built 1.1.0 qcow2 both carry
182,304 bytes. So an ISO/Anaconda-installed system shipped
with no CA trust: cloud-init broken on any datasource, and
every TLS client with it.

Fix: `oxidation-ca-trust.service`, early sysinit, before
cloud-init-local/sshd, `ExecCondition` on the bundle being
empty, `ExecStart=update-ca-trust extract`. Verified in-image:
truncating the bundle and running extract restores a
byte-identical 182,304-byte bundle (~2 s under load; only paid
when the bundle is actually empty, healthy boots pay one
test(1) fork). Existing installs get it on update.

## Image/disk inventory (measured, mostly kept)

From `localhost/oxidation:perf-boot` (2.0 GB OCI, 569 RPMs,
installed RPM bytes 1.51 GB):

| Item | Size | Decision |
|---|---|---|
| /usr/lib/firmware | 326 MB | keep (below) |
| nvidia-gpu-firmware | 106 MB | keep |
| linux-firmware | 75 MB | keep (NICs) |
| atheros + mt7xxx + brcmfmac (Wi-Fi) | 99 MB | keep |
| amd/intel-gpu-firmware | 48 MB | keep |
| kernel-core+modules+modules-core | 146 MB | upstream |
| initramfs.img | 94 MB | Plymouth + microcode (19.5 MB Intel early cpio) |
| /usr/share/locale | 102 MB | keep (installer languages) |
| /usr/share/doc + man | 59 MB | keep (fish help is man pages) |
| fonts (all) | 5.3 MB | keep, trivial |
| podman+skopeo+netavark | 94 MB | feature (Cockpit Podman) |
| fish+helix+atuin+uutils | 90 MB | Rust-userspace identity, disk-only |

Deleting base-image firmware/docs/locales in a later layer
does not shrink the OCI image (base layers still carry them);
it would shrink the deployed filesystem and, after a rechunked
publish, the download. GPU+Wi-Fi firmware is ~253 MB of
deployed disk. That is a product call (bare-metal hardware
support vs cloud-only slimming), not a silent trim: it needs
Chris's explicit go, ideally as a separate cloud variant, not
by quietly making the bare-metal ISO worse. The measured
no-loss download win remains the rechunked publish
(-119.5 MB uncompressed / -114.7 MB compressed, measured
2026-12-21, docs/image-size.md), whose publish wiring is
still open.

## Idle/boot service trim

`bluetooth.service` disabled by preset + image (bluez stays
installed, one command to enable). A server default should
not run a Bluetooth stack; in the VM shape it was not running
anyway (no adapter), so no VM number is claimed for it.
sssd/udisks2/fwupd/toolbox were checked and kept: identity,
Cockpit storage, firmware updates and bootc dev containers
are features, and udisks2/fwupd are D-Bus/timer activated,
not idle residents. The idle-RAM win at 4 GiB remains the
crashkernel change in perf-boot.md (+256 MiB back).

## A/B boot verification (run 2026-12-24)

Same harness and shape as the baseline (benchmarks/vm-compare,
2 vCPU / 4 GiB, OVMF, NoCloud seed, 5 boots, medians; port
changed to 22242 because a sibling run held 22241). New disk:
rootless ISO-install qcow2 from `localhost/oxidation:perf-slim`
(git 584062b, includes perf/boot-speed 30e2925), 2,231,894,016
bytes with an embedded throwaway key (test artifact, not
publishable; the BIB 1.1.0 qcow2 is 1,304,887,296 bytes keyless,
so disk-file sizes are not comparable across routes). Baseline:
BIB 1.1.0 qcow2 numbers from
benchmarks/vm-compare/results/2026-12-24, plus a same-day
baseline rerun. Host load at new-run start: 1.60/3.78/5.73,
falling to 0.54/1.46/3.98; a hung sibling VM shared the host
for part of the run. Raw JSON/logs:
benchmarks/vm-compare/results/2026-12-24-perf-slim/.

| Metric | 1.1.0 baseline | perf-slim | |
|---|---|---|---|
| Boot finished (systemd-analyze) | 33.710 s | 14.929 s | -18.8 s |
| Userspace portion | 30.538 s | 9.930 s | kdump/cockpit off path |
| Kernel + initrd | 0.858 + 2.313 s | 1.764 + 3.233 s | slower, load/route |
| SSH true, median of 5 | 15.026 s (Dec 24) / 12.123 s (rerun) | 15.126 s | no SSH win shown |
| MemTotal at 4 GiB | 3648 MiB | 3904 MiB | +256 MiB crashkernel back |
| Idle used / available | 442 / 3206 MiB | 462 / 3442 MiB | available +236 MiB |
| Idle RSS sum / processes | 259 MiB / 145 | 265 MiB / 139 | noise |
| Failed units | 0 | 0 | |
| Sysroot used | 2.7 GiB | 2.7 GiB | unchanged |

Honest read: boot-finished is fixed (multi-user.target at
6.302 s in userspace on a check boot; critical chain is now
cloud-init-local 1.571 s -> NetworkManager-wait-online ->
cloud-init 782 ms, with ~3.5 s of serial-device activation in
blame, same as AlmaLinux on this q35 shape). SSH banner did
not get faster in this run: firmware + kernel + initrd
(~5 s) and device settle dominate it, and the baseline rerun
under different load beat both. cockpit-issue still shows
3.7-3.9 s in blame because blame records the timer-run at
45 s; it is no longer on the boot path (boot finished at
14.9 s). Workload numbers in the JSON (sha256 1991 MiB/s vs
690 baseline) track host load, not the OS, and are not
claimed. Debian 13 still finishes in 9.8 s and idles at
272 MiB; Oxidation is closer, not ahead.

Guest checks on the same disk: CA bundle 182,304 bytes,
oxidation-ca-trust skipped by ExecCondition when healthy
(5 ms CPU), bluetooth disabled/inactive, kexec_crash_size 0
at 4 GiB with kdump disabled and its timer enabled, agent
/healthz 33.6 ms first then 0.56-0.88 ms.

## Crash dump proof (>= 8 GiB, run 2026-12-24)

Throwaway overlay of the same disk at 8 GiB RAM: cmdline
carries crashkernel=8G-64G:256M,64G-:512M,
/sys/kernel/kexec_crash_size = 268,435,456, MemTotal
7675 MiB. kdump.service was inactive at SSH, activating
after the 60 s timer, then active. `echo c >
/proc/sysrq-trigger` panicked (Kdump: loaded), the capture
kernel booted and saved
/var/crash/127.0.0.1-2026-12-24-19:39:52/vmcore
(122,813,156 bytes) plus vmcore-dmesg.txt and kexec-dmesg.log.
The host rebooted into the normal deployment, SSH back in
16.4 s, no failed units. Not verified: opening the vmcore
with crash(8). Below 8 GiB there is still no dump by default;
opt-in is in perf-boot.md.
