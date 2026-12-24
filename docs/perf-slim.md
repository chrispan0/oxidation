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

## A/B boot verification

Appended after the run; same harness and shape as the
baseline (benchmarks/vm-compare, 2 vCPU / 4 GiB, 5 boots,
medians, host load recorded). The new disk is necessarily the
rootless ISO-install route (no sudo on the laptop for BIB),
which is also how the empty-CA bug above was found; the
baseline disk is the BIB 1.1.0 qcow2. Route difference is
stated with the numbers, not hidden.
