# VM comparison: Oxidation vs Debian / Fedora / Ubuntu (+ AlmaLinux control)

Reproducible same-VM benchmarks answering the r/selfhosted question
"is it faster than Debian?" with measured numbers instead of a claim.
If Oxidation loses a category, it stays in the table.

## What is compared

Each distro's **published cloud disk image**, booted in an identical
QEMU/KVM VM. This is the image a VPS/VM user actually deploys, and it
is the only install path all five share in scriptable form. It is
**not** an ISO-installer comparison: installer wall-clock (Anaconda vs
debian-installer vs Subiquity) is a separate measurement, still open in
[docs/benchmarks.md](../../docs/benchmarks.md). "First boot" below is
install-from-image provisioning: fresh overlay → cloud-init done → SSH.

| System | Image | Default user |
|---|---|---|
| Oxidation OS 1.1.0 Azure | `oxidation-1.1.0-azure-x86_64.qcow2` (keyless, GitHub release v1.1.0) | `oxidation` |
| Debian 13 (trixie) | `debian-13-genericcloud-amd64.qcow2` (cloud.debian.org, latest) | `debian` |
| Fedora Cloud Base 45 | `Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2` | `fedora` |
| Ubuntu Server 26.04 LTS | `ubuntu-26.04-server-cloudimg-amd64.img` | `ubuntu` |
| AlmaLinux 10 (base control) | `AlmaLinux-10-GenericCloud-latest.x86_64.qcow2` | `almalinux` |

Exact URLs, byte sizes, and SHA-256 of the files used are recorded in
each run's `images.json`. AlmaLinux is the parity control: Oxidation is
an AlmaLinux 10 bootc layer, so Oxidation-vs-Alma differences are the
Oxidation layer; Oxidation-vs-Debian differences are mostly distro
choices (kernel version, default services, package set).

## VM shape (identical for all)

- QEMU/KVM, machine `q35`, `-cpu host`, **2 vCPU, 4 GiB RAM**
- **40 GiB** virtio-blk qcow2 overlay (backing file = pristine image),
  same host NVMe filesystem, default qcow2 cache mode
- OVMF UEFI firmware, fresh vars copy per distro (Secure Boot off:
  the competitor cloud images are not all signed for the same chain,
  so SB is excluded rather than faked)
- virtio-net, QEMU user networking with SSH hostfwd (no bridge, no
  host network variance beyond the package-mirror path)
- NoCloud seed ISO (`cidata`) with the same shape for all: hostname +
  one SSH key for the distro's default user. No packages, no tweaks,
  no tuning. SELinux/AppArmor left exactly as each image ships.
- One VM at a time, sequentially, on the same host. Host load average
  is recorded before every boot in the raw JSON.

## Measurements

1. **Image size** — published file bytes.
2. **First boot / provisioning** — qemu start → sshd banner → SSH
   command works → `cloud-init status --wait` returns done.
3. **Boot** — 5 subsequent boots, qemu start → sshd banner, → SSH
   works, and → boot finished (systemd reports running/degraded),
   median reported, every sample in raw JSON. The three numbers are
   separate on purpose: SSH can answer long before boot finishes.
   Full `systemd-analyze blame` + `critical-chain` (never truncated)
   captured per boot in `logs/`.
4. **Idle footprint** — ~5 min after a boot, via `probe.sh` (the same
   script you can run by hand in any guest): RAM used/available,
   crashkernel reservation, per-process RSS and RSS by command name,
   running services, failed units, `du` of the big trees, and the
   largest packages by installed size (`rpm`/`dpkg`). Root-fs used
   and package count come from the fresh probe.
5. **SSH latency** — 20 fresh `ssh true` connections, median.
6. **Workloads** (in guest, median of 3): SHA-256 of 512 MiB in RAM,
   zlib-6 of 128 MiB, 2000× exec `/bin/true`, 512 MiB disk write with
   fsync, 512 MiB read after `drop_caches`.
7. **Packages** — metadata refresh (`apt-get update` /
   `dnf makecache --refresh`), pending-update count at test time, and
   installing `htop jq tree` (absent-or-present recorded). A full
   `upgrade` is deliberately **not** timed as a headline number: the
   images were built on different dates, so upgrade size measures
   image age, not distro speed. Pending counts are published so the
   reader can see that asymmetry. Oxidation's real update path is
   bootc image swap + rollback, which has no apt/dnf equivalent;
   timing `dnf upgrade` on it would measure the wrong thing.

## Caveats, plainly

- **One host, one day.** A laptop (Ryzen 9 6900HS) that also runs
  other work; load averages are in the raw data. Medians of 5 boots /
  20 SSH / 3 workloads damp noise, they do not erase it. Differences
  under ~10% on boot/SSH should be read as parity.
- **Host page cache is warm** after the first boot (no sudo on the
  host to drop caches). First-boot numbers are the coldest; boot
  medians are warm-cache. Same for every distro.
- **Cloud images differ in scope.** Debian genericcloud is minimal;
  Oxidation ships Cockpit/web UI and Rust tools; Ubuntu ships snapd
  and more services. Footprint numbers measure those product choices,
  not kernel quality. Package/service counts are published alongside.
- **Package timings ride the network** to each distro's mirrors from
  one house connection, run sequentially. Treat them as indicative.
- **Kernel versions differ** (EL10 6.12-family vs Debian 6.12 vs
  Fedora/Ubuntu newer). CPU/disk workloads mostly prove the
  kernel/KVM path is at parity, which is the expected result: the
  kernel is upstream Linux in all five.

## Reproduce

```sh
# download the five images (URLs in results/<date>/images.json), then:
benchmarks/vm-compare/run.py --out benchmarks/vm-compare/results/$(date +%F) \
  oxidation=/path/oxidation-1.1.0-azure-x86_64.qcow2 \
  debian=/path/debian-13-genericcloud-amd64.qcow2 \
  fedora=/path/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 \
  ubuntu=/path/ubuntu-26.04-server-cloudimg-amd64.img \
  alma=/path/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2
benchmarks/vm-compare/summarize.py benchmarks/vm-compare/results/$(date +%F)
```

Needs `qemu-system-x86_64`, `qemu-img`, `xorriso`, KVM access.
Raw JSON + full logs land in `results/<date>/`; `SUMMARY.md` there is
generated by `summarize.py` from the JSON, never hand-edited.

## A/B: proving one fix

`ab.py` compares two images of the same system that differ by exactly
one change (kdump arming, a dropped package, an async unit). Same VM
shape, first boot each for provisioning, then 5 boots each with the
order alternating every round so host drift hits both sides. Per
boot: banner, SSH, boot finished, full blame + critical-chain log.
One `probe.sh` run per side. Image SHA-256 recorded for both.

```sh
benchmarks/vm-compare/ab.py --change "kdump not armed below 8 GiB" \
  --out benchmarks/vm-compare/results/ab-kdump-$(date +%F) \
  baseline=/path/oxidation-before.qcow2 \
  candidate=/path/oxidation-after.qcow2
```

The output (`ab.json` + `AB.md`) states medians, every sample, and
the delta. Under 10% on a timing is parity, not a win. The script
does not write the claim; a human does, after reading the samples.
If the two images differ by more than the named change, the result
proves nothing, so the `--change` text is recorded verbatim for the
reader to judge.

## Open phases (specified, not run)

ISO-install wall-clock and update/rollback timing are specified
in [docs/benchmarks.md](../../docs/benchmarks.md) under "Open
phases". They are not implemented in `run.py` yet: ISO installs
need per-distro unattended configs, and update/rollback needs a
registry-served target image per cycle (the lab in
`scripts/upgrade-rollback-lab.sh` proves the mechanism; timing
it 5x is the remaining work). No numbers exist for either phase,
so no claim uses them.
