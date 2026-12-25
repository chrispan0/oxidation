# Oxidation Pure vs Debian 13 — serial clean-host benchmark (Track E)

Run 2026-12-24 evening (America/Toronto) on bitsoc-svr, per
`workspace/goals/oxidation-os/files/oxidation-pure-tracke-benchmarks-docs-dependabot.md`.
Raw data: `results.json` (main run), `pure-workloads-redo*.json`,
`logs/` (serial per boot, probes, build logs), `bench.py` +
`pure_workloads_redo*.py` (harness), `oxbench/` (workload source).
Nothing posted, nothing pushed, dirty laptop checkout and ptasvr untouched.

## Setup

- Host: bitsoc-svr, Xeon E5-2690 v3, 24 CPUs, kernel 6.19.14-108.fc42,
  QEMU 9.2.4 KVM. Loadavg before boots 1.0–1.8 (1-min) on 24 cores;
  recorded per boot in JSON. One VM at a time, alternating Pure/Debian.
- VM shape both sides: 2 vCPU, 4 GiB RAM, 40 GiB virtio disk, q35,
  `-cpu host`, OVMF UEFI (Secure Boot off), virtio-net user networking
  with SSH hostfwd. Host page cache warm after provisioning/first boots.
- Pure: main `8c901529082b67591bcc86e6f9cb4a2ab7375a62`, own clone.
  Static-musl userspace built in `rust:alpine` container (label=disable,
  /data scratch), EL10 kernel 6.12.0-264.28.1.el10_3 extracted by
  `scripts/pure-build-vm.sh` from donor `ghcr.io/chrispan0/oxidation:latest`
  (digest sha256:641e18a2…), oxidation-boot UEFI + oxidation-pure-install
  built from same commit. Installed-disk alpha (ESP + root-a/root-b +
  ext4 var, SSH 22 key-only russh, guard default-deny, switch_root to
  persistent ro root) — not the initramfs proof. `pure-install-proof.py`
  PASS at 4 GiB before benchmarking. Shell is interim oxsh (`/bin/sh -> oxsh`,
  no brush binary supplied), SELinux permissive-alpha, no Intel firmware.
  fakeroot is absent on bitsoc-svr (dnf download blocks on a repo GPG
  prompt); initramfs packing used a documented shim: GNU cpio
  `--owner 0:0` instead of fakeroot+chown, same archive ownership.
- Debian: `debian-13-genericcloud-amd64.qcow2` from
  cloud.debian.org/images/cloud/trixie/latest, SHA512 verified OK
  (95353a3b…; SHA512SUMS kept), SHA256 43939202…, kernel
  6.12.122+deb13-cloud-amd64, cloud-init NoCloud seed (hostname + key
  only), 40 GiB qcow2 overlay on pristine backing file, seed ISO
  attached for all boots.
- Workloads: Pure alpha ships no coreutils/python, so shell workloads
  cannot be like-for-like. Identical static-musl `oxbench` binary
  (sha256 e1ee8819…) ran in both guests: SHA-256 of fixed 256 MiB file,
  zlib-6 of 128 MiB, 2000× exec of itself in `true` mode (Pure has no
  /bin/true), 512 MiB sequential write+fsync; 3 reps each, medians below.
  Debian got it by scp; Pure SFTP large-put truncates (finding below),
  so Pure workloads ran from a bench-variant rootfs with `/bin/oxbench`
  embedded (+705 KiB, separate disk, same installer/key). Boot/RAM/image
  numbers are from the unmodified main-run disk.
- SSH latency: 20 fresh connections executing `oxbench true`, paced
  6.5 s apart on both sides so Pure's default guard rate
  (10/min/source, burst 5) is respected. Unpaced, Pure drops SSH after
  the burst — measured incidentally in redo1 (12/20 banner timeouts).
- Under ~10% delta = parity. Losses are in the same table.

## Provisioning (timed separately, not boot medians)

| | Pure | Debian 13 |
|---|---|---|
| Install/provision step | installer to 40 GiB disk 25.2 s | overlay+seed creation, seconds (not timed) |
| First boot → SSH works | 4.73 s (host key generated on var) | 20.38 s, cloud-init done by then (+1.11 s wait check) |
| First-boot boot-finished | READY 4.32 s, login prompt 4.33 s | systemd-analyze total 16.85 s |

Asymmetry: Pure's 25.2 s installer is mostly formatting/scanning a
40 GiB disk image (37 GiB var); Debian's image is prebuilt and
cloud-init grows into 40 GiB during first boot. Neither number is an
ISO-install comparison.

## Boot (5 boots/side alternating, medians; every sample in JSON)

| Metric (QEMU start →) | Pure | Debian 13 | Verdict |
|---|---|---|---|
| SSH banner | **4.178 s** (4.184, 4.189, 3.717, 3.743, 4.178) | 12.666 s (12.214, 12.732, 13.100, 12.281, 12.666) | Pure 3.0× |
| SSH works (`uname`) | **4.260 s** (4.270, 4.264, 3.784, 3.823, 4.260) | 13.435 s (13.018, 13.538, 13.940, 13.157, 13.435) | Pure 3.2× |
| Login prompt (serial) | 3.820 s | not captured (marker mismatch; prompt present in serial logs) | — |
| Boot finished | READY 3.815 s; PID 1→services spawned median 213 ms (170–300) | observed running 13.884 s; systemd-analyze total median 9.848 s | different milestones, labelled: Pure READY = services spawned, Debian = systemd target reached |
| Shutdown (clean, all 10) | 0.6–0.7 s console poweroff | 3.6–4.1 s `sudo poweroff` | Pure |

## Footprint

| Metric | Pure | Debian 13 | Verdict |
|---|---|---|---|
| Image file bytes | kernel 16,591,024 + initramfs.gz 5,754,635; installed 40 GiB disk allocated 99,033,088 B after first boot | published qcow2 341,835,776 B; overlay allocated 33,558,528 B after first boot (backing file excluded) | Pure installed allocation 3.5× smaller than Debian published image; overlay number is not comparable alone |
| Disk used fresh | rootfs uncompressed ~16 MiB in 1 GiB root-a (ro), var mostly empty | `df /` used 628,203,520 B of 40 GiB at idle probe | Pure far smaller; methods differ (no df in Pure) |
| Idle RAM used at ~5 min (MemTotal−MemAvailable) | **193.7 MiB** (MemTotal 3905 MiB) | 281.7 MiB (MemTotal 3918 MiB) | Pure −88 MiB (−31%) |
| Per-process RSS sum / processes | 10.4 MiB / 6 user processes (init 4.5, ssh 2.7, web 1.0, agent 0.7, oxsh…) | 157.4 MiB / 113 processes, 12 running services, 322 packages | Pure |
| SSH latency median of 20 (paced) | **0.070 s** (0.061–0.085) | 0.190 s (0.136–0.214) | Pure 2.7×, russh vs OpenSSH, guard-paced both sides |

## Workloads (identical oxbench binary, median of 3)

| Workload | Pure | Debian 13 | Verdict |
|---|---|---|---|
| SHA-256 256 MiB file | 175.6 MiB/s (157.7, 176.3, 175.6) | 181.7 MiB/s (169.6, 181.7, 183.3) | parity (−3%), digest identical |
| zlib-6 128 MiB | 97.6 MiB/s | 97.5 MiB/s | parity, output bytes identical |
| Exec loop 2000× self-true | **5043/s** (4605, 5043, 5067) | 4121/s (3401, 4238, 4121) | Pure +22% |
| Disk write+fsync 512 MiB | 24.7 MiB/s (25.6, 17.2, 24.7) | 27.6 MiB/s (28.0, 23.0, 27.6) | **Pure loses ~11%**, noisy host /data pool, raw ext4 var vs qcow2 overlay ext4; read as borderline, not a kernel claim |

Package/update row: not timed. Pure has no apt equivalent; A/B
stage+rollback timing is a separate measurement (mechanism proof
exists in repo). No blended score.

## Pure 512 MiB boot (small-RAM proof, single boot)

Banner 5.690 s, SSH works 5.734 s, login prompt 5.637 s,
MemTotal 447 MiB, MemAvailable 368 MiB, RAM used 78.9 MiB.
Boots and serves SSH in 512 MiB; slower than the 4 GiB boots
(4.2 s banner) on this host, single sample.

## Findings (measured, publishable as limits)

1. **oxidation-boot panics if the serial console client is absent.**
   With QEMU `-serial unix:…,server,nowait` on q35, firmware reached
   the bootloader before the harness connected and it panicked
   `Failed to write to stdout` in uefi println (2/2 first-boot
   attempts, serial log preserved in run history; QEMU exited rc=0
   under `-no-reboot`). Serial `server` (wait-for-client) boots
   reliably; install-proof's nowait passed by timing luck on the
   default machine. Headless/serial-less boot robustness is a real
   alpha gap.
2. **SFTP large put truncates.** `put` of the 705 KiB oxbench (also
   with `-B 4096`): "Connection closed by remote host", partial file
   left behind, executing it SIGSEGVs. 32 KiB put succeeds. Small
   marker put in install-proof passes. File-transfer size limit/bug
   in the russh SFTP path.
3. **Guard SSH rate limit bites automation.** Default
   10/min/source (burst 5): banner polling + a few SSH commands can
   exhaust the bucket and subsequent SSH times out at banner for
   ~a minute (redo1: 12/20 latency attempts dropped; redo3 first
   commands rc=255 until refill). Correct security posture, but any
   monitoring/Ansible-style use needs pacing or a raised limit.
4. Scope honesty: Pure wins boot/RAM/image/SSH-latency here while
   doing far less — no package manager, no coreutils, oxsh interim
   shell, SELinux permissive, no Wi-Fi/containers in this image,
   6 processes vs Debian's 113. Debian genericcloud is itself
   minimal (322 packages). CPU workloads are parity as expected
   (same kernel class); disk-write is a small Pure loss on this host.
   One host, one evening, warm page cache, Xeon E5-2690 v3 —
   absolute numbers will differ elsewhere; ratios are the result.

## Reproduce

Harness `bench.py all` on bitsoc-svr with scratch
`/data/ox-pure-bench-20261224-tracke` (bundle, disks, keys there;
SSH keys not copied; bench console password is a throwaway literal in bench.py for the scratch VM only). Build: rust:alpine
musl packages + uefi bootloader, `scripts/pure-build-vm.sh` with
`OX_PURE_BIN_DIR`, `OX_PURE_KERNEL_IMAGE=ghcr.io/chrispan0/oxidation:latest`,
`OX_PURE_SKIP_QCOW2=1`, fakeroot cpio-owner shim (see Setup).
