# Oxidation Pure vs Debian 13 — alpha bundle benchmark (2026-12-25)

Re-run of the 2026-12-24 comparison
([../2026-12-24/REPORT.md](../2026-12-24/REPORT.md)) against the
alpha bundle at main `45943be` — the first run where the Pure image
actually contains brush as /bin/sh, uutils coreutils, the
find/grep/sed/awk/tar tools set and youki. Raw data:
`results.json` (boot/idle/workload harness, Pure workload
verification boot, tools-vs-GNU). Losing numbers are in the same
tables. Nothing posted; ptasvr and the dirty laptop checkout
untouched.

## Setup

- Host: bitsoc-svr, Xeon E5-2690 v3, 24 CPUs, kernel
  6.19.14-108.fc42, QEMU 9.2.4 KVM. **Host was busier than the
  Dec 24 run**: loadavg 1-min 2.7–4.6 during boots (other swarm
  tracks), vs 1.0–1.8 on Dec 24. Absolute boot numbers are not
  comparable across the two days; Pure-vs-Debian within this run
  is the result. One VM at a time, alternating.
- VM shape both sides, same as Dec 24: 2 vCPU, 4 GiB RAM, 40 GiB
  virtio disk, q35, `-cpu host`, OVMF UEFI (Secure Boot off),
  virtio-net user networking with SSH hostfwd.
- Pure: installed-disk alpha (ESP + root-a/root-b + ext4 var,
  switch_root to ro root, russh key-only SSH, guard default-deny,
  brush 0.5.0 /bin/sh, coreutils 0.13.0, findutils 0.11.0,
  grep 0.2.0, sed 0.3.0, awk 0.1.2, tar git c7d45d2, youki 0.9.0),
  EL10 donor kernel 6.12.0-264.28.1.el10_3, SELinux
  permissive-alpha, no Intel firmware. Alpha bundle artifacts
  from the same build: ISO 116,183,040 B, qcow2 49,217,536 B,
  rootfs.tar.gz 30,113,070 B; kernel 16,591,024 B + initramfs.gz
  26,575,739 B (Dec 24: initramfs 5,754,635 B — the tools/shell/
  containers rootfs is ~4.6× the initramfs).
- Debian: same `debian-13-genericcloud-amd64.qcow2` as Dec 24
  (341,835,776 B published, kernel 6.12.122+deb13-cloud-amd64,
  cloud-init NoCloud seed, 40 GiB overlay).
- Workloads: identical static-musl `oxbench` binary in both
  guests (SHA-256 256 MiB, zlib-6 128 MiB, 2000× exec-self,
  512 MiB write+fsync; 3 reps, medians). Pure upload over SFTP
  failed (finding 1); the Pure workload numbers are from a
  verification boot of the same disk with the binary uploaded
  over SSH stdin, ~35 min after the main harness, host load
  similar (3.2/3.6/4.0).
- SSH latency: 20 fresh connections executing `oxbench true`,
  paced 6.5 s apart both sides (Pure guard rate limit).
- Under ~10% delta = parity.

## Boot (5 boots/side alternating, medians; every sample in JSON)

| Metric (QEMU start →) | Pure | Debian 13 | Verdict |
|---|---|---|---|
| SSH banner | **5.571 s** (6.031, 5.571, 5.932, 4.679, 4.209) | 12.858 s (13.435, 12.705, 13.244, 12.858, 12.763) | Pure 2.3× |
| SSH works (`uname`) | **6.076 s** (6.425, 6.960, 6.076, 4.827, 4.364) | 14.042 s (14.496, 14.042, 14.408, 13.678, 13.572) | Pure 2.3× |
| Login prompt (serial) | 5.144 s median | not captured | — |
| Boot finished | READY 5.140 s median; PID 1→services spawned median 356 ms (302–763) | systemd-analyze not re-captured this run | different milestones, labelled |
| Shutdown (clean, all 10) | 4.68–6.03 s via serial console login + `poweroff` | 3.06–3.91 s via `sudo poweroff` over SSH | **not comparable methods**; Pure number includes console login typing. No shutdown claim either way |

Pure boot got slower in absolute terms vs Dec 24 (banner median
4.178 → 5.571 s) on a busier host with a much bigger rootfs;
Debian also slowed (12.666 → 12.858 s). The ratio narrowed from
3.0× to 2.3×. First-boot provisioning: Pure installer to 40 GiB
disk 30.7 s, first boot SSH works 5.31 s; Debian first boot
(cloud-init) SSH works 32.77 s. Asymmetry as Dec 24: Pure's
installer formats a 40 GiB image, Debian's image is prebuilt.

## Footprint and idle

| Metric | Pure | Debian 13 | Verdict |
|---|---|---|---|
| Published image | ISO 116,183,040 B; qcow2 49,217,536 B; rootfs.tar.gz 30,113,070 B | qcow2 341,835,776 B | Pure qcow2 6.9× smaller |
| Installed disk allocated after first boot | 172,290,048 B (40 GiB raw image) | overlay 31,395,840 B + 341,835,776 B backing | Pure smaller; overlay alone not comparable |
| Disk used fresh | `df /` used 71,790,592 B (ro root, 1 GiB slot); var 2,310,144 B | Dec 24: 628,203,520 B | Pure far smaller |
| Idle RAM used at ~5 min (MemTotal−MemAvailable) | **242.6 MiB** | 291.1 MiB | Pure −48.5 MiB (−17%); Dec 24 gap was −88 MiB — the bigger rootfs costs RAM |
| Per-process RSS sum / processes | 23.7 MiB / 8 user processes (init 2.4, ssh ~11 across monitor/worker/session, sh 8.3, web 1.0, agent 0.7, oxsh 0.8) | 157.5 MiB / 111 processes | Pure |
| SSH latency median of 20 (paced) | **0.127 s** (0.089–0.146) | 0.181 s | Pure 1.4×; Dec 24 was 0.070 vs 0.190 — Pure latency regressed on this busier host, still ahead |

## Workloads (identical oxbench binary, median of 3)

| Workload | Pure | Debian 13 | Verdict |
|---|---|---|---|
| SHA-256 256 MiB file | 169.8 MiB/s (162.1, 169.8, 174.1) | 180.6 MiB/s (168.2, 186.9, 180.6) | **Pure loses ~6%**, digest identical; borderline parity on a loaded host |
| zlib-6 128 MiB | 93.6 MiB/s | 99.4 MiB/s | **Pure loses ~6%**, output bytes identical |
| Exec loop 2000× self-true | **4315/s** (3899, 4315, 4531) | 3963/s (3675, 3987, 3963) | Pure +9% |
| Disk write+fsync 512 MiB | 20.6 MiB/s (23.8, 20.6, 19.4) | 17.3 MiB/s (11.7, 17.3, 26.9) | Pure ahead this run, both noisy (host /data pool); Dec 24 Pure lost this. Read as noise, not a claim |

CPU workloads are near parity as expected (same kernel class,
same binary); the small Pure losses are within host-load noise
and are reported, not explained away.

## Pure 512 MiB boot (small-RAM proof, single boot)

Banner 5.092 s, SSH works 5.433 s, READY 4.657 s, MemTotal
447 MiB, RAM used 96.9 MiB at probe. Boots and serves SSH in
512 MiB with the full alpha rootfs.

## Rust tools vs GNU (host, same corpus, median of 5, warm cache)

Shipped Pure binaries (bundle rootfs `/bin`) vs Fedora host GNU,
14,544,445 B / 400k-line corpus, 4000-file tree. Outputs
byte-identical except tar archive bytes (header differences;
both readable by the other side per pure-tools.md differential).

| Task | GNU | Pure (Rust) | Ratio Pure/GNU time |
|---|---|---|---|
| `grep -c oxidation` | 15.6 ms | **7.5 ms** (grep 0.2.0) | 0.48× — Pure 2.1× faster |
| `grep -cE 'value=[0-9]{4}$'` | 36.4 ms | 137.7 ms | **3.78× slower** (oniguruma regex path) |
| `sed s/oxidation/PURE/g` | 101.5 ms | 196.0 ms (sed 0.3.0) | **1.93× slower** |
| `awk '{s+=$2} END{print s}'` | 167.8 ms (gawk 5.3.1) | 1605 ms (awk 0.1.2) | **9.57× slower** — hakuxyz awk is the alpha weak spot |
| `find tree -name '*.log'` | 9.2 ms | 15.9 ms (findutils 0.11.0) | **1.73× slower** |
| `tar -cf - tree` | 41.6 ms | 47.7 ms (tar c7d45d2) | 1.15× slower, near parity |

Honest read: literal grep wins, everything else loses, awk
badly. The case for the Rust tools set is the Rust-userspace
rule and memory safety, not speed; no faster-than-GNU claim is
made for the set. awk performance is a reason to re-evaluate
uutils awk (or another implementation) at beta, alongside its
correctness gate.

## Findings (measured, publishable as limits)

1. **SFTP upload path handling is broken in the alpha image.**
   `put oxbench` (relative) resolves to `/oxbench` →
   Permission denied; `put … /var/home/oxidation/oxbench`
   (absolute, the real home) → "No such file or directory".
   Upload over SSH stdin (`cat > file`) works and is
   byte-identical. This is on top of the Dec 24 large-put
   truncation (fixed since for the tested sizes). SFTP write
   paths need a fix + regression test before alpha.
2. **No `ps`, no `services` builtin in the shipped shell.**
   Probes that worked against oxsh on Dec 24 return empty now
   that brush + coreutils are the shell: there is no procps.
   Process inspection is /proc only. Either ship a ps applet
   (uutils has none) or document /proc as the interface.
3. **Rootfs layout is /bin-only** (no /usr/bin). Scripts and
   harnesses assuming /usr/bin break; the bench harness itself
   tripped on this. Documented here so the next harness doesn't.
4. **`poweroff` over SSH as the admin user does not power off**
   (verification boot had to be killed at the QEMU level;
   console login + poweroff works). Admin power control needs a
   designed path (sudo is still a gap).
5. Scope honesty, updated: Pure still wins boot/RAM/image/
   SSH-latency while doing less than Debian (no package
   manager, SELinux permissive, no Wi-Fi claim, 8 processes vs
   111), but the margin narrowed as the rootfs became real:
   boot ratio 3.0×→2.3×, idle RAM gap −88→−48.5 MiB, SSH
   latency 0.070→0.127 s. That is the honest cost of shipping
   brush/coreutils/tools/containers, measured. One host, one
   night, loaded host, warm page cache — ratios are the result,
   absolute numbers will differ elsewhere.

## Reproduce

Harness on bitsoc-svr scratch `/data/ox-bench-ledger-0255`
(bench.py, disks, keys there; keys not copied) and verification
+ tools bench in `/data/ox-bench-ledger-0355`. Alpha bundle:
`/data/oxidation-alpha-bundle-0255/dist/`. Same VM shape and
Debian image as the Dec 24 report.
