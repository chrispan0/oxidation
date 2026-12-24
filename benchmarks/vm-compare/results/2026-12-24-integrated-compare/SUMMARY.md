# Integrated A/B + compare — 2026-12-24 afternoon

Candidate: Oxidation integrated `origin/main` **a68e83e** at build start
(speed-slim, boot-speed, rust-swaps, Wi-Fi, boot-strip including
cloud-init off on ISO installs, AlmaLinux base digest bump; main later
moved on with init-only and cloud-init fixes not in this image, and
`perf/speed-round4` was not merged). Container
`localhost/oxidation:bench-integrated-a68e83e`
(id `da273df086cf…`, 1,975,660,427 bytes), qcow2 by the rootless
ISO-install route (`scripts/build-qcow2-rootless.sh`, not BIB):
2,201,288,704 bytes, sha256
`6d266337a1e0036aa5b77ae6f27b6fbda2a39e16b97f7c3cf98fb1db55fb285c`,
throwaway SSH key embedded — test artifact, do not publish.
Baseline: Oxidation 1.1.0 Azure keyless qcow2, 1,304,887,296 bytes,
sha256 `1c4b44e11454e8582bf45619143d1802dfd977c9540e25c3121729716eebcbe4`
(matches release sidecar).

Method: `benchmarks/vm-compare/` harness, identical VM (2 vCPU,
4 GiB RAM, 40 GiB virtio qcow2 overlay, OVMF UEFI, user networking),
one bench VM at a time. A/B in `../2026-12-24-integrated-ab/`
(5 boots per side, alternating order). Compare below is sequential
(candidate, then Debian 13, then AlmaLinux 10; 5 boots each,
`--skip-packages --skip-workloads`), so it carries order/cache bias:
host loadavg (1 min) before boots was 5.9–7.8 for candidate,
3.7–6.4 for Debian, 1.9–2.6 for Alma, on a laptop whose swap was
full and which also ran a resident 1 GiB VM and, briefly during
candidate boot4 of the A/B, another track's QEMU. Per-boot load is
in the JSON. Absolute times are roughly 2.5x the same-morning
1.1.0 run (baseline SSH median 38.7s here vs 15.0s then) — that is
host state, not a regression claim either way. The claimable
result is the alternating A/B; the compare table is indicative.
Under 10% is parity.

## A/B: integrated a68e83e vs 1.1.0 (medians of 5, alternating)

| Metric | 1.1.0 baseline | Integrated candidate | Delta |
|---|---:|---:|---:|
| sshd banner | 37.355s | 29.137s | **-22.0%** |
| SSH works | 38.713s | 30.311s | **-21.7%** |
| Boot finished | 46.226s | 30.662s | **-33.7%** |
| Probe mem used (immediate, boot5) | 508 MiB | 452 MiB | **-11.0%** |
| Probe mem available | 3140 MiB | 3452 MiB | +9.9% (parity rule) |
| Probe RSS sum | 270 MiB | 264 MiB | -2.2% (parity) |
| MemTotal at 4 GiB | 3649 MiB | 3905 MiB | +256 MiB (crashkernel no longer reserved below 8 GiB) |
| Services running / failed | 17 / 0 | 16 / 0 | — |
| Packages | 569 | 573 | +4 |
| Package bytes | 1,505,309,855 | 1,520,516,842 | +1.0% |
| Disk used (`/sysroot`) | 2.92 GB | 2.86 GB | -2.2% (parity) |
| Image file | 1.30 GB (BIB, compressed) | 2.20 GB (ISO-install, uncompressed) | route artifact, not a product size claim |

Every sample is in `../2026-12-24-integrated-ab/AB.md`. Candidate
boot-finished samples (25.8–33.0s) do not overlap baseline
(39.7–47.1s). `systemd-analyze` on boot5: baseline
2.246s kernel + 5.916s initrd + 23.815s userspace = 31.979s
(kdump 7.533s, cockpit-issue 8.099s in blame); candidate
3.498s + 5.416s + 8.006s = 16.921s. First boot: baseline SSH
52.901s, finished 92.231s; candidate SSH 38.144s, finished
41.176s — not a verdict row: candidate is an ISO install with
cloud-init off by design, so provisioning differs, and
`cloud-init status --wait` on it dies with
`PermissionError: /run/cloud-init/cloud.cfg` (recorded verbatim
in the JSON; a wart to fix, not hidden).

## Compare: candidate vs Debian 13 vs AlmaLinux 10 (sequential, load differs)

| Measurement | Oxidation integrated a68e83e | Debian 13 genericcloud | AlmaLinux 10 GenericCloud |
|---|---|---|---|
| Kernel | 6.12.0-264.29.1.el10_3 | 6.12.122+deb13-cloud-amd64 | 6.12.0-264.24.1.el10_3 |
| Image file | 2.20 GB (ISO-install route) | 0.34 GB | 0.52 GB |
| First boot to SSH | 40.046s | 27.645s | 15.967s |
| Boot to SSH (median of 5) | 31.456s | 20.382s | 11.002s |
| Boot finished (median of 5) | 31.912s | 20.624s | 15.434s |
| `systemd-analyze` (idle probe boot) | 4.198 + 7.311 + 13.010 = 24.520s | 4.765 + 8.557 = 13.322s | 1.217 + 2.287 + 8.490 = 11.995s |
| Idle RAM used (~5 min) | 443 MiB | 276 MiB | 409 MiB |
| Idle RSS sum / processes / services | 255 MiB / 137 / 15 | 161 MiB / 112 / 12 | 240 MiB / 144 / 18 |
| MemTotal / available | 3905 / 3461 MiB | 3917 / 3641 MiB | 3905 / 3495 MiB |
| Failed units | 0 | 0 | 0 |
| Disk used fresh | 2.7G (`/sysroot`) | 599M | 1.5G |
| Packages fresh | 573 | 322 | 380 |
| SSH `true` latency (median of 20) | **no data: 0/20 succeeded** | 0.214s | 0.122s |

Honest read:

- **Integrated is measurably faster than 1.1.0 on the same host,
  same session, alternating boots**: SSH -21.7%, boot-finished
  -33.7%, probe mem used -11.0%. Those three clear the 10% rule.
  RSS, disk, and available-memory deltas do not, and are parity.
- **It still loses to Debian and Alma on boot and footprint in
  this session.** Debian SSH/finished medians are ~35% lower,
  idle RAM 276 vs 443 MiB, disk 0.6G vs 2.7G, 322 vs 573
  packages. Alma (the base) is faster still here, helped by
  running last under load ~2; its userspace time (8.3–8.5s) is
  close to candidate's best boots, and the remaining candidate
  gap is kernel+initrd wall time under load. Sequential order
  means the exact competitor deltas are not claimable; the
  direction matches the morning run.
- **Candidate SSH latency burst failed 0/20** immediately after
  boot5, while Debian (0.214s) and Alma (0.122s) succeeded and
  candidate SSH worked again for the idle probe minutes later.
  No latency claim for the candidate; the failure is recorded
  in `oxidation.json` (`n: 0`) and needs a cause (sshd
  unauthenticated-connection throttling is a suspect, unproven).
- Idle RAM used at ~5 min (443 MiB) is essentially the morning
  1.1.0 figure (442 MiB); the A/B immediate-probe win and the
  +256 MiB MemTotal from crashkernel are the measured memory
  changes, not a smaller idle footprint claim. Top RSS by
  command at idle: systemd 50,736 KiB, firewalld 47,252 KiB,
  systemd-userwork 22,304 KiB, sshd-session 19,356 KiB,
  NetworkManager 19,264 KiB (full list in
  `logs/oxidation-probe-idle.log`).
- Image-file size cannot be compared across routes: candidate
  qcow2 is an uncompressed ISO-install disk with an embedded
  throwaway key; a BIB cloud qcow2 of the same commit was not
  built (rootful route), so no image-size win or loss is claimed.

Reproduce: build the container (`scripts/build-image.sh`), make
the qcow2 (`scripts/build-qcow2-rootless.sh`), then
`benchmarks/vm-compare/ab.py --candidate-key-file <throwaway-key>`
and `run.py --skip-packages --skip-workloads` with
`OX_BENCH_OXIDATION_KEY_FILE` set (cloud-init is off on ISO
installs, so the seed key is not injected). Raw JSON and full
blame/critical-chain/serial logs sit next to this file and in
`../2026-12-24-integrated-ab/`.

## Addendum 2026-12-24 evening: the two warts root-caused

Numbers above are unchanged; this records what the two recorded
failures actually were, after reconciling this PR against main.

- **`PermissionError: /run/cloud-init/cloud.cfg`**: harness wart,
  not a guest failure. Cloud-init is disabled on ISO installs by
  design, so its stages never run, but the systemd generator still
  runs `ds-identify` as root, which writes
  `/run/cloud-init/cloud.cfg` under a `0700` root-owned
  `/run/cloud-init` (upstream cloud-init tmpfiles, verified in the
  candidate image). The harness ran `cloud-init status --wait` as
  the non-root bench user, which cannot read that file. On cloud
  images (baseline, Alma, Debian) the stages run and non-root
  status works. Fix in the harness (`VM.cloud_init_status` in
  `run.py`, used by `ab.py` too): retry with passwordless sudo and
  record that the retry happened. Deliberately not fixed by
  loosening `/run/cloud-init` permissions in the image; the
  runtime config can carry user-data. The install proof
  (`scripts/iso-install-test.sh --seed-first-boot`, cloud-init
  enabled) passes `cloud-init status --wait` rc 0 as the same
  non-root user, which confirms the enabled path is fine.
- **Candidate SSH latency burst 0/20**: cause unproven, and now
  unprovable for this run, because `ssh_latency` discarded each
  failure's rc/stderr/elapsed. Leading suspect: OpenSSH
  `PerSourcePenalties` (default on in the candidate's OpenSSH
  9.9p1, verified with `sshd -T` in the image:
  `authfail:5 noauth:1 grace-exceeded:10 refuseconnection:10
  min:15 max:600`). Every harness connection arrives from the
  single QEMU user-net source address, the boot loop retried
  `ssh true` every 0.1 s after the banner (candidate banner-to-SSH
  gap on boot5 was 2.8 s, vs 0.3 s Alma / 0.8 s Debian, so several
  failed attempts while the session layer came up), and four
  failed-auth disconnects accumulate past the 15 s refusal
  threshold. That fits a bounded refusal window right after boot5
  with SSH working again for the idle probe minutes later, and
  fits Oxidation-only. It is a suspect, not a verdict: a session/
  PAM failure under load would look the same in the kept data.
  Harness fixes so the next run can tell: `ssh_latency` records
  every failure (rc, elapsed, stderr), and boot-loop SSH attempts
  are spaced 1 s apart so the harness cannot penalize itself.
  No latency claim stands until a rerun records 20/20 or a reason.
