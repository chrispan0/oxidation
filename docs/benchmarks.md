# Benchmarks (measured, laptop container, Dec 20 2026)
- Image size: 1.67 GB before Rust tools -> 1.8 GB after (uutils, fish, rg, fd, bat, helix, lsd, atuin, delta, duf)
- Image build: ~61-67s cached layers
- bootc lint: 13 passed, 1 skipped, 1 warning (/var SELinux module state from package installs)
- oxctl status: ~3ms; agent --once / healthz: ~140-400ms (subprocess-bound, see below); binaries ~380-530KB
- Boot time: measured 2026-12-24 vs Debian/Fedora/Ubuntu/Alma (see [below](#vm-comparison-oxidation-11-vs-debian--fedora--ubuntu--almalinux-2026-12-24)); Oxidation loses on boot-finish time, kdump is why
- Kernel speed: AlmaLinux-equal, no claim otherwise

## Reproducible run: scripts/bench.sh (Dec 20, 2026, 23:11 EST)

Hardware: AMD Ryzen 9 6900HS (8C/16T), 27 GiB RAM, Fedora 45 host
(kernel 7.3.7-300.fc45). Laptop was under parallel build load
(loadavg 10-13 during the runs), page cache warm, 1 warmup + medians.
No hyperfine on the laptop, so the script's date-based loop (1 ms
resolution); it uses hyperfine automatically when present.
Reproduce: `./scripts/bench.sh` (env: IMAGE, RUNS, CONTAINER_RUNS,
TOOL_RUNS, SKIP_CONTAINER=1). Smoke test: `tests/bench-smoke.sh`.

| Measurement | Median | n | Notes |
|---|---|---|---|
| Image `localhost/oxidation:dev` | 1.8 GB (1,799,001,324 B) | - | id 95537571f00c |
| oxctl status (host binary) | 3 ms | 20 | 530K binary |
| oxctl --help (startup floor) | 2.5 ms | 20 | |
| oxctl doctor | 283 ms | 20 | shells out to systemctl etc. |
| oxidation-agent --once | 158 ms | 20 | includes health() subprocesses |
| GET /healthz (curl incl.) | 143 ms | 20 | see below |
| GET /metrics (curl incl.) | 11 ms | 20 | /proc only, no subprocess |
| podman run --rm IMAGE /bin/true | 348 ms | 5 | rootless runtime overhead |
| podman run --rm IMAGE oxctl status | 338 ms | 5 | oxctl itself is noise here |

An earlier run the same evening under heavier load gave /healthz
404 ms, doctor 458 ms, container start 1.28 s - treat single-run
numbers as load-sensitive, order-of-magnitude only.

Correction to the note above: agent health is **not** <50 ms.
`health()` shells out to `systemctl --failed` and `bootc status
--json` on every request, and that dominates (~130-400 ms depending
on load). /metrics, which only reads /proc, is ~11 ms including curl.
Caching the subprocess results (or checking failed units via D-Bus)
would fix it; not done yet.

### Rust tools vs GNU (inside the image, page-cached, n=10)

Corpus: in-image `/usr/share/doc` (36 MB). Result counts matched
(grep 1643 files vs rg 1642 - one broken symlink; find/fd both 212).

| Task | GNU | Rust | |
|---|---|---|---|
| Recursive search `grep -R -l the` vs `rg -l the` | 44 ms | 17 ms | rg ~2.6x |
| Find `*.md` under /usr/share: find vs fd | 120 ms | 25 ms | fd ~4.8x |
| `ls -R /usr/share/doc` vs uutils ls | 16 ms | 20 ms | uutils slower |
| `ls -R` vs lsd | 16 ms | 69 ms | lsd slower (icons/colors) |
| `cat /usr/bin/podman` (44 MB) vs uutils cat | 8 ms | 9 ms | parity |
| `wc -c /usr/bin/podman` vs uutils wc | 2 ms | 5 ms | uutils slower |

Honest read: ripgrep and fd are real wins; uutils coreutils is at
parity-to-slightly-slower than GNU on these microbenchmarks. The
case for uutils is memory safety / Rust userspace, not speed.

### Boot time: measured 2026-12-24

Superseded by the VM comparison below. Short version: SSH answers in
15.0s median, but boot does not finish until 33.7s
(`systemd-analyze`), because `kdump.service` takes 23.9s at 4 GiB RAM.
It only skips below 2 GiB. That is a real wart the benchmark found,
not a number to hide.

## VM comparison: Oxidation 1.1 vs Debian / Fedora / Ubuntu / AlmaLinux (2026-12-24)

The r/selfhosted 1.1 thread asked for benchmarks against Debian.
They exist now. Harness, methodology, caveats, raw JSON and full logs:
[`benchmarks/vm-compare/`](../benchmarks/vm-compare/README.md),
results in
[`benchmarks/vm-compare/results/2026-12-24/`](../benchmarks/vm-compare/results/2026-12-24/SUMMARY.md).
Reproduce with `benchmarks/vm-compare/run.py` (see its README).

Setup: each distro's published cloud image (Oxidation 1.1.0 keyless
qcow2, Debian 13 genericcloud, Fedora Cloud Base 45-1.4, Ubuntu
26.04 server cloudimg, AlmaLinux 10.3 GenericCloud as base control),
identical QEMU/KVM VM (2 vCPU, 4 GiB RAM, 40 GiB virtio disk, OVMF
UEFI), one at a time on a Ryzen 9 6900HS laptop that was also doing
other work (load averages recorded per run). Five boots each, medians.
Image hashes verified against each distro's published checksums
(`images.json` in the results dir).

| Measurement | Oxidation 1.1 | Debian 13 | Fedora 45 | Ubuntu 26.04 | AlmaLinux 10 |
|---|---|---|---|---|---|
| Image file size | 1.22 GiB | 0.32 GiB | 0.57 GiB | 0.79 GiB | 0.48 GiB |
| First boot to provisioned (cloud-init done) | 23.1s | 18.2s | 13.8s | 31.2s | 19.4s |
| Boot to SSH works (median of 5) | 15.0s | 13.6s | 11.6s | 24.1s | 13.0s |
| Boot finished (`systemd-analyze` total) | 33.7s | 9.8s | 8.5s | 20.6s | 13.6s |
| Idle RAM used (~5 min) | 442 MiB | 272 MiB | 506 MiB | 465 MiB | 402 MiB |
| Disk used, fresh | 2.9G (`/sysroot`) | 0.6G | 0.7G | 1.9G | 1.5G |
| Packages, fresh | 569 | 322 | 448 | 674 | 380 |
| SSH `true` latency (median of 20) | 0.136s | 0.154s | 0.295s | 0.407s | 0.153s |
| Package metadata refresh | 5.6s (18.6s first try) | 11.1s | 27.1s | 39.6s | 14.1s |
| Install htop+jq+tree | 10.2s (`dnf --transient`) | 6.4s | 9.0s | 14.6s | failed: no htop in default repos |
| Pending updates that day | 50 | 1 | 184 | 51 | 55 |

Honest read:

- **Oxidation is not faster or smaller than Debian.** Debian's image
  is a quarter the size, idles at 272 MiB vs 442 MiB, uses 0.6G of
  disk vs 2.9G, and finishes booting in 9.8s vs 33.7s. If footprint
  is the priority, Debian wins and this table says so.
- **Boot-finish is Oxidation's worst number, and it is kdump.**
  SSH is up at ~15s, but `kdump.service` runs 23.9s at 4 GiB (it
  skips only under 2 GiB). AlmaLinux, the base, finishes in 13.6s.
  Fixing kdump arming (or not arming it by default in a VM) is the
  single biggest boot win available. Not fixed yet; measured, named.
- **Fedora boots fastest** (11.6s to SSH, 8.5s finished) and
  provisions fastest. **Ubuntu is slowest** to SSH (24.1s) and to
  provision (31.2s) in this shape.
- **SSH latency is the one row Oxidation leads** (0.136s median),
  with Alma/Debian close behind. Small numbers, one host; do not
  build a marketing claim on 18ms.
- **CPU/disk micro-workloads: parity, noise-dominated.** Two passes
  of SHA-256/zlib/exec/disk disagreed by up to ~2x on the same distro
  under laptop load. Both passes are published; neither ranks the
  distros. The kernel is upstream Linux in all five, as expected.
- **Packages:** Oxidation's read-only bootc root means plain
  `dnf install` aborts by design; `dnf --transient` works (10.2s,
  resets on reboot). EPEL is enabled, so htop installs; AlmaLinux as
  shipped cannot install htop at all. A full-upgrade race was not
  timed: image build dates differ (pending counts above), so it
  would measure image age. Oxidation's real update path is bootc
  image swap with rollback, which has no apt/dnf equivalent.

Still not measured, still open: ISO installer wall-clock (Anaconda
vs debian-installer vs Subiquity), bootc upgrade/rollback timing,
and a container workload (podman nginx + load from host). Until
those run, no install-speed claim either. The claim that survives
this table is narrow: same kernel-class performance, atomic
updates, bigger footprint, slower boot finish until kdump is fixed.
Why use it anyway, in plain words: [why-oxidation.md](why-oxidation.md).

## Integrated A/B: main a68e83e vs 1.1.0 (2026-12-24 afternoon)

After speed-slim, boot-speed, rust-swaps, Wi-Fi, boot-strip
(cloud-init off on ISO installs), and the AlmaLinux base digest
bump landed, integrated `origin/main` a68e83e was built and
measured against the 1.1.0 qcow2 with the same harness, same VM
(2 vCPU, 4 GiB), 5 boots per side alternating order, plus a
sequential Debian 13 / AlmaLinux 10 compare. Raw JSON, full
logs, method, and caveats (host load 2–8 across the session,
swap full, candidate qcow2 is the rootless ISO-install route
with a throwaway key, not BIB):
[`benchmarks/vm-compare/results/2026-12-24-integrated-compare/SUMMARY.md`](../benchmarks/vm-compare/results/2026-12-24-integrated-compare/SUMMARY.md)
and [`2026-12-24-integrated-ab/AB.md`](../benchmarks/vm-compare/results/2026-12-24-integrated-ab/AB.md).

A/B medians (same session; absolutes ~2.5x the morning run
because the laptop was loaded, so only the relative deltas
are claimed): sshd banner -22.0%, SSH works -21.7%
(38.713s to 30.311s), boot finished -33.7% (46.226s to
30.662s), probe mem used -11.0% (508 to 452 MiB), MemTotal
3649 to 3905 MiB (crashkernel no longer reserved below
8 GiB). RSS sum, disk used, and mem available deltas are
under 10%: parity. Failed units 0 both sides; packages
569 to 573.

It still loses the compare: Debian 13 SSH/finished medians
20.382s/20.624s and AlmaLinux 10 11.002s/15.434s vs candidate
31.456s/31.912s in sequential runs under differing load
(candidate ran first at load 6–8, Alma last at load ~2, so
exact competitor deltas are indicative, direction matches
the morning table). Idle RAM ~5 min: candidate 443 MiB,
Debian 276 MiB, Alma 409 MiB. Disk fresh 2.7G vs 0.6G vs
1.5G; packages 573 vs 322 vs 380. Candidate SSH latency
burst failed 0/20 after boot5 (Debian 0.214s, Alma 0.122s;
candidate SSH worked again for the idle probe) — recorded,
no latency claim, cause unproven. No image-size claim: the
candidate qcow2 route is uncompressed ISO-install, not the
BIB cloud image.

## Proving a fix: one change at a time

No fix gets claimed from a single boot or a hunch. Each candidate
change (kdump arming, cockpit-issue, sshd ordering, dropped
packages) is measured with
[`benchmarks/vm-compare/ab.py`](../benchmarks/vm-compare/README.md):
baseline and candidate images that differ by that one change, same
VM shape, 5 boots each with alternating order, banner / SSH /
cloud-init-done / boot-finished reported separately, full blame and
critical-chain per boot, and `probe.sh` for idle RAM, per-process
RSS, `du`, and package sizes. Median plus every sample, raw JSON and
logs published with the result. Under 10% is parity. Size is
reported as image file, rootfs, and package bytes separately, never
merged into one "smaller" number. Until an A/B result exists for a
fix, the fix is a plan, not an improvement.

## Open phases: ISO install and update/rollback timing

Two measurements the table above does not have, specified here so
they are run the same way when they are run. Until then, no
install-speed or update-speed claim.

**ISO install wall-clock.** Same VM shape as the comparison
(2 vCPU, 4 GiB, 40 GiB virtio, UEFI), unattended install
(kickstart/preseed/autoinstall equivalent per distro), 5 runs
each, median plus every sample. Start: qemu launch. Stop:
installed system answers SSH after its first reboot. Installer
download time is reported separately from install time, because
mirror speed is not distro speed. The physical Ventoy run in
[bare-metal.md](bare-metal.md) records the hardware version.

**Update and rollback.** This is Oxidation's actual update path,
so it gets timed on its own terms instead of pretending
`dnf upgrade` is comparable: time to stage a new image
(`bootc upgrade`, download included, reported with image delta
size), reboot-to-SSH into the new deployment, then
`bootc rollback` reboot-to-SSH back. 5 cycles, median plus
samples, same VM. The honest competitor number is a full
package upgrade plus reboot on Debian/Fedora/Ubuntu/Alma from
the same image age, with pending-update counts published, as
the package phase already does. Rollback has no apt/dnf
equivalent; that asymmetry is the point, and it is stated, not
hidden in a blended score.

CI note: the VM comparison needs KVM and published cloud images,
so it runs locally and publishes raw results; it is not a CI
gate. The cheap parts are gated: `tests/bench-smoke.sh` and
`tests/bench-ab-check.sh` cover the harness scripts, and
`scripts/bench.sh` is the documented local micro-benchmark.


## Pure vs Debian clean-host protocol (Pure alpha)

The serial clean-host run landed 2026-12-24 with raw data under
`benchmarks/pure-vs-debian/2026-12-24/` (results below).
Appliance numbers above are labelled appliance and must not be
carried over as Pure claims; they are the bar Pure has to beat.

Protocol: BITSoc host preferred, one VM at a time, serial,
alternating Pure/Debian order, 5 boots per side, medians plus
every sample, host loadavg recorded per boot. Under 10% delta
is parity. Losses publish in the same table. Same VM shape both
sides: 2 vCPU, 4 GiB RAM, 40 GiB virtio disk, OVMF UEFI,
virtio-net, plus one 512 MiB Pure-only boot. Pure side is the
installed-disk alpha image; if only an initramfs proof exists,
the row is labelled as such and disk/RAM rows are not compared.
Debian side is Debian 13 genericcloud, checksum-verified,
cloud-init provisioning timed separately.

Metrics: image bytes; QEMU start to SSH banner, SSH works,
login prompt / boot finished (milestones labelled, not blended);
idle RAM at ~5 min (MemTotal - MemAvailable plus RSS sum);
fresh disk used; SSH `true` latency median of 20. Workloads:
SHA-256 of a fixed 256 MiB file, zlib compress, exec loop,
sequential write+fsync. Same kernel class, parity is the honest
expected workload result. Update row only when Pure A/B stage +
reboot + rollback can be timed against apt upgrade + reboot,
asymmetry stated.

## Pure vs Debian 13, 2026-12-24 (BITSoc, serial, 5 boots/side)

Full report and raw JSON: `benchmarks/pure-vs-debian/2026-12-24/`.
2 vCPU / 4 GiB / q35 / OVMF, five alternating boots per side, Pure
main 8c90152 installed-disk alpha vs Debian 13 genericcloud (322
packages). Scope is NOT feature-equivalent and the caveats belong
next to the table: Pure ships far less (6 processes vs 113, no
package manager/coreutils in the bench image, oxsh interim shell,
SELinux permissive in that bench image, no Wi-Fi or container workloads; current alpha tries enforcing with a permissive fallback, docs/pure-selinux-gates.md).
One host, one evening, warm cache. These ratios describe that run;
they are not a general faster-than-Debian claim. Alpha status at
the time of the run: A/B rollback proof, keyless 35 MB qcow2 /
99 MB ISO build artifacts, first-boot seed UX, SSH/web privilege
separation, and container pull had landed on main; no public Pure
download was published.

| Metric | Pure | Debian 13 |
|---|---|---|
| QEMU start to SSH works (median) | 4.260 s | 13.435 s |
| Idle RAM used | 193.7 MiB | 281.7 MiB |
| Idle RSS sum / processes | 10.4 MiB / 6 | 157.4 MiB / 113 |
| SSH latency median of 20, guard-paced | 0.070 s | 0.190 s |
| SHA-256 / zlib identical binary | parity | parity |
| Exec loop 2000x | 5043/s | 4121/s |
| Disk write+fsync 512 MiB | 24.7 MiB/s (loss, noisy host) | 27.6 MiB/s |

Findings kept as alpha work items: oxidation-boot panics writing to
an absent serial console; SFTP large put truncates; guard SSH rate
limit (10/min burst 5) bites automation. SHA-256/zlib parity is the
expected same-kernel-class result; the exec-loop gap and the
disk-write loss (24.7 vs 27.6 MiB/s) are both published as measured.
One host, one evening, warm cache; ratios are the result, not a
general faster claim.

## Pure vs Debian 13, 2026-12-25 (alpha bundle, main 45943be)

Full report and raw JSON: `benchmarks/pure-vs-debian/2026-12-25/`.
Same protocol and VM shape as Dec 24, busier host (loadavg
2.7-4.6), and the first Pure image with brush/coreutils/tools/
youki actually in it. Boot SSH-works median 6.076 s vs Debian
14.042 s (2.3x, narrowed from 3.0x); idle RAM 242.6 vs 291.1 MiB;
SSH latency 0.127 vs 0.181 s; SHA-256/zlib ~6% Pure losses within
host noise; exec loop +9% Pure. Rust tools vs GNU on host:
literal grep 2.1x faster, regex grep 3.78x slower, sed 1.93x
slower, awk 9.57x slower, find 1.73x slower, tar near parity —
no faster-than-GNU claim for the tools set. Findings: SFTP upload
path handling broken in the alpha image, no ps in the shipped
shell, /bin-only layout, admin poweroff over SSH does not work.

## Performance pass, 2026-12-25 (main 3b2d7fe, BITSoc + laptop)

Scope: disk-write fsync root cause, Rust tools vs GNU profile,
boot shave. Host contention was real all morning (BITSoc loadavg
1-min 1.0-4.4 during the boot A/B, up to 25+ at other times from
other swarm tracks; one other QEMU running during boots).
Alternating order and medians throughout; absolute numbers are
this host/session, ratios are the result.

### Boot: seed-wait double-count fixed, initramfs zstd

Phase timing added to PID 1 (`boot phase=<name> elapsed_ms=`)
found the first-boot cost: on an ephemeral/no-seed boot the
firstboot phase took 10,040 ms -- PID 1 waited 5 s for seed
labels to enumerate (added in 37cd5f5, after the alpha bundle),
then firstboot polled the same labels for another 5 s. One
window now: PID 1 owns it (only PID 1 refreshes by-label links)
and passes `--seed-wait-secs 0` to firstboot; with devmgr off,
firstboot keeps its own poll. Measured after the fix:
firstboot phase 5,019 ms, boot-to-services 10.58 s -> 5.46 s
(single boots, same host). Configured installed boots never
paid either wait (identity present skips both) and are
unchanged. The remaining 5 s is the deliberate USB seed
enumeration window on first boot only.

Initramfs compression, alpha rootfs cpio 65,827,328 B, host
decompress median of 5 (BITSoc, load rising to ~10):

| Codec | Bytes | Decompress |
|---|---|---|
| gzip -9 (was) | 26,575,761 | 569 ms |
| gzip -1 | 29,061,772 | 578 ms |
| zstd -3 | 24,237,541 | 119 ms |
| zstd -10 | 20,330,375 | 108 ms |
| zstd -19 (now) | 17,179,560 | 137 ms |
| xz -6 | 16,201,000 | 383 ms |

Direct-kernel boot A/B, 2 vCPU / 4 GiB, alternating, 5 boots
per side, gzip-9 bundle initramfs vs patched init + zstd-19:
SSH banner median 7.366 s -> 7.099 s, READY 7.344 -> 7.079 s,
PID 1 marker 1.841 -> 1.639 s. The donor kernel accepts zstd
initramfs (CONFIG_RD_ZSTD proven by boot, not assumed).
Kernel donor itself cannot be trimmed without an own kernel
build (beta gate, docs/pure-kernel-donor.md); module closure
is 36 modules / 7.5 MB, modules phase 295-392 ms, devmgr
coldplug +50-60 ms -- neither is the boot bottleneck; the
seed window is, on first boot only.

### Rust tools vs GNU: build profile is not the gap

Re-measured on BITSoc (median of 9, alternating, same corpus):
literal grep 0.44x GNU time, regex grep 3.66x slower, sed
1.92x, awk 9.11x, find 1.66x, tar 1.21x. Laptop A/B of build
profiles (same pins, rust:alpine): fat LTO + 1 codegen unit
shrinks stripped total 13,972,488 -> 13,607,936 B (-2.6%)
with workload medians at parity within noise; adopted for
size, no speed claim. `target-cpu=x86-64-v3` measured and not
adopted (sed -6%, regex grep +2%, tar +217 KB stripped).
Conformance gate passes on both builds. The awk/sed/regex
gaps are upstream algorithm (interpreter loop, oniguruma
path), not codegen; no faster-than-GNU claim for the set.

### Disk write+fsync: host pool, not Pure

Dec 24 Pure lost 24.7 vs 27.6 MiB/s; Dec 25 Pure won 20.6 vs
17.3 on the same setup. Host-level A/B on BITSoc /data (XFS
pool), 512 MiB sequential write + one sync, fresh file,
alternating, median of 3, loadavg 3.5-7.5: raw sparse+fsync
26.3 MiB/s, raw preallocated+fsync 19.3, raw+fdatasync 25.0,
qcow2+flush 21.8 (samples span 14.9-27.4 MiB/s across all
variants -- variance swamps the format delta). Buffered
write with no sync: 3,311 MiB/s (page cache) -- the sync is
the whole cost, and the pool delivers ~15-25 MiB/s under
fsync regardless of guest. Format actually favours Pure
(raw sparse beats qcow2+flush); preallocation does not help.
Guest side: Pure var is ext4 defaults (4 KiB blocks, 256 MiB
journal at 37 GiB, data=ordered, barriers on), mounted
nosuid,nodev; this pass adds noatime (atime metadata writes
nobody reads; content durability unchanged). No durability
weakening (data=writeback, barrier=0, commit=, cache=unsafe)
was adopted to chase this number. Verdict: the Dec 24 loss
was host-pool noise, already reversed Dec 25; keep publishing
the row as measured each run.
