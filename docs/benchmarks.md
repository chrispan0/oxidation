# Benchmarks (measured, laptop container, Dec 20 2026)
- Image size: 1.67 GB before Rust tools -> 1.8 GB after (uutils, fish, rg, fd, bat, helix, lsd, atuin, delta, duf)
- Image build: ~61-67s cached layers
- bootc lint: 13 passed, 1 skipped, 1 warning (/var SELinux module state from package installs)
- oxctl status: ~3ms; agent --once / healthz: ~140-400ms (subprocess-bound, see below); binaries ~380-530KB
- Boot time: NOT measured yet (see [below](#boot-time-still-not-measured))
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

### Boot time: still NOT measured

The image booted in QEMU on 2026-12-22 from a rootless proof ISO install
and a rootless proof qcow2 (not bootc-image-builder artifacts; see
[beta-readiness.md](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)).
Those runs recorded unattended install durations of 115s and 135s. They
are single runs, not benchmarks, and no boot time was measured.

Earlier static check:
`podman run --rm IMAGE systemd-analyze verify
/usr/lib/systemd/system/oxidation-agent.service` → exit 0.
That proves the unit parses, nothing about boot speed.

Plan (not run yet; also printed by scripts/bench.sh):
1. qemu/KVM, same vCPU/RAM for Oxidation and an AlmaLinux 10 bootc
   baseline built the same way; 5 cold boots each, report median.
2. In-guest `systemd-analyze time|blame|critical-chain|plot`.
3. Host-side time to first SSH + GET :9109/healthz as the
   user-visible "ready" number.
Until then: no boot-speed claim. Kernel is AlmaLinux's; expect parity.

## Debian comparison: asked on Reddit, not run yet

The r/selfhosted 1.1 thread asked for benchmarks against Debian.
Fair question, and the honest answer today is: there are none.
Nothing on the website or in release notes should claim Oxidation is
faster or smaller than Debian until this runs. The kernel is upstream
Linux either way, so expect parity on most raw performance; the
interesting differences are install/update behaviour, footprint, and
idle resource use.

Plan, same hardware for both, five runs each, medians reported:

1. **Systems.** Oxidation 1.1 Azure ISO vs Debian 13 netinst with a
   minimal server install (SSH server, standard utilities, no
   desktop), plus AlmaLinux 10 as the base-parity control. Same VM
   shape for all three: 2 vCPU, 4 GiB RAM, 40 GiB virtio disk, UEFI,
   virtio network, fresh disk per run.
2. **Install.** Wall-clock from boot of install media to first SSH
   login, and clicks/keystrokes needed. Oxidation offline from ISO;
   Debian both offline-minimal and with network, labelled separately.
3. **Footprint.** Disk used after install and after first update,
   package count, idle RAM (`free -m` after 5 minutes idle), running
   service count.
4. **Boot.** Cold boot to SSH answering and to `systemctl
   is-system-running` reporting running; `systemd-analyze time`,
   `blame`, and `critical-chain` in the guest.
5. **Update.** Time and download size for a full system update, and
   rollback time (Oxidation bootc rollback vs Debian having no
   equivalent without snapshots; say so, do not score it as zero).
6. **Workload sanity.** One boring server task on both, same
   container: Podman running nginx serving a static file, `wrk` or
   `ab` from the host. This mostly proves the kernel/network path is
   at parity, which is the expected result.
7. **Publish raw numbers.** Script, VM definitions, versions, and
   every run, not just medians, in this file. If Debian wins a
   category, it stays in the table.

Until then: no boot-speed claim, no smaller-than-Debian claim, no
faster-than-Debian claim.
