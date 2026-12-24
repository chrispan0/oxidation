# A/B result: integrated origin/main a68e83e (speed-slim, boot-speed, rust-swaps, Wi-Fi, boot-strip incl cloud-init off on ISO installs, Alma base digest bump) vs Oxidation 1.1.0 Azure; bundle, not one change; candidate qcow2 rootless ISO-install route vs baseline BIB cloud qcow2

Date: 2026-12-24T16:33:03-0500. 5 boots per side, alternating order, identical VM (2 vCPU, 4 GiB RAM, 40 GiB disk). Under 10.0% on a timing is parity. Raw JSON and full blame/critical-chain logs sit next to this file.

- Baseline image: `/home/chris/Downloads/oxidation-1.1.0-azure-x86_64.qcow2` (1304887296 bytes, sha256 `1c4b44e11454e8582bf45619143d1802dfd977c9540e25c3121729716eebcbe4`)
- Candidate image: `/home/chris/Oxidation/output/bench-integrated-20261224/qcow2/disk.qcow2` (2201288704 bytes, sha256 `6d266337a1e0036aa5b77ae6f27b6fbda2a39e16b97f7c3cf98fb1db55fb285c`)

| Metric | Baseline median | Candidate median | Delta | Call |
|---|---:|---:|---:|---|
| sshd_banner_s | 37.355 | 29.137 | -22.0% | candidate lower |
| ssh_true_s | 38.713 | 30.311 | -21.7% | candidate lower |
| boot_finished_s | 46.226 | 30.662 | -33.7% | candidate lower |
| probe_mem_used_mib | 508.0 | 452.0 | -11.0% | candidate lower |
| probe_mem_available_mib | 3140.0 | 3452.0 | 9.9% | parity (under 10%) |
| probe_rss_sum_mib | 270.0 | 264.0 | -2.2% | parity (under 10%) |
| image_bytes | 1304887296 | 2201288704 | 68.7% | candidate higher |

Samples, in run order:
- sshd_banner_s: baseline [38.502, 31.462, 37.355, 37.419, 31.779] / candidate [29.137, 24.462, 31.182, 30.047, 24.368]
- ssh_true_s: baseline [39.802, 32.509, 38.88, 38.713, 33.072] / candidate [30.311, 25.473, 32.429, 31.49, 25.679]
- boot_finished_s: baseline [47.059, 39.682, 46.394, 46.226, 40.422] / candidate [30.662, 25.818, 32.981, 32.043, 26.14]

First boot (provisioning) is in each side's JSON and is not part of the verdict: it happens once and rides cloud-init.
