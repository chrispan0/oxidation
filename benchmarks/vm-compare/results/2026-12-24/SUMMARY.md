# VM comparison results — 2026-12-24

Host: AMD Ryzen 9 6900HS Creator Edition (16 threads), kernel 7.3.7-300.fc45.x86_64, QEMU emulator version 11.1.3 (qemu-11.1.3-1.fc45). Each guest: 2 vCPU (cpu=host, KVM), 4 GiB RAM, 40 GiB virtio qcow2 overlay on the same NVMe, OVMF UEFI, virtio-net (user hostfwd), run one at a time. Method and caveats: ../README.md. Raw JSON and logs sit next to this file.

| Measurement | Oxidation OS 1.1.0 Azure | Debian 13 (trixie) genericcloud | Fedora Cloud Base 45 | Ubuntu Server 26.04 LTS cloudimg | AlmaLinux 10 GenericCloud (base control) |
|---|---|---|---|---|---|
| Image (as published) | Oxidation OS 1.1.0 Azure | Debian 13 (trixie) genericcloud | Fedora Cloud Base 45 | Ubuntu Server 26.04 LTS cloudimg | AlmaLinux 10 GenericCloud (base control) |
| Kernel | 6.12.0-264.28.1.el10_3.x86_64 | 6.12.122+deb13-cloud-amd64 | 7.2.11-300.fc45.x86_64 | 7.0.0-48-generic | 6.12.0-264.24.1.el10_3.x86_64 |
| Image file size | 1.22 GiB | 0.32 GiB | 0.57 GiB | 0.79 GiB | 0.48 GiB |
| First boot: qemu start → SSH | 20.547 s | 17.538 s | 13.403 s | 28.801 s | 15.575 s |
| First boot: → cloud-init done (provisioned) | 23.09 s | 18.235 s | 13.842 s | 31.154 s | 19.393 s |
| Boot → sshd banner (median of 5) | 14.345 s | 12.974 s | 11.127 s | 22.23 s | 12.539 s |
| Boot → SSH works (median of 5) | 15.026 s | 13.555 s | 11.613 s | 24.137 s | 13.04 s |
| systemd-analyze total (idle probe, boot finished) | Startup finished in 858ms (kernel) + 2.313s (initrd) + 30.538s (userspace) = 33.710s | Startup finished in 3.284s (kernel) + 6.497s (userspace) = 9.781s | Startup finished in 1.165s (kernel) + 2.707s (initrd) + 4.611s (userspace) = 8.484s | Startup finished in 2.818s (kernel) + 5.495s (initrd) + 12.331s (userspace) = 20.645s | Startup finished in 1.535s (kernel) + 2.792s (initrd) + 9.255s (userspace) = 13.583s |
| Idle RAM used, ~5 min after boot | 442 MiB | 272 MiB | 506 MiB | 465 MiB | 402 MiB |
| Idle RSS sum / processes / services | 259 MiB / 145 / 16 | 161 MiB / 113 / 12 | 225 MiB / 134 / 15 | 282 MiB / 136 / 19 | 238 MiB / 142 / 18 |
| Failed units at idle | 0 | 0 | 0 | 0 | 0 |
| Root fs used (fresh; /sysroot on bootc) | 2.9G/39G (8%) | 599M/40G (2%) | 677M/40G (2%) | 1.9G/38G (5%) | 1.5G/39G (4%) |
| Packages installed (fresh) | 569 | 322 | 448 | 674 | 380 |
| SSH `true` latency (median of 20) | 0.136 s | 0.154 s | 0.295 s | 0.407 s | 0.153 s |
| SHA-256 512 MiB in RAM | 0.742 s (690.1 MiB/s) | 0.392 s (1306.8 MiB/s) | 0.587 s (872.3 MiB/s) | 0.595 s (860.6 MiB/s) | 0.494 s (1037.3 MiB/s) |
| zlib -6, 128 MiB | 0.508 s | 0.860 s | 0.445 s | 1.036 s | 0.469 s |
| exec /bin/true ×2000 | 2.234 s | 1.599 s | 2.723 s | 2.891 s | 2.289 s |
| Disk write 512 MiB + fsync | 0.886 s | 2.337 s | 1.114 s | 2.088 s | 0.771 s |
| Disk read 512 MiB (caches dropped) | 0.240 s | 0.497 s | 0.420 s | 0.588 s | 0.217 s |
| Package metadata refresh | 5.607 s | 11.053 s | 27.130 s | 39.611 s | 14.131 s |
| Pending updates at test time | 50 | 1 | 184 | 51 | 55 |
| Install htop+jq+tree | 10.237 s (rc=0, transient-bootc) | 6.413 s (rc=0, normal) | 8.981 s (rc=0, normal) | 14.588 s (rc=0, normal) | 4.983 s (rc=1, normal) |

Boot samples (SSH-works seconds, in run order): Oxidation OS 1.1.0 Azure: 15.026, 14.7, 15.174, 15.965, 14.583; Debian 13 (trixie) genericcloud: 13.035, 12.275, 15.365, 16.749, 13.555; Fedora Cloud Base 45: 11.738, 11.613, 11.911, 10.857, 10.842; Ubuntu Server 26.04 LTS cloudimg: 24.461, 25.352, 21.806, 22.074, 24.137; AlmaLinux 10 GenericCloud (base control): 13.04, 12.596, 13.086, 11.883, 13.122.

Workload rows above are the back-to-back rerun pass. First-pass SHA-256 MiB/s for comparison: Oxidation OS 1.1.0 Azure: 1472.8; Debian 13 (trixie) genericcloud: 1008.2; Fedora Cloud Base 45: 1833.9; Ubuntu Server 26.04 LTS cloudimg: 895.0; AlmaLinux 10 GenericCloud (base control): 1791.5. The two passes disagree by up to ~2x on the same distro: host noise (other work on the laptop, load averages in the JSON) dominates these micro-workloads. Read them as kernel/KVM parity, not a ranking.

Package notes: Oxidation is bootc/read-only, so its install used `dnf --transient` (overlay, resets on reboot); plain `dnf install` aborts there by design (logs/oxidation-packages-nontransient.log). AlmaLinux failed the same install as shipped: htop is not in its default repos (EPEL not enabled), while Oxidation ships EPEL enabled. Metadata-refresh times ride each distro's mirrors.

