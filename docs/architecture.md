# Architecture
Core: EL10 bootc/OSTree OCI image, immutable /usr, /etc 3-way merge, /var persistent.
Kernel/glibc/systemd/SELinux/firewalld/NetworkManager upstream (RHEL compat).
Rust: oxctl, oxpkg (RPM-compat wrapper), installer/first-boot wizard, agent, Cockpit plugin + Rust web UI later, uutils/sudo-rs evaluated with fallback.
Approved 14: atomic updates/rollback; signed packages/images+SBOM (cosign/Syft SPDX); immutable rootfs; cloud-init+Ignition; Secure Boot+TPM measured boot (UKI later); first-boot wizard; oxctl+Cockpit-compatible API+Rust web UI; SELinux enforcing default; fast boot target <5s to SSH on reference VPS (measure, do not promise); live rescue image; automatic security updates staged reboot w/ health-check auto-rollback; built-in observability (metrics/logs/health); ARM64+x86_64 (x86_64 first, note EL10 x86-64-v3); reproducible builds (pinned digests, SOURCE_DATE_EPOCH, provenance).
Images: qcow2 primary VPS, raw, ISO (Anaconda/bootc), later AMI/VHD/GCE/VMDK via bootc-image-builder from same signed digest.
Init (decided 2026-12-21, [decisions.md](decisions.md)): systemd is PID 1; oxidation-init is a prototype.
Packages (decided 2026-12-21): RPM-native. oxpkg wraps dnf/rpm/bootc and does not reimplement the solver.
"Approved 14" above is the design target, not a list of shipped features. See the [README](../README.md) for current state.

## Agent endpoints and metrics

- `/healthz` reports agent health.
- `/readyz` reports readiness based on systemd failed units.
- `/metrics` exposes Prometheus metrics.
- `GET /version` returns `application/json` with the agent name
  (`oxidation-agent`) and its crate version in the `version` field.

`/metrics` and `oxidation-agent --once` report these gauges when the corresponding
fields are available and parse successfully.

| Metric | Source and meaning |
| --- | --- |
| `oxidation_load5` | Five-minute system load average from `/proc/loadavg`. |
| `oxidation_load15` | Fifteen-minute system load average from `/proc/loadavg`. |
| `oxidation_swap_total_bytes` | Total swap space in bytes, converted from `SwapTotal` in `/proc/meminfo`. |
| `oxidation_swap_free_bytes` | Unused swap space in bytes, converted from `SwapFree` in `/proc/meminfo`. |
| `oxidation_processes_running` | Runnable kernel scheduling entities (processes and threads) from `/proc/loadavg`. |
| `oxidation_processes_total` | Total kernel scheduling entities (processes and threads) from `/proc/loadavg`. |

The Grafana dashboard charts the 1-, 5-, and 15-minute load averages, swap usage
percentage, and runnable and total process and thread counts. The Prometheus
rules warn when configured swap stays above 80% used for 10 minutes or when
the raw 15-minute load average stays above 4 for 15 minutes. Tune the load
threshold to the host core count and workload.

Agent disk metrics: `oxidation_disk_root_used_percent`, plus
`oxidation_disk_var_used_percent` / `oxidation_disk_boot_used_percent` when
`/var` or `/boot` is a separate mount.
