# Observability: Prometheus + Grafana for oxidation-agent

`oxidation-agent` serves HTTP on `127.0.0.1:9109` by default.
`OX_AGENT_ADDR` overrides the bind address.

| Endpoint | Response |
|---|---|
| `/healthz` | JSON liveness and host details. Returns HTTP 200 even when systemd is unreachable or units have failed. `failed_units` is `null` (not 0) when systemd cannot be queried. |
| `/readyz` | JSON readiness. Returns HTTP 200 with `{"ready":true}` when systemd responds and there are zero failed units. Returns HTTP 503 with `ready: false` and reason `systemctl_unavailable` or `failed_units` otherwise. The latter includes the failed-unit count. |
| `/metrics` | Prometheus text format 0.0.4 with HELP and TYPE metadata for every metric. |

The agent serves at most 64 connections at once; extra connections are closed and counted. All endpoints accept GET and HEAD. HEAD sends only headers. Other
methods receive HTTP 405 with `Allow: GET, HEAD`, and unknown paths
receive HTTP 404 for GET or HEAD.

## Files

| File | Use |
|---|---|
| `prometheus/prometheus.yml` | Minimal Prometheus config: `oxidation-agent` scrape job + rule file. Merge into an existing config or run as-is. |
| `prometheus/oxidation-agent.rules.yml` | Recording rule + alerts (agent down/absent, SELinux not enforcing, low available memory, high swap usage, high raw and per-CPU load, root-disk fill prediction, staged-reboot unhealthy/pending). |
| `grafana/oxidation-agent.json` | Importable Grafana dashboard (uid `oxidation-agent`), datasource + instance variables. |

## Metrics (source: `crates/oxidation-agent/src/main.rs`)

```text
oxidation_uptime_seconds 123456.7
oxidation_load1 0.42
oxidation_memory_total_bytes 17179869184
oxidation_memory_available_bytes 8589934592
oxidation_memory_used_percent 50
oxidation_disk_root_used_percent 35
oxidation_failed_units 0
oxidation_selinux_enforcing 1
oxidation_staged_reboot_decision{state="disabled"} 1
oxidation_agent_build_info{version="0.1.0"} 1
```

| Metric | Meaning |
|---|---|
| `oxidation_uptime_seconds` | Seconds since boot (`/proc/uptime`). A drop marks a reboot. |
| `oxidation_load1` | 1-minute load average (`/proc/loadavg`). Raw, host-wide; read against `oxidation_cpu_count`. |
| `oxidation_cpu_count` | Usable CPUs from `std::thread::available_parallelism`. Reports `NaN` if unavailable, never a fake `0`. Cgroup caveat below. |
| `oxidation_memory_total_bytes` | `MemTotal` from `/proc/meminfo`, in bytes. |
| `oxidation_memory_available_bytes` | `MemAvailable` from `/proc/meminfo`, in bytes: usable without swapping, not free memory. |
| `oxidation_memory_used_percent` | Percentage of total memory in use, derived from `MemTotal` and `MemAvailable`. Reports `NaN` if either reading is unavailable. |
| `oxidation_disk_root_used_percent` | Root filesystem capacity used from `df -P /`. Reports `NaN` if the probe fails or times out. |
| `oxidation_failed_units` | Count of failed systemd units. Reports `NaN` if systemd cannot be queried. |
| `oxidation_selinux_enforcing` | `1` when `/sys/fs/selinux/enforce` reads `1`, else `0`. |
| `oxidation_staged_reboot_decision{state}` | Always `1`; the `state` label is one of `reboot`, `defer`, `disabled`, `no-staged`, `unhealthy`. The agent reports the decision only; it never reboots. |
| `oxidation_agent_build_info{version}` | Value `1` with the agent's Cargo package version as a label. |
| `oxidation_agent_process_start_time_seconds` | Unix start time of the agent process (restart detector). Present in `--once` output too. |
| `oxidation_agent_scrape_duration_seconds` | Seconds spent collecting host metrics for this scrape. |
| `oxidation_agent_http_requests_total{route}` | Counter. `route` is one of `healthz`, `readyz`, `metrics`, `version`, `not_found`, `method_not_allowed`, `bad_request`. |
| `oxidation_agent_probe_failures_total{probe}` | Counter. `probe` is one of `systemctl`, `df`, `bootc`, `update_config`. `bootc` fails by design on non-bootc hosts. |
| `oxidation_agent_connections_active` / `_max` | Gauges: connections being served and the cap (64). |
| `oxidation_agent_connections_rejected_total` | Counter of connections closed because the cap was reached. |
| `oxidation_agent_accept_errors_total` | Counter of `accept()` errors. |
| `oxidation_agent_connection_errors_total` | Counter of connections ending in an I/O error or timeout. |
| `up{job="oxidation-agent"}` | Prometheus synthetic scrape-health series. |

Uptime, load1, CPU count, memory total/available report `NaN` when their `/proc` source
is unreadable, never a fake `0`. Optional metrics (`load5`, swap, process
counts, `/var` and `/boot` disk) are omitted when unavailable. Label sets are
fixed in code, so cardinality is bounded (7 routes, 4 probes).
`OX_AGENT_REBOOT_CHECK_SECS` is the staged-reboot report interval: unset is 60,
`0` disables it, and `1` to `86400` (one day) is the interval. Anything else
(not an integer, negative, over 86400, non-UTF-8) exits with status 2. A
non-UTF-8 `OX_AGENT_ADDR` fails to bind (exit 1) instead of falling back. A non-loopback `OX_AGENT_ADDR` logs a startup warning because
the endpoints are unauthenticated.

## Prometheus

```sh
promtool check config observability/prometheus/prometheus.yml
promtool check rules observability/prometheus/oxidation-agent.rules.yml
prometheus --config.file=observability/prometheus/prometheus.yml
```

The agent binds `127.0.0.1:9109` by default and serves plain HTTP with
no authentication. Scrape from the same host, or reach it through an
SSH tunnel or authenticated reverse proxy on that host. Do not expose
`:9109` to an untrusted network as-is. For several hosts, add a target
per host and set the `host` label per target.

Changing `OX_AGENT_ADDR` alone does not allow a direct scrape over a
private network: the shipped unit also sets `IPAddressDeny=any` and
`IPAddressAllow=localhost`. Widen both in one drop-in, allowing only the
Prometheus host (example addresses):

```ini
# /etc/systemd/system/oxidation-agent.service.d/remote-scrape.conf
[Service]
Environment=OX_AGENT_ADDR=10.0.0.5:9109
IPAddressAllow=10.0.0.9
```

Then run `sudo systemctl daemon-reload` and
`sudo systemctl restart oxidation-agent`, and open the port in firewalld
for that source only.

The crate's tests (`cargo test -p oxidation-agent`) fail if any alert or
dashboard metric name is not emitted by `main.rs`, or if an emitted metric
is neither alerted nor charted (two documented exemptions). They read these
files from this monorepo directory via `include_str!`, so the crate's tests
only build inside the full checkout, not from a standalone `cargo package`.

`OxidationLoadHigh` and `OxidationLoad15High` warn when the 1-minute or
15-minute load average, respectively, stays above a fixed 4 for 15 minutes;
they are unchanged and not CPU-aware. `OxidationLoadPerCpuHigh` is the
CPU-aware companion: 15-minute load divided by `oxidation_cpu_count` above 1
for 15 minutes, built on the recording rules `oxidation:load1_per_cpu` and
`oxidation:load15_per_cpu` (NaN, so silent, when the CPU count is
unavailable). Cgroup caveat: `available_parallelism` honours CPU affinity and
cgroup CPU quotas, but `/proc/loadavg` is host-wide. In a CPU-limited
cgroup the count is the quota, so the ratio overstates saturation. On an
unconfined host (the default systemd unit) both are host values.
`OxidationDiskRootFillingUp` extrapolates 6h of root usage 24h ahead and
fires if it crosses 100% while usage is already above 60%, for 1h. Linear
prediction on a sawtooth (log rotation, package caches) is noisy, so it is
deliberately warning-only, slow to fire, and gated on current usage; the
fixed 85% and 95% alerts remain the hard backstops. Drop or retune it if a
host has regular large temporary writes.
`OxidationSwapUsageHigh` warns when more than 80% of configured swap
stays in use for 10 minutes. Hosts with zero total swap are excluded.
Memory alerts use available/total ratios (10% warning, 5% critical).

## Grafana

Import `grafana/oxidation-agent.json` (Dashboards -> New -> Import), or
provision it:

```yaml
# /etc/grafana/provisioning/dashboards/oxidation.yaml
apiVersion: 1
providers:
  - name: oxidation
    type: file
    options:
      path: /var/lib/grafana/dashboards/oxidation
```

Copy the JSON into that path and point the dashboard's Prometheus
datasource variable at the Prometheus scraping the agent. The instance
variable lists every `oxidation-agent` target.

Colours follow the brand kit (`brand/BRAND.md`): flat rust `#C75124`
and turquoise `#2E8B7A` only, no gradient fills (`fillOpacity: 0`,
`gradientMode: "none"` on every time-series panel). Status is never
colour alone: stat panels pair colour with a text label (Up/Down,
Enforcing/Not enforcing).

## Verify

```sh
curl -s 127.0.0.1:9109/metrics
python3 -m json.tool observability/grafana/oxidation-agent.json > /dev/null
promtool check config observability/prometheus/prometheus.yml
promtool check rules observability/prometheus/oxidation-agent.rules.yml
```

## Alert runbook

Each alert's `runbook` annotation links to its heading here.

### OxidationAgentDown

Prometheus cannot scrape the agent. `systemctl status oxidation-agent`, `journalctl -u oxidation-agent`, confirm `OX_AGENT_ADDR` matches the scrape target.

### OxidationAgentAbsent

No `up` series exists for the job. Check the scrape config target list and that this rule file is loaded by the right Prometheus.

### OxidationSELinuxNotEnforcing

`getenforce`; review `ausearch -m avc -ts recent` before returning to enforcing with `setenforce 1`.

### OxidationMemoryAvailableLow

Find top consumers (`ps aux --sort=-rss`); check for leaks or an undersized host.

### OxidationMemoryAvailableCritical

OOM risk. Free memory or restart the leaking service now; check `journalctl -k | grep -i oom`.

### OxidationSwapUsageHigh

Sustained swapping. Identify swapped processes (`smem` or `/proc/*/status` VmSwap) and the memory alerts above.

### OxidationLoadHigh

Fixed threshold of 4. Compare with core count (`nproc`) or use `oxidation_cpu_count`; inspect `top`/`pidstat` for CPU or IO wait.

### OxidationLoad15High

Sustained load. Same checks as `OxidationLoadHigh`; also review cron/timers.

### OxidationLoadPerCpuHigh

15-minute load above 1 per usable CPU. Check `oxidation_cpu_count` against `nproc`; if the agent runs in a CPU-limited cgroup the count is the quota and the ratio overstates saturation. Then `top`/`pidstat` for CPU or IO wait.

### OxidationStagedRebootUnhealthy

Run `/usr/libexec/oxidation-agent --reboot-check` and `systemctl --failed`; fix failed units. The agent never reboots.

### OxidationStagedRebootPending

Informational. A staged deployment is ready; reboot via `oxpkg reboot-window --apply` when appropriate.

### OxidationFailedUnits

`systemctl --failed`, then `journalctl -u <unit>`. `/readyz` is 503 until cleared.

### OxidationDiskRootHigh

`du -xh / --max-depth=2 | sort -h`; clear caches and old logs (for example `sudo journalctl --vacuum-size=200M`, with a limit that suits the host).

### OxidationDiskRootCritical

Same as `OxidationDiskRootHigh`, urgently; writes are about to fail.

### OxidationDiskRootFillingUp

Root usage is above 60% and trending to 100% within 24h. Same cleanup as `OxidationDiskRootHigh`; find what is growing (`du -xh / --max-depth=2 | sort -h`, journal size). If the trend is a recurring rotation sawtooth, ignore and consider retuning the rule.

### OxidationDiskVarHigh

`du -xh /var --max-depth=2 | sort -h`; check journal, container and package caches.

### OxidationDiskBootHigh

Remove old kernels/deployments (`bootc status`, `rpm-ostree cleanup` equivalents) so staged updates fit.

### OxidationAgentProbeFailing

The label names the probe. Fires when the probe failed at least once in every 10m window for 15m, so persistent failure and sparse flapping both qualify. systemctl: systemd unreachable or missing; df: filesystem hang; update_config: invalid update config file (agent fails closed to `defer`).

### OxidationAgentScrapeSlow

A probe subprocess is slow (hung mount for `df`, busy systemd). Time `systemctl --failed` and `df -P` by hand.

### OxidationAgentConnectionsSaturated

Peak (1m) active connections above 80% of the cap of 64. The scrape itself counts as one, so an idle agent shows 1. List `ss -tnp sport = :9109`; look for stuck or abusive local clients.

### OxidationAgentRejectingConnections

Cap reached. Find the client flooding the port; the endpoint is unauthenticated, so also confirm it is bound to loopback or a private network.

### OxidationAgentRestarting

More than 3 start-time changes in 1h (a first deployment has none). `journalctl -u oxidation-agent` for the exit reason (bind failure exits 1, bad config exits 2, crash otherwise).
