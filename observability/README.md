# Observability: Prometheus + Grafana for oxidation-agent

`oxidation-agent` serves HTTP on `127.0.0.1:9109` by default.
`OX_AGENT_ADDR` overrides the bind address.

| Endpoint | Response |
|---|---|
| `/healthz` | JSON liveness and host details. Returns HTTP 200 even when systemd is unreachable or units have failed. The legacy `failed_units` field falls back to zero when the probe fails. |
| `/readyz` | JSON readiness. Returns HTTP 200 with `{"ready":true}` when systemd responds and there are zero failed units. Returns HTTP 503 with `ready: false` and reason `systemctl_unavailable` or `failed_units` otherwise. The latter includes the failed-unit count. |
| `/metrics` | Prometheus text format 0.0.4 with HELP and TYPE metadata for each gauge. |

All endpoints accept GET and HEAD. HEAD sends only headers. Other
methods receive HTTP 405 with `Allow: GET, HEAD`, and unknown paths
receive HTTP 404 for GET or HEAD.

## Files

| File | Use |
|---|---|
| `prometheus/prometheus.yml` | Minimal Prometheus config: `oxidation-agent` scrape job + rule file. Merge into an existing config or run as-is. |
| `prometheus/oxidation-agent.rules.yml` | Recording rule + alerts (agent down/absent, SELinux not enforcing, low available memory, high swap usage, high load, staged-reboot unhealthy/pending). |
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
| `oxidation_load1` | 1-minute load average (`/proc/loadavg`). No CPU-count metric exists; read against the host core count. |
| `oxidation_memory_total_bytes` | `MemTotal` from `/proc/meminfo`, in bytes. |
| `oxidation_memory_available_bytes` | `MemAvailable` from `/proc/meminfo`, in bytes: usable without swapping, not free memory. |
| `oxidation_memory_used_percent` | Percentage of total memory in use, derived from `MemTotal` and `MemAvailable`. Reports `NaN` if either reading is unavailable. |
| `oxidation_disk_root_used_percent` | Root filesystem capacity used from `df -P /`. Reports `NaN` if the probe fails or times out. |
| `oxidation_failed_units` | Count of failed systemd units. Reports `NaN` if systemd cannot be queried. |
| `oxidation_selinux_enforcing` | `1` when `/sys/fs/selinux/enforce` reads `1`, else `0`. |
| `oxidation_staged_reboot_decision{state}` | Always `1`; the `state` label is one of `reboot`, `defer`, `disabled`, `no-staged`, `unhealthy`. The agent reports the decision only; it never reboots. |
| `oxidation_agent_build_info{version}` | Value `1` with the agent's Cargo package version as a label. |
| `up{job="oxidation-agent"}` | Prometheus synthetic scrape-health series. |

## Prometheus

```sh
promtool check config observability/prometheus/prometheus.yml
promtool check rules observability/prometheus/oxidation-agent.rules.yml
prometheus --config.file=observability/prometheus/prometheus.yml
```

The agent binds `127.0.0.1:9109` by default and serves plain HTTP with
no authentication. Scrape from the same host, or reach it over a
private network, SSH tunnel, or authenticated reverse proxy. Do not
expose `:9109` to an untrusted network as-is. For several hosts, add a
target per host and set the `host` label per target.

`OxidationLoadHigh` and `OxidationLoad15High` warn when the 1-minute or
15-minute load average, respectively, stays above 4 for 15 minutes. Tune
the raw load threshold to the host core count and workload.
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
