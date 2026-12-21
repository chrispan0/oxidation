# Observability: Prometheus + Grafana for oxidation-agent

`oxidation-agent` serves Prometheus text-format metrics at
`GET http://127.0.0.1:9109/metrics` (bind override: `OX_AGENT_ADDR`) and
JSON health at `/healthz`. This directory ships a scrape config, alert
rules, and a Grafana dashboard for exactly the metrics the agent emits
today. Nothing here invents a metric the agent does not produce.

## Files

| File | Use |
|---|---|
| `prometheus/prometheus.yml` | Minimal Prometheus config: `oxidation-agent` scrape job + rule file. Merge into an existing config or run as-is. |
| `prometheus/oxidation-agent.rules.yml` | Recording rule + alerts (agent down/absent, SELinux not enforcing, low available memory, high load, staged-reboot unhealthy/pending). |
| `grafana/oxidation-agent.json` | Importable Grafana dashboard (uid `oxidation-agent`), datasource + instance variables. |

## Metrics (source: `crates/oxidation-agent/src/main.rs`)

```text
oxidation_uptime_seconds 123456.7
oxidation_load1 0.42
oxidation_memory_total_bytes 17179869184
oxidation_memory_available_bytes 8589934592
oxidation_selinux_enforcing 1
oxidation_staged_reboot_decision{state="disabled"} 1
```

| Metric | Meaning |
|---|---|
| `oxidation_uptime_seconds` | Seconds since boot (`/proc/uptime`). A drop marks a reboot. |
| `oxidation_load1` | 1-minute load average (`/proc/loadavg`). No CPU-count metric exists; read against the host core count. |
| `oxidation_memory_total_bytes` | `MemTotal` from `/proc/meminfo`, in bytes. |
| `oxidation_memory_available_bytes` | `MemAvailable` from `/proc/meminfo`, in bytes: usable without swapping, not free memory. |
| `oxidation_selinux_enforcing` | `1` when `/sys/fs/selinux/enforce` reads `1`, else `0`. |
| `oxidation_staged_reboot_decision{state}` | Always `1`; the `state` label is one of `reboot`, `defer`, `disabled`, `no-staged`, `unhealthy`. The agent reports the decision only; it never reboots. |
| `up{job="oxidation-agent"}` | Prometheus synthetic scrape-health series. |

Not emitted yet, so not charted or alerted on: CPU count/utilisation,
disk, network, failed-unit count (that is in `/healthz` JSON only),
temperatures. Add panels only when the agent grows the metric.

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

Alert thresholds to tune per host: `OxidationLoadHigh` fires above a
1-minute load of 4 sustained 15m, which suits a small VPS; set it near
the core count on larger machines. Memory alerts use available/total
ratios (10% warning, 5% critical), so they need no per-host sizing.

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
