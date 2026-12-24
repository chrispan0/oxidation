# Telemetry dashboard (private)

Aggregate-only dashboard for the opt-in telemetry store. Bind it to a
Tailscale address only, never a public interface. It reads
`records.log` (receipt day + allowlisted payload), never displays
install ids or IP addresses, and keeps no access log.

```sh
OX_DASH_BIND=100.70.0.1 OX_DASH_PORT=8798 \
OX_TELEMETRY_STORE=/home/ubuntu/oxidation-telemetry/data/records.log \
python3 dashboard.py
# GET /          HTML aggregates (version/codename/arch/channel/hardware,
#                boot + update success rates, failure-reason counts)
# GET /api/stats JSON aggregates; ?version=&arch=&channel= filters
# GET /healthz   {"ok":true}
```

`boot_success: "unknown"` and `update_success: "unknown"` are excluded
from success-rate denominators. Schema v1 records aggregate under the
default codename/channel. Public reporting, if any, is aggregates only
with small cells suppressed.

Records are deduplicated by install id + receipt day (last write
wins) before aggregation, matching the receiver, so duplicate sends
never overcount installs. `opt_in_installs_estimate` counts distinct
install ids in the window from in-memory hashes only; ids are never
stored in or shown by the dashboard. Legacy records that reported
the EL platform version (`os_version` `10`/`10.0`) display as
`1.0.0 (Azure)`.
