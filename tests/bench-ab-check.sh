#!/bin/bash
# Checks for benchmarks/vm-compare: harness syntax, A/B verdict math
# (parity under 10%), probe sections, summarize on synthetic JSON.
# No VM is booted; that part needs KVM and real images.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m py_compile benchmarks/vm-compare/run.py benchmarks/vm-compare/ab.py \
  benchmarks/vm-compare/summarize.py
bash -n benchmarks/vm-compare/probe.sh
for needle in "systemd-analyze blame" "critical-chain" "top processes by RSS" \
              "du: top level" "largest packages" "crashkernel"; do
  grep -q "$needle" benchmarks/vm-compare/probe.sh || { echo "FAIL: probe missing: $needle"; exit 1; }
done
# blame must not be truncated anywhere in the harness
if grep -rn "blame.*| head" benchmarks/vm-compare/run.py benchmarks/vm-compare/probe.sh; then
  echo "FAIL: blame is truncated"; exit 1
fi
python3 - <<'PY'
import sys
sys.path.insert(0, "benchmarks/vm-compare")
import ab
v = ab.verdict([33.7, 33.5, 33.9], [12.0, 12.4, 11.8])
assert v["call"] == "candidate lower" and v["delta_pct"] < -10, v
v = ab.verdict([15.0, 15.1, 14.9], [14.5, 14.6, 14.4])
assert v["call"].startswith("parity"), v
v = ab.verdict([13.6], [15.0])
assert v["call"] == "candidate higher", v
print("ab verdict: PASS")
PY
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' '{"date":"test","cpu":"test","nproc":1,"kernel":"test","qemu":"test"}' > "$tmp/host.json"
cat > "$tmp/oxidation.json" <<'JSON'
{"label": "Oxidation test", "image_bytes": 1073741824,
 "first_boot": {"ssh_true_s": 20, "cloud_init_done_s_from_qemu_start": 23},
 "boot_median": {"sshd_banner_s": 14, "ssh_true_s": 15, "boot_finished_s": 33.7},
 "probe_fresh": {"kernel": "6.12", "packages": 569, "rootfs_used": "2.9G"},
 "probe_idle_5min": {"systemd_analyze": "Startup finished in 33.7s",
   "mem_used_mib": 442, "mem_available_mib": 3206, "crashkernel": "crashkernel=256M",
   "rss_sum_mib": 400, "processes": 100, "services_running": 30, "units_failed": 0},
 "ssh_true_latency_s": {"median": 0.136}, "boots": [{"ssh_true_s": 15.0}]}
JSON
python3 benchmarks/vm-compare/summarize.py "$tmp" > /dev/null
grep -q "Boot → finished" "$tmp/SUMMARY.md"
grep -q "crashkernel=256M" "$tmp/SUMMARY.md"
echo "bench-ab-check: PASS"
