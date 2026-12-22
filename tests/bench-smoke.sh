#!/bin/bash
# Smoke test for scripts/bench.sh: syntax + a 3-run host-only pass.
# Container sections are covered by running bench.sh itself (needs the image).
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n scripts/bench.sh
out="$(SKIP_CONTAINER=1 RUNS=3 AGENT_PORT="${AGENT_PORT:-19119}" ./scripts/bench.sh)"
echo "$out"
for needle in "Oxidation bench" "image size" "agent health latency" "boot time: NOT measured"; do
  grep -q "$needle" <<<"$out" || { echo "FAIL: missing '$needle'"; exit 1; }
done
echo "bench-smoke: PASS"
