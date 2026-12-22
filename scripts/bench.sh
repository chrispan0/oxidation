#!/bin/bash
# Oxidation benchmarks: cheap, rootless, no boot claim.
# Usage: scripts/bench.sh [--output FILE]
# Env: IMAGE=localhost/oxidation:dev RUNS=20 CONTAINER_RUNS=5 TOOL_RUNS=10
#      SKIP_CONTAINER=1  (host binaries only)
# Boot time is deliberately NOT measured here: that needs a booted qcow2/VM
# (rootful podman, currently blocked). See the systemd-analyze plan printed
# at the end and docs/benchmarks.md.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

IMAGE="${IMAGE:-localhost/oxidation:dev}"
RUNS="${RUNS:-20}"
CONTAINER_RUNS="${CONTAINER_RUNS:-5}"
TOOL_RUNS="${TOOL_RUNS:-10}"
OUTPUT=""
[ "${1:-}" = "--output" ] && OUTPUT="${2:?--output needs a file}"
[ -n "$OUTPUT" ] && exec > >(tee "$OUTPUT") 2>&1

now_ms() { date +%s%3N; }

# bench LABEL RUNS CMD...  -> median/mean/min/max in ms, 1 warmup run first.
bench() {
  local label="$1" runs="$2"; shift 2
  "$@" >/dev/null 2>&1 || true
  local times="" _ start end
  for _ in $(seq 1 "$runs"); do
    start=$(now_ms); "$@" >/dev/null 2>&1; end=$(now_ms)
    times="$times $((end - start))"
  done
  # shellcheck disable=SC2086
  printf '%s' "$times" | awk -v label="$label" -v n="$runs" '
    { for (i=1;i<=NF;i++) { a[i]=$i; s+=$i }
      # insertion sort, n is small
      for (i=2;i<=NF;i++) { v=a[i]; j=i-1; while (j>=1 && a[j]>v) { a[j+1]=a[j]; j-- } a[j+1]=v }
      med = (NF%2) ? a[(NF+1)/2] : (a[NF/2]+a[NF/2+1])/2
      printf "%-46s n=%-3d median=%7.1fms mean=%7.1fms min=%dms max=%dms\n", label, n, med, s/NF, a[1], a[NF] }'
}

echo "== Oxidation bench $(date -Is) =="
echo "host: $(uname -srm) | cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //') x$(nproc) | mem: $(free -h | awk '/^Mem:/{print $2}')"
echo "load: $(cut -d' ' -f1-3 /proc/loadavg)  (noisy laptop numbers; medians, page cache warm)"
command -v hyperfine >/dev/null && echo "hyperfine: $(hyperfine --version)" || echo "hyperfine: not installed, using date-based loop (1ms resolution)"

echo; echo "-- image size --"
if [ "${SKIP_CONTAINER:-0}" != 1 ] && command -v podman >/dev/null && podman image exists "$IMAGE"; then
  podman images --format '{{.Repository}}:{{.Tag}}  {{.Size}}  id={{.ID}} created={{.CreatedSince}}' "$IMAGE"
  echo "inspect size bytes: $(podman image inspect --format '{{.Size}}' "$IMAGE")"
else
  echo "SKIP: $IMAGE not present locally (build: scripts/build-image.sh)"
fi

echo; echo "-- Oxidation binaries (host target/release) --"
for b in oxctl oxpkg oxidation-agent oxidation-init oxidation-installer; do
  [ -f "target/release/$b" ] && stat -c '%n %s' "target/release/$b" | numfmt --field=2 --to=iec
done
if [ -x target/release/oxctl ]; then
  if command -v hyperfine >/dev/null; then
    hyperfine --warmup 3 --runs "$RUNS" './target/release/oxctl status' './target/release/oxctl doctor' 2>&1 | grep -E 'Benchmark|Time \(mean|Range' || true
  else
    bench "oxctl status (host)" "$RUNS" ./target/release/oxctl status
    bench "oxctl doctor (host)" "$RUNS" ./target/release/oxctl doctor
    bench "oxctl --help (host, startup floor)" "$RUNS" ./target/release/oxctl --help
  fi
else
  echo "SKIP: no target/release/oxctl (cargo build --release)"
fi

echo; echo "-- agent health latency --"
if [ -x target/release/oxidation-agent ]; then
  bench "oxidation-agent --once (host)" "$RUNS" ./target/release/oxidation-agent --once
  AGENT_PORT="${AGENT_PORT:-19109}"
  OX_AGENT_ADDR="127.0.0.1:$AGENT_PORT" ./target/release/oxidation-agent >/dev/null 2>&1 &
  agent_pid=$!
  trap 'kill "$agent_pid" 2>/dev/null' EXIT
  for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$AGENT_PORT/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
  echo "healthz body: $(curl -s "http://127.0.0.1:$AGENT_PORT/healthz")"
  bench "GET /healthz (host agent, curl incl.)" "$RUNS" curl -sf "http://127.0.0.1:$AGENT_PORT/healthz"
  bench "GET /metrics (host agent, curl incl.)" "$RUNS" curl -sf "http://127.0.0.1:$AGENT_PORT/metrics"
  kill "$agent_pid" 2>/dev/null; trap - EXIT
else
  echo "SKIP: no target/release/oxidation-agent"
fi

if [ "${SKIP_CONTAINER:-0}" != 1 ] && command -v podman >/dev/null && podman image exists "$IMAGE"; then
  echo; echo "-- container start (rootless podman, includes runtime overhead) --"
  bench "podman run --rm IMAGE /bin/true" "$CONTAINER_RUNS" podman run --rm "$IMAGE" /bin/true
  bench "podman run --rm IMAGE oxctl status" "$CONTAINER_RUNS" podman run --rm "$IMAGE" /usr/bin/oxctl status

  echo; echo "-- Rust tools vs GNU (inside image, one container, page-cached) --"
  echo "corpus: /usr/share/doc in-image; counts printed to check comparability"
  podman run -i --rm -e TOOL_RUNS="$TOOL_RUNS" "$IMAGE" sh -s <<'EOS'
now_ms() { date +%s%3N; }
bench() {
  label="$1"; runs="$2"; shift 2
  "$@" >/dev/null 2>&1 || true
  times=""; i=1
  while [ "$i" -le "$runs" ]; do
    s=$(now_ms); "$@" >/dev/null 2>&1; e=$(now_ms)
    times="$times $((e - s))"; i=$((i + 1))
  done
  printf '%s' "$times" | awk -v label="$label" -v n="$runs" '
    { for (i=1;i<=NF;i++) { a[i]=$i; s+=$i }
      for (i=2;i<=NF;i++) { v=a[i]; j=i-1; while (j>=1 && a[j]>v) { a[j+1]=a[j]; j-- } a[j+1]=v }
      med = (NF%2) ? a[(NF+1)/2] : (a[NF/2]+a[NF/2+1])/2
      printf "%-46s n=%-3d median=%7.1fms mean=%7.1fms min=%dms max=%dms\n", label, n, med, s/NF, a[1], a[NF] }'
}
echo "grep -R -l the /usr/share/doc | wc -l = $(grep -R -l the /usr/share/doc 2>/dev/null | wc -l)"
echo "rg --no-ignore --hidden -l the ... | wc -l = $(rg --no-ignore --hidden -l the /usr/share/doc 2>/dev/null | wc -l)"
echo "find /usr/share -name '*.md' | wc -l = $(find /usr/share -name '*.md' 2>/dev/null | wc -l)"
echo "fd --hidden --no-ignore -e md . /usr/share | wc -l = $(fd --hidden --no-ignore -e md . /usr/share 2>/dev/null | wc -l)"
R="${TOOL_RUNS:-10}"
bench "GNU grep -R -l the /usr/share/doc" "$R" grep -R -l the /usr/share/doc
bench "ripgrep rg -l the /usr/share/doc" "$R" rg --no-ignore --hidden -l the /usr/share/doc
bench "GNU find /usr/share -name *.md" "$R" find /usr/share -name '*.md'
bench "fd -e md . /usr/share" "$R" fd --hidden --no-ignore -e md . /usr/share
bench "GNU ls -R /usr/share/doc" "$R" ls -R /usr/share/doc
bench "uutils ls -R /usr/share/doc" "$R" uutils-coreutils ls -R /usr/share/doc
bench "lsd -R /usr/share/doc" "$R" lsd -R /usr/share/doc
bench "GNU cat /usr/bin/podman >/dev/null" "$R" sh -c 'cat /usr/bin/podman >/dev/null'
bench "uutils cat /usr/bin/podman >/dev/null" "$R" sh -c 'uutils-coreutils cat /usr/bin/podman >/dev/null'
bench "GNU wc -c /usr/bin/podman" "$R" wc -c /usr/bin/podman
bench "uutils wc -c /usr/bin/podman" "$R" uutils-coreutils wc -c /usr/bin/podman
EOS
else
  echo; echo "-- container sections skipped --"
fi

cat <<'PLAN'

-- boot time: NOT measured (no booted image yet) --
Plan once a qcow2/VM boots (needs rootful podman for bootc-image-builder):
  1. Boot the qcow2 in qemu/KVM, same vCPU/RAM as an AlmaLinux 10 bootc
     baseline VM built the same way; 5 cold boots each, report median.
  2. In-guest: systemd-analyze time        (kernel + initrd + userspace)
               systemd-analyze blame       (slowest units)
               systemd-analyze critical-chain
               systemd-analyze plot > boot.svg
  3. Time to first SSH + GET :9109/healthz from host as the user-visible
     "ready" number; that, not firmware time, is the claimable figure.
  4. Static check available today (not a boot measurement):
     podman run --rm IMAGE systemd-analyze verify \
       /usr/lib/systemd/system/oxidation-agent.service
Until then: no boot-speed claim. Kernel is AlmaLinux's; expect parity.
PLAN
