#!/bin/sh
# Oxidation Pure compose networking proof: port publishing (TCP+UDP),
# service-name DNS, peer traffic, no-egress guard, named-volume
# persistence across down/up and removal with down --volumes.
#
# Rootless, no sudo: the project bridge lives in a holder
# user+network namespace; published ports are proxied by the
# daemon. Runtime is youki in Pure; on a dev host any OCI runtime
# with the same CLI surface works for this proof (crun is the
# measured substitute -- label it as such in reports, youki
# in-guest remains its own gate).
#
# Env: OXCTL, PULL, RUNTIME (paths), WORK (scratch dir).
# Defaults assume a cargo debug build in the repo root.
set -eu
cd "$(dirname "$0")/.."
OXCTL=${OXCTL:-target/debug/oxctl}
PULL=${PULL:-target/debug/oxidation-contain-pull}
RUNTIME=${RUNTIME:-youki}
WORK=${WORK:-$(mktemp -d)}
mkdir -p "$WORK"
echo "proof workdir: $WORK runtime: $RUNTIME"
pass=0
ok() { pass=$((pass + 1)); echo "PASS $pass: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

cleanup() {
  "$OXCTL" compose -f "$WORK/compose.yaml" --project oxnetproof \
    --state-dir "$WORK/state" --store "$WORK/store" --youki "$RUNTIME" \
    --cgroups-path none down --volumes >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

if [ ! -d "$WORK/store/refs" ]; then
  "$PULL" busybox:latest --allow-unsigned --store "$WORK/store"
fi
ok "busybox in store (unsigned, explicit flag)"

cat > "$WORK/compose.yaml" <<'YAML'
name: oxnetproof
services:
  cache:
    image: busybox:latest
    command: ["sh", "-c", "while true; do printf 'cache-ok\n' | nc -l -p 6379; done"]
    ports:
      - "127.0.0.1:16379:6379"
  web:
    image: busybox:latest
    command: ["sh", "-c", "sleep 1; nslookup cache > /data/dns.txt 2>&1; ping -c1 -W2 cache > /data/ping.txt 2>&1 && echo PING_OK >> /data/ping.txt; nc -w 3 cache 6379 < /dev/null > /data/peer.txt; if wget -q -T 3 -O /dev/null http://1.1.1.1/; then echo EGRESS_OPEN > /data/egress.txt; else echo EGRESS_BLOCKED > /data/egress.txt; fi; if ping -c1 -W2 host.containers.internal > /dev/null 2>&1; then echo GATEWAY_OK > /data/gateway.txt; else echo GATEWAY_FAIL > /data/gateway.txt; fi; n=$(cat /data/count.txt 2>/dev/null || echo 0); n=$((n + 1)); echo $n > /data/count.txt; nc -u -lk -p 9999 -e cat & exec httpd -f -p 8080 -h /data"]
    ports:
      - "127.0.0.1:18080:8080"
      - "127.0.0.1:19999:9999/udp"
    volumes:
      - data:/data
    depends_on:
      - cache
volumes:
  data:
YAML

compose() {
  "$OXCTL" compose -f "$WORK/compose.yaml" --project oxnetproof \
    --state-dir "$WORK/state" --store "$WORK/store" --youki "$RUNTIME" \
    --cgroups-path none "$@"
}

compose config > "$WORK/config.txt"
grep -q "published" "$WORK/config.txt" || fail "config does not show publish"
grep -q "named volume: data" "$WORK/config.txt" || fail "config does not show named volume"
grep -q "DNS: web" "$WORK/config.txt" || fail "config does not show DNS"
ok "config shows publish/DNS/named volume wiring"

compose up
compose ps
# Wait for web httpd via the published port.
i=0
until curl -fsS --max-time 2 http://127.0.0.1:18080/count.txt > "$WORK/count1.txt" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -lt 30 ] || fail "published TCP port never answered"
  sleep 0.5
done
ok "published TCP 127.0.0.1:18080 -> web:8080 answers (count=$(cat "$WORK/count1.txt"))"

curl -fsS --max-time 3 http://127.0.0.1:18080/peer.txt | grep -q cache-ok \
  || fail "web could not reach cache by service name"
ok "peer traffic web -> cache:6379 by service name"

curl -fsS --max-time 3 http://127.0.0.1:18080/dns.txt > "$WORK/dns.txt"
grep -q "10.99.77" "$WORK/dns.txt" || fail "nslookup cache did not resolve via gateway DNS: $(cat "$WORK/dns.txt")"
ok "service-name DNS via gateway resolver ($(grep -o '10.99.77.[0-9]*' "$WORK/dns.txt" | tail -1))"

curl -fsS --max-time 3 http://127.0.0.1:18080/ping.txt | grep -q PING_OK \
  || fail "ping cache by name failed"
ok "ping by service name"

curl -fsS --max-time 3 http://127.0.0.1:18080/egress.txt | grep -q EGRESS_BLOCKED \
  || fail "egress to 1.1.1.1 was not blocked"
ok "no egress off-bridge (wget 1.1.1.1 blocked)"

curl -fsS --max-time 3 http://127.0.0.1:18080/gateway.txt | grep -q GATEWAY_OK \
  || fail "gateway/host.containers.internal unreachable"
ok "gateway reachable as host.containers.internal"

# Published cache port direct from host.
printf '' | nc -w 3 127.0.0.1 16379 | grep -q cache-ok \
  || fail "published cache port did not answer"
ok "published TCP 127.0.0.1:16379 -> cache:6379 answers"

# UDP publish echo.
udp_reply=$( (printf 'udp-ping\n'; sleep 1) | nc -u -w 3 127.0.0.1 19999 || true)
[ "$udp_reply" = "udp-ping" ] || fail "UDP publish echo failed: '$udp_reply'"
ok "published UDP 127.0.0.1:19999 -> web:9999 echoes"

# Loopback publish must not be exposed on other addresses.
if command -v ss >/dev/null; then
  ss -tln | grep -q "127.0.0.1:18080" || fail "18080 not bound on loopback"
  if ss -tln | grep -qE "0.0.0.0:18080|\*:18080"; then
    fail "loopback publish exposed on wildcard"
  fi
  ok "loopback publish bound to 127.0.0.1 only"
fi

# Named volume persistence across down/up.
compose down
[ -f "$WORK/state/volumes/data/count.txt" ] || fail "named volume data gone after down"
ok "named volume persists across down"
compose up
i=0
until curl -fsS --max-time 2 http://127.0.0.1:18080/count.txt > "$WORK/count2.txt" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -lt 30 ] || fail "web did not come back after re-up"
  sleep 0.5
done
[ "$(cat "$WORK/count2.txt")" = "2" ] || fail "count did not persist+increment: $(cat "$WORK/count2.txt")"
ok "named volume content survives down/up (count=2)"

compose down --volumes
[ ! -e "$WORK/state/volumes/data" ] || fail "down --volumes left named volume"
ok "down --volumes removes named volume"

# Published port must be closed after down.
if curl -fsS --max-time 2 http://127.0.0.1:18080/count.txt >/dev/null 2>&1; then
  fail "published port still open after down"
fi
ok "published port closed after down"

trap - EXIT INT TERM
echo "PASS: compose port/DNS/named-volume proof ($pass checks, runtime=$RUNTIME)"
