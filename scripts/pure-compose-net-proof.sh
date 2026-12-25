#!/bin/sh
# Oxidation Pure compose networking proof: port publishing (TCP+UDP,
# IPv4 + [::1] IPv6), service-name DNS A+AAAA, peer ping/ping6,
# no-egress, nft guard applied in
# the holder netns, named-volume persistence across down/up and
# removal with down --volumes.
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
    command: ["sh", "-c", "sleep 1; nslookup cache > /data/dns.txt 2>&1; ping -c1 -W2 cache > /data/ping.txt 2>&1 && echo PING_OK >> /data/ping.txt; nc -w 3 cache 6379 < /dev/null > /data/peer.txt; if wget -q -T 3 -O /dev/null http://1.1.1.1/; then echo EGRESS_OPEN > /data/egress.txt; else echo EGRESS_BLOCKED > /data/egress.txt; fi; if ping -c1 -W2 host.containers.internal > /dev/null 2>&1; then echo GATEWAY_OK > /data/gateway.txt; else echo GATEWAY_FAIL > /data/gateway.txt; fi; if nc -w 2 host.containers.internal 22 < /dev/null > /dev/null 2>&1; then echo OPEN > /data/gwport.txt; else echo BLOCKED > /data/gwport.txt; fi; nslookup cache fd10:9977::1 > /data/dns6.txt 2>&1; ping6 -c1 -W2 cache > /data/ping6.txt 2>&1 && echo PING6_OK >> /data/ping6.txt; if ping6 -c1 -W2 fd10:9977::1 > /dev/null 2>&1; then echo GATEWAY6_OK > /data/gateway6.txt; else echo GATEWAY6_FAIL > /data/gateway6.txt; fi; if nc -w 2 fd10:9977::1 22 < /dev/null > /dev/null 2>&1; then echo OPEN > /data/gwport6.txt; else echo BLOCKED > /data/gwport6.txt; fi; n=$(cat /data/count.txt 2>/dev/null || echo 0); n=$((n + 1)); echo $n > /data/count.txt; nc -u -lk -p 9999 -e cat & exec httpd -f -p 8080 -h /data"]
    ports:
      - "127.0.0.1:18080:8080"
      - "[::1]:18081:8080"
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
grep -q "ip6: fd10:9977::" "$WORK/config.txt" || fail "config does not show IPv6 ULA"
grep -q "port: \[::1\]:18081" "$WORK/config.txt" || fail "config does not show IPv6 publish"
grep -q "guard: nft table inet oxidation_compose_guard" "$WORK/config.txt" || fail "config does not show nft guard plan"
ok "config shows publish/DNS/named volume/guard wiring"

compose up
compose ps
# Wait for web httpd via the published port.
i=0
until curl -fsS --max-time 2 http://127.0.0.1:18080/count.txt > "$WORK/count1.txt" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -lt 30 ] || fail "published TCP port never answered"
  sleep 0.5
done
ok "published TCP 127.0.0.1:18080 -> web:8080 answers (count=$(cat "$WORK/count1.txt"))"

# IPv6 publish: [::1]:18081 answers, and V6ONLY means the same
# port on 127.0.0.1 must NOT answer (no silent dual-stack widen).
curl -fsS -g --max-time 3 "http://[::1]:18081/count.txt" > "$WORK/count6.txt" \
  || fail "published IPv6 [::1]:18081 did not answer"
ok "published TCP [::1]:18081 -> web:8080 answers (count=$(cat "$WORK/count6.txt"))"
if curl -fsS --max-time 2 http://127.0.0.1:18081/count.txt >/dev/null 2>&1; then
  fail "IPv6 publish widened to IPv4 (V6ONLY missing)"
fi
ok "IPv6 publish is V6ONLY (127.0.0.1:18081 refused)"

curl -fsS --max-time 3 http://127.0.0.1:18080/peer.txt | grep -q cache-ok \
  || fail "web could not reach cache by service name"
ok "peer traffic web -> cache:6379 by service name"

curl -fsS --max-time 3 http://127.0.0.1:18080/dns.txt > "$WORK/dns.txt"
grep -q "10.99.77" "$WORK/dns.txt" || fail "nslookup cache did not resolve via gateway DNS: $(cat "$WORK/dns.txt")"
grep -q "fd10:9977" "$WORK/dns.txt" || fail "nslookup cache has no AAAA answer: $(cat "$WORK/dns.txt")"
ok "service-name DNS A+AAAA via gateway resolver ($(grep -o '10.99.77.[0-9]*' "$WORK/dns.txt" | tail -1), $(grep -o 'fd10:9977::[0-9]*' "$WORK/dns.txt" | tail -1))"

curl -fsS --max-time 3 http://127.0.0.1:18080/ping.txt | grep -q PING_OK \
  || fail "ping cache by name failed"
ok "ping by service name"
curl -fsS --max-time 3 http://127.0.0.1:18080/ping6.txt | grep -q PING6_OK \
  || fail "ping6 cache by name failed"
ok "ping6 by service name (AAAA + ULA peer traffic)"
curl -fsS --max-time 3 http://127.0.0.1:18080/dns6.txt | grep -q "fd10:9977" \
  || fail "DNS over IPv6 transport to gateway failed"
ok "DNS query over IPv6 transport to fd10:9977::1 answers"
curl -fsS --max-time 3 http://127.0.0.1:18080/gateway6.txt | grep -q GATEWAY6_OK \
  || fail "IPv6 gateway unreachable"
ok "IPv6 gateway fd10:9977::1 reachable (ND + icmpv6 guard accept)"
curl -fsS --max-time 3 http://127.0.0.1:18080/gwport6.txt | grep -q BLOCKED \
  || fail "container reached holder IPv6 port 22"
ok "container -> holder IPv6 non-DNS port blocked"

curl -fsS --max-time 3 http://127.0.0.1:18080/egress.txt | grep -q EGRESS_BLOCKED \
  || fail "egress to 1.1.1.1 was not blocked"
ok "no egress off-bridge (wget 1.1.1.1 blocked)"

curl -fsS --max-time 3 http://127.0.0.1:18080/gateway.txt | grep -q GATEWAY_OK \
  || fail "gateway/host.containers.internal unreachable"
ok "gateway reachable as host.containers.internal"

# Unsolicited container -> holder traffic on a non-DNS port must
# be dropped by the guard input chain (counter checked below),
# not merely refused by a missing listener.
curl -fsS --max-time 3 http://127.0.0.1:18080/gwport.txt | grep -q BLOCKED \
  || fail "container reached holder port 22"
ok "container -> holder non-DNS port blocked"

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

# nft guard: holder must report it applied before ready, the
# audit ruleset must be in the state dir, and (where nsenter+nft
# exist on the dev host) the live table in the holder netns must
# show the forward/input chains with counters. Pure itself has
# no nft binary; there the ready marker + audit file are the
# evidence and this check says so loudly instead of passing
# silently.
grep -q "^guard nft oxidation_compose_guard$" "$WORK/state/network.ready" \
  || fail "holder did not report nft guard applied"
grep -q "table inet oxidation_compose_guard" "$WORK/state/network.guard.nft" \
  || fail "guard audit ruleset missing"
grep -q "ct state established,related counter accept" "$WORK/state/network.guard.nft" \
  || fail "guard audit ruleset lacks input established accept"
grep -q "ip6 daddr fd10:9977::1 udp dport 53" "$WORK/state/network.guard.nft" \
  || fail "guard audit ruleset lacks IPv6 DNS accept"
grep -q "icmpv6 type nd-neighbor-solicit" "$WORK/state/network.guard.nft" \
  || fail "guard audit ruleset lacks ND accept"
holder_pid=$(awk '$1 == "holder" { print $2 }' "$WORK/state/network.ready")
if command -v nsenter >/dev/null && command -v nft >/dev/null; then
  # --preserve-credentials: the holder denies setgroups in its
  # userns, so plain nsenter -U fails there (measured).
  nsenter -t "$holder_pid" -U --preserve-credentials -n nft list table inet oxidation_compose_guard \
    > "$WORK/guard-live.txt" 2> "$WORK/guard-live.err" \
    || fail "nft list in holder netns failed: $(cat "$WORK/guard-live.err")"
  grep -q "chain forward" "$WORK/guard-live.txt" || fail "live guard lacks forward chain"
  grep -q "chain input" "$WORK/guard-live.txt" || fail "live guard lacks input chain"
  grep -qE "iifname \"oxbr0\" counter packets [1-9]" "$WORK/guard-live.txt" \
    || fail "live guard input drop counter did not count the blocked holder-port probe"
  grep -qE "ct state established,related counter packets [1-9]" "$WORK/guard-live.txt" \
    || fail "live guard input established counter did not count proxy replies"
  ok "nft guard live in holder netns (forward+input chains, counters)"
else
  echo "NOTE: nsenter/nft absent; guard evidence is ready marker + audit ruleset only"
  ok "nft guard reported applied (ready marker + audit ruleset)"
fi

# Idempotent re-up while running: same daemon reused, guard
# marker still present, services already running.
compose up > "$WORK/reup.txt"
grep -q "already running" "$WORK/reup.txt" || fail "re-up did not reuse running services"
grep -q "^guard nft oxidation_compose_guard$" "$WORK/state/network.ready" \
  || fail "guard marker lost on re-up"
ok "idempotent re-up reuses guarded network daemon"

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
[ ! -e "$WORK/state/network.ready" ] || fail "down left network.ready"
[ ! -e "$WORK/state/network.guard.nft" ] || fail "down left guard audit ruleset"
ok "down removes guard state (table dies with holder netns)"
[ ! -e "$WORK/state/volumes/data" ] || fail "down --volumes left named volume"
ok "down --volumes removes named volume"

# Published port must be closed after down.
if curl -fsS --max-time 2 http://127.0.0.1:18080/count.txt >/dev/null 2>&1; then
  fail "published port still open after down"
fi
ok "published port closed after down"

trap - EXIT INT TERM
echo "PASS: compose port/DNS/named-volume proof ($pass checks, runtime=$RUNTIME)"
