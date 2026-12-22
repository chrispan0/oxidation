#!/bin/bash
# Exercise token and cookie authentication through Caddy on local HTTPS.
set -euo pipefail
set +x

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { echo "SKIP: $*"; exit 77; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
web_bin="${OXIDATION_WEB_BIN:-$repo/target/debug/oxidation-web}"
web_port="${WEB_PORT:-19091}"
proxy_port="${PROXY_PORT:-18443}"
caddy_image="${CADDY_IMAGE:-docker.io/library/caddy:2-alpine}"
pull="${OXIDATION_PROXY_SMOKE_PULL:-0}"

[[ -f "$web_bin" && -x "$web_bin" ]] ||
  fail "oxidation-web binary missing or not executable at $web_bin (build it or set OXIDATION_WEB_BIN)"
for port in "$web_port" "$proxy_port"; do
  if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
    fail "WEB_PORT and PROXY_PORT must be decimal ports from 1 to 65535"
  fi
done
[[ "$web_port" != "$proxy_port" ]] || fail "WEB_PORT and PROXY_PORT must differ"

if ! command -v podman >/dev/null; then
  [[ "$pull" != 1 ]] && skip "podman is unavailable"
  fail "podman is required to pull and run Caddy"
fi
if ! podman image exists -- "$caddy_image" 2>/dev/null; then
  [[ "$pull" != 1 ]] && skip "Caddy image $caddy_image is unavailable to podman (set OXIDATION_PROXY_SMOKE_PULL=1 to allow a pull)"
  podman pull -- "$caddy_image" >/dev/null || fail "could not pull $caddy_image"
fi
command -v curl >/dev/null || fail "curl is required"

umask 077
tmp="$(mktemp -d)"
container="oxidation-web-proxy-${tmp##*.}"
web_pid=
cleanup() {
  podman rm -f "$container" >/dev/null 2>&1 || true
  if [[ -n "$web_pid" ]]; then
    kill "$web_pid" 2>/dev/null || true
    wait "$web_pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$web_bin" --generate-token > "$tmp/token" 2> "$tmp/web.log" || fail "could not generate a token"
chmod 600 "$tmp/token"
printf 'Authorization: Bearer %s\n' "$(< "$tmp/token")" > "$tmp/bearer"
"$web_bin" --bind "127.0.0.1:$web_port" --token-file "$tmp/token" --cookie-secure \
  > "$tmp/web.log" 2>&1 &
web_pid=$!

cat > "$tmp/Caddyfile" <<CADDY
{
    admin off
    auto_https disable_redirects
}

https://127.0.0.1:$proxy_port {
    bind 127.0.0.1
    tls internal
    reverse_proxy 127.0.0.1:$web_port
}
CADDY
podman run --detach --pull=never --network=host --name "$container" \
  --volume "$tmp/Caddyfile:/etc/caddy/Caddyfile:ro,Z" -- "$caddy_image" >/dev/null ||
  fail "could not start the Caddy container"

base="https://127.0.0.1:$proxy_port"
request() {
  curl -q -k --noproxy '*' --silent --connect-timeout 1 --max-time 15 \
    --output /dev/null --write-out '%{http_code}' "$@"
}

ready=0
for ((attempt = 0; attempt < 30; attempt++)); do
  kill -0 "$web_pid" 2>/dev/null || fail "oxidation-web exited before it became ready"
  if status="$(request --max-time 2 "$base/healthz")" && [[ "$status" == 200 ]]; then
    ready=1
    break
  fi
  sleep 1
done
(( ready )) || fail "GET /healthz without auth did not return HTTP 200 before timeout"
echo "PASS: GET /healthz without auth returned HTTP 200"

expect_status() {
  local label="$1" expected="$2" status
  shift 2
  status="$(request "$@")" || fail "$label: curl request failed"
  [[ "$status" == "$expected" ]] || fail "$label: expected HTTP $expected, got $status"
  echo "PASS: $label returned HTTP $status"
}

expect_status "GET /api/status without auth" 401 "$base/api/status"
expect_status "GET /api/status with wrong bearer" 401 \
  --header 'Authorization: Bearer invalid-smoke-test-token' "$base/api/status"
expect_status "GET /api/status with correct bearer" 200 --header "@$tmp/bearer" "$base/api/status"

status="$(request --request POST --header "@$tmp/bearer" --dump-header "$tmp/login.headers" \
  --cookie-jar "$tmp/cookies" "$base/api/login")" || fail "POST /api/login: curl request failed"
[[ "$status" == 200 ]] || fail "POST /api/login: expected HTTP 200, got $status"
awk -F ';' '
  tolower($1) ~ /^set-cookie:[[:space:]]*oxidation_token=/ {
    secure = httponly = 0
    for (i = 2; i <= NF; i++) {
      field = tolower($i)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", field)
      if (field == "secure") secure = 1
      if (field == "httponly") httponly = 1
    }
    if (secure && httponly) found = 1
  }
  END { exit !found }
' "$tmp/login.headers" || fail "POST /api/login did not set an oxidation_token cookie with Secure and HttpOnly"
echo "PASS: POST /api/login set a Secure, HttpOnly cookie"

expect_status "GET / with login cookie" 200 --cookie "$tmp/cookies" "$base/"
