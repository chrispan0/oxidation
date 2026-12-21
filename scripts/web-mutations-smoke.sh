#!/bin/bash
# Live smoke for authenticated web mutations in dry-run-only mode.
# Touches no real service: previews only, execute attempts refused.
set -euo pipefail
set +x

fail() { echo "FAIL: $*" >&2; exit 1; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
web_bin="${OXIDATION_WEB_BIN:-$repo/target/debug/oxidation-web}"
web_port="${WEB_PORT:-19092}"
[[ -f "$web_bin" && -x "$web_bin" ]] ||
  fail "oxidation-web binary missing or not executable at $web_bin (build it or set OXIDATION_WEB_BIN)"
if ! [[ "$web_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( web_port > 65535 )); then
  fail "WEB_PORT must be a decimal port from 1 to 65535"
fi
command -v curl >/dev/null || fail "curl is required"

umask 077
tmp="$(mktemp -d)"
web_pid=
cleanup() {
  if [[ -n "$web_pid" ]]; then
    kill "$web_pid" 2>/dev/null || true
    wait "$web_pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$web_bin" --generate-token > "$tmp/token" || fail "could not generate a token"
chmod 600 "$tmp/token"
printf 'Authorization: Bearer %s\n' "$(< "$tmp/token")" > "$tmp/bearer"
printf '%s\n' 'example.service' > "$tmp/allowlist"

start_server() {
  "$web_bin" --bind "127.0.0.1:$web_port" --token-file "$tmp/token" "$@" \
    > "$tmp/web.log" 2>&1 &
  web_pid=$!
  for ((attempt = 0; attempt < 30; attempt++)); do
    kill -0 "$web_pid" 2>/dev/null || { cat "$tmp/web.log" >&2; fail "oxidation-web exited early"; }
    if curl -q --noproxy '*' --silent --max-time 2 \
        --output /dev/null "http://127.0.0.1:$web_port/healthz"; then
      return 0
    fi
    sleep 0.2
  done
  fail "server did not become ready"
}
stop_server() {
  kill "$web_pid" 2>/dev/null || true
  wait "$web_pid" 2>/dev/null || true
  web_pid=
}
request() {
  curl -q --noproxy '*' --silent --connect-timeout 1 --max-time 15 \
    --output "$tmp/body" --write-out '%{http_code}' "$@"
}
expect() {
  local label="$1" expected="$2" status
  shift 2
  status="$(request "$@")" || fail "$label: curl request failed"
  [[ "$status" == "$expected" ]] || fail "$label: expected HTTP $expected, got $status: $(< "$tmp/body")"
  echo "PASS: $label returned HTTP $status"
}
base="http://127.0.0.1:$web_port"
route="$base/api/services/example.service/restart"
json=(-H 'Content-Type: application/json' -H 'X-Oxidation-CSRF: 1')

# 1. Mutations disabled by default: authenticated POST is 403.
start_server
expect "disabled-by-default mutation" 403 --request POST --header "@$tmp/bearer" \
  "${json[@]}" --data '{"dry_run":true}' "$route"
expect "mutations policy disabled" 200 --header "@$tmp/bearer" "$base/api/mutations"
grep -q '"enabled":false' "$tmp/body" || fail "policy should report enabled:false"
stop_server

# 2. Enabled, dry-run-only, allowlisted example.service.
start_server --enable-mutations --mutations-dry-run-only --allow-update-check \
  --mutation-allowlist "$tmp/allowlist" --audit-log "$tmp/audit.log"
expect "unauthenticated mutation" 401 --request POST "${json[@]}" \
  --data '{"dry_run":true}' "$route"
expect "missing CSRF header" 403 --request POST --header "@$tmp/bearer" \
  -H 'Content-Type: application/json' --data '{"dry_run":true}' "$route"
expect "cross-site Origin" 403 --request POST --header "@$tmp/bearer" \
  "${json[@]}" -H 'Origin: https://evil.example' --data '{"dry_run":true}' "$route"
expect "dry-run preview" 200 --request POST --header "@$tmp/bearer" \
  "${json[@]}" --data '{"dry_run":true}' "$route"
grep -q '"dry_run":true,"executed":false' "$tmp/body" || fail "preview must not execute"
grep -q '"confirm_required":"restart example.service"' "$tmp/body" ||
  fail "preview must name the confirm phrase"
expect "empty body is a preview" 200 --request POST --header "@$tmp/bearer" \
  -H 'X-Oxidation-CSRF: 1' --data '' "$route"
expect "execute refused in dry-run-only" 403 --request POST --header "@$tmp/bearer" \
  "${json[@]}" --data '{"dry_run":false,"confirm":"restart example.service"}' "$route"
expect "non-allowlisted unit" 403 --request POST --header "@$tmp/bearer" \
  "${json[@]}" --data '{"dry_run":true}' "$base/api/services/other.service/restart"
expect "update-check preview" 200 --request POST --header "@$tmp/bearer" \
  "${json[@]}" --data '{"dry_run":true}' "$base/api/update/check"
grep -q '"confirm_required":"update check"' "$tmp/body" || fail "update preview phrase"
expect "mutations policy enabled" 200 --header "@$tmp/bearer" "$base/api/mutations"
grep -q '"enabled":true' "$tmp/body" || fail "policy should report enabled:true"
grep -q 'example.service' "$tmp/body" || fail "policy should list the allowlist"
stop_server

# 3. Audit log: previews/denials recorded, token absent, mode 600.
[[ -f "$tmp/audit.log" ]] || fail "audit log was not written"
grep -q '"event":"preview"' "$tmp/audit.log" || fail "audit log missing preview record"
grep -q '"event":"denied"' "$tmp/audit.log" || fail "audit log missing denied record"
if grep -qF "$(< "$tmp/token")" "$tmp/audit.log"; then
  fail "audit log contains the token"
fi
mode="$(stat -c '%a' "$tmp/audit.log")"
[[ "$mode" == 600 ]] || fail "audit log mode is $mode, expected 600"
echo "PASS: audit log recorded preview/denied, no token, mode 600"
echo "All web mutation smoke checks passed (dry-run only; no service touched)."
