#!/bin/bash
# Static checks for the reverse-proxy examples and smoke script.
# No network or container runtime is needed.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $*" >&2; exit 1; }

caddy=deploy/web-proxy/Caddyfile.example
nginx=deploy/web-proxy/nginx.conf.example
smoke=scripts/web-proxy-smoke.sh

# 1. Both example files include the deployment warnings.
for config in "$caddy" "$nginx"; do
  [[ -f "$config" ]] || fail "$config is missing"
  grep -Eiq '^[[:space:]]*#.*loopback.*127\.0\.0\.1:9091.*token' "$config" ||
    fail "$config is missing the loopback and token warning"
  grep -Eq '^[[:space:]]*#.*--cookie-secure' "$config" ||
    fail "$config is missing the --cookie-secure warning"
  echo "PASS: $config exists and documents loopback, token, and --cookie-secure"
done

# 2. Check every active proxy directive and require at least one in each file.
awk '
  { sub(/#.*/, "") }
  /(^|[[:space:]])reverse_proxy([[:space:]]|$)/ {
    found = 1
    if ($1 != "reverse_proxy" || $2 != "127.0.0.1:9091" ||
        (NF != 2 && !(NF == 3 && $3 == "{"))) bad = 1
  }
  /(^|[[:space:]])header_up[[:space:]]/ {
    line = tolower($0)
    if (line ~ /header_up[[:space:]]+"?-(authorization|\*)"?([[:space:]]|$)/ ||
        line ~ /header_up[[:space:]]+"?authorization"?[[:space:]]+""[[:space:]]*$/) bad = 1
  }
  END { exit (!found || bad) }
' "$caddy" || fail "$caddy must proxy only to 127.0.0.1:9091 and preserve Authorization"
echo "PASS: Caddy proxies only to 127.0.0.1:9091 and does not blank Authorization"

awk '{ sub(/#.*/, ""); print }' "$nginx" | awk -v RS='[;{}]' -v single_quote="'" '
  $1 == "proxy_pass" {
    found = 1
    if (NF != 2 || $2 != "http://127.0.0.1:9091") bad = 1
  }
  $1 == "proxy_set_header" {
    header = tolower($2)
    gsub("[\"" single_quote "]", "", header)
    if (header == "authorization" &&
        (NF < 3 || $3 == "\"\"" || $3 == single_quote single_quote)) bad = 1
  }
  END { exit (!found || bad) }
' || fail "$nginx must proxy only to 127.0.0.1:9091 and preserve Authorization"
echo "PASS: nginx proxies only to 127.0.0.1:9091 and does not blank Authorization"

# 3. The smoke script can be run directly and parses as Bash.
[[ -f "$smoke" && -x "$smoke" ]] || fail "$smoke is missing or not executable"
bash -n "$smoke" || fail "$smoke failed bash -n"
echo "PASS: $smoke is executable and passes bash -n"

echo "web-proxy-config: all checks passed"
