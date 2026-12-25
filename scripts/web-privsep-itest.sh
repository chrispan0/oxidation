#!/bin/bash
# Live privilege-drop proof for oxidation-web --drop-to-user.
# Builds nothing: point BIN at a built daemon.
#   cargo build -p oxidation-web && scripts/web-privsep-itest.sh
#
# Runs as namespace root inside a user namespace
# (unshare --map-auto --map-root-user), reads a 0600 root-owned
# token file, binds, drops to nobody (uid 65534), then serves.
# Also checks the strict token-file rule refuses a group-readable
# token and a token owned by the drop uid. Exits nonzero on the
# first failed expectation.
set -u
BIN=${BIN:-$PWD/target/debug/oxidation-web}
[ -x "$BIN" ] || { echo "daemon not found at $BIN (build first or set BIN)"; exit 2; }
command -v unshare >/dev/null || { echo "unshare not found"; exit 2; }
command -v curl >/dev/null || { echo "curl not found"; exit 2; }
D=$(mktemp -d /tmp/oxweb-privsep.XXXXXX)
PORT=${PORT:-19091}
TOKEN=0123456789abcdef0123456789abcdef
fail() { echo "FAIL: $*"; echo "--- server log ---"; cat "$D/log" 2>/dev/null; exit 1; }
SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    unshare --user --map-auto --map-root-user rm -rf "$D" 2>/dev/null || rm -rf "$D"
}
trap cleanup EXIT

mkdir -p "$D/etc"
chmod 755 "$D"
cp "$BIN" "$D/oxidation-web"
chmod 755 "$D/oxidation-web"
BIN="$D/oxidation-web"
printf '%s\n' "$TOKEN" > "$D/token"
chmod 600 "$D/token"
cat > "$D/etc/passwd" <<EOF
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:Kernel Overflow User:/nonexistent:/usr/sbin/nologin
EOF
cat > "$D/run-web.sh" <<EOF
#!/bin/bash
set -e
mount --bind "$D/etc/passwd" /etc/passwd
exec "$BIN" --bind 127.0.0.1:$PORT --token-file "$D/token" --drop-to-user nobody
EOF
chmod +x "$D/run-web.sh"

# Negative: group-readable token file must be refused when dropping.
chmod 640 "$D/token"
if unshare --user --map-auto --map-root-user --mount "$D/run-web.sh" \
        >"$D/log" 2>&1; then
    fail "group-readable token file was accepted with --drop-to-user"
fi
grep -q 'must be 0600' "$D/log" || fail "token mode refusal not explained"

# Negative: token owned by the drop uid must be refused.
chmod 600 "$D/token"
cat > "$D/run-web-owned.sh" <<EOF
#!/bin/bash
set -e
mount --bind "$D/etc/passwd" /etc/passwd
chown 65534:65534 "$D/token"
exec "$BIN" --bind 127.0.0.1:$PORT --token-file "$D/token" --drop-to-user nobody
EOF
chmod +x "$D/run-web-owned.sh"
if unshare --user --map-auto --map-root-user --mount "$D/run-web-owned.sh" \
        >"$D/log" 2>&1; then
    fail "drop-uid-owned token file was accepted"
fi
grep -q 'owned by the drop uid' "$D/log" || fail "token ownership refusal not explained"
# Restore root-inside ownership (invoking user outside).
unshare --user --map-auto --map-root-user chown 0:0 "$D/token" 2>/dev/null || true
chmod 600 "$D/token"

# Positive: root reads token, binds, drops to nobody, serves.
unshare --user --map-auto --map-root-user --mount "$D/run-web.sh" \
    >"$D/log" 2>&1 &
SRV=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
    sleep 0.5
done
curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null || fail "healthz after drop"
grep -q 'dropped privileges to nobody (uid 65534)' "$D/log" \
    || fail "drop log line missing"
# Token auth still works after the drop (token was read pre-drop).
curl -sf -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:$PORT/api/status" >/dev/null \
    || fail "authenticated status after drop"
curl -sf "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1 \
    && fail "unauthenticated status was allowed"

echo "web privsep itest OK: root bind + token read, serving as uid 65534"
