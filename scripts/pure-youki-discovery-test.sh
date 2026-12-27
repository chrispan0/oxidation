#!/bin/sh
# Regression tests for scripts/pure-youki-discovery.sh: the shipped
# no-systemd youki must never be auto-selected for the boot-update
# host leg on a systemd host (it fails late with "systemd cgroup
# feature is required"), and an explicit override of it fails early.
set -u
REPO=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck disable=SC1091
. "$REPO/scripts/pure-youki-discovery.sh"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ox-youki-discovery-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
PASS=0
FAIL=0
check() { # label expected actual
    if [ "$2" = "$3" ]; then
        PASS=$((PASS + 1)); echo "PASS: $1"
    else
        FAIL=$((FAIL + 1)); echo "FAIL: $1 (want [$2] got [$3])"
    fi
}
stub() { # dir features-or-empty
    mkdir -p "$1/bin"
    printf '#!/bin/sh\necho youki-stub\n' > "$1/bin/youki"
    chmod +x "$1/bin/youki"
    if [ -n "$2" ]; then
        printf 'youki 0.9.0 features=%s\n' "$2" > "$1/youki-features.txt"
    fi
}

# Fake repo layouts under $WORK.
mkdir -p "$WORK/only-shipped/output" "$WORK/host-and-shipped/output" \
    "$WORK/empty" "$WORK/home" "$WORK/pathbin"
stub "$WORK/only-shipped/output/youki" "v2,seccomp"
stub "$WORK/host-and-shipped/output/youki" "v2,seccomp"
stub "$WORK/host-and-shipped/output/youki-host" "v2,seccomp,systemd"
stub "$WORK/pathbin" "v2,seccomp"

run_case() { # host_systemd repo path_extra
    OX_YOUKI_HOST_SYSTEMD=$1 HOME="$WORK/home" PATH="$3:/usr/bin:/bin" \
        OX_YOUKI='' OX_PURE_YOUKI_BIN='' resolve_youki_for_proof "$2"
}

# 1. systemd host, only shipped build: no selection, rejected named.
run_case 1 "$WORK/only-shipped" "$WORK/empty"
check "systemd+shipped-only selects nothing" "" "$YOUKI"
case "$YOUKI_REJECTED" in *shipped-no-systemd*) check "rejected names shipped" yes yes ;;
    *) check "rejected names shipped" yes "no:$YOUKI_REJECTED" ;; esac

# 2. systemd host, host build present: host build wins over shipped.
run_case 1 "$WORK/host-and-shipped" "$WORK/empty"
check "systemd prefers host build" \
    "$WORK/host-and-shipped/output/youki-host/bin/youki" "$YOUKI"

# 3. systemd host, stamped no-systemd on PATH, nothing else: skip.
run_case 1 "$WORK/empty" "$WORK/pathbin/bin"
check "systemd rejects stamped PATH youki" "" "$YOUKI"

# 4. Non-systemd host (Pure-like), only shipped: shipped is correct.
run_case 0 "$WORK/only-shipped" "$WORK/empty"
check "non-systemd selects shipped" \
    "$WORK/only-shipped/output/youki/bin/youki" "$YOUKI"

# 5. Explicit override, stamped no-systemd, systemd host: early FAIL.
OX_YOUKI_HOST_SYSTEMD=1 OX_YOUKI="$WORK/only-shipped/output/youki/bin/youki" \
    resolve_youki_for_proof "$WORK/empty" 2>"$WORK/err5"
check "explicit no-systemd on systemd fails" 1 "$?"
if grep -q "YOUKI_SYSTEMD=1" "$WORK/err5"; then
    check "explicit failure names build fix" yes yes
else
    check "explicit failure names build fix" yes no
fi

# 6. Explicit override not executable: FAIL (unchanged semantics).
OX_YOUKI_HOST_SYSTEMD=1 OX_YOUKI="$WORK/nope/youki" \
    resolve_youki_for_proof "$WORK/empty" 2>/dev/null
check "explicit missing fails" 1 "$?"

# 7. Explicit override stamped no-systemd, non-systemd host: accepted.
OX_YOUKI_HOST_SYSTEMD=0 OX_YOUKI="$WORK/only-shipped/output/youki/bin/youki" \
    resolve_youki_for_proof "$WORK/empty" 2>/dev/null
check "explicit shipped ok off systemd" \
    "$WORK/only-shipped/output/youki/bin/youki" "$YOUKI"

# 8. Explicit host build on systemd: accepted.
OX_YOUKI_HOST_SYSTEMD=1 \
    OX_YOUKI="$WORK/host-and-shipped/output/youki-host/bin/youki" \
    resolve_youki_for_proof "$WORK/empty" 2>/dev/null
check "explicit host build ok on systemd" \
    "$WORK/host-and-shipped/output/youki-host/bin/youki" "$YOUKI"

echo "youki-discovery: $PASS PASS, $FAIL FAIL"
[ "$FAIL" -eq 0 ]
