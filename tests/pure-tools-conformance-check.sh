#!/usr/bin/env bash
# Fixture tests for the case accounting in
# scripts/pure-tools-conformance.sh: a gated case that
# disappears, is duplicated, or is skipped without a recorded
# reason must FAIL the gate even when every case that ran
# passed (2026-12-26: the unreadable-directory case cannot run
# as root and used to vanish silently, so the same script
# reported 92 ok non-root and 91 ok as root, PASS both times).
# Each case runs a mutated copy of the real script against the
# tools in $1 (default /bin, as in the booted VM; in CI pass
# the pinned tools build dir, on a dev host a GNU tools dir
# also satisfies every gated case).
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/pure-tools-conformance.sh"
tools=${1:-/bin}
case $tools in
    /*) ;;
    *) tools="$PWD/$tools" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0

expect() { # <label> <want-rc> <regex|-> <cmd...>
    local label="$1" want="$2" re="$3" rc=0 out
    shift 3
    out=$("$@" 2>&1) || rc=$?
    if [ "$rc" -ne "$want" ]; then
        echo "FAIL $label: rc=$rc want $want: $out"; fail=$((fail + 1)); return
    fi
    if [ "$re" != "-" ] && ! grep -Eq -- "$re" <<<"$out"; then
        echo "FAIL $label: output lacks /$re/: $out"; fail=$((fail + 1)); return
    fi
    pass=$((pass + 1))
}

# Root stub: the conformance script asks `id -u` whether the
# unreadable-directory case can run. Forcing uid 0 exercises
# the recorded-skip path on any host, root or not.
mkdir -p "$tmp/stubroot"
printf '#!/bin/sh\necho 0\n' >"$tmp/stubroot/id"
chmod +x "$tmp/stubroot/id"
as_root() { PATH="$tmp/stubroot:$PATH" sh "$1" "$tools"; }

# The real script passes and accounts for every case: the
# summary line is the contract other gates may quote.
expect "pristine passes with accounted summary" 0 \
    'pure tools conformance: [0-9]+ ok, 0 fail, [0-9]+ skip, [0-9]+ note \(expected [0-9]+ gated, [0-9]+ note\)' \
    sh "$script" "$tools"

# As root the unreadable-directory case is a recorded skip,
# not a silently smaller ok count, and the gate still passes.
expect "root run records the skip and passes" 0 \
    'skip: grep -r unreadable dir exits 2 \(running as root' \
    as_root "$script"

# A deleted gated case fails on count drift even though every
# remaining case passes.
grep -v '^check "grep basic"' "$script" >"$tmp/deleted-gated.sh"
expect "deleted gated case fails" 1 'gated case count drift' \
    sh "$tmp/deleted-gated.sh" "$tools"

# A deleted NOTE case fails the same way.
grep -v '^note "tar -C' "$script" >"$tmp/deleted-note.sh"
expect "deleted note case fails" 1 'note case count drift' \
    sh "$tmp/deleted-note.sh" "$tools"

# A duplicated case cannot mask a missing one: the duplicate
# description is rejected by name.
sed '/^check "grep basic"/p' "$script" >"$tmp/duplicated.sh"
expect "duplicated case fails" 1 \
    'duplicate case description: grep basic' \
    sh "$tmp/duplicated.sh" "$tools"

# Bumping the expected total without adding a case (the
# mirror image of a case disappearing) fails too.
awk '/^EXPECTED_GATED=/{split($0,a,"="); print a[1] "=" a[2] + 1; next} {print}' \
    "$script" >"$tmp/expected-bumped.sh"
expect "expected total without a case fails" 1 \
    'gated case count drift' \
    sh "$tmp/expected-bumped.sh" "$tools"

# A skip with no recorded reason is a failure, not a skip.
sed -e 's/^    skip "grep -r unreadable dir exits 2".*/    skip "grep -r unreadable dir exits 2"/' \
    -e '/running as root: permission bits/d' \
    "$script" >"$tmp/skip-no-reason.sh"
expect "skip without reason fails" 1 \
    'skipped without a recorded reason' \
    as_root "$tmp/skip-no-reason.sh"

echo "pure-tools-conformance-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
