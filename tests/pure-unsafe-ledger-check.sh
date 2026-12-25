#!/usr/bin/env bash
# Fixture tests for the unsafe-ledger growth gate
# (scripts/pure-unsafe-ledger.py --check / --check-upstream).
# Offline; every tree is a temp directory. The last case runs the
# gate on the real checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/pure-unsafe-ledger.py"
baseline="$PWD/scripts/pure-unsafe-ledger-baseline.json"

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

# tree <name>: fixture checkout with clean own trees.
tree() {
    local r="$tmp/$1"
    mkdir -p "$r/crates/demo/src" "$r/boot/oxidation-boot/src"
    printf 'pub fn demo() {}\n' >"$r/crates/demo/src/lib.rs"
    printf '#[allow(unsafe_code)]\nfn boot() { unsafe {} }\n' \
        >"$r/boot/oxidation-boot/src/main.rs"
}

tree clean
expect "clean own trees pass" 0 'OK' \
    python3 "$script" --check --root "$tmp/clean" --baseline "$baseline"

tree grown
printf 'pub fn demo() { unsafe {} }\n' >"$tmp/grown/crates/demo/src/lib.rs"
expect "new unsafe block in crates fails" 1 'crates/.*unsafe_blocks grew' \
    python3 "$script" --check --root "$tmp/grown" --baseline "$baseline"

tree allowgrown
printf '#[allow(unsafe_code)]\npub fn demo() {}\n' \
    >"$tmp/allowgrown/crates/demo/src/lib.rs"
expect "new allow(unsafe_code) in crates fails" 1 'allow_unsafe grew' \
    python3 "$script" --check --root "$tmp/allowgrown" --baseline "$baseline"

tree bootgrown
printf '#[allow(unsafe_code)]\nfn boot() { unsafe {} unsafe {} }\n' \
    >"$tmp/bootgrown/boot/oxidation-boot/src/main.rs"
expect "second boot exception fails" 1 'boot/.*hard cap' \
    python3 "$script" --check --root "$tmp/bootgrown" --baseline "$baseline"

# A baseline edited to bless growth still hits the hard caps.
python3 - "$baseline" "$tmp/blessed.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
data["own"]["crates"]["unsafe_blocks"] = 5
json.dump(data, open(sys.argv[2], "w"))
PY
expect "blessed baseline cannot raise hard cap" 1 'hard cap' \
    python3 "$script" --check --root "$tmp/grown" --baseline "$tmp/blessed.json"

# A gutted baseline fails instead of passing vacuously.
printf '{"own": {}, "upstream": {}}\n' >"$tmp/gutted.json"
expect "gutted baseline fails" 1 'baseline:' \
    python3 "$script" --check --root "$tmp/clean" --baseline "$tmp/gutted.json"

# Upstream: a tree at/under the recorded totals passes, growth
# and unknown components fail.
mkdir -p "$tmp/up-ok" "$tmp/up-grown"
printf 'fn a() { unsafe {} }\n' >"$tmp/up-ok/lib.rs"
python3 - "$tmp/up-grown/lib.rs" <<'PY'
import sys
# awk baseline tree_blocks is 326; write 327 blocks.
open(sys.argv[1], "w").write("fn a() {\n" + "unsafe {}\n" * 327 + "}\n")
PY
expect "upstream under baseline passes" 0 'OK' \
    python3 "$script" --check-upstream "awk=$tmp/up-ok" --baseline "$baseline"
expect "upstream growth fails" 1 'awk: unsafe_blocks grew' \
    python3 "$script" --check-upstream "awk=$tmp/up-grown" --baseline "$baseline"
expect "unknown upstream component fails" 1 'not in the baseline' \
    python3 "$script" --check-upstream "nope=$tmp/up-ok" --baseline "$baseline"

expect "real checkout passes" 0 'OK' python3 "$script" --check

echo "pure-unsafe-ledger-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
