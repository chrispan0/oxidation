#!/usr/bin/env bash
# Fixture tests for scripts/reproducibility-check.sh. Offline: fixture
# checkouts in a temp dir, a stub podman, generated SBOMs. No network.
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/reproducibility-check.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0

# expect <label> <want-rc> <regex|-> <cmd...>
expect() {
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

digest=$(printf 'a%.0s' {1..64})
sha=$(printf 'b%.0s' {1..40})

# mkroot <name> <cargo-install-flags> <cargo-build-flags> <base-ref> <action-ref>
mkroot() {
    local r="$tmp/$1"
    mkdir -p "$r/.github/workflows"
    cat >"$r/Containerfile" <<CF
ARG BASE_IMAGE=$4
FROM \${BASE_IMAGE}
RUN cargo build --release $3 && \\
    cargo install $2 --root /x foo
CF
    printf 'uses: %s\n' "$5" | sed 's/^/  - /' >"$r/.github/workflows/w.yml"
    echo '# lock' >"$r/Cargo.lock"
    git -C "$r" init -q
    git -C "$r" add Cargo.lock
}
audit() { OX_REPRO_ROOT="$tmp/$1" "$script" "${@:2}"; }

mkroot good "--locked" "--locked" "quay.io/x/y:10@sha256:$digest" "actions/checkout@$sha"
expect "good tree passes"           0 '0 failure\(s\), 0 warning' audit good
expect "good tree passes --strict"  0 '0 failure' audit good --strict

mkroot nolockbuild "--locked" "" "quay.io/x/y:10@sha256:$digest" "actions/checkout@$sha"
expect "build without --locked warns"   0 'WARN: workspace cargo build lacks --locked' audit nolockbuild
expect "warning fails under --strict"   1 'WARN: workspace' audit nolockbuild --strict

mkroot nolockinst "" "--locked" "quay.io/x/y:10@sha256:$digest" "actions/checkout@$sha"
expect "cargo install without --locked fails" 1 'FAIL: cargo install without --locked' audit nolockinst

mkroot unpinbase "--locked" "--locked" "quay.io/x/y:10" "actions/checkout@$sha"
expect "unpinned base image fails"  1 'FAIL: base image' audit unpinbase
mkroot shortdig "--locked" "--locked" "quay.io/x/y:10@sha256:abc" "actions/checkout@$sha"
expect "short digest fails"         1 'FAIL: base image' audit shortdig

mkroot tagaction "--locked" "--locked" "quay.io/x/y:10@sha256:$digest" "actions/checkout@v4"
expect "tag-pinned Action fails"    1 'FAIL: Action not pinned' audit tagaction

mkroot nolock "--locked" "--locked" "quay.io/x/y:10@sha256:$digest" "actions/checkout@$sha"
git -C "$tmp/nolock" rm -q --cached Cargo.lock
expect "untracked Cargo.lock fails" 1 'FAIL: Cargo.lock' audit nolock

mkdir "$tmp/empty"
expect "no Containerfile is usage error" 2 'no Containerfile' audit empty

# Usage errors.
expect "unknown flag"               2 'usage:' "$script" --bogus
expect "--sbom needs two args"      2 'usage:' "$script" --sbom a
expect "--image needs two args"     2 'usage:' "$script" --image a b c
expect "--strict takes no args"     2 'usage:' "$script" --strict extra

# SBOM comparison.
mksbom() { # <file> <pkg-json-array> <doc-name>
    python3 -I -c 'import json,sys; json.dump({"name":sys.argv[3],"packages":json.loads(sys.argv[2])}, open(sys.argv[1],"w"))' "$@"
}
mksbom "$tmp/a.json" '[{"name":"bash","versionInfo":"5.2"},{"name":"glibc","versionInfo":"2.39"}]' one
mksbom "$tmp/b.json" '[{"name":"glibc","versionInfo":"2.39"},{"name":"bash","versionInfo":"5.2"}]' two
mksbom "$tmp/c.json" '[{"name":"bash","versionInfo":"5.3"},{"name":"glibc","versionInfo":"2.39"}]' one
expect "sbom same set, order and name ignored" 0 'identical \(2 packages\)' "$script" --sbom "$tmp/a.json" "$tmp/b.json"
expect "sbom version drift differs" 1 'only in A: bash 5.2' "$script" --sbom "$tmp/a.json" "$tmp/c.json"
expect "sbom drift reports B side"  1 'only in B: bash 5.3' "$script" --sbom "$tmp/a.json" "$tmp/c.json"
printf 'nope{' >"$tmp/bad.json"
expect "sbom unreadable is rc 2"    2 'unreadable SPDX' "$script" --sbom "$tmp/a.json" "$tmp/bad.json"
expect "sbom missing file is rc 2"  2 'not found' "$script" --sbom "$tmp/a.json" "$tmp/none.json"
mksbom "$tmp/nullver.json" '[{"name":"x","versionInfo":"1"},{"name":"x","versionInfo":null}]' one
mksbom "$tmp/y.json" '[{"name":"y","versionInfo":"1"}]' two
expect "sbom null version is rc 2"   2 'must be strings' "$script" --sbom "$tmp/nullver.json" "$tmp/y.json"

# Image comparison via a stub podman: `image inspect --format X REF`.
cat >"$tmp/podman" <<'STUB'
#!/bin/sh
case "$5" in
  same1|same2) echo sha256:1111 ;;
  other) echo sha256:2222 ;;
  empty) echo "" ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$tmp/podman"
img() { OX_REPRO_PODMAN="$tmp/podman" "$script" --image "$@"; }
expect "images identical"           0 'identical' img same1 same2
expect "images differ"              1 'DIFFER' img same1 other
expect "unknown image is rc 2"      2 'cannot inspect' img same1 ghost
expect "empty image ID is rc 2"     2 'empty image ID' img same1 empty
expect "podman missing is rc 2"     2 'podman not found' env OX_REPRO_PODMAN=/nonexistent "$script" --image x y

# Real tree: must not FAIL (warnings are the documented gaps).
expect "real tree has no failures"  0 'reproducibility-check: 0 failure' "$script"

echo "reproducibility-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
