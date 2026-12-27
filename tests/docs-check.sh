#!/usr/bin/env bash
# Fixture tests for scripts/docs-check.sh. Offline; every tree is a temp
# directory. The last case runs the checker on the real checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/docs-check.sh"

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

# tree <name> <README body>: fixture checkout with docs/other.md and one script.
tree() {
    local r="$tmp/$1"
    mkdir -p "$r/docs" "$r/scripts" "$r/tests"
    printf '%s\n' "$2" >"$r/README.md"
    printf '# Other\n\n## Some Heading\n' >"$r/docs/other.md"
    : >"$r/scripts/real.sh"
}

# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
tree clean 'See [other](docs/other.md#some-heading) and [self](#top) and `scripts/real.sh`.
# Top
External [x](https://example.com/nope) and [m](mailto:a@b.c).'
expect "clean tree"                0 '0 problem' "$script" "$tmp/clean"

tree brokenlink 'See [gone](docs/missing.md).'
expect "broken file link"          1 'README.md:1: broken link: docs/missing.md' "$script" "$tmp/brokenlink"
tree brokendir 'See [gone](nodir/).'
expect "broken directory link"     1 'broken link: nodir/' "$script" "$tmp/brokendir"
tree badfrag 'See [h](docs/other.md#no-such-heading).'
expect "missing heading fragment"  1 'no heading for #no-such-heading' "$script" "$tmp/badfrag"
tree badselffrag 'See [h](#nowhere).'
expect "missing same-file fragment" 1 'no heading for #nowhere' "$script" "$tmp/badselffrag"
tree escape 'See [x](../outside.md).'
expect "link escaping the checkout" 1 'escapes the checkout' "$script" "$tmp/escape"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
tree missingscript 'Run `scripts/ghost.sh --now` first.'
expect "missing script reference"  1 'references missing file scripts/ghost.sh' "$script" "$tmp/missingscript"
tree missingtest 'Run tests/ghost.sh.'
expect "missing tests/ reference"  1 'missing file tests/ghost.sh' "$script" "$tmp/missingtest"
tree externalscript 'The kernel tree has scripts/min-tool-version.sh.'
expect "known external path ok"    0 '0 problem' "$script" "$tmp/externalscript"

tree overclaim 'Oxidation is production-ready today.'
expect "unqualified overclaim"     1 'unqualified overclaim' "$script" "$tmp/overclaim"
tree overclaim2 'Builds are fully reproducible.'
expect "reproducible overclaim"    1 'unqualified overclaim' "$script" "$tmp/overclaim2"
tree negated 'Oxidation is not production-ready; builds are not bit-for-bit reproducible.'
expect "negated claim ok"          0 '0 problem' "$script" "$tmp/negated"
tree speedclaim 'Oxidation is faster than Debian with a fast boot.'
expect "speed overclaim"           1 'unqualified overclaim' "$script" "$tmp/speedclaim"
tree speednegated 'Oxidation is not faster or smaller than Debian.'
expect "negated speed claim ok"    0 '0 problem' "$script" "$tmp/speednegated"
tree speedquestion '## Is it faster or smaller than Debian?'
expect "speed question ok"         0 '0 problem' "$script" "$tmp/speedquestion"

tree readiness_claims 'Telemetry is enabled by default.
The image ships opt-out telemetry.
Telemetry is opt-out.
The UKI is production-signed.
The image is Secure-Boot-ready.
Secure Boot is enforced.'
expect "unqualified readiness claims" 1 '6 problem' "$script" "$tmp/readiness_claims"

tree readiness_negated "Telemetry isn't enabled by default.
The image ships no opt-out telemetry.
Telemetry is not opt-out.
No production-signed UKI exists.
The image is not Secure-Boot-ready.
Secure Boot is not enforced."
expect "negated readiness claims ok" 0 '0 problem' "$script" "$tmp/readiness_negated"

# Fenced code is not scanned: sample commands may name placeholder files.
tree fenced 'Example:
```sh
scripts/ghost.sh
[x](nowhere.md) production-ready
```'
expect "fenced code skipped"       0 '0 problem' "$script" "$tmp/fenced"

# Nested docs resolve relative to their own directory.
tree nested 'ok'
mkdir -p "$tmp/nested/docs/sub"
printf '[up](../other.md) [bad](../nope.md)\n' >"$tmp/nested/docs/sub/a.md"
expect "nested relative links"     1 'docs/sub/a.md:1: broken link: ../nope.md' "$script" "$tmp/nested"

expect "not a directory"           2 'not a directory' "$script" "$tmp/does-not-exist"
expect "too many args"             2 'usage:' "$script" a b

tree duphead '# Top
## Setup
## Setup
[second](#setup-1) [root](/docs/other.md)'
expect "duplicate heading anchor + root link" 0 '0 problem' "$script" "$tmp/duphead"
tree tildefence 'Example:
~~~sh
scripts/ghost.sh
~~~
````sh
```
scripts/ghost.sh
````'
expect "tilde and long fences skipped" 0 '0 problem' "$script" "$tmp/tildefence"

tree reflink '[guide][g]

[g]: docs/missing.md'
expect "broken reference link"   1 'broken link: docs/missing.md' "$script" "$tmp/reflink"
tree reflinkok '[guide][g]

[g]: docs/other.md#some-heading'
expect "reference link ok"       0 '0 problem' "$script" "$tmp/reflinkok"

# Web-token policy-vs-wording drift (check 5): consistent tree
# passes, a policy that neverallows the promised read fails.
tree webtoken 'ok'
mkdir -p "$tmp/webtoken/selinux/pure" "$tmp/webtoken/crates/oxidation-web/src"
printf 'allow admin_t web_token_t:file { getattr open read };\nneverallow admin_t web_token_t:file { write append map };\n' >"$tmp/webtoken/selinux/pure/policy.conf"
printf 'cat /var/lib/oxidation/web-token as the admin; rotate with oxctl web-token rotate\n' >"$tmp/webtoken/docs/web-ui-auth-tls.md"
printf 'read /var/lib/oxidation/web-token as the admin\n' >"$tmp/webtoken/crates/oxidation-web/src/auth.rs"
expect "web-token wording/policy agree" 0 '0 problem' "$script" "$tmp/webtoken"
printf 'neverallow admin_t web_token_t:file { read open write append map };\n' >"$tmp/webtoken/selinux/pure/policy.conf"
expect "web-token policy drift caught" 1 'admin_t must be allowed to read web_token_t' "$script" "$tmp/webtoken"
printf 'allow admin_t web_token_t:file { getattr open read };\nneverallow admin_t web_token_t:file { write append map };\n' >"$tmp/webtoken/selinux/pure/policy.conf"
printf 'cat /var/lib/oxidation/web-token as the admin\n' >"$tmp/webtoken/docs/web-ui-auth-tls.md"
expect "web-token rotation wording drift caught" 1 'must name the rotation route' "$script" "$tmp/webtoken"

expect "real checkout is clean"    0 'docs-check: [0-9]+ files, 0 problem' "$script"

echo "docs-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
