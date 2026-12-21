#!/usr/bin/env bash
# Matrix tests for scripts/publish-gate-check.sh. No network, no
# registry, no signing: the gate only resolves publish vs dry-run.
set -euo pipefail
cd "$(dirname "$0")/.."

pass=0 fail=0
sha=0123456789abcdef0123456789abcdef01234567

# run <event> <dry> <repo> <ref> ; prints stdout, exit code in $rc
run() {
    rc=0
    out=$(OX_EVENT="$1" OX_DRY_INPUT="$2" OX_REPO="$3" OX_REF="$4" \
        OX_SHA="$sha" scripts/publish-gate-check.sh 2>/dev/null) || rc=$?
}
expect() { # expect <label> <want-rc> <want-publish|-> <want-tags|->
    local label="$1" want_rc="$2" want_pub="$3" want_tags="$4"
    if [ "$rc" -ne "$want_rc" ]; then
        echo "FAIL $label: rc=$rc want $want_rc"; fail=$((fail + 1)); return
    fi
    if [ "$want_pub" != "-" ] && ! grep -qx "publish=$want_pub" <<<"$out"; then
        echo "FAIL $label: want publish=$want_pub, got: $out"; fail=$((fail + 1)); return
    fi
    if [ "$want_tags" != "-" ] && ! grep -qx "tags=$want_tags" <<<"$out"; then
        echo "FAIL $label: want tags='$want_tags', got: $out"; fail=$((fail + 1)); return
    fi
    pass=$((pass + 1))
}

R=chrispan0/oxidation
# Dry-run dispatch: the default, any branch, only exact "false" publishes.
run workflow_dispatch true  $R refs/heads/main;        expect "dispatch dry main"      0 false "main latest sha-0123456789ab"
run workflow_dispatch ""    $R refs/heads/main;        expect "dispatch empty dry"     0 false -
run workflow_dispatch False $R refs/heads/main;        expect "dispatch False stays dry" 0 false -
run workflow_dispatch 0     $R refs/heads/feature/x;   expect "dispatch dry branch"    0 false "feature-x sha-0123456789ab"
# Publish dispatch: main or release tag only.
run workflow_dispatch false $R refs/heads/main;        expect "dispatch publish main"  0 true  "main latest sha-0123456789ab"
run workflow_dispatch false $R refs/tags/v0.2.0;       expect "dispatch publish tag"   0 true  "v0.2.0 sha-0123456789ab v0.2 latest"
run workflow_dispatch false $R refs/heads/feature/x;   expect "dispatch publish branch refused" 1 - -
# Tag pushes.
run push "" $R refs/tags/v0.2.0;                       expect "stable tag"             0 true  "v0.2.0 sha-0123456789ab v0.2 latest"
run push "" $R refs/tags/v0.2.0-rc1;                   expect "prerelease tag"         0 true  "v0.2.0-rc1 sha-0123456789ab"
run push "" $R refs/tags/v0.2.0-rc.1;                  expect "dotted prerelease"      0 true  -
run push "" $R refs/tags/vfoo;                         expect "vfoo refused"           1 - -
run push "" $R refs/tags/v1;                           expect "v1 refused"             1 - -
run push "" $R refs/tags/v1.2;                         expect "v1.2 refused"           1 - -
run push "" $R refs/tags/v1.2.3.4;                     expect "v1.2.3.4 refused"       1 - -
run push "" $R refs/tags/v1.2.3-;                      expect "empty prerelease refused" 1 - -
run push "" $R refs/tags/v1.2.3+build;                 expect "build metadata refused" 1 - -
run push "" $R refs/heads/main;                        expect "branch push dry"        0 false -
# Forks / PRs / other events never publish, even asking to.
run workflow_dispatch false someone/oxidation refs/heads/main; expect "fork forced dry" 0 false -
run pull_request false $R refs/heads/main;             expect "PR forced dry"          0 false -
run schedule false $R refs/heads/main;                 expect "schedule forced dry"    0 false -
# Bad sha refuses rather than minting a bogus sha- tag.
rc=0
out=$(OX_EVENT=push OX_DRY_INPUT= OX_REPO=$R OX_REF=refs/tags/v0.2.0 \
    OX_SHA=notasha scripts/publish-gate-check.sh 2>/dev/null) || rc=$?
expect "bad sha refused" 1 - -

echo "publish-gate-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
