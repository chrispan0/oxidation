#!/usr/bin/env bash
# Matrix tests for scripts/publish-gate-check.sh. No network, no
# registry, no signing: the gate only resolves publish vs dry-run.
# publish=true cases run inside a throwaway git repo whose
# refs/remotes/origin/main is a fixture, so the on-main/HEAD/clean-tree
# checks are exercised without the real remote.
set -euo pipefail
cd "$(dirname "$0")/.."
gate="$PWD/scripts/publish-gate-check.sh"
wf="$PWD/.github/workflows/publish.yml"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/repo"
g() { git -C "$repo" -c user.name=gate-test -c user.email=gate-test@invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
git init -q "$repo"
echo main > "$repo/f"; g add f; g commit -qm main
g branch -M main
main_sha=$(g rev-parse HEAD)
g checkout -q -b side; echo side > "$repo/f"; g commit -qam side
side_sha=$(g rev-parse HEAD)
g checkout -q main; echo newer > "$repo/f"; g commit -qam "advance main"
main_tip=$(g rev-parse HEAD)
g update-ref refs/remotes/origin/main "$main_tip"
g tag v0.2.0 "$main_sha"
g tag -a v0.2.0-rc1 -m prerelease "$main_sha"
g tag v0.2.0-rc.1 "$main_sha"
g tag v0.3.0 "$side_sha"
g tag v0.4.0 "$(g rev-parse "$main_sha:f")"
g tag v0.5.0 "$main_tip"
g checkout -q --detach "$main_sha"

pass=0 fail=0
sha=$main_sha
S="sha-${main_sha:0:12}"

# run <event> <dry> <repo> <ref> ; runs in $dir (default fixture repo),
# prints stdout, exit code in $rc
dir=$repo
ghout="$tmp/github_output"
run() {
    : > "$ghout"
    rc=0
    out=$(cd "$dir" && OX_EVENT="$1" OX_DRY_INPUT="$2" OX_REPO="$3" OX_REF="$4" \
        OX_SHA="$sha" GITHUB_OUTPUT="$ghout" "$gate" 2>/dev/null) || rc=$?
}
expect() { # expect <label> <want-rc> <want-publish|-> <want-tags|->
    local label="$1" want_rc="$2" want_pub="$3" want_tags="$4"
    if [ "$rc" -ne "$want_rc" ]; then
        echo "FAIL $label: rc=$rc want $want_rc"; fail=$((fail + 1)); return
    fi
    if [ "$want_rc" -eq 1 ] && { [ -n "$out" ] || [ -s "$ghout" ]; }; then
        echo "FAIL $label: refused case emitted gate outputs"; fail=$((fail + 1)); return
    fi
    if [ "$want_rc" -eq 0 ] && ! diff -q "$ghout" <(printf '%s\n' "$out") >/dev/null; then
        echo "FAIL $label: GITHUB_OUTPUT differs from stdout"; fail=$((fail + 1)); return
    fi
    if [ "$want_pub" != "-" ] && ! grep -Fqx "publish=$want_pub" <<<"$out"; then
        echo "FAIL $label: want publish=$want_pub, got: $out"; fail=$((fail + 1)); return
    fi
    if [ "$want_tags" != "-" ] && ! grep -Fqx "tags=$want_tags" <<<"$out"; then
        echo "FAIL $label: want tags='$want_tags', got: $out"; fail=$((fail + 1)); return
    fi
    pass=$((pass + 1))
}

R=chrispan0/oxidation
# Dry-run dispatch: the default, any branch, only exact "false" publishes.
run workflow_dispatch true  $R refs/heads/main;        expect "dispatch dry main"      0 false "main latest $S"
run workflow_dispatch ""    $R refs/heads/main;        expect "dispatch empty dry"     0 false -
run workflow_dispatch False $R refs/heads/main;        expect "dispatch False stays dry" 0 false -
run workflow_dispatch " false" $R refs/heads/main;     expect "dispatch ' false' stays dry" 0 false -
run workflow_dispatch 0     $R refs/heads/feature/x;   expect "dispatch dry branch"    0 false "feature-x $S"
# Publish dispatch: main or release tag only.
run workflow_dispatch false $R refs/heads/main;        expect "dispatch publish main"  0 true  "main latest $S"
run workflow_dispatch false $R refs/tags/v0.2.0;       expect "dispatch publish tag"   0 true  "v0.2.0 $S v0.2 latest"
run workflow_dispatch false $R refs/heads/feature/x;   expect "dispatch publish branch refused" 1 - -
# Tag pushes.
run push "" $R refs/tags/v0.2.0;                       expect "lightweight stable tag on a main ancestor" 0 true "v0.2.0 $S v0.2 latest"
run push "" $R refs/tags/v0.2.0-rc1;                   expect "annotated prerelease tag on a main ancestor" 0 true "v0.2.0-rc1 $S"
run push "" $R refs/tags/v0.2.0-rc.1;                  expect "dotted prerelease"      0 true  -
run push "" $R refs/tags/vfoo;                         expect "vfoo refused"           1 - -
run push "" $R refs/tags/v1;                           expect "v1 refused"             1 - -
run push "" $R refs/tags/v1.2;                         expect "v1.2 refused"           1 - -
run push "" $R refs/tags/v1.2.3.4;                     expect "v1.2.3.4 refused"       1 - -
run push "" $R refs/tags/v1.2.3-;                      expect "empty prerelease refused" 1 - -
run push "" $R refs/tags/v1.2.3+build;                 expect "build metadata refused" 1 - -
run push "" $R "refs/tags/v1.2.3-$(printf 'a%.0s' {1..130})"; expect "over-long tag refused" 1 - -
run push "" $R refs/heads/main;                        expect "branch push dry"        0 false -
# Forks / PRs / other events never publish, even asking to.
run workflow_dispatch false someone/oxidation refs/heads/main; expect "fork forced dry" 0 false -
run push "" someone/oxidation refs/tags/v0.2.0;        expect "fork tag push forced dry" 0 false -
run workflow_dispatch false Chrispan0/oxidation refs/heads/main; expect "repo case variant forced dry" 0 false -
run pull_request false $R refs/heads/main;             expect "PR forced dry"          0 false -
run pull_request_target false $R refs/heads/main;      expect "PR target forced dry"   0 false -
run schedule false $R refs/heads/main;                 expect "schedule forced dry"    0 false -
run "" false $R refs/heads/main;                       expect "empty event refused"    1 - -
# Bad sha refuses rather than minting a bogus sha- tag.
sha=notasha; run push "" $R refs/tags/v0.2.0;          expect "bad sha refused"        1 - -
sha=$main_sha

# Tag publishes bind the named tag to the checkout and event commit.
run push "" $R refs/tags/v0.3.0;                       expect "off-main tag with on-main event commit refused" 1 - -
run workflow_dispatch false $R refs/tags/v0.5.0;        expect "tag at a different on-main commit refused" 1 - -
run push "" $R refs/tags/v0.4.0;                       expect "tag pointing to a blob refused" 1 - -
run push "" $R refs/tags/v9.9.9;                       expect "missing release tag refused" 1 - -
run workflow_dispatch true $R refs/tags/v9.9.9;         expect "dry dispatch needs no tag lookup" 0 false -

# publish=true needs the commit on origin/main, HEAD == sha, clean tree.
sha=$side_sha
run push "" $R refs/tags/v0.3.0;                       expect "HEAD != OX_SHA refused" 1 - -
g checkout -q --detach "$side_sha"
run push "" $R refs/tags/v0.3.0;                       expect "tag on off-main commit refused" 1 - -
run workflow_dispatch false $R refs/tags/v0.3.0;       expect "dispatch from off-main tag refused" 1 - -
run workflow_dispatch true $R refs/heads/side;         expect "off-main dry run still allowed" 0 false -
g checkout -q --detach "$main_sha"
sha=0123456789abcdef0123456789abcdef01234567
run push "" $R refs/tags/v0.2.0;                       expect "sha not in checkout refused" 1 - -
sha=$main_sha
echo dirty > "$repo/f"
run push "" $R refs/tags/v0.2.0;                       expect "dirty tracked tree refused" 1 - -
g checkout -q -- f
g update-ref -d refs/remotes/origin/main
run workflow_dispatch false $R refs/heads/main;        expect "missing origin/main refused" 1 - -
run push "" $R refs/tags/v0.2.0;                       expect "tag publish with missing origin/main refused" 1 - -
g update-ref refs/remotes/origin/main "$main_tip"
run workflow_dispatch false $R refs/heads/main;        expect "fixture restored publishes" 0 true -
# Outside any checkout: dry runs still resolve, publish refuses.
dir=$tmp
run workflow_dispatch true $R refs/heads/main;         expect "dry run needs no checkout" 0 false -
run workflow_dispatch false $R refs/heads/main;        expect "publish outside checkout refused" 1 - -
dir=$repo

# A newline in the dry_run input must not smuggle publish=true into
# $GITHUB_OUTPUT (later duplicate keys win there).
: > "$ghout"
rc=0
out=$(cd "$repo" && OX_EVENT=workflow_dispatch OX_DRY_INPUT=$'x\npublish=true' OX_REPO=$R \
    OX_REF=refs/heads/feature/x OX_SHA="$sha" GITHUB_OUTPUT="$ghout" "$gate" 2>/dev/null) || rc=$?
if [ "$rc" -eq 0 ] && [ "$(grep -c '^publish=' "$ghout")" -eq 1 ] && grep -qx 'publish=false' "$ghout" \
    && [ "$(grep -c '^publish=' <<<"$out")" -eq 1 ]; then
    pass=$((pass + 1))
else
    echo "FAIL newline in dry_run input reached GITHUB_OUTPUT: rc=$rc $(cat "$ghout")"; fail=$((fail + 1))
fi

# Workflow shape: publish.yml must stay manual/tag-only with read-only
# default token. Non-comment lines only; a branch/PR/schedule trigger or
# a widened top-level permission would bypass the gate's intent.
on_block=$(awk '/^"?on"?:/ {f=1; next} f && /^[^[:space:]#]/ {f=0} f' "$wf" | grep -v '^[[:space:]]*#')
perm_block=$(awk '/^permissions:/ {f=1; next} f && /^[^[:space:]#]/ {f=0} f' "$wf" | grep -v '^[[:space:]]*#')
shape() { # shape <label> <command...>
    local label="$1"; shift
    if "$@"; then pass=$((pass + 1)); else echo "FAIL $label"; fail=$((fail + 1)); fi
}
shape "publish.yml has workflow_dispatch + tag push" \
    grep -qE 'workflow_dispatch:' <<<"$on_block"
shape "publish.yml push trigger is v* tags only" \
    grep -qE '^[[:space:]]+tags: \["v\*"\]$' <<<"$on_block"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
shape "publish.yml has no branch/PR/schedule trigger" \
    bash -c '! grep -qE "branches|pull_request|schedule|workflow_run|workflow_call|release:|issue|repository_dispatch" <<<"$1"' _ "$on_block"
shape "publish.yml top-level permissions are contents: read only" \
    test "$(grep -c . <<<"$perm_block")" -eq 1 -a "$(tr -d ' ' <<<"$perm_block")" = "contents:read"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
shape "publish.yml dry_run input is a boolean defaulting to true" \
    bash -c 'grep -A3 -E "^      dry_run:" "$1" | grep -q "type: boolean" && grep -A3 -E "^      dry_run:" "$1" | grep -q "default: true"' _ "$wf"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
shape "publish.yml rechunk_dry_run input is a boolean defaulting to false" \
    bash -c 'grep -A3 -E "^      rechunk_dry_run:" "$1" | grep -q "type: boolean" && grep -A3 -E "^      rechunk_dry_run:" "$1" | grep -q "default: false"' _ "$wf"

echo "publish-gate-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
