#!/usr/bin/env bash
# Proves tests/action-pins.sh rejects tag/branch/short-SHA/docker-tag pins,
# an empty scan, and unpinned uses: in .yaml or composite-action files.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha=0123456789abcdef0123456789abcdef01234567
pass=0 fail=0

# case_ <label> <want ok|bad> <relative file> <uses line>
case_() {
  rm -rf "${tmp:?}/root"; mkdir -p "$tmp/root/$(dirname "$3")"
  printf 'steps:\n  - %s\n' "$4" > "$tmp/root/$3"
  local rc=0; tests/action-pins.sh "$tmp/root" >/dev/null 2>&1 || rc=$?
  if { [ "$2" = ok ] && [ "$rc" -eq 0 ]; } || { [ "$2" = bad ] && [ "$rc" -ne 0 ]; }; then
    pass=$((pass + 1))
  else echo "FAIL $1: rc=$rc want $2"; fail=$((fail + 1)); fi
}

case_ "full sha accepted"       ok  workflows/a.yml "uses: actions/checkout@$sha # v4"
case_ "local action exempt"     ok  workflows/a.yml "uses: ./.github/actions/x"$'\n  - '"uses: a/b@$sha"
case_ "tag refused"             bad workflows/a.yml "uses: actions/checkout@v4"
case_ "branch refused"          bad workflows/a.yml "uses: actions/checkout@main"
case_ "short sha refused"       bad workflows/a.yml "uses: actions/checkout@${sha:0:12}"
case_ "no ref refused"          bad workflows/a.yml "uses: actions/checkout"
case_ "docker tag refused"      bad workflows/a.yml "uses: docker://alpine:latest"
case_ "docker digest accepted"  ok  workflows/a.yml "uses: docker://alpine@sha256:$(printf 'a%.0s' {1..64})"
case_ ".yaml file scanned"      bad workflows/a.yaml "uses: actions/checkout@v4"
case_ "composite action scanned" bad actions/x/action.yml "uses: actions/checkout@v4"
case_ "quoted full sha accepted" ok  workflows/a.yml "uses: \"a/b@$sha\""
case_ "spaced uses key scanned"  bad workflows/a.yml "uses : actions/cache@v4"
case_ "local-only scan ok"       ok  workflows/a.yml "uses: ./.github/actions/x"
rm -rf "${tmp:?}/root"; mkdir "$tmp/root"
if tests/action-pins.sh "$tmp/root" >/dev/null 2>&1; then
  echo "FAIL empty scan passed"; fail=$((fail + 1)); else pass=$((pass + 1)); fi

echo "action-pins-negative: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
