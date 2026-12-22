#!/bin/bash
# Checks for scripts/upgrade-rollback-test.sh with no real guest: dry-run
# plan, refusals, the --mock state machine with every injected failure, and
# the --check/--apply SSH path against a fake ssh. Offline, under a minute.
set -euo pipefail
cd "$(dirname "$0")/.."

s=scripts/upgrade-rollback-test.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }

# t <label> <want-rc> <grep-pattern> -- command...  (stdout+stderr in $tmp/out)
t() {
  local label=$1 want=$2 pat=$3 rc=0; shift 4
  "$@" > "$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$want" ]; then bad "$label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"
  elif ! grep -Eq -- "$pat" "$tmp/out"; then bad "$label: output lacks /$pat/"; sed 's/^/  /' "$tmp/out"
  else ok "$label"; fi
}
has() { if grep -Eq -- "$2" "$3"; then ok "$1"; else bad "$1: no /$2/ in $3"; fi; }

# ---- help and dry run ----
t "--help" 0 "^Usage: scripts/upgrade-rollback-test.sh" -- "$s" --help
for want in --dry-run --mock --check --apply --allow-remote --i-understand-this-reboots-the-guest "Exit codes" "3  a human must look"; do
  has "--help documents $want" "$want" "$tmp/out"
done
t "default is a dry run" 0 "^Dry run .*no guest contacted, nothing written" -- "$s"
t "dry run fills in the plan" 0 "bootc switch --transport oci /var/next" -- \
  "$s" --dry-run --host 127.0.0.1 --port 2223 --user oxidation --target /var/next --transport oci --log-dir "$tmp/dry"
for want in "1\. baseline" "2\. stage" "3\. reboot" "4\. verify" "5\. rollback" "6\. reboot" "7\. verify.*baseline" "Health gate: .*Enforcing"; do
  has "plan has /$want/" "$want" "$tmp/out"
done
if [ -e "$tmp/dry" ]; then bad "dry run writes nothing"; else ok "dry run writes nothing"; fi

# ---- fake ssh: runs the remote script against the harness's own guest stub ----
mkdir -p "$tmp/bin" "$tmp/gbin"
sed -n "/<<'STUB'\$/,/^STUB\$/p" "$s" | sed '1d;$d' > "$tmp/gbin/stub"
chmod +x "$tmp/gbin/stub"
for c in cat id sudo getenforce systemctl rpm-ostree bootc oxpkg; do ln -s stub "$tmp/gbin/$c"; done
cat > "$tmp/bin/ssh" <<'FAKE'
#!/bin/bash
printf '%s\n' "$@" >> "$FAKE/argv"
[ ! -e "$FAKE/guest/down" ] || exit 255
exec /usr/bin/env -i PATH="$FAKE/gbin" MOCK="$FAKE/guest" /bin/sh -s
FAKE
chmod +x "$tmp/bin/ssh"
new_guest() { # new_guest [failure case]
  rm -rf "$tmp/guest" "$tmp/argv"; mkdir "$tmp/guest"; : > "$tmp/argv"
  local f
  for f in staged queued other; do echo > "$tmp/guest/$f"; done
  echo base > "$tmp/guest/booted"; echo 0 > "$tmp/guest/boots"
  echo "${1:-}" > "$tmp/guest/fail"; echo example.invalid/os:next > "$tmp/guest/target"
}
echo THROWAWAY-KEY-CONTENT > "$tmp/key"
real=(env FAKE="$tmp" PATH="$tmp/bin:$PATH" "$s")
conn=(--host 127.0.0.1 --port 2223 --user oxidation --identity "$tmp/key")
yes=--i-understand-this-reboots-the-guest
img=example.invalid/os:next
new_guest

# ---- refusals: all exit 2 before any ssh ----
t "unknown argument" 2 "unknown argument" -- "$s" --bogus
t "two modes" 2 "choose one mode" -- "$s" --mock --apply
t "missing value" 2 "needs a value" -- "$s" --host
t "--apply without a host" 2 "requires --host" -- "${real[@]}" --apply --target "$img" "$yes"
for drop in 0 2 4 6; do
  t "--apply without ${conn[drop]}" 2 "requires --host" -- \
    "${real[@]}" --apply "${conn[@]:0:drop}" "${conn[@]:drop+2}" --target "$img" "$yes"
done
t "--check without a host" 2 "requires --host" -- "${real[@]}" --check
t "--apply without --target" 2 "requires --target" -- "${real[@]}" --apply "${conn[@]}" "$yes"
t "--apply without confirmation" 2 "reboots the guest twice" -- "${real[@]}" --apply "${conn[@]}" --target "$img"
remote=(--host 192.0.2.1 --port 22 --user oxidation --identity "$tmp/key")
t "remote --apply without --allow-remote" 2 "not loopback" -- "${real[@]}" --apply "${remote[@]}" --target "$img" "$yes"
t "remote --check without --allow-remote" 2 "not loopback" -- "${real[@]}" --check "${remote[@]}"
t "missing identity file" 2 "not a readable file" -- "${real[@]}" --check --host 127.0.0.1 --port 1 --user a --identity "$tmp/none"
t "option-like host" 2 "invalid --host" -- "$s" --host -oProxyCommand=x
t "shell in target" 2 "invalid --target" -- "$s" --target 'a;reboot'
t "shell in user" 2 "invalid --user" -- "$s" --user 'a b'
t "bad port" 2 "must be 1-65535" -- "$s" --port 70000
t "bad digest" 2 "expect-digest must be" -- "$s" --expect-digest sha256:abc
t "bad timeout" 2 "positive whole seconds" -- "$s" --reboot-timeout 0
t "bad transport" 2 "unsupported --transport" -- "$s" --transport ftp
t "transport with upgrade" 2 "only applies to" -- "$s" --stage-with upgrade --transport oci
t "unknown mock case" 2 "unknown --mock-fail" -- "$s" --mock --mock-fail nope
t "--mock-fail outside mock" 2 "requires --mock" -- "$s" --mock-fail no-root
mkdir "$tmp/used"; echo keep > "$tmp/used/file"
t "used log dir" 2 "must be new or empty" -- "$s" --mock --log-dir "$tmp/used"
has "used log dir untouched" '^keep$' "$tmp/used/file"
if [ -s "$tmp/argv" ]; then bad "no refusal reached ssh"; else ok "no refusal reached ssh"; fi

# ---- mock state machine ----
t "mock passes" 0 "result=pass mode=mock \(stub guest; proves nothing" -- "$s" --mock --log-dir "$tmp/m"
r=$tmp/m/result.txt
a=$(printf '%064d' 0 | tr 0 a) b=$(printf '%064d' 0 | tr 0 b)
has "mock result=pass" '^result=pass$' "$r"
has "mock records baseline" "^baseline_checksum=$a\$" "$r"
has "mock records the upgrade" "^upgraded_checksum=$b\$" "$r"
has "mock returns to baseline" "^final_checksum=$a\$" "$r"
has "mock result is labelled" '^scope=stub guest' "$r"
for f in baseline.state stage.log staged.state upgraded.state rollback.log final.state; do
  if [ -s "$tmp/m/$f" ]; then ok "evidence $f"; else bad "evidence $f"; fi
done
t "mock --stage-with upgrade" 0 "stage: oxpkg update --apply" -- "$s" --mock --stage-with upgrade
t "mock matching digest" 0 "result=pass" -- "$s" --mock --expect-digest "sha256:$b"
t "mock wrong digest" 3 "still pending" -- "$s" --mock --expect-digest "sha256:$a"

# m <case> <rc> <result> <reason pattern>
m() {
  t "mock $1 exits $2" "$2" "result=$3 .*$4" -- "$s" --mock --mock-fail "$1" --log-dir "$tmp/f-$1"
  has "mock $1 result file" "^exit_code=$2\$" "$tmp/f-$1/result.txt"
}
m no-root 2 inconclusive "no root"
m unhealthy-baseline 2 inconclusive "failed units: mock.service"
m permissive-baseline 2 inconclusive "SELinux is 'Permissive'"
m already-staged 2 inconclusive "already pending"
for c in no-root unhealthy-baseline permissive-baseline already-staged; do
  if [ -e "$tmp/f-$c/stage.log" ]; then bad "$c refused before staging"; else ok "$c refused before staging"; fi
done
m upgrade-noop 1 fail "no new deployment was staged"
m upgrade-refused 1 fail "nothing is staged"
m upgrade-not-booted 1 fail "did not change the booted deployment"
m upgrade-no-return 3 inconclusive "after the upgrade"
m unhealthy-upgrade 1 fail "rolled back to the baseline"
has "unhealthy upgrade ends on baseline" "^final_checksum=$a\$" "$tmp/f-unhealthy-upgrade/result.txt"
m rollback-refused 3 fail "rollback --apply failed"
has "exit 3 asks for a human" "A HUMAN MUST LOOK" "$tmp/out"
m rollback-not-returned 3 fail "did not return to the baseline"
m rollback-no-return 3 inconclusive "after the rollback"
m unhealthy-rollback 3 fail "back on the baseline but unhealthy"

# ---- SSH path through the fake ssh ----
t "--check passes on a ready guest" 0 "result=pass mode=check \(preflight only" -- "${real[@]}" --check "${conn[@]}" --log-dir "$tmp/c"
has "--check did not reboot" '^0$' "$tmp/guest/boots"
has "--check staged nothing" '^$' "$tmp/guest/staged"
for o in BatchMode=yes PasswordAuthentication=no IdentityAgent=none; do has "ssh gets $o" "^$o\$" "$tmp/argv"; done
new_guest no-root
t "--check refuses a guest without root" 2 "passwordless sudo" -- "${real[@]}" --check "${conn[@]}" --log-dir "$tmp/c2"
t "--apply refuses a guest without root" 2 "passwordless sudo" -- "${real[@]}" --apply "${conn[@]}" --target "$img" "$yes" --log-dir "$tmp/a2"
has "refused --apply did not reboot" '^0$' "$tmp/guest/boots"
new_guest; : > "$tmp/guest/down"
t "unreachable guest" 2 "guest unreachable" -- "${real[@]}" --check "${conn[@]}" --log-dir "$tmp/c3"
new_guest
t "--apply runs the full sequence" 0 "result=pass mode=apply" -- "${real[@]}" --apply "${conn[@]}" --target "$img" "$yes" --log-dir "$tmp/a"
has "--apply rebooted twice" '^2$' "$tmp/guest/boots"
has "--apply ended on the baseline" '^base$' "$tmp/guest/booted"
if grep -rq "THROWAWAY-KEY-CONTENT" "$tmp/a"; then bad "evidence has no key material"; else ok "evidence has no key material"; fi
new_guest
t "remote --check with --allow-remote" 0 "result=pass" -- "${real[@]}" --check --allow-remote "${remote[@]}" --log-dir "$tmp/c4"
has "remote host key must be known" '^StrictHostKeyChecking=yes$' "$tmp/argv"

echo "upgrade-rollback-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
