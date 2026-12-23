#!/bin/bash
# Guards for scripts/upgrade-rollback-lab.sh. Offline: no VM, image or registry.
set -euo pipefail
cd "$(dirname "$0")/.."
s=scripts/upgrade-rollback-lab.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL $1" >&2; exit 1; }
echo disk > "$tmp/disk"; echo key > "$tmp/key"
args=(--disk "$tmp/disk" --key "$tmp/key" --target-image example.invalid/os:next)

out=$("$s" --dry-run "${args[@]}" --out "$tmp/out")
grep -q "nothing started, nothing written" <<< "$out" || fail "dry-run plan"
[[ ! -e "$tmp/out" ]] || fail "dry run wrote output"
refused() { # refused <pattern> <args...>
  local pat=$1 rc=0; shift
  "$s" "$@" > "$tmp/log" 2>&1 || rc=$?
  if [[ $rc -ne 2 ]] || ! grep -q -- "$pat" "$tmp/log"; then fail "refusal: $pat (rc=$rc)"; fi
}
refused "are required" --dry-run
refused "unknown argument" --bogus
refused "needs a value" --disk
refused "not a readable file" --dry-run --disk "$tmp/none" --key "$tmp/key" --target-image x

# shellcheck disable=SC2016 # literal source text
{
# The registry and SSH forward stay on loopback, the disk is only a backing file.
grep -Fq -- '-p "127.0.0.1:$reg_port:5000"' "$s" || fail "registry is not loopback-only"
grep -Fq 'hostfwd=tcp:127.0.0.1:' "$s" || fail "SSH forward is not loopback-only"
grep -Fq -- '-b "$disk" -F qcow2' "$s" || fail "disk is not a backing file"
}
# Lab privilege must be explicit, never inherited from the shipped cloud policy.
python3 - <<'PY'
from pathlib import Path
import yaml
source = Path('scripts/upgrade-rollback-lab.sh').read_text()
seed = source.split('cat > "$scratch/user-data" <<SEED\n', 1)[1].split('\nSEED', 1)[0]
users = yaml.safe_load(seed)['users']
assert len(users) == 1 and users[0]['name'] == 'oxidation'
assert users[0]['sudo'] == ['ALL=(ALL) NOPASSWD:ALL']
assert users[0]['lock_passwd'] is True
PY
# Lab access must never reach the shipped image.
if grep -rnE 'upgrade-lab|10\.0\.2\.2' Containerfile rootfs; then fail "lab configuration in the shipped image"; fi
echo "upgrade-rollback-lab-check OK"
