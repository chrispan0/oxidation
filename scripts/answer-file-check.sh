#!/usr/bin/env bash
# Validate an Oxidation answer file. Read-only; installs nothing.
set -euo pipefail
f="${1:?usage: answer-file-check.sh <answer-file.yaml>}"
[ -f "$f" ] || { echo "FAIL: no such file: $f" >&2; exit 1; }
fail=0
need() { grep -Eq "$1" "$f" || { echo "FAIL: missing $2" >&2; fail=1; }; }
need '^oxidation:' 'oxidation: root'
need '^[[:space:]]+version:[[:space:]]+1$' 'version: 1'
need '^[[:space:]]+hostname:[[:space:]]+[^[:space:]]+' 'hostname'
need '^[[:space:]]+disk:[[:space:]]+/dev/' 'install.disk'
need '^[[:space:]]+ssh_authorized_keys:' 'admin.ssh_authorized_keys'
need '^[[:space:]]+reboot:[[:space:]]+(never|window|manual)$' 'updates.reboot choice'
# Secrets never belong in an answer file.
if grep -Eiq '^[[:space:]]*(password|auth_?key|token):[[:space:]]*[^[:space:]#]' "$f" \
   && ! grep -Eq 'password_login:' "$f"; then
  echo "FAIL: plaintext secret field present" >&2; fail=1
fi
if grep -Eq 'tskey-|BEGIN [A-Z ]*PRIVATE KEY' "$f"; then
  echo "FAIL: embedded credential material" >&2; fail=1
fi
[ "$fail" -eq 0 ] && echo "OK: $f"
exit "$fail"
