#!/bin/bash
# Read-only Secure Boot verification for Oxidation hosts/artifacts.
#
# Checks (each skipped cleanly if its tool is absent):
#   - Secure Boot state via mokutil --sb-state (efivar fallback when mokutil
#     is not installed)
#   - Enrolled MOK certificates via mokutil --list-enrolled (informational)
#   - PE signature of each FILE argument via sbverify --cert CERT
#     (requires --cert). pesign -S output is a listing only and is never
#     treated as verification.
# This script never modifies firmware variables, MOK, or the ESP, and
# never claims an artifact is Oxidation-signed: it reports exactly what
# the tools verify. See docs/secure-boot.md.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: scripts/verify-secure-boot.sh [--cert CERT.crt] [--strict |
         --require-secure-boot | --require-verified] [--] [FILE.efi ...]

With no FILE arguments, reports host Secure Boot state only.
With FILE arguments and --cert, verifies each file's signature against
CERT with sbverify. Only a passing sbverify counts as verified; the
pesign -S listing is informational, and a pesign failure on a supplied
file is a failure. Without --cert, files are reported UNVERIFIED.

Default mode is report-only for host state: Secure Boot disabled or
unknown does not change the exit status.

Strict flags (fail closed):
  --require-secure-boot  exit 1 unless Secure Boot state is positively
                         "enabled" (disabled, unknown, or unreadable fail)
  --require-verified     needs --cert; exit 1 unless at least one FILE is
                         given and every FILE verifies with sbverify
  --strict               both of the above

Exit status: 0 if no check failed, 1 if any check failed (including a
requested verification that could not be performed), 2 on usage error.
Verification success is only ever PASS lines from sbverify.
HELP
}

usage_error() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

cert=
cert_seen=0
req_sb=0
req_ver=0
files=()
while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --cert)
      (( cert_seen == 0 )) || usage_error "--cert given more than once"
      [[ -n "${2:-}" ]] || usage_error "--cert needs a path"
      [[ "$2" != -* ]] || usage_error "--cert value looks like an option: $2"
      cert=$2; cert_seen=1; shift 2 ;;
    --require-secure-boot) req_sb=1; shift ;;
    --require-verified) req_ver=1; shift ;;
    --strict) req_sb=1; req_ver=1; shift ;;
    --) shift; while (( $# )); do files+=("$1"); shift; done ;;
    -*) usage_error "unknown flag: $1 (see --help)" ;;
    *) files+=("$1"); shift ;;
  esac
done

if (( req_ver )) && [[ -z "$cert" ]]; then
  usage_error "--require-verified/--strict needs --cert"
fi
if [[ -n "$cert" ]]; then
  [[ -f "$cert" && -r "$cert" && -s "$cert" ]] \
    || usage_error "certificate is not a readable non-empty regular file: $cert"
fi
for f in ${files[@]+"${files[@]}"}; do
  [[ -f "$f" && -r "$f" && -s "$f" ]] \
    || usage_error "not a readable non-empty regular file: $f"
done

fail=0
sb=unknown   # enabled | disabled | unknown; only a successful read sets it

# --- Host Secure Boot state -------------------------------------------
if command -v mokutil >/dev/null 2>&1; then
  printf 'Secure Boot state (mokutil): '
  if out=$(mokutil --sb-state 2>&1); then
    printf '%s\n' "$out"
    case "${out%%$'\n'*}" in
      'SecureBoot enabled') sb=enabled ;;
      'SecureBoot disabled') sb=disabled ;;
    esac
  else
    printf 'unavailable (%s)\n' "$out"
  fi
  printf 'Enrolled MOKs (mokutil --list-enrolled):\n'
  if out=$(mokutil --list-enrolled 2>&1); then
    if [[ -n "$out" ]]; then printf '%s\n' "$out"; else printf '  (none)\n'; fi
  else
    printf '  unavailable (%s)\n' "$out"
  fi
else
  # efivar fallback: SecureBoot variable, last byte 1 = enabled.
  sb_var=$(compgen -G '/sys/firmware/efi/efivars/SecureBoot-*' | head -n1 || true)
  if [[ -n "${sb_var:-}" && -r "$sb_var" ]]; then
    last=$(od -An -tu1 -- "$sb_var" | awk '{print $NF}')
    if [[ "$last" == "1" ]]; then
      sb=enabled
      printf 'Secure Boot state (efivar): enabled\n'
    else
      [[ "$last" == "0" ]] && sb=disabled
      printf 'Secure Boot state (efivar): disabled (value %s)\n' "${last:-unknown}"
    fi
  else
    printf 'SKIP: mokutil not found and no readable SecureBoot efivar (not a UEFI boot?)\n'
  fi
fi
if (( req_sb )) && [[ "$sb" != enabled ]]; then
  printf 'FAIL: Secure Boot state is %s; strict mode requires enabled\n' "$sb"
  fail=1
fi

# --- Artifact signature checks ----------------------------------------
verified=0
ran=0   # file checks actually executed (sbverify run or pesign listed)
for f in ${files[@]+"${files[@]}"}; do
  if [[ -n "$cert" ]]; then
    if command -v sbverify >/dev/null 2>&1; then
      ran=$((ran + 1))
      if sbverify --cert "$cert" -- "$f" >/dev/null 2>&1; then
        printf 'PASS: %s signature verifies against %s (sbverify)\n' "$f" "$cert"
        verified=$((verified + 1))
      else
        printf 'FAIL: %s does NOT verify against %s (sbverify)\n' "$f" "$cert"
        fail=1
      fi
    else
      # pesign cannot substitute: it lists signatures, it does not verify.
      printf 'FAIL: sbverify not found; cannot verify %s against %s\n' "$f" "$cert"
      fail=1
    fi
  else
    printf 'UNVERIFIED: %s (no --cert given; signature not checked)\n' "$f"
  fi
  if command -v pesign >/dev/null 2>&1; then
    if out=$(pesign -S -i "$f" 2>&1); then
      ran=$((ran + 1))
      printf 'Signatures in %s (pesign -S, listing only, not verification):\n' "$f"
      printf '%s\n' "$out" | while IFS= read -r line; do printf '  %s\n' "$line"; done
    else
      printf 'FAIL: pesign could not list signatures in %s: %s\n' "$f" "$out"
      fail=1
    fi
  fi
done

if (( ${#files[@]} )); then
  printf 'Verified %d of %d file(s) with sbverify.\n' "$verified" "${#files[@]}"
  if (( ran == 0 )); then
    printf 'FAIL: no sbverify/pesign available; no file check could be performed\n'
    fail=1
  fi
fi
if (( req_ver )); then
  if (( ${#files[@]} == 0 )); then
    printf 'FAIL: strict mode requires at least one FILE to verify\n'
    fail=1
  elif (( verified != ${#files[@]} )); then
    printf 'FAIL: strict mode requires every file verified by sbverify\n'
    fail=1
  fi
fi

exit "$fail"
