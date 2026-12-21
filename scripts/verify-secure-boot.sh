#!/bin/bash
# Read-only Secure Boot verification for Oxidation hosts/artifacts.
#
# Checks (each skipped cleanly if its tool is absent):
#   - Secure Boot state via mokutil --sb-state (efivar fallback)
#   - Enrolled MOK certificates via mokutil --list-enrolled
#   - PE signature of each FILE argument via sbverify --cert CERT
#     (requires --cert) and/or pesign -S listing
# This script never modifies firmware variables, MOK, or the ESP, and
# never claims an artifact is Oxidation-signed: it reports exactly what
# the tools verify. See docs/secure-boot.md.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: scripts/verify-secure-boot.sh [--cert CERT.crt] [FILE.efi ...]

With no FILE arguments, reports host Secure Boot state only.
With FILE arguments and --cert, verifies each file's signature against
CERT with sbverify; pesign signature listing is shown when available.

Exit status: 0 if every performed check passed, 1 if any check failed,
2 on usage error. Missing tools are reported as SKIP, not failure,
unless a requested verification could not be performed at all.
HELP
}

usage_error() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

cert=
files=()
while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --cert)
      [[ -n "${2:-}" ]] || usage_error "--cert needs a path"
      cert=$2; shift 2 ;;
    --) shift; while (( $# )); do files+=("$1"); shift; done ;;
    -*) usage_error "unknown flag: $1 (see --help)" ;;
    *) files+=("$1"); shift ;;
  esac
done

if [[ -n "$cert" ]]; then
  [[ -f "$cert" && -r "$cert" ]] || usage_error "cannot read certificate: $cert"
fi
for f in ${files[@]+"${files[@]}"}; do
  [[ -f "$f" && -r "$f" ]] || usage_error "cannot read file: $f"
done

fail=0
performed=0

# --- Host Secure Boot state -------------------------------------------
if command -v mokutil >/dev/null 2>&1; then
  performed=1
  printf 'Secure Boot state (mokutil): '
  if out=$(mokutil --sb-state 2>&1); then
    printf '%s\n' "$out"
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
    performed=1
    last=$(od -An -tu1 -- "$sb_var" | awk '{print $NF}')
    if [[ "$last" == "1" ]]; then
      printf 'Secure Boot state (efivar): enabled\n'
    else
      printf 'Secure Boot state (efivar): disabled (value %s)\n' "${last:-unknown}"
    fi
  else
    printf 'SKIP: mokutil not found and no readable SecureBoot efivar (not a UEFI boot?)\n'
  fi
fi

# --- Artifact signature checks ----------------------------------------
for f in ${files[@]+"${files[@]}"}; do
  checked=false
  if [[ -n "$cert" ]]; then
    if command -v sbverify >/dev/null 2>&1; then
      checked=true; performed=1
      if sbverify --cert "$cert" -- "$f" >/dev/null 2>&1; then
        printf 'PASS: %s signature verifies against %s (sbverify)\n' "$f" "$cert"
      else
        printf 'FAIL: %s does NOT verify against %s (sbverify)\n' "$f" "$cert"
        fail=1
      fi
    else
      printf 'SKIP: sbverify not found; cannot verify %s against %s\n' "$f" "$cert"
    fi
  fi
  if command -v pesign >/dev/null 2>&1; then
    checked=true; performed=1
    printf 'Signatures in %s (pesign -S):\n' "$f"
    if ! pesign -S -i "$f" 2>&1 | sed 's/^/  /'; then
      printf '  (pesign could not list signatures)\n'
    fi
  fi
  if ! $checked; then
    printf 'SKIP: no sbverify/pesign available to check %s\n' "$f"
    if [[ -n "$cert" ]]; then
      # Caller explicitly asked for verification we cannot perform.
      fail=1
    fi
  fi
done

if (( performed == 0 )); then
  printf 'No checks could be performed on this machine.\n'
  # Host-state-only invocation on a non-UEFI box is not an error;
  # artifact verification that ran nothing is.
  (( ${#files[@]} == 0 )) || fail=1
fi

exit "$fail"
