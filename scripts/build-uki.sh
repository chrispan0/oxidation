#!/bin/bash
# Build (and optionally sign) an Oxidation Unified Kernel Image (UKI).
#
# Status: guarded tooling for the phase-2 design in docs/secure-boot.md.
# No Oxidation Secure Boot key exists yet and nothing built by this
# script is a shipped/signed artifact. Dry-run is the DEFAULT: it prints
# the exact ukify/sbsign commands and checks inputs/tools without
# writing a UKI or touching any key. Signing requires --sign plus
# explicit --key/--cert paths; this script never generates keys, never
# enrolls MOKs, and never writes to the ESP.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: scripts/build-uki.sh [options]

Dry-run by default: prints commands, writes nothing, reads no key material.
Pass --execute to actually build; add --sign to sign (needs --key/--cert).

Options:
  --kernel FILE     Kernel image (vmlinuz).            [required to build]
  --initrd FILE     Initramfs image.                   [required to build]
  --cmdline TEXT    Kernel command line string.
  --cmdline-file F  Kernel command line from file (mutually exclusive).
  --os-release F    os-release file to embed.
  --stub FILE       systemd-stub EFI binary
                    (default: /usr/lib/systemd/boot/efi/linuxx64.efi.stub).
  --output FILE     Output UKI path (default: output/oxidation.efi).
  --sign            Sign with sbsign/ukify after building.
  --key FILE        Secure Boot private key (PEM). Only read with
                    --execute --sign. Never commit this file.
  --cert FILE       Secure Boot certificate (PEM).
  --execute         Actually run the build (default is dry-run).
  --dry-run         Explicit dry-run (the default).
  -h, --help        Show this help.

Tools: systemd-ukify (or ukify) to build; sbsign (sbsigntools) to sign
an already-built UKI. Missing tools are reported, never auto-installed.
HELP
}

usage_error() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
note() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }

kernel='' initrd='' cmdline='' cmdline_file='' os_release=''
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
output=output/oxidation.efi
sign=false execute=false key='' cert=''
declare -A seen=()

record_option() {
  [[ ! ${seen[$1]+set} ]] || usage_error "duplicate option: $1"
  seen[$1]=1
}

while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --dry-run|--execute|--sign)
      record_option "$1"
      case "$1" in
        --execute) execute=true ;;
        --sign) sign=true ;;
      esac
      shift
      ;;
    --kernel|--initrd|--cmdline|--cmdline-file|--os-release|--stub|--output|--key|--cert)
      record_option "$1"
      [[ -n "${2:-}" ]] || usage_error "$1 needs a value"
      case "$2" in
        --*) usage_error "$1 value looks like an option: $2" ;;
      esac
      case "$1" in
        --kernel) kernel=$2 ;;
        --initrd) initrd=$2 ;;
        --cmdline) cmdline=$2 ;;
        --cmdline-file) cmdline_file=$2 ;;
        --os-release) os_release=$2 ;;
        --stub) stub=$2 ;;
        --output) output=$2 ;;
        --key) key=$2 ;;
        --cert) cert=$2 ;;
      esac
      shift 2
      ;;
    *) usage_error "unknown argument: $1 (see --help)" ;;
  esac
done

[[ ! ${seen[--execute]+set} || ! ${seen[--dry-run]+set} ]] \
  || usage_error "--execute and --dry-run are mutually exclusive"
[[ -z "$cmdline" || -z "$cmdline_file" ]] \
  || usage_error "--cmdline and --cmdline-file are mutually exclusive"

if $sign; then
  [[ -n "$key" && -n "$cert" ]] \
    || usage_error "--sign requires both --key FILE and --cert FILE"
fi
if [[ -n "$key" || -n "$cert" ]] && ! $sign; then
  usage_error "--key/--cert given without --sign; refusing to touch key material"
fi

# Names are matched only when directly followed by '=' so root=UUID=,
# console=, rd.luks.uuid= and rd.luks.key=<path> stay allowed.
secret_assignment='(^|[^[:alnum:]])(password|passwd|passphrase|secret|token|(api|access|auth|private|secret|signing)[-_.]?(key|token|secret))='
# ukify also interprets an @path supplied through --cmdline as a file.
if [[ "$cmdline" == @?* ]]; then
  cmdline_file=${cmdline#@}
  cmdline=''
elif [[ ${cmdline,,} =~ $secret_assignment ]]; then
  usage_error "kernel command line contains a secret assignment and is world-readable in the UKI"
fi

[[ ! -d "$output" ]] || usage_error "output is a directory: $output"
for f in "$kernel" "$initrd" "$stub" "$cmdline_file" "$os_release" "$key" "$cert"; do
  [[ -n "$f" ]] || continue
  if [[ "$output" == "$f" || "$output" -ef "$f" ]]; then
    usage_error "output aliases an input file: $f"
  fi
done

# Locate ukify under either name; absence is fatal only for --execute.
ukify=
for candidate in systemd-ukify ukify; do
  if command -v "$candidate" >/dev/null 2>&1; then ukify=$candidate; break; fi
done
sbsign_bin=
command -v sbsign >/dev/null 2>&1 && sbsign_bin=sbsign

# In execute mode every input must exist before we run anything.
if $execute; then
  output_path=$(realpath -ms -- "$output") || usage_error "cannot resolve output path: $output"
  output_target=$(realpath -m -- "$output") || usage_error "cannot resolve output path: $output"
  parent_target=$(dirname -- "$output_target")
  for path in "$output" "$output_path" "$output_target"; do
    case "${path,,}" in
      /boot/efi|/boot/efi/*|/efi|/efi/*) usage_error "output is an ESP path: $output" ;;
    esac
  done
  if command -v findmnt >/dev/null 2>&1; then
    # Resolved parent, or its nearest existing ancestor when not yet created.
    probe=$parent_target
    while [[ ! -d "$probe" && "$probe" != / ]]; do probe=$(dirname -- "$probe"); done
    fstype=$(findmnt -no FSTYPE --target "$probe" 2>/dev/null || true)
    [[ "$fstype" != "vfat" ]] \
      || usage_error "output is on a vfat filesystem (mounted ESP?): $output"
  fi
  # -L catches a dangling symlink, which -e reports as absent.
  [[ ! -e "$output" && ! -L "$output" ]] \
    || usage_error "output already exists (refusing to overwrite/stale-check): $output"
  [[ -n "$kernel" ]] || usage_error "--execute requires --kernel FILE"
  [[ -n "$initrd" ]] || usage_error "--execute requires --initrd FILE"
  for f in "$kernel" "$initrd" "$stub" ${cmdline_file:+"$cmdline_file"} \
           ${os_release:+"$os_release"}; do
    [[ -f "$f" && -r "$f" && -s "$f" ]] \
      || usage_error "input is not a readable non-empty regular file: $f"
  done
  [[ -n "$ukify" ]] || usage_error \
    "systemd-ukify/ukify not found; install systemd-ukify (EL10) or run --dry-run"
  if $sign; then
    [[ -f "$key" && -r "$key" && -s "$key" ]] || usage_error "cannot read signing key: $key"
    [[ -f "$cert" && -r "$cert" && -s "$cert" ]] || usage_error "cannot read certificate: $cert"
    # Signed builds are verified after building; do not build what we cannot check.
    command -v sbverify >/dev/null 2>&1 \
      || usage_error "sbverify (sbsigntools) not found; --execute --sign verifies the result"
    [[ ! "$key" -ef "$cert" ]] || usage_error "signing key and certificate alias each other"
    # Check both the supplied path and its target for keys in the repo.
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
    key_path=$(realpath -ms -- "$key") || usage_error "cannot resolve signing key path: $key"
    key_target=$(realpath -e -- "$key") || usage_error "cannot resolve signing key path: $key"
    for path in "$key_path" "$key_target"; do
      case "$path" in
        "$repo"/*) usage_error "signing key is inside the repo ($path); move it out — keys are never committed" ;;
      esac
    done
    key_mode=$(stat -Lc '%a' -- "$key") || usage_error "cannot check signing key permissions: $key"
    if (( 8#$key_mode & 077 )); then
      usage_error "signing key is accessible to group or others (mode $key_mode); chmod 600: $key"
    fi
  fi
  if [[ -n "$cmdline_file" ]]; then
    cmdline_check_path=$cmdline_file
    [[ "$cmdline_check_path" != - ]] || cmdline_check_path=./-
    match_status=0
    LC_ALL=C grep -aiE -- "$secret_assignment" "$cmdline_check_path" >/dev/null || match_status=$?
    case "$match_status" in
      0) usage_error "kernel command line file contains a secret assignment and is world-readable in the UKI" ;;
      1) ;;
      *) usage_error "cannot check kernel command line file: $cmdline_file" ;;
    esac
  elif [[ -z "$cmdline" ]]; then
    warn "no kernel command line supplied; the UKI will use the stub default or have no embedded command line"
  fi
fi

# Assemble the ukify command as an array so dry-run printing is exact.
cmd=("${ukify:-systemd-ukify}" --config=/dev/null build
     "--linux=${kernel:-<vmlinuz>}"
     "--initrd=${initrd:-<initramfs.img>}"
     "--stub=$stub"
     "--output=$output")
[[ -n "$cmdline" ]] && cmd+=("--cmdline=$cmdline")
[[ -n "$cmdline_file" ]] && cmd+=("--cmdline=@$cmdline_file")
[[ -n "$os_release" ]] && cmd+=("--os-release=@$os_release")
if $sign; then
  cmd+=("--secureboot-private-key=$key" "--secureboot-certificate=$cert")
fi

print_cmd() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

if ! $execute; then
  note "DRY RUN: no UKI will be built, no key material read, nothing written."
  note "Tool check: ukify=${ukify:-NOT FOUND} sbsign=${sbsign_bin:-NOT FOUND} sbverify=$(command -v sbverify >/dev/null 2>&1 && echo sbverify || echo 'NOT FOUND (required for --execute --sign)')"
  note "Would run:"
  print_cmd "${cmd[@]}"
  if $sign; then
    note "Signing: via ukify flags above (key path shown, contents never read in dry-run)."
    note "After building, --execute --sign runs sbverify --cert and quarantines the output as .unverified on failure."
    note "Alternative post-sign: sbsign --key <key> --cert <cert> --output <signed.efi> $output"
  else
    note "Signing: none (unsigned UKI). Add --sign --key FILE --cert FILE to sign."
  fi
  note "Re-run with --execute to build. See docs/secure-boot.md for key rules."
  exit 0
fi

mkdir -p -- "$(dirname -- "$output")"
note "Building UKI: $output"
print_cmd "${cmd[@]}"
"${cmd[@]}"
[[ -f "$output" ]] || { printf 'ERROR: ukify reported success but %s is missing\n' "$output" >&2; exit 1; }

if $sign; then
  if sbverify --cert "$cert" -- "$output" >/dev/null 2>&1; then
    note "UKI built and sbverify confirms its signature against $cert."
    note "This does not prove firmware/MOK trust or boot success. Re-check:"
    note "  scripts/verify-secure-boot.sh --require-verified --cert $cert $output"
  else
    # Fail closed: an unverified "signed" UKI must not keep a bootable name.
    quarantine=$output.unverified
    if [[ -e "$quarantine" || -L "$quarantine" ]]; then
      # Never overwrite an earlier quarantined artifact.
      rm -f -- "$output"; where="removed (quarantine path already existed)"
    elif mv -T -- "$output" "$quarantine"; then
      where="moved to $quarantine"
    else
      rm -f -- "$output"; where="removed"
    fi
    printf 'ERROR: signed build FAILED verification (sbverify --cert %s); output %s. Do not use it.\n' \
      "$cert" "$where" >&2
    exit 1
  fi
else
  note "Unsigned UKI built (NOT bootable under Secure Boot without MOK/db trust)."
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -- "$output"
fi
