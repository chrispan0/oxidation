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

kernel='' initrd='' cmdline='' cmdline_file='' os_release=''
stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
output=output/oxidation.efi
sign=false execute=false key='' cert=''

while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --dry-run) execute=false; shift ;;
    --execute) execute=true; shift ;;
    --sign) sign=true; shift ;;
    --kernel|--initrd|--cmdline|--cmdline-file|--os-release|--stub|--output|--key|--cert)
      [[ -n "${2:-}" ]] || usage_error "$1 needs a value"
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

[[ -z "$cmdline" || -z "$cmdline_file" ]] \
  || usage_error "--cmdline and --cmdline-file are mutually exclusive"

if $sign; then
  [[ -n "$key" && -n "$cert" ]] \
    || usage_error "--sign requires both --key FILE and --cert FILE"
fi
if [[ -n "$key" || -n "$cert" ]] && ! $sign; then
  usage_error "--key/--cert given without --sign; refusing to touch key material"
fi

# Locate ukify under either name; absence is fatal only for --execute.
ukify=
for candidate in systemd-ukify ukify; do
  if command -v "$candidate" >/dev/null 2>&1; then ukify=$candidate; break; fi
done
sbsign_bin=
command -v sbsign >/dev/null 2>&1 && sbsign_bin=sbsign

# In execute mode every input must exist before we run anything.
if $execute; then
  [[ -n "$kernel" ]] || usage_error "--execute requires --kernel FILE"
  [[ -n "$initrd" ]] || usage_error "--execute requires --initrd FILE"
  for f in "$kernel" "$initrd" "$stub" ${cmdline_file:+"$cmdline_file"} \
           ${os_release:+"$os_release"}; do
    [[ -f "$f" && -r "$f" ]] || usage_error "cannot read input file: $f"
  done
  [[ -n "$ukify" ]] || usage_error \
    "systemd-ukify/ukify not found; install systemd-ukify (EL10) or run --dry-run"
  if $sign; then
    [[ -f "$key" && -r "$key" ]] || usage_error "cannot read signing key: $key"
    [[ -f "$cert" && -r "$cert" ]] || usage_error "cannot read certificate: $cert"
    # Refuse keys inside the repo tree: they must never be committable.
    repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
    key_abs=$(cd -- "$(dirname -- "$key")" && pwd)/$(basename -- "$key")
    case "$key_abs" in
      "$repo"/*) usage_error "signing key is inside the repo ($key_abs); move it out — keys are never committed" ;;
    esac
  fi
fi

# Assemble the ukify command as an array so dry-run printing is exact.
cmd=("${ukify:-systemd-ukify}" build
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
  note "Tool check: ukify=${ukify:-NOT FOUND} sbsign=${sbsign_bin:-NOT FOUND}"
  note "Would run:"
  print_cmd "${cmd[@]}"
  if $sign; then
    note "Signing: via ukify flags above (key path shown, contents never read in dry-run)."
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
  note "Signed UKI built. Verify before use:"
  note "  scripts/verify-secure-boot.sh --cert $cert $output"
else
  note "Unsigned UKI built (NOT bootable under Secure Boot without MOK/db trust)."
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -- "$output"
fi
