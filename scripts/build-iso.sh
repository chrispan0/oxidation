#!/bin/bash
# Build an Anaconda installer ISO from a bootc image.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: scripts/build-iso.sh [--dry-run] [--kickstart FILE] [--output-dir DIR] [IMAGE]
Default image: localhost/oxidation:dev
Real builds require rootful Podman, a locally stored image, and >=20 GB free.
Dry-run prints the Podman command and config without invoking Podman or writing files.
Default output: output/bootiso/install.iso (output-arm64/ for arm64 images).
Dry-run uses the host architecture for the default output directory.
HELP
}

usage_error() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
dry_run=false
image=
kickstart=
outdir=
caller=$PWD
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
while (( $# )); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --dry-run) dry_run=true; shift ;;
    --kickstart|--output-dir)
      [[ -n "${2:-}" && "$2" != -* ]] || usage_error "$1 needs a path"
      if [[ "$1" == --kickstart ]]; then
        [[ -z "$kickstart" ]] || usage_error "--kickstart may only be given once"
        kickstart=$2
      else
        [[ -z "$outdir" ]] || usage_error "--output-dir may only be given once"
        outdir=$2
      fi
      shift 2
      ;;
    -*) usage_error "unknown flag $1" ;;
    *)
      [[ -z "$image" && -n "$1" ]] || usage_error "expected one image reference"
      image=$1
      shift
      ;;
  esac
done
image=${image:-localhost/oxidation:dev}

if [[ -n "$kickstart" ]]; then
  [[ -f "$kickstart" && -r "$kickstart" ]] || usage_error "cannot read Kickstart file: $kickstart"
  command -v python3 >/dev/null || usage_error "python3 is required to encode Kickstart in TOML"
  config=$(python3 - "$kickstart" "$dry_run" <<'PY'
import json
from pathlib import Path
import re
import sys

try:
    contents = Path(sys.argv[1]).read_bytes().decode("utf-8")
except (OSError, UnicodeError) as error:
    sys.exit(f"ERROR: cannot read Kickstart: {error}")
if sys.argv[2] != "true" and "AAAA...REPLACE-ME" in contents:
    sys.exit("ERROR: replace the example SSH key before building an ISO")
if "@@" in contents:
    sys.exit("ERROR: Kickstart contains unresolved placeholders (@@)")
# The ISO builder supplies its own ostreecontainer command for the local image.
# Remove the standalone renderer's source directive and keep its customizations.
generated = "# Oxidation OS Anaconda Kickstart template. Prefer the generated form."
if generated in contents.splitlines()[:2]:
    contents = re.sub(r"^ostreecontainer --url=[^\s]+ --transport=registry\r?\n", "", contents, count=1, flags=re.M)
if re.search(r"^[ \t]*ostreecontainer(?:\s|$)", contents, re.M):
    sys.exit("ERROR: omit ostreecontainer in custom Kickstart files; the ISO builder supplies it")

print("[customizations.installer.kickstart]")
print('contents = """')
# Encode each line as a basic string, retaining literal LF between lines.
# Every embedded quote and backslash is escaped, including triple quotes.
print("\n".join(json.dumps(line, ensure_ascii=False)[1:-1].replace("\x7f", r"\u007f")
                for line in contents.split("\n")), end='"""\n')
PY
  ) || exit 2
else
  config=$(cat <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
# Installer ISOs must never ship a known password.
TOML
  )
fi

if "$dry_run"; then
  arch=$(uname -m)
else
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: bootc-image-builder needs rootful podman." >&2
    exit 1
  fi
  arch=$(podman image inspect "$image" --format '{{.Architecture}}' 2>/dev/null) || {
    echo "ERROR: image $image not in rootful storage. Build/load it first." >&2
    exit 1
  }
fi
case "$arch" in
  amd64|x86_64) default_outdir=output ;;
  arm64|aarch64) default_outdir=output-arm64 ;;
  *) echo "ERROR: unsupported architecture: $arch" >&2; exit 1 ;;
esac
if [[ -z "$outdir" ]]; then
  outdir="$repo/$default_outdir"
elif [[ "$outdir" != /* ]]; then
  outdir="$caller/$outdir"
fi

[[ "$outdir" != *:* ]] || usage_error "--output-dir must not contain ':'"

cmd=(podman run --rm -it --privileged --pull=newer
  --security-opt label=type:unconfined_t
  -v "$outdir:/output"
  -v /var/lib/containers/storage:/var/lib/containers/storage
  quay.io/centos-bootc/bootc-image-builder:latest
  --type anaconda-iso --local --config /output/config.toml "$image")
if "$dry_run"; then
  printf 'Command:'
  printf ' %q' "${cmd[@]}"
  printf '\n\n%s\n%s\n' "$outdir/config.toml" "$config"
  exit 0
fi

# Check the destination filesystem even when the output directory is new.
disk_path=$outdir
until [[ -d "$disk_path" ]]; do disk_path=$(dirname -- "$disk_path"); done
free_gb=$(df -Pk -- "$disk_path" | awk 'NR==2 {print int($4/1024/1024)}')
echo "Free disk: ${free_gb} GB"
[[ "$free_gb" -ge 20 ]] || { echo "ERROR: need >=20 GB free (build budget), have ${free_gb} GB" >&2; exit 1; }

echo "Building anaconda-iso for arch=$arch into $outdir/"
mkdir -p -- "$outdir"
config_tmp=$(mktemp -- "$outdir/.config.toml.XXXXXX")
trap 'rm -f -- "$config_tmp"' EXIT
printf '%s\n' "$config" > "$config_tmp"
mv -fT -- "$config_tmp" "$outdir/config.toml"
"${cmd[@]}"
ls -lh -- "$outdir/bootiso/install.iso"
sha256sum -- "$outdir/bootiso/install.iso"
