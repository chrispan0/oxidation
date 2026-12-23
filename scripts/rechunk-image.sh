#!/bin/bash
# Rechunk a locally built Oxidation bootc image for publish prep.
#
# Why: the Containerfile emits a few large layers (base ~1.56 GB, one
# dnf layer ~335 MB, Rust COPY ~25 MB). bootc clients skip only whole
# layers whose digest is unchanged, so a small package change can mean
# re-downloading the whole dnf layer, and dead copies under later
# layers (base initramfs, base rpmdb, base SELinux store) ship in the
# image even though only the final copies are used. Rechunking with
# `rpm-ostree compose build-chunked-oci` rebuilds layers from the
# final filesystem, grouped by RPM package, so unchanged packages keep
# byte-identical layer digests across releases. See docs/image-size.md.
#
# Safety model (publish prep only, never publish):
# - Dry run is the default: audit layers, print the exact command and
#   an honest savings estimate, change nothing.
# - --apply rechunks into local containers storage only. Source and
#   output refs must be localhost/... refs; registry refs are refused.
# - This script contains no registry push, signing, or attestation
#   step at all. Publishing stays with .github/workflows/publish.yml,
#   and only after the rechunked digest gets its own SBOM, signature,
#   provenance, and update-from-non-rechunked test pass.
#
# Usage:
#   scripts/rechunk-image.sh [--dry-run] [--source REF] [--output REF]
#                            [--max-layers N]
#   scripts/rechunk-image.sh --apply [--in-image] [--source REF]
#                            [--output REF]
#
# Defaults: --source localhost/oxidation:dev
#           --output localhost/oxidation:rechunked --max-layers 128
#
# --apply needs rpm-ostree on the host (the tool that owns
# build-chunked-oci); without it the script exits 3 and says so.
# --apply --in-image instead uses the rpm-ostree shipped inside the
# source image itself (measured rootless 2026-12-21, docs/image-size.md):
# the source is exported to an isolated containers-storage under the
# cache dir, rechunked there by a --privileged rootless container
# running the source image, and the result is imported back into host
# storage. Host storage is never mounted into the tool container.
set -euo pipefail

SOURCE="localhost/oxidation:dev"
OUTPUT="localhost/oxidation:rechunked"
MAX_LAYERS="128"
APPLY=0
IN_IMAGE=0

# Test hooks: tests/rechunk-image.sh points these at stubs (or "none").
PODMAN="${OXIDATION_RECHUNK_PODMAN:-podman}"
RPM_OSTREE="${OXIDATION_RECHUNK_RPM_OSTREE:-rpm-ostree}"

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "error: $*" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) APPLY=0; shift ;;
    --apply) APPLY=1; shift ;;
    --in-image) IN_IMAGE=1; shift ;;
    --source)
      [ $# -ge 2 ] || die "--source needs a value"
      SOURCE="$2"; shift 2 ;;
    --source=*) SOURCE="${1#--source=}"; shift ;;
    --output)
      [ $# -ge 2 ] || die "--output needs a value"
      OUTPUT="$2"; shift 2 ;;
    --output=*) OUTPUT="${1#--output=}"; shift ;;
    --max-layers)
      [ $# -ge 2 ] || die "--max-layers needs a value"
      MAX_LAYERS="$2"; shift 2 ;;
    --max-layers=*) MAX_LAYERS="${1#--max-layers=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    --push|--publish|--sign|--attest|--login)
      die "$1 refused: this script is publish prep only and never publishes; see .github/workflows/publish.yml" ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# --- Guards: local refs only, sane layer cap, no publish intent ------
check_local_ref() {
  # $1 = role, $2 = ref. Only localhost/... refs are accepted, so an
  # --apply run can never write to (or read a mutable tag from) a
  # registry. Digest refs are refused too: rechunk input/output are
  # local tags, and a digest here would only hide which build it is.
  case "$2" in
    localhost/*) ;;
    *) die "$1 ref must be a local localhost/... ref, got: $2" ;;
  esac
  case "$2" in
    *@*) die "$1 ref must be a local tag, not a digest ref: $2" ;;
    *[!A-Za-z0-9._/:+-]*) die "$1 ref has unexpected characters: $2" ;;
  esac
}
check_local_ref "source" "$SOURCE"
check_local_ref "output" "$OUTPUT"
[ "$SOURCE" != "$OUTPUT" ] || die "source and output must differ (got $SOURCE twice)"

case "$MAX_LAYERS" in
  ''|*[!0-9]*) die "--max-layers must be a positive integer, got: $MAX_LAYERS" ;;
esac
if [ "$MAX_LAYERS" -lt 16 ] || [ "$MAX_LAYERS" -gt 512 ]; then
  die "--max-layers must be between 16 and 512, got: $MAX_LAYERS"
fi

if [ -n "${OXIDATION_PUBLISH:-}" ] || [ -n "${OXIDATION_RECHUNK_PUBLISH:-}" ]; then
  die "publish environment variable set; this script never publishes, unset it and use publish.yml deliberately"
fi

have() { [ "$1" != "none" ] && command -v "$1" >/dev/null 2>&1; }

# --- Layer audit (read-only) ------------------------------------------
# Prints size/arch/bootc-label/layer-count from inspect JSON, plus the
# largest history layers when podman history is available. Returns
# non-zero when the image is not in local storage.
audit_image() {
  local ref="$1" inspect history
  have "$PODMAN" || { echo "audit: podman not found, skipping layer audit"; return 1; }
  if ! inspect="$("$PODMAN" image inspect "$ref" 2>/dev/null)"; then
    echo "audit: $ref not in local storage (build it first: scripts/build-image.sh $ref)"
    return 1
  fi
  printf '%s' "$inspect" | python3 -c '
import json, sys
img = json.load(sys.stdin)[0]
labels = img.get("Labels") or {}
layers = (img.get("RootFS") or {}).get("Layers") or []
size = img.get("Size") or 0
print("audit: size_bytes=%d size_gb=%.2f arch=%s layers=%d containers.bootc=%s"
      % (size, size / 1e9, img.get("Architecture", "?"), len(layers),
         labels.get("containers.bootc", "<missing>")))
' || { echo "audit: could not parse inspect output for $ref"; return 1; }
  if history="$("$PODMAN" history --format json "$ref" 2>/dev/null)"; then
    printf '%s' "$history" | python3 -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except Exception:
    sys.exit(0)
rows = [r for r in rows if isinstance(r, dict)]
total = sum(int(r.get("size") or r.get("Size") or 0) for r in rows)
for r in sorted(rows, key=lambda r: int(r.get("size") or r.get("Size") or 0),
                reverse=True)[:6]:
    size = int(r.get("size") or r.get("Size") or 0)
    if size <= 0:
        continue
    cmd = str(r.get("createdBy") or r.get("CreatedBy") or "")[:72]
    share = (100.0 * size / total) if total else 0.0
    print("audit: layer %8.1f MB (%4.1f%%)  %s" % (size / 1e6, share, cmd))
' || true
  fi
  return 0
}

bootc_label() {
  "$PODMAN" image inspect "$1" \
    --format '{{ index .Labels "containers.bootc" }}' 2>/dev/null || true
}

# --- Plan ---------------------------------------------------------------
# --format-version=2: parent directories explicit in every layer tar;
# slightly larger layers, unambiguous metadata, and the format upstream
# recommends for reproducible output. --bootc is required by the tool.
# Labels: source labels are preserved by build-chunked-oci; the extra
# label marks the artifact as rechunked so SBOM/signing steps and
# humans can tell it apart from the plain build.
# Validate a candidate tag first; OUTPUT only moves after lint/status
# pass, so a rejected rechunk never replaces the previous image there.
CANDIDATE="${OUTPUT}-candidate-$$"
CMD=("$RPM_OSTREE" compose build-chunked-oci
     --bootc
     --format-version=2
     "--max-layers=$MAX_LAYERS"
     "--from=$SOURCE"
     "--output=containers-storage:$CANDIDATE"
     --label containers.bootc=1
     --label oxidation.rechunked=1)

echo "Rechunk publish prep (no publish step in this script)"
echo "  source:     $SOURCE"
echo "  output:     $OUTPUT (local containers storage only)"
echo "  max-layers: $MAX_LAYERS"
if [ "$APPLY" -eq 1 ] && [ "$IN_IMAGE" -eq 1 ]; then
  echo "  mode:       apply --in-image (local rechunk only, rpm-ostree from source image)"
elif [ "$APPLY" -eq 1 ]; then
  echo "  mode:       apply (local rechunk only)"
else
  echo "  mode:       dry-run (default; nothing will be changed)"
fi
echo
audit_ok=0
if audit_image "$SOURCE"; then audit_ok=1; fi
echo
echo "Planned command:"
printf '  %q' "${CMD[@]}"
echo
echo
cat <<'ESTIMATE'
Measured 2026-12-21 on localhost/oxidation:w5-size (amd64, the 1.92 GB
image in docs/image-size.md), --max-layers 128, in-image route:
  full image:  1,919,210,912 -> 1,799,692,876 bytes uncompressed
               (-119.5 MB, -6.2%); oci-dir compressed
               1,103,962,312 -> 989,221,489 bytes (-114.7 MB, -10.4%).
               Layers 71 -> 129; largest layer 335 MB -> 211 MB
               (unpackaged content + initramfs). rpm -qa identical
               (521 packages), bootc container lint 14 checks passed.
  updates:     the real win. Unchanged package chunks keep their
               digest and are skipped, so a config/Rust-only change
               drops from a ~25-335 MB layer re-download to the
               changed chunks only, and a kernel bump to roughly the
               kernel+initramfs chunks. First rechunked publish is
               still a full download for existing deployments, and no
               update-delta has been measured yet.
ESTIMATE

if [ "$APPLY" -eq 0 ]; then
  echo
  echo "Dry run only: nothing rechunked, pushed, signed, or attested."
  echo "Next: re-run with --apply (host rpm-ostree) or --apply"
  echo "--in-image (rpm-ostree from the source image), verify the"
  echo "output (lint, smoke, rpm -qa diff), then wire it into"
  echo "publish.yml before SBOM/signing so attestations bind to the"
  echo "rechunked digest. That wiring is a separate, deliberate change."
  exit 0
fi

# --- Apply (local only) -------------------------------------------------
[ "$audit_ok" -eq 1 ] || die "source image $SOURCE not available locally; build it first"
label="$(bootc_label "$SOURCE")"
[ "$label" = "1" ] ||
  die "source $SOURCE lacks containers.bootc=1 (got: ${label:-<missing>}); refusing to rechunk a non-bootc image"
# In-image route: export the source to an isolated containers-storage
# under the cache dir, run the source image's own rpm-ostree against
# that storage (mounted at its real absolute path, because libpod
# records the static dir), then import the result back. The tool
# container is --privileged rootless; host storage is never mounted.
in_image_rechunk() {
  local cache work
  cache="${XDG_CACHE_HOME:-$HOME/.cache}"
  mkdir -p "$cache"
  work="$(mktemp -d "$cache/oxidation-rechunk.XXXXXX")"
  # Overlay diff dirs are owned by mapped subuids; plain rm cannot
  # always remove them, podman unshare can.
  # Expand now: $work is a local and may be out of scope at EXIT.
  # shellcheck disable=SC2064
  trap "\"$PODMAN\" unshare rm -rf \"$work\" 2>/dev/null || rm -rf \"$work\"" EXIT
  echo "Exporting $SOURCE to isolated storage under $work ..."
  "$PODMAN" save --format oci-dir -o "$work/source-oci" "$SOURCE" >/dev/null
  "$PODMAN" --root "$work/storage" --runroot "$work/runroot" \
    pull "oci:$work/source-oci:$SOURCE" >/dev/null
  cat > "$work/storage.conf" <<CONF
[storage]
driver = "overlay"
graphroot = "$work/storage"
runroot = "/tmp/oxidation-rechunk-runroot"
CONF
  echo "Rechunking with rpm-ostree from inside $SOURCE (--privileged rootless container)..."
  "$PODMAN" run --rm --privileged \
    -e "CONTAINERS_STORAGE_CONF=$work/storage.conf" \
    -v "$work:$work:Z" \
    "$SOURCE" \
    rpm-ostree compose build-chunked-oci \
      --bootc --format-version=2 "--max-layers=$MAX_LAYERS" \
      "--from=$SOURCE" "--output=containers-storage:$CANDIDATE" \
      --label containers.bootc=1 --label oxidation.rechunked=1
  "$PODMAN" --root "$work/storage" --runroot "$work/runroot" \
    save --format oci-dir -o "$work/out-oci" "$CANDIDATE" >/dev/null
  "$PODMAN" pull "oci:$work/out-oci:$CANDIDATE" >/dev/null
  trap - EXIT
  "$PODMAN" unshare rm -rf "$work" 2>/dev/null || rm -rf "$work"
}

if [ "$IN_IMAGE" -eq 1 ]; then
  echo
  in_image_rechunk
else
  have "$RPM_OSTREE" || {
    echo "error: rpm-ostree not found on this host; cannot rechunk." >&2
    echo "Install rpm-ostree (Fedora/EL: dnf install rpm-ostree), or" >&2
    echo "re-run with --apply --in-image to use the rpm-ostree shipped" >&2
    echo "inside the source image (local only, rootless)." >&2
    exit 3
  }
  echo
  echo "Rechunking locally..."
  "${CMD[@]}"
fi

echo
echo "Verifying rechunked candidate (still local, still unpublished):"
cleanup_candidate() { "$PODMAN" rmi "$CANDIDATE" >/dev/null 2>&1 || true; }
audit_image "$CANDIDATE" || { cleanup_candidate; die "rechunked candidate $CANDIDATE not found after rechunk"; }
label="$(bootc_label "$CANDIDATE")"
[ "$label" = "1" ] || { cleanup_candidate; die "rechunked candidate lacks containers.bootc=1 (got: ${label:-<missing>}); $OUTPUT unchanged"; }
"$PODMAN" run --rm "$CANDIDATE" bootc container lint || { cleanup_candidate; die "candidate failed bootc container lint; $OUTPUT unchanged"; }
"$PODMAN" run --rm "$CANDIDATE" /usr/bin/oxctl status || { cleanup_candidate; die "candidate failed oxctl status; $OUTPUT unchanged"; }
"$PODMAN" tag "$CANDIDATE" "$OUTPUT"
cleanup_candidate
echo "Rechunked image ready locally: $OUTPUT"
echo "Not published. SBOM, signing, provenance, and an update test"
echo "from a non-rechunked deployment must target this exact image"
echo "before publish.yml may ship it."
