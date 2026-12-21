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
#   scripts/rechunk-image.sh --apply [--source REF] [--output REF]
#
# Defaults: --source localhost/oxidation:dev
#           --output localhost/oxidation:rechunked --max-layers 128
#
# --apply needs rpm-ostree on the host (the tool that owns
# build-chunked-oci). Without it the script exits 3 and says so; it
# does not fall back to an untested in-image privileged route.
set -euo pipefail

SOURCE="localhost/oxidation:dev"
OUTPUT="localhost/oxidation:rechunked"
MAX_LAYERS="128"
APPLY=0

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
CMD=("$RPM_OSTREE" compose build-chunked-oci
     --bootc
     --format-version=2
     "--max-layers=$MAX_LAYERS"
     "--from=$SOURCE"
     "--output=containers-storage:$OUTPUT"
     --label containers.bootc=1
     --label oxidation.rechunked=1)

echo "Rechunk publish prep (no publish step in this script)"
echo "  source:     $SOURCE"
echo "  output:     $OUTPUT (local containers storage only)"
echo "  max-layers: $MAX_LAYERS"
if [ "$APPLY" -eq 1 ]; then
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
Savings estimate (estimate, not measured; see docs/image-size.md):
  full image:  dead copies under later layers (base initramfs, base
               rpmdb ~43 MB, base SELinux store ~16 MB) disappear, so
               roughly 90-150 MB uncompressed (about 5-8% of the
               1.92 GB image); less on the wire after compression.
  updates:     the real win. Unchanged package chunks keep their
               digest and are skipped, so a config/Rust-only change
               drops from a ~25-335 MB layer re-download to the
               changed chunks only, and a kernel bump to roughly the
               kernel+initramfs chunks. First rechunked publish is
               still a full download for existing deployments.
ESTIMATE

if [ "$APPLY" -eq 0 ]; then
  echo
  echo "Dry run only: nothing rechunked, pushed, signed, or attested."
  echo "Next: re-run with --apply on a host with rpm-ostree, verify the"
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
have "$RPM_OSTREE" || {
  echo "error: rpm-ostree not found on this host; cannot rechunk." >&2
  echo "Install rpm-ostree (Fedora/EL: dnf install rpm-ostree), or run" >&2
  echo "the dry-run plan in CI. The in-image privileged route is not" >&2
  echo "implemented here because it is unverified for this image." >&2
  exit 3
}

echo
echo "Rechunking locally..."
"${CMD[@]}"

echo
echo "Verifying rechunked output (still local, still unpublished):"
audit_image "$OUTPUT" || die "rechunked output $OUTPUT not found after rechunk"
label="$(bootc_label "$OUTPUT")"
[ "$label" = "1" ] || die "rechunked output lacks containers.bootc=1 (got: ${label:-<missing>})"
"$PODMAN" run --rm "$OUTPUT" bootc container lint
"$PODMAN" run --rm "$OUTPUT" /usr/bin/oxctl status
echo "Rechunked image ready locally: $OUTPUT"
echo "Not published. SBOM, signing, provenance, and an update test"
echo "from a non-rechunked deployment must target this exact image"
echo "before publish.yml may ship it."
