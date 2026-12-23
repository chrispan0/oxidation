#!/bin/bash
# Reproducibility evidence helper. It reports what is pinned and what is
# not, and compares two build outputs. It does NOT prove bit-for-bit
# reproducibility: see docs/reproducibility.md for what is and is not
# claimed.
#
# Usage:
#   scripts/reproducibility-check.sh [--strict]        audit build inputs
#   scripts/reproducibility-check.sh --sbom A B        compare package sets
#   scripts/reproducibility-check.sh --image A B       compare two images
#
# Audit (default; offline, reads the checkout only):
#   FAIL: Cargo.lock not tracked by git; base image not pinned by
#         @sha256 digest; `cargo install` without --locked; a workflow
#         Action not pinned to a 40-hex commit.
#   WARN (FAIL with --strict): known gaps that still exist, currently the
#         workspace `cargo build` without --locked and unpinned dnf
#         package installs. A WARN disappearing is a change worth a
#         docs/reproducibility.md edit.
# --sbom: needs python3. Compares the (name, versionInfo) sets of two
#   SPDX JSON files and ignores document name, namespace, timestamps.
# --image: needs podman. Compares image ID (config digest) of two local
#   refs. Two builds of this Containerfile are NOT expected to match
#   today; a mismatch is information, not a bug in this script.
# Exit: 0 ok/identical, 1 failed/different, 2 usage or missing tool.
# Test hooks: OX_REPRO_ROOT (checkout root), OX_REPRO_PODMAN (podman).
set -euo pipefail

root="${OX_REPRO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
podman="${OX_REPRO_PODMAN:-podman}"

usage() {
  echo "usage: scripts/reproducibility-check.sh [--strict] | --sbom A B | --image A B" >&2
  exit 2
}

mode=audit strict=0
case "${1:-}" in
  --sbom) mode=sbom; shift; [ "$#" -eq 2 ] || usage ;;
  --image) mode=image; shift; [ "$#" -eq 2 ] || usage ;;
  --strict) strict=1; shift; [ "$#" -eq 0 ] || usage ;;
  "") ;;
  *) usage ;;
esac

if [ "$mode" = sbom ]; then
  command -v python3 >/dev/null || { echo "error: python3 not found" >&2; exit 2; }
  for f in "$1" "$2"; do
    [ -f "$f" ] || { echo "error: SBOM file not found: $f" >&2; exit 2; }
  done
  exec python3 -I - "$1" "$2" <<'PY'
import json, sys

def pkgs(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        out = set()
        for p in doc["packages"]:
            name, ver = p["name"], p.get("versionInfo", "")
            if not isinstance(name, str) or not isinstance(ver, str):
                raise TypeError(f"package name/versionInfo must be strings: {p!r}")
            out.add((name, ver))
        return out
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {path}: unreadable SPDX packages: {exc}", file=sys.stderr)
        sys.exit(2)

a, b = pkgs(sys.argv[1]), pkgs(sys.argv[2])
only_a, only_b = sorted(a - b), sorted(b - a)
for n, v in only_a:
    print(f"only in A: {n} {v}")
for n, v in only_b:
    print(f"only in B: {n} {v}")
if only_a or only_b:
    print(f"SBOM package sets DIFFER: {len(only_a)} only in A, {len(only_b)} only in B")
    sys.exit(1)
print(f"SBOM package sets identical ({len(a)} packages)")
PY
fi

if [ "$mode" = image ]; then
  command -v "$podman" >/dev/null || { echo "error: podman not found" >&2; exit 2; }
  ida=$("$podman" image inspect --format '{{.Id}}' "$1") || { echo "error: cannot inspect $1" >&2; exit 2; }
  idb=$("$podman" image inspect --format '{{.Id}}' "$2") || { echo "error: cannot inspect $2" >&2; exit 2; }
  if [ -z "$ida" ] || [ -z "$idb" ]; then
    echo "error: empty image ID" >&2
    exit 2
  fi
  echo "A: $ida"
  echo "B: $idb"
  if [ "$ida" = "$idb" ]; then
    echo "image IDs identical"
    exit 0
  fi
  echo "image IDs DIFFER (expected today: see docs/reproducibility.md)"
  exit 1
fi

# ---- audit ----
fails=0 warns=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }
warn() { echo "WARN: $*"; warns=$((warns + 1)); }

cf="$root/Containerfile"
[ -f "$cf" ] || { echo "error: no Containerfile under $root" >&2; exit 2; }

if git -C "$root" ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
  ok "Cargo.lock is tracked"
else
  bad "Cargo.lock is not tracked by git"
fi

if grep -Eq '^ARG BASE_IMAGE=[^[:space:]]+@sha256:[0-9a-f]{64}$' "$cf"; then
  ok "base image pinned by digest"
else
  bad "base image ARG BASE_IMAGE is not pinned by @sha256 digest"
fi

# grep >/dev/null rather than -q in pipelines: under pipefail, grep -q
# exiting early can SIGPIPE its producer and fail the pipeline (SC2337).
# Join backslash continuations so each RUN is one line.
runs=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$cf" | grep -E '^RUN ' || true)
if printf '%s\n' "$runs" | grep -oE 'cargo install[^&|;]*' | grep -v -- '--locked' >/dev/null; then
  bad "cargo install without --locked in Containerfile"
else
  ok "every cargo install uses --locked"
fi
if printf '%s\n' "$runs" | grep -oE 'cargo build[^&|;]*' | grep -v -- '--locked' >/dev/null; then
  warn "workspace cargo build lacks --locked (Cargo.lock is copied but not enforced)"
else
  ok "cargo build uses --locked"
fi
if printf '%s\n' "$runs" | grep 'dnf install' >/dev/null; then
  warn "dnf packages are unpinned (latest EL10/EPEL at build time); image bytes drift between builds"
fi

unpinned=0 actions=0
if [ -d "$root/.github" ]; then
  while IFS= read -r ref; do
    case "$ref" in ./*) continue ;; esac
    actions=$((actions + 1))
    printf '%s' "$ref" | grep -E '^[^@[:space:]]+@[0-9a-f]{40}$' >/dev/null || {
      bad "Action not pinned to a commit SHA: $ref"
      unpinned=$((unpinned + 1))
    }
  done < <(grep -RhoE --include='*.yml' --include='*.yaml' 'uses[[:space:]]*:[[:space:]]*[^[:space:]#]+' "$root/.github" |
    sed -E 's/uses[[:space:]]*:[[:space:]]*//; s/^"//; s/"$//; s/^'\''//; s/'\''$//')
fi
[ "$unpinned" -eq 0 ] && ok "$actions workflow Actions pinned to commit SHAs"

echo "reproducibility-check: $fails failure(s), $warns warning(s) (inputs audit only, not a reproducibility proof)"
[ "$fails" -eq 0 ] || exit 1
[ "$strict" -eq 0 ] || [ "$warns" -eq 0 ] || exit 1
