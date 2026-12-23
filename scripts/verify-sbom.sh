#!/bin/bash
# Structural check of an SPDX JSON SBOM. Offline; needs only python3.
# Usage: scripts/verify-sbom.sh [--strict] [sbom.spdx.json]
#   default file: sbom.spdx.json
# Exit: 0 ok, 1 SBOM failed validation, 2 usage / unreadable file.
#
# FAIL (always): not JSON/object; spdxVersion not SPDX-*; missing
#   dataLicense, document SPDXID, document name, creationInfo.created or
#   creators; empty packages; package without name or SPDXID; duplicate
#   SPDXID anywhere (document, packages, files, snippets); relationship
#   that names an SPDXID not defined in the document.
# WARN (FAIL with --strict): packages without versionInfo; packages with
#   neither a checksum nor a purl externalRef. Syft legitimately emits
#   some such entries (for example the synthetic OS/root package), so a
#   hard fail would break real SBOMs; the warning count is the signal.
# Relationship targets NONE / NOASSERTION / NOONE are SPDX keywords, not
# IDs, and are accepted.
# This checks shape, not truth: a valid SBOM is an inventory, not proof
# of provenance or of what is actually running (docs/reproducibility.md).
set -euo pipefail

strict=0
if [ "${1:-}" = "--strict" ]; then
  strict=1
  shift
fi
if [ "$#" -gt 1 ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: scripts/verify-sbom.sh [--strict] [sbom.spdx.json]" >&2
  exit 2
fi
file="${1:-sbom.spdx.json}"

command -v python3 >/dev/null || {
  echo "error: python3 not found" >&2
  exit 2
}
[ -f "$file" ] || {
  echo "error: SBOM file not found: $file" >&2
  exit 2
}

exec python3 -I - "$file" "$strict" <<'PY'
import json
import sys

path, strict = sys.argv[1], sys.argv[2] == "1"
fails, warns = [], []


def fail(msg):
    fails.append(msg)


try:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
except OSError as exc:
    print(f"FAIL: {path}: unreadable: {exc}", file=sys.stderr)
    sys.exit(2)
except ValueError as exc:
    print(f"FAIL: {path}: not valid JSON: {exc}", file=sys.stderr)
    sys.exit(1)
if not isinstance(doc, dict):
    print(f"FAIL: {path}: top level is not a JSON object", file=sys.stderr)
    sys.exit(1)


def has(obj, key):
    v = obj.get(key) if isinstance(obj, dict) else None
    return isinstance(v, (str, list)) and len(v) > 0


def has_str(obj, key):
    v = obj.get(key) if isinstance(obj, dict) else None
    return isinstance(v, str) and len(v) > 0


def has_list(obj, key):
    v = obj.get(key) if isinstance(obj, dict) else None
    return isinstance(v, list) and len(v) > 0


version = doc.get("spdxVersion")
if not (isinstance(version, str) and version.startswith("SPDX-")):
    fail(f"spdxVersion missing or not SPDX-*: {version!r}")
for key, label in (("dataLicense", "dataLicense"), ("SPDXID", "document SPDXID"),
                   ("name", "documentName (name)")):
    if not has_str(doc, key):
        fail(f"{label} missing or not a string")
info = doc.get("creationInfo")
if not isinstance(info, dict):
    fail("creationInfo missing")
else:
    if not has_str(info, "created"):
        fail("creationInfo.created missing or not a string")
    if not has_list(info, "creators"):
        fail("creationInfo.creators missing or not a list")

ids = {}


def register(kind, idx, obj):
    sid = obj.get("SPDXID") if isinstance(obj, dict) else None
    if not isinstance(sid, str) or not sid:
        return None
    if sid in ids:
        fail(f"duplicate SPDXID {sid} ({kind}[{idx}] and {ids[sid]})")
    else:
        ids[sid] = f"{kind}[{idx}]"
    return sid


if isinstance(doc.get("SPDXID"), str):
    ids[doc["SPDXID"]] = "document"

packages = doc.get("packages")
no_version, no_ident = [], []
if not isinstance(packages, list) or not packages:
    fail("packages missing or empty")
else:
    for i, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            fail(f"packages[{i}] is not an object")
            continue
        label = pkg.get("name") or f"packages[{i}]"
        if not has_str(pkg, "name"):
            fail(f"packages[{i}] has no name (string required)")
        if register("packages", i, pkg) is None:
            fail(f"packages[{i}] ({label}) has no SPDXID")
        if "versionInfo" in pkg and not isinstance(pkg["versionInfo"], str):
            fail(f"packages[{i}] ({label}) versionInfo is not a string")
        if not has_str(pkg, "versionInfo"):
            no_version.append(str(label))
        refs = pkg.get("externalRefs")
        purl = isinstance(refs, list) and any(
            isinstance(r, dict) and r.get("referenceType") == "purl"
            and isinstance(r.get("referenceLocator"), str)
            and r["referenceLocator"] for r in refs)
        if not (has_list(pkg, "checksums") or purl):
            no_ident.append(str(label))

for kind in ("files", "snippets"):
    items = doc.get(kind)
    if isinstance(items, list):
        for i, obj in enumerate(items):
            register(kind, i, obj)

KEYWORDS = {"NONE", "NOASSERTION", "NOONE"}
rels = doc.get("relationships")
nrels = 0
if isinstance(rels, list):
    nrels = len(rels)
    for i, rel in enumerate(rels):
        if not isinstance(rel, dict):
            fail(f"relationships[{i}] is not an object")
            continue
        for key in ("spdxElementId", "relatedSpdxElement"):
            ref = rel.get(key)
            if not isinstance(ref, str) or not ref:
                fail(f"relationships[{i}].{key} missing")
            elif ref not in ids and ref not in KEYWORDS:
                fail(f"relationships[{i}].{key} references unknown SPDXID {ref}")


def sample(names):
    head = ", ".join(names[:3])
    return head + (", ..." if len(names) > 3 else "")


if no_version:
    warns.append(f"{len(no_version)} package(s) without versionInfo: {sample(no_version)}")
if no_ident:
    warns.append(f"{len(no_ident)} package(s) with neither checksum nor purl: {sample(no_ident)}")

for msg in warns:
    print(f"{'FAIL' if strict else 'WARN'}: {msg}", file=sys.stderr)
if strict and warns:
    fails.append("warnings treated as failures (--strict)")
for msg in fails:
    print(f"FAIL: {msg}", file=sys.stderr)
if fails:
    print(f"SBOM verify FAILED: {path}: {len(fails)} failure(s)", file=sys.stderr)
    sys.exit(1)
print(f"SBOM verify OK: {path}: {version}, {len(packages)} packages, "
      f"{nrels} relationships, {len(warns)} warning(s)")
PY
