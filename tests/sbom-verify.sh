#!/usr/bin/env bash
# Fixture tests for scripts/verify-sbom.sh. Offline: no podman, syft,
# or network; every SBOM is generated into a temp dir.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0

# mk <name> <python-expr-mutating-d> : write a valid SBOM, then mutate it.
mk() {
    python3 -I - "$tmp/$1.json" "${2:-pass}" <<'PY'
import json, sys
d = {
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT", "name": "oxidation-test",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: syft"]},
    "packages": [
        {"name": "bash", "SPDXID": "SPDXRef-Package-bash", "versionInfo": "5.2",
         "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:rpm/bash@5.2"}]},
        {"name": "glibc", "SPDXID": "SPDXRef-Package-glibc", "versionInfo": "2.39",
         "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]},
    ],
    "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
                       "relatedSpdxElement": "SPDXRef-Package-bash",
                       "relationshipType": "DESCRIBES"}],
}
exec(sys.argv[2])
json.dump(d, open(sys.argv[1], "w"))
PY
}

# expect <label> <want-rc> <stderr-regex|-> <args...>
expect() {
    local label="$1" want="$2" re="$3" rc=0 out
    shift 3
    out=$(scripts/verify-sbom.sh "$@" 2>&1) || rc=$?
    if [ "$rc" -ne "$want" ]; then
        echo "FAIL $label: rc=$rc want $want: $out"; fail=$((fail + 1)); return
    fi
    if [ "$re" != "-" ] && ! grep -Eq -- "$re" <<<"$out"; then
        echo "FAIL $label: output lacks /$re/: $out"; fail=$((fail + 1)); return
    fi
    pass=$((pass + 1))
}

mk valid
expect "valid"                    0 'SBOM verify OK.*2 packages' "$tmp/valid.json"

mk nopkg    'd["packages"]=[]'
expect "empty packages"           1 'packages missing or empty' "$tmp/nopkg.json"
mk nover    'del d["spdxVersion"]'
expect "missing spdxVersion"      1 'spdxVersion missing' "$tmp/nover.json"
mk badver   'd["spdxVersion"]="CycloneDX-1.5"'
expect "non-SPDX version"         1 'spdxVersion missing or not SPDX' "$tmp/badver.json"
mk dup      'd["packages"][1]["SPDXID"]=d["packages"][0]["SPDXID"]'
expect "duplicate SPDXID"         1 'duplicate SPDXID' "$tmp/dup.json"
mk dupdoc   'd["packages"][0]["SPDXID"]="SPDXRef-DOCUMENT"'
expect "package reuses doc ID"    1 'duplicate SPDXID' "$tmp/dupdoc.json"
mk noname   'del d["packages"][0]["name"]'
expect "package without name"     1 'has no name' "$tmp/noname.json"
mk noid     'del d["packages"][0]["SPDXID"]'
expect "package without SPDXID"   1 'has no SPDXID' "$tmp/noid.json"
mk nolic    'del d["dataLicense"]'
expect "missing dataLicense"      1 'dataLicense missing' "$tmp/nolic.json"
mk nodocid  'del d["SPDXID"]'
expect "missing document SPDXID"  1 'document SPDXID missing' "$tmp/nodocid.json"
mk noname2  'del d["name"]'
expect "missing documentName"     1 'documentName' "$tmp/noname2.json"
mk nocreate 'del d["creationInfo"]["created"]'
expect "missing created"          1 'creationInfo.created' "$tmp/nocreate.json"
mk nocreat  'd["creationInfo"]["creators"]=[]'
expect "empty creators"           1 'creationInfo.creators' "$tmp/nocreat.json"
mk badrel   'd["relationships"][0]["relatedSpdxElement"]="SPDXRef-Ghost"'
expect "relationship to unknown ID" 1 'unknown SPDXID SPDXRef-Ghost' "$tmp/badrel.json"
mk kwrel    'd["relationships"][0]["relatedSpdxElement"]="NOASSERTION"'
expect "relationship keyword ok"  0 'SBOM verify OK' "$tmp/kwrel.json"
mk norel    'del d["relationships"]'
expect "relationships optional"   0 'SBOM verify OK' "$tmp/norel.json"

# Warnings: pass by default, fail with --strict.
mk listname 'd["packages"][0]["name"]=["bash"]'
expect "list name refused"        1 'has no name' "$tmp/listname.json"
mk barepurl 'd["packages"][0]["externalRefs"]=[{"referenceType":"purl"}]; d["packages"][0].pop("checksums",None)'
expect "purl without locator warns" 1 'neither checksum nor purl' --strict "$tmp/barepurl.json"
mk warn     'del d["packages"][0]["versionInfo"]; d["packages"][1].pop("checksums")'
expect "warn only (versionInfo)"  0 'WARN: 1 package.*versionInfo' "$tmp/warn.json"
expect "warn only (identity)"     0 'WARN: 1 package.*neither' "$tmp/warn.json"
expect "warn fails under --strict" 1 'FAIL: 1 package' --strict "$tmp/warn.json"
expect "strict ok when clean"     0 'SBOM verify OK' --strict "$tmp/valid.json"

# Not JSON / wrong shape / missing file / usage.
printf 'not json{' >"$tmp/garbage.json"
expect "non-JSON"                 1 'not valid JSON' "$tmp/garbage.json"
printf '[]' >"$tmp/array.json"
expect "top-level array"          1 'not a JSON object' "$tmp/array.json"
: >"$tmp/empty.json"
expect "empty file"               1 'not valid JSON' "$tmp/empty.json"
expect "missing file"             2 'file not found' "$tmp/nope.json"
expect "too many args"            2 'usage:' a b

# Default path: no arg reads ./sbom.spdx.json.
if ( cd "$tmp" && cp valid.json sbom.spdx.json && "$OLDPWD/scripts/verify-sbom.sh" >/dev/null ); then
    pass=$((pass + 1))
else
    echo "FAIL default filename"; fail=$((fail + 1))
fi

echo "sbom-verify: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
