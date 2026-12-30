#!/usr/bin/env bash
# Guard tests for .github/workflows/pure-alpha-artifacts.yml.
# Offline text checks, same style as the other workflow guards:
# the safety model in docs/pure-signed-artifacts.md must stay true
# in the workflow file.
set -euo pipefail
cd "$(dirname "$0")/.."
wf=.github/workflows/pure-alpha-artifacts.yml
pass=0 fail=0

has() { # <regex> <label>
    if grep -Eq -- "$1" "$wf"; then pass=$((pass + 1));
    else echo "FAIL missing: $2 (/$1/)"; fail=$((fail + 1)); fi
}
hasnt() { # <regex> <label>
    if grep -Eq -- "$1" "$wf"; then echo "FAIL present: $2 (/$1/)"; fail=$((fail + 1));
    else pass=$((pass + 1)); fi
}

has 'workflow_dispatch:' "dispatch only trigger"
hasnt '^[[:space:]]*(push|pull_request|schedule):' "no push/PR/schedule trigger"
has 'dry_run:' "dry_run input"
has 'default: true' "dry_run defaults true"
has 'contents: read' "top-level read-only permissions"
has 'id-token: write' "OIDC only for keyless signing"
has 'attestations: write' "provenance attestation permission"
has 'environment: pure-alpha' "sign job behind pure-alpha environment"
has 'chrispan0/oxidation' "signing restricted to the real repo"
has 'refs/heads/main' "signing restricted to main/v2 tags"
has 'OX_PURE_AUTHORIZED_KEYS' "keyed build refused"
has 'scripts/pure-artifacts.py manifest' "manifest + keyless gate step"
has 'scripts/pure-artifacts.py verify' "verify step"
has 'cosign sign-blob --yes --bundle' "keyless blob signing with bundle"
has 'cosign attest-blob' "SBOM attestation"
has 'attest-build-provenance@' "build provenance attestation"
has 'syft scan file:Cargo.lock' "primary SBOM from Cargo.lock"
hasnt '\$\{\{[[:space:]]*secrets\.' "no stored secrets (keyless signing)"
hasnt 'gh release|action-gh-release|softprops' "never creates a release"
has 'include_qcow2:' "qcow2 input"
has 'include_iso:' "ISO input"
has 'scripts/pure-fetch-kernel-donor.sh' "pinned kernel donor fetch step"
has 'kernel/pure-donor.env' "donor cache keyed on the pin file"
has 'OX_PURE_KEYLESS=1' "qcow2/ISO built keyless"
has 'OX_PURE_REQUIRE_QCOW2=1' "missing image tool fails closed"
has 'scripts/pure-build-iso.sh' "ISO builder wired"
has 'kernel-donor.txt' "donor provenance shipped in dist"
hasnt 'qcow2 blocked|ISO blocked' "old builder blockers removed"
has 'packaging/brush/build-brush.sh' "pinned brush build step"
has 'packaging/coreutils/build-coreutils.sh' "pinned coreutils build step"
has 'brush-sh-conformance' "brush sh conformance gate in CI"
has '--brush' "brush passed to rootfs assembler"
has 'OX_PURE_BRUSH_BIN' "brush passed to VM bundle builder"
has 'OX_PURE_COREUTILS_BIN' "coreutils passed to VM bundle builder"
has 'packaging/tools/build-tools.sh' "pinned alpha tools build step"
has 'packaging/installer/build-mke2fs.sh' "static mke2fs build step"
has 'alpine@sha256:[0-9a-f]{64}' "mke2fs Alpine builder digest-pinned"
hasnt 'CC=x86_64-linux-musl-gcc OUT=' \
    "mke2fs not built with glibc-host musl-tools (no linux/unistd.h)"
has 'pure-tools-conformance' "alpha tools conformance gate in CI"
has '--tools-dir' "tools passed to rootfs assembler"
has 'OX_PURE_TOOLS_DIR' "tools passed to VM bundle builder"
hasnt 'cosign sign .*--key|COSIGN_PASSWORD|--tlog-upload=false' \
    "no key-based signing, Rekor upload stays on for blobs"

echo "pure-alpha-workflow-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
