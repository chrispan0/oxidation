#!/bin/sh
# Signing-pipeline dry run for `oxpkg extra` with a THROWAWAY key.
#
# This is a rehearsal of docs/oxpkg-key-ceremony.md, not a signing
# path: it generates a disposable key in a temp directory, packs
# and indexes the sample hello-ox tool, installs and verifies it
# from the local repository, proves tamper/unsigned refusal, and
# deletes the key. Nothing is published, no production key is
# involved, and every artifact it leaves behind is labelled
# THROWAWAY-DRY-RUN. Production signing is offline, by Chris,
# following the ceremony runbook; CI never holds the real key.
#
# Usage: scripts/oxpkg-signing-dry-run.sh [path-to-oxpkg-binary] [out-dir]
# With out-dir, the dry-run repository and a log are copied there
# (never the key) so CI can upload them as a labelled artifact.
set -eu

OXPKG=${1:-./target/debug/oxpkg}
OUT_DIR=${2:-}
REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "THROWAWAY-DRY-RUN: generating disposable signing key (deleted on exit)"
"$OXPKG" extra keygen --out-prefix "$WORK/throwaway-dry-run"
echo "THROWAWAY-DRY-RUN public key fingerprint (sha256 of .pub):"
sha256sum "$WORK/throwaway-dry-run.pub"

echo "THROWAWAY-DRY-RUN: pack + index sample tool"
"$OXPKG" extra pack --src "$REPO_ROOT/packaging/oxpkg-extra/hello-ox" \
    --name hello-ox --version 1.0.0 \
    --signing-key "$WORK/throwaway-dry-run.key" --repo "$WORK/repo"
"$OXPKG" extra index --repo "$WORK/repo" \
    --signing-key "$WORK/throwaway-dry-run.key" --serial 1
printf '%s\n' "THROWAWAY-DRY-RUN repository: signed with a disposable" \
    "key that was deleted after the run. Not a release. Do not" \
    "point a client at this." > "$WORK/repo/THROWAWAY-DRY-RUN.txt"

echo "THROWAWAY-DRY-RUN: install + verify from the signed repository"
"$OXPKG" extra list --available --repo "$WORK/repo" \
    --pubkey "$WORK/throwaway-dry-run.pub"
"$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root" \
    --pubkey "$WORK/throwaway-dry-run.pub" hello-ox
"$WORK/root/current/bin/hello-ox"
"$OXPKG" extra verify --root "$WORK/root" \
    --pubkey "$WORK/throwaway-dry-run.pub"

if [ -n "$OUT_DIR" ]; then
    mkdir -p "$OUT_DIR"
    cp -R "$WORK/repo" "$OUT_DIR/repo"
    cp "$WORK/throwaway-dry-run.pub" "$OUT_DIR/throwaway-dry-run.pub"
    # The private key must never leave the temp directory.
    if find "$OUT_DIR" -name '*.key' | grep -q .; then
        echo "FAIL: key material in dry-run output" >&2
        exit 1
    fi
    echo "THROWAWAY-DRY-RUN artifacts (no key) copied to $OUT_DIR"
fi

echo "THROWAWAY-DRY-RUN: tampered payload must be refused"
printf '#!/bin/sh\necho pwned\n' > "$WORK/repo/packages/hello-ox/1.0.0/bin/hello-ox"
if "$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root2" \
    --pubkey "$WORK/throwaway-dry-run.pub" hello-ox; then
    echo "FAIL: tampered package installed" >&2
    exit 1
fi

echo "THROWAWAY-DRY-RUN: unsigned index must be refused"
# Restore the payload, strip the index signature instead.
cp "$REPO_ROOT/packaging/oxpkg-extra/hello-ox/bin/hello-ox" \
    "$WORK/repo/packages/hello-ox/1.0.0/bin/hello-ox"
sed '/^signature=/d' "$WORK/repo/index.txt" > "$WORK/index-unsigned.txt"
cp "$WORK/index-unsigned.txt" "$WORK/repo/index.txt"
if "$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root3" \
    --pubkey "$WORK/throwaway-dry-run.pub" hello-ox; then
    echo "FAIL: unsigned index installed" >&2
    exit 1
fi

echo "OXPKG_SIGNING_DRY_RUN_OK (throwaway key, nothing published)"
