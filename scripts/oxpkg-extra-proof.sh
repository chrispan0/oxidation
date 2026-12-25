#!/bin/sh
# End-to-end proof for `oxpkg extra` with the sample hello-ox tool:
# keygen -> pack v1+v2 -> signed index -> install -> run -> upgrade ->
# rollback -> verify -> tamper/unsigned refusal -> remove.
# Usage: scripts/oxpkg-extra-proof.sh [path-to-oxpkg-binary]
set -eu

OXPKG=${1:-./target/debug/oxpkg}
REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== keygen (throwaway proof key)"
"$OXPKG" extra keygen --out-prefix "$WORK/release"

echo "== pack hello-ox 1.0.0 and 2.0.0 from the sample tool"
"$OXPKG" extra pack --src "$REPO_ROOT/packaging/oxpkg-extra/hello-ox" \
    --name hello-ox --version 1.0.0 \
    --signing-key "$WORK/release.key" --repo "$WORK/repo"
mkdir -p "$WORK/hello2/bin"
sed 's/1\.0\.0/2.0.0/' "$REPO_ROOT/packaging/oxpkg-extra/hello-ox/bin/hello-ox" \
    > "$WORK/hello2/bin/hello-ox"
chmod 755 "$WORK/hello2/bin/hello-ox"
"$OXPKG" extra pack --src "$WORK/hello2" \
    --name hello-ox --version 2.0.0 \
    --signing-key "$WORK/release.key" --repo "$WORK/repo"
"$OXPKG" extra index --repo "$WORK/repo" --signing-key "$WORK/release.key"

echo "== available (signed index)"
"$OXPKG" extra list --available --repo "$WORK/repo" --pubkey "$WORK/release.pub"

echo "== install 1.0.0, run it"
"$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root" \
    --pubkey "$WORK/release.pub" hello-ox=1.0.0
"$WORK/root/current/bin/hello-ox"
"$OXPKG" extra list --root "$WORK/root"
"$OXPKG" extra verify --root "$WORK/root" --pubkey "$WORK/release.pub"

echo "== upgrade to 2.0.0, run it, roll back, run it"
"$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root" \
    --pubkey "$WORK/release.pub" hello-ox
"$WORK/root/current/bin/hello-ox"
"$OXPKG" extra rollback --root "$WORK/root"
"$WORK/root/current/bin/hello-ox"
"$OXPKG" extra verify --root "$WORK/root" --pubkey "$WORK/release.pub"

echo "== tampered payload must be refused, current untouched"
printf '#!/bin/sh\necho pwned\n' > "$WORK/repo/packages/hello-ox/2.0.0/bin/hello-ox"
if "$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root" \
    --pubkey "$WORK/release.pub" hello-ox=2.0.0; then
    echo "FAIL: tampered package installed" >&2; exit 1
fi
"$WORK/root/current/bin/hello-ox"

echo "== no trusted key must be refused (no unsigned installs)"
if "$OXPKG" extra install --repo "$WORK/repo" --root "$WORK/root" \
    --pubkey "$WORK/missing.pub" hello-ox; then
    echo "FAIL: install without trusted key succeeded" >&2; exit 1
fi

echo "== remove"
"$OXPKG" extra remove --root "$WORK/root" hello-ox
"$OXPKG" extra list --root "$WORK/root"

echo "OXPKG_EXTRA_PROOF_OK"
