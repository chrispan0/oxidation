#!/bin/sh
# Build the optional Intel Wi-Fi firmware bundle from a pinned
# linux-firmware checkout. See docs/pure-firmware-intel.md.
# Usage: LINUX_FIRMWARE_DIR=/path/to/linux-firmware \
#        LINUX_FIRMWARE_COMMIT=<exact commit> \
#        sh packaging/firmware-intel-wifi/build-bundle.sh [outdir]
# Never downloads. Refuses without the Intel licence file.
set -eu

SRC=${LINUX_FIRMWARE_DIR:?set LINUX_FIRMWARE_DIR to a linux-firmware checkout}
COMMIT=${LINUX_FIRMWARE_COMMIT:?set LINUX_FIRMWARE_COMMIT to the pinned commit}
OUT=${1:-output/firmware-intel-wifi}

if [ -d "$SRC/.git" ]; then
    actual=$(git -C "$SRC" rev-parse HEAD)
    if [ "$actual" != "$COMMIT" ]; then
        echo "linux-firmware checkout is $actual, pinned is $COMMIT" >&2
        exit 1
    fi
fi

LICENCE=""
for name in LICENCE.iwlwifi_firmware LICENCE.iwlwifi; do
    if [ -f "$SRC/$name" ]; then LICENCE=$name; break; fi
done
if [ -z "$LICENCE" ]; then
    echo "Intel firmware licence not found in $SRC; refusing to bundle" >&2
    exit 1
fi

mkdir -p "$OUT/usr/lib/firmware" \
         "$OUT/usr/share/licenses/oxidation-firmware-intel-wifi" \
         "$OUT/usr/share/oxidation"
cp "$SRC/$LICENCE" "$OUT/usr/share/licenses/oxidation-firmware-intel-wifi/"

MANIFEST="$OUT/usr/share/oxidation/firmware-intel-wifi.toml"
{
    echo "# oxidation-firmware-intel-wifi manifest"
    echo "bundle = \"oxidation-firmware-intel-wifi\""
    echo "source_repo = \"linux-firmware\""
    echo "source_commit = \"$COMMIT\""
    echo "licence_file = \"$LICENCE\""
    echo ""
    echo "[files]"
} > "$MANIFEST"

count=0
for blob in "$SRC"/iwlwifi-*.ucode; do
    [ -f "$blob" ] || continue
    base=$(basename "$blob")
    cp "$blob" "$OUT/usr/lib/firmware/$base"
    hash=$(sha256sum "$blob" | cut -d' ' -f1)
    size=$(wc -c < "$blob" | tr -d ' ')
    echo "\"usr/lib/firmware/$base\" = { sha256 = \"$hash\", size = $size }" >> "$MANIFEST"
    count=$((count + 1))
done
if [ "$count" = 0 ]; then
    echo "no iwlwifi-*.ucode found in $SRC" >&2
    exit 1
fi
echo "bundled $count iwlwifi blobs + $LICENCE -> $OUT"
echo "manifest: $MANIFEST"
echo "next: sign via the Pure signed-artifacts pipeline; do not merge into base image"
