#!/bin/sh
# Build brush as Oxidation Pure /bin/sh. See docs/pure-shell-brush.md.
# Refuses unpinned source: set BRUSH_VERSION and BRUSH_SHA256, or
# BRUSH_GIT_REV (exact rev) with BRUSH_GIT_URL.
set -eu

BRUSH_GIT_URL=${BRUSH_GIT_URL:-https://github.com/reubeno/brush}
BRUSH_GIT_REV=${BRUSH_GIT_REV:-c10a42388bced8949a905fb784040ca31eb1ae93} # brush-shell-v0.5.0
OUT=${OUT:-output/brush}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$OUT"

if [ -n "${BRUSH_VERSION:-}" ]; then
    : "${BRUSH_SHA256:?set BRUSH_SHA256 for the pinned brush tarball}"
    TARBALL="$OUT/brush-$BRUSH_VERSION.tar.gz"
    if [ ! -f "$TARBALL" ]; then
        echo "fetch the pinned tarball to $TARBALL first (no unpinned fetch here)" >&2
        exit 1
    fi
    echo "$BRUSH_SHA256  $TARBALL" | sha256sum -c -
    SRC="$OUT/src"
    rm -rf "$SRC"
    mkdir -p "$SRC"
    tar -xzf "$TARBALL" -C "$SRC" --strip-components=1
elif [ -n "${BRUSH_GIT_REV:-}" ]; then
    : "${BRUSH_GIT_URL:?set BRUSH_GIT_URL with BRUSH_GIT_REV}"
    SRC="$OUT/src"
    if [ ! -d "$SRC/.git" ]; then
        git clone "$BRUSH_GIT_URL" "$SRC"
    fi
    git -C "$SRC" fetch --quiet origin
    git -C "$SRC" checkout --quiet "$BRUSH_GIT_REV"
    test "$(git -C "$SRC" rev-parse HEAD)" = "$BRUSH_GIT_REV"
else
    echo "refusing unpinned brush: set BRUSH_VERSION+BRUSH_SHA256 or BRUSH_GIT_REV" >&2
    exit 1
fi

# Static musl like every Pure binary. --locked: the pinned
# source's lockfile is part of the pin.
cargo build --release --locked --manifest-path "$SRC/Cargo.toml" \
    --target "$TARGET" --bin brush

# Respect a caller-set CARGO_TARGET_DIR (shared target cache): cargo
# puts the binary there, not under $SRC/target.
install -m 0755 "${CARGO_TARGET_DIR:-$SRC/target}/$TARGET/release/brush" "$OUT/brush"
sha256sum "$OUT/brush" > "$OUT/brush.sha256"
wc -c < "$OUT/brush" > "$OUT/brush.size"
echo "brush built: $OUT/brush ($(cat "$OUT/brush.size") bytes)"
echo "rootfs layout: /usr/bin/brush, /bin/sh -> ../usr/bin/brush, no /bin/bash"
