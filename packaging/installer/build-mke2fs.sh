#!/bin/sh
# Build the static mke2fs the live installer ships in the
# initramfs only (documented C exception, docs/pure-installer.md):
# ext4 formatting/population has no mature pure-Rust formatter,
# so the installer runs mke2fs -d with fixed argv. The binary
# is stripped from the installed root at staging time and the
# installed system neither ships nor needs e2fsprogs.
#
# Pinned source, SHA256-verified on every run (a poisoned
# cache fails closed). Static musl like every Pure binary,
# built where musl is native: an Alpine builder (gcc +
# musl-dev + linux-headers). Do NOT build it on a glibc host
# with CC=x86_64-linux-musl-gcc (musl-tools): e2fsprogs
# includes <linux/unistd.h>, which the musl sysroot does not
# ship, and pointing it at the host headers breaks configure
# (both measured 2026-12-29, Ubuntu 24.04 + musl-tools). CI
# builds it in a digest-pinned Alpine container
# (.github/workflows/pure-alpha-artifacts.yml). Locally:
#
#   mkdir -p output/installer
#   docker run --rm -v "$PWD:/src:ro" \
#     -v "$PWD/output/installer:/out" -w /src \
#     alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e sh -ec '
#       apk add --no-cache build-base linux-headers curl file
#       OUT=/out packaging/installer/build-mke2fs.sh'
#
# (Alpine 3.25.1 at pin time; keep this digest in step with
# the workflow.) The output files are root-owned in the
# container; that is fine for pure-build-vm.sh, which only
# reads/installs the binary.
#
# Usage (inside the Alpine builder):
#   OUT=/out packaging/installer/build-mke2fs.sh
# Writes $OUT/mke2fs (stripped, static) + size/sha256 records.
set -eu

E2FSPROGS_VERSION=${E2FSPROGS_VERSION:-1.47.4}
E2FSPROGS_SHA256=${E2FSPROGS_SHA256:-da274408bebbfd13a5a2fc3cfc66e3ffff17c48534673aa67f88d49b99123b96}
E2FSPROGS_URL=${E2FSPROGS_URL:-https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v${E2FSPROGS_VERSION}/e2fsprogs-${E2FSPROGS_VERSION}.tar.gz}
OUT=${OUT:-output/installer}
JOBS=${JOBS:-4}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

TARBALL="$OUT/e2fsprogs-${E2FSPROGS_VERSION}.tar.gz"
if [ ! -f "$TARBALL" ]; then
    echo "fetching pinned e2fsprogs $E2FSPROGS_VERSION"
    curl -fsSL -o "$TARBALL.part" "$E2FSPROGS_URL"
    mv "$TARBALL.part" "$TARBALL"
fi
echo "$E2FSPROGS_SHA256  $TARBALL" | sha256sum -c -

SRC="$OUT/src"
rm -rf "$SRC"
mkdir -p "$SRC"
tar -xzf "$TARBALL" -C "$SRC" --strip-components=1

cd "$SRC"
# No NLS (no locale data in the live rootfs), no rpath (static).
./configure --disable-nls --disable-rpath >/dev/null
# LDFLAGS=-static: the whole program, not just its libraries.
# misc/mke2fs is the only artifact taken from the build.
make -j"$JOBS" LDFLAGS=-static >/dev/null

strip -o "$OUT/mke2fs" misc/mke2fs
chmod 0755 "$OUT/mke2fs"
desc=$(file -b "$OUT/mke2fs")
case "$desc" in
    *"static-pie linked"*|*"statically linked"*) ;;
    *) echo "FAIL: mke2fs is not static: $desc" >&2; exit 1 ;;
esac
sha256sum "$OUT/mke2fs" > "$OUT/mke2fs.sha256"
wc -c < "$OUT/mke2fs" > "$OUT/mke2fs.size"
echo "mke2fs built: $OUT/mke2fs ($(cat "$OUT/mke2fs.size") bytes, e2fsprogs $E2FSPROGS_VERSION, static)"
echo "live rootfs layout: /bin/mke2fs (live initramfs only; stripped from installed root)"
