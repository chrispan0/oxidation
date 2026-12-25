#!/bin/sh
# Build the Oxidation Pure alpha text/file tools: find, xargs, grep,
# sed, awk, tar. Decision (Chris, 2026-12-25): all five tool families
# ship in alpha, not scope-only. Scope, pins, sizes, conformance and
# the known gaps are recorded in docs/pure-tools.md.
#
# Pins (exact, --locked everywhere; a pin bump is a reviewed change
# with a fresh conformance run, never a floating "latest"):
#   findutils 0.11.0   crates.io (find + xargs only; locate/updatedb
#                      are not shipped, see docs/pure-tools.md)
#   uu_grep   0.2.0    crates.io (binary: grep)
#   sed       0.3.0    crates.io (uutils sed)
#   awk       0.1.2    crates.io (hakuxyz/awk; uutils awk at the
#                      evaluated rev panicked on printf/split/gsub/
#                      getline, see docs/pure-tools.md)
#   tar       uutils/tar git rev below (no crates.io release exists;
#             binary tarapp, installed as tar)
#
# Named C exceptions in this set, stated not hidden: oniguruma
# (find/grep regex engine, unconditional upstream dependency) and
# zstd (tar --zstd, via zstd-sys). Both are statically linked into
# the musl binaries; no dynamic library enters the rootfs. Building
# them needs a musl C compiler: x86_64-linux-musl-gcc (musl-tools,
# as in CI) or a rust:alpine builder where cc is musl gcc. Without
# one this script fails closed with that message instead of
# producing a glibc binary.
set -eu

FINDUTILS_VERSION=${FINDUTILS_VERSION:-0.11.0}
GREP_VERSION=${GREP_VERSION:-0.2.0}
SED_VERSION=${SED_VERSION:-0.3.0}
AWK_VERSION=${AWK_VERSION:-0.1.2}
TAR_GIT_URL=${TAR_GIT_URL:-https://github.com/uutils/tar}
TAR_GIT_REV=${TAR_GIT_REV:-c7d45d2cbb35cacf0efd16e9a746579463bc37ab}
OUT=${OUT:-output/tools}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
# Fat LTO + one codegen unit, measured 2026-12-25 (laptop,
# rust:alpine, same pins/corpus as docs/pure-tools.md):
# stripped total 13,972,488 -> 13,607,936 B (-2.6%, grep
# -204,808 B alone), workload medians at parity within noise
# (no speed claim; awk/sed/regex-grep gaps are upstream
# algorithm, not codegen). target-cpu=x86-64-v3 was also
# measured and NOT adopted: sed -6% but regex grep +2% and
# tar +217 KB stripped, no consistent win. Caller-set profile
# env still wins.
export CARGO_PROFILE_RELEASE_LTO="${CARGO_PROFILE_RELEASE_LTO:-fat}"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-1}"
mkdir -p "$OUT/bin"

# cc-rs looks for <target>-gcc; on a musl host (Alpine builder) the
# system cc is already a musl compiler, so point it there explicitly.
if ! command -v x86_64-linux-musl-gcc >/dev/null 2>&1; then
    if [ "$(uname -s)" = "Linux" ] && ldd --version 2>&1 | grep -qi musl; then
        CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-cc}
        export CC_x86_64_unknown_linux_musl
    else
        echo "FAIL: no x86_64-linux-musl-gcc on PATH." >&2
        echo "find/grep (oniguruma) and tar (zstd) compile C and need a" >&2
        echo "musl C compiler: install musl-tools, or run this script in" >&2
        echo "a rust:alpine builder container. Refusing to fall back to" >&2
        echo "a glibc build: Pure is musl-only (docs/pure-libc.md)." >&2
        exit 1
    fi
fi

build_crate() { # crate version bins...
    crate=$1; version=$2; shift 2
    echo "== $crate $version =="
    rm -rf "$OUT/root-$crate"
    # shellcheck disable=SC2086 # bin flags are fixed literals below
    cargo install "$crate" --version "$version" --locked \
        --target "$TARGET" --root "$OUT/root-$crate" "$@"
}

build_crate findutils "$FINDUTILS_VERSION" --bin find --bin xargs
build_crate uu_grep "$GREP_VERSION" --bin grep
build_crate sed "$SED_VERSION" --bin sed
build_crate awk "$AWK_VERSION" --bin awk

echo "== uutils tar $TAR_GIT_REV =="
SRC="$OUT/src-tar"
if [ ! -d "$SRC/.git" ]; then
    git clone --quiet "$TAR_GIT_URL" "$SRC"
fi
git -C "$SRC" fetch --quiet origin
git -C "$SRC" checkout --quiet "$TAR_GIT_REV"
test "$(git -C "$SRC" rev-parse HEAD)" = "$TAR_GIT_REV"
cargo build --release --locked --manifest-path "$SRC/Cargo.toml" \
    --target "$TARGET" --bin tarapp

install -m 0755 "$OUT/root-findutils/bin/find" "$OUT/bin/find"
install -m 0755 "$OUT/root-findutils/bin/xargs" "$OUT/bin/xargs"
install -m 0755 "$OUT/root-uu_grep/bin/grep" "$OUT/bin/grep"
install -m 0755 "$OUT/root-sed/bin/sed" "$OUT/bin/sed"
install -m 0755 "$OUT/root-awk/bin/awk" "$OUT/bin/awk"
# Respect a caller-set CARGO_TARGET_DIR (shared target cache).
install -m 0755 "${CARGO_TARGET_DIR:-$SRC/target}/$TARGET/release/tarapp" "$OUT/bin/tar"

# Manifest: pin + hash + size per binary, recorded beside the build
# so the rootfs builders and SBOM work can cite exact inputs.
{
    echo "findutils $FINDUTILS_VERSION (find, xargs)"
    echo "uu_grep $GREP_VERSION (grep)"
    echo "sed $SED_VERSION (sed)"
    echo "awk $AWK_VERSION (awk, hakuxyz/awk)"
    echo "tar uutils/tar@$TAR_GIT_REV (tarapp as tar)"
} > "$OUT/tools.pins"
: > "$OUT/tools.sizes"
total=0
for b in find xargs grep sed awk tar; do
    desc=$(file -b "$OUT/bin/$b")
    case "$desc" in
        *"static-pie linked"*|*"statically linked"*) : ;;
        *) echo "FAIL: $b is not static musl: $desc" >&2; exit 1 ;;
    esac
    size=$(wc -c < "$OUT/bin/$b")
    total=$((total + size))
    echo "$b $size" >> "$OUT/tools.sizes"
    echo "$b: $size bytes (unstripped; builders strip on install)"
done
echo "total $total" >> "$OUT/tools.sizes"
(cd "$OUT/bin" && sha256sum find xargs grep sed awk tar) > "$OUT/tools.sha256"
echo "tools built: $OUT/bin (total $total bytes unstripped)"
echo "conformance: scripts/pure-tools-conformance.sh $OUT/bin"
