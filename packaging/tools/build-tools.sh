#!/bin/sh
# Build the Oxidation Pure alpha text/file tools: find, xargs, grep,
# sed, awk, tar. Decision (Chris, 2026-12-25): all five tool families
# ship in alpha, not scope-only. Scope, pins, sizes, conformance and
# the known gaps are recorded in docs/pure-tools.md.
#
# Pins (exact, --locked everywhere; a pin bump is a reviewed change
# with a fresh conformance run, never a floating "latest"):
# findutils 0.11.0   crates.io (find + xargs only; locate/updatedb
#                    are not shipped, see docs/pure-tools.md;
#                    sha256-verified .crate + local patch below)
# uu_grep   0.2.0    crates.io (binary: grep; sha256-verified
#                    .crate + local patches in patches/, see below)
# sed       0.3.0    crates.io (uutils sed; sha256-verified
#                    .crate + local patch below)
# awk       0.1.2    crates.io (hakuxyz/awk; uutils awk at the
#                    evaluated rev panicked on printf/split/gsub/
#                    getline, see docs/pure-tools.md;
#                    sha256-verified .crate + local patch below)
# tar       uutils/tar git rev below (no crates.io release exists;
#           binary tarapp, installed as tar; local patch below,
#           applied only at the exact pinned rev)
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

# grep carries fourteen local patches (patches/): uu_grep 0.2.0 silently
# swallows recursive traversal errors (dangling symlink under -R,
# unreadable directory, symlink loop), exiting 0/1 where GNU grep
# reports the path and exits 2. cargo install cannot patch a
# registry crate, so fetch the exact .crate, verify its sha256
# against the pin below, apply the patch, and install from path
# (--locked against the crate's own Cargo.lock). A GREP_VERSION
# bump must update the sha256 and re-check the patch in the same
# reviewed change; anything else fails closed here. The third
# patch is performance only: alternations of literals
# (grep -E 'timeout|rollback') missed the substring-scan fast path
# and ran one regex search per line (measured 2026-12-27, BITSoc,
# 183 MB log: -Ec 1703 ms vs GNU 383 ms; 159 ms patched, output
# identical over a 2622-case differential). The fourth patch is
# performance only: case-insensitive literals (grep -ic error)
# missed the substring scan and ran one regex search per line
# (measured 2026-12-27, BITSoc, 156 MB log: -ic 1400 ms vs GNU
# 308 ms; 68 ms patched, output identical over a 7696-case
# differential; non-ASCII chunks keep the regex path because -i
# folds code points a byte search cannot see). The fifth patch is
# performance only: inverted and word-match literals (grep -vc
# INFO, grep -wc error) were excluded from the substring scan and
# ran one regex search per line (measured 2026-12-27, BITSoc,
# 153 MB log: -vc 364 ms vs GNU 112 ms, 87 ms patched; -wc error
# 1391 ms, 97 ms patched; output identical over a 24769-case
# differential; -i/-w non-ASCII chunks keep the regex path). The
# sixth patch is performance only: anchored and `.*`-joined
# literals (grep -c '^2026-12-27T03:', grep -c 'ERROR.*timeout')
# missed the substring scan and ran one regex search per line
# (measured 2026-12-27, BITSoc, 126 MB log: anchored 182 ms vs
# GNU 87 ms, 49 ms patched; dotstar 280 ms vs GNU 110 ms, 39 ms
# patched; output identical over a 44308-case differential;
# multi-segment and -i non-ASCII chunks keep the regex path).
# The seventh patch is performance only: literal-plus-class
# shapes (grep -Ec 'ms=[0-9]{3}$') missed the substring scan and
# ran one regex search per line (measured 2026-12-27, BITSoc,
# 116 MB log: -Ec 'ms=[0-9]{3}$' 521 ms vs GNU 284 ms, 118 ms
# patched; output identical over a 28394-case differential,
# zero differences against GNU on the 21382 GNU-compared cases;
# classes that can match non-ASCII code points and -i keep
# non-ASCII chunks on the regex path, class shapes with no
# scanning literal such as -Ec '[0-9]{3}$' still trail GNU).
# The eighth patch is performance only: no-literal and
# one-byte-literal class shapes (grep -Ec '[0-9]{3}$',
# grep -Ec 'x[0-9]+') missed the substring scan and ran one
# regex search per line (measured 2026-12-27, BITSoc, 143 MB
# log, interleaved medians of 5 under load, output identical
# before/after/GNU on every row: -Ec '[0-9]{3}$' 2176 ms vs
# GNU 344 ms, 79 ms patched; -Ec '[A-Z]{4,5}' 632 -> 114 ms,
# GNU 1609; -Ec '[0-9]{3}' 426 -> 68 ms, GNU 69; output
# identical over a 12437-case differential plus 184 fuzz cases,
# zero new differences against GNU; unanchored multi-atom
# variable shapes with no literal and anchored ones with
# overlapping adjacent sets keep the regex path, and every
# POSIX class plus empty-matchable plans now keep non-ASCII
# chunks on the regex path). The ninth patch is performance
# only: overlapping anchored class shapes (grep -Ec
# '[0-9]+[0-9]+$', grep -Ec '=[0-9]+[0-9]+$') missed the fast
# path or verified candidates with an allocating DP (measured
# 2026-12-27, BITSoc, 149 MB log, interleaved medians under
# load, output identical before/after/GNU on every row: -Ec
# '[0-9]+[0-9]+$' 3669 ms vs GNU 303 ms, 96 ms patched;
# -Ec '=[0-9]+[0-9]+$' 5908 -> 269 ms, GNU 289; -iEc
# '[a-z]+[a-z]+$' 10451 -> 84 ms, GNU 21923; output identical
# over a 12582-case differential plus 192 fuzz cases, zero new
# differences against GNU, and 39 long-line cases where the
# before binary panicked on the regex retry limit now answer
# as GNU does; unanchored multi-atom variable shapes and
# counts over 127 NFA states keep the regex path). The tenth
# patch is performance only: unanchored multi-atom variable
# class shapes (grep -Ec '[0-9]+[0-9]+', '[A-Z]+[0-9]+')
# missed the fast path (measured 2026-12-27, BITSoc, 168 MB
# log, interleaved medians of 5, output identical
# before/after/GNU on every row: -Ec '[0-9]+[0-9]+' 503 ms
# vs GNU 80 ms, 92 ms patched; '[A-Z]+[0-9]+' 527 -> 167 ms,
# GNU 988; no-match '[a-z]+[0-9]+' 4716 -> 804 ms, GNU
# 16862; output identical over an 8910-case differential
# plus 80 fuzz cases and a 136717-check exhaustive oracle,
# zero new differences against GNU, and 15 chunk-boundary
# cases where the before binary timed out on the regex path
# now answer as GNU does; counts over 127 NFA states kept
# the regex path). The eleventh patch is performance only:
# large repetition counts in multi-atom variable class shapes
# (grep -Ec '[0-9]{200,}[0-9]+$') needed more than the NFA's
# 127 states and kept one regex search per line (measured
# 2026-12-27, BITSoc, 123 MB log, interleaved medians of 5,
# output identical before/after/GNU on every row: -Ec
# '[0-9]{200,}[0-9]+$' 2207 ms vs GNU 235 ms, 132 ms patched;
# output identical over a 6339-case differential, zero
# differences against the before binary; counts over 511 NFA
# states keep the regex path). The twelfth patch is
# performance only: unanchored large-count class shapes
# (grep -Ec '[0-9]{200,}[0-9]+') scanned every line byte by
# byte with NFA start-state injection, and counts over 511
# states kept one regex search per line (measured
# 2026-12-27, BITSoc, 127 MB log, interleaved medians of 5,
# output identical before/after/GNU on every row: -Ec
# '[0-9]{200,}[0-9]+' 1018 ms vs GNU 247 ms, 35 ms patched
# via a union-set run prefilter; '[0-9]{600,}[0-9]+$'
# 2639 -> 369 ms, GNU 249, via an eight-word mask to 1023
# states; output identical over a 35672-case differential,
# zero differences against the before binary; counts over
# 1023 NFA states keep the regex path). The thirteenth
# patch is performance only: same-set multi-atom variable
# class shapes (grep -Ec '[0-9]{600,}[0-9]+$',
# '[0-9]{200,}[0-9]+' on a match corpus) ran the NFA step
# per byte, and counts over 1023 states kept one regex
# search per line (measured 2026-12-27, BITSoc, 149 MB log
# and 158 MB match corpus, interleaved medians of 5, output
# identical before/after/GNU on every row: -Ec
# '[0-9]{600,}[0-9]+$' 277 ms vs GNU 263 ms, 35 ms patched;
# match-corpus '[0-9]{200,}[0-9]+' 967 -> 254 ms, GNU 747;
# '[0-9]{1100,}[0-9]+$' 2819 -> 38 ms, GNU 268; the total
# count interval of identical-set atoms is contiguous, so a
# capped run-length count decides the line exactly at any
# repetition count; non-identical counts over 1023 NFA
# states keep the regex path).
# The fourteenth patch is correctness only: competing spellings of
# one setting (-a/-I/--binary-files, -r/-R/-d, --group-separator/
# --no-group-separator) resolved by fixed priority instead of last
# occurrence, and --include/--exclude were two sets applied only
# during recursive traversal, so an excluded command-line operand
# was still searched and a later --include could not re-include a
# file (measured 2026-12-29, BITSoc, GNU grep 3.11: 798-case
# differential, 720 matching before, 765 after, 45 fixed, 0
# regressions; crate tests 31 unit + 96 integration).
GREP_CRATE_SHA256=${GREP_CRATE_SHA256:-a18a870d686d45359362ac917b64941f11dbf2d58a3735fa3c96442460b74b40}
build_grep() {
    echo "== uu_grep $GREP_VERSION (patched) =="
    if [ "$GREP_VERSION" != "0.2.0" ]; then
        echo "FAIL: GREP_VERSION=$GREP_VERSION has no reviewed local" >&2
        echo "patch/sha256 pin in packaging/tools/build-tools.sh;" >&2
        echo "update both (or drop the patch if upstream fixed it)" >&2
        echo "in the same change as the pin bump." >&2
        exit 1
    fi
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    patch_file="$script_dir/patches/uu_grep-$GREP_VERSION-recursive-errors.patch"
    patch_file2="$script_dir/patches/uu_grep-$GREP_VERSION-gnu-escapes-intervals.patch"
    patch_file3="$script_dir/patches/uu_grep-$GREP_VERSION-literal-alternation.patch"
    patch_file4="$script_dir/patches/uu_grep-$GREP_VERSION-case-insensitive-literal.patch"
    patch_file5="$script_dir/patches/uu_grep-$GREP_VERSION-invert-word-literal.patch"
    patch_file6="$script_dir/patches/uu_grep-$GREP_VERSION-anchored-dotstar-literal.patch"
    patch_file7="$script_dir/patches/uu_grep-$GREP_VERSION-class-shape-literal.patch"
    patch_file8="$script_dir/patches/uu_grep-$GREP_VERSION-no-literal-class.patch"
    patch_file9="$script_dir/patches/uu_grep-$GREP_VERSION-overlapping-anchored-class.patch"
    patch_file10="$script_dir/patches/uu_grep-$GREP_VERSION-unanchored-class-nfa.patch"
    patch_file11="$script_dir/patches/uu_grep-$GREP_VERSION-large-count-class-nfa.patch"
    patch_file12="$script_dir/patches/uu_grep-$GREP_VERSION-unanchored-run-prefilter.patch"
    patch_file13="$script_dir/patches/uu_grep-$GREP_VERSION-same-set-run-count.patch"
    patch_file14="$script_dir/patches/uu_grep-$GREP_VERSION-option-order.patch"
    for patch_file_check in "$patch_file" "$patch_file2" "$patch_file3" "$patch_file4" "$patch_file5" "$patch_file6" "$patch_file7" "$patch_file8" "$patch_file9" "$patch_file10" "$patch_file11" "$patch_file12" "$patch_file13" "$patch_file14"; do
        if [ ! -f "$patch_file_check" ]; then
            echo "FAIL: missing grep patch: $patch_file_check" >&2
            exit 1
        fi
    done
    if ! command -v patch >/dev/null 2>&1; then
        echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
        echo "uu_grep patch; in a rust:alpine builder: apk add patch)." >&2
        exit 1
    fi
    crate_file="$OUT/uu_grep-$GREP_VERSION.crate"
    crate_url="https://static.crates.io/crates/uu_grep/uu_grep-$GREP_VERSION.crate"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$crate_file" "$crate_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$crate_file" "$crate_url"
    else
        echo "FAIL: need curl or wget to fetch the pinned uu_grep" >&2
        echo ".crate from crates.io." >&2
        exit 1
    fi
    if ! echo "$GREP_CRATE_SHA256  $crate_file" | sha256sum -c - >/dev/null; then
        echo "FAIL: uu_grep $GREP_VERSION .crate sha256 mismatch" >&2
        echo "(expected $GREP_CRATE_SHA256); refusing to build an" >&2
        echo "unverified grep." >&2
        exit 1
    fi
    rm -rf "$OUT/src-uu_grep" "$OUT/uu_grep-$GREP_VERSION" "$OUT/root-uu_grep"
    tar xzf "$crate_file" -C "$OUT"
    mv "$OUT/uu_grep-$GREP_VERSION" "$OUT/src-uu_grep"
    (cd "$OUT/src-uu_grep" && patch -p1 < "$patch_file" && patch -p1 < "$patch_file2" && patch -p1 < "$patch_file3" && patch -p1 < "$patch_file4" && patch -p1 < "$patch_file5" && patch -p1 < "$patch_file6" && patch -p1 < "$patch_file7" && patch -p1 < "$patch_file8" && patch -p1 < "$patch_file9" && patch -p1 < "$patch_file10" && patch -p1 < "$patch_file11" && patch -p1 < "$patch_file12" && patch -p1 < "$patch_file13" && patch -p1 < "$patch_file14")
    cargo install --path "$OUT/src-uu_grep" --locked \
        --target "$TARGET" --root "$OUT/root-uu_grep" --bin grep
}

# find/xargs carry four local patches (patches/): findutils 0.11.0
# -newerXY/-anewer/-cnewer compared the wrong pair of timestamps
# (candidate X and Y both against the reference mtime), silently
# missing files GNU find reports; xargs dropped empty
# -0/-d items, mangled non-UTF-8 items to U+FFFD, consumed the
# command word for bare -l/-e, rejected -iXX/-d '\\0', and split
# -L lines over the -s limit instead of erroring, all exit 0; and
# find flushed stdout after every entry, ran -name globs through
# the oniguruma regex engine per entry, and did uncached
# getpwuid/getgrgid plus strftime per -ls line (measured
# 2026-12-27, 34.5k-entry tree: -ls 884 -> 189 ms vs GNU 235 ms,
# -name '*.txt' 82 -> 62 ms vs GNU 62 ms; still slower than GNU
# on plain print and metadata predicates, see the patch header);
# and find's time predicates were off by a day under -daystart,
# rejected fractional arguments, and lacked -used/-warn/-nowarn/
# -ignore_readdir_race, while -printf %S printed one decimal
# instead of C %g, -ls led with a space, printed device sizes as
# 0 and left special characters in names unescaped, and
# -files0-from exited 0 on an invalid zero-length name (measured
# 2026-12-29 against GNU findutils 4.10, 438-case differential:
# 341 matching before, 418 after, 77 fixed, 0 regressions; the
# rest are -regextype posix-egrep/posix-awk/gnu-awk and
# -printf %Z failing loudly, --help/--version text, and fixture
# inode/ctime columns).
# Same pinned-.crate pattern as
# grep below: fetch the exact .crate, verify its sha256, apply the
# patch, install from path (--locked). A FINDUTILS_VERSION bump
# must update the sha256 and re-check the patch in the same
# reviewed change; anything else fails closed here.
FINDUTILS_CRATE_SHA256=${FINDUTILS_CRATE_SHA256:-999509a3ca9a9cdc156820463ce2e10cf406dd8e9c39d4bd5c9ae420c8ad7699}
build_findutils() {
    echo "== findutils $FINDUTILS_VERSION (patched) =="
    if [ "$FINDUTILS_VERSION" != "0.11.0" ]; then
        echo "FAIL: FINDUTILS_VERSION=$FINDUTILS_VERSION has no reviewed" >&2
        echo "local patch/sha256 pin in packaging/tools/build-tools.sh;" >&2
        echo "update both (or drop the patch if upstream fixed it) in" >&2
        echo "the same change as the pin bump." >&2
        exit 1
    fi
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    patch_file="$script_dir/patches/findutils-$FINDUTILS_VERSION-newerxy.patch"
    patch_file2="$script_dir/patches/findutils-$FINDUTILS_VERSION-xargs-gnu.patch"
    patch_file3="$script_dir/patches/findutils-$FINDUTILS_VERSION-find-speed.patch"
    patch_file4="$script_dir/patches/findutils-$FINDUTILS_VERSION-time-gnu.patch"
    if [ ! -f "$patch_file" ] || [ ! -f "$patch_file2" ] || [ ! -f "$patch_file3" ] || [ ! -f "$patch_file4" ]; then
        echo "FAIL: missing findutils patch: $patch_file / $patch_file2 / $patch_file3 / $patch_file4" >&2
        exit 1
    fi
    if ! command -v patch >/dev/null 2>&1; then
        echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
        echo "findutils patch; in a rust:alpine builder: apk add patch)." >&2
        exit 1
    fi
    crate_file="$OUT/findutils-$FINDUTILS_VERSION.crate"
    crate_url="https://static.crates.io/crates/findutils/findutils-$FINDUTILS_VERSION.crate"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$crate_file" "$crate_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$crate_file" "$crate_url"
    else
        echo "FAIL: need curl or wget to fetch the pinned findutils" >&2
        echo ".crate from crates.io." >&2
        exit 1
    fi
    if ! echo "$FINDUTILS_CRATE_SHA256  $crate_file" | sha256sum -c - >/dev/null; then
        echo "FAIL: findutils $FINDUTILS_VERSION .crate sha256 mismatch" >&2
        echo "(expected $FINDUTILS_CRATE_SHA256); refusing to build an" >&2
        echo "unverified find." >&2
        exit 1
    fi
    rm -rf "$OUT/src-findutils" "$OUT/findutils-$FINDUTILS_VERSION" "$OUT/root-findutils"
    tar xzf "$crate_file" -C "$OUT"
    mv "$OUT/findutils-$FINDUTILS_VERSION" "$OUT/src-findutils"
    (cd "$OUT/src-findutils" && patch -p1 < "$patch_file" && patch -p1 < "$patch_file2" && patch -p1 < "$patch_file3" && patch -p1 < "$patch_file4")
    cargo install --path "$OUT/src-findutils" --locked \
        --target "$TARGET" --root "$OUT/root-findutils" --bin find --bin xargs
}


# sed and awk each carry one local patch (patches/), same pinned
# .crate pattern as grep/findutils above: fetch the exact .crate,
# verify its sha256, apply the patch, install from path (--locked).
# sed 0.3.0 silently mis-converted replacement case operators
# (\U/\L/\u/\l/\E) and decoded regex \b as backspace so word
# boundaries never matched.
# A second step (2026-12-29, same local patch) fixes the gaps a wider
# differential against GNU sed 4.9 found: `-z` now splits
# records on NUL and terminates output with NUL (it previously
# read the whole input as one record); a missing input file no
# longer stops the run (remaining files are processed, exit 2;
# a directory or other read error exits 4, as do an unopenable
# script file and an undefined label); `s///2g` and `s///g2`
# substitute from the nth occurrence, and a duplicated `p`
# flag is an error; a range `c` prints its text at the range
# end; the `v` command no longer aborts (it accepts addresses
# and compares versions as a tuple); `-b`/`--binary`,
# `-c`/`--copy` (copy back into the original inode under
# `-i`), `--file` and `--line-length` are accepted, and `-l`
# actually sets the `l` wrap width (default 70, 0 means no
# wrap); trailing `#` comments, duplicate labels (last wins),
# `1,+`, `1,2~3`, an empty regex with no previous regex
# (exit 1), and byte escapes (`\xff` is the byte 0xFF in a
# pattern, replacement and `y`, in any locale) match GNU, as
# does `--posix` disabling the GNU regex and case-conversion
# escapes. Differential: 514 cases against GNU sed 4.9
# (stdout, exit code and output files compared), 354 matching
# before, 505 after, 0 regressions; the 9 remaining
# differences are `--help`/`--version` text, `-h`/`-V` and
# no-argument help, `--debug` annotation, and the `-a`/
# `--all-output-files` and `--script-file` extensions GNU 4.9
# does not have. Crate tests 392 unit + 334 integration passed
# (2 ignored). Binary +21,880 B (3,212,232 -> 3,234,112, fat
# LTO). Remaining sed gaps are loud: `--debug` is accepted but
# not annotated, and `-h`/`-V` print help/version where GNU
# exits 1.
# awk 0.1.2 skipped END rules after
# exit, ignored RS, and stripped CR from CRLF records/fields.
# The awk patch also carries record-path speed work (measured
# 2026-12-27, BITSoc host, 400k-line corpus, median of 18
# interleaved runs: `{s+=$2} END{print s}` 1397 -> 449 -> 394 ->
# 303 ms vs gawk 5.3.1 at ~113 ms, output byte-identical; still
# ~2.7x slower than gawk on that workload, no parity claim):
# rules held in Rc instead of deep-cloned per record, slice-based
# field splitting, fields $0..$NF in a Vec<Scalar> instead of
# "$n" entries in the globals HashMap (slots above a shrunken NF
# cleared to uninit, buffers kept), borrowed $0 for pattern
# match/print/length, reused line buffer, literal field-index
# and plain-variable `+=` fast paths, exact short-integer
# input parsing, borrowed numeric field/variable reads in
# arithmetic (no Scalar clone per read), borrowed `print $n`,
# lazy number-to-string (a numeric result's string form is
# formatted on demand, not allocated per operation), and
# pattern-path work: compiled regexes cached in Rc (a cloned
# Regex does not share the DFA cache pool, so the old cache
# rebuilt the DFA on every record: `/ox.*on/ {c++}` 10921 ->
# 388 ms, median of 12 interleaved runs, same corpus/host,
# gawk ~89 ms, still ~4.4x slower, no parity claim), a
# substring-search fast path for plain-literal, ^/$-anchored
# literal, and literal-alternation patterns (`/oxidation/
# {c++}` 614 -> 319 ms, `/^oxidation/` 3309 -> 317 ms), and
# borrowed `~`/`!~`/`match()` pattern constants. A fifth step
# makes field splitting lazy ($0 stored unsplit; fields/NF
# materialize on first field/NF access, and FS/IGNORECASE/NF/
# field assignment materializes first so mid-record FS changes
# keep the read-time FS; materialization writes slots directly
# for default/single-char/empty FS, no Vec of slices):
# `/oxidation/ {c++}` 326 -> 163 ms, `{s+=$2}` 303 -> 221 ms,
# `{}` 229 -> 54 ms, median of 12 interleaved runs, same
# corpus/host under heavy parallel load, gawk ~77/113/48 ms,
# still slower than gawk on every workload, no parity claim.
# A sixth step updates plain-variable c++/c--/++c/--c in place
# (one globals lookup, set_num on the existing slot; specials,
# arrays and field/index targets keep the general path) and
# drops a duplicate globals lookup from plain-variable +=:
# {c++} 109 -> 84 ms, /oxidation/ {c++} 154 -> 131 ms,
# {s+=$2} 229 -> 217 ms, {} unchanged ~53 ms, median of 15
# interleaved runs, same corpus/host under heavy parallel
# load, gawk ~56/79/117/47 ms, still slower than gawk on
# every workload, no parity claim. Binary size unchanged.
# Correctness fixes in the same patch (2026-12-27, differential
# vs gawk 5.3.1): `$2++`/`$i++`/`$NF++`/`$a[1]++` increment the
# field, not its index (was `$(2++)`, a runtime error, or
# NF/a[1]/i incremented); compound assignment evaluates the RHS
# before the target subscript/index and value (`c += c++` is 11
# from c=5, was 10; `a[i] += (i = 2)` writes a[2]), with the
# target index/subscript evaluated once (`a[i++]++`,
# `a[i++] += 100` touch element 1 only); `do stmt; while (...)`
# parses (was a parse error; block form already worked).
# 386-case differential: 300 generated inc/dec cases identical
# before/after/gawk, targeted 36/86 -> 85/86 matching gawk
# (remaining: gsub assignment argument, pre-existing). Bench
# sanity same corpus/host under heavy parallel load: counter
# and `s += $2` medians within load noise of the sixth step,
# output sha256 identical, still slower than gawk, no parity
# claim. Further correctness fix (2026-12-27): a
# non-changeable sub/gsub third argument is a parse error, as
# in gawk (`gsub(/o/, "0", s = "foo")`, `x++`, `(s)`, `+s`;
# was evaluated and silently not written back), keeping
# gawk's constant-folded forms (`"foo"`, `1 + 2`, `!"foo"`
# return the count, result dropped). Parentheses/unary plus
# survive parsing (`(s)++` syntax error, `+s` numeric
# conversion); assignment/inc-dec to a non-lvalue and a
# subscript of a non-array are parse errors; `-!1` parses;
# `match(s, /re/, a = "x")` is fatal. Differential vs gawk
# 5.3.1: 202 targeted sub/gsub cases 85 -> 202 matching, 14
# similar-builtin 4 -> 14, 42 regression 37 -> 40 (2
# pre-existing unchanged), no regressions. Bench sanity
# 400k-line corpus, median of 15 interleaved runs under heavy
# parallel load, output sha256 identical: gsub medians within
# load noise, still slower than gawk, no parity claim.
# Further correctness fixes (2026-12-27): exponentiation
# binds tighter than unary minus (`-2^2` is -4, was 4;
# `2^-2^2` is 2^-4), and an untyped variable passed to a
# function binds by deferred alias, so array use of the
# parameter materializes the caller's array (`f(b)` with
# `a[1]=99` inside sets b[1], was lost; delete/split into
# the parameter and same-name/shadowed array parameters
# likewise), while scalar use types the caller scalar and
# array use of a typed scalar is fatal, as in gawk.
# Differential vs gawk 5.3.1 (stdout+exit): 266 cases
# 132 -> 259 matching (pow 35 -> 112/112, array-parameter
# 11 -> 50/51, typing 7 -> 18/18), no regressions; the 7
# remaining are pre-existing typing/exit divergences.
# Bench sanity 400k-line corpus, median of 15 interleaved
# runs under heavy parallel load, output sha256 identical
# to gawk/before except the two fixed programs: record
# workloads within load noise, scalar user-function calls
# ~5% slower, still slower than gawk, no parity claim.
# Further correctness fixes (2026-12-27): a scalar read
# types a still-untyped variable as an unassigned scalar
# (`print b; print typeof(b)` is "unassigned", and array
# use after a scalar read is fatal, as in gawk; typeof/
# isarray and passing the variable on still do not type
# it); using an array in a scalar context is fatal
# (`print b`, `b = 5`, `b = a`, `b++`, `b += 1`, assigning
# to ARGV/ENVIRON, array parameter read as a scalar; was
# empty output or a panic; `length(array)` stays the
# element count); array use of a parameter already read
# as a scalar in the same/forwarding frame is fatal;
# `exit`/`next`/`nextfile` inside a function unwind to
# the calling rule (exit runs END with its code, next
# skips the record; next from BEGIN/END is fatal, and
# direct next/nextfile in BEGIN/END is a parse error).
# Differential vs gawk 5.3.1 (stdout+exit): 294 cases
# 191 -> 293 matching, no regressions; the 1 remaining
# is an unassigned element passed as an array parameter
# (`f(b[1])`, nested-array semantics, pre-existing).
# Bench sanity 400k-line corpus, median of 9 interleaved
# runs under heavy parallel load (loadavg ~25-29),
# output sha256 identical to gawk/before/after: medians
# within load noise of before, still slower than gawk
# on every workload except the empty action, no parity
# claim.
# A seventh step borrows the string form in substr/length
# (conv_cow instead of a conv_str clone of the whole string)
# and slices ASCII substr input by bytes instead of
# collecting a Vec<char> per call (non-ASCII keeps the char
# path; the input snapshot still precedes start/len
# evaluation): `{s=substr($2,1,4) "-" $3; c+=length(s)}`
# 755 -> 644 ms and a BEGIN substr/concat loop 224 -> 161 ms,
# median of 11 interleaved runs, 400k-line corpus, BITSoc
# host under heavy parallel load (loadavg ~26-31), gawk
# ~203/44 ms, output sha256 identical to gawk/before/after
# on 13 workloads; other workloads within load noise, still
# slower than gawk overall, no parity claim. Reconstructed
# 493-case differential vs gawk 5.3.1 (342 substr grid, 50
# pow, 49 typing/array/exit families, 30 arithmetic, 22
# length/general): 490 matching before and after, 0
# regressions, before/after identical on every case; the 3
# mismatches are pre-existing (f(b[1]) nested arrays,
# RLENGTH -1 on no match, ENVIRON count). Binary size
# unchanged.
# An eighth step makes printf/sprintf formatting append in
# place: the format string and %s arguments borrow instead of
# cloning, literal runs copy in one slice instead of char by
# char, %d/%u/%x/%X/%o/%c convert into stack buffers, and
# width/precision padding appends directly instead of
# allocating a String per conversion plus one per pad.
# Semantics are byte-identical (including pre-existing
# divergences such as %.0d of 0 printing 0 and %#08x zero
# padding before the 0x prefix): 400k-line corpus, BITSoc
# host under heavy parallel load (loadavg ~32-37), median of
# 11 interleaved runs, output sha256 identical to
# gawk/before/after on 11 workloads: printf "%s %d %.2f"
# 945 -> 602 ms (gawk 594), "%s %s %s" 844 -> 517 (gawk
# 167, still ~3x slower), "%d %d %d" 837 -> 458 (gawk
# 700), "%.2f %.4f" 952 -> 768 (gawk 633), a width/prec
# mix 1310 -> 638 (gawk 786), sprintf+length 1005 -> 759
# (gawk 612); empty/sum/assoc/substr/function medians
# within load noise. Faster-than-gawk only on the two
# measured integer/width workloads above, no general
# parity claim. 1341-case differential vs gawk 5.3.1
# (printf conversion/flag/width/prec grid, star width/
# prec, substr/length grid, general families): 1231
# matching before and after, 0 regressions, before/after
# identical on every case; the 110 mismatches are
# pre-existing (mostly %a flag/prec handling, %.0d of 0,
# %#08x padding, f(b[1]) nested arrays, RLENGTH -1).
# Binary +8192 B (2,605,960 -> 2,614,152, thin LTO).
# A ninth step removes per-call allocation from user-function
# frames: function definitions are held in Rc (a call cloned
# the name and parameter strings), argument/saved-slot Vecs
# are reused frame buffers instead of fresh allocations,
# argument values move into parameters instead of cloning,
# saved slots name parameters by index instead of a cloned
# String, and a parameter already in globals swaps its slot
# in place (old value moved out and back, no key clone).
# Extra-local alias cells and a parameter absent from
# globals still allocate, as before. Semantics unchanged
# (alias/array-parameter/shadowing paths untouched):
# 400k-line corpus / 400k-call BEGIN loops, BITSoc host
# under heavy parallel load (loadavg ~29), median of 9
# interleaved runs, output sha256 identical to
# gawk/before/after: {s+=f($5)} 621 -> 450 ms (gawk 187),
# BEGIN f(i) loop 482 -> 303 ms (gawk 73, still ~4x
# slower), two-parameter 675 -> 402 ms (gawk 88),
# extra-local 928 -> 730 ms (gawk 85); empty/sum/assoc/
# printf/substr medians within load noise, still slower
# than gawk overall, no parity claim. 167-case
# differential vs gawk 5.3.1 (function bodies/arity/
# shadowing/extra locals/array parameters/aliasing/
# recursion/exit-next, general grid): 164 matching before
# and after, 0 regressions, before/after identical on
# every case; the 3 mismatches are pre-existing (f(b[1])
# nested arrays, printf-as-expression exit code). Crate
# tests 39/39. Binary size unchanged (2,528,136 B, fat LTO).
# A tenth step removes per-lookup allocation and double
# hashing from associative-array access: the subscript key
# fills a reusable buffer in place (field/variable/literal/
# multi-subscript forms borrow their string form instead of
# cloning the field Scalar and then conv_str-cloning it into
# a fresh key String, and the array name is no longer cloned
# per access), a hit updates/reads through one get_mut
# lookup instead of get+insert (or contains_key+get)
# hashing the subscript twice and dropping the fresh key,
# a miss moves the buffer into the map as the new key, and
# a[i] in a numeric context borrows the element slot
# instead of cloning it. Evaluation order, element
# creation on reference, scalar typing of an untyped
# subscript variable, and errors are unchanged; the
# array-name lookup in ensure_array and numeric-subscript
# formatting still cost what they did. 400k-line corpus /
# 400k-iteration BEGIN loops, BITSoc host under heavy
# parallel load (loadavg rising to ~19), median of 7
# interleaved runs, output sha256 identical to
# gawk/before/after: {c[$2]++} 325 -> 248 ms (gawk 102,
# still ~2.4x slower), {c[$2]++; s+=c[$2]} 487 -> 353 ms
# (gawk 145), BEGIN a["k"]++ loop 215 -> 130 ms (gawk
# 52), s+=a["k"] 292 -> 165 ms (gawk 54), a[k]++ with a
# variable subscript 263 -> 165 ms (gawk 55), numeric
# a[i%997]++ 336 -> 313 ms (gawk 61, formatting-bound);
# sum/empty controls within load noise, still slower
# than gawk overall, no parity claim. 159-case
# differential vs gawk 5.3.1 (assoc insert/update/delete,
# iteration, SUBSEP/multi-subscript, numeric/string/
# field/variable subscripts, split/asort/asorti, in,
# length(array), typeof, array parameters, subscript
# side effects and errors, general grid): 158 matching
# before and after, 0 regressions, before/after identical
# on every case; the 1 mismatch is pre-existing
# (typeof of a just-created element). Crate tests 39/39.
# Binary +4096 B (2,528,136 -> 2,532,232, fat LTO).
# An eleventh step removes per-call allocation for
# extra-local parameters: they bind to a still-untyped
# globals slot (Scalar::untyped) instead of an eagerly
# allocated deferred-alias cell + callers Vec + alias-map
# entry + active_params name clone on every call, the
# alias is created only when an extra local is forwarded
# still untyped, and parameter-name Strings recycle
# through a bounded pool (keys recovered with remove_entry
# on restore) instead of a fresh clone per bind/restore.
# typeof/scalar-read typing/array materialization/delete/
# split/shadowing semantics unchanged. 400k-line corpus /
# 400k-iteration BEGIN loops, BITSoc host at loadavg
# ~0.7-1.3, median of 7 interleaved runs, output sha256
# identical to gawk/before/after: two extra locals
# 1089 -> 634 ms (gawk 220), four extra locals
# 1569 -> 850 ms (gawk 235), unused extra locals BEGIN
# loop 843 -> 386 ms (gawk 96), assigned 992 -> 484 ms
# (gawk 112), extra-local array 1102 -> 751 ms (gawk
# 219); controls within load noise, still slower than
# gawk overall, no parity claim. 99-case differential vs
# gawk 5.3.1 (extra-local typing/forwarding/recursion/
# shadowing, general grid): 0 regressions, before/after
# identical on every case, 2 pre-existing gawk mismatches
# (nested-array element assignment, typeof after match()
# array argument). Crate tests 39/39. Binary size
# unchanged (2,532,232 B).
# A twelfth step flattens string concatenation into one
# buffer with borrowed operands: a concat chain recurses
# into a single String, field/variable/literal/element
# operands append in place instead of cloning their
# Scalar per operand, and intermediate levels no longer
# allocate + re-parse per level; other operands keep the
# general eval path (order/side effects/typing/errors
# unchanged). 400k-line corpus / 400k-iteration BEGIN
# loops, BITSoc host at loadavg ~2.0-2.5, median of 7
# interleaved runs, output sha256 identical to
# gawk/before/after: {x=$1 "-" $3 "-" $4} 705 -> 357 ms
# (gawk 161), concat+length 634 -> 454 ms (gawk 215),
# print concat 699 -> 391 ms (gawk 191), element concat
# 369 -> 253 ms (gawk 135), BEGIN variable concat
# 402 -> 263 ms (gawk 51), numeric concat 599 -> 440 ms
# (gawk 101); printf/sum/assoc/function/empty controls
# within load noise, still slower than gawk overall, no
# parity claim. 188-case differential vs gawk 5.3.1
# (concat operands/chains/CONVFMT/typing/array-element/
# side-effect order, general grid): 0 regressions,
# before/after identical on every case, 3 pre-existing
# gawk mismatches (division-by-zero exit code x2, typeof
# of a just-created element). Crate tests 39/39. Binary
# +4096 B (2,532,232 -> 2,536,328, fat LTO).
# A thirteenth step borrows simple printf/sprintf
# arguments instead of cloning them: when every argument
# is a string/number literal, a $n with a literal index,
# or a plain existing scalar variable, the formatter reads
# the literal, field slot or variable in place (no Scalar
# clone per argument), and the argument Vec and output
# String are reused buffers instead of fresh allocations
# per call. Anything else (calls, assignments, subscripts,
# specials, arrays, aliases, untyped extra locals, missing
# variables, negative fields) keeps the general eval path,
# so evaluation order, side effects, scalar typing and
# errors are unchanged; simple arguments cannot mutate
# anything, so borrowed slots hold exactly the values
# evaluation would have captured. 400k-line corpus /
# 400k-iteration BEGIN loops, BITSoc host at loadavg
# ~3.4, median of 7 interleaved runs, output sha256
# identical to gawk/before/after: printf "%s %s %s" fields
# 517 -> 339 ms (gawk 190), "%s" one field 374 -> 303 ms
# (gawk 114), "%d %d %d" fields 555 -> 384 ms (gawk 763),
# mixed "%s %d %.2f" 676 -> 550 ms (gawk 642), BEGIN
# printf "%s %s %s" constants 348 -> 173 ms (gawk 95),
# BEGIN literal-only printf 288 -> 140 ms (gawk 70),
# BEGIN printf variables 335 -> 234 ms (gawk 84),
# sprintf+length 463 -> 327 ms (gawk 116); print/sum/
# empty controls within load noise, still slower than
# gawk overall, no parity claim. 1184-case differential
# vs gawk 5.3.1 (format/argument grid, fields, specials,
# mutation order, typing, errors, redirection): 0
# regressions, before/after identical on every case, 61
# pre-existing gawk mismatches identical before/after.
# Crate tests 39/39. Binary +20480 B (2,536,328 ->
# 2,556,808, fat LTO).
# A fourteenth step replaces SipHash with a fast
# deterministic FxHash-style hasher on the interpreter's
# internal name maps (globals, arrays, aliases, funcs):
# every variable read/write, array reference and function
# call hashes a short identifier, and SipHash dominated
# those paths after the allocation work above. The name
# maps are never iterated, so their order is
# unobservable; user array element maps keep the default
# hasher, so `for (k in a)` order is unchanged (verified
# identical before/after), and keys are program
# identifiers, not input data. 400k-line corpus / 400k
# BEGIN loops, BITSoc host at loadavg ~1.1-1.7, median of
# 7 interleaved runs, output sha256 identical to
# gawk/before/after on 43 workloads: BEGIN sum loop
# 116 -> 69 ms (gawk 30), variable read 122 -> 70 (30),
# empty loop 67 -> 48 (25), one-parameter call 243 -> 156
# (64), two-extra-local call 477 -> 300 (91), concat loop
# 173 -> 143 (27), index loop 224 -> 180 (48), sprintf
# loop 257 -> 182 (gawk 235), record printf fields
# 306 -> 295 (173), print fields 378 -> 348 (174);
# empty-record/count controls flat, still slower than
# gawk overall, no parity claim. 187-case differential
# vs gawk 5.3.1 (arithmetic/comparison grid, many-name
# globals/arrays/functions, arity/extra-local/alias
# grid, string builtins, records, errors, for-in order):
# 0 regressions, before/after identical on every case,
# 11 pre-existing gawk mismatches identical before/after.
# Crate tests 39/39. Binary size unchanged (2,556,808 B,
# fat LTO).
# A fifteenth step formats integral values through the
# integer path instead of f64 `{:.0}` (push_int_str, used
# by numeric subscripts, numeric concat operands, printed
# integers and int_str): f64 precision formatting costs
# ~230 ns against ~27 ns for the i64 form (measured on
# BITSoc), and the conversion runs per numeric subscript,
# which made a[i%997] assign/read 499 ms against 143 ms
# for the same loop with a string subscript. An integral
# f64 in [-2^63, 2^63) converts to i64 exactly with a
# byte-identical decimal form; outside that range (and
# for non-integral printf fallbacks) the f64 form is kept
# exactly. 400k-iteration BEGIN loops, BITSoc host at
# loadavg ~1.4-1.5, median of 7 interleaved runs, output
# sha256 identical to gawk/before/after on 11 workloads:
# numeric subscript assign/read 499 -> 290 ms (gawk 103,
# still ~2.8x slower), numeric delete loop 506 -> 302
# (157), numeric concat loop 225 -> 155 (91); controls
# within load noise, still slower than gawk overall, no
# parity claim. 147-case differential vs gawk 5.3.1
# (numeric subscript/concat/print/sprintf forms across
# 0, -0, 2^53, the i64 boundary, 1e21, fractions,
# CONVFMT/OFMT, delete, for-in order, records): 0
# regressions, before/after identical on every case, 10
# pre-existing gawk mismatches identical before/after.
# Crate tests 39/39. Binary size unchanged (2,556,808 B,
# fat LTO).
# A sixteenth step makes sub/gsub allocation-light: a
# constant pattern and a literal replacement borrow from
# the AST, a plain variable or literal field target
# borrows its string form in place, the result builds
# into a reusable buffer with the replacement expanded
# in place (no String per match), and a plain-literal
# pattern takes the substring path used for matching
# instead of the regex engine. The old path cloned the
# pattern, replacement, target expression, target value
# and its string form per call, so even a no-match gsub
# cost several allocations; evaluation order, scalar
# typing, errors and the count-0-no-assign rule are
# unchanged, and non-literal patterns keep the regex
# engine iterated exactly as replace_all did, empty
# matches included. 400k-iteration BEGIN loops / 400k-
# line corpus, BITSoc host at loadavg ~1.2-1.6, median
# of 7 interleaved runs, output sha256 identical to
# gawk/before/after on 15 workloads: gsub(/foo/,"qux",t)
# 684 -> 434 ms (gawk 290, still ~1.5x slower), no-match
# gsub 367 -> 201 (99), constant-target gsub 456 -> 194
# (gawk 247), sub 483 -> 297 (157), regex gsub
# 745 -> 554 (gawk 622), &-replacement gsub 580 -> 350
# (257), field-target gsub 699 -> 490 (300), record
# gsub 579 -> 329 (266); controls within load noise,
# still slower than gawk overall, no parity claim.
# 577-case differential vs gawk 5.3.1 (pattern/string/
# replacement grids incl. empty matches and &/backslash
# forms, field/record/subscript/special targets,
# IGNORECASE, alias/extra-local targets, errors, general
# grid): 0 regressions, before/after identical on every
# case, 12 pre-existing gawk mismatches identical
# before/after. Crate tests 39/39. Binary size unchanged
# (2,556,808 B, fat LTO).
# A seventeenth step makes gensub allocation-light the
# same way: a constant pattern, a literal replacement and
# a literal how borrow from the AST, a plain variable or
# literal field target borrows its string form in place,
# and the result builds directly into its one returned
# String with the replacement expanded in place (no
# String per match, \0 the whole match and \1..\9 empty
# on the plain-literal substring path, which has no
# groups). The old path cloned the pattern, the
# replacement, how, the target expression, the target
# value and its string form, then let replace_all
# allocate its own result plus one String per match (the
# n-th form cloned the target too), so even a no-match
# gensub paid several allocations; evaluation order
# (pattern, replacement, how, target, then pattern
# compile), scalar typing and errors are unchanged, and
# non-literal patterns keep the regex engine iterated
# exactly as replace_all did, empty matches included.
# 400k-iteration BEGIN loops / 400k-line corpus, BITSoc
# host at loadavg ~1.1, median of 7 interleaved runs,
# output sha256 identical to gawk/before/after on 16
# workloads: gensub(/foo/,"qux","g",t) 635 -> 306 ms
# (gawk 284, still slower), no-match gensub 441 -> 228
# (104), n-th gensub 555 -> 329 (236), regex gensub
# 786 -> 516 (gawk 647), group-swap gensub 786 -> 531
# (gawk 1560), &-replacement gensub 652 -> 332 (303),
# constant-target gensub 583 -> 314 (288), field-target
# gensub 644 -> 348 (290), record gensub 615 -> 349
# (323); controls within load noise, still slower than
# gawk on the literal workloads, no parity claim.
# 1048-case differential vs gawk 5.3.1 (pattern/string/
# replacement/how grids incl. empty matches and
# &/backslash/group forms, dynamic arguments and
# side-effect order, field/record/subscript/special/
# alias/extra-local targets, IGNORECASE, errors,
# sub/gsub spot grid): 0 regressions, before/after
# identical (stdout+exit+stderr) on every case, 50
# pre-existing gawk mismatches identical before/after.
# Crate tests 39/39. Binary size unchanged (2,556,808 B,
# fat LTO).
# An eighteenth step makes function parameters resident:
# restoring a frame no longer removes each parameter entry
# from globals (and the next call re-inserts it with a
# pooled key); it leaves the slot in place as a still-untyped
# resident value, exactly the state a never-touched variable
# is in (typeof "untyped", a scalar read types it
# "unassigned", array use materializes it, delete makes it
# an empty array, passing it on aliases it, error wording
# included), so steady-state calls swap each parameter slot
# in place with one lookup per side. Special variables keep
# the removal, and one slot per distinct parameter name in
# the program text is retained. A variable read also skips
# the arrays-map probe when no array exists. Isolation:
# binding/restoring 8 unused parameters cost ~293 ms of the
# 400k-call loop over a zero-parameter call. 400,000-iteration
# `BEGIN` loops, BITSoc host at loadavg ~1.0, median of 7
# interleaved runs, output sha256 identical to
# gawk/before/after on 11 workloads: extra-local call
# `f(1,2,3,4,5)` with three extra locals 545 -> 437 ms
# (gawk 159, still ~2.7x slower), plain one-parameter call
# 152 -> 141 (65); concat/subscript/gensub/gsub/match/sum/
# empty controls within load noise, still slower than gawk
# on every workload except match, no parity claim. A
# 152-case differential vs gawk 5.3.1 (resident-slot
# lifecycle, typeof/isarray/delete/array materialization
# after calls, alias forwarding, recursion, special-variable
# parameters, parameter-count grid, errors): 0 regressions,
# before/after identical (stdout+exit+stderr) on every
# case; the 17 mismatches vs gawk are pre-existing
# (special-variable parameters and a leading-comma
# parameter list, both rejected by gawk at parse time)
# and identical before/after. Crate tests 39/39. Binary
# size unchanged (2,556,808 B, fat LTO).
# A nineteenth step shares scalar strings: the string part
# of a Scalar is now an `Rc<String>` (None for the empty
# form, so numvals still allocate nothing) instead of an
# owned String, so cloning a string-valued scalar on every
# variable read, assignment, argument pass and return bumps
# a refcount instead of allocating and copying the buffer.
# In-place field rewrites reuse the buffer only when the Rc
# is uniquely owned, so a shared string is never mutated.
# Isolation: assigning one string variable to another cost
# ~132 ms of a 400k loop vs gawk's ~26. 400,000-iteration
# `BEGIN` loops plus 200k-record inputs, BITSoc host at
# loadavg ~2.8, median of 7 interleaved runs, output sha256
# identical to gawk/before/after on 18 workloads: string
# assign 132 -> 71 ms (gawk 26), concat of two variables
# 150 -> 140 (46), string concat with a number 163 -> 147
# (96), gensub no-match 152 -> 139 (76), match 130 -> 102
# (141 for gawk on that workload), record string field
# 176 -> 163 (55); extra-local call, plain call, gsub,
# sum, empty and record controls within load noise, still
# slower than gawk on every workload except match and
# gensub, no parity claim. A 135-case differential vs gawk
# 5.3.1 (shared-string mutation hazards: gsub/sub/concat/
# inc-dec on copies, string parameters, array elements,
# field and $0 copies, NF/FS changes, value/typeof matrix):
# 0 regressions, before/after identical (stdout+exit+
# stderr) on every case; the 1 mismatch vs gawk is
# pre-existing (rand sequence) and identical before/after.
# Crate tests 39/39. Binary 2,556,808 -> 2,552,712 B
# (fat LTO).
# A twentieth step fixes spaced concatenation: the parser
# read any `name (` as a call, so the split-join idiom
# `out=out (i>1?"-":"") parts[i]` failed with "unknown
# function out". The lexer now records whether a token had
# whitespace (or a comment / line continuation) before it,
# and a spaced `name (` is a call only for a built-in
# (`length (s)` still calls, as in gawk), a parse error
# for a user function (gawk rejects `f (x)`), and
# concatenation otherwise. The `for` init now parses as a
# full expression (only `for (k in a)` is special), so
# concat in the init works too; the two dead for-init
# helper parsers are removed. A 90-case differential vs
# gawk 5.3.1 (split-join, concat/ternary, spaced and
# unspaced built-in/user/variable/unknown names, tab and
# line-continuation spacing, function bodies, for loops):
# 88 cases match gawk on stdout+exit, 31 previously
# failing cases now match, 0 regressions; the 2 remaining
# mismatches are pre-existing and unchanged (exit code
# for calling a variable, atan2 argument order). Crate
# tests 39/39. Binary 2,552,712 -> 2,548,616 B (fat LTO).
# A twenty-first step fixes the two remaining mismatches
# from the twentieth step's differential. `atan2(y, x)`
# computed the arguments swapped (`atan2(1, 0)` printed 0,
# not 1.5708); it now passes them in gawk's order. Calling
# a variable as a function (`x = 3; x(1)`) exited 2 at
# runtime after earlier output; the parser now records
# names used as a variable or array in source order
# (parameters seed their function body, special variables
# count too) and rejects the call at parse time, exit 1
# with nothing run, as in gawk. A name only ever called
# stays a runtime fatal, exit 2, and a spaced `x (1)` is
# still concatenation. The math built-ins also get gawk's
# fixed-arity parse check (`sin()` panicked, `atan2(1)`
# silently used 0). A 108-case differential vs gawk 5.3.1
# (atan2 grid, math arity, variable/array/parameter/
# special-variable calls, spaced calls, general sample):
# 106 cases match gawk on stdout+exit, 56 previously
# failing cases now match, 0 regressions; the 2 remaining
# mismatches are a last-digit `%.17g` atan2 difference
# and a variable assigned inside one function body called
# in a later rule. Crate tests 39/39. Binary
# 2,548,616 -> 2,552,712 B (fat LTO).
# A twenty-second step closes the two symbol-order gaps the
# twenty-first step left. A `-v x=3` variable called in the
# program (`x(1)`) exited 2 at runtime; `-v` names now seed
# the parser as variables defined before the program text,
# so the call is a parse error, exit 1, as in gawk. Rule and
# function-body units were parsed separately, so a variable
# assigned inside an earlier function body and called in a
# later rule also exited 2; units now parse in textual
# order sharing one variable list (parameters seed only
# their body and do not leak, other body names are globals
# and do), so call-before-assign stays a runtime fatal,
# exit 2, in either unit order. The same symbol table now
# rejects defining a function whose name is already a
# variable, a `-v` name, a built-in or an earlier function,
# using a defined function as a variable/array, a parameter
# named after its own function, and duplicate parameters,
# all parse errors as in gawk; a parameter may still shadow
# another function or a global. An 81-case differential vs
# gawk 5.3.1 (`-v` calls/definitions, cross-unit order in
# both directions, parameter leakage/shadowing, definition
# collisions, interleaved rules/functions, general sample):
# 79 cases match gawk on stdout+exit, 30 previously failing
# cases now match, 0 regressions; the 2 remaining
# mismatches are pre-existing and unchanged (a last-digit
# `%.17g` atan2 difference -- the musl libm result is 1 ulp
# above the correctly rounded value gawk's glibc returns,
# verified against MPFR -- and a pattern-only rule on the
# same line before a function definition). Crate tests
# 39/39. Binary 2,552,712 -> 2,560,904 B (fat LTO).
# A twenty-third step closes the two awk gaps the
# twenty-second step left. A pattern-only rule on the same
# line before a function definition (`NR==1 function
# f(){...}`) was read as a complete rule; it is now a
# syntax error, exit 1, as in gawk (a newline or `;`
# before `function` still makes it a rule, a
# backslash-newline continuation does not). And `-v`
# names were accepted unchecked: an illegal name
# (`-v 1x=3`), a keyword or built-in (`-v length=3`,
# `-v BEGIN=3`, `-v fflush=3`) and an array name
# (`-v ENVIRON=3`, `-v PROCINFO=3`) are now fatal,
# exit 2, with gawk's wording, before the program is
# parsed (a missing `-f` source file is still reported
# first); operand assignments (`length=3` after the
# program) are fatal the same way when reached, after
# BEGIN. `-v ARGV=3` stays silently ignored, as in
# gawk, while an `ARGV=3` operand is fatal. The same
# top-level rule-form family: BEGIN/END without an
# action, a pattern followed by a bare statement
# (`NR==1 print`; `print`/`printf` no longer continue a
# concatenation), and stray `;` empty rules are parse
# errors, while a function body brace or a parameter
# after a comma may sit on a later line, and a function
# whose `{` is not on line 1 parses again (the
# twenty-second step's line-number newlines broke it).
# Redefining `fflush`/`patsplit` and the gettext
# built-ins is also rejected now. A 173-case
# differential vs gawk 5.3.1 (pattern/function layout,
# rule termination, `-v` and operand name validation,
# general sample): 170 cases match gawk on stdout+exit,
# 98 previously failing cases now match, 0 regressions;
# the 3 remaining mismatches are pre-existing and
# unchanged (chained comparisons `1==1==1`, juxtaposed
# statements `print 1 print 2`, and BEGINFILE/ENDFILE
# not implemented). Crate tests 39/39. Binary
# 2,560,904 -> 2,569,096 B (fat LTO).
# A twenty-fourth step closes the three awk gaps the twenty-
# third step left. Chained comparisons (`1 == 1 == 1`, `1 < 2
# < 3`) are now a syntax error, exit 1, as in gawk: the
# relational operators are non-associative and bind tighter
# than `~`/`!~`/`in`, so `"a" ~ /a/ == 1` is `"a" ~ (/a/ ==
# 1)`, `1 in a == 1` is `(1 in a) == 1`, a leading `!` is a
# unary operator (`!NR == 1` is `(!NR) == 1`), and an
# assignment may be a comparison operand (`1 == x = 2`).
# Juxtaposed simple statements in a block (`print 1 print 2`,
# `x = 1 print x`) are a syntax error too; a statement ending
# in a block, an empty body or a do-while needs no terminator,
# and `else` needs one before it unless the then-branch ends
# in a block. The print redirection target is a concatenation,
# so `print 1 > 2 > 3` is a syntax error, and `getline print`
# no longer reads `print` as its target. BEGINFILE/ENDFILE are
# implemented: they run around every input source (files, `-`,
# and the implicit standard input, whose ARGIND is one past
# the last operand), with FNR 0 and $0/NF cleared in BEGINFILE
# and the last record in ENDFILE; an unopenable file runs
# BEGINFILE with ERRNO set, `nextfile` there skips it with no
# ENDFILE, a directory is skipped with a warning, and anything
# else is fatal after BEGINFILE with no ENDFILE or END. `next`
# in BEGINFILE, `next`/`nextfile` in ENDFILE and a non-
# redirected `getline` in either are parse errors directly and
# fatal inside a called function, as in gawk; break/continue
# outside a loop and return outside a function are parse
# errors anywhere now. A 224-case differential vs gawk 5.3.1
# (comparison chaining and precedence, statement termination,
# BEGINFILE/ENDFILE over files, stdin, missing files and
# directories, general sample): all 224 cases match gawk on
# stdout+exit, 116 previously failing cases now match, 0
# regressions. Crate tests 39/39. Binary 2,569,096 ->
# 2,573,192 B (fat LTO).
# A twenty-fifth step implements the last reserved-only awk
# built-ins and closes the gaps earlier steps left.
# `fflush()` flushes standard output, `fflush("")` every
# open output file and pipe, and `fflush(name)` that file
# or pipe (`/dev/stdout` and `/dev/stderr` are always
# flushable), returning 0, or -1 with a warning when the
# name is not open for output. `patsplit(string, array
# [, fieldpat [, seps]])` fills array with the successive
# matches of fieldpat -- FPAT when omitted, a new special
# variable defaulting to `[^[:space:]]+` -- and seps[0..n]
# with the text before, between and after them, including
# gawk's empty-match rules. `dcgettext`, `dcngettext` and
# `bindtextdomain`, with TEXTDOMAIN (default `messages`),
# consult no message catalogues: the msgid comes back
# untranslated, singular or plural by the count, as in
# gawk when no translation exists; a named locale category
# is validated and fatal when unknown, and
# `bindtextdomain` records and queries directory bindings
# (an unbound domain reports `/usr/share/locale`, an empty
# domain returns ""). The family's arity is checked at
# parse time, exit 1, except `dcngettext` with 1-2
# arguments, which parses and fails at runtime, exit 2. A
# built-in function name used as a variable, parameter or
# getline target is a syntax error now (`length` bare
# excepted). A constant division or modulo by zero
# (`1/0`, `1/-0`, `1/!1`, `1/0^2`) is a compile-time
# error, exit 1, even in dead code or an uncalled
# function, while a computed zero (`1/(2-2)`, `1/(0)`,
# `1/+0`, `1/"0"`) stays the runtime fatal, exit 2; the
# two crate tests that asserted exit 2 for the constant
# form now assert 1. And option ordering matches gawk: an
# unknown option first reports an earlier missing `-f`
# file, then an earlier bad `-v` name (both fatal, exit
# 2), before the usage error, exit 1, a bad `-v` after the
# unknown option is never reached, and `--version` is
# deferred so a bad `-v` or missing `-f` file is fatal
# before it prints, in either order. A 231-case
# differential vs gawk 5.3.1 (fflush/patsplit/gettext,
# FPAT/TEXTDOMAIN, constant division by zero, `-v`/`-f`/
# unknown-option ordering, general sample): all 231 cases
# match gawk on stdout+exit, 136 previously failing cases
# now match, 0 regressions. Crate tests 39/39. Binary
# 2,573,192 -> 2,593,672 B (fat LTO).
# The globals/user-array hasher is unchanged
# (for (k in a) order is semantic-adjacent).
# A version bump without updating patch+sha256 fails closed.
SED_CRATE_SHA256=${SED_CRATE_SHA256:-b908cd347ea83fee7c9fdb621e4dccdd6612d9962da2be03a846be2e6d83f758}
AWK_CRATE_SHA256=${AWK_CRATE_SHA256:-41e3d09b1fe9de9656651da5b1e2b7a1e631a82ec3f520cd4b387fc995c39ce5}
build_patched_crate() { # crate version sha256 patch-name bin
    crate=$1; version=$2; sha256=$3; patch_name=$4; bin=$5
    echo "== $crate $version (patched) =="
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    patch_file="$script_dir/patches/$patch_name"
    if [ ! -f "$patch_file" ]; then
        echo "FAIL: missing $crate patch: $patch_file" >&2
        exit 1
    fi
    if ! command -v patch >/dev/null 2>&1; then
        echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
        echo "$crate patch; in a rust:alpine builder: apk add patch)." >&2
        exit 1
    fi
    crate_file="$OUT/$crate-$version.crate"
    crate_url="https://static.crates.io/crates/$crate/$crate-$version.crate"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$crate_file" "$crate_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$crate_file" "$crate_url"
    else
        echo "FAIL: need curl or wget to fetch the pinned $crate" >&2
        echo ".crate from crates.io." >&2
        exit 1
    fi
    if ! echo "$sha256  $crate_file" | sha256sum -c - >/dev/null; then
        echo "FAIL: $crate $version .crate sha256 mismatch" >&2
        echo "(expected $sha256); refusing to build unverified." >&2
        exit 1
    fi
    rm -rf "$OUT/src-$crate" "$OUT/$crate-$version" "$OUT/root-$crate"
    tar xzf "$crate_file" -C "$OUT"
    mv "$OUT/$crate-$version" "$OUT/src-$crate"
    (cd "$OUT/src-$crate" && patch -p1 < "$patch_file")
    cargo install --path "$OUT/src-$crate" --locked \
        --target "$TARGET" --root "$OUT/root-$crate" --bin "$bin"
}
build_sed() {
    if [ "$SED_VERSION" != "0.3.0" ]; then
        echo "FAIL: SED_VERSION=$SED_VERSION has no reviewed local" >&2
        echo "patch/sha256 pin in packaging/tools/build-tools.sh;" >&2
        echo "update both (or drop the patch if upstream fixed it)" >&2
        echo "in the same change as the pin bump." >&2
        exit 1
    fi
    build_patched_crate sed "$SED_VERSION" "$SED_CRATE_SHA256" \
        "sed-$SED_VERSION-case-word-boundaries.patch" sed
}
build_awk() {
    if [ "$AWK_VERSION" != "0.1.2" ]; then
        echo "FAIL: AWK_VERSION=$AWK_VERSION has no reviewed local" >&2
        echo "patch/sha256 pin in packaging/tools/build-tools.sh;" >&2
        echo "update both (or drop the patch if upstream fixed it)" >&2
        echo "in the same change as the pin bump." >&2
        exit 1
    fi
    build_patched_crate awk "$AWK_VERSION" "$AWK_CRATE_SHA256" \
        "awk-$AWK_VERSION-exit-rs-crlf.patch" awk
}

build_findutils
build_grep
build_sed
build_awk

echo "== uutils tar $TAR_GIT_REV =="
SRC="$OUT/src-tar"
if [ ! -d "$SRC/.git" ]; then
    git clone --quiet "$TAR_GIT_URL" "$SRC"
fi
git -C "$SRC" fetch --quiet origin
git -C "$SRC" checkout --quiet "$TAR_GIT_REV"
test "$(git -C "$SRC" rev-parse HEAD)" = "$TAR_GIT_REV"
# tar carries two local patches (patches/): member selection on
# list/extract was silently ignored (a named member, even a
# nonexistent one, listed/extracted the whole archive, exit 0),
# and a zero-byte file listed as an empty archive; and a wider
# GNU-compatibility patch (2026-12-29 differential vs GNU tar
# 1.35, 42/156 -> 118/156 cases matching, docs/pure-tools.md)
# fixing silently-wrong member names (directory trailing
# slashes, ./ prefix, archive containing itself, symlink-to-dir
# operands dereferenced, hardlinks stored as copies), wildcard
# member selection, umask on extract, fifo members extracted as
# regular files (now refused loudly), unreadable inputs aborting
# the whole create, and adding -C/--exclude/--strip-components/
# -O/-h/-p/-k/-m/--numeric-owner/--sort/--mtime/--owner/
# --group/--mode/-a/--one-file-system plus zstd auto-detection.
# The patches are reviewed only against the exact pinned rev;
# any other rev fails closed until they are re-checked in the
# same change.
if [ "$TAR_GIT_REV" != "c7d45d2cbb35cacf0efd16e9a746579463bc37ab" ]; then
    echo "FAIL: TAR_GIT_REV=$TAR_GIT_REV has no reviewed local" >&2
    echo "patch in packaging/tools/build-tools.sh; re-check" >&2
    echo "patches/tar-member-selection.patch and" >&2
    echo "patches/tar-gnu-compat.patch (or drop them if" >&2
    echo "upstream fixed member selection) in the same change." >&2
    exit 1
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tar_patch_file="$script_dir/patches/tar-member-selection.patch"
tar_patch_file2="$script_dir/patches/tar-gnu-compat.patch"
tar_patch_file3="$script_dir/patches/tar-root-extract.patch"
for patch_file in "$tar_patch_file" "$tar_patch_file2" "$tar_patch_file3"; do
    if [ ! -f "$patch_file" ]; then
        echo "FAIL: missing tar patch: $patch_file" >&2
        exit 1
    fi
done
if ! command -v patch >/dev/null 2>&1; then
    echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
    echo "tar patch; in a rust:alpine builder: apk add patch)." >&2
    exit 1
fi
# A third patch (2026-12-29 root-extraction proof, differential
# vs GNU tar 1.35 as uid 0): directory members are created
# immediately (mode/owner/mtime still deferred) so a later
# member through a dir symlink (bin -> usr/bin) resolves
# instead of the symlink being silently replaced by a real
# directory, dangling symlinks are never replaced as parent
# components, and --no-same-permissions applies the umask even
# as root. Root extraction otherwise matched GNU: ownership,
# setuid/setgid/sticky modes, hard/symlinks, strip-components
# and traversal refusal; fifo/device stay refused loudly.
# The checkout above resets tracked files, so re-applying on a
# reused source tree is idempotent.
(cd "$SRC" && patch -p1 < "$tar_patch_file" && patch -p1 < "$tar_patch_file2" && patch -p1 < "$tar_patch_file3")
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
    echo "findutils $FINDUTILS_VERSION (find, xargs, +patches/findutils-$FINDUTILS_VERSION-newerxy.patch +patches/findutils-$FINDUTILS_VERSION-xargs-gnu.patch +patches/findutils-$FINDUTILS_VERSION-find-speed.patch +patches/findutils-$FINDUTILS_VERSION-time-gnu.patch)"
    echo "uu_grep $GREP_VERSION (grep, +patches/uu_grep-$GREP_VERSION-recursive-errors.patch +patches/uu_grep-$GREP_VERSION-gnu-escapes-intervals.patch +patches/uu_grep-$GREP_VERSION-literal-alternation.patch +patches/uu_grep-$GREP_VERSION-case-insensitive-literal.patch +patches/uu_grep-$GREP_VERSION-invert-word-literal.patch +patches/uu_grep-$GREP_VERSION-anchored-dotstar-literal.patch +patches/uu_grep-$GREP_VERSION-class-shape-literal.patch +patches/uu_grep-$GREP_VERSION-no-literal-class.patch +patches/uu_grep-$GREP_VERSION-overlapping-anchored-class.patch +patches/uu_grep-$GREP_VERSION-unanchored-class-nfa.patch +patches/uu_grep-$GREP_VERSION-large-count-class-nfa.patch +patches/uu_grep-$GREP_VERSION-unanchored-run-prefilter.patch +patches/uu_grep-$GREP_VERSION-same-set-run-count.patch +patches/uu_grep-$GREP_VERSION-option-order.patch)"
    echo "sed $SED_VERSION (sed, +patches/sed-$SED_VERSION-case-word-boundaries.patch)"
    echo "awk $AWK_VERSION (awk, hakuxyz/awk, +patches/awk-$AWK_VERSION-exit-rs-crlf.patch)"
    echo "tar uutils/tar@$TAR_GIT_REV (tarapp as tar, +patches/tar-member-selection.patch +patches/tar-gnu-compat.patch +patches/tar-root-extract.patch)"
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
