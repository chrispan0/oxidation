#!/bin/sh
# shellcheck disable=SC2016 # awk programs single-quoted on purpose: awk expands $1, not sh
# Conformance gate for the Pure alpha tools (find, xargs, grep, sed,
# awk, tar). Usage: sh scripts/pure-tools-conformance.sh [tools-dir]
# Default tools-dir is /bin (the booted Pure VM / rootfs layout).
#
# Core cases are the script-critical surface Pure relies on; they
# must pass and a failure exits 1. Known alpha gaps are exercised as
# NOTE cases: reported, never hidden, but not failing the gate until
# the gap is closed upstream (docs/pure-tools.md lists them). This is
# not a full GNU test suite and does not claim to be; the GNU
# differential run behind the pin choices is recorded in
# docs/pure-tools.md.
set -u
T=${1:-/bin}
FAIL=0
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
cd "$WORK" || exit 2
mkdir -p tree/sub
printf 'hello world\nfoo bar\nHELLO again\n' > tree/a.txt
printf 'foo baz\n123 456\n' > tree/sub/b.log
echo x > tree/sub/c.txt

check() { # desc expected command...
    desc=$1; expected=$2; shift 2
    got=$("$@" 2>/dev/null)
    rc=$?
    if [ "$got" = "$expected" ] && [ "$rc" = 0 ]; then
        echo "ok: $desc"
    else
        echo "FAIL: $desc (want [$expected] got [$got] rc=$rc)"
        FAIL=1
    fi
}
check_pipe() { # desc expected input command...
    desc=$1; expected=$2; input=$3; shift 3
    got=$(printf '%s' "$input" | "$@" 2>/dev/null)
    rc=$?
    if [ "$got" = "$expected" ] && [ "$rc" = 0 ]; then
        echo "ok: $desc"
    else
        echo "FAIL: $desc (want [$expected] got [$got] rc=$rc)"
        FAIL=1
    fi
}
note() { # desc command...: known gap, report only
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then
        echo "note: $desc now works (close the gap in docs/pure-tools.md)"
    else
        echo "note: $desc still a known alpha gap"
    fi
}

# find / xargs (uutils findutils)
check "find -name" "tree/a.txt
tree/sub/c.txt" sh -c "\"$T/find\" tree -name '*.txt' | sort"
check "find -type f" "tree/a.txt
tree/sub/b.log
tree/sub/c.txt" sh -c "\"$T/find\" tree -type f | sort"
check "find -maxdepth" "tree
tree/a.txt
tree/sub" sh -c "\"$T/find\" tree -maxdepth 1 | sort"
check "find -exec" "x" "$T/find" tree -name c.txt -exec cat {} \;
check "find -printf" "a.txt" "$T/find" tree -name a.txt -printf '%f
'
check "find -print0 | xargs -0" "tree/a.txt tree/sub/c.txt" \
    sh -c "\"$T/find\" tree -name '*.txt' -print0 | sort -z | \"$T/xargs\" -0 echo"
check_pipe "xargs -I" "x-a
x-b" "a
b
" "$T/xargs" -I{} echo 'x-{}'
check_pipe "xargs -n2" "1 2
3 4" "1 2 3 4
" "$T/xargs" -n2 echo

# grep (uutils grep; BRE default, -E/-F explicit)
check "grep basic" "foo bar" "$T/grep" foo tree/a.txt
check "grep -i" "hello world
HELLO again" "$T/grep" -i hello tree/a.txt
check "grep -E" "foo baz
123 456" "$T/grep" -E 'f.o|123' tree/sub/b.log
check "grep -F" "foo bar" "$T/grep" -F 'foo bar' tree/a.txt
check "grep -r" "tree/a.txt:foo bar
tree/sub/b.log:foo baz" sh -c "\"$T/grep\" -r foo tree | sort"
check "grep -c" "1" "$T/grep" -c foo tree/a.txt
check "grep -n -v" "1:hello world
3:HELLO again" "$T/grep" -n -v foo tree/a.txt
check "grep -A1" "hello world
foo bar" "$T/grep" -A1 hello tree/a.txt
check "grep -w" "foo bar" "$T/grep" -w bar tree/a.txt

# sed (uutils sed)
check_pipe "sed s///" "world" "hello
" "$T/sed" 's/hello/world/'
check_pipe "sed -n p" "b" "a
b
c
" "$T/sed" -n '2p'
check_pipe "sed d" "a
c" "a
b
c
" "$T/sed" '2d'
check_pipe "sed -E groups" "123abc" "abc123
" "$T/sed" -E 's/([a-z]+)([0-9]+)/\2\1/'
check_pipe "sed g flag" "bbb" "aaa
" "$T/sed" 's/a/b/g'
check_pipe "sed y" "xyz" "abc
" "$T/sed" 'y/abc/xyz/'
echo hello > sed-i.txt
"$T/sed" -i 's/hello/world/' sed-i.txt 2>/dev/null
check "sed -i" "world" cat sed-i.txt

# awk (hakuxyz/awk 0.1.2; POSIX surface)
check_pipe "awk field" "b" "a b c
" "$T/awk" '{print $2}'
check_pipe "awk sum END" "6" "1
2
3
" "$T/awk" '{s+=$1} END{print s}'
check_pipe "awk -F" "c" "a:b:c
" "$T/awk" -F: '{print $3}'
check "awk printf" "3.14" "$T/awk" 'BEGIN{printf "%.2f\n", 3.14159}'
check "awk split" "3 b" "$T/awk" 'BEGIN{n=split("a,b,c",p,","); print n, p[2]}'
check "awk gsub substr" "heLLo eLL" \
    "$T/awk" 'BEGIN{s="hello"; gsub(/l/,"L",s); print s, substr(s,2,3)}'
check "awk function" "42" "$T/awk" 'function d(x){return x*2} BEGIN{print d(21)}'
check_pipe "awk assoc" "2 1" "x
x
y
" "$T/awk" '{c[$1]++} END{print c["x"], c["y"]}'

# tar (uutils tar alpha subset: create/list/extract, gzip, zstd)
"$T/tar" -cf out.tar tree/a.txt tree/sub/b.log 2>/dev/null
check "tar create+list" "tree/a.txt
tree/sub/b.log" "$T/tar" -tf out.tar
mkdir -p extract && (cd extract && "$T/tar" -xf ../out.tar 2>/dev/null)
check "tar extract" "foo baz
123 456" cat extract/tree/sub/b.log
"$T/tar" -czf out.tgz tree/a.txt 2>/dev/null
check "tar gzip list" "tree/a.txt" "$T/tar" -tzf out.tgz
"$T/tar" --zstd -cf out.tar.zst tree/a.txt 2>/dev/null
check "tar zstd list" "tree/a.txt" "$T/tar" --zstd -tf out.tar.zst

# Known alpha gaps (docs/pure-tools.md): reported, not gated.
note "tar -C (change directory)" "$T/tar" -tf out.tar -C tree
note "tar -J (xz)" "$T/tar" -cJf out.tar.xz tree/a.txt
note "sed \\U case conversion" sh -c "echo hello | \"$T/sed\" 's/hello/\\\\U&/' | grep -q HELLO"

# Wider-differential gaps (2026-12-25): error-path semantics, not
# just missing flags. Each note succeeds only when the GNU
# behaviour is reproduced, so a pin bump that fixes one says so.
note "tar --exclude" "$T/tar" -cf excl.tar --exclude='*.log' tree
printf 'hello\n' > sed-a.txt
printf 'world\n' > sed-b.txt
note "sed continues past missing file, exit 2" sh -c \
    "out=\$(\"$T/sed\" 's/hello/HI/' sed-a.txt no-such.txt sed-b.txt 2>/dev/null); rc=\$?; [ \"\$rc\" = 2 ] && [ \"\$out\" = \"HI
world\" ]"
mkdir -p grep-r && ln -s nonexistent grep-r/broken.txt
printf 'hello\n' > grep-r/a.txt
note "grep -R reports dangling symlink, exit 2" sh -c \
    "\"$T/grep\" -R hello grep-r >/dev/null 2>&1; [ \$? = 2 ]"
# Audit 2026-12-25: silent gaps (exit 0, wrong result) are the
# dangerous class; each note succeeds only on GNU behaviour.
note "tar member selection on list" sh -c \
    "[ \$(\"$T/tar\" -tf out.tar tree/a.txt | wc -l) = 1 ]"
note "awk BEGINFILE/ENDFILE run" sh -c \
    "\"$T/awk\" 'BEGINFILE{print \"start\"} {print} ENDFILE{print \"end\"}' tree/a.txt | grep -q start"
note "sed \\u case conversion" sh -c \
    "echo hello | \"$T/sed\" 's/\\(hello\\)/\\\\u\\1/' | grep -q Hello"

if [ "$FAIL" = 0 ]; then
    echo "pure tools conformance: PASS"
else
    echo "pure tools conformance: FAIL"
fi
exit "$FAIL"
