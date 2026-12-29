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
#
# Case accounting is part of the gate: every gated case must end
# as exactly one of ok / FAIL / skip (skip needs a recorded
# reason, see skip below) and the totals must match
# EXPECTED_GATED / EXPECTED_NOTES, or the gate FAILs even if
# every case that ran passed. A case that disappears, is
# duplicated, or is silently not run in some environment (the
# 2026-12-26 92-vs-91 ok-count drift: the unreadable-directory
# case below cannot run as root, where permission bits do not
# block reads, and used to vanish without a line) therefore
# fails loudly instead of passing with a smaller count. Adding
# or removing a case means updating the expected total in the
# same change. tests/pure-tools-conformance-check.sh covers
# this self-check.
set -u
T=${1:-/bin}
FAIL=0
EXPECTED_GATED=131
EXPECTED_NOTES=10
OK=0
FAILED=0
SKIPPED=0
NOTES=0
SEEN=
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
cd "$WORK" || exit 2
mkdir -p tree/sub
printf 'hello world\nfoo bar\nHELLO again\n' > tree/a.txt
printf 'foo baz\n123 456\n' > tree/sub/b.log
echo x > tree/sub/c.txt

record() { # kind desc: count one finished case, reject duplicates
    case $SEEN in
        *"
$2
"*)
            echo "FAIL: duplicate case description: $2"
            FAIL=1
            ;;
    esac
    SEEN="$SEEN
$2
"
    case $1 in
        ok) OK=$((OK + 1)) ;;
        fail) FAILED=$((FAILED + 1)) ;;
        skip) SKIPPED=$((SKIPPED + 1)) ;;
        note) NOTES=$((NOTES + 1)) ;;
    esac
}
skip() { # desc reason: gated case that cannot run here, on record
    if [ -z "${2:-}" ]; then
        echo "FAIL: $1 skipped without a recorded reason"
        FAIL=1
        record fail "$1"
    else
        echo "skip: $1 ($2)"
        record skip "$1"
    fi
}
check() { # desc expected command...
    desc=$1; expected=$2; shift 2
    got=$("$@" 2>/dev/null)
    rc=$?
    if [ "$got" = "$expected" ] && [ "$rc" = 0 ]; then
        echo "ok: $desc"
        record ok "$desc"
    else
        echo "FAIL: $desc (want [$expected] got [$got] rc=$rc)"
        FAIL=1
        record fail "$desc"
    fi
}
check_pipe() { # desc expected input command...
    desc=$1; expected=$2; input=$3; shift 3
    got=$(printf '%s' "$input" | "$@" 2>/dev/null)
    rc=$?
    if [ "$got" = "$expected" ] && [ "$rc" = 0 ]; then
        echo "ok: $desc"
        record ok "$desc"
    else
        echo "FAIL: $desc (want [$expected] got [$got] rc=$rc)"
        FAIL=1
        record fail "$desc"
    fi
}
check_rc() { # desc expected-rc command...: exit-code contract
    desc=$1; expected_rc=$2; shift 2
    "$@" >/dev/null 2>&1
    rc=$?
    if [ "$rc" = "$expected_rc" ]; then
        echo "ok: $desc"
        record ok "$desc"
    else
        echo "FAIL: $desc (want rc=$expected_rc got rc=$rc)"
        FAIL=1
        record fail "$desc"
    fi
}
note() { # desc command...: known gap, report only
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then
        echo "note: $desc now works (close the gap in docs/pure-tools.md)"
    else
        echo "note: $desc still a known alpha gap"
    fi
    record note "$desc"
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
# xargs GNU fixes (local patch, packaging/tools/patches/): empty
# -0/-d items kept, non-UTF-8 bytes preserved, bare -l/-e do not
# consume the command, -iXX attached form, -d '\0', and an -L line
# over the -s limit errors instead of splitting silently.
check "xargs -0 empty item" "a||" sh -c "printf 'a\0\0' | \"$T/xargs\" -0 sh -c 'for a; do printf \"%s|\" \"\$a\"; done' sh"
check "xargs -d empty item" "a||b|" sh -c "printf 'a::b' | \"$T/xargs\" -d : sh -c 'for a; do printf \"%s|\" \"\$a\"; done' sh"
check "xargs non-UTF-8 item" "61ff62" sh -c "printf 'a\377b\0' | \"$T/xargs\" -0 sh -c 'printf %s \"\$1\" | od -An -tx1 | tr -d \" \n\"' sh"
check_pipe "xargs -l bare" "a b
c d" "a b
c d
" "$T/xargs" -l echo
check_pipe "xargs -e bare" "a STOP b" "a
STOP
b
" "$T/xargs" -e echo
check_pipe "xargs -iXX" "x-a" "a
" "$T/xargs" -iXX echo 'x-XX'
check "xargs -d backslash-zero" "a b" sh -c "printf 'a\0b\0' | \"$T/xargs\" -d '\0' echo"
check_rc "xargs -L line over -s exits 1" 1 sh -c "printf 'aaaa bbbb cccc dddd eeee\n' | \"$T/xargs\" -L 1 -s 20 echo"
note "xargs --show-limits" sh -c "printf 'a\n' | \"$T/xargs\" --show-limits echo"
note "xargs --process-slot-var" sh -c "printf 'a\n' | \"$T/xargs\" --process-slot-var=SLOT echo"
# Wider find surface (GNU differential 2026-12-26, docs/pure-tools.md):
# case-insensitive name, path, empty, size, mtime, types, depth bounds,
# and the error contract (missing path / unknown predicate fail loudly).
printf 'Hello deep\n' > tree/sub/d.TXT
touch -t 202001010000 tree/sub/c.txt
ln -s a.txt tree/link.txt
check "find -iname" "tree/a.txt
tree/link.txt
tree/sub/c.txt
tree/sub/d.TXT" sh -c "\"$T/find\" tree -iname '*.txt' | sort"
check "find -path" "tree/sub/b.log
tree/sub/c.txt
tree/sub/d.TXT" sh -c "\"$T/find\" tree -path '*/sub/*' -type f | sort"
check "find -empty" "tree/empty.txt" sh -c "touch tree/empty.txt; \"$T/find\" tree -empty"
check "find -size" "tree/a.txt" "$T/find" tree -name a.txt -size 1k
check "find -mtime" "tree/sub/c.txt" "$T/find" tree -type f -mtime +365
check "find -type l" "tree/link.txt" "$T/find" tree -type l
check "find -mindepth" "tree/sub/b.log
tree/sub/c.txt
tree/sub/d.TXT" sh -c "\"$T/find\" tree -mindepth 2 -type f | sort"
check_rc "find missing path exits 1" 1 "$T/find" no-such-path
check_rc "find unknown predicate exits 1" 1 "$T/find" tree -frobnicate
check "find -exec false suppresses -print" "" \
    "$T/find" tree -name a.txt -exec false {} \; -print

# find -newerXY/-anewer/-cnewer (local patch, packaging/tools/
# patches/): candidate X time vs reference Y time. Reference atime
# and mtime are both 2023-11-14 13:13:20; target atime is 100 s
# later, mtime 100 s earlier, ctime is now. Upstream 0.11.0
# required both candidate times to beat the reference mtime and
# silently missed this file for -anewer/-cnewer/-neweram.
printf 'x\n' > newer-ref
printf 'x\n' > newer-tgt
touch -a -t 202311141313.20 newer-ref
touch -m -t 202311141313.20 newer-ref
touch -a -t 202311141315.00 newer-tgt
touch -m -t 202311141311.40 newer-tgt
check "find -anewer" "newer-tgt" "$T/find" newer-tgt -anewer newer-ref
check "find -neweram" "newer-tgt" "$T/find" newer-tgt -neweram newer-ref
check "find -cnewer" "newer-tgt" "$T/find" newer-tgt -cnewer newer-ref
check "find -newermm excludes older mtime" "" \
    "$T/find" newer-tgt -newermm newer-ref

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
# Wider grep surface (GNU differential 2026-12-26): -l/-L, -B/-C,
# --include, stdin, binary, and the 0/1/2 exit-code contract scripts
# key on. Unsupported flags must fail loudly, never silently ignore.
check "grep -l" "tree/a.txt" "$T/grep" -l foo tree/a.txt tree/sub/c.txt
check "grep -L" "tree/sub/c.txt" "$T/grep" -L foo tree/a.txt tree/sub/c.txt
check "grep -B1" "foo bar
HELLO again" "$T/grep" -B1 HELLO tree/a.txt
check "grep -C1" "hello world
foo bar
HELLO again" "$T/grep" -C1 'foo bar' tree/a.txt
check "grep --include" "tree/a.txt:foo bar" \
    sh -c "\"$T/grep\" -r --include='a.txt' foo tree | sort"
check_pipe "grep stdin" "foo" "foo
bar
" "$T/grep" foo
printf 'hello\000world\n' > tree/big.bin
check "grep binary notice" "grep: tree/big.bin: binary file matches" \
    sh -c "\"$T/grep\" hello tree/big.bin 2>&1 | sed 's|.*/grep:|grep:|'"
check_rc "grep no match exits 1" 1 "$T/grep" zzz tree/a.txt
check_rc "grep missing file exits 2" 2 "$T/grep" foo no-such.txt
check_rc "grep match+missing exits 2" 2 "$T/grep" foo tree/a.txt no-such.txt
check_rc "grep unknown flag exits 2" 2 "$T/grep" --frobnicate foo tree/a.txt
check_rc "grep bad regex exits 2" 2 "$T/grep" '[' tree/a.txt

# grep BRE/ERE escapes and intervals (local patch, packaging/tools/
# patches/): BRE \s/\S are GNU whitespace classes, ERE \d is the
# literal letter d, an interval with lower bound above its upper
# bound is exit 2, and {,} is {0,}. Upstream 0.2.0 silently
# matched the wrong lines (or none) for each of these.
printf 'a1\nad\n' > esc.txt
check "grep BRE \\s" "hello world" "$T/grep" 'hello\sworld' tree/a.txt
check "grep BRE \\S" "hello world" "$T/grep" 'hell\S' tree/a.txt
check "grep -E \\d is literal d" "ad" "$T/grep" -E '\d' esc.txt
check "grep BRE \\d is literal d" "ad" "$T/grep" '\d' esc.txt
check_rc "grep -E interval lower>upper exits 2" 2 \
    "$T/grep" -E 'a{2,1}' tree/a.txt
check_rc "grep BRE interval lower>upper exits 2" 2 \
    "$T/grep" 'a\{2,1\}' tree/a.txt
check "grep -E {,} empty interval" "hello world
foo bar
HELLO again" "$T/grep" -E 'a{,}' tree/a.txt
# Recursive traversal errors are errors, not empty results (local
# uu_grep patch, packaging/tools/patches/): -R over a dangling
# symlink and -r into an unreadable directory report the path and
# exit 2, as GNU does; -s suppresses the message, never the status.
mkdir -p grep-r && ln -s nonexistent grep-r/broken.txt
printf 'hello\n' > grep-r/a.txt
check_rc "grep -R dangling symlink exits 2" 2 "$T/grep" -R hello grep-r
check_rc "grep -s -R dangling symlink exits 2" 2 "$T/grep" -s -R hello grep-r
check "grep -R still prints matches" "grep-r/a.txt:hello" \
    sh -c "\"$T/grep\" -R hello grep-r 2>/dev/null; true"
if [ "$(id -u)" != 0 ]; then
    mkdir -p grep-noperm/sub
    printf 'foo\n' > grep-noperm/sub/secret.txt
    chmod 000 grep-noperm/sub
    check_rc "grep -r unreadable dir exits 2" 2 "$T/grep" -r foo grep-noperm
    chmod 755 grep-noperm/sub
else
    skip "grep -r unreadable dir exits 2" \
        "running as root: permission bits do not block root reads"
fi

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
# GNU case conversion + word boundaries (local patch, packaging/
# tools/patches/): upstream 0.3.0 printed Uhello / \LHELLO for
# \U/\L and decoded regex \b as backspace, never matching.
check_pipe "sed \\U..\\E case" "HELLO world" "hello world
" "$T/sed" 's/hello/\U&\E/'
check_pipe "sed \\L case" "hello" "HELLO
" "$T/sed" 's/HELLO/\L&/'
check_pipe "sed \\u case" "Hello" "hello
" "$T/sed" 's/\(hello\)/\u\1/'
check_pipe "sed \\l case" "hELLO" "HELLO
" "$T/sed" 's/HELLO/\l&/'
check_pipe "sed \\b word boundary" "HI world" "hello world
" "$T/sed" 's/\bhello\b/HI/'
check_pipe "sed \\< word start" "xhello HI" "xhello hello
" "$T/sed" 's/\<hello\>/HI/'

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
# exit/RS/CRLF (local patch): upstream 0.1.2 skipped END after
# exit, ignored RS, and stripped CR from CRLF records and fields.
check_pipe "awk exit runs END" "one
end" "one
two
" "$T/awk" '{print; exit 0} END{print "end"}'
check "awk exit in BEGIN runs END, keeps code" "end" \
    sh -c "\"$T/awk\" 'BEGIN{exit 5} END{print \"end\"}'; [ \$? = 5 ]"
check_pipe "awk RS char" "1:a
2:b
3:c" "aXbXc" "$T/awk" 'BEGIN{RS="X"}{print NR":"$0}'
check_pipe "awk RS paragraph" "1:a
2:b" "a

b
" "$T/awk" 'BEGIN{RS=""}{print NR":"$0}'
printf 'one\r\ntwo\r\n' > crlf.txt
check "awk CRLF keeps CR in field" "one" \
    sh -c "\"$T/awk\" '{print \$1}' crlf.txt | tr -d '\r' | head -1"
check "awk CRLF CR present" "yes" \
    sh -c "\"$T/awk\" '{print \$1}' crlf.txt | grep -q \"$(printf 'one\r')\" && echo yes"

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
# Member selection (local patch): upstream silently listed and
# extracted the whole archive for a named member, exit 0, even
# when the member did not exist.
check "tar member list" "tree/a.txt" "$T/tar" -tf out.tar tree/a.txt
check "tar member list dir" "tree/sub/b.log" "$T/tar" -tf out.tar tree/sub
check_rc "tar member list missing exits 2" 2 "$T/tar" -tf out.tar tree/nope.txt
mkdir -p extract-one && (cd extract-one && "$T/tar" -xf ../out.tar tree/a.txt 2>/dev/null)
check "tar member extract only named" "hello world
foo bar
HELLO again" cat extract-one/tree/a.txt
check "tar member extract skips others" "absent" \
    sh -c "[ -e extract-one/tree/sub/b.log ] || echo absent"
check_rc "tar member extract missing exits 2" 2 \
    sh -c "mkdir -p extract-missing && cd extract-missing && \"$T/tar\" -xf ../out.tar tree/nope.txt"
: > zero.tar
check_rc "tar zero-byte archive exits 2" 2 "$T/tar" -tf zero.tar

# GNU-compatibility patch (docs/pure-tools.md): -C, --exclude,
# --strip-components, -O, wildcard member selection, hardlink
# members, directory trailing slashes, ./ member prefix, archive
# self-exclusion, zstd auto-detection, -h, --mtime/--owner and
# umask on extract.
"$T/tar" -cf c.tar -C tree a.txt sub/b.log 2>/dev/null
check "tar create -C" "a.txt
sub/b.log" "$T/tar" -tf c.tar
mkdir -p extract-c && (cd extract-c && "$T/tar" -xf ../out.tar -C . tree/a.txt 2>/dev/null)
check "tar extract -C member" "hello world
foo bar
HELLO again" cat extract-c/tree/a.txt
"$T/tar" -cf excl.tar --exclude='*.log' tree 2>/dev/null
check "tar --exclude" "absent" \
    sh -c "\"$T/tar\" -tf excl.tar | grep -q 'b.log' || echo absent"
mkdir -p extract-strip && (cd extract-strip && "$T/tar" -xf ../out.tar --strip-components=1 2>/dev/null)
check "tar --strip-components" "hello world
foo bar
HELLO again" cat extract-strip/a.txt
check "tar -O to stdout" "hello world
foo bar
HELLO again" "$T/tar" -xOf out.tar tree/a.txt
check "tar wildcard member list" "tree/a.txt" "$T/tar" -tf out.tar 'tree/*.txt'
check_rc "tar --no-wildcards pattern exits 2" 2 \
    "$T/tar" -tf out.tar --no-wildcards 'tree/*.txt'
ln tree/a.txt tree/a-hard.txt
"$T/tar" -cf hard.tar tree/a.txt tree/a-hard.txt 2>/dev/null
check "tar hardlink member" "link to tree/a.txt" \
    sh -c "\"$T/tar\" -tvf hard.tar | grep -o 'link to tree/a.txt'"
"$T/tar" -cf dir.tar tree/sub 2>/dev/null
check "tar directory trailing slash" "tree/sub/" \
    sh -c "\"$T/tar\" -tf dir.tar | head -1"
"$T/tar" -cf dot.tar ./tree/a.txt 2>/dev/null
check "tar ./ member prefix kept" "./tree/a.txt" "$T/tar" -tf dot.tar
"$T/tar" -cf tree/self.tar tree 2>/dev/null
check "tar archive excludes itself" "absent" \
    sh -c "\"$T/tar\" -tf tree/self.tar | grep -q 'self.tar' || echo absent"
check "tar zstd auto-detect list" "tree/a.txt" "$T/tar" -tf out.tar.zst
ln -s a.txt tree/link-a.txt
"$T/tar" -chf deref.tar tree/link-a.txt 2>/dev/null
check "tar -h dereference" "hello world
foo bar
HELLO again" "$T/tar" -xOf deref.tar tree/link-a.txt
check_rc "tar empty stdin archive exits 2" 2 sh -c "\"$T/tar\" -tf - < /dev/null"

# Known alpha gaps (docs/pure-tools.md): reported, not gated.
note "tar -J (xz)" "$T/tar" -cJf out.tar.xz tree/a.txt

# Wider-differential gaps (2026-12-25): error-path semantics, not
# just missing flags. Each note succeeds only when the GNU
# behaviour is reproduced, so a pin bump that fixes one says so.
printf 'hello\n' > sed-a.txt
printf 'world\n' > sed-b.txt
note "sed continues past missing file, exit 2" sh -c \
    "out=\$(\"$T/sed\" 's/hello/HI/' sed-a.txt no-such.txt sed-b.txt 2>/dev/null); rc=\$?; [ \"\$rc\" = 2 ] && [ \"\$out\" = \"HI
world\" ]"
# find -warn/-nowarn/-ignore_readdir_race/-used and the time
# predicates (local patch, docs/pure-tools.md): -daystart counts
# today as 0 days, fractional arguments are accepted, and -used
# compares access against status-change time.
check "find -warn/-nowarn" "tree/a.txt" "$T/find" tree -warn -name a.txt
check "find -ignore_readdir_race" "tree/a.txt" \
    "$T/find" tree -ignore_readdir_race -name a.txt
check "find -used" "tree/a.txt" "$T/find" tree/a.txt -used 1
check "find -daystart -mtime 0 is today" "tree/a.txt" \
    "$T/find" tree/a.txt -daystart -mtime 0
check "find fractional -mtime" "tree/a.txt" \
    "$T/find" tree/a.txt -mtime -0.5
note "find -regextype posix-awk" \
    "$T/find" tree -regextype posix-awk -regex '.*/a\.txt'
note "find -regextype gnu-awk" \
    "$T/find" tree -regextype gnu-awk -regex '.*/a\.txt'
# grep -c on a binary file: GNU counts 2 for this fixture (the
# matching line holds two matches around a NUL), the pinned grep
# counts matching lines (1); -a -c agrees with GNU. Documented in
# docs/pure-tools.md; the note succeeds only on GNU counting.
printf 'hello\0binary hello\nmore\0\n' > count.bin
note "grep -c binary counts like GNU" sh -c \
    "[ \$(\"$T/grep\" -c hello count.bin) = 2 ]"
# Audit 2026-12-25: silent gaps (exit 0, wrong result) are the
# dangerous class; each note succeeds only on GNU behaviour.
note "awk BEGINFILE/ENDFILE run" sh -c \
    "\"$T/awk\" 'BEGINFILE{print \"start\"} {print} ENDFILE{print \"end\"}' tree/a.txt | grep -q start"
# Remaining silently-wrong gawk-extension surface (docs): each
# note succeeds only on GNU behaviour.
note "awk match 3-arg fills array" sh -c \
    "\"$T/awk\" 'BEGIN{match(\"abc123\", /([0-9]+)/, m); print m[1]}' | grep -q 123"
note "sed { } command group" sh -c \
    "echo hello | \"$T/sed\" '1{s/hello/HI/}' | grep -q HI"

# sort is a coreutils applet, not part of the tools set above: in
# the booted VM /bin/sort is the coreutils symlink, and CI links
# the pinned coreutils build in as sort before running this gate.
# A tools dir without sort records skips, never a silent pass
# (2026-12-27 GNU differential, docs/pure-libc.md: lone +POS is a
# file operand, --parallel clamps, --random-source is GNU's
# md5(salt||key) order, write errors exit 2).
printf '\000\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017' > sort-seed
if [ -x "$T/sort" ]; then
    check_pipe "sort -k2,2n numeric key" "c 1
a 2
b 2
a 10" "b 2
a 10
a 2
c 1
" "$T/sort" -k2,2n
    check_rc "sort lone +1n is a file operand" 2 \
        env -u _POSIX2_VERSION "$T/sort" +1n
    check_pipe "sort +1 -2n legacy pair" "c 1
a 2
b 2
a 10" "b 2
a 10
a 2
c 1
" env -u _POSIX2_VERSION "$T/sort" +1 -2n
    check_pipe "sort --parallel=999999 clamps" "a
b" "b
a
" "$T/sort" --parallel=999999
    check "sort --random-source matches GNU order" "e
f
d
h
b
g
a
c" sh -c 'printf "a\nb\nc\nd\ne\nf\ng\nh\n" | "$1" -R --random-source=sort-seed' sh "$T/sort"
    check_rc "sort -o /dev/full exits 2" 2 \
        sh -c 'printf "b\na\n" | "$1" -o /dev/full' sh "$T/sort"
    check_pipe "sort -u -k1,1 unique by key" "a x
b z" "a x
a y
b z
" "$T/sort" -u -k1,1
    check_pipe "sort -h human numeric" "500
1K
2M" "1K
2M
500
" "$T/sort" -h
else
    skip "sort -k2,2n numeric key" "no sort in tools dir $T"
    skip "sort lone +1n is a file operand" "no sort in tools dir $T"
    skip "sort +1 -2n legacy pair" "no sort in tools dir $T"
    skip "sort --parallel=999999 clamps" "no sort in tools dir $T"
    skip "sort --random-source matches GNU order" "no sort in tools dir $T"
    skip "sort -o /dev/full exits 2" "no sort in tools dir $T"
    skip "sort -u -k1,1 unique by key" "no sort in tools dir $T"
    skip "sort -h human numeric" "no sort in tools dir $T"
fi

# cp/mv are coreutils applets, same linking arrangement as sort
# above (CI links them in; /bin/cp and /bin/mv in the VM). The
# 2026-12-29 GNU differential (docs/pure-libc.md) found cp
# --backup copied the destination instead of renaming it (backup
# mtime reset, destination mode/inode kept) and cross-device mv
# reset every timestamp, made fifos with a umask mode, and
# expanded sparse files. These cases gate the fixes; a tools dir
# without cp/mv records skips, never a silent pass.
if [ -x "$T/cp" ] && [ -x "$T/mv" ]; then
    mkdir -p bkprobe
    printf 'new\n' > bkprobe/a
    printf 'old\n' > bkprobe/b
    chmod 751 bkprobe/a
    chmod 600 bkprobe/b
    touch -d '2020-01-01 UTC' bkprobe/b 2>/dev/null || touch -t 202001010000 bkprobe/b
    "$T/cp" -b bkprobe/a bkprobe/b
    check "cp -b backup keeps old mode and mtime" "600 1577836800" \
        sh -c 'stat -c "%a %Y" bkprobe/b~'
    check "cp -b destination gets source mode" "751" \
        sh -c 'stat -c %a bkprobe/b'
    # Cross-device when /dev/shm is a different filesystem (the
    # usual case); same-device rename preserves trivially, so the
    # case is meaningful either way and never a false failure.
    if mkdir /dev/shm/ox-conformance-$$ 2>/dev/null; then
        printf 'x\n' > /dev/shm/ox-conformance-$$/f
        chmod 640 /dev/shm/ox-conformance-$$/f
        touch -d '2020-01-02 UTC' /dev/shm/ox-conformance-$$/f 2>/dev/null || touch -t 202001020000 /dev/shm/ox-conformance-$$/f
        "$T/mv" /dev/shm/ox-conformance-$$/f mvprobe-f
        rmdir /dev/shm/ox-conformance-$$ 2>/dev/null
        check "mv preserves mtime and mode" "640 1577923200" \
            sh -c 'stat -c "%a %Y" mvprobe-f'
    else
        skip "mv preserves mtime and mode" "no writable /dev/shm for a cross-device source"
    fi
    check_rc "cp -b numbered backup" 0 sh -c \
        "printf 'x\\n' > bkprobe/c && printf 'y\\n' > bkprobe/d && \"$T/cp\" --backup=numbered bkprobe/c bkprobe/d && test -f bkprobe/d.~1~"
else
    skip "cp -b backup keeps old mode and mtime" "no cp/mv in tools dir $T"
    skip "cp -b destination gets source mode" "no cp/mv in tools dir $T"
    skip "mv preserves mtime and mode" "no cp/mv in tools dir $T"
    skip "cp -b numbered backup" "no cp/mv in tools dir $T"
fi

GATED=$((OK + FAILED + SKIPPED))
echo "pure tools conformance: $OK ok, $FAILED fail, $SKIPPED skip, $NOTES note (expected $EXPECTED_GATED gated, $EXPECTED_NOTES note)"
if [ "$GATED" != "$EXPECTED_GATED" ]; then
    echo "FAIL: gated case count drift: accounted $GATED, expected $EXPECTED_GATED (a case was added, removed, or not run without skip \"desc\" \"reason\"; update EXPECTED_GATED only with the case change itself)"
    FAIL=1
fi
if [ "$NOTES" != "$EXPECTED_NOTES" ]; then
    echo "FAIL: note case count drift: accounted $NOTES, expected $EXPECTED_NOTES (a NOTE case was added or removed; update EXPECTED_NOTES only with the case change itself)"
    FAIL=1
fi
if [ "$FAIL" = 0 ]; then
    echo "pure tools conformance: PASS"
else
    echo "pure tools conformance: FAIL"
fi
exit "$FAIL"
