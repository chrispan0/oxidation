#!/bin/sh
# shellcheck disable=SC2016 # cases single-quoted on purpose: candidate shell expands them
# POSIX sh conformance gate for brush as /bin/sh.
# Usage: sh scripts/brush-sh-conformance.sh [path-to-sh]
# Runs the cases under the candidate shell, invoked as "sh".
# Not a full POSIX suite; see docs/pure-shell-brush.md.
set -u
SH=${1:-/bin/sh}
FAIL=0
check() {
    desc=$1; expected=$2; script=$3
    got=$("$SH" -c "$script" 2>/dev/null)
    rc=$?
    if [ "$got" = "$expected" ]; then
        echo "ok: $desc"
    else
        echo "FAIL: $desc (want [$expected] got [$got] rc=$rc)"
        FAIL=1
    fi
}
check_exit() {
    desc=$1; expected_rc=$2; script=$3
    "$SH" -c "$script" >/dev/null 2>&1
    rc=$?
    if [ "$rc" = "$expected_rc" ]; then
        echo "ok: $desc"
    else
        echo "FAIL: $desc (want rc=$expected_rc got rc=$rc)"
        FAIL=1
    fi
}

check "arithmetic" "7" 'echo $((3 + 4))'
check "parameter default" "fallback" 'unset x; echo ${x:-fallback}'
check "command substitution" "hi" 'echo $(echo hi)'
check "case" "two" 'case 2 in 1) echo one;; 2) echo two;; *) echo other;; esac'
check "function" "arg" 'f() { echo "$1"; }; f arg'
check "for loop" "a b c" 'out=""; for i in a b c; do out="$out $i"; done; echo $out'
check "while loop" "3" 'i=0; while [ $i -lt 3 ]; do i=$((i+1)); done; echo $i'
check "here-doc" "line" 'cat <<EOF
line
EOF'
check "ifs splitting" "x:y" 'v="x y"; set -- $v; echo "$1:$2"'
check "glob" "match" 'case abc in a*) echo match;; *) echo no;; esac'
check "string length" "5" 'v=hello; echo ${#v}'
check "substring via case strip" "ello" 'v=hello; echo ${v#h}'
check_exit "set -e exits on failure" 1 'set -e; false; echo unreachable'
check_exit "exit code propagates" 3 'exit 3'
check_exit "test builtin" 0 '[ 1 -eq 1 ]'
check_exit "trap on EXIT runs" 0 'trap "true" EXIT; exit 0'
check "trap output" "bye" 'trap "echo bye" EXIT'
check "redirection" "data" 'f=$(mktemp); echo data > "$f"; cat "$f"; rm -f "$f"'
check "pipeline" "2" 'printf "a\nb\n" | wc -l | tr -d " "'
check "positional shift" "b" 'set -- a b c; shift; echo $1'

if [ "$FAIL" = 0 ]; then
    echo "brush sh conformance: PASS ($SH)"
else
    echo "brush sh conformance: FAIL ($SH)" >&2
fi
exit $FAIL
