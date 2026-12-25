#!/bin/bash
# Proof tests for the Oxidation Pure rootfs (docs/pure.md).
#
# Two halves:
#   1. chroot smoke: the rootfs runs standalone under unshare+chroot
#      (no host libc, no host /usr): nushell as login shell, uutils
#      applets via their symlinks, oxidation-log, oxidation-init
#      unit validation.
#   2. GNU-compat differential: cp/mv/rm/df (the four tools the
#      appliance held back on GNU) plus a few script-critical tools,
#      run side by side against the host GNU versions on identical
#      inputs. Differences are reported, not hidden: exit code,
#      stdout, and resulting file metadata are compared.
#
# Usage: scripts/pure-test-rootfs.sh ROOTFS_DIR
# Exit: 0 all smoke tests pass (differential differences are reported
# but do not fail; they are the inventory), 1 smoke failure, 2 usage.
set -uo pipefail

rootfs="${1:-}"
if [ -z "$rootfs" ] || [ ! -d "$rootfs/usr/bin" ]; then
  echo "usage: $0 ROOTFS_DIR" >&2; exit 2;
fi
rootfs="$(cd "$rootfs" && pwd)"
cu="$rootfs/usr/bin/coreutils"
[ -x "$cu" ] || { echo "no coreutils multicall in $rootfs" >&2; exit 2; }

smoke_fail=0
smoke() { # label command...
  local label="$1"; shift
  if out="$("$@" 2>&1)"; then
    echo "PASS smoke: $label -- $(echo "$out" | head -1)"
  else
    echo "FAIL smoke: $label -- $(echo "$out" | head -3 | tr '\n' ' ')"
    smoke_fail=1
  fi
}

echo "== chroot smoke (unshare -rm chroot $rootfs)"
# A real boot has init mount proc/sys/dev before any shell runs;
# nushell panics without /proc/self/exe, so mirror that here.
inroot() {
  # shellcheck disable=SC2016,SC2317 # inner sh expands its own $1/$@
  unshare -rmpf sh -c '
    mount --bind "$1" "$1" 2>/dev/null
    mount -t proc proc "$1/proc" 2>/dev/null
    mount -t sysfs sys "$1/sys" 2>/dev/null
    mount -t devtmpfs dev "$1/dev" 2>/dev/null
    shift; exec chroot "$@"' _ "$rootfs" "$rootfs" "$@"
}
smoke "nu version" inroot /usr/bin/nu --version
# shellcheck disable=SC2016 # nushell expands $env, not sh
smoke "nu login-shell command" inroot /usr/bin/nu -l -c 'echo $"pure ($env.HOME? | default none)"'
smoke "nu structured pipeline" inroot /usr/bin/nu -c 'ls /usr/bin | length | to text'
smoke "uutils cp --version" inroot /usr/bin/cp --version
smoke "uutils df -h /" inroot /usr/bin/df -h /
smoke "oxidation-log help" inroot /usr/bin/oxidation-log --help
smoke "oxctl help" inroot /usr/bin/oxctl help
smoke "passwd readable" inroot /usr/bin/cat /etc/passwd
# /bin/sh must NOT silently exist until a POSIX sh is chosen.
if [ -e "$rootfs/bin/sh" ]; then
  echo "NOTE: /bin/sh exists in rootfs (POSIX sh gap closed?)"
else
  echo "KNOWN GAP: no /bin/sh in rootfs (see docs/pure-libc.md)"
fi

echo
echo "== GNU differential (host GNU vs rootfs uutils)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
diff_count=0; same_count=0

# run_case LABEL SETUP_SNIPPET COMMAND...
# Runs COMMAND (with @BIN@ replaced by the tool path) in two fresh
# dirs, one with host GNU, one with uutils, after SETUP_SNIPPET.
run_case() {
  local label="$1" setup="$2"; shift 2
  local results=()
  for side in gnu uu; do
    local d="$work/$side"
    rm -rf "$d"; mkdir -p "$d"; cd "$d" || exit 1
    eval "$setup" >/dev/null 2>&1
    local cmd=()
    for a in "$@"; do
      if [ "$side" = gnu ]; then cmd+=("${a//@BIN@/\/usr/bin}"); else cmd+=("${a//@BIN@/$rootfs/usr/bin}"); fi
    done
    local out rc
    out="$("${cmd[@]}" 2>&1)"; rc=$?
    # Normalize: tool name/version strings and the workdir path.
    out="$(echo "$out" | sed -e "s|$d|DIR|g" -e 's/(GNU coreutils) [0-9.]*/(VERSION)/' -e 's/(uutils coreutils) [0-9.]*/(VERSION)/')"
    local tree
    tree="$(find . -printf '%y %m %p %s\n' 2>/dev/null | sort)"
    results+=("rc=$rc out=[$out] tree=[$tree]")
  done
  if [ "${results[0]}" = "${results[1]}" ]; then
    echo "SAME  $label"
    same_count=$((same_count + 1))
  else
    echo "DIFF  $label"
    echo "  gnu: ${results[0]}"
    echo "  uu : ${results[1]}"
    diff_count=$((diff_count + 1))
  fi
}

setup_tree='mkdir -p src/sub; echo hello > src/a.txt; echo world > src/sub/b.txt; ln -s a.txt src/link; chmod 640 src/a.txt; touch -d "2020-01-02 03:04:05" src/a.txt'
run_case "cp -a tree" "$setup_tree" @BIN@/cp -a src dst
run_case "cp -r tree" "$setup_tree" @BIN@/cp -r src dst
run_case "cp -aL deref" "$setup_tree" @BIN@/cp -aL src dst
run_case "cp --reflink=auto" "$setup_tree" @BIN@/cp --reflink=auto src/a.txt copy.txt
run_case "cp -n no-clobber" 'echo old > dst; echo new > src' @BIN@/cp -n src dst
run_case "cp --parents" "$setup_tree" @BIN@/cp --parents src/sub/b.txt out
run_case "cp -t target dir" 'mkdir out; echo x > f' @BIN@/cp -t out f
run_case "cp missing source" ':' @BIN@/cp nosuch dst
run_case "cp -Z selinux context" 'echo x > f' @BIN@/cp -Z f g
run_case "mv file" 'echo x > f' @BIN@/mv f g
run_case "mv -n no-clobber" 'echo old > g; echo new > f' @BIN@/mv -n f g
run_case "mv dir into dir" 'mkdir -p a b; echo x > a/f' @BIN@/mv a b
run_case "mv missing" ':' @BIN@/mv nosuch g
run_case "rm -rf tree" "$setup_tree" @BIN@/rm -rf src
run_case "rm missing" ':' @BIN@/rm nosuch
run_case "rm -f missing" ':' @BIN@/rm -f nosuch
run_case "rm dir without -r" 'mkdir d' @BIN@/rm d
run_case "df -P /" ':' @BIN@/df -P /
run_case "df -m /" ':' @BIN@/df -m /
run_case "df nonexistent" ':' @BIN@/df /nonexistent-xyz
run_case "df --output=source,size,avail" ':' @BIN@/df --output=source,size,avail /
run_case "install -D" 'echo x > f' @BIN@/install -D f deep/nested/g
run_case "date -d epoch" ':' @BIN@/date -u -d @1700000000 +%Y-%m-%dT%H:%M:%SZ
run_case "timeout kills" ':' @BIN@/timeout 0.2 sleep 5
run_case "md5sum -c" 'echo hi > f; md5sum f > sums' @BIN@/md5sum -c sums
run_case "sort numeric" 'printf "10\n2\n1\n" > f' @BIN@/sort -n f
run_case "stat -c" 'echo x > f' @BIN@/stat -c '%s %a' f

# Cross-filesystem mv mtime: /dev/shm (tmpfs) -> workdir (disk).
echo "-- cross-device mv mtime (known uutils issue class)"
for side in gnu uu; do
  src="/dev/shm/pure-mv-test-$$-$side"
  echo x > "$src"; touch -d "2020-01-02 03:04:05" "$src"
  if [ "$side" = gnu ]; then /usr/bin/mv "$src" "$work/mv-$side"; else "$rootfs/usr/bin/mv" "$src" "$work/mv-$side"; fi
  echo "  $side mtime: $(stat -c %y "$work/mv-$side")"
done

echo
echo "differential: $same_count same, $diff_count different"
[ "$smoke_fail" = 0 ] && echo "SMOKE OK" || echo "SMOKE FAIL"
exit "$smoke_fail"
