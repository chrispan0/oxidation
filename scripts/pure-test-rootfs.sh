#!/bin/bash
# Proof tests for the Oxidation Pure rootfs (docs/pure.md).
#
# Two halves:
#   1. chroot smoke: the rootfs runs standalone under unshare+chroot
#      (no host libc, no host /usr): brush as /bin/sh and login
#      shell (POSIX conformance gate in-chroot), uutils applets via
#      their symlinks, oxidation-log, oxctl. nushell is optional.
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
    shift; exec env TMPDIR=/tmp chroot "$@"' _ "$rootfs" "$rootfs" "$@"
}
# brush is /bin/sh and the login shell; it must exist and run
# POSIX scripts inside the rootfs, not only on the build host.
if [ -L "$rootfs/usr/bin/sh" ] && [ "$(readlink "$rootfs/usr/bin/sh")" = "brush" ]; then
  echo "PASS smoke: /bin/sh -> brush"
else
  echo "FAIL smoke: /bin/sh is not a symlink to brush"
  smoke_fail=1
fi
smoke "brush version" inroot /bin/sh --version
smoke "brush login shell" inroot /bin/sh -l -c 'echo brush-login-ok'
# shellcheck disable=SC2016 # brush expands $1/$i, not host sh
smoke "brush POSIX script" inroot /bin/sh -c 'f() { echo "fn-$1"; }; f ok; for i in 1 2; do echo "loop-$i"; done'
smoke "brush conformance gate" inroot /bin/sh /usr/share/oxidation/brush-sh-conformance.sh /bin/sh
if [ -x "$rootfs/usr/bin/nu" ]; then
  smoke "nu version" inroot /usr/bin/nu --version
  smoke "nu structured pipeline" inroot /usr/bin/nu -c 'ls /usr/bin | length | to text'
else
  echo "NOTE: nushell not in rootfs (optional; brush is the login shell)"
fi
# Alpha tools ship in the rootfs (docs/pure-tools.md): versions,
# the conformance gate in-chroot, and a tar round-trip.
for tool in find xargs grep sed awk tar; do
  smoke "$tool version" inroot /usr/bin/$tool --version
done
smoke "pure tools conformance gate" inroot /bin/sh /usr/share/oxidation/pure-tools-conformance.sh /usr/bin
smoke "uutils cp --version" inroot /usr/bin/cp --version
smoke "uutils df -h /" inroot /usr/bin/df -h /
smoke "oxidation-log help" inroot /usr/bin/oxidation-log --help
smoke "oxctl help" inroot /usr/bin/oxctl help
# Containers ship in the rootfs: pull CLI present and refusing an
# unsigned pull before any network (exit 1, named refusal), and
# oxctl compose answering usage, and youki when shipped
# (docs/pure-containers.md).
if out="$(inroot /usr/bin/oxidation-contain-pull busybox:latest 2>&1)"; then
  echo "FAIL smoke: oxidation-contain-pull accepted unsigned pull"
  smoke_fail=1
elif echo "$out" | grep -qi "unsigned"; then
  echo "PASS smoke: oxidation-contain-pull refuses unsigned pull -- $(echo "$out" | head -1)"
else
  echo "FAIL smoke: oxidation-contain-pull refusal unclear -- $(echo "$out" | head -3 | tr '\n' ' ')"
  smoke_fail=1
fi
if out="$(inroot /usr/bin/oxctl compose 2>&1)"; then
  echo "FAIL smoke: oxctl compose without action succeeded"
  smoke_fail=1
elif echo "$out" | grep -q "usage: oxctl compose"; then
  echo "PASS smoke: oxctl compose usage"
else
  echo "FAIL smoke: oxctl compose usage missing -- $(echo "$out" | head -3 | tr '\n' ' ')"
  smoke_fail=1
fi
# Id-mapping helpers must be present AND setuid: without the bit
# rootless range mapping silently degrades to single-ID.
for helper in newuidmap newgidmap; do
  if [ -u "$rootfs/usr/bin/$helper" ]; then
    echo "PASS smoke: $helper present and setuid"
  else
    echo "FAIL smoke: $helper missing or not setuid in rootfs"
    smoke_fail=1
  fi
  # Refusal smoke: mapping root's id for a bogus pid must fail
  # closed with a named refusal, never succeed.
  if out="$(inroot /usr/bin/$helper 999999 0 0 1 2>&1)"; then
    echo "FAIL smoke: $helper accepted mapping uid 0"
    smoke_fail=1
  elif echo "$out" | grep -q "$helper:"; then
    echo "PASS smoke: $helper refuses uid 0 mapping -- $(echo "$out" | head -1)"
  else
    echo "FAIL smoke: $helper refusal unclear -- $(echo "$out" | head -3 | tr '\n' ' ')"
    smoke_fail=1
  fi
done
if [ -x "$rootfs/usr/bin/youki" ]; then
  smoke "youki version" inroot /usr/bin/youki --version
else
  echo "NOTE: youki not in rootfs (compose up cannot run containers in this image)"
fi
smoke "passwd readable" inroot /usr/bin/cat /etc/passwd
# Login shell in passwd must be brush (/bin/sh), service accounts
# /bin/false; oxsh fallback must be linked.
if grep -q '^root:.*:/bin/sh$' "$rootfs/etc/passwd" \
  && grep -q '^nobody:.*:/bin/false$' "$rootfs/etc/passwd" \
  && [ -L "$rootfs/usr/bin/oxsh" ]; then
  echo "PASS smoke: passwd login shell /bin/sh, nobody /bin/false, oxsh fallback"
else
  echo "FAIL smoke: passwd/oxsh fallback contract"
  smoke_fail=1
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
# Bare cp -Z: GNU sets the file_contexts default context; the Pure
# build has no libselinux/rsguard for that lookup and fails closed
# (rc 1, explicit error) on an SELinux system -- an expected DIFF
# there, SAME (both no-op) where SELinux is off. Explicit and
# preserved contexts work via the security.selinux xattr and must
# match GNU; ls -Z must show the real context, not "?".
run_case "cp -Z selinux context" 'echo x > f' @BIN@/cp -Z f g
run_case "cp --preserve=context" 'echo x > f' @BIN@/cp --preserve=context f g
run_case "ls -Z selinux context" 'echo x > f' @BIN@/ls -Z f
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
