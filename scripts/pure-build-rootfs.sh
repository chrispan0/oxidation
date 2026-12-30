#!/bin/bash
# Assemble the Oxidation Pure proof rootfs from static musl binaries.
#
# Pure is a fully Rust userspace on a Linux kernel (docs/pure.md). This
# script does not compile anything; it takes already-built static
# binaries and lays out a rootfs tarball that can be chroot-tested with
# scripts/pure-test-rootfs.sh or handed to the Track A init/boot work.
# No root needed: ownership is recorded in the tarball as 0:0 via
# --owner/--group, and setuid bits are set on the files themselves
# (they survive only if the tarball is extracted as root, which is the
# installer's job, not this proof's).
#
# Usage:
#   scripts/pure-build-rootfs.sh \
#     --oxidation-bin DIR   # dir with oxidation-* / oxctl / oxpkg binaries
#     --coreutils BIN       # uutils multicall binary (required)
#     --brush BIN           # brush binary (required: /bin/sh and the
#                           # login shell; build it with
#                           # packaging/brush/build-brush.sh)
#     --tools-dir DIR       # dir with find/xargs/grep/sed/awk/tar
#                           # (required: all five tool families ship
#                           # in alpha, Chris 2026-12-25; build with
#                           # packaging/tools/build-tools.sh, which
#                           # writes DIR/bin)
#     [--nu BIN]            # optional nushell (not the login shell)
#     [--sudo-bin DIR]      # dir with sudo-rs sudo/su/visudo binaries
#     [--ntpd BIN]          # ntpd-rs binary
#     [--youki BIN]         # prebuilt static-musl youki (container
#                           # runtime oxctl compose drives; build
#                           # with packaging/youki/build-youki.sh
#                           # YOUKI_MUSL=1). This assembler does not
#                           # build it; absence is reported, never
#                           # silent, and compose up then cannot
#                           # run containers.
#     [--ca-bundle FILE]    # PEM CA bundle for registry HTTPS
#                           # (rustls-native-certs). Optional until a
#                           # pinned bundle is inventoried; absence
#                           # is reported, never silent.
# oxidation-contain-pull must be in --oxidation-bin (build
# oxidation-contain with --features https): containers ship in
# the rootfs by default (docs/pure-containers.md) and a rootfs
# that cannot pull fails this build instead of shipping quietly.
#     --out DIR             # rootfs directory to create (must not exist)
#     [--tarball FILE]      # also write a .tar.gz of the rootfs
#
# Every binary is checked with file(1): anything dynamically linked is
# reported and fails the build, except sudo/su, which currently link
# libpam (C) and are flagged in the report instead of silently shipped.
set -euo pipefail

oxidation_bin="" coreutils="" brush="" tools_dir="" nu="" sudo_bin="" ntpd="" youki="" ca_bundle="" out="" tarball=""
while [ $# -gt 0 ]; do
  case "$1" in
    --oxidation-bin) oxidation_bin="$2"; shift 2 ;;
    --coreutils) coreutils="$2"; shift 2 ;;
    --brush) brush="$2"; shift 2 ;;
    --tools-dir) tools_dir="$2"; shift 2 ;;
    --nu) nu="$2"; shift 2 ;;
    --sudo-bin) sudo_bin="$2"; shift 2 ;;
    --ntpd) ntpd="$2"; shift 2 ;;
    --youki) youki="$2"; shift 2 ;;
    --ca-bundle) ca_bundle="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --tarball) tarball="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$oxidation_bin" ] || [ -z "$coreutils" ] || [ -z "$brush" ] || [ -z "$tools_dir" ] || [ -z "$out" ]; then
  echo "usage: $0 --oxidation-bin DIR --coreutils BIN --brush BIN --tools-dir DIR --out DIR [--nu BIN] [--sudo-bin DIR] [--ntpd BIN] [--tarball FILE]" >&2
  echo "tools are required: find/xargs/grep/sed/awk/tar ship in alpha" >&2
  echo "(docs/pure-tools.md). Build the pinned set with" >&2
  echo "packaging/tools/build-tools.sh and pass its bin dir." >&2
  echo "brush is required: shipped Pure rootfs has brush as /bin/sh and" >&2
  echo "the login shell (docs/pure-shell-brush.md). Build the pinned" >&2
  echo "static-musl brush with packaging/brush/build-brush.sh." >&2
  exit 2
fi
# Size budgets for the two always-shipped third-party binaries
# (installed, stripped). Measured 2026-12-24: see
# docs/pure-shell-brush.md / docs/pure-libc.md. A breach fails the
# build so size growth is a reviewed decision, not drift.
brush_budget=${OX_PURE_BRUSH_BUDGET_BYTES:-10000000}
coreutils_budget=${OX_PURE_COREUTILS_BUDGET_BYTES:-14000000}
contain_pull_budget=${OX_PURE_CONTAIN_PULL_BUDGET_BYTES:-3000000}
wpa_budget=${OX_PURE_WPA_BUDGET_BYTES:-2000000}
oxpkg_budget=${OX_PURE_OXPKG_BUDGET_BYTES:-3500000}
youki_budget=${OX_PURE_YOUKI_BUDGET_BYTES:-12000000}
# Alpha tools budgets (installed, stripped; measured 2026-12-25,
# docs/pure-tools.md). Per-tool plus a total: growth in any one
# tool, or the set as a whole, is a reviewed decision.
tools_total_budget=${OX_PURE_TOOLS_TOTAL_BUDGET_BYTES:-16000000}
idmap_budget=${OX_PURE_IDMAP_BUDGET_BYTES:-1000000}
[ ! -e "$out" ] || { echo "refusing to overwrite existing $out" >&2; exit 2; }

fail=0
check_static() { # path label allow-dynamic(0/1)
  local desc
  desc="$(file -b "$1")"
  printf '%-28s %10s  %s\n' "$2" "$(stat -c%s "$1")" "$desc"
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) ;;
    *)
      if [ "$3" = 1 ]; then
        echo "  WARNING: $2 is dynamically linked (known gap, see docs/pure-libc.md)"
      else
        echo "  ERROR: $2 is not static" >&2
        fail=1
      fi
      ;;
  esac
}

mkdir -p "$out"/{usr/bin,usr/sbin,etc/oxidation,etc/ssl/certs,root,home,proc,sys,dev,run,tmp,var/log,var/tmp,var/lib/oxidation/containers}
chmod 1777 "$out/tmp" "$out/var/tmp"
chmod 700 "$out/root"
ln -s usr/bin "$out/bin"
ln -s usr/sbin "$out/sbin"
ln -s usr/lib "$out/lib"
mkdir -p "$out/usr/lib"
ln -s ../lib "$out/usr/lib64" 2>/dev/null || true

# Oxidation's own crates.
for b in "$oxidation_bin"/oxidation-* "$oxidation_bin"/oxctl "$oxidation_bin"/oxpkg; do
  [ -f "$b" ] || continue
  case "$b" in *.d) continue;; esac
  name="$(basename "$b")"
  install -s -m 0755 "$b" "$out/usr/bin/$name"
  check_static "$b" "$name" 0
done
# Read-only SELinux operator tools: bare getenforce/sestatus are
# oxctl argv0 symlinks (crates/oxctl/src/selinux_status.rs), so
# runbooks and scripts calling getenforce work in-guest with no
# libselinux and no extra binary. Same in pure-build-vm.sh.
if [ -f "$out/usr/bin/oxctl" ]; then
  ln -s oxctl "$out/usr/bin/getenforce"
  ln -s oxctl "$out/usr/bin/sestatus"
fi
# Operator tools clear/ping/nslookup/host/ss/free/dmesg/lsblk/lscpu:
# argv0 symlinks to the
# in-tree oxidation-net-tools multicall (installed by the
# oxidation-* glob above; docs/pure-tools.md). Fail closed when
# absent, like oxidation-wpa: the Dec 29 VM test found a login
# shell with no clear/ping/nslookup at all, and that gap must
# not silently recur. Same rule in pure-build-vm.sh.
if [ -f "$out/usr/bin/oxidation-net-tools" ]; then
  net_tools_size=$(stat -c%s "$out/usr/bin/oxidation-net-tools")
  net_tools_budget=${OX_PURE_NET_TOOLS_BUDGET_BYTES:-1000000}
  echo "oxidation-net-tools installed size: $net_tools_size bytes (budget $net_tools_budget)"
  if [ "$net_tools_size" -gt "$net_tools_budget" ]; then
    echo "ERROR: oxidation-net-tools $net_tools_size bytes exceeds budget $net_tools_budget" >&2
    fail=1
  fi
  for tool in clear ping nslookup host ss free dmesg lsblk lscpu; do
    ln -s oxidation-net-tools "$out/usr/bin/$tool"
  done
else
  echo "ERROR: oxidation-net-tools missing from $oxidation_bin" >&2
  echo "Build it with: cargo build -p oxidation-net-tools" >&2
  fail=1
fi
# PID 1 entry point: Track A owns boot; this is the handoff symlink.
ln -s ../usr/bin/oxidation-init "$out/sbin/init"
# The getty input deadlines are fixed in shipped builds; the
# OX_GETTY_INPUT_TIMEOUT_MS override exists only in non-shipped
# getty-test-timeout proof builds. Refuse a proof binary so it
# can never ship by accident (same guard as pure-build-vm.sh).
if [ -f "$out/usr/bin/oxidation-init" ] && grep -a -q "OX_GETTY_INPUT_TIMEOUT_MS" "$out/usr/bin/oxidation-init"; then
  echo "ERROR: oxidation-init carries the getty-test-timeout proof override; rebuild without --features getty-test-timeout" >&2
  fail=1
fi
# The console shadow path is fixed; refuse a stale/prebuilt
# binary carrying the removed OX_CONSOLE_SHADOW env override
# (same guard as pure-build-vm.sh).
if [ -f "$out/usr/bin/oxidation-init" ] && grep -a -q "OX_CONSOLE_SHADOW" "$out/usr/bin/oxidation-init"; then
  echo "ERROR: oxidation-init carries the removed OX_CONSOLE_SHADOW override; rebuild from current source" >&2
  fail=1
fi

# Containers (alpha): the pull CLI ships by default, next to
# oxctl compose. It is behind oxidation-contain's `https`
# feature, so a plain workspace build does not produce it;
# fail closed here rather than ship a rootfs that cannot pull.
if [ -f "$out/usr/bin/oxidation-contain-pull" ]; then
  contain_pull_size=$(stat -c%s "$out/usr/bin/oxidation-contain-pull")
  echo "oxidation-contain-pull installed size: $contain_pull_size bytes (budget $contain_pull_budget)"
  if [ "$contain_pull_size" -gt "$contain_pull_budget" ]; then
    echo "ERROR: oxidation-contain-pull $contain_pull_size bytes exceeds budget $contain_pull_budget" >&2
    fail=1
  fi
else
  echo "ERROR: oxidation-contain-pull missing from $oxidation_bin" >&2
  echo "Build it with: cargo build -p oxidation-contain --features https" >&2
  fail=1
fi
# Wi-Fi supplicant: PID 1 spawns /bin/oxidation-wpa boot. The
# oxidation-* glob above installs it when present; fail closed
# when absent (a transport-less or wpa-less --oxidation-bin must
# not silently ship a rootfs whose boot Wi-Fi can never run).
# Same rule and budget as scripts/pure-build-vm.sh.
if [ -f "$out/usr/bin/oxidation-wpa" ]; then
  wpa_size=$(stat -c%s "$out/usr/bin/oxidation-wpa")
  echo "oxidation-wpa installed size: $wpa_size bytes (budget $wpa_budget)"
  if [ "$wpa_size" -gt "$wpa_budget" ]; then
    echo "ERROR: oxidation-wpa $wpa_size bytes exceeds budget $wpa_budget" >&2
    fail=1
  fi
else
  echo "ERROR: oxidation-wpa missing from $oxidation_bin" >&2
  echo "Build it with: cargo build -p oxidation-wpa --features transport" >&2
  fail=1
fi
# Package manager: installed via the oxpkg glob above; fail
# closed when absent (same rule as oxidation-wpa; the VM image
# gap measured 2026-12-25 must not recur in either builder).
if [ -f "$out/usr/bin/oxpkg" ]; then
  oxpkg_size=$(stat -c%s "$out/usr/bin/oxpkg")
  echo "oxpkg installed size: $oxpkg_size bytes (budget $oxpkg_budget)"
  if [ "$oxpkg_size" -gt "$oxpkg_budget" ]; then
    echo "ERROR: oxpkg $oxpkg_size bytes exceeds budget $oxpkg_budget" >&2
    fail=1
  fi
else
  echo "ERROR: oxpkg missing from $oxidation_bin" >&2
  echo "Build it with: cargo build -p oxpkg --features https" >&2
  fail=1
fi
# A/B update/rollback: installed via the oxidation-* glob above
# (/usr/bin, stripped, 0755 -- same path/mode pure-build-vm.sh
# now installs); fail closed when absent, like oxidation-wpa,
# so neither builder can ship an image whose oxctl update/
# rollback next step names a tool that is not there.
if [ -f "$out/usr/bin/oxidation-abupdate" ]; then
  echo "oxidation-abupdate installed size: $(stat -c%s "$out/usr/bin/oxidation-abupdate") bytes"
else
  echo "ERROR: oxidation-abupdate missing from $oxidation_bin" >&2
  echo "Build it with: cargo build -p oxidation-pure" >&2
  fail=1
fi
# Setuid-root id-mapping helpers (rootless range mapping for
# oxctl compose / youki). Required like oxidation-contain-pull:
# a rootfs without them silently degrades to single-ID mapping.
for helper in newuidmap newgidmap; do
  if [ -f "$oxidation_bin/$helper" ]; then
    install -s -m 4755 "$oxidation_bin/$helper" "$out/usr/bin/$helper"
    check_static "$oxidation_bin/$helper" "$helper" 0
    helper_size=$(stat -c%s "$out/usr/bin/$helper")
    echo "$helper installed size: $helper_size bytes (budget $idmap_budget, setuid)"
    if [ "$helper_size" -gt "$idmap_budget" ]; then
      echo "ERROR: $helper $helper_size bytes exceeds budget $idmap_budget" >&2
      fail=1
    fi
  else
    echo "ERROR: $helper missing from $oxidation_bin" >&2
    echo "Build it with: cargo build -p oxidation-contain" >&2
    fail=1
  fi
done
if [ -n "$youki" ]; then
  install -s -m 0755 "$youki" "$out/usr/bin/youki"
  check_static "$youki" "youki" 0
  youki_size=$(stat -c%s "$out/usr/bin/youki")
  echo "youki installed size: $youki_size bytes (budget $youki_budget)"
  if [ "$youki_size" -gt "$youki_budget" ]; then
    echo "ERROR: youki $youki_size bytes exceeds budget $youki_budget" >&2
    fail=1
  fi
else
  echo "youki: NOT included (no --youki; oxctl compose up cannot run containers - docs/pure-containers.md)"
fi
if [ -n "$ca_bundle" ]; then
  install -m 0644 "$ca_bundle" "$out/etc/ssl/certs/ca-certificates.crt"
  echo "CA bundle installed: $(stat -c%s "$out/etc/ssl/certs/ca-certificates.crt") bytes"
else
  echo "CA bundle: NOT included (no --ca-bundle; registry HTTPS pull fails closed until a pinned bundle ships)"
fi

# uutils coreutils multicall + one symlink per applet, including
# cp/mv/rm/df (the four the appliance held back on GNU in 1.x; in
# Pure there is no GNU fallback, so they ship with the documented
# caveats in docs/pure-libc.md, cross-filesystem mv mtime first).
# Scope decision (2026-12-24): the full feat_os_unix_musl applet
# set of the pinned uutils, one multicall binary. The rest of the
# GNU-tool family (findutils/grep/sed/awk/tar) ships separately
# below since 2026-12-25 (docs/pure-tools.md).
install -s -m 0755 "$coreutils" "$out/usr/bin/coreutils"
check_static "$coreutils" "coreutils (uutils)" 0
cu_size=$(stat -c%s "$out/usr/bin/coreutils")
echo "coreutils installed size: $cu_size bytes (budget $coreutils_budget)"
if [ "$cu_size" -gt "$coreutils_budget" ]; then
  echo "ERROR: coreutils $cu_size bytes exceeds budget $coreutils_budget" >&2
  fail=1
fi
# Multicall dispatch is by argv0: --list only works when the
# binary is named coreutils, so ask through the installed copy.
# Output is a bracketed one-per-line list (105 names; the "["
# test alias is added below, 106 applet names in total).
applets="$("$out/usr/bin/coreutils" --list 2>/dev/null | tr '[]\n' '   ' || true)"
if [ -z "$applets" ]; then
  echo "coreutils --list gave nothing; applet symlinks skipped" >&2
  fail=1
else
  count=0
  for a in $applets; do
    if [ -e "$out/usr/bin/$a" ] || [ -L "$out/usr/bin/$a" ]; then
      echo "coreutils applet $a skipped: name already in rootfs"
      continue
    fi
    ln -s coreutils "$out/usr/bin/$a"
    count=$((count + 1))
  done
  ln -s coreutils "$out/usr/bin/["
  count=$((count + 1))
  echo "coreutils applets linked: $count (including [ test alias)"
  for required in cp mv rm df cat ls mkdir test false; do
    case " $applets " in
      *" $required "*) ;;
      *) echo "ERROR: coreutils is missing required applet $required" >&2; fail=1 ;;
    esac
  done
fi

# brush: /bin/sh and the login shell (Chris, 2026-12-24). One
# binary, symlinked, never copied: /bin -> usr/bin in this layout,
# so usr/bin/sh -> brush is /bin/sh. No /bin/bash (see
# docs/pure-shell-brush.md). oxsh (built into oxidation-init) is
# linked as the documented fallback/rescue shell.
install -s -m 0755 "$brush" "$out/usr/bin/brush"
check_static "$brush" "brush" 0
brush_size=$(stat -c%s "$out/usr/bin/brush")
echo "brush installed size: $brush_size bytes (budget $brush_budget)"
if [ "$brush_size" -gt "$brush_budget" ]; then
  echo "ERROR: brush $brush_size bytes exceeds budget $brush_budget" >&2
  fail=1
fi
ln -s brush "$out/usr/bin/sh"
if [ -f "$out/usr/bin/oxidation-init" ]; then
  ln -s oxidation-init "$out/usr/bin/oxsh"
  ln -s oxidation-init "$out/usr/bin/poweroff"
  ln -s oxidation-init "$out/usr/bin/reboot"
  ln -s oxidation-init "$out/usr/bin/ps"
  ln -s oxidation-init "$out/usr/bin/services"
  ln -s oxidation-init "$out/usr/bin/ip"
  ln -s oxidation-init "$out/usr/bin/oxhelp"
fi
echo "shell: /bin/sh -> brush (login shell); oxsh fallback linked"
mkdir -p "$out/usr/share/oxidation"
install -m 0644 "$(dirname "$0")/brush-sh-conformance.sh" \
  "$out/usr/share/oxidation/brush-sh-conformance.sh"

# Alpha tools: find/xargs (uutils findutils), grep (uutils), sed
# (uutils), awk (hakuxyz), tar (uutils, alpha subset). All five
# families ship by decision (Chris, 2026-12-25); pins, sizes,
# conformance and gaps in docs/pure-tools.md. No egrep/fgrep
# symlinks: the pinned grep does not honour argv0 for them
# (measured), so a symlink would silently run BRE grep.
tools_total=0
for tool in find xargs grep sed awk tar; do
  if [ ! -f "$tools_dir/$tool" ]; then
    echo "ERROR: tools dir $tools_dir is missing $tool" >&2
    echo "Build the pinned set: packaging/tools/build-tools.sh" >&2
    fail=1
    continue
  fi
  install -s -m 0755 "$tools_dir/$tool" "$out/usr/bin/$tool"
  check_static "$tools_dir/$tool" "$tool" 0
  tool_size=$(stat -c%s "$out/usr/bin/$tool")
  tools_total=$((tools_total + tool_size))
  case "$tool" in
    find) tool_budget=${OX_PURE_FIND_BUDGET_BYTES:-4500000} ;;
    xargs) tool_budget=${OX_PURE_XARGS_BUDGET_BYTES:-1000000} ;;
    grep) tool_budget=${OX_PURE_GREP_BUDGET_BYTES:-2750000} ;;
    sed) tool_budget=${OX_PURE_SED_BUDGET_BYTES:-3500000} ;;
    awk) tool_budget=${OX_PURE_AWK_BUDGET_BYTES:-3250000} ;;
    tar) tool_budget=${OX_PURE_TAR_BUDGET_BYTES:-2500000} ;;
  esac
  echo "$tool installed size: $tool_size bytes (budget $tool_budget)"
  if [ "$tool_size" -gt "$tool_budget" ]; then
    echo "ERROR: $tool $tool_size bytes exceeds budget $tool_budget" >&2
    fail=1
  fi
done
echo "tools total installed size: $tools_total bytes (budget $tools_total_budget)"
if [ "$tools_total" -gt "$tools_total_budget" ]; then
  echo "ERROR: tools total $tools_total bytes exceeds budget $tools_total_budget" >&2
  fail=1
fi
install -m 0644 "$(dirname "$0")/pure-tools-conformance.sh" \
  "$out/usr/share/oxidation/pure-tools-conformance.sh"

# SELinux: compile the Pure policy on the build host and install
# it for PID 1 to load (alpha tries enforcing, permissive
# fallback documented in docs/pure-selinux-gates.md). Fail
# closed without checkpolicy; OX_PURE_ALLOW_NO_SELINUX_POLICY=1
# is the loud explicit fallback.
mkdir -p "$out/etc/oxidation/selinux"
repo_root=$(cd "$(dirname "$0")/.." && pwd)
if "$repo_root/scripts/pure-selinux-build.sh" \
    "$out/etc/oxidation/selinux/policy.bin"; then
  install -m 0644 "$repo_root/selinux/pure/file_contexts" \
    "$out/etc/oxidation/selinux/file_contexts"
elif [ "${OX_PURE_ALLOW_NO_SELINUX_POLICY:-0}" = "1" ]; then
  echo "selinux: NO POLICY INSTALLED (EXPLICIT OX_PURE_ALLOW_NO_SELINUX_POLICY fallback; image boots permissive-fallback)"
  rm -f "$out/etc/oxidation/selinux/policy.bin"
else
  echo "FAIL: Pure SELinux policy did not compile (see above)." >&2
  exit 1
fi

if [ -n "$nu" ]; then
  install -s -m 0755 "$nu" "$out/usr/bin/nu"
  check_static "$nu" "nu (nushell)" 0
fi

if [ -n "$sudo_bin" ]; then
  for b in sudo su; do
    if [ -f "$sudo_bin/$b" ]; then
      install -s -m 4755 "$sudo_bin/$b" "$out/usr/bin/$b"
      check_static "$sudo_bin/$b" "$b (sudo-rs)" 1
    fi
  done
  if [ -f "$sudo_bin/visudo" ]; then
    install -s -m 0755 "$sudo_bin/visudo" "$out/usr/sbin/visudo"
    check_static "$sudo_bin/visudo" "visudo (sudo-rs)" 1
  fi
  printf 'root ALL=(ALL:ALL) ALL\n%%wheel ALL=(ALL:ALL) ALL\n' > "$out/etc/sudoers"
  chmod 0440 "$out/etc/sudoers"
fi

if [ -n "$ntpd" ]; then
  install -s -m 0755 "$ntpd" "$out/usr/sbin/ntpd-rs"
  check_static "$ntpd" "ntpd-rs" 0
  mkdir -p "$out/etc/ntpd-rs"
  printf '[[source]]\nmode = "pool"\naddress = "time.nrc.ca"\n' > "$out/etc/ntpd-rs/ntp.toml"
fi

# Minimal account databases. Passwords are locked ("!") in the proof
# rootfs: firstboot/user management sets real credentials (the Rust
# passwd/shadow tooling gap is tracked in docs/pure-libc.md). brush
# (/bin/sh) is the login shell; service accounts get /bin/false.
# nushell, when supplied, is an optional interactive shell only.
cat > "$out/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
oxidation:x:1000:1000:Oxidation admin:/var/home/oxidation:/bin/sh
oxidation-ssh:x:999:999:Oxidation SSH pre-auth worker:/nonexistent:/bin/false
nobody:x:65534:65534:nobody:/nonexistent:/bin/false
ntpd:x:100:100:ntpd-rs:/nonexistent:/bin/false
EOF
cat > "$out/etc/group" <<'EOF'
root:x:0:
wheel:x:10:
ntpd:x:100:
oxidation-ssh:x:999:
oxidation:x:1000:
nogroup:x:65534:
EOF
cat > "$out/etc/shadow" <<'EOF'
root:!:20000:0:99999:7:::
oxidation:!:20000:0:99999:7:::
nobody:!:20000:0:99999:7:::
ntpd:!:20000:0:99999:7:::
EOF
# Rootless containers: oxctl compose reads subuid/subgid ranges
# for the user-namespace mapping; without them youki create
# fails on mount uid mapping (measured in-guest 2026-12-24).
# The setuid helpers above authorize exactly this range.
printf 'oxidation:100000:65536\n' > "$out/etc/subuid"
printf 'oxidation:100000:65536\n' > "$out/etc/subgid"
chmod 0640 "$out/etc/shadow"
printf '/bin/sh\n/usr/bin/brush\n/usr/bin/oxsh\n' > "$out/etc/shells"
if [ -n "$nu" ]; then printf '/usr/bin/nu\n' >> "$out/etc/shells"; fi
printf 'oxidation\n' > "$out/etc/hostname"
# Bootable slot root, not just a binary bundle: PID 1 refuses
# switch_root without a parseable /etc/oxidation/pure.conf and
# a non-empty slot-release (crates/oxidation-init/src/pure.rs),
# and the guard oneshot needs guard.conf. The 2.3.0-alpha dist
# tarball shipped without all three (only the VM builder wrote
# them), so an installed disk built from it fail-closed with
# zero services. Install the same canonical files the VM/ISO
# builder installs; never a second copy to drift.
install -m 0644 "$repo_root/packaging/pure/pure.conf" \
  "$out/etc/oxidation/pure.conf"
install -m 0644 "$repo_root/packaging/pure/guard.conf" \
  "$out/etc/oxidation/guard.conf"
# Login shell defaults + banner: canonical packaging/pure/profile
# and motd, same files the VM builder installs. Without them a
# brush login got no prompt identity, a truncated console PATH,
# and no hostname/address/web-UI pointer.
install -m 0644 "$repo_root/packaging/pure/profile" "$out/etc/profile"
install -m 0644 "$repo_root/packaging/pure/motd" "$out/etc/motd"
# Version source of truth: [workspace.package] version in the
# root Cargo.toml (same derivation as pure-build-vm.sh).
pure_version=$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' \
  "$repo_root/Cargo.toml" | head -n 1)
[ -n "$pure_version" ] || { echo "FAIL: no workspace version in Cargo.toml" >&2; exit 1; }
pure_minor=$(printf '%s' "$pure_version" | cut -d. -f1,2)
case "$pure_version" in
  *-*) pure_channel=${pure_version#*-} ;;
  *) pure_channel=stable ;;
esac
printf 'oxidation-pure %s\n' "$pure_version" > "$out/etc/oxidation/slot-release"
cat > "$out/etc/os-release" <<EOF
NAME="Oxidation Pure"
ID=oxidation-pure
VERSION_ID=$pure_version
PRETTY_NAME="Oxidation Pure $pure_minor Bronze ($pure_channel)"
EOF
# Fail loudly instead of shipping a non-bootable tarball: every
# file switch_root and the service list require must be here.
for required in etc/oxidation/pure.conf etc/oxidation/guard.conf \
    etc/oxidation/slot-release etc/os-release etc/profile etc/motd \
    usr/bin/oxidation-init usr/bin/oxidation-agent \
    usr/bin/oxidation-web usr/bin/oxidation-ssh-beta \
    usr/bin/oxidation-guard usr/bin/oxidation-pure-firstboot; do
  [ -s "$out/$required" ] || {
    echo "ERROR: rootfs is missing $required; refusing to ship a non-bootable rootfs" >&2
    fail=1
  }
done
grep -qx "VERSION_ID=$pure_version" "$out/etc/os-release" || {
  echo "ERROR: os-release VERSION_ID does not match workspace version $pure_version" >&2
  fail=1
}
# musl resolver reads /etc/resolv.conf directly (no NSS modules).
printf 'nameserver 1.1.1.1\n' > "$out/etc/resolv.conf"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$out/etc/hosts"

echo "rootfs: $out ($(du -sh "$out" | cut -f1) on disk)"
if [ -n "$tarball" ]; then
  # Deterministic pack (docs/pure-review-pack.md): sorted entries,
  # mtimes pinned to SOURCE_DATE_EPOCH (default 0), gzip -n so no
  # embedded name/timestamp. Same tree in, same bytes out.
  sde=${SOURCE_DATE_EPOCH:-0}
  case "$sde" in *[!0-9]*|'') echo "FAIL: SOURCE_DATE_EPOCH must be a unix timestamp" >&2; exit 1;; esac
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$sde" -cf - -C "$out" . | gzip -n > "$tarball"
  echo "tarball: $tarball ($(stat -c%s "$tarball") bytes)"
  sha256sum "$tarball"
fi
[ "$fail" = 0 ] || { echo "FAIL: rootfs check failed (see ERROR lines above)" >&2; exit 1; }
echo "OK"
