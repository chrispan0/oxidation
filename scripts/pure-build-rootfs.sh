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
#     --coreutils BIN       # uutils multicall binary
#     [--nu BIN] [--brush BIN]            # nushell binary (login shell)
#     [--sudo-bin DIR]      # dir with sudo-rs sudo/su/visudo binaries
#     [--ntpd BIN]          # ntpd-rs binary
#     --out DIR             # rootfs directory to create (must not exist)
#     [--tarball FILE]      # also write a .tar.gz of the rootfs
#
# Every binary is checked with file(1): anything dynamically linked is
# reported and fails the build, except sudo/su, which currently link
# libpam (C) and are flagged in the report instead of silently shipped.
set -euo pipefail

oxidation_bin="" coreutils="" nu="" sudo_bin="" ntpd="" out="" tarball=""
while [ $# -gt 0 ]; do
  case "$1" in
    --oxidation-bin) oxidation_bin="$2"; shift 2 ;;
    --coreutils) coreutils="$2"; shift 2 ;;
    --nu) nu="$2"; shift 2 ;;
    --sudo-bin) sudo_bin="$2"; shift 2 ;;
    --ntpd) ntpd="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --tarball) tarball="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$oxidation_bin" ] || [ -z "$coreutils" ] || [ -z "$out" ]; then
  echo "usage: $0 --oxidation-bin DIR --coreutils BIN --out DIR [--nu BIN] [--brush BIN] [--sudo-bin DIR] [--ntpd BIN] [--tarball FILE]" >&2
  exit 2
fi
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

mkdir -p "$out"/{usr/bin,usr/sbin,etc/oxidation,etc/ssl/certs,root,home,proc,sys,dev,run,tmp,var/log,var/tmp}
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
# PID 1 entry point: Track A owns boot; this is the handoff symlink.
ln -s ../usr/bin/oxidation-init "$out/sbin/init"

# uutils coreutils multicall + one symlink per applet, including
# cp/mv/rm/df (the four the appliance held back on GNU).
install -s -m 0755 "$coreutils" "$out/usr/bin/coreutils"
check_static "$coreutils" "coreutils (uutils)" 0
applets="$("$coreutils" --list 2>/dev/null | sed -e 's/^\[ //' -e 's/ \]$//' || true)"
if [ -z "$applets" ]; then
  echo "coreutils --list gave nothing; applet symlinks skipped" >&2
  fail=1
else
  count=0
  for a in $applets; do
    ln -s coreutils "$out/usr/bin/$a"
    count=$((count + 1))
  done
  echo "coreutils applets linked: $count"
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
# passwd/shadow tooling gap is tracked in docs/pure-libc.md). nushell is
# the login shell; /bin/sh is brush when --brush is provided
# (decided 2026-12-24), otherwise absent and #!/bin/sh scripts fail
# loudly rather than running under a non-POSIX shell.
cat > "$out/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/usr/bin/nu
nobody:x:65534:65534:nobody:/nonexistent:/usr/bin/nu
ntpd:x:100:100:ntpd-rs:/nonexistent:/usr/bin/nu
EOF
cat > "$out/etc/group" <<'EOF'
root:x:0:
wheel:x:10:
ntpd:x:100:
nogroup:x:65534:
EOF
cat > "$out/etc/shadow" <<'EOF'
root:!:20000:0:99999:7:::
nobody:!:20000:0:99999:7:::
ntpd:!:20000:0:99999:7:::
EOF
chmod 0640 "$out/etc/shadow"
printf '/usr/bin/nu\n/bin/sh\n/usr/bin/brush\n' > "$out/etc/shells"
printf 'oxidation-pure\n' > "$out/etc/hostname"
cat > "$out/etc/os-release" <<'EOF'
NAME="Oxidation Pure"
ID=oxidation-pure
VERSION_ID=2.0-beta
PRETTY_NAME="Oxidation Pure 2.0 Bronze (beta)"
EOF
# musl resolver reads /etc/resolv.conf directly (no NSS modules).
printf 'nameserver 1.1.1.1\n' > "$out/etc/resolv.conf"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$out/etc/hosts"

echo "rootfs: $out ($(du -sh "$out" | cut -f1) on disk)"
if [ -n "$tarball" ]; then
  tar --owner=0 --group=0 --numeric-owner -czf "$tarball" -C "$out" .
  echo "tarball: $tarball ($(stat -c%s "$tarball") bytes)"
  sha256sum "$tarball"
fi
[ "$fail" = 0 ] || { echo "FAIL: non-static binary in rootfs" >&2; exit 1; }
echo "OK"
