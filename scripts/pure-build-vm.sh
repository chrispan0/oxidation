#!/bin/sh
# Build the Oxidation Pure milestone-1 VM bundle:
#   output/pure/vmlinuz            EL10 kernel extracted from the donor
#                                  appliance image (kernel donor only;
#                                  no Alma userspace enters Pure)
#   output/pure/initramfs.cpio.zst Rust userspace rootfs, /init =
#                                  oxidation-init (host PID 1)
#   output/pure/oxidation-pure.qcow2
#                                  ESP disk (GRUB EFI interim
#                                  bootloader, documented gap) that
#                                  boots the same kernel+initramfs
#   output/pure/proof-key          ephemeral SSH key for the boot
#                                  proof only; never committed, and
#                                  only its public half enters the
#                                  image as the first-boot seed.
#                                  Real installs inject the operator
#                                  key into the var partition with
#                                  oxidation-pure-install instead.
#
# No SSH host key is generated here or baked into the image:
# oxidation-pure-firstboot generates it on the persistent var
# partition at first boot (ephemeral RAM var on direct-kernel proof
# boots, loudly logged). The guard is on by default: default-deny
# nftables with DHCP + SSH allowed, applied by PID 1 before
# networking. SSH is the russh Pure profile on port 22; the web UI
# binds loopback only.
#
# Userspace is static musl everywhere (docs/pure-libc.md): every
# binary installed into the rootfs is checked with file(1) and a
# dynamically linked binary fails the build. No glibc, no copied
# loader/libs, no nft (guard applies over nfnetlink).
#
# Environment:
#   OX_PURE_BIN_DIR       prebuilt static-musl binaries (CI / musl
#                         builder container); skips the cargo build.
#                         Needed where no musl C compiler exists for
#                         ring's C/asm under russh (oxidation-ssh).
#   OX_PURE_KERNEL_IMAGE  donor image holding the EL10 kernel/modules
#                         (default localhost/oxidation:main-62c303a)
#   OX_PURE_KERNEL_DIR    pre-fetched pinned kernel donor directory
#                         from scripts/pure-fetch-kernel-donor.sh
#                         (lib/modules/<kver>/). This is the CI
#                         path: no donor image, no Alma userspace.
#                         Takes precedence over OX_PURE_KERNEL_IMAGE.
#   OX_PURE_REQUIRE_QCOW2=1
#                         fail closed if the ESP qcow2 cannot be
#                         built (missing grub/mtools/dosfstools/
#                         qemu-img) instead of skipping it. CI
#                         sets this so a missing tool can never
#                         silently drop the qcow2 artifact.
#   OX_PURE_OUT           output directory (default output/pure)
#   OX_PURE_AUTHORIZED_KEYS
#                         file with operator ssh-ed25519 public
#                         key(s); when unset a throwaway proof key
#                         is generated under OX_PURE_OUT.
#   OX_PURE_SKIP_QCOW2=1  skip the ESP qcow2 (direct-kernel bundle only)
#   OX_PURE_KEYLESS=1     release mode: no admin seed key, no proof
#                         key, no console password seed. First boot
#                         generates the host key on var; the first
#                         credential arrives via installer, OXSEED
#                         USB seed, NoCloud cidata seed, or the
#                         local-console wizard. With none of those
#                         it fails closed (no network services).
#                         Fails closed if OX_PURE_AUTHORIZED_KEYS
#                         is also set.
#   OX_PURE_FIRMWARE_DIR  optional firmware bundle (e.g. Intel WiFi
#                         blobs) copied to /lib/firmware. Never set
#                         by default: firmware is an optional bundle,
#                         not part of the base image.
#   OX_PURE_BRUSH_BIN     prebuilt static-musl brush binary; installed
#                         as /bin/brush and /bin/sh, and the console/
#                         SSH login shell (Chris decision 2026-12-24:
#                         brush is /bin/sh). When unset, the pinned
#                         brush is built with
#                         packaging/brush/build-brush.sh -- brush is
#                         the default, not an opt-in. The only way to
#                         get the interim oxsh /bin/sh is the explicit
#                         OX_PURE_ALLOW_OXSH_SH=1 fallback (rescue /
#                         toolchain-less proof builds); it is labelled
#                         in the build output and is not POSIX sh.
#   OX_PURE_COREUTILS_BIN prebuilt static-musl uutils coreutils
#                         multicall binary; installed as
#                         /bin/coreutils with one symlink per applet
#                         (full feat_os_unix_musl set, cp/mv/rm/df
#                         included; scope + caveats in
#                         docs/pure-libc.md). When unset, the pinned
#                         coreutils is built with
#                         packaging/coreutils/build-coreutils.sh.
#                         OX_PURE_ALLOW_NO_COREUTILS=1 is the explicit
#                         fallback for toolchain-less proof builds.
#   OX_PURE_INTEL_FIRMWARE_DIR
#                         optional Intel firmware bundle directory
#                         (iwlwifi-*.ucode, intel/*). NOT in the base
#                         image by default (Chris decision
#                         2026-12-24); copied to lib/firmware with a
#                         manifest when explicitly provided.
#   Containers: oxidation-contain-pull (OCI pull, cosign
#   verify-before-unpack policy, rustls HTTPS) and oxctl compose
#   (subset, in oxctl) ship in the rootfs by default
#   (docs/pure-containers.md). The pull binary is behind
#   oxidation-contain's `https` feature, so the cargo build below
#   enables it explicitly; a prebuilt OX_PURE_BIN_DIR without it
#   fails the required-binary check instead of silently shipping
#   a rootfs that cannot pull.
#   OX_PURE_YOUKI_BIN     prebuilt static-musl youki binary;
#                         installed as /bin/youki (the runtime
#                         oxctl compose drives). When unset, the
#                         pinned static-musl youki is built with
#                         packaging/youki/build-youki.sh
#                         (YOUKI_MUSL=1, static libseccomp) --
#                         youki ships by default, like brush and
#                         coreutils. OX_PURE_ALLOW_NO_YOUKI=1 is
#                         the explicit fallback for
#                         toolchain-less proof builds; it is
#                         labelled in the build output and
#                         compose up cannot run containers in
#                         such an image. Never copy the dynamic
#                         glibc youki build in: Pure is musl-only.
#   OX_PURE_TOOLS_DIR     prebuilt static-musl alpha tools dir
#                         (find/xargs/grep/sed/awk/tar; all five
#                         families ship in alpha, Chris
#                         2026-12-25, docs/pure-tools.md). When
#                         unset, the pinned set is built with
#                         packaging/tools/build-tools.sh.
#                         OX_PURE_ALLOW_NO_TOOLS=1 is the explicit
#                         fallback for toolchain-less proof
#                         builds; it is labelled in the build
#                         output and is not a shipped image.
#   OX_PURE_BOOT_EFI      prebuilt Rust UEFI bootloader
#                         (oxidation-boot.efi, built in
#                         boot/oxidation-boot for
#                         x86_64-unknown-uefi). Ships in the
#                         live installer payload; the hub
#                         installer writes it to the target ESP.
#   OX_PURE_MKE2FS_BIN    prebuilt static mke2fs (packaging/
#                         installer/build-mke2fs.sh). Documented
#                         C exception: live initramfs only,
#                         stripped from the installed root.
#                         Without boot.efi + mke2fs the build
#                         fails closed (a live image whose
#                         Install choice cannot install is a
#                         fake); OX_PURE_ALLOW_NO_INSTALLER=1 is
#                         the explicit labelled fallback.
#   OX_PURE_CA_BUNDLE     PEM CA bundle installed as
#                         /etc/ssl/certs/ca-certificates.crt for
#                         rustls-native-certs (registry HTTPS).
#                         When unset, no bundle ships and the
#                         build says so; pull then fails closed
#                         on certificate loading. A pinned,
#                         inventoried bundle is still owed.
set -eu

cd "$(dirname "$0")/.."
OUT=${OX_PURE_OUT:-output/pure}
KERNEL_IMAGE=${OX_PURE_KERNEL_IMAGE:-localhost/oxidation:main-62c303a}
ROOTFS="$OUT/rootfs"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
ROOTFS="$OUT/rootfs"

echo "== building Rust userspace (static musl) =="
# Cap parallelism: the laptop is a shared dashboard host.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
TARGET=x86_64-unknown-linux-musl
PACKAGES="-p oxidation-init -p oxidation-web -p oxidation-agent \
  -p oxidation-ssh -p oxidation-pure -p oxidation-guard \
  -p oxidation-net -p oxctl -p oxpkg -p oxidation-contain -p oxidation-wpa \
  -p oxidation-backup -p oxidation-net-tools"
if [ -n "${OX_PURE_BIN_DIR:-}" ]; then
  BIN=$OX_PURE_BIN_DIR
  echo "using prebuilt binaries from $BIN (static check below)"
else
  if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    echo "FAIL: rustup target $TARGET not installed (rustup target add $TARGET)" >&2
    exit 1
  fi
  # ring (under russh) compiles C/asm and needs a musl C compiler.
  if [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
    for cc in x86_64-linux-musl-gcc musl-gcc; do
      if command -v "$cc" >/dev/null; then
        CC_x86_64_unknown_linux_musl=$cc
        export CC_x86_64_unknown_linux_musl
        break
      fi
    done
  fi
  if [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
    echo "FAIL: no musl C compiler for ring (oxidation-ssh)." >&2
    echo "Install musl-tools, or build in the pinned musl builder" >&2
    echo "container / CI and pass OX_PURE_BIN_DIR=<musl release dir>." >&2
    echo "Refusing to fall back to a glibc build: Pure is musl-only." >&2
    exit 1
  fi
  # shellcheck disable=SC2086
  # oxidation-contain/https: the pull binary is required-features
  # gated; without this the rootfs ships compose with no way to
  # pull an image into the store. oxidation-wpa/transport: PID 1
  # spawns `oxidation-wpa boot` for boot-time Wi-Fi; without the
  # feature the binary is a probe/selftest stub that cannot
  # associate. oxpkg/https: shipped oxpkg must fetch signed
  # extra-tool repositories over HTTPS (default feature, named
  # explicitly so it cannot silently regress to local-only).
  nice -n 15 cargo build --release --target "$TARGET" $PACKAGES \
    --features oxidation-contain/https,oxidation-wpa/transport,oxpkg/https
  BIN=target/$TARGET/release
fi
for bin in oxidation-init oxidation-web oxidation-agent \
  oxidation-ssh-beta oxidation-pure-firstboot oxidation-guard \
  oxidation-netd oxctl oxpkg oxidation-contain-pull oxidation-wpa oxidation-backup \
  oxidation-abupdate oxidation-pure-install newuidmap newgidmap oxidation-net-tools; do
  [ -x "$BIN/$bin" ] || { echo "FAIL: missing binary $BIN/$bin" >&2; exit 1; }
  desc=$(file -b "$BIN/$bin")
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) echo "static: $bin" ;;
    *) echo "FAIL: $bin is not static musl: $desc" >&2; exit 1 ;;
  esac
done
# The getty input deadlines are fixed in shipped builds; the
# OX_GETTY_INPUT_TIMEOUT_MS override exists only in non-shipped
# getty-test-timeout proof builds. Refuse a proof binary here
# (e.g. via OX_PURE_BIN_DIR) so it can never ship by accident:
# the shipped binary must not even carry the env name.
if grep -a -q "OX_GETTY_INPUT_TIMEOUT_MS" "$BIN/oxidation-init"; then
  echo "FAIL: oxidation-init carries the getty-test-timeout proof override; rebuild without --features getty-test-timeout" >&2
  exit 1
fi
# The console shadow path is fixed in shipped builds; the
# former OX_CONSOLE_SHADOW env override is removed entirely.
# Refuse a stale/prebuilt binary that still carries it, so a
# pre-auth credential-file redirect can never ship by accident.
if grep -a -q "OX_CONSOLE_SHADOW" "$BIN/oxidation-init"; then
  echo "FAIL: oxidation-init carries the removed OX_CONSOLE_SHADOW override; rebuild from current source" >&2
  exit 1
fi

# brush + coreutils are part of the shipped rootfs by default.
# Prebuilt binaries win (CI / container builds); otherwise build
# the pinned sources here. Fail closed if neither works: silently
# shipping oxsh as /bin/sh or no coreutils is how the benchmark
# image ended up scope-gapped against Debian.
BRUSH_BIN=${OX_PURE_BRUSH_BIN:-}
if [ -z "$BRUSH_BIN" ] && [ "${OX_PURE_ALLOW_OXSH_SH:-0}" != "1" ]; then
  echo "== building pinned brush (default /bin/sh) =="
  if OUT="$OUT/brush-build" packaging/brush/build-brush.sh; then
    BRUSH_BIN="$OUT/brush-build/brush"
  else
    echo "FAIL: brush build failed. Supply OX_PURE_BRUSH_BIN=<static-musl brush>," >&2
    echo "or set OX_PURE_ALLOW_OXSH_SH=1 for the interim oxsh fallback." >&2
    exit 1
  fi
fi
COREUTILS_BIN=${OX_PURE_COREUTILS_BIN:-}
if [ -z "$COREUTILS_BIN" ] && [ "${OX_PURE_ALLOW_NO_COREUTILS:-0}" != "1" ]; then
  echo "== building pinned uutils coreutils (default applet set) =="
  if OUT="$OUT/coreutils-build" packaging/coreutils/build-coreutils.sh; then
    COREUTILS_BIN="$OUT/coreutils-build/coreutils"
  else
    echo "FAIL: coreutils build failed. Supply OX_PURE_COREUTILS_BIN=<static-musl coreutils>," >&2
    echo "or set OX_PURE_ALLOW_NO_COREUTILS=1 for a coreutils-less proof build." >&2
    exit 1
  fi
fi

# youki ships by default (containers alpha): prebuilt wins,
# otherwise build the pinned static-musl youki. Fail closed if
# neither works, same rule as brush/coreutils.
YOUKI_BIN=${OX_PURE_YOUKI_BIN:-}
if [ -z "$YOUKI_BIN" ] && [ "${OX_PURE_ALLOW_NO_YOUKI:-0}" != "1" ]; then
  echo "== building pinned youki (static musl, containers alpha) =="
  if YOUKI_MUSL=1 packaging/youki/build-youki.sh "$OUT/youki-build"; then
    YOUKI_BIN="$OUT/youki-build/bin/youki"
  else
    echo "FAIL: youki musl build failed. Supply OX_PURE_YOUKI_BIN=<static-musl youki>," >&2
    echo "or set OX_PURE_ALLOW_NO_YOUKI=1 for a containers-less proof build." >&2
    exit 1
  fi
fi

# Alpha tools ship by default, same rule as brush/coreutils/youki:
# prebuilt wins, otherwise build the pinned set, fail closed.
TOOLS_DIR=${OX_PURE_TOOLS_DIR:-}
if [ -z "$TOOLS_DIR" ] && [ "${OX_PURE_ALLOW_NO_TOOLS:-0}" != "1" ]; then
  echo "== building pinned alpha tools (find/xargs/grep/sed/awk/tar) =="
  if OUT="$OUT/tools-build" packaging/tools/build-tools.sh; then
    TOOLS_DIR="$OUT/tools-build/bin"
  else
    echo "FAIL: tools build failed. Supply OX_PURE_TOOLS_DIR=<dir with" >&2
    echo "find/xargs/grep/sed/awk/tar>, or set OX_PURE_ALLOW_NO_TOOLS=1" >&2
    echo "for a tools-less proof build (not a shipped image)." >&2
    exit 1
  fi
fi

if [ -n "${OX_PURE_KERNEL_DIR:-}" ]; then
  echo "== using pinned kernel donor directory $OX_PURE_KERNEL_DIR =="
  # Exactly one kernel release in the donor dir, or fail closed:
  # guessing which kernel to ship is never acceptable.
  KVER=$(ls "$OX_PURE_KERNEL_DIR/lib/modules")
  case "$KVER" in
    *'
'*) echo "FAIL: multiple kernel releases in $OX_PURE_KERNEL_DIR/lib/modules" >&2; exit 1 ;;
  esac
  [ -f "$OX_PURE_KERNEL_DIR/lib/modules/$KVER/vmlinuz" ] || {
    echo "FAIL: no vmlinuz in donor $OX_PURE_KERNEL_DIR/lib/modules/$KVER" >&2
    echo "Run scripts/pure-fetch-kernel-donor.sh --out $OX_PURE_KERNEL_DIR first." >&2
    exit 1
  }
  echo "kernel version: $KVER"
  cp "$OX_PURE_KERNEL_DIR/lib/modules/$KVER/vmlinuz" "$OUT/vmlinuz"
  # donor_copy <path-under-modules/$KVER> <dest>
  donor_copy() { cp "$OX_PURE_KERNEL_DIR/lib/modules/$KVER/$1" "$2"; }
else
  echo "== extracting EL10 kernel + modules from donor image $KERNEL_IMAGE =="
  CID=$(podman create "$KERNEL_IMAGE")
  trap 'podman rm -f "$CID" >/dev/null 2>&1 || true' EXIT INT TERM
  KVER=$(podman run --rm --entrypoint /bin/sh "$KERNEL_IMAGE" -c 'ls /usr/lib/modules')
  echo "kernel version: $KVER"
  podman cp "$CID:/usr/lib/modules/$KVER/vmlinuz" "$OUT/vmlinuz"
  donor_copy() { podman cp "$CID:/usr/lib/modules/$KVER/$1" "$2"; }
fi

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/bin" "$ROOTFS/usr" "$ROOTFS/etc/oxidation" \
  "$ROOTFS/home" "$ROOTFS/lib/modules" "$ROOTFS/sysroot" \
  "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/run" \
  "$ROOTFS/tmp" "$ROOTFS/var/log" "$ROOTFS/root" \
  "$ROOTFS/var/lib/oxidation/containers"
chmod 1777 "$ROOTFS/tmp"

# Module closure for: virtio disk + ext4 var/root, nftables guard
# (ct/limit/log/reject), virtio/e1000e networking, compose bridge
# networking (llc/stp/bridge/veth; without these the in-guest
# compose holder dies EOPNOTSUPP creating oxbr0 -- measured
# 2026-12-25 SELinux soak, enforcing and permissive alike), and
# first-boot
# seed media (FAT/ISO9660 filesystems + USB storage/SCSI disk so
# an OXSEED stick or cidata ISO is readable before networking).
# Load order is in pure.conf below; keep the two lists in sync.
for module in \
  kernel/drivers/block/virtio_blk.ko.xz \
  kernel/fs/mbcache.ko.xz \
  kernel/fs/jbd2/jbd2.ko.xz \
  kernel/fs/ext4/ext4.ko.xz \
  kernel/net/netfilter/nfnetlink.ko.xz \
  kernel/net/ipv4/netfilter/nf_defrag_ipv4.ko.xz \
  kernel/net/ipv6/netfilter/nf_defrag_ipv6.ko.xz \
  kernel/net/netfilter/nf_conntrack.ko.xz \
  kernel/net/netfilter/nf_tables.ko.xz \
  kernel/net/netfilter/nft_ct.ko.xz \
  kernel/net/netfilter/nft_limit.ko.xz \
  kernel/net/netfilter/nf_conncount.ko.xz \
  kernel/net/netfilter/nft_connlimit.ko.xz \
  kernel/net/netfilter/nfnetlink_log.ko.xz \
  kernel/net/netfilter/nf_log_syslog.ko.xz \
  kernel/net/netfilter/nft_log.ko.xz \
  kernel/net/ipv4/netfilter/nf_reject_ipv4.ko.xz \
  kernel/net/ipv6/netfilter/nf_reject_ipv6.ko.xz \
  kernel/net/netfilter/nft_reject.ko.xz \
  kernel/net/netfilter/nft_reject_inet.ko.xz \
  kernel/net/llc/llc.ko.xz \
  kernel/net/802/stp.ko.xz \
  kernel/net/bridge/bridge.ko.xz \
  kernel/drivers/net/veth.ko.xz \
  kernel/net/core/failover.ko.xz \
  kernel/drivers/net/net_failover.ko.xz \
  kernel/drivers/net/virtio_net.ko.xz \
  kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz \
  kernel/fs/nls/nls_iso8859-1.ko.xz \
  kernel/fs/fat/fat.ko.xz \
  kernel/fs/fat/vfat.ko.xz \
  kernel/drivers/cdrom/cdrom.ko.xz \
  kernel/fs/isofs/isofs.ko.xz \
  kernel/drivers/scsi/sd_mod.ko.xz \
  kernel/drivers/scsi/sr_mod.ko.xz \
  kernel/drivers/usb/storage/usb-storage.ko.xz \
  kernel/drivers/usb/storage/uas.ko.xz; do
  base=$(basename "$module" .xz)
  donor_copy "$module" "$OUT/$base.xz"
  xz -dc "$OUT/$base.xz" > "$ROOTFS/lib/modules/$base"
  rm -f "$OUT/$base.xz"
done
# No nft binary in the rootfs: oxidation-guard applies its policy
# over direct nfnetlink (crates/oxidation-guard/src/nfnetlink.rs).
# Device-manager data: modalias -> module and module dependencies,
# so PID 1 coldplug/hotplug (crates/oxidation-init/src/devmgr.rs)
# can load drivers beyond the static list above.
donor_copy modules.alias "$ROOTFS/lib/modules/modules.alias"
donor_copy modules.dep "$ROOTFS/lib/modules/modules.dep"
donor_copy modules.builtin "$ROOTFS/lib/modules/modules.builtin"
if [ -z "${OX_PURE_KERNEL_DIR:-}" ]; then
  podman rm -f "$CID" >/dev/null
  trap - EXIT INT TERM
fi

echo "== assembling rootfs =="
install -m 0755 "$BIN/oxidation-init" "$ROOTFS/init"
# Hardlinks keep the initramfs small: /init, oxsh, and the
# supervisor binary are one Rust binary with argv0 dispatch.
ln "$ROOTFS/init" "$ROOTFS/bin/oxsh"
ln "$ROOTFS/init" "$ROOTFS/bin/oxidation-init"
install -m 0755 "$BIN/oxidation-web" "$ROOTFS/bin/oxidation-web"
install -m 0755 "$BIN/oxidation-agent" "$ROOTFS/bin/oxidation-agent"
install -m 0755 "$BIN/oxidation-ssh-beta" "$ROOTFS/bin/oxidation-ssh-beta"
install -m 0755 "$BIN/oxidation-pure-firstboot" "$ROOTFS/bin/oxidation-pure-firstboot"
install -m 0755 "$BIN/oxidation-guard" "$ROOTFS/bin/oxidation-guard"
install -m 0755 "$BIN/oxidation-netd" "$ROOTFS/bin/oxidation-netd"
install -m 0755 "$BIN/oxctl" "$ROOTFS/bin/oxctl"
# Read-only SELinux operator tools: bare getenforce/sestatus are
# oxctl argv0 symlinks (crates/oxctl/src/selinux_status.rs), so
# runbooks and scripts calling getenforce work in-guest with no
# libselinux and no extra binary. Same in pure-build-rootfs.sh.
ln -s oxctl "$ROOTFS/bin/getenforce"
ln -s oxctl "$ROOTFS/bin/sestatus"
# Operator tools clear/ping/nslookup/host/ss/free/dmesg/lsblk/lscpu:
# argv0 symlinks to the
# in-tree oxidation-net-tools multicall (docs/pure-tools.md).
# Required-binary lists below fail closed when it is missing;
# the Dec 29 VM test found a login shell with none of the
# three. Same rule/budget as pure-build-rootfs.sh.
install -s -m 0755 "$BIN/oxidation-net-tools" "$ROOTFS/bin/oxidation-net-tools"
net_tools_size=$(stat -c%s "$ROOTFS/bin/oxidation-net-tools")
echo "oxidation-net-tools: $net_tools_size bytes installed, stripped (budget ${OX_PURE_NET_TOOLS_BUDGET_BYTES:-1000000})"
if [ "$net_tools_size" -gt "${OX_PURE_NET_TOOLS_BUDGET_BYTES:-1000000}" ]; then
  echo "FAIL: oxidation-net-tools $net_tools_size bytes exceeds budget ${OX_PURE_NET_TOOLS_BUDGET_BYTES:-1000000}" >&2
  exit 1
fi
for tool in clear ping nslookup host ss free dmesg lsblk lscpu; do
  ln -s oxidation-net-tools "$ROOTFS/bin/$tool"
done
# A/B update/rollback (docs/pure-boot-update.md): oxctl update/
# rollback on Pure point at this tool, and pure-build-rootfs.sh
# ships it via its oxidation-* glob (/usr/bin, stripped, 0755);
# it was built (-p oxidation-pure) but never installed here, so
# the VM/qcow2/ISO image had no way to apply or roll back a
# signed bundle in-guest. Same path/mode as the rootfs builder:
# /bin is the guest bin dir (usr/bin, usr/sbin, sbin symlink in).
install -s -m 0755 "$BIN/oxidation-abupdate" "$ROOTFS/bin/oxidation-abupdate"
echo "update: oxidation-abupdate ($(stat -c%s "$ROOTFS/bin/oxidation-abupdate") bytes installed, stripped)"
# Installer: the hub TUI + scriptable CLI. It ships in the
# live rootfs and is stripped from the installed root at
# staging time (crates/oxidation-pure/src/install.rs), like
# the payload and mke2fs below.
install -s -m 0755 "$BIN/oxidation-pure-install" "$ROOTFS/bin/oxidation-pure-install"
install_size=$(stat -c%s "$ROOTFS/bin/oxidation-pure-install")
echo "installer: oxidation-pure-install ($install_size bytes installed, stripped)"
if [ "$install_size" -gt "${OX_PURE_INSTALL_BUDGET_BYTES:-4000000}" ]; then
  echo "FAIL: oxidation-pure-install $install_size bytes exceeds budget ${OX_PURE_INSTALL_BUDGET_BYTES:-4000000}" >&2
  exit 1
fi
# Live installer payload: kernel + Rust bootloader copies the
# hub writes to the target ESP, plus static mke2fs (C
# exception, live only). The slot initramfs is generated from
# the staged root at install time, so no second initramfs
# copy ships. Fail closed without the payload: a live image
# offering Install that cannot install is worse than no
# image. OX_PURE_ALLOW_NO_INSTALLER=1 is the explicit
# labelled fallback (wizard then offers live only).
if [ -n "${OX_PURE_BOOT_EFI:-}" ] && [ -n "${OX_PURE_MKE2FS_BIN:-}" ]; then
  [ -f "$OX_PURE_BOOT_EFI" ] || { echo "FAIL: OX_PURE_BOOT_EFI is not a file" >&2; exit 1; }
  [ "$(head -c 2 "$OX_PURE_BOOT_EFI")" = "MZ" ] || {
    echo "FAIL: OX_PURE_BOOT_EFI is not an EFI PE image (no MZ magic)" >&2; exit 1; }
  desc=$(file -b "$OX_PURE_MKE2FS_BIN")
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) : ;;
    *) echo "FAIL: mke2fs binary is not static: $desc" >&2; exit 1 ;;
  esac
  mkdir -p "$ROOTFS/usr/lib/oxidation/installer"
  install -m 0644 "$OUT/vmlinuz" "$ROOTFS/usr/lib/oxidation/installer/vmlinuz"
  install -m 0644 "$OX_PURE_BOOT_EFI" "$ROOTFS/usr/lib/oxidation/installer/oxidation-boot.efi"
  install -s -m 0755 "$OX_PURE_MKE2FS_BIN" "$ROOTFS/bin/mke2fs"
  mke2fs_size=$(stat -c%s "$ROOTFS/bin/mke2fs")
  echo "installer payload: vmlinuz ($(stat -c%s "$ROOTFS/usr/lib/oxidation/installer/vmlinuz") bytes) + oxidation-boot.efi ($(stat -c%s "$ROOTFS/usr/lib/oxidation/installer/oxidation-boot.efi") bytes) + mke2fs ($mke2fs_size bytes, static, live only)"
  if [ "$mke2fs_size" -gt "${OX_PURE_MKE2FS_BUDGET_BYTES:-1500000}" ]; then
    echo "FAIL: mke2fs $mke2fs_size bytes exceeds budget ${OX_PURE_MKE2FS_BUDGET_BYTES:-1500000}" >&2
    exit 1
  fi
elif [ "${OX_PURE_ALLOW_NO_INSTALLER:-0}" = "1" ]; then
  echo "installer payload: NONE (EXPLICIT OX_PURE_ALLOW_NO_INSTALLER fallback; Install choice unavailable, live only)"
else
  echo "FAIL: live installer payload missing (OX_PURE_BOOT_EFI and OX_PURE_MKE2FS_BIN)" >&2
  echo "Build them: (cd boot/oxidation-boot && cargo build --release --target x86_64-unknown-uefi)" >&2
  echo "            static mke2fs in the pinned Alpine builder (see the" >&2
  echo "            header of packaging/installer/build-mke2fs.sh; a glibc" >&2
  echo "            host's musl-tools cannot build it)" >&2
  echo "or set OX_PURE_ALLOW_NO_INSTALLER=1 for a live-only proof build." >&2
  exit 1
fi
# /var backup/restore (docs/pure-var-backup.md): without this the
# Pure rootfs ships no backup tool at all (oxctl has none).
install -m 0755 "$BIN/oxidation-backup" "$ROOTFS/bin/oxidation-backup"
# Package manager: built with oxpkg/https above and shipped in
# the rootfs tarball, but never installed here, so the booted
# VM/qcow2/ISO image had no oxpkg at all (measured in-guest
# 2026-12-25, bundle-0855; same gap class as oxidation-wpa).
# Stripped; measured ~2.64 MB installed, budget 3.5 MB.
install -s -m 0755 "$BIN/oxpkg" "$ROOTFS/bin/oxpkg"
oxpkg_size=$(stat -c%s "$ROOTFS/bin/oxpkg")
echo "oxpkg: oxpkg ($oxpkg_size bytes installed, stripped)"
if [ "$oxpkg_size" -gt "${OX_PURE_OXPKG_BUDGET_BYTES:-3500000}" ]; then
  echo "FAIL: oxpkg $oxpkg_size bytes exceeds budget ${OX_PURE_OXPKG_BUDGET_BYTES:-3500000}" >&2
  exit 1
fi
# Wi-Fi supplicant: PID 1 spawns /bin/oxidation-wpa boot for
# boot-time Wi-Fi (crates/oxidation-init/src/pure.rs). It was
# built and required-checked above but never installed, so the
# VM/qcow2/ISO initramfs shipped without it while the rootfs
# tarball had it (measured 2026-12-25, bundle-0755). Stripped
# like oxidation-contain-pull; measured 629 KiB installed.
install -s -m 0755 "$BIN/oxidation-wpa" "$ROOTFS/bin/oxidation-wpa"
wpa_size=$(stat -c%s "$ROOTFS/bin/oxidation-wpa")
echo "wifi: oxidation-wpa ($wpa_size bytes installed, stripped)"
if [ "$wpa_size" -gt "${OX_PURE_WPA_BUDGET_BYTES:-2000000}" ]; then
  echo "FAIL: oxidation-wpa $wpa_size bytes exceeds budget ${OX_PURE_WPA_BUDGET_BYTES:-2000000}" >&2
  exit 1
fi
# Containers (alpha): pull CLI + oxctl compose ship by default.
# Size budget like brush/coreutils: growth is a reviewed decision.
install -s -m 0755 "$BIN/oxidation-contain-pull" \
  "$ROOTFS/bin/oxidation-contain-pull"
contain_pull_size=$(stat -c%s "$ROOTFS/bin/oxidation-contain-pull")
echo "containers: oxidation-contain-pull ($contain_pull_size bytes installed, stripped) + oxctl compose"
if [ "$contain_pull_size" -gt "${OX_PURE_CONTAIN_PULL_BUDGET_BYTES:-3000000}" ]; then
  echo "FAIL: oxidation-contain-pull $contain_pull_size bytes exceeds budget ${OX_PURE_CONTAIN_PULL_BUDGET_BYTES:-3000000}" >&2
  exit 1
fi
# Setuid-root id-mapping helpers: rootless range mapping for
# oxctl compose / youki (crates/oxidation-contain/src/idmap.rs).
# 4755 + fakeroot root ownership in the cpio below is what makes
# them setuid root in the guest; without the bit compose falls
# back to single-ID mapping and says so.
for helper in newuidmap newgidmap; do
  install -s -m 4755 "$BIN/$helper" "$ROOTFS/bin/$helper"
  helper_size=$(stat -c%s "$ROOTFS/bin/$helper")
  echo "containers: $helper ($helper_size bytes installed, stripped, setuid)"
  if [ "$helper_size" -gt "${OX_PURE_IDMAP_BUDGET_BYTES:-1000000}" ]; then
    echo "FAIL: $helper $helper_size bytes exceeds budget ${OX_PURE_IDMAP_BUDGET_BYTES:-1000000}" >&2
    exit 1
  fi
done
# Fail closed if a required binary was built and checked above
# but never installed into the rootfs (the oxidation-wpa gap
# above). Every name in the required check must land in /bin.
for bin in oxidation-init oxidation-web oxidation-agent \
  oxidation-ssh-beta oxidation-pure-firstboot oxidation-guard \
  oxidation-netd oxctl oxpkg oxidation-contain-pull oxidation-wpa oxidation-backup \
  oxidation-abupdate oxidation-pure-install newuidmap newgidmap oxidation-net-tools; do
  [ -x "$ROOTFS/bin/$bin" ] || {
    echo "FAIL: $bin is required but not installed in the rootfs" >&2
    exit 1
  }
done
echo "rootfs: all required Oxidation binaries installed in /bin"
if [ -n "$YOUKI_BIN" ]; then
  desc=$(file -b "$YOUKI_BIN")
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) : ;;
    *) echo "FAIL: youki binary is not static musl: $desc" >&2; exit 1 ;;
  esac
  install -s -m 0755 "$YOUKI_BIN" "$ROOTFS/bin/youki"
  youki_size=$(stat -c%s "$ROOTFS/bin/youki")
  echo "containers: youki ($youki_size bytes installed, stripped)"
  if [ "$youki_size" -gt "${OX_PURE_YOUKI_BUDGET_BYTES:-12000000}" ]; then
    echo "FAIL: youki $youki_size bytes exceeds budget ${OX_PURE_YOUKI_BUDGET_BYTES:-12000000}" >&2
    exit 1
  fi
else
  echo "containers: youki NOT included (EXPLICIT OX_PURE_ALLOW_NO_YOUKI fallback; oxctl compose up cannot run containers - see docs/pure-containers.md)"
fi
if [ -n "${OX_PURE_CA_BUNDLE:-}" ]; then
  [ -f "$OX_PURE_CA_BUNDLE" ] || {
    echo "FAIL: OX_PURE_CA_BUNDLE is not a file" >&2; exit 1; }
  mkdir -p "$ROOTFS/etc/ssl/certs"
  install -m 0644 "$OX_PURE_CA_BUNDLE" \
    "$ROOTFS/etc/ssl/certs/ca-certificates.crt"
  echo "containers: CA bundle installed ($(stat -c%s "$ROOTFS/etc/ssl/certs/ca-certificates.crt") bytes)"
else
  echo "containers: no CA bundle (OX_PURE_CA_BUNDLE unset; registry HTTPS pull fails closed until a pinned bundle ships)"
fi
LOGIN_SHELL=/bin/sh
if [ -n "$BRUSH_BIN" ]; then
  desc=$(file -b "$BRUSH_BIN")
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) : ;;
    *) echo "FAIL: brush binary is not static musl: $desc" >&2; exit 1 ;;
  esac
  install -s -m 0755 "$BRUSH_BIN" "$ROOTFS/bin/brush"
  ln -sf brush "$ROOTFS/bin/sh"
  brush_size=$(stat -c%s "$ROOTFS/bin/brush")
  echo "shell: /bin/sh -> brush (static musl, $brush_size bytes installed, login shell)"
  if [ "$brush_size" -gt "${OX_PURE_BRUSH_BUDGET_BYTES:-10000000}" ]; then
    echo "FAIL: brush $brush_size bytes exceeds budget ${OX_PURE_BRUSH_BUDGET_BYTES:-10000000}" >&2
    exit 1
  fi
else
  LOGIN_SHELL=/bin/oxsh
  ln -sf oxsh "$ROOTFS/bin/sh"
  echo "shell: /bin/sh -> oxsh (EXPLICIT OX_PURE_ALLOW_OXSH_SH fallback; not POSIX sh, not a shipped image)"
fi
# poweroff/reboot for a brush login shell (no shutdown builtin):
# argv0 modes of oxidation-init asking PID 1 via the console
# channel. Hardlinks to /init, so they cost no extra space.
ln "$ROOTFS/init" "$ROOTFS/bin/poweroff"
ln "$ROOTFS/init" "$ROOTFS/bin/reboot"
# ps: no procps in brush+coreutils, so the /proc reader is an
# argv0 mode of oxidation-init (bench finding 2026-12-25).
# services: no systemctl in Pure; the service listing (state,
# PID, RSS) is the same binary's other argv0 mode.
ln "$ROOTFS/init" "$ROOTFS/bin/ps"
ln "$ROOTFS/init" "$ROOTFS/bin/services"
# ip: no iproute2 in Pure; oxhelp: operator cheat sheet the
# login banner points at. Same binary, hardlinks, no extra space.
ln "$ROOTFS/init" "$ROOTFS/bin/ip"
ln "$ROOTFS/init" "$ROOTFS/bin/oxhelp"
# Merged-usr layout: /bin is the real directory in this builder,
# so /usr/bin, /usr/sbin and /sbin are symlinks into it. Scripts
# and harnesses assuming /usr/bin broke on the /bin-only alpha
# rootfs (bench finding 2026-12-25); pure-build-rootfs.sh already
# ships the inverse symlink.
ln -s ../bin "$ROOTFS/usr/bin"
ln -s ../bin "$ROOTFS/usr/sbin"
ln -s bin "$ROOTFS/sbin"
# In-VM POSIX gate: operators/proofs can run
#   sh /etc/oxidation/brush-sh-conformance.sh /bin/sh
install -m 0644 scripts/brush-sh-conformance.sh \
  "$ROOTFS/etc/oxidation/brush-sh-conformance.sh"
if [ -n "$COREUTILS_BIN" ]; then
  desc=$(file -b "$COREUTILS_BIN")
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) : ;;
    *) echo "FAIL: coreutils binary is not static musl: $desc" >&2; exit 1 ;;
  esac
  install -s -m 0755 "$COREUTILS_BIN" "$ROOTFS/bin/coreutils"
  cu_size=$(stat -c%s "$ROOTFS/bin/coreutils")
  echo "coreutils: uutils multicall ($cu_size bytes installed)"
  if [ "$cu_size" -gt "${OX_PURE_COREUTILS_BUDGET_BYTES:-14000000}" ]; then
    echo "FAIL: coreutils $cu_size bytes exceeds budget ${OX_PURE_COREUTILS_BUDGET_BYTES:-14000000}" >&2
    exit 1
  fi
  # Multicall dispatch is by argv0: ask the installed copy, which
  # is named coreutils. Bracketed one-per-line list, 105 names;
  # the "[" test alias below makes 106 applet names.
  applets=$("$ROOTFS/bin/coreutils" --list 2>/dev/null | tr '[]\n' '   ' || true)
  if [ -z "$applets" ]; then
    echo "FAIL: coreutils --list gave nothing" >&2; exit 1
  fi
  count=0
  for a in $applets; do
    if [ -e "$ROOTFS/bin/$a" ] || [ -L "$ROOTFS/bin/$a" ]; then
      echo "coreutils applet $a skipped: name already in rootfs"
      continue
    fi
    ln -s coreutils "$ROOTFS/bin/$a"
    count=$((count + 1))
  done
  ln -s coreutils "$ROOTFS/bin/["
  count=$((count + 1))
  echo "coreutils applets linked: $count (including [ test alias)"
  for required in cp mv rm df cat ls mkdir test false; do
    case " $applets " in
      *" $required "*) ;;
      *) echo "FAIL: coreutils is missing required applet $required" >&2; exit 1 ;;
    esac
  done
else
  echo "coreutils: NONE (EXPLICIT OX_PURE_ALLOW_NO_COREUTILS fallback; not a shipped image)"
fi
if [ -n "$TOOLS_DIR" ]; then
  tools_total=0
  for tool in find xargs grep sed awk tar; do
    if [ ! -f "$TOOLS_DIR/$tool" ]; then
      echo "FAIL: tools dir $TOOLS_DIR is missing $tool" >&2
      echo "Build the pinned set: packaging/tools/build-tools.sh" >&2
      exit 1
    fi
    desc=$(file -b "$TOOLS_DIR/$tool")
    case "$desc" in
      *"static-pie linked"*|*"statically linked"*) : ;;
      *) echo "FAIL: $tool binary is not static musl: $desc" >&2; exit 1 ;;
    esac
    install -s -m 0755 "$TOOLS_DIR/$tool" "$ROOTFS/bin/$tool"
    tool_size=$(stat -c%s "$ROOTFS/bin/$tool")
    tools_total=$((tools_total + tool_size))
    case "$tool" in
      find) tool_budget=${OX_PURE_FIND_BUDGET_BYTES:-4500000} ;;
      xargs) tool_budget=${OX_PURE_XARGS_BUDGET_BYTES:-1000000} ;;
      grep) tool_budget=${OX_PURE_GREP_BUDGET_BYTES:-2750000} ;;
      sed) tool_budget=${OX_PURE_SED_BUDGET_BYTES:-3500000} ;;
      awk) tool_budget=${OX_PURE_AWK_BUDGET_BYTES:-3250000} ;;
      tar) tool_budget=${OX_PURE_TAR_BUDGET_BYTES:-2500000} ;;
    esac
    echo "tools: $tool ($tool_size bytes installed, budget $tool_budget)"
    if [ "$tool_size" -gt "$tool_budget" ]; then
      echo "FAIL: $tool $tool_size bytes exceeds budget $tool_budget" >&2
      exit 1
    fi
  done
  echo "tools: total $tools_total bytes installed (budget ${OX_PURE_TOOLS_TOTAL_BUDGET_BYTES:-16000000})"
  if [ "$tools_total" -gt "${OX_PURE_TOOLS_TOTAL_BUDGET_BYTES:-16000000}" ]; then
    echo "FAIL: tools total $tools_total bytes exceeds budget ${OX_PURE_TOOLS_TOTAL_BUDGET_BYTES:-16000000}" >&2
    exit 1
  fi
  # No egrep/fgrep symlinks: pinned grep ignores argv0 for them
  # (measured, docs/pure-tools.md); use grep -E / grep -F.
  install -m 0644 scripts/pure-tools-conformance.sh \
    "$ROOTFS/etc/oxidation/pure-tools-conformance.sh"
else
  echo "tools: NONE (EXPLICIT OX_PURE_ALLOW_NO_TOOLS fallback; find/grep/sed/awk/tar absent, not a shipped image)"
fi
if [ -n "${OX_PURE_INTEL_FIRMWARE_DIR:-}" ]; then
  [ -d "$OX_PURE_INTEL_FIRMWARE_DIR" ] || {
    echo "FAIL: OX_PURE_INTEL_FIRMWARE_DIR is not a directory" >&2; exit 1; }
  mkdir -p "$ROOTFS/lib/firmware"
  cp -R "$OX_PURE_INTEL_FIRMWARE_DIR"/. "$ROOTFS/lib/firmware/"
  (cd "$ROOTFS/lib/firmware" && find . -type f | sort) \
    > "$OUT/intel-firmware-manifest.txt"
  echo "intel firmware: optional bundle installed ($(wc -l < "$OUT/intel-firmware-manifest.txt") files, manifest in $OUT)"
else
  echo "intel firmware: not included (optional bundle, off by default)"
fi

# Static musl only: no loader/lib copying. The check above already
# failed the build on any dynamically linked binary.

# Login shell is brush (/bin/sh) in shipped images; oxsh only in
# the explicit fallback. Service accounts never get a real shell.
if [ -n "$COREUTILS_BIN" ]; then SERVICE_SHELL=/bin/false; else SERVICE_SHELL=/bin/oxsh; fi
cat > "$ROOTFS/etc/passwd" <<EOF
root:x:0:0:root:/root:$LOGIN_SHELL
oxidation:x:1000:1000:Oxidation admin:/var/home/oxidation:$LOGIN_SHELL
oxidation-ssh:x:999:999:Oxidation SSH pre-auth worker:/nonexistent:$SERVICE_SHELL
nobody:x:65534:65534:nobody:/nonexistent:$SERVICE_SHELL
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
oxidation:x:1000:
oxidation-ssh:x:999:
nogroup:x:65534:
EOF
printf '/bin/sh\n/bin/brush\n/bin/oxsh\n' > "$ROOTFS/etc/shells"
# Rootless containers: oxctl compose reads subuid/subgid ranges
# for the user-namespace mapping; without them youki create
# fails on mount uid mapping (measured in-guest 2026-12-24).
# One admin range for now; per-user ranges are user-management
# work. The setuid newuidmap/newgidmap helpers above authorize
# exactly this range; PID 1 delegates the admin cgroup subtree
# at boot (docs/pure-containers.md).
printf 'oxidation:100000:65536\n' > "$ROOTFS/etc/subuid"
printf 'oxidation:100000:65536\n' > "$ROOTFS/etc/subgid"
printf 'oxidation\n' > "$ROOTFS/etc/hostname"
# Persistent root is read-only: resolv.conf lives on tmpfs.
ln -s /run/oxidation/resolv.conf "$ROOTFS/etc/resolv.conf"
# Traditional shadow stays locked; console auth uses the Argon2id
# shadow on var (see console seed below), never this file.
cat > "$ROOTFS/etc/shadow" <<'EOF'
root:!:20000:0:99999:7:::
oxidation:!:20000:0:99999:7:::
EOF
chmod 600 "$ROOTFS/etc/shadow"
mkdir -p "$ROOTFS/lib/firmware"

# Canonical config (packaging/pure/): shared with the dist
# rootfs tarball builder so the two rootfses cannot drift.
install -m 0644 packaging/pure/pure.conf \
  "$ROOTFS/etc/oxidation/pure.conf"
# shell= is the console login shell PID 1's getty execs after
# authentication (brush /bin/sh shipped, oxsh explicit fallback).
sed -i "s|^shell=.*|shell=$LOGIN_SHELL|" "$ROOTFS/etc/oxidation/pure.conf"

# Guard default policy: canonical packaging/pure/guard.conf.
install -m 0644 packaging/pure/guard.conf \
  "$ROOTFS/etc/oxidation/guard.conf"
# Login shell defaults + banner: canonical packaging/pure/profile
# and motd, same files the tarball builder installs.
install -m 0644 packaging/pure/profile "$ROOTFS/etc/profile"
install -m 0644 packaging/pure/motd "$ROOTFS/etc/motd"
# SELinux: compile the Pure policy on the build host (checkpolicy
# never ships) and install it for PID 1 to load. Fail closed when
# checkpolicy is missing; OX_PURE_ALLOW_NO_SELINUX_POLICY=1 is the
# loud explicit fallback and such an image boots
# permissive-fallback and says so in its ready marker.
mkdir -p "$ROOTFS/etc/oxidation/selinux"
if scripts/pure-selinux-build.sh "$ROOTFS/etc/oxidation/selinux/policy.bin"; then
  install -m 0644 selinux/pure/file_contexts \
    "$ROOTFS/etc/oxidation/selinux/file_contexts"
elif [ "${OX_PURE_ALLOW_NO_SELINUX_POLICY:-0}" = "1" ]; then
  echo "selinux: NO POLICY INSTALLED (EXPLICIT OX_PURE_ALLOW_NO_SELINUX_POLICY fallback; image boots permissive-fallback)"
  rm -f "$ROOTFS/etc/oxidation/selinux/policy.bin"
else
  echo "FAIL: Pure SELinux policy did not compile (see above)." >&2
  echo "Install checkpolicy, or set OX_PURE_ALLOW_NO_SELINUX_POLICY=1" >&2
  echo "for a proof build that boots permissive-fallback." >&2
  exit 1
fi

# Version source of truth: [workspace.package] version in the
# root Cargo.toml. slot-release and os-release derive from it so
# a version bump cannot leave a stale string behind (the
# 2.3.0-alpha bundle shipped os-release VERSION_ID=2.2-alpha).
PURE_VERSION=$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml | head -n 1)
[ -n "$PURE_VERSION" ] || { echo "FAIL: no workspace version in Cargo.toml" >&2; exit 1; }
PURE_MINOR=$(printf '%s' "$PURE_VERSION" | cut -d. -f1,2)
case "$PURE_VERSION" in
  *-*) PURE_CHANNEL=${PURE_VERSION#*-} ;;
  *) PURE_CHANNEL=stable ;;
esac
printf 'oxidation-pure %s\n' "$PURE_VERSION" > "$ROOTFS/etc/oxidation/slot-release"
cat > "$ROOTFS/etc/os-release" <<EOF
NAME="Oxidation Pure"
ID=oxidation-pure
VERSION_ID=$PURE_VERSION
PRETTY_NAME="Oxidation Pure $PURE_MINOR Bronze ($PURE_CHANNEL)"
EOF

# SSH: key-only, non-root admin (the russh daemon refuses root),
# Pure profile on port 22. There is NO host key in this image:
# firstboot generates it on var at first boot. The admin public key
# below is only a first-boot seed; installed systems get the key
# from the var partition (oxidation-pure-install) and the seed is
# ignored once var has keys.
if [ "${OX_PURE_KEYLESS:-0}" = "1" ]; then
  if [ -n "${OX_PURE_AUTHORIZED_KEYS:-}" ]; then
    echo "FAIL: OX_PURE_KEYLESS=1 with OX_PURE_AUTHORIZED_KEYS set" >&2
    exit 1
  fi
  echo "admin seed key: none (keyless release mode; first-boot seed only)"
elif [ -n "${OX_PURE_AUTHORIZED_KEYS:-}" ]; then
  install -m 0644 "$OX_PURE_AUTHORIZED_KEYS" \
    "$ROOTFS/etc/oxidation/admin-authorized-keys"
  echo "admin seed key: operator key from $OX_PURE_AUTHORIZED_KEYS"
else
  if [ ! -f "$OUT/proof-key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C oxidation-pure-proof -f "$OUT/proof-key"
  fi
  install -m 0644 "$OUT/proof-key.pub" \
    "$ROOTFS/etc/oxidation/admin-authorized-keys"
  echo "admin seed key: EPHEMERAL proof key ($OUT/proof-key) - not for release"
fi
# Optional firmware bundle (see header). Absent by default.
if [ -n "${OX_PURE_FIRMWARE_DIR:-}" ]; then
  mkdir -p "$ROOTFS/lib/firmware"
  cp -a "$OX_PURE_FIRMWARE_DIR/." "$ROOTFS/lib/firmware/"
  echo "firmware bundle: $OX_PURE_FIRMWARE_DIR -> /lib/firmware (optional bundle)"
fi

# Console password seed (proof bundle only, same status as the
# proof SSH key). Keyless release mode ships no seed: console is
# locked until the installer/cloud-init sets a password on var.
if [ "${OX_PURE_KEYLESS:-0}" = "1" ]; then
  echo "console seed: none (keyless release mode; console locked until install)"
else
  if [ -n "${OX_PURE_CONSOLE_PASSWORD:-}" ]; then
    printf '%s' "$OX_PURE_CONSOLE_PASSWORD" > "$OUT/proof-console-password"
  elif [ ! -f "$OUT/proof-console-password" ]; then
    head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$OUT/proof-console-password"
  fi
  chmod 600 "$OUT/proof-console-password"
  CONSOLE_HASH=$(printf '%s' "$(cat "$OUT/proof-console-password")" | "$BIN/oxidation-init" --hash-console-password)
  printf 'oxidation:%s\nroot:!\n' "$CONSOLE_HASH" > "$ROOTFS/etc/oxidation/console-shadow.seed"
  chmod 600 "$ROOTFS/etc/oxidation/console-shadow.seed"
  echo "console seed: EPHEMERAL proof password ($OUT/proof-console-password) - not for release"

fi

# Secret-scan gate: no private key material may enter the image.
if grep -rqs "PRIVATE KEY" "$ROOTFS/etc" "$ROOTFS/home" 2>/dev/null; then
  echo "FAIL: private key material in rootfs" >&2
  exit 1
fi
if find "$ROOTFS" -name host_key -o -name 'ssh_host_*_key' | grep -q .; then
  echo "FAIL: baked host key in rootfs" >&2
  exit 1
fi
if [ "${OX_PURE_KEYLESS:-0}" = "1" ]; then
  for seed in etc/oxidation/admin-authorized-keys etc/oxidation/console-shadow.seed; do
    if [ -e "$ROOTFS/$seed" ]; then
      echo "FAIL: keyless build contains seed $seed" >&2
      exit 1
    fi
  done
  echo "keyless gate: no seed key, no console seed, no host key"
fi

echo "== packing initramfs (ownership: root; admin identity is on var) =="
# fakeroot lets a non-root build stamp root ownership. Admin-owned
# files (host key, authorized_keys, daemon config) are created by
# firstboot on var, so nothing here needs uid 1000.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
case "$SOURCE_DATE_EPOCH" in
  *[!0-9]*|'') echo "FAIL: SOURCE_DATE_EPOCH must be a unix timestamp" >&2; exit 1 ;;
esac
fakeroot sh -eu <<EOF
chown -R 0:0 "$ROOTFS"
# In a rootless container fakeroot passes the chown through to the
# kernel, which clears setuid bits for a non-root owner; restore
# the id-mapping helpers so compose keeps range mapping (measured
# 2026-12-31: without this, installed guests get 0755 helpers and
# oxctl compose up fails EPERM in youki).
chmod 4755 "$ROOTFS/bin/newuidmap" "$ROOTFS/bin/newgidmap"
cd "$ROOTFS"
# Sorted file list + fixed mtimes + cpio --reproducible +
# zstd single-threaded with no stored filename/timestamp: the
# initramfs bytes depend on rootfs content, not on filesystem
# walk order or build time. (qcow2/ISO FAT metadata is not yet
# bit-stable; docs/pure-kernel-donor.md says exactly what is
# pinned.)
# Compression choice measured 2026-12-25 on the alpha rootfs
# (65,827,328 B cpio, bitsoc-svr): gzip -9 26,575,761 B /
# 569 ms host decompress; zstd -19 17,179,560 B / 137 ms;
# zstd -3 24,237,541 B / 119 ms. zstd -19 is 35% smaller and
# ~4x faster to decompress; its build-time cost (~15 s) is the
# same order as gzip -9 (~12 s). The donor kernel must have
# CONFIG_RD_ZSTD; the boot proof is the gate, not this comment.
find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
find . -print0 | LC_ALL=C sort -z \
  | cpio --null --create --format=newc --reproducible --quiet \
  > "$OUT/initramfs.cpio"
EOF
command -v zstd >/dev/null || {
  echo "FAIL: zstd not found (Fedora: dnf install zstd; Ubuntu: apt-get install zstd)" >&2
  exit 1
}
zstd -19 -q -f --no-progress -T1 -o "$OUT/initramfs.cpio.zst" "$OUT/initramfs.cpio"
rm -f "$OUT/initramfs.cpio"

# Fedora names it grub2-mkstandalone, Ubuntu grub-mkstandalone
# (grub-efi-amd64-bin). Either builds the same interim bootloader.
GRUB_MKSTANDALONE=
for grub_tool in grub2-mkstandalone grub-mkstandalone; do
  if command -v "$grub_tool" >/dev/null; then
    GRUB_MKSTANDALONE=$grub_tool
    break
  fi
done
if [ "${OX_PURE_SKIP_QCOW2:-0}" != "1" ] && [ -n "$GRUB_MKSTANDALONE" ]; then
  for tool in mkfs.vfat mmd mcopy qemu-img; do
    command -v "$tool" >/dev/null || {
      echo "FAIL: $tool not found (Ubuntu: apt-get install dosfstools mtools qemu-utils)" >&2
      exit 1
    }
  done
  echo "== building ESP qcow2 (GRUB EFI interim bootloader) =="
  ESP="$OUT/esp"
  rm -rf "$ESP"
  mkdir -p "$ESP/EFI/BOOT" "$ESP/boot"
  cp "$OUT/vmlinuz" "$ESP/boot/vmlinuz"
  # Boot-visible initrd name is initrd.zst, not initramfs.cpio.zst:
  # ISO9660 mangles multi-dot names (INITRAMFS_CPIO.ZST), so GRUB
  # reading the ISO filesystem (Ventoy normal/loopback mode, where
  # the FAT efi.img is not the root device) cannot find
  # /boot/initramfs.cpio.zst. Single-dot names survive ISO9660.
  cp "$OUT/initramfs.cpio.zst" "$ESP/boot/initrd.zst"
  # No ox.ip= on the cmdline: DHCP is the image default, and an
  # explicit cmdline choice would override a seed's static IP.
  cat > "$OUT/grub.cfg" <<'EOF'
# Visible 5 s menu: timeout=0 booted instantly and made every
# documented ox.* kernel-cmdline rescue escape unreachable on
# bare metal (no window to edit the entry). The rescue entry
# is the documented SELinux permissive fallback, selectable
# without typing. Default entry and cmdline are unchanged.
set timeout=5
set default=0
insmod fat
insmod iso9660
insmod part_gpt
insmod part_msdos
search --no-floppy --file --set=root /boot/initrd.zst
# Default entries boot at loglevel=5: kernel warnings/errors and
# panics still reach the console, but notice/info records (the
# donor kernel banner and its compiled-in signing-certificate
# inventory) stay in the ring buffer for root dmesg instead of
# branding the boot screen. The rescue entry keeps loglevel=7
# for diagnosis. Nothing is removed from the kernel log itself.
menuentry "Oxidation Pure (live / trial)" {
  linux /boot/vmlinuz console=ttyS0,115200 console=tty0 loglevel=5 panic=0
  initrd /boot/initrd.zst
}
menuentry "Oxidation Pure (install to disk)" {
  linux /boot/vmlinuz console=ttyS0,115200 console=tty0 loglevel=5 panic=0 ox.install=1
  initrd /boot/initrd.zst
}
menuentry "Oxidation Pure live alpha (rescue: SELinux permissive, verbose kernel log)" {
  linux /boot/vmlinuz console=ttyS0,115200 console=tty0 loglevel=7 panic=0 ox.selinux=permissive
  initrd /boot/initrd.zst
}
EOF
  "$GRUB_MKSTANDALONE" -O x86_64-efi \
    -o "$ESP/EFI/BOOT/BOOTX64.EFI" \
    "boot/grub/grub.cfg=$OUT/grub.cfg" >/dev/null
  # 128 MiB FAT ESP image, then convert to qcow2.
  dd if=/dev/zero of="$OUT/esp.img" bs=1M count=128 status=none
  mkfs.vfat -n OXPURE "$OUT/esp.img" >/dev/null
  mmd -i "$OUT/esp.img" ::/EFI ::/EFI/BOOT ::/boot
  mcopy -i "$OUT/esp.img" "$ESP/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/
  mcopy -i "$OUT/esp.img" "$ESP/boot/vmlinuz" ::/boot/
  mcopy -i "$OUT/esp.img" "$ESP/boot/initrd.zst" ::/boot/
  qemu-img convert -f raw -O qcow2 "$OUT/esp.img" \
    "$OUT/oxidation-pure.qcow2"
  rm -f "$OUT/esp.img"
elif [ "${OX_PURE_REQUIRE_QCOW2:-0}" = "1" ]; then
  echo "FAIL: OX_PURE_REQUIRE_QCOW2=1 but qcow2 cannot be built" >&2
  echo "(OX_PURE_SKIP_QCOW2=${OX_PURE_SKIP_QCOW2:-0}, grub mkstandalone: ${GRUB_MKSTANDALONE:-missing}; Ubuntu: apt-get install grub-efi-amd64-bin grub-common)" >&2
  exit 1
else
  echo "skipping qcow2 (OX_PURE_SKIP_QCOW2 or no grub mkstandalone)"
fi

echo "== bundle =="
ls -lh "$OUT/vmlinuz" "$OUT/initramfs.cpio.zst" \
  "$OUT/oxidation-pure.qcow2" 2>/dev/null || true
echo "rootfs uncompressed: $(du -sh "$ROOTFS" | cut -f1)"
file "$ROOTFS/init"
