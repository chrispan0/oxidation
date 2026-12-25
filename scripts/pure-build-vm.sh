#!/bin/sh
# Build the Oxidation Pure milestone-1 VM bundle:
#   output/pure/vmlinuz            EL10 kernel extracted from the donor
#                                  appliance image (kernel donor only;
#                                  no Alma userspace enters Pure)
#   output/pure/initramfs.cpio.gz  Rust userspace rootfs, /init =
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
# Environment:
#   OX_PURE_KERNEL_IMAGE  donor image holding the EL10 kernel/modules
#                         (default localhost/oxidation:main-62c303a)
#   OX_PURE_OUT           output directory (default output/pure)
#   OX_PURE_AUTHORIZED_KEYS
#                         file with operator ssh-ed25519 public
#                         key(s); when unset a throwaway proof key
#                         is generated under OX_PURE_OUT.
#   OX_PURE_SKIP_QCOW2=1  skip the ESP qcow2 (direct-kernel bundle only)
#   OX_PURE_FIRMWARE_DIR  optional firmware bundle (e.g. Intel WiFi
#                         blobs) copied to /lib/firmware. Never set
#                         by default: firmware is an optional bundle,
#                         not part of the base image.
set -eu

cd "$(dirname "$0")/.."
OUT=${OX_PURE_OUT:-output/pure}
KERNEL_IMAGE=${OX_PURE_KERNEL_IMAGE:-localhost/oxidation:main-62c303a}
ROOTFS="$OUT/rootfs"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
ROOTFS="$OUT/rootfs"

echo "== building Rust userspace (release, crt-static attempt) =="
# Cap parallelism: the laptop is a shared dashboard host.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
# --target keeps crt-static off host proc-macros, which cannot be
# static. Static glibc is interim (musl/relibc is the named gap).
if [ "${OX_PURE_STATIC:-0}" = "1" ] && RUSTFLAGS="-C target-feature=+crt-static" nice -n 15 cargo build --release \
    --target x86_64-unknown-linux-gnu \
    -p oxidation-init -p oxidation-web -p oxidation-agent \
    -p oxidation-ssh -p oxidation-pure -p oxidation-guard -p oxctl; then
  BIN=target/x86_64-unknown-linux-gnu/release
else
  echo "dynamic glibc build + copied libs (OX_PURE_STATIC=1 tries crt-static)"
  nice -n 15 cargo build --release \
    -p oxidation-init -p oxidation-web -p oxidation-agent \
    -p oxidation-ssh -p oxidation-pure -p oxidation-guard -p oxctl
  BIN=target/release
fi

echo "== extracting EL10 kernel + modules from donor image $KERNEL_IMAGE =="
CID=$(podman create "$KERNEL_IMAGE")
trap 'podman rm -f "$CID" >/dev/null 2>&1 || true' EXIT INT TERM
KVER=$(podman run --rm --entrypoint /bin/sh "$KERNEL_IMAGE" -c 'ls /usr/lib/modules')
echo "kernel version: $KVER"
podman cp "$CID:/usr/lib/modules/$KVER/vmlinuz" "$OUT/vmlinuz"

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/bin" "$ROOTFS/etc/oxidation" \
  "$ROOTFS/home" "$ROOTFS/lib/modules" "$ROOTFS/sysroot" \
  "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/run" \
  "$ROOTFS/tmp" "$ROOTFS/var/log" "$ROOTFS/root"
chmod 1777 "$ROOTFS/tmp"

# Module closure for: virtio disk + ext4 var/root, nftables guard
# (ct/limit/log/reject), virtio/e1000e networking. Load order is in
# pure.conf below; keep the two lists in sync.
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
  kernel/net/core/failover.ko.xz \
  kernel/drivers/net/net_failover.ko.xz \
  kernel/drivers/net/virtio_net.ko.xz \
  kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz; do
  base=$(basename "$module" .xz)
  podman cp "$CID:/usr/lib/modules/$KVER/$module" "$OUT/$base.xz"
  xz -dc "$OUT/$base.xz" > "$ROOTFS/lib/modules/$base"
  rm -f "$OUT/$base.xz"
done
# nft is the guard's staged C backend (docs/pure-guard.md): the
# ruleset is rendered/validated in Rust, nft hands it to the kernel
# for milliseconds at boot. Donor binary, host-copied libs below.
# Device-manager data: modalias -> module and module dependencies,
# so PID 1 coldplug/hotplug (crates/oxidation-init/src/devmgr.rs)
# can load drivers beyond the static list above.
podman cp "$CID:/usr/lib/modules/$KVER/modules.alias" \
  "$ROOTFS/lib/modules/modules.alias"
podman cp "$CID:/usr/lib/modules/$KVER/modules.dep" \
  "$ROOTFS/lib/modules/modules.dep"
podman cp "$CID:/usr/lib/modules/$KVER/modules.builtin" \
  "$ROOTFS/lib/modules/modules.builtin"
podman cp "$CID:/usr/sbin/nft" "$ROOTFS/bin/nft"
chmod 0755 "$ROOTFS/bin/nft"
podman rm -f "$CID" >/dev/null
trap - EXIT INT TERM

echo "== assembling rootfs =="
install -m 0755 $BIN/oxidation-init "$ROOTFS/init"
# Hardlinks keep the initramfs small: /init, oxsh, and the
# supervisor binary are one Rust binary with argv0 dispatch.
ln "$ROOTFS/init" "$ROOTFS/bin/oxsh"
ln "$ROOTFS/init" "$ROOTFS/bin/oxidation-init"
install -m 0755 $BIN/oxidation-web "$ROOTFS/bin/oxidation-web"
install -m 0755 $BIN/oxidation-agent "$ROOTFS/bin/oxidation-agent"
install -m 0755 $BIN/oxidation-ssh-beta "$ROOTFS/bin/oxidation-ssh-beta"
install -m 0755 $BIN/oxidation-pure-firstboot "$ROOTFS/bin/oxidation-pure-firstboot"
install -m 0755 $BIN/oxidation-guard "$ROOTFS/bin/oxidation-guard"
install -m 0755 $BIN/oxctl "$ROOTFS/bin/oxctl"
ln -sf oxsh "$ROOTFS/bin/sh"

# If any binary is dynamically linked, copy its loader + libraries.
# (glibc is the interim libc; see docs/pure.md inventory. A static
# musl/relibc userland is a named gap, not a silent claim.)
for bin in "$ROOTFS/init" "$ROOTFS/bin/oxidation-web" \
  "$ROOTFS/bin/oxidation-agent" "$ROOTFS/bin/oxidation-ssh-beta" \
  "$ROOTFS/bin/oxidation-pure-firstboot" "$ROOTFS/bin/oxidation-guard" \
  "$ROOTFS/bin/nft" "$ROOTFS/bin/oxctl"; do
  if ldd "$bin" >/dev/null 2>&1; then
    ldd "$bin" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i}' | while read -r lib; do
      mkdir -p "$ROOTFS$(dirname "$lib")"
      cp -L "$lib" "$ROOTFS$lib"
    done
  fi
done

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/oxsh
oxidation:x:1000:1000:Oxidation admin:/var/home/oxidation:/bin/oxsh
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
oxidation:x:1000:
EOF
printf '/bin/oxsh\n' > "$ROOTFS/etc/shells"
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

cat > "$ROOTFS/etc/oxidation/pure.conf" <<'EOF'
# Oxidation Pure. See docs/pure.md and docs/pure-installer.md.
hostname=oxidation
ip_mode=dhcp
static_addr=10.0.2.15/24
gateway=10.0.2.2
dns=10.0.2.3
dhcp_timeout_ms=2500
shell=/bin/oxsh
console=/dev/console
getty=true
var_device=auto
guard=on
firstboot=on
admin_user=oxidation
admin_uid=1000
admin_gid=1000
devmgr=on
module_dir=/lib/modules
firmware_dir=/lib/firmware
switch_root=on
selinux=permissive
module=/lib/modules/virtio_blk.ko
module=/lib/modules/mbcache.ko
module=/lib/modules/jbd2.ko
module=/lib/modules/ext4.ko
module=/lib/modules/nfnetlink.ko
module=/lib/modules/nf_defrag_ipv4.ko
module=/lib/modules/nf_defrag_ipv6.ko
module=/lib/modules/nf_conntrack.ko
module=/lib/modules/nf_tables.ko
module=/lib/modules/nft_ct.ko
module=/lib/modules/nft_limit.ko
module=/lib/modules/nf_conncount.ko
module=/lib/modules/nft_connlimit.ko
module=/lib/modules/nfnetlink_log.ko
module=/lib/modules/nf_log_syslog.ko
module=/lib/modules/nft_log.ko
module=/lib/modules/nf_reject_ipv4.ko
module=/lib/modules/nf_reject_ipv6.ko
module=/lib/modules/nft_reject.ko
module=/lib/modules/nft_reject_inet.ko
module=/lib/modules/failover.ko
module=/lib/modules/net_failover.ko
module=/lib/modules/virtio_net.ko
module=/lib/modules/e1000e.ko
service=agent:/bin/oxidation-agent
service=web:/bin/oxidation-web --bind 127.0.0.1:9091
service=ssh@1000:1000:/bin/oxidation-ssh-beta serve --listen 0.0.0.0:22 --config /var/lib/oxidation/ssh/config
EOF

# Guard default policy: default-deny, DHCP replies + SSH allowed.
cat > "$ROOTFS/etc/oxidation/guard.conf" <<'EOF'
allow_tcp=22
dhcp_client=on
icmp=on
forward=drop
ssh_rate=10
log_drops=on
EOF
printf 'oxidation-pure 2.0.0-beta\n' > "$ROOTFS/etc/oxidation/slot-release"
cat > "$ROOTFS/etc/os-release" <<'EOF'
NAME="Oxidation Pure"
ID=oxidation-pure
VERSION_ID=2.0-beta
PRETTY_NAME="Oxidation Pure 2.0 Bronze (beta)"
EOF

# SSH: key-only, non-root admin (the russh daemon refuses root),
# Pure profile on port 22. There is NO host key in this image:
# firstboot generates it on var at first boot. The admin public key
# below is only a first-boot seed; installed systems get the key
# from the var partition (oxidation-pure-install) and the seed is
# ignored once var has keys.
if [ -n "${OX_PURE_AUTHORIZED_KEYS:-}" ]; then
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
# proof SSH key): a random password in $OUT/proof-console-password
# (0600, never committed), only its Argon2id hash enters the image
# as a firstboot seed. Installed disks get the operator password
# via oxidation-pure-install --console-password-file, and the
# installer strips this seed from the installed root.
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

# Secret-scan gate: no private key material may enter the image.
if grep -rqs "PRIVATE KEY" "$ROOTFS/etc" "$ROOTFS/home" 2>/dev/null; then
  echo "FAIL: private key material in rootfs" >&2
  exit 1
fi
if find "$ROOTFS" -name host_key -o -name 'ssh_host_*_key' | grep -q .; then
  echo "FAIL: baked host key in rootfs" >&2
  exit 1
fi

echo "== packing initramfs (ownership: root; admin identity is on var) =="
# fakeroot lets a non-root build stamp root ownership. Admin-owned
# files (host key, authorized_keys, daemon config) are created by
# firstboot on var, so nothing here needs uid 1000.
fakeroot sh -eu <<EOF
chown -R 0:0 "$ROOTFS"
cd "$ROOTFS"
find . -print0 | cpio --null --create --format=newc --quiet \
  > "$OUT/initramfs.cpio"
EOF
gzip -9 -f "$OUT/initramfs.cpio"

if [ "${OX_PURE_SKIP_QCOW2:-0}" != "1" ] && command -v grub2-mkstandalone >/dev/null; then
  echo "== building ESP qcow2 (GRUB EFI interim bootloader) =="
  ESP="$OUT/esp"
  rm -rf "$ESP"
  mkdir -p "$ESP/EFI/BOOT" "$ESP/boot"
  cp "$OUT/vmlinuz" "$ESP/boot/vmlinuz"
  cp "$OUT/initramfs.cpio.gz" "$ESP/boot/initramfs.cpio.gz"
  cat > "$OUT/grub.cfg" <<'EOF'
set timeout=0
set default=0
insmod fat
insmod part_gpt
search --no-floppy --file --set=root /boot/vmlinuz
menuentry "Oxidation Pure" {
  linux /boot/vmlinuz console=tty0 console=ttyS0,115200 ox.ip=dhcp
  initrd /boot/initramfs.cpio.gz
}
EOF
  grub2-mkstandalone -O x86_64-efi \
    -o "$ESP/EFI/BOOT/BOOTX64.EFI" \
    "boot/grub/grub.cfg=$OUT/grub.cfg" >/dev/null
  # 128 MiB FAT ESP image, then convert to qcow2.
  dd if=/dev/zero of="$OUT/esp.img" bs=1M count=128 status=none
  mkfs.vfat -n OXPURE "$OUT/esp.img" >/dev/null
  mmd -i "$OUT/esp.img" ::/EFI ::/EFI/BOOT ::/boot
  mcopy -i "$OUT/esp.img" "$ESP/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/
  mcopy -i "$OUT/esp.img" "$ESP/boot/vmlinuz" ::/boot/
  mcopy -i "$OUT/esp.img" "$ESP/boot/initramfs.cpio.gz" ::/boot/
  qemu-img convert -f raw -O qcow2 "$OUT/esp.img" \
    "$OUT/oxidation-pure.qcow2"
  rm -f "$OUT/esp.img"
else
  echo "skipping qcow2 (OX_PURE_SKIP_QCOW2 or no grub2-mkstandalone)"
fi

echo "== bundle =="
ls -lh "$OUT/vmlinuz" "$OUT/initramfs.cpio.gz" \
  "$OUT/oxidation-pure.qcow2" 2>/dev/null || true
echo "rootfs uncompressed: $(du -sh "$ROOTFS" | cut -f1)"
file "$ROOTFS/init"
