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
#                                  image. Real images must inject the
#                                  operator key via
#                                  OX_PURE_AUTHORIZED_KEYS instead.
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
    -p oxidation-ssh -p oxctl; then
  BIN=target/x86_64-unknown-linux-gnu/release
else
  echo "dynamic glibc build + copied libs (OX_PURE_STATIC=1 tries crt-static)"
  nice -n 15 cargo build --release \
    -p oxidation-init -p oxidation-web -p oxidation-agent \
    -p oxidation-ssh -p oxctl
  BIN=target/release
fi

echo "== extracting EL10 kernel + modules from donor image $KERNEL_IMAGE =="
CID=$(podman create "$KERNEL_IMAGE")
trap 'podman rm -f "$CID" >/dev/null 2>&1 || true' EXIT INT TERM
KVER=$(podman run --rm --entrypoint /bin/sh "$KERNEL_IMAGE" -c 'ls /usr/lib/modules')
echo "kernel version: $KVER"
podman cp "$CID:/usr/lib/modules/$KVER/vmlinuz" "$OUT/vmlinuz"

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/bin" "$ROOTFS/etc/oxidation/ssh-beta" \
  "$ROOTFS/home/oxidation/.ssh" "$ROOTFS/lib/modules" \
  "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/run" \
  "$ROOTFS/tmp" "$ROOTFS/var/log" "$ROOTFS/root"

for module in \
  kernel/net/core/failover.ko.xz \
  kernel/drivers/net/net_failover.ko.xz \
  kernel/drivers/net/virtio_net.ko.xz \
  kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz; do
  base=$(basename "$module" .xz)
  podman cp "$CID:/usr/lib/modules/$KVER/$module" "$OUT/$base.xz"
  xz -dc "$OUT/$base.xz" > "$ROOTFS/lib/modules/$base"
  rm -f "$OUT/$base.xz"
done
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
install -m 0755 $BIN/oxctl "$ROOTFS/bin/oxctl"
ln -sf oxsh "$ROOTFS/bin/sh"

# If any binary is dynamically linked, copy its loader + libraries.
# (glibc is the interim libc; see docs/pure.md inventory. A static
# musl/relibc userland is a named gap, not a silent claim.)
for bin in "$ROOTFS/init" "$ROOTFS/bin/oxidation-web" \
  "$ROOTFS/bin/oxidation-agent" "$ROOTFS/bin/oxidation-ssh-beta" \
  "$ROOTFS/bin/oxctl"; do
  if ldd "$bin" >/dev/null 2>&1; then
    ldd "$bin" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i}' | while read -r lib; do
      mkdir -p "$ROOTFS$(dirname "$lib")"
      cp -L "$lib" "$ROOTFS$lib"
    done
  fi
done

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/oxsh
oxidation:x:1000:1000:Oxidation admin:/home/oxidation:/bin/oxsh
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
oxidation:x:1000:
EOF
printf '/bin/oxsh\n' > "$ROOTFS/etc/shells"
printf 'oxidation\n' > "$ROOTFS/etc/hostname"
printf 'nameserver 10.0.2.3\n' > "$ROOTFS/etc/resolv.conf"

cat > "$ROOTFS/etc/oxidation/pure.conf" <<'EOF'
# Oxidation Pure milestone 1. See docs/pure.md.
hostname=oxidation
ip_mode=dhcp
static_addr=10.0.2.15/24
gateway=10.0.2.2
dns=10.0.2.3
dhcp_timeout_ms=2500
shell=/bin/oxsh
console=/dev/console
getty=true
module=/lib/modules/failover.ko
module=/lib/modules/net_failover.ko
module=/lib/modules/virtio_net.ko
module=/lib/modules/e1000e.ko
service=agent:/bin/oxidation-agent
service=web:/bin/oxidation-web --bind 0.0.0.0:9091 --allow-unauthenticated-nonloopback
service=ssh@1000:1000:/bin/oxidation-ssh-beta serve --listen 0.0.0.0:2222 --config /etc/oxidation/ssh-beta/config
EOF

# SSH: key-only, non-root admin (the russh daemon refuses root).
# Host key is generated per image build; it is not a release signing
# key and must be regenerated on first boot in a real image (gap).
if [ ! -f "$OUT/host_key" ]; then
  ssh-keygen -q -t ed25519 -N '' -C oxidation-pure-host -f "$OUT/host_key"
fi
install -m 0600 "$OUT/host_key" "$ROOTFS/etc/oxidation/ssh-beta/host_key"
cat > "$ROOTFS/etc/oxidation/ssh-beta/config" <<'EOF'
admin_user=oxidation
host_key=/etc/oxidation/ssh-beta/host_key
EOF
chmod 0600 "$ROOTFS/etc/oxidation/ssh-beta/config"

if [ -n "${OX_PURE_AUTHORIZED_KEYS:-}" ]; then
  install -m 0600 "$OX_PURE_AUTHORIZED_KEYS" \
    "$ROOTFS/home/oxidation/.ssh/authorized_keys"
  echo "authorized_keys: operator key from $OX_PURE_AUTHORIZED_KEYS"
else
  if [ ! -f "$OUT/proof-key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C oxidation-pure-proof -f "$OUT/proof-key"
  fi
  install -m 0600 "$OUT/proof-key.pub" \
    "$ROOTFS/home/oxidation/.ssh/authorized_keys"
  echo "authorized_keys: EPHEMERAL proof key ($OUT/proof-key) - not for release"
fi
chmod 0700 "$ROOTFS/home/oxidation" "$ROOTFS/home/oxidation/.ssh"

echo "== packing initramfs (ownership: root, admin files uid 1000) =="
# fakeroot lets a non-root build stamp uid 1000 on the admin home
# and SSH config, which the russh daemon StrictModes checks require.
fakeroot sh -eu <<EOF
chown -R 1000:1000 "$ROOTFS/home/oxidation" \
  "$ROOTFS/etc/oxidation/ssh-beta"
chown 0:1000 "$ROOTFS/etc/oxidation/ssh-beta"
chmod 0710 "$ROOTFS/etc/oxidation/ssh-beta"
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
