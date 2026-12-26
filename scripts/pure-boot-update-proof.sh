#!/bin/sh
# Oxidation Pure track D proof: bootloader + installer + A/B update +
# cloud-init subset, end to end in QEMU/OVMF. VM-first, rootless.
#
# Prerequisites (built by the caller, see docs/pure-boot-update.md):
#   cargo build --release -p oxidation-pure
#   cargo build --release -p oxidation-pure --target x86_64-unknown-linux-musl \
#       --bin oxidation-pure-init --bin oxidation-pure-hello --bin oxidation-cloudinit
#   (cd boot/oxidation-boot && cargo build --release --target x86_64-unknown-uefi)
#
# Usage: scripts/pure-boot-update-proof.sh [workdir]
# Logs land in <workdir>/logs; the script exits non-zero on any failed
# assertion. The Secure Boot section runs when its firmware exists.
#
# youki leg: the binary is resolved in this order --
#   $OX_YOUKI, $OX_PURE_YOUKI_BIN (explicit override; set-but-not-
#   executable is a FAIL, never a silent skip), youki on PATH,
#   output/youki-host/bin/youki, output/youki/bin/youki,
#   youki-build/bin/youki, ../youki-build/bin/youki (bundle-cache
#   layout), ~/.cargo/bin/youki.
# On a systemd dev host the shipped no-systemd youki build cannot run
# rootless (measured 2026-12-26 on BITSoc: omitted cgroupsPath needs
# the systemd cgroup feature; an explicit delegated cgroupsPath gets
# cgroup.procs EPERM from the intermediate process). Build the
# host-proof variant instead (never shipped; Pure has no systemd):
#   YOUKI_MUSL=1 YOUKI_SYSTEMD=1 packaging/youki/build-youki.sh output/youki-host
# which the search above then finds with no env needed. If no youki
# is found the leg prints a loud SKIP naming every path searched.
set -eu

REPO=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=${1:-/tmp/oxpure-proof}
BIN="$REPO/target/release"
MUSL="$REPO/target/x86_64-unknown-linux-musl/release"
BOOT_EFI="$REPO/boot/oxidation-boot/target/x86_64-unknown-uefi/release/oxidation-boot.efi"
KERNEL=${KERNEL:-/boot/vmlinuz-$(uname -r)}
OVMF_CODE=${OVMF_CODE:-/usr/share/edk2/ovmf/OVMF_CODE.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/edk2/ovmf/OVMF_VARS.fd}
OVMF_CODE_SB=${OVMF_CODE_SB:-/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd}
OVMF_VARS_SB=${OVMF_VARS_SB:-/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd}

# Resolve youki up front so a bad override fails before any QEMU boot.
YOUKI=
YOUKI_SEARCHED=
if [ -n "${OX_YOUKI:-}" ] || [ -n "${OX_PURE_YOUKI_BIN:-}" ]; then
    YOUKI=${OX_YOUKI:-$OX_PURE_YOUKI_BIN}
    if [ ! -x "$YOUKI" ]; then
        echo "FAIL: youki override $YOUKI is not executable (OX_YOUKI/OX_PURE_YOUKI_BIN set); refusing to skip silently" >&2
        exit 1
    fi
else
    for cand in "$(command -v youki 2>/dev/null || true)" \
        "$REPO/output/youki-host/bin/youki" \
        "$REPO/output/youki/bin/youki" \
        "$REPO/youki-build/bin/youki" \
        "$REPO/../youki-build/bin/youki" \
        "${HOME:-/nonexistent}/.cargo/bin/youki"; do
        [ -n "$cand" ] || continue
        YOUKI_SEARCHED="$YOUKI_SEARCHED $cand"
        if [ -x "$cand" ]; then YOUKI=$cand; break; fi
    done
fi
if [ -n "$YOUKI" ]; then
    echo "youki: $YOUKI"
    "$YOUKI" --version
else
    echo "youki: not found (leg below will SKIP loudly); searched:$YOUKI_SEARCHED"
fi

mkdir -p "$WORK/logs" "$WORK/rootfs-a/etc/oxidation" "$WORK/rootfs-b/etc/oxidation" \
    "$WORK/seed" "$WORK/cloudroot"
cd "$WORK"

say() { printf '\n== %s\n' "$*"; }
assert_grep() { # file pattern label
    if grep -q "$2" "$1"; then
        echo "PASS: $3"
    else
        echo "FAIL: $3 (pattern $2 not in $1)"; tail -30 "$1" || true; exit 1
    fi
}

say "keys and seed"
"$BIN/oxidation-abupdate" keygen --out-prefix release | tee logs/keygen.log
ssh-keygen -t ed25519 -N '' -f testkey -q
PUBKEY=$(cat release.pub)
printf 'instance-id: iid-pure-proof\nlocal-hostname: pure-01\n' > seed/meta-data
printf '#cloud-config\nhostname: pure-01\nssh_authorized_keys:\n  - %s\n' \
    "$(cat testkey.pub)" > seed/user-data

say "rootfs templates and initramfs images"
printf 'oxidation-pure 1.0.0\n' > rootfs-a/etc/oxidation/slot-release
printf 'oxidation-pure 1.1.0\n' > rootfs-b/etc/oxidation/slot-release
"$BIN/oxidation-pure-mkinitrd" --init "$MUSL/oxidation-pure-init" \
    --cloudinit "$MUSL/oxidation-cloudinit" --seed-dir seed \
    --slot-version 1.0.0 --out initrd-a.img | tee logs/mkinitrd-a.log
"$BIN/oxidation-pure-mkinitrd" --init "$MUSL/oxidation-pure-init" \
    --slot-version 1.1.0 --out initrd-b.img | tee logs/mkinitrd-b.log
"$BIN/oxidation-pure-mkinitrd" --init "$MUSL/oxidation-pure-init" \
    --slot-version 1.2.0-bad --fail --out initrd-bad.img | tee logs/mkinitrd-bad.log
# rootfs-b partition image for the update bundle (C GAP: mke2fs -d).
truncate -s 1G rootfs-b.img
mke2fs -q -t ext4 -F -L root-b -E no_copy_xattrs -d rootfs-b rootfs-b.img

say "install slot A to disk image (GPT+ESP pure Rust, ext4 via mke2fs)"
"$BIN/oxidation-pure-install" --out disk.img --bootloader "$BOOT_EFI" \
    --kernel "$KERNEL" --initrd-a initrd-a.img --rootfs-a rootfs-a \
    --size-mib 4096 --esp-mib 512 --root-mib 1024 \
    --hostname pure-01 --ssh-key-file testkey.pub \
    --update-pubkey "$PUBKEY" | tee logs/install.log
"$BIN/oxidation-abupdate" status --disk disk.img | tee logs/status-initial.log

cp "$OVMF_VARS" vars.fd
# Serial is the assertion channel. The bootloader puts
# console=tty0 last (VGA is /dev/console for a bare-metal
# operator), so the proof init mirrors its report lines to the
# other console= devices, exactly like the real PID 1; kernel
# printk and bootloader lines reach serial on their own. The
# OXIDATION_* markers below therefore prove the same boot,
# cloud-init, and rollback behaviour they always did.
boot_vm() { # logfile [code vars]
    timeout 120 qemu-system-x86_64 -machine accel=kvm:tcg -m 1024 -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=${2:-$OVMF_CODE}" \
        -drive "if=pflash,format=raw,file=${3:-$WORK/vars.fd}" \
        -drive "file=$WORK/disk.img,format=raw,if=virtio" \
        -serial "file:$1" -display none -monitor none -no-reboot || true
}

say "boot 1: installed slot A + NoCloud seed key injection"
boot_vm logs/boot1.log
assert_grep logs/boot1.log 'OXIDATION_PURE_BOOT_OK slot=a version=1.0.0' 'slot A boots'
assert_grep logs/boot1.log 'OXIDATION_CLOUDINIT_OK hostname=pure-01 keys_injected=1' \
    'cloud-init seed applied in VM'

say "signed update to slot B"
"$BIN/oxidation-abupdate" make-bundle --version 1.1.0 --kernel "$KERNEL" \
    --initrd initrd-b.img --rootfs-img rootfs-b.img \
    --signing-key release.key --out bundle-b | tee logs/bundle-b.log
"$BIN/oxidation-abupdate" apply --disk disk.img --bundle bundle-b \
    --pubkey release.pub | tee logs/apply-b.log
"$BIN/oxidation-abupdate" status --disk disk.img | tee logs/status-pending-b.log
assert_grep logs/status-pending-b.log 'active=a pending=b' 'update staged pending B'

say "boot 2: pending slot B, then mark-good"
boot_vm logs/boot2.log
assert_grep logs/boot2.log 'OXIDATION_PURE_BOOT_OK slot=b version=1.1.0' 'slot B boots'
"$BIN/oxidation-abupdate" mark-good --disk disk.img | tee logs/mark-good.log
"$BIN/oxidation-abupdate" status --disk disk.img | tee logs/status-active-b.log
assert_grep logs/status-active-b.log 'active=b pending=-' 'B promoted to active'

say "tampered bundle is rejected before touching slots"
cp -r bundle-b bundle-tampered
printf 'x' >> bundle-tampered/initrd.img
if "$BIN/oxidation-abupdate" apply --disk disk.img --bundle bundle-tampered \
        --pubkey release.pub > logs/apply-tampered.log 2>&1; then
    echo 'FAIL: tampered bundle was accepted'; exit 1
fi
echo 'PASS: tampered bundle rejected'
cat logs/apply-tampered.log

say "tampered manifest (signature) is rejected, slots untouched"
cp -r bundle-b bundle-manifest-tampered
sed -i 's/^version=1.1.0$/version=1.1.1/' bundle-manifest-tampered/manifest.txt
if "$BIN/oxidation-abupdate" apply --disk disk.img \
        --bundle bundle-manifest-tampered \
        --pubkey release.pub > logs/apply-manifest-tampered.log 2>&1; then
    echo 'FAIL: tampered manifest was accepted'; exit 1
fi
assert_grep logs/apply-manifest-tampered.log \
    'manifest signature verification failed' 'tampered manifest rejected'
"$BIN/oxidation-abupdate" status --disk disk.img \
    | tee logs/status-after-manifest-tamper.log
assert_grep logs/status-after-manifest-tamper.log 'active=b pending=-' \
    'slots untouched by tampered manifest'

say "bad update (tries=1) rolls back via bootloader try-count"
"$BIN/oxidation-abupdate" make-bundle --version 1.2.0-bad --kernel "$KERNEL" \
    --initrd initrd-bad.img --signing-key release.key --out bundle-bad \
    | tee logs/bundle-bad.log
"$BIN/oxidation-abupdate" apply --disk disk.img --bundle bundle-bad \
    --pubkey release.pub --tries 1 | tee logs/apply-bad.log
boot_vm logs/boot3-bad.log
assert_grep logs/boot3-bad.log 'OXIDATION_PURE_BOOT_FAIL' 'bad slot attempted and failed'
boot_vm logs/boot4-rollback.log
assert_grep logs/boot4-rollback.log 'OXIDATION_PURE_BOOT_OK slot=b version=1.1.0' \
    'rollback to active slot B'
"$BIN/oxidation-abupdate" status --disk disk.img | tee logs/status-rolled-back.log
assert_grep logs/status-rolled-back.log 'active=b pending=-' 'pending cleared after rollback'

say "cloud-init subset on host: NoCloud seed + Oracle metadata"
"$BIN/oxidation-cloudinit" apply --seed-dir seed --root cloudroot | tee logs/cloudinit-seed.log
assert_grep cloudroot/home/admin/.ssh/authorized_keys 'ssh-ed25519' 'seed key injected'
printf '{"id":"ocid1.instance.oc1..proof","hostname":"pure-oci","metadata":{"ssh_authorized_keys":"%s\\n"}}' \
    "$(cat testkey.pub)" > oracle-instance.json
mkdir -p oracleroot
"$BIN/oxidation-cloudinit" apply --oracle-file oracle-instance.json \
    --root oracleroot | tee logs/cloudinit-oracle.log
assert_grep oracleroot/etc/hostname 'pure-oci' 'oracle hostname applied'
assert_grep oracleroot/home/admin/.ssh/authorized_keys 'ssh-ed25519' 'oracle key injected'

say "youki container runtime in Pure-like rootfs"
if [ -n "$YOUKI" ]; then
    echo "youki binary: $YOUKI"
    mkdir -p bundle-oci/rootfs/etc/oxidation bundle-oci/rootfs/dev bundle-oci/rootfs/proc
    cp "$MUSL/oxidation-pure-hello" bundle-oci/rootfs/hello
    printf 'oxidation-pure 1.1.0\n' > bundle-oci/rootfs/etc/oxidation/slot-release
    cat > bundle-oci/config.json <<JSON
{"ociVersion":"1.0.2","process":{"terminal":false,"user":{"uid":0,"gid":0},
"args":["/hello"],"env":["PATH=/"],"cwd":"/",
"capabilities":{"bounding":[],"effective":[],"inheritable":[],"permitted":[],"ambient":[]},
"noNewPrivileges":true},
"root":{"path":"rootfs","readonly":true},"hostname":"pure-oci-ctr",
"mounts":[{"destination":"/proc","type":"proc","source":"proc"}],
"linux":{"namespaces":[{"type":"pid"},{"type":"network"},{"type":"mount"},
{"type":"uts"},{"type":"ipc"},{"type":"user"}],
"uidMappings":[{"containerID":0,"hostID":$(id -u),"size":1}],
"gidMappings":[{"containerID":0,"hostID":$(id -g),"size":1}]}}
JSON
    "$YOUKI" --root "$WORK/youki-root" run --bundle bundle-oci pure-proof \
        > logs/youki.log 2>&1 || true
    cat logs/youki.log
    assert_grep logs/youki.log 'OXIDATION_YOUKI_OK' 'youki runs Pure payload'
else
    echo "SKIP: youki not found -- container leg NOT run, this proof is incomplete without it"
    echo "       searched:$YOUKI_SEARCHED"
    echo "       build the host-proof youki (systemd dev hosts need the systemd"
    echo "       cgroup feature; the shipped no-systemd build fails rootless there):"
    echo "         YOUKI_MUSL=1 YOUKI_SYSTEMD=1 packaging/youki/build-youki.sh output/youki-host"
    echo "       then rerun (output/youki-host/bin/youki is auto-discovered), or"
    echo "       point OX_YOUKI=/path/to/youki at an existing build. See"
    echo "       docs/pure-boot-update.md (Containers: youki)."
fi

say "Secure Boot enforcement: unsigned bootloader must not boot"
if [ -f "$OVMF_CODE_SB" ] && [ -f "$OVMF_VARS_SB" ]; then
    cp "$OVMF_VARS_SB" vars-sb.fd
    timeout 45 qemu-system-x86_64 -machine accel=kvm:tcg -m 1024 -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE_SB" \
        -drive "if=pflash,format=raw,file=$WORK/vars-sb.fd" \
        -drive "file=$WORK/disk.img,format=raw,if=virtio" \
        -serial "file:$WORK/logs/boot-secboot-unsigned.log" \
        -display none -monitor none -no-reboot || true
    if grep -q 'OXIDATION_PURE_BOOT_OK' logs/boot-secboot-unsigned.log; then
        echo 'FAIL: unsigned bootloader booted under Secure Boot'; exit 1
    fi
    echo 'PASS: unsigned bootloader rejected under Secure Boot OVMF'
else
    echo 'SKIP: Secure Boot OVMF firmware not present'
fi

say "ALL PURE BOOT/UPDATE PROOFS PASSED"
echo "logs: $WORK/logs"
