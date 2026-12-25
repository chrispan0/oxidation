#!/usr/bin/env bash
# Offline tests for scripts/pure-artifacts.py (manifest, keyless
# gate, verify). Synthetic artifacts only; no network, no cosign.
set -euo pipefail
cd "$(dirname "$0")/.."
tool="$PWD/scripts/pure-artifacts.py"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0

expect() { # <label> <want-rc> <regex|-> <cmd...>
    local label="$1" want="$2" re="$3" rc=0 out
    shift 3
    out=$("$@" 2>&1) || rc=$?
    if [ "$rc" -ne "$want" ]; then
        echo "FAIL $label: rc=$rc want $want: $out"; fail=$((fail + 1)); return
    fi
    if [ "$re" != "-" ] && ! grep -Eq -- "$re" <<<"$out"; then
        echo "FAIL $label: output lacks /$re/: $out"; fail=$((fail + 1)); return
    fi
    pass=$((pass + 1))
}

# Clean synthetic artifact set: rootfs tarball, qcow2, iso stand-ins.
# The rootfs fixture is a complete bootable slot root: the manifest
# gate refuses a tarball PID 1 would fail closed on at switch_root.
mkdir -p "$tmp/rootfs/usr/bin" "$tmp/rootfs/etc/oxidation" "$tmp/dist"
printf 'fake init\n' > "$tmp/rootfs/usr/bin/oxidation-init"
printf 'hostname=oxidation\n' > "$tmp/rootfs/etc/oxidation/pure.conf"
printf 'allow_tcp=22\n' > "$tmp/rootfs/etc/oxidation/guard.conf"
printf 'oxidation-pure 2.0.0-alpha\n' > "$tmp/rootfs/etc/oxidation/slot-release"
printf 'NAME="Oxidation Pure"\nID=oxidation-pure\nVERSION_ID=2.0.0-alpha\n' \
    > "$tmp/rootfs/etc/os-release"
tar --owner=0 --group=0 --numeric-owner -czf \
    "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64-rootfs.tar.gz" \
    -C "$tmp/rootfs" .
printf 'QFI\xfb fake qcow2\n' > "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64.qcow2"
printf 'fake iso\n' > "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64.iso"

expect "manifest clean set" 0 'keyless gate passed' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/dist" "$tmp/dist"/*.tar.gz "$tmp/dist"/*.qcow2 "$tmp/dist"/*.iso
expect "manifest.json written" 0 'oxidation-pure' cat "$tmp/dist/manifest.json"
expect "verify clean set" 0 'all artifacts verified' \
    python3 "$tool" verify --dir "$tmp/dist"
expect "sha256sum -c agrees" 0 'OK' \
    bash -c "cd '$tmp/dist' && sha256sum -c SHA256SUMS"

# Tamper: verify must fail.
printf 'tampered\n' >> "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64.iso"
expect "verify tampered artifact" 1 'hash/size mismatch' \
    python3 "$tool" verify --dir "$tmp/dist"

# Keyless gate: baked authorized_keys in a rootfs tarball.
mkdir -p "$tmp/keyed/home/admin/.ssh"
printf 'ssh-ed25519 AAAAfake operator@example\n' \
    > "$tmp/keyed/home/admin/.ssh/authorized_keys"
tar --owner=0 --group=0 --numeric-owner -czf "$tmp/keyed.tar.gz" \
    -C "$tmp/keyed" .
expect "manifest refuses baked authorized_keys" 1 'artifact gate' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-keyed" "$tmp/keyed.tar.gz"

# Keyless gate: private key header in a blob artifact.
printf -- '-----BEGIN OPENSSH %s KEY-----\nfake\n' PRIVATE > "$tmp/bad.qcow2"
expect "manifest refuses private key in qcow2" 1 'PRIVATE KEY' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-bad" "$tmp/bad.qcow2"

# Keyless gate: pre-generated host key member in a tarball.
mkdir -p "$tmp/hostkey/etc/ssh"
printf 'not-a-real-key\n' > "$tmp/hostkey/etc/ssh/ssh_host_ed25519_key"
tar --owner=0 --group=0 --numeric-owner -czf "$tmp/hostkey.tar.gz" \
    -C "$tmp/hostkey" .
expect "manifest refuses host key member" 1 'host key' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-hostkey" "$tmp/hostkey.tar.gz"

# Empty authorized_keys is fine (first boot fills it).
mkdir -p "$tmp/emptykey/home/admin/.ssh" "$tmp/emptykey/usr/bin" \
    "$tmp/emptykey/etc/oxidation"
: > "$tmp/emptykey/home/admin/.ssh/authorized_keys"
printf 'fake init\n' > "$tmp/emptykey/usr/bin/oxidation-init"
printf 'hostname=oxidation\n' > "$tmp/emptykey/etc/oxidation/pure.conf"
printf 'allow_tcp=22\n' > "$tmp/emptykey/etc/oxidation/guard.conf"
printf 'oxidation-pure 2.0.0-alpha\n' > "$tmp/emptykey/etc/oxidation/slot-release"
printf 'VERSION_ID=2.0.0-alpha\n' > "$tmp/emptykey/etc/os-release"
tar --owner=0 --group=0 --numeric-owner -czf "$tmp/emptykey.tar.gz" \
    -C "$tmp/emptykey" .
expect "manifest allows empty authorized_keys" 0 'keyless gate passed' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-empty" "$tmp/emptykey.tar.gz"

# Bootable-rootfs gate: no pure.conf (the 2.3.0-alpha tarball bug).
mkdir -p "$tmp/noconf/usr/bin" "$tmp/noconf/etc/oxidation"
printf 'fake init\n' > "$tmp/noconf/usr/bin/oxidation-init"
printf 'allow_tcp=22\n' > "$tmp/noconf/etc/oxidation/guard.conf"
printf 'oxidation-pure 2.0.0-alpha\n' > "$tmp/noconf/etc/oxidation/slot-release"
printf 'VERSION_ID=2.0.0-alpha\n' > "$tmp/noconf/etc/os-release"
tar --owner=0 --group=0 --numeric-owner -czf \
    "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64-rootfs-noconf.tar.gz" \
    -C "$tmp/noconf" .
expect "manifest refuses rootfs without pure.conf" 1 'not a bootable rootfs' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-noconf" \
    "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64-rootfs-noconf.tar.gz"

# Version gate: stale os-release VERSION_ID (2.3.0-alpha shipped 2.2).
mkdir -p "$tmp/stale/usr/bin" "$tmp/stale/etc/oxidation"
printf 'fake init\n' > "$tmp/stale/usr/bin/oxidation-init"
printf 'hostname=oxidation\n' > "$tmp/stale/etc/oxidation/pure.conf"
printf 'allow_tcp=22\n' > "$tmp/stale/etc/oxidation/guard.conf"
printf 'oxidation-pure 2.0.0-alpha\n' > "$tmp/stale/etc/oxidation/slot-release"
printf 'VERSION_ID=1.9.0-alpha\n' > "$tmp/stale/etc/os-release"
tar --owner=0 --group=0 --numeric-owner -czf \
    "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64-rootfs-stale.tar.gz" \
    -C "$tmp/stale" .
expect "manifest refuses stale os-release VERSION_ID" 1 'does not match artifact version' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-stale" \
    "$tmp/dist/oxidation-pure-2.0.0-alpha-bronze-x86_64-rootfs-stale.tar.gz"

expect "manifest missing artifact" 2 'not found' \
    python3 "$tool" manifest --version 2.0.0-alpha --git-rev deadbeef \
    --out "$tmp/out-missing" "$tmp/nope.iso"
expect "verify missing manifest" 2 'not found' \
    python3 "$tool" verify --dir "$tmp"

echo "pure-artifacts: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
