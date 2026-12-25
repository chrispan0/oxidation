#!/usr/bin/env bash
# Guard tests for the pinned Pure kernel donor supply:
# kernel/pure-donor.env + scripts/pure-fetch-kernel-donor.sh +
# the OX_PURE_KERNEL_DIR path in scripts/pure-build-vm.sh.
# Offline text checks, same style as the other workflow guards:
# the safety model in docs/pure-kernel-donor.md must stay true
# in the pin, the fetch script, and the builder.
set -euo pipefail
cd "$(dirname "$0")/.."
pin=kernel/pure-donor.env
fetch=scripts/pure-fetch-kernel-donor.sh
build=scripts/pure-build-vm.sh
pass=0 fail=0

has() { # <file> <regex> <label>
    if grep -Eq -- "$2" "$1"; then pass=$((pass + 1));
    else echo "FAIL missing: $3 (/$2/ in $1)"; fail=$((fail + 1)); fi
}
hasnt() { # <file> <regex> <label>
    if grep -Eq -- "$2" "$1"; then echo "FAIL present: $3 (/$2/ in $1)"; fail=$((fail + 1));
    else pass=$((pass + 1)); fi
}

# Pin: exact version, hashes, fingerprint. No floating refs.
has "$pin" '^OX_KERNEL_DONOR_VERSION=[0-9]+\.[0-9]+\.[0-9]+-[0-9.]+' "exact kernel version pinned"
has "$pin" '^OX_KERNEL_DONOR_CORE_SHA256=[0-9a-f]{64}$' "kernel-core SHA256 pinned"
has "$pin" '^OX_KERNEL_DONOR_MODULES_SHA256=[0-9a-f]{64}$' "kernel-modules-core SHA256 pinned"
has "$pin" '^OX_KERNEL_DONOR_VMLINUZ_SHA256=[0-9a-f]{64}$' "vmlinuz SHA256 pinned"
has "$pin" '^OX_KERNEL_DONOR_GPG_KEY_SHA256=[0-9a-f]{64}$' "GPG key SHA256 pinned"
has "$pin" '^OX_KERNEL_DONOR_GPG_FINGERPRINT=[0-9A-F]{40}$' "GPG fingerprint pinned"
has "$pin" 'kernel-core-' "kernel-core package named"
has "$pin" 'kernel-modules-core-' "kernel-modules-core package named"
hasnt "$pin" '^OX_[^=]*=.*latest' "no latest/floating donor reference"

# Fetch: fail-closed verification, kernel packages only.
has "$fetch" 'sha256 mismatch' "hash mismatch is fatal"
has "$fetch" 'rpm --dbpath .* --checksig' "RPM signature checked in isolated db"
has "$fetch" 'not signed by pinned key' "signature must be by the pinned key"
has "$fetch" 'refusing to fall back to an unpinned kernel' "no unpinned fallback"
has "$fetch" 'depmod -b' "modules.alias/dep regenerated with depmod"
has "$fetch" 'donor-manifest\.txt' "provenance manifest written"
hasnt "$fetch" 'kernel-modules-extra|almalinux-release|systemd|glibc' \
    "no Alma userspace packages fetched"
hasnt "$fetch" 'curl .*--insecure|curl .*-k ' "TLS verification stays on"

# Builder: donor-dir path, keyless and require-qcow2 gates.
has "$build" 'OX_PURE_KERNEL_DIR' "builder accepts pinned donor dir"
has "$build" 'OX_PURE_REQUIRE_QCOW2' "builder can fail closed on missing qcow2 tools"
has "$build" 'grub-mkstandalone' "Ubuntu grub name supported"
has "$build" 'cpio .*--reproducible' "initramfs pack is reproducible"
has "$build" 'zstd -19' "initramfs is zstd-compressed (measured smaller/faster than gzip -9)"

echo "pure-kernel-donor-check: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
