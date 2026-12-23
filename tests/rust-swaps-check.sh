#!/usr/bin/env bash
# Guard for the 2026-12-23 Rust-swap decisions (docs/rust-swaps.md).
# Stage 0 (Azure freeze): every incumbent/fallback must still be in the
# image, every Rust replacement must still be prototype or side-by-side,
# and the keep-forever pieces (systemd, Plymouth, RPM/DNF, glibc) must
# not drift. When an item legitimately advances a stage, update this
# guard in the same commit that records the gate evidence.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
need() { # <label> <file> <fixed-string>
    if ! grep -Fq -- "$3" "$2"; then
        echo "FAIL $1: $2 lacks: $3"; fail=1
    fi
}
forbid() { # <label> <file> <fixed-string>
    if grep -Fq -- "$3" "$2"; then
        echo "FAIL $1: $2 must not contain: $3"; fail=1
    fi
}

# Decisions recorded, all twelve present.
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
    need "decision $n" docs/rust-swaps.md "| $n |"
done
need "decisions summary" docs/decisions.md "rust-swaps.md"
need "keep systemd decision" docs/decisions.md "Keep systemd"

# Incumbents/fallbacks still shipped (Stage 0/1/2 all keep these).
need "cockpit shipped" Containerfile "cockpit cockpit-podman"
need "openssh backup shipped" Containerfile "openssh-server"
need "networkmanager shipped" Containerfile "NetworkManager"
need "plymouth kept" Containerfile "plymouth plymouth-plugin-script"
need "uutils in image" Containerfile "uutils-coreutils"
need "sudo-rs side-by-side" Containerfile "/out/usr/bin/sudo-rs"
need "rust web ui shipped" Containerfile "/out/usr/libexec/oxidation-web"
need "dnf kept" Containerfile "dnf install"
need "systemd units enabled" Containerfile "systemctl enable oxidation-agent sshd"

# Replacements not yet defaults: no silent stage-skipping.
forbid "rust sshd not installed" Containerfile "/out/usr/libexec/oxidation-ssh"
forbid "net prototype not installed" Containerfile "/out/usr/libexec/oxidation-net"
forbid "ntp prototype not installed" Containerfile "/out/usr/libexec/oxidation-ntp"
forbid "oxidation-init not PID 1" Containerfile "systemctl enable oxidation-init"
forbid "no musl in Azure image" Containerfile "musl"
forbid "sudo not yet replaced" Containerfile "/out/usr/bin/sudo "

# Prototypes and kernel Rust track exist.
need "net prototype" crates/oxidation-net/src/lib.rs "dead-man rollback"
need "ntp prototype" crates/oxidation-ntp/src/lib.rs "render_statime"
need "ssh prototype" crates/oxidation-ssh/src/lib.rs "port 22 is reserved for OpenSSH"
need "kernel rust fragment" kernel/config.fragment "CONFIG_RUST=y"
need "gui prototype" crates/oxidation-installer/src/gui.rs "dry run, install disabled"

if [ "$fail" -ne 0 ]; then
    echo "rust-swaps-check: FAILED"
    exit 1
fi
echo "rust-swaps-check: ok (Stage 0 invariants hold)"
