#!/bin/bash
# Marker-matcher unit tests for the Pure proof harnesses: kernel
# printk records interleaving into a serial marker must not flake
# the alpha boot proof or its siblings (seed, boot-test, install,
# compose, SELinux gate/soak, web-LAN, via the shared
# scripts/pure_serial_markers.py), and non-kernel splits must not
# match. No QEMU, bundle, or root needed.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tests/test_pure_alpha_boot_proof.py
exec python3 tests/test_pure_serial_markers.py
