#!/bin/bash
# Marker-matcher unit tests for scripts/pure-alpha-boot-proof.py:
# kernel printk records interleaving into a serial marker must not
# flake the alpha boot proof, and non-kernel splits must not match.
# No QEMU, bundle, or root needed.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 tests/test_pure_alpha_boot_proof.py
