#!/bin/bash
# Build youki 0.9.0 for Oxidation Pure alpha.
# Features: v2 (cgroup v2) + seccomp. No systemd, no eBPF devices:
# Pure has no systemd, and the eBPF device controller needs a
# libbpf C dependency that breaks the Rust-userspace rule.
# Seccomp profile: vendored containers/common default profile,
# containers-common 0.70.0-1.fc45, sha256
# 039d45b328c334bd5fc58f8cc5c5c6d291676982fd260307a103358d1bfc807a
# (packaging/youki/seccomp.json). A bundle spec MUST reference a
# seccomp profile; without one youki silently runs unfiltered
# (root-caused 2026-12-24, docs/pure-containers.md).
set -euo pipefail
YOUKI_VERSION="0.9.0"
OUT="${1:-$PWD/output/youki}"
mkdir -p "$OUT"
cargo install youki --version "$YOUKI_VERSION" --locked \
  --no-default-features --features v2,seccomp \
  --root "$OUT"
install -m 0644 "$(dirname "$0")/seccomp.json" "$OUT/seccomp.json"
"$OUT/bin/youki" --version
