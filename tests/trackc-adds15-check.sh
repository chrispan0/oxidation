#!/usr/bin/env bash
# Track C adds15 staged-artifact checks. Read-only except a temp dir.
set -euo pipefail
cd "$(dirname "$0")/.."
for f in docs/trackc-adds15.md docs/ventoy-offline-rescue.md \
         docs/optional-tailscale-wireguard.md examples/answer-file.yaml \
         scripts/answer-file-check.sh scripts/hardware-report.sh \
         scripts/watchdog-rollback-check.sh \
         scripts/offline-bundle-manifest.sh; do
  [ -f "$f" ] || { echo "FAIL: missing $f" >&2; exit 1; }
done
# All 15 adds named in the matrix.
for term in Ventoy "GUI installer" "First-boot" "web UI" "Auto updates" \
            Watchdog "answer file" Distrobox Backup Hardening Rescue \
            "Hardware report" ARM64 Offline Tailscale; do
  grep -qi "$term" docs/trackc-adds15.md \
    || { echo "FAIL: matrix missing: $term" >&2; exit 1; }
done
# Enterprise-only + keep-list invariants.
grep -qi 'server / enterprise only' docs/trackc-adds15.md
grep -q 'Keep: systemd (PID 1), Plymouth, RPM, DNF' docs/trackc-adds15.md
grep -q 'OpenSSH stays shipped' docs/trackc-adds15.md
# Scripts parse and behave.
for s in scripts/answer-file-check.sh scripts/hardware-report.sh \
         scripts/watchdog-rollback-check.sh \
         scripts/offline-bundle-manifest.sh; do bash -n "$s"; done
scripts/answer-file-check.sh examples/answer-file.yaml >/dev/null
scripts/hardware-report.sh >/dev/null
set +e; scripts/watchdog-rollback-check.sh >/dev/null; rc=$?; set -e
[ "$rc" -le 3 ] || { echo "FAIL: watchdog exit $rc" >&2; exit 1; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
echo payload > "$tmp/image.tar"
scripts/offline-bundle-manifest.sh create "$tmp" >/dev/null
scripts/offline-bundle-manifest.sh verify "$tmp" >/dev/null
echo tamper >> "$tmp/image.tar"
if scripts/offline-bundle-manifest.sh verify "$tmp" >/dev/null 2>&1; then
  echo "FAIL: tampered bundle verified" >&2; exit 1
fi
# No credential material staged anywhere in Track C files.
if grep -RqE 'tskey-|BEGIN [A-Z ]*PRIVATE KEY' \
     docs/trackc-adds15.md docs/ventoy-offline-rescue.md \
     docs/optional-tailscale-wireguard.md examples/answer-file.yaml; then
  echo "FAIL: credential material in staged files" >&2; exit 1
fi
echo "OK: trackc adds15 checks pass"
