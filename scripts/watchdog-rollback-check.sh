#!/usr/bin/env bash
# Watchdog rollback verdict, dry-run only. Never rolls back or reboots.
# Exit 0 = healthy/no action, 2 = rollback recommended (operator decides),
# 3 = cannot tell (fail closed, human looks).
set -uo pipefail
marker="${OXIDATION_HEALTH_MARKER:-/var/lib/oxidation/boot-healthy}"
if ! command -v bootc >/dev/null; then
  echo "UNKNOWN: bootc not present; cannot assess rollback state"
  exit 3
fi
status="$(bootc status --json 2>/dev/null)" || {
  echo "UNKNOWN: bootc status failed"; exit 3; }
if printf '%s' "$status" | grep -q '"rollback"'; then
  if [ -f "$marker" ]; then
    echo "HEALTHY: rollback deployment exists, boot health marker present"
    exit 0
  fi
  echo "ROLLBACK-RECOMMENDED: rollback deployment exists, no health marker at $marker"
  echo "Operator action only: bootc rollback && systemctl reboot"
  exit 2
fi
echo "HEALTHY: no rollback deployment staged"
exit 0
