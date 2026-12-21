#!/bin/bash
# Smoke-test the built Oxidation binaries with their safe, read-only probes.
# Usage: tests/smoke.sh [bin-dir]   (default: target/debug)
set -euo pipefail
cd "$(dirname "$0")/.."
bin_dir="${1:-target/debug}"

for b in oxctl oxpkg oxidation-agent oxidation-init oxidation-installer; do
  [ -x "$bin_dir/$b" ] || {
    echo "missing $bin_dir/$b - run: cargo build --workspace" >&2
    exit 1
  }
done

check() { # check <name> <expected-substring> <cmd...>
  local name="$1" expected="$2" out
  shift 2
  if ! out="$("$@" 2>&1)"; then
    echo "FAIL $name: command exited non-zero" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  case "$out" in
    *"$expected"*) echo "ok   $name" ;;
    *)
      echo "FAIL $name: expected output to contain: $expected" >&2
      printf '%s\n' "$out" >&2
      exit 1
      ;;
  esac
}

check "oxctl usage"        "oxctl <status"          "$bin_dir/oxctl"
check "oxctl status"       "host="                  "$bin_dir/oxctl" status
check "oxctl status uptime" "uptime"                "$bin_dir/oxctl" status
check "oxpkg usage"        "oxpkg <list"            "$bin_dir/oxpkg"
if command -v rpm >/dev/null && rpm_packages="$(rpm -qa 2>/dev/null)" && [[ -n "$rpm_packages" ]]; then
  check "oxpkg list"       "no packages"            "$bin_dir/oxpkg" list
  check "oxpkg verify"     "signature"              "$bin_dir/oxpkg" verify
else
  # Non-RPM host (rpm missing, or stray rpm binary with empty rpmdb as on
  # ubuntu CI runners): oxpkg must degrade gracefully, not crash. Its exact
  # diagnostic is rpm-version-dependent, so accept rc 0/1 with any output.
  for subcommand in list verify; do
    rc=0
    out="$("$bin_dir/oxpkg" "$subcommand" 2>&1)" || rc=$?
    if [ "$rc" -le 1 ]; then
      echo "ok   oxpkg $subcommand (no RPM packages available, rc=$rc)"
    else
      echo "FAIL oxpkg $subcommand: exited $rc on non-RPM host" >&2
      printf '%s\n' "$out" >&2
      exit 1
    fi
  done
fi
check "agent --once"       "agent" "$bin_dir/oxidation-agent" --once
check "init --check"       "oxidation-init:"       "$bin_dir/oxidation-init" --check
check "installer --check"  "installer check"        "$bin_dir/oxidation-installer" --check
check "installer --dry-run" "bootc install"         "$bin_dir/oxidation-installer" --dry-run
echo "smoke: all checks passed ($bin_dir)"
