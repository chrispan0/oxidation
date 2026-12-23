#!/bin/bash
# Smoke-test the built Oxidation binaries with read-only probes and temp fixtures.
# Usage: tests/smoke.sh [bin-dir]   (default: target/debug)
set -euo pipefail
cd "$(dirname "$0")/.."
bin_dir="${1:-target/debug}"

versioned=(oxidation-agent oxidation-fw oxidation-log oxidation-update)
for b in oxctl oxpkg oxidation-init oxidation-installer oxidation-backup "${versioned[@]}"; do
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

check_json() {
  "$bin_dir/oxctl" "$1" --json | python3 -B -m json.tool >/dev/null
}

# Only the registry tag carries the leading v. Check the built tools against
# the image label without requiring a local Podman build.
version=$(awk -F'"' '/^[[:space:]]*org\.opencontainers\.image\.version=/ {print $2}' Containerfile)
if [[ -z "$version" || $(<rootfs/etc/issue) != "Oxidation OS $version" ]]; then
  echo "FAIL OCI version '$version' missing or inconsistent with /etc/issue" >&2
  exit 1
fi
check "os-release VERSION" "VERSION=\"$version\"" grep -F 's/^VERSION=' Containerfile
check "os-release PRETTY_NAME" "PRETTY_NAME=\"Oxidation OS $version\"" grep -F 's/^PRETTY_NAME=' Containerfile
check "os-release VERSION_ID" "VERSION_ID=\"${version%.*}\"" grep -F 's/^VERSION_ID=' Containerfile
if [[ $(<rootfs/etc/hostname) != "oxidation" || $(<rootfs/etc/issue.net) != "Oxidation OS $version" ]]; then
  echo "FAIL default hostname/issue.net branding drifted" >&2
  exit 1
fi
echo "ok   default hostname and issue.net branding"
check "installer image tag" "ref = \"ghcr.io/chrispan0/oxidation:v$version\"" "$bin_dir/oxidation-installer" --print-example
for b in "${versioned[@]}"; do
  actual=$("$bin_dir/$b" --version)
  if [[ "$actual" != "$b $version" ]]; then
    echo "FAIL expected '$b $version', got '$actual'" >&2
    exit 1
  fi
done
echo "ok   image and tool versions ($version)"

check "oxctl usage"        "oxctl <status"          "$bin_dir/oxctl"
check "oxctl status"       "host="                  "$bin_dir/oxctl" status
check "oxctl status uptime" "uptime"                "$bin_dir/oxctl" status
if command -v python3 >/dev/null; then
  for subcommand in disk net user metrics; do
    check "oxctl $subcommand --json" "" check_json "$subcommand"
  done
else
  echo "skip oxctl disk/net/user/metrics --json (python3 unavailable)"
fi
check "oxctl completions fish" "status"             "$bin_dir/oxctl" completions fish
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
check "agent --once"       "oxidation_load5"        "$bin_dir/oxidation-agent" --once
check "init --check"        "oxidation-init supervisor prototype"       "$bin_dir/oxidation-init" --check
check "installer --check"  "installer check"        "$bin_dir/oxidation-installer" --check
check "installer --dry-run" "bootc install"         "$bin_dir/oxidation-installer" --dry-run

tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
printf 'smoke test\n' > "$tmp_dir/source"
snapshot="$tmp_dir/snapshot"
check "backup snapshot" "Snapshot applied at" "$bin_dir/oxidation-backup" snapshot \
  --source "$tmp_dir/source" --dest "$snapshot" --apply
check "backup diff (same snapshot)" "" "$bin_dir/oxidation-backup" diff \
  --from "$snapshot" --to "$snapshot"

rc=0
out="$(LC_ALL=C "$bin_dir/oxidation-fw" export 2>&1)" || rc=$?
case "$rc:$out" in
  0:*"# zone: "*) echo "ok   firewall export" ;;
  1:*"firewall-cmd not found"*) echo "ok   firewall export (firewall-cmd unavailable)" ;;
  1:*"FirewallD is not running"*|1:*"DBUS_ERROR: Failed to connect to socket"*)
    echo "ok   firewall export (firewalld unavailable)"
    ;;
  *)
    echo "FAIL firewall export: expected export header or unavailable firewall diagnostic (rc=$rc)" >&2
    printf '%s\n' "$out" >&2
    exit 1
    ;;
esac

printf '[Timer]\nOnBootSec=3min\nUnit=backup.service\n' > "$tmp_dir/backup.timer"
printf '[Timer]\nOnCalendar=25:00\n' > "$tmp_dir/invalid.timer"
check "init --check-timers (valid)" ": OK" "$bin_dir/oxidation-init" --check-timers "$tmp_dir/backup.timer"
rc=0
out="$("$bin_dir/oxidation-init" --check-timers "$tmp_dir/invalid.timer" 2>&1)" || rc=$?
if [[ "$rc" -eq 2 && "$out" == *"invalid OnCalendar"* ]]; then
  echo "ok   init --check-timers (invalid)"
else
  echo "FAIL init --check-timers (invalid): expected a timer validation error (rc=$rc)" >&2
  printf '%s\n' "$out" >&2
  exit 1
fi

echo "smoke: all checks passed ($bin_dir)"
