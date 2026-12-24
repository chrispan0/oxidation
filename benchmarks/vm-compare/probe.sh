#!/bin/bash
# Guest probe for the VM comparison and A/B runs. Run it inside a booted
# guest (run.py pipes it over SSH; you can also run it by hand):
#
#   ssh user@guest 'bash -s' < probe.sh
#
# Output is plain text. Lines starting with "KV key=value" are parsed
# into the raw JSON by run.py; everything else is kept in the log file
# next to the JSON. Nothing here changes the system. du/rpm sections
# need read access only; a few paths may be unreadable as a normal
# user, and that shows up as missing rows, not a failure.
set +e

echo "== identity =="
echo "KV os_pretty=$(. /etc/os-release; echo "$PRETTY_NAME")"
echo "KV kernel=$(uname -r)"
echo "KV arch=$(uname -m)"

echo
echo "== boot =="
# Full blame and critical-chain, not head -10: the slow unit is not
# always in the first ten, and blame alone does not say whether a unit
# is on the path that delays boot finishing.
echo "KV systemd_analyze=$(systemd-analyze time 2>/dev/null | head -1)"
echo "KV is_system_running=$(systemctl is-system-running 2>/dev/null)"
echo "-- systemd-analyze blame (full) --"
systemd-analyze blame 2>/dev/null
echo "-- systemd-analyze critical-chain (full) --"
systemd-analyze critical-chain 2>/dev/null
echo "-- cloud-init analyze (per-module blame, if cloud-init ran) --"
cloud-init analyze show 2>/dev/null || echo "cloud-init analyze unavailable"
echo "-- failed units --"
systemctl --failed --no-legend 2>/dev/null
echo "KV units_failed=$(systemctl --failed --no-legend 2>/dev/null | wc -l)"
echo "KV services_running=$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | wc -l)"

echo
echo "== memory =="
# crashkernel reservation is invisible in free(1) used/available but
# shrinks MemTotal; record it so idle-RAM gaps can be explained.
echo "KV mem_total_mib=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)"
echo "KV mem_used_mib=$(free -m | awk '/^Mem:/{print $3}')"
echo "KV mem_available_mib=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)"
echo "KV crashkernel=$(grep -o 'crashkernel=[^ ]*' /proc/cmdline || echo none)"
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo
echo "KV rss_sum_mib=$(ps -eo rss= | awk '{s+=$1} END{print int(s/1024)}')"
echo "KV processes=$(ps -e --no-headers | wc -l)"
echo "-- top processes by RSS (KiB, pid, comm) --"
ps -eo rss=,pid=,comm= --sort=-rss | head -25
echo "-- RSS by command name, summed (KiB, comm) --"
ps -eo rss=,comm= | awk '{s[$2]+=$1} END{for (c in s) print s[c], c}' | sort -rn | head -25

echo
echo "== disk =="
echo "KV rootfs_used=$(df -h / | awk 'NR==2{print $3"/"$2" ("$5")"}')"
echo "KV rootfs_used_bytes=$(df -B1 / | awk 'NR==2{print $3}')"
# bootc/composefs root reports a tiny overlay; the real deployment is /sysroot
if [ -d /sysroot/ostree ]; then
  echo "KV sysroot_used=$(df -h /sysroot | awk 'NR==2{print $3"/"$2" ("$5")"}')"
  echo "KV sysroot_used_bytes=$(df -B1 /sysroot | awk 'NR==2{print $3}')"
fi
echo "KV var_used=$(df -h /var | awk 'NR==2{print $3"/"$2" ("$5")"}')"
df -h / /var /sysroot 2>/dev/null
# Where the bytes are. One filesystem only (-x) so /var or /sysroot
# mounts are not double counted; top level first, then the big trees.
echo "-- du: top level of / (MiB, one filesystem) --"
du -x -d 1 -m / 2>/dev/null | sort -rn | head -20
for d in /usr /usr/lib /usr/share /usr/bin /var /etc /boot; do
  [ -d "$d" ] || continue
  echo "-- du: $d (MiB, one filesystem) --"
  du -x -d 1 -m "$d" 2>/dev/null | sort -rn | head -15
done
if [ -d /sysroot/ostree ]; then
  echo "-- du: /sysroot/ostree (MiB, one filesystem) --"
  du -x -d 2 -m /sysroot/ostree 2>/dev/null | sort -rn | head -20
fi

echo
echo "== packages =="
if command -v rpm >/dev/null; then
  echo "KV packages=$(rpm -qa | wc -l)"
  echo "KV package_bytes_total=$(rpm -qa --queryformat '%{SIZE}\n' | awk '{s+=$1} END{print s}')"
  echo "-- largest packages by installed size (bytes, name) --"
  rpm -qa --queryformat '%{SIZE} %{NAME}\n' | sort -rn | head -40
fi
if command -v dpkg-query >/dev/null; then
  echo "KV packages=$(dpkg -l | grep -c '^ii')"
  # dpkg Installed-Size is KiB, unlike rpm SIZE which is bytes.
  echo "KV package_kib_total=$(dpkg-query -W -f='${Installed-Size}\n' | awk '{s+=$1} END{print s}')"
  echo "-- largest packages by installed size (KiB, name) --"
  dpkg-query -W -f='${Installed-Size} ${Package}\n' | sort -rn | head -40
fi

echo
echo "== security posture (as shipped, not tuned) =="
echo "KV selinux=$(getenforce 2>/dev/null || echo n/a)"
echo "KV apparmor=$(aa-status --enabled 2>/dev/null && echo enabled || echo n/a-or-off)"
