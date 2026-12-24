#!/bin/bash
# cis-check.sh - read-only CIS-mapping tripwire for Oxidation OS.
#
# Companion to docs/compliance-cis.md. This is NOT a CIS scanner and
# passing it does not mean CIS compliance or certification; it checks
# the specific items that document maps, so regressions are visible.
#
# Usage:
#   scripts/cis-check.sh [--root DIR] [--strict]
#     --root DIR   inspect an unpacked image root instead of the live
#                  host (live-only checks are skipped)
#     --strict     warnings also cause a non-zero exit
#
# Read-only: no writes, no network, no service changes. Some live
# checks (sshd -T, firewall-cmd) work best as root; without it they
# are reported as SKIP rather than guessed.
#
# Exit: 0 = no FAIL (and no WARN under --strict), 1 = FAIL/WARN,
#       2 = usage error.
set -u

root=/
strict=0
while [ $# -gt 0 ]; do
  case "$1" in
    --root)
      [ $# -ge 2 ] || { echo "cis-check: --root needs a directory" >&2; exit 2; }
      root=$2; shift 2 ;;
    --strict) strict=1; shift ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "cis-check: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -d "$root" ] || { echo "cis-check: not a directory: $root" >&2; exit 2; }
# Normalise: no trailing slash except for "/" itself, so "$root/etc/..."
# never becomes "//etc/...".
[ "$root" != "/" ] && root=${root%/}
live=0
[ "$root" = "/" ] && live=1
prefix=$root
[ "$root" = "/" ] && prefix=""

pass=0 warn=0 fail=0 skip=0
ok()   { printf 'PASS %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf 'FAIL %s\n' "$1"; fail=$((fail + 1)); }
note() { printf 'WARN %s\n' "$1"; warn=$((warn + 1)); }
skip() { printf 'SKIP %s\n' "$1"; skip=$((skip + 1)); }

# has_line <file> <fixed-string>: match on a non-comment line only, so
# a commented-out directive never counts as configured.
has_line() {
  # Complete directive/value: needle must be the whole active line
  # (allowing surrounding whitespace / trailing comment), so
  # "MaxAuthTries 30" does not satisfy "MaxAuthTries 3".
  [ -f "$1" ] || return 1
  awk -v needle="$2" '
    /^[[:space:]]*#/ { next }
    { line=$0; sub(/[[:space:]]+#.*$/, "", line);
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line);
      if (line == needle) found=1 }
    END { exit !found }' "$1" 2>/dev/null
}
# Presence-only variant for known-gap probes (AllowGroups, Banner /).
has_prefix() {
  [ -f "$1" ] && grep -v '^[[:space:]]*#' "$1" 2>/dev/null | grep -qF "$2"
}
# abs_symlink <path>: under --root, an absolute symlink would resolve
# against the reviewing host, not the image; refuse to use it as
# evidence for the image.
abs_symlink() {
  [ "$live" -eq 0 ] && [ -L "$1" ] && case "$(readlink "$1")" in /*) return 0 ;; *) return 1 ;; esac
}
# file_has <path-relative-to-root> <fixed-string> <label>
file_has() {
  if abs_symlink "$prefix$1"; then
    skip "$3 ($1 is an absolute symlink under --root; not host evidence)"
  elif has_line "$prefix$1" "$2"; then
    ok "$3"
  else
    bad "$3 (missing '$2' in $1)"
  fi
}
# file_has_warn: same, but a warning (known gap) instead of a failure.
file_has_warn() {
  if abs_symlink "$prefix$1"; then
    skip "$3 ($1 is an absolute symlink under --root; not host evidence)"
  elif has_line "$prefix$1" "$2" || { case "$2" in AllowGroups|"Banner /") has_prefix "$prefix$1" "$2" ;; *) false ;; esac; }; then
    ok "$3"
  else
    note "$3 (missing '$2' in $1)"
  fi
}
# any_file_has <label> <fixed-string> <relative-path>...
any_file_has() {
  label=$1; needle=$2; shift 2
  for f in "$@"; do
    if has_prefix "$prefix$f" "$needle"; then
      ok "$label"; return
    fi
  done
  note "$label (no '$needle' in: $*)"
}

echo "cis-check: root=$root (read-only; not a CIS compliance verdict)"

# --- 1.6 SELinux -----------------------------------------------------
file_has /etc/selinux/config "SELINUX=enforcing" "1.6 SELinux enforcing in config"
file_has /etc/selinux/config "SELINUXTYPE=targeted" "1.6 SELinux targeted policy"
if [ "$live" -eq 1 ] && command -v getenforce >/dev/null 2>&1; then
  if [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
    ok "1.6 SELinux enforcing at runtime"
  else
    bad "1.6 SELinux runtime mode is $(getenforce 2>/dev/null || echo unknown), not Enforcing"
  fi
else
  skip "1.6 SELinux runtime mode (not a live root or getenforce missing)"
fi

# --- 5.2 SSH ----------------------------------------------------------
sshd_dropin=/etc/ssh/sshd_config.d/01-oxidation.conf
file_has "$sshd_dropin" "PermitRootLogin no" "5.2 sshd: no root login"
file_has "$sshd_dropin" "PasswordAuthentication no" "5.2 sshd: no password auth"
file_has "$sshd_dropin" "KbdInteractiveAuthentication no" "5.2 sshd: no keyboard-interactive auth"
file_has "$sshd_dropin" "AuthenticationMethods publickey" "5.2 sshd: publickey only"
file_has "$sshd_dropin" "MaxAuthTries 3" "5.2 sshd: MaxAuthTries 3"
file_has "$sshd_dropin" "X11Forwarding no" "5.2 sshd: no X11 forwarding"
file_has_warn "$sshd_dropin" "AllowGroups" "5.2 sshd: AllowGroups allow-list (known gap)"
file_has_warn "$sshd_dropin" "LogLevel VERBOSE" "5.2 sshd: LogLevel VERBOSE (known gap)"
file_has_warn "$sshd_dropin" "Banner /" "5.2/1.7 sshd: warning banner (known gap)"
if [ "$live" -eq 1 ] && command -v sshd >/dev/null 2>&1; then
  sshd_t=$(sshd -T 2>/dev/null || true)
  # Connection contexts so Match blocks cannot hide a weaker setting.
  sshd_root=$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)
  sshd_user=$(sshd -T -C user=oxidation,host=localhost,addr=127.0.0.1 2>/dev/null || true)
  [ -n "$sshd_root" ] || sshd_root=$sshd_t
  [ -n "$sshd_user" ] || sshd_user=$sshd_t
  if [ -n "$sshd_t" ]; then
    if grep -qx "passwordauthentication no" <<<"$sshd_user"; then ok "5.2 sshd -T: password auth off (effective)"; else bad "5.2 sshd -T: password auth is not off (effective config differs from drop-in)"; fi
    if grep -qx "permitrootlogin no" <<<"$sshd_root"; then ok "5.2 sshd -T: root login off (effective)"; else bad "5.2 sshd -T: root login is not off (effective config differs from drop-in)"; fi
    for kv in "kbdinteractiveauthentication no" "pubkeyauthentication yes" \
              "authenticationmethods publickey" "x11forwarding no" \
              "allowagentforwarding no" "maxauthtries 3"; do
      if grep -qx "$kv" <<<"$sshd_user" && grep -qx "$kv" <<<"$sshd_root"; then
        ok "5.2 sshd -T: $kv (effective)"
      else
        bad "5.2 sshd -T: expected '$kv' (effective config differs from drop-in)"
      fi
    done
  elif [ "$(id -u)" -eq 0 ]; then
    bad "5.2 sshd -T failed as root (invalid config or missing host keys)"
  else
    skip "5.2 sshd -T effective config (needs root and host keys)"
  fi
else
  skip "5.2 sshd -T effective config (not a live root or sshd missing)"
fi

# --- 3.4 firewalld ----------------------------------------------------
zone=/etc/firewalld/zones/public.xml
if [ -f "$prefix$zone" ]; then
  services=$(grep -oE '<service[[:space:]][^>]*name="[^"]*"' "$prefix$zone" 2>/dev/null | grep -o 'name="[^"]*"' | sort -u | tr '\n' ' ')
  zone_target=$(grep -oE '<zone[^>]*target="[^"]*"' "$prefix$zone" 2>/dev/null | sed -E 's/.*target="([^"]*)".*/\1/' | head -n 1)
  case "$zone_target" in
    ""|default|DROP|REJECT) ok "3.4 firewalld public zone target is not ACCEPT (${zone_target:-default})" ;;
    *) bad "3.4 firewalld public zone target=$zone_target accepts unmatched packets" ;;
  esac
  case "$services" in
    *'name="ssh"'*) ok "3.4 firewalld public zone allows ssh" ;;
    *) note "3.4 firewalld public zone does not list ssh (found: ${services:-none})" ;;
  esac
  case "$services" in
    *'name="cockpit"'*)
      note "3.4 firewalld public zone allows cockpit (documented deviation; remove on untrusted networks)" ;;
  esac
  extra=$(printf '%s\n' "$services" | tr ' ' '\n' | grep -v '^$' \
    | grep -v 'name="ssh"' | grep -v 'name="cockpit"' || true)
  if [ -n "$extra" ]; then
    bad "3.4 firewalld public zone allows unexpected services: $extra"
  else
    ok "3.4 firewalld public zone: no services beyond ssh/cockpit"
  fi
  if grep -v '<!--' "$prefix$zone" 2>/dev/null | grep -qE '<(port|protocol|rule|forward-port|source|icmp-block)[ >]'; then
    bad "3.4 firewalld public zone has port/protocol/rich-rule/source elements beyond ssh/cockpit services"
  else
    ok "3.4 firewalld public zone: no extra port/protocol/rich rules"
  fi
  if grep -q '<forward' "$prefix$zone" 2>/dev/null; then
    bad "3.4 firewalld public zone enables intra-zone forwarding"
  else
    ok "3.4 firewalld public zone: no intra-zone forwarding"
  fi
else
  bad "3.4 firewalld public zone file missing ($zone)"
fi
if [ "$live" -eq 1 ] && command -v firewall-cmd >/dev/null 2>&1; then
  if [ "$(firewall-cmd --state 2>/dev/null || true)" = "running" ]; then
    ok "3.4 firewalld running"
  else
    bad "3.4 firewalld not running (state: $(firewall-cmd --state 2>&1 | head -n 1))"
  fi
else
  skip "3.4 firewalld runtime state (not a live root or firewall-cmd missing)"
fi

# --- 1.5/3.1 sysctl baseline ------------------------------------------
sysctl_file=/usr/lib/sysctl.d/50-oxidation.conf
for kv in "kernel.kptr_restrict = 2" "kernel.dmesg_restrict = 1" \
          "kernel.unprivileged_bpf_disabled = 1" "kernel.yama.ptrace_scope = 1" \
          "kernel.randomize_va_space = 2" "fs.suid_dumpable = 0" \
          "net.ipv4.conf.all.accept_redirects = 0" \
          "net.ipv4.conf.all.accept_source_route = 0" \
          "net.ipv4.tcp_syncookies = 1"; do
  file_has "$sysctl_file" "$kv" "1.5/3.1 sysctl file: $kv"
done
if [ "$live" -eq 1 ] && command -v sysctl >/dev/null 2>&1; then
  for kv in "kernel.kptr_restrict=2" "kernel.dmesg_restrict=1" \
            "kernel.yama.ptrace_scope=1" "net.ipv4.tcp_syncookies=1"; do
    key=${kv%%=*}; want=${kv#*=}
    got=$(sysctl -n "$key" 2>/dev/null || echo "?")
    if [ "$got" = "$want" ]; then
      ok "1.5/3.1 sysctl live: $kv"
    else
      bad "1.5/3.1 sysctl live: $key is $got, want $want"
    fi
  done
else
  skip "1.5/3.1 sysctl live values (not a live root or sysctl missing)"
fi

# --- 4.1/4.2 auditing and logging (known gaps) ------------------------
if [ -e "$prefix/usr/sbin/auditd" ] || [ -e "$prefix/sbin/auditd" ]; then
  ok "4.1 auditd installed"
else
  note "4.1 auditd not found (known gap: auditing not shipped)"
fi
if [ -d "$prefix/etc/audit/rules.d" ] && \
   [ -n "$(find "$prefix/etc/audit/rules.d" -name '*.rules' -size +0c -print -quit 2>/dev/null)" ]; then
  ok "4.1 audit rules present"
else
  note "4.1 no audit rules in /etc/audit/rules.d (known gap)"
fi
journald_storage=""
for jf in "$prefix/etc/systemd/journald.conf" "$prefix"/etc/systemd/journald.conf.d/*.conf; do
  [ -f "$jf" ] || continue
  v=$(awk -F= '/^[[:space:]]*#/ {next} /^[[:space:]]*Storage[[:space:]]*=/ {gsub(/[[:space:]]/,"",$2); val=$2} END{print val}' "$jf" 2>/dev/null)
  [ -n "$v" ] && journald_storage=$v
done
if [ "$journald_storage" = "persistent" ]; then
  ok "4.2 journald persistent storage"
else
  note "4.2 journald Storage=persistent not configured (effective: ${journald_storage:-unset}; known gap)"
fi

# --- 1.3 integrity, 2.1 time sync, 5.3 PAM (known gaps) ---------------
if [ -e "$prefix/usr/sbin/aide" ] || [ -e "$prefix/usr/bin/aide" ]; then
  ok "1.3 AIDE installed"
else
  note "1.3 AIDE not found (known gap: no file-integrity monitoring)"
fi
if [ -e "$prefix/usr/sbin/chronyd" ] || [ -e "$prefix/usr/sbin/ntpd" ] || [ -e "$prefix/usr/bin/ntp-daemon" ]; then
  ok "2.1 time-sync daemon installed (chrony/ntp/ntpd-rs)"
else
  note "2.1 no chronyd/ntpd found (verify base image time sync)"
fi
any_file_has "5.3 pwquality minimum length configured" "minlen" \
  /etc/security/pwquality.conf
any_file_has "5.3 faillock configured" "deny" \
  /etc/security/faillock.conf

# --- 1.2 updates, 5.5 sudo deviation ----------------------------------
any_file_has "1.2 staged auto-reboot explicitly configured" "auto_reboot=" \
  /etc/oxidation/update.conf
if [ -f "$prefix/etc/cloud/cloud.cfg.d/99-oxidation.cfg" ] && \
   grep -qF "NOPASSWD" "$prefix/etc/cloud/cloud.cfg.d/99-oxidation.cfg" 2>/dev/null; then
  note "5.5 cloud-init default user has NOPASSWD sudo (documented deviation; key is root-equivalent)"
else
  ok "5.5 no NOPASSWD sudo in shipped cloud-init defaults"
fi
file_has /etc/cloud/cloud.cfg.d/99-oxidation.cfg "ssh_pwauth: false" \
  "5.4 cloud-init: ssh password auth off"
file_has /etc/cloud/cloud.cfg.d/99-oxidation.cfg "disable_root: true" \
  "5.4 cloud-init: root login disabled"

# --- 1.7 banner, 1.9 crypto policy ------------------------------------
if [ -s "$prefix/etc/issue" ] || [ -s "$prefix/etc/issue.net" ]; then
  ok "1.7 /etc/issue banner present"
else
  note "1.7 no /etc/issue banner (known gap)"
fi
if [ -f "$prefix/etc/crypto-policies/config" ]; then
  ok "1.9 crypto policy set to: $(head -n 1 "$prefix/etc/crypto-policies/config" 2>/dev/null)"
else
  note "1.9 no /etc/crypto-policies/config (base default, unverified)"
fi

# --- 6.1 file permissions ----------------------------------------------
for spec in "/etc/passwd 644" "/etc/shadow 0" "/etc/group 644" "/etc/gshadow 0"; do
  f=${spec% *}; want=${spec#* }
  if [ -e "$prefix$f" ]; then
    mode=$(stat -c '%a' "$prefix$f" 2>/dev/null || echo "?")
    owner=$(stat -c '%U' "$prefix$f" 2>/dev/null || echo "?")
    if [ "$owner" != "root" ]; then
      bad "6.1 $f owned by $owner, want root"
    fi
    # shadow/gshadow: 0, 400 and 600 are all seen in the wild; CIS
    # wants root-only, so accept any mode with no group/other access
    # beyond read for group shadow on some distros -> warn, not fail.
    if [ "$want" = "0" ]; then
      case "$mode" in
        0|400|600) ok "6.1 $f mode $mode (root-only)" ;;
        640) note "6.1 $f mode 640 (group-readable; CIS prefers root-only)" ;;
        *) bad "6.1 $f mode $mode (want root-only)" ;;
      esac
    elif [ "$mode" = "$want" ]; then
      ok "6.1 $f mode $mode"
    else
      note "6.1 $f mode $mode (CIS expects $want)"
    fi
  elif [ "$live" -eq 1 ]; then
    bad "6.1 $f missing on live host"
  else
    skip "6.1 $f (not present under $root)"
  fi
done

# --- 1.1 mount options (live only) -------------------------------------
if [ "$live" -eq 1 ] && [ -r /proc/mounts ]; then
  for spec in "/tmp nodev nosuid noexec" "/var/tmp nodev nosuid noexec" "/home nodev nosuid"; do
    mnt=${spec%% *}; want_opts=${spec#* }
    line=$(awk -v m="$mnt" '$2 == m {print $4; exit}' /proc/mounts)
    if [ -z "$line" ]; then
      note "1.1 $mnt is not a separate mount (known gap)"
    else
      missing=""
      # shellcheck disable=SC2086 # want_opts is a fixed word list above
      for opt in $want_opts; do
        case ",$line," in *",$opt,"*) ;; *) missing="$missing $opt" ;; esac
      done
      if [ -n "$missing" ]; then
        note "1.1 $mnt mounted without:$missing (options: $line)"
      else
        ok "1.1 $mnt mounted with: $want_opts"
      fi
    fi
  done
else
  skip "1.1 mount options (live host only)"
fi

echo "cis-check: $pass pass, $warn warn, $fail fail, $skip skip"
echo "cis-check: warnings marked 'known gap'/'deviation' match docs/compliance-cis.md"
if [ "$fail" -gt 0 ]; then exit 1; fi
if [ "$strict" -eq 1 ] && [ "$warn" -gt 0 ]; then exit 1; fi
exit 0
