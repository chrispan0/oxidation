#!/bin/bash
# Verify self-built Rust tools in an Oxidation image (docs/rust-tools.md).
# Usage: scripts/check-rust-tools.sh [image]   (default: localhost/oxidation:dev)
# Runs the checks inside the image; needs podman on the host.
set -euo pipefail
IMAGE="${1:-localhost/oxidation:dev}"
podman run --rm "$IMAGE" sh -eu -c '
fail=0
for b in sudo-rs su-rs visudo-rs starship zoxide btm; do
  if [ -x "/usr/bin/$b" ]; then
    printf "%-10s %s bytes  mode %s\n" "$b" "$(stat -Lc%s "/usr/bin/$b")" "$(stat -Lc%a "/usr/bin/$b")"
  else
    echo "MISSING /usr/bin/$b"; fail=1
  fi
done
# sudo-rs/su-rs must be setuid-root to do anything; visudo-rs must not need it.
for b in sudo-rs su-rs; do
  [ "$(stat -Lc%a "/usr/bin/$b")" = "4755" ] || { echo "BAD MODE $b (want 4755)"; fail=1; }
  [ "$(stat -Lc%u "/usr/bin/$b")" = "0" ] || { echo "BAD OWNER $b (want uid 0 for setuid-root)"; fail=1; }
done
# /usr/bin/sudo IS sudo-rs now (docs/rust-swaps.md); the EL10 C
# original must survive as sudo-c and the sudo package (PAM/sudoers)
# must stay installed.
sudo --version 2>/dev/null | head -1 | grep -qi "sudo-rs" || { echo "FAIL /usr/bin/sudo is not sudo-rs"; fail=1; }
[ "$(stat -c%a /usr/bin/sudo)" = "4755" ] || { echo "BAD MODE /usr/bin/sudo (want 4755)"; fail=1; }
sudo-c --version 2>/dev/null | head -1 | grep -q "Sudo version" || { echo "FAIL sudo-c fallback missing/not C sudo"; fail=1; }
rpm -q sudo >/dev/null || { echo "FAIL sudo package (PAM/sudoers) not installed"; fail=1; }
[ -f /etc/pam.d/sudo ] && [ -f /etc/pam.d/sudo-i ] || { echo "FAIL PAM sudo services missing"; fail=1; }
matchpathcon /usr/bin/sudo 2>/dev/null | grep -q sudo_exec_t || { echo "FAIL sudo fc not sudo_exec_t"; fail=1; }
matchpathcon /usr/bin/su 2>/dev/null | grep -q su_exec_t || { echo "FAIL su fc not su_exec_t"; fail=1; }
sudo -n true || { echo "FAIL root sudo -n true"; fail=1; }
su -c true || { echo "FAIL root su -c true"; fail=1; }
# uutils default for most, GNU cp/mv/rm/df/stdbuf kept, GNU fallback dir.
for b in cat ls head tail sort; do
  [ "$(readlink "/usr/bin/$b")" = "uu_$b" ] || { echo "FAIL /usr/bin/$b not uutils default"; fail=1; }
done
for b in cp mv rm df stdbuf; do
  [ ! -L "/usr/bin/$b" ] || { echo "FAIL /usr/bin/$b should stay GNU"; fail=1; }
done
[ -x /usr/libexec/gnu-coreutils/cat ] || { echo "FAIL GNU fallback dir missing cat"; fail=1; }
# ntpd-rs replaces chrony; python leaf removed; web default, cockpit backup.
rpm -q ntpd-rs >/dev/null || { echo "FAIL ntpd-rs not installed"; fail=1; }
rpm -q chrony >/dev/null 2>&1 && { echo "FAIL chrony still installed"; fail=1; }
grep -q 'time.nrc.ca' /etc/ntpd-rs/ntp.toml || { echo "FAIL ntpd-rs config not time.nrc.ca"; fail=1; }
[ ! -e /usr/bin/python ] || { echo "FAIL /usr/bin/python still present"; fail=1; }
[ -x /usr/bin/python3 ] || { echo "FAIL python3 missing"; fail=1; }
[ "$(systemctl is-enabled oxidation-web.socket 2>/dev/null)" = "enabled" ] || { echo "FAIL oxidation-web.socket not enabled"; fail=1; }
[ "$(systemctl is-enabled cockpit.socket 2>/dev/null)" = "disabled" ] || { echo "FAIL cockpit.socket not disabled (backup)"; fail=1; }
rpm -q cockpit >/dev/null || { echo "FAIL cockpit backup not installed"; fail=1; }
grep -q 'name="cockpit"' /etc/firewalld/zones/public.xml && { echo "FAIL cockpit open in firewall zone"; fail=1; }
echo "rust-swaps image assertions done (fail=$fail)"
echo "--- versions ---"
sudo-rs --version | head -1
su-rs --version | head -1 || true
visudo-rs --version | head -1 || visudo-rs -V | head -1
starship --version | head -1
zoxide --version
btm --version
echo "--- sudoers syntax (read-only check of shipped /etc/sudoers) ---"
visudo -c -f /etc/sudoers || { echo "FAIL visudo (sudo-rs) cannot parse /etc/sudoers"; fail=1; }
exit $fail
'
echo "check-rust-tools: OK ($IMAGE)"
