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
    printf "%-10s %s bytes  mode %s\n" "$b" "$(stat -c%s "/usr/bin/$b")" "$(stat -c%a "/usr/bin/$b")"
  else
    echo "MISSING /usr/bin/$b"; fail=1
  fi
done
# sudo-rs/su-rs must be setuid-root to do anything; visudo-rs must not need it.
for b in sudo-rs su-rs; do
  [ "$(stat -c%a "/usr/bin/$b")" = "4755" ] || { echo "BAD MODE $b (want 4755)"; fail=1; }
  [ "$(stat -c%u "/usr/bin/$b")" = "0" ] || { echo "BAD OWNER $b (want uid 0 for setuid-root)"; fail=1; }
done
# /usr/bin/sudo must still be the EL10 original, NOT sudo-rs (SELinux/PAM gate).
if sudo_pkg=$(rpm -qf /usr/bin/sudo 2>/dev/null); then
  # Ownership alone does not prove the file: verify digest/metadata.
  if rpm -V "$sudo_pkg" 2>/dev/null | grep -E "(^| )/usr/bin/sudo$" >/dev/null; then
    echo "WARNING: /usr/bin/sudo differs from $sudo_pkg (rpm -V) - was it replaced?"; fail=1
  else
    echo "sudo: $sudo_pkg (original, rpm -V clean, as intended)"
  fi
else
  echo "WARNING: /usr/bin/sudo is not rpm-owned - was it replaced?"; fail=1
fi
echo "--- versions ---"
sudo-rs --version | head -1
su-rs --version | head -1 || true
visudo-rs --version | head -1 || visudo-rs -V | head -1
starship --version | head -1
zoxide --version
btm --version
echo "--- sudoers syntax (read-only check of shipped /etc/sudoers) ---"
visudo-rs -c -f /etc/sudoers || echo "visudo-rs check failed (investigate before any promotion)"
exit $fail
'
echo "check-rust-tools: OK ($IMAGE)"
