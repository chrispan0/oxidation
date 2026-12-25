#!/bin/sh
# Compile the Oxidation Pure SELinux policy (build host only;
# checkpolicy never ships in the rootfs).
#
# Usage: scripts/pure-selinux-build.sh OUTPUT_POLICY_BIN
#
# Concatenates selinux/pure/classes.conf (kernel class/permission
# ABI table) with selinux/pure/policy.conf (the Pure policy) and
# compiles with checkpolicy at policy version 30, which the
# donor kernel (6.12) loads; newer checkpolicy defaults are not
# assumed loadable. Fails closed when checkpolicy is missing:
# shipping an image that claims enforcing without a policy is
# worse than failing the build. The builder's explicit
# OX_PURE_ALLOW_NO_SELINUX_POLICY=1 fallback is the only way
# around this, and it is loud.
set -eu

cd "$(dirname "$0")/.."
OUT=${1:?usage: pure-selinux-build.sh OUTPUT_POLICY_BIN}

if ! command -v checkpolicy >/dev/null 2>&1; then
  echo "FAIL: checkpolicy not found (Fedora: dnf install checkpolicy;" >&2
  echo "Ubuntu: apt-get install checkpolicy). Pure SELinux policy" >&2
  echo "is compiled on the build host; refusing to ship without it." >&2
  exit 1
fi

# No permissive domains, no dontaudit, no booleans: denials must
# stay visible for AVC collection (docs/pure-selinux-gates.md).
if grep -Eq '^[[:space:]]*(permissive|dontaudit|bool)[[:space:]]' \
    selinux/pure/policy.conf; then
  echo "FAIL: selinux/pure/policy.conf contains a permissive domain," >&2
  echo "dontaudit rule or boolean; all three are gate violations." >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
cat selinux/pure/classes.conf selinux/pure/policy.conf > "$TMP/policy.conf"
mkdir -p "$(dirname "$OUT")"
checkpolicy -c 30 -o "$OUT" "$TMP/policy.conf"
echo "selinux: compiled Pure policy -> $OUT ($(stat -c%s "$OUT") bytes, policyvers 30)"
