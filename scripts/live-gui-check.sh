#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

unit=oxidation-installer-gui.service
unit_file="rootfs/usr/lib/systemd/system/$unit"
preset=rootfs/usr/lib/systemd/system-preset/90-oxidation.preset
gui=crates/oxidation-installer/src/gui.rs

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

for file in "$unit_file" "$preset" "$gui" Containerfile; do
    [[ -f "$file" && -r "$file" ]] || fail "Missing or unreadable file: $file"
done

grep -Fxq 'ConditionKernelCommandLine=oxidation.live=1' "$unit_file" ||
    fail "$unit is missing the oxidation.live=1 boot gate"
printf 'OK: unit requires oxidation.live=1\n'

binds=$(grep -F 'TcpListener::bind' "$gui") || fail "No GUI listener bind found"
[[ "$binds" == *'TcpListener::bind((Ipv4Addr::LOCALHOST, port))'* && "$binds" != *$'\n'* ]] ||
    fail "Expected exactly one GUI listener bound to IPv4 localhost"
printf 'OK: GUI listener binds only to IPv4 localhost\n'

grep -Eq '^[[:space:]]*disable[[:space:]]+oxidation-installer-gui\.service[[:space:]]*$' "$preset" ||
    fail "$preset does not disable $unit"
printf 'OK: preset disables the unit\n'

# Join continued Dockerfile lines before inspecting systemctl commands.
commands=$(sed -e ':join' -e '/\\$/ { N; s/\\\n/ /; b join; }' Containerfile)
if grep -Eq '^[^#]*systemctl[[:space:]]+([^;&|[:space:]]+[[:space:]]+)*enable([[:space:]]+[^;&|[:space:]]+)*[[:space:]]+oxidation-installer-gui(\.service)?([[:space:];&|]|$)' <<< "$commands"; then
    fail "Containerfile enables $unit"
fi
printf 'OK: Containerfile does not enable the unit\n'

image_path=$(awk '
    $1 == "install" && $3 == "target/release/oxidation-installer" && $4 ~ /^\/out\// {
        print substr($4, 5)
    }
' Containerfile)
[[ -n "$image_path" ]] || fail "Containerfile does not install oxidation-installer into /out"
grep -Fxq "ExecStart=$image_path --gui --port 7878" "$unit_file" ||
    fail "$unit ExecStart does not match the Containerfile installer path and GUI port"
printf 'OK: ExecStart uses the installed binary at %s\n' "$image_path"
