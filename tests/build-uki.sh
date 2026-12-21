#!/bin/bash
# Exercise build-uki with plain-text fixtures and a fake ukify.
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
script="$repo/scripts/build-uki.sh"
tmp=$(mktemp -d /tmp/oxidation-build-uki.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT

mkdir -- "$tmp/bin"
export FAKE_UKIFY_ARGV="$tmp/argv" UKI_TEST_DIR="$tmp"
UKI_TEST_MKDIR=$(command -v mkdir)
export UKI_TEST_MKDIR
cat > "$tmp/bin/ukify" <<'FAKE'
#!/bin/bash
set -euo pipefail

printf '%s\n' "$@" > "$FAKE_UKIFY_ARGV"
for arg in "$@"; do
  case "$arg" in
    --output="$UKI_TEST_DIR/test.efi"|--output="$UKI_TEST_DIR/signed.efi"|--output="$UKI_TEST_DIR/repo-cert.efi")
      printf '%s\n' 'fake UKI' > "${arg#--output=}"
      exit 0
      ;;
  esac
done
exit 1
FAKE
# If an ESP guard regresses, prevent the builder from creating directories there.
cat > "$tmp/bin/mkdir" <<'FAKE'
#!/bin/bash
set -euo pipefail

case "${!#}" in
  "$UKI_TEST_DIR") exec "$UKI_TEST_MKDIR" "$@" ;;
esac
exit 1
FAKE
chmod +x "$tmp/bin/ukify" "$tmp/bin/mkdir"
ln -s ukify "$tmp/bin/systemd-ukify"
export PATH="$tmp/bin:$PATH"

kernel="$tmp/kernel" initrd="$tmp/initrd" stub="$tmp/stub"
key="$tmp/test-key" cert="$tmp/test-cert" output="$tmp/test.efi"
cmdline="$tmp/cmdline" os_release="$tmp/os-release"
printf '%s\n' 'plain-text fixture' | tee "$kernel" "$initrd" "$stub" "$key" "$cert" "$os_release" >/dev/null
printf '%s\n' 'root=UUID=test ro' > "$cmdline"
chmod 0644 "$key"
base=(--kernel "$kernel" --initrd "$initrd" --stub "$stub")
sign=(--sign --key "$key" --cert "$cert")

pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'PASS - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$1" >&2; }
expect_exit() {
  local want=$1 label=$2 status=0
  shift 2
  "$script" "$@" > "$tmp/stdout" 2> "$tmp/stderr" || status=$?
  if [[ "$status" == "$want" ]]; then
    ok "$label"
  else
    bad "$label (expected exit $want, got $status)"
    cat "$tmp/stdout" "$tmp/stderr" >&2
  fi
}
expect_text() {
  local label=$1 value=$2 file=$3
  if grep -Fq -- "$value" "$file"; then
    ok "$label"
  else
    bad "$label (missing $value)"
  fi
}

expect_exit 0 'default dry-run' "${base[@]}" --output "$tmp/dry-run/artifact.efi"
expect_exit 0 'dry-run accepts nonexistent key, cert, and cmdline paths' --dry-run \
  --sign --key "$tmp/missing-key" --cert "$tmp/missing-cert" --cmdline-file "$tmp/missing-cmdline"

printf '%s\n' 'root=UUID=test ro' 'rd.Token=fixture-value' > "$tmp/secret-cmdline"
expect_exit 0 'dry-run skips secret check in cmdline files' "${base[@]}" --cmdline-file "$tmp/secret-cmdline"

ln -s -- "$kernel" "$tmp/kernel-symlink"
ln -- "$initrd" "$tmp/initrd-hardlink"
ln -- "$key" "$tmp/key-hardlink"
ln -s -- "$script" "$tmp/repo-key-link"
ln -s -- /boot/EFI "$tmp/esp-link"

expect_exit 2 'dry-run refuses identical missing paths' --kernel "$tmp/missing" --output "$tmp/missing"
expect_exit 2 'kernel cannot be the output' "${base[@]}" --execute --output "$kernel"
expect_exit 2 'symlink output alias refused' "${base[@]}" --execute --output "$tmp/kernel-symlink"
expect_exit 2 'hardlink output alias refused' "${base[@]}" --execute --output "$tmp/initrd-hardlink"
expect_exit 2 'dry-run detects an existing file alias' "${base[@]}" --output "$tmp/kernel-symlink"
expect_exit 2 'stub cannot be the output' "${base[@]}" --output "$stub"
expect_exit 2 'cmdline file cannot be the output' "${base[@]}" --cmdline-file "$cmdline" --output "$cmdline"
expect_exit 2 'os-release cannot be the output' "${base[@]}" --os-release "$os_release" --output "$os_release"
expect_exit 2 'signing key cannot be the output' "${sign[@]}" --output "$key"
expect_exit 2 'certificate cannot be the output' "${sign[@]}" --output "$cert"
expect_exit 2 'directory output refused' --output "$tmp"
for esp in /boot/efi /efi /boot/EFI /boot//eFi "$tmp/esp-link"; do
  expect_exit 2 "execute refuses ESP output through $esp" "${base[@]}" --execute --output "$esp/artifact.efi"
done
expect_exit 0 'dry-run permits planning an ESP path' --output /boot/EFI/artifact.efi

expect_exit 2 'execute then dry-run conflicts' --execute --dry-run
expect_exit 2 'dry-run then execute conflicts' --dry-run --execute
for option in --kernel --initrd --stub --cmdline --cmdline-file --os-release --output --key --cert; do
  expect_exit 2 "duplicate $option refused" "$option" first "$option" second
  expect_text "diagnostic identifies duplicate $option" "duplicate option: $option" "$tmp/stderr"
done
for flag in --sign --execute --dry-run; do
  expect_exit 2 "duplicate $flag refused" "$flag" "$flag"
  expect_text "diagnostic identifies duplicate $flag" "duplicate option: $flag" "$tmp/stderr"
done
expect_exit 2 'sign without key and cert refused' --sign
expect_exit 2 'sign without cert refused' --sign --key "$key"
expect_exit 2 'sign without key refused' --sign --cert "$cert"
expect_exit 2 'sign refuses key and cert aliases' "${base[@]}" --execute --sign --key "$key" --cert "$tmp/key-hardlink"
# The existing script is a plain-text stand-in for a forbidden repo key.
expect_exit 2 'sign refuses a key path in the repo' "${base[@]}" --execute --sign --key "$script" --cert "$cert"
expect_exit 2 'sign refuses an external symlink to a key in the repo' "${base[@]}" --execute \
  --sign --key "$tmp/repo-key-link" --cert "$cert"

for assignment in PASSWORD passwd Secret token; do
  expect_exit 2 "dry-run refuses inline $assignment assignment" --cmdline "ro $assignment=fixture-value"
done
expect_exit 2 'execute refuses a secret on a later line of the cmdline file' "${base[@]}" \
  --execute --cmdline-file "$tmp/secret-cmdline"
expect_exit 2 'execute checks cmdline files passed as @path' "${base[@]}" \
  --execute --cmdline "@$tmp/secret-cmdline"
if [[ ! -e "$FAKE_UKIFY_ARGV" && ! -e "$tmp/dry-run" ]]; then
  ok 'dry-runs and refusals created no output directory or ukify argv log'
else
  bad 'a dry-run or refusal wrote an output directory or invoked ukify'
fi

expect_exit 0 'unsigned execute uses fake ukify' "${base[@]}" --execute --output "$output"
expect_text 'missing cmdline emits a warning' 'WARNING: no kernel command line supplied' "$tmp/stderr"
expect_text 'unsigned artifact created' 'fake UKI' "$output"
unsigned_argv=(build "--linux=$kernel" "--initrd=$initrd" "--stub=$stub" "--output=$output")
if cmp -s "$FAKE_UKIFY_ARGV" <(printf '%s\n' "${unsigned_argv[@]}"); then
  ok 'unsigned build passes the expected ukify arguments'
else
  bad 'unexpected unsigned ukify arguments'
fi

signed_output="$tmp/signed.efi"
expect_exit 0 'signed execute uses fake ukify' "${base[@]}" "${sign[@]}" \
  --execute --cmdline-file "$cmdline" --output "$signed_output"
expect_text 'readable key emits a warning' 'WARNING: signing key is readable by group or others' "$tmp/stderr"
expect_text 'fake signed artifact created' 'fake UKI' "$signed_output"
expect_text 'ukify receives private key flag' "--secureboot-private-key=$key" "$FAKE_UKIFY_ARGV"
expect_text 'ukify receives certificate flag' "--secureboot-certificate=$cert" "$FAKE_UKIFY_ARGV"
expect_text 'ukify receives cmdline file flag' "--cmdline=@$cmdline" "$FAKE_UKIFY_ARGV"

expect_exit 0 'sign accepts a public cert path in the repo' "${base[@]}" \
  --execute --sign --key "$key" --cert "$script" --output "$tmp/repo-cert.efi"

printf '\nPASS: %d  FAIL: %d\n' "$pass" "$fail"
(( fail == 0 ))
