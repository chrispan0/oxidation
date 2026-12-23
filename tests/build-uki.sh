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
    --output="$UKI_TEST_DIR"/*.efi)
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
# Stub findmnt reports $FAKE_FSTYPE and logs the --target it was asked about.
cat > "$tmp/bin/findmnt" <<'FAKE'
#!/bin/bash
printf '%s\n' "${@: -1}" >> "$FAKE_FINDMNT_LOG"
printf '%s\n' "${FAKE_FSTYPE:-ext4}"
FAKE
# Stub sbverify: exit $FAKE_SBVERIFY_RC (default 0); no real verification.
mkdir -- "$tmp/sbv"
cat > "$tmp/sbv/sbverify" <<'FAKE'
#!/bin/bash
printf '%s\n' "$@" > "$FAKE_SBVERIFY_ARGV"
exit "${FAKE_SBVERIFY_RC:-0}"
FAKE
chmod +x "$tmp/bin/ukify" "$tmp/bin/mkdir" "$tmp/bin/findmnt" "$tmp/sbv/sbverify"
ln -s ukify "$tmp/bin/systemd-ukify"
export FAKE_FINDMNT_LOG="$tmp/findmnt.log" FAKE_SBVERIFY_ARGV="$tmp/sbv-argv"
# Closed PATH so a host sbverify/ukify never leaks in; real tools linked here.
mkdir -- "$tmp/min"
for t in dirname realpath stat grep mv rm sha256sum cat cmp tee ln chmod touch; do
  ln -s "$(command -v "$t")" "$tmp/min/$t"
done
nosbv_path="$tmp/bin:$tmp/min"
export PATH="$tmp/sbv:$nosbv_path"

kernel="$tmp/kernel" initrd="$tmp/initrd" stub="$tmp/stub"
key="$tmp/test-key" cert="$tmp/test-cert" output="$tmp/test.efi"
cmdline="$tmp/cmdline" os_release="$tmp/os-release"
printf '%s\n' 'plain-text fixture' | tee "$kernel" "$initrd" "$stub" "$key" "$cert" "$os_release" >/dev/null
printf '%s\n' 'root=UUID=test ro' > "$cmdline"
chmod 0600 "$key"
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
expect_exit 0 'dry-run does not inspect key permissions' "${base[@]}" "${sign[@]}" \
  --output "$tmp/perm-dry.efi" --dry-run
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

# Broadened secret detection: positives refuse, ordinary options pass.
for assignment in api-key apikey api_key API-Key access-token private-key private_key \
                  secret_key client_secret passphrase auth.token signing-key; do
  expect_exit 2 "dry-run refuses inline $assignment" --cmdline "ro $assignment=fixture"
  printf '%s\n' 'ro' "$assignment=fixture" > "$tmp/cl-secret"
  expect_exit 2 "execute refuses $assignment in cmdline file" "${base[@]}" --execute \
    --cmdline-file "$tmp/cl-secret" --output "$tmp/cl-secret.efi"
done
neg='root=UUID=1234-abcd console=ttyS0,115200 rd.luks.uuid=luks-1234 rd.luks.key=/etc/k ro quiet monkey=1 password_file=/x tokenizer=on'
expect_exit 0 'dry-run accepts ordinary options' --cmdline "$neg"
printf '%s\n' "$neg" > "$tmp/cl-ok"
expect_exit 0 'execute accepts the same options from a file' "${base[@]}" --execute \
  --cmdline-file "$tmp/cl-ok" --output "$tmp/cl-ok.efi"

# Permissive key modes are refused when executing (readable OR writable).
rm -f -- "$FAKE_UKIFY_ARGV"
for mode in 0640 0604 0620 0602 0644 0666; do
  chmod "$mode" "$key"
  expect_exit 2 "execute --sign refuses key mode $mode" "${base[@]}" "${sign[@]}" \
    --execute --cmdline-file "$cmdline" --output "$tmp/perm.efi"
  expect_text "mode $mode diagnostic" 'accessible to group or others' "$tmp/stderr"
done
chmod 0600 "$key"
if [[ ! -e "$tmp/perm.efi" && ! -e "$FAKE_UKIFY_ARGV" ]]; then
  ok 'permissive key refused before ukify ran'
else
  bad 'permissive key refusal built something'
fi

# Empty inputs are refused when executing.
: > "$tmp/empty"
expect_exit 2 'execute refuses empty kernel' --kernel "$tmp/empty" --initrd "$initrd" --stub "$stub" \
  --execute --cmdline-file "$cmdline" --output "$tmp/e.efi"
expect_exit 2 'execute refuses empty initrd' --kernel "$kernel" --initrd "$tmp/empty" --stub "$stub" \
  --execute --cmdline-file "$cmdline" --output "$tmp/e.efi"
expect_exit 2 'execute refuses empty stub' --kernel "$kernel" --initrd "$initrd" --stub "$tmp/empty" \
  --execute --cmdline-file "$cmdline" --output "$tmp/e.efi"
expect_exit 2 'execute refuses empty cmdline file' "${base[@]}" --execute --cmdline-file "$tmp/empty" \
  --output "$tmp/e.efi"
expect_exit 2 'execute refuses empty os-release' "${base[@]}" --execute --cmdline-file "$cmdline" \
  --os-release "$tmp/empty" --output "$tmp/e.efi"
expect_exit 0 'dry-run does not inspect input contents' --kernel "$tmp/empty" --initrd "$tmp/empty" --stub "$tmp/empty"

# Output hazards: dangling symlink and a parent on vfat (ESP-like).
ln -s -- "$tmp/nowhere.efi" "$tmp/dangling.efi"
expect_exit 2 'execute refuses a dangling-symlink output' "${base[@]}" --execute \
  --cmdline-file "$cmdline" --output "$tmp/dangling.efi"
if [[ ! -e "$tmp/nowhere.efi" ]]; then ok 'dangling symlink target not created'; else bad 'wrote through dangling symlink'; fi
: > "$FAKE_FINDMNT_LOG"
FAKE_FSTYPE=vfat expect_exit 2 'execute refuses output whose not-yet-created parent is vfat' "${base[@]}" \
  --execute --cmdline-file "$cmdline" --output "$tmp/newdir/deeper/x.efi"
expect_text 'findmnt probed the nearest existing ancestor' "$tmp" "$FAKE_FINDMNT_LOG"
if [[ ! -e "$tmp/newdir" ]]; then ok 'vfat refusal created no directory'; else bad 'vfat refusal created a directory'; fi

if [[ ! -e "$FAKE_UKIFY_ARGV" && ! -e "$tmp/dry-run" ]]; then
  ok 'dry-runs and refusals created no output directory or ukify argv log'
else
  bad 'a dry-run or refusal wrote an output directory or invoked ukify'
fi

expect_exit 0 'unsigned execute uses fake ukify' "${base[@]}" --execute --output "$output"
expect_text 'unsigned success keeps the NOT-bootable wording' 'NOT bootable under Secure Boot' "$tmp/stdout"
expect_text 'missing cmdline emits a warning' 'WARNING: no kernel command line supplied' "$tmp/stderr"
expect_text 'unsigned artifact created' 'fake UKI' "$output"
unsigned_argv=(--config=/dev/null build "--linux=$kernel" "--initrd=$initrd" "--stub=$stub" "--output=$output")
if cmp -s "$FAKE_UKIFY_ARGV" <(printf '%s\n' "${unsigned_argv[@]}"); then
  ok 'unsigned build passes the expected ukify arguments'
else
  bad 'unexpected unsigned ukify arguments'
fi

signed_output="$tmp/signed.efi"
expect_exit 0 'signed execute uses fake ukify' "${base[@]}" "${sign[@]}" \
  --execute --cmdline-file "$cmdline" --output "$signed_output"
expect_text 'fake signed artifact created' 'fake UKI' "$signed_output"
expect_text 'ukify receives private key flag' "--secureboot-private-key=$key" "$FAKE_UKIFY_ARGV"
expect_text 'ukify receives certificate flag' "--secureboot-certificate=$cert" "$FAKE_UKIFY_ARGV"
expect_text 'ukify receives cmdline file flag' "--cmdline=@$cmdline" "$FAKE_UKIFY_ARGV"
expect_text 'signed success reports sbverify confirmation' 'sbverify confirms' "$tmp/stdout"
expect_text 'sbverify checked the output against the cert' "$cert" "$FAKE_SBVERIFY_ARGV"
expect_text 'sbverify was given the built UKI' "$signed_output" "$FAKE_SBVERIFY_ARGV"


# Signed build must verify; a failed verification never reports success.
bad_output="$tmp/signed-bad.efi"
FAKE_SBVERIFY_RC=1 expect_exit 1 'signed build fails when sbverify fails' "${base[@]}" "${sign[@]}" \
  --execute --cmdline-file "$cmdline" --output "$bad_output"
expect_text 'failed verification is loud' 'signed build FAILED verification' "$tmp/stderr"
if ! grep -Fq 'sbverify confirms' "$tmp/stdout" && [[ ! -e "$bad_output" && -f "$bad_output.unverified" ]]; then
  ok 'unverified output quarantined as .unverified, no success message'
else
  bad 'unverified output not quarantined or success printed'
fi
# A pre-existing quarantine file is never overwritten.
printf "sentinel
" > "$tmp/signed-bad2.efi.unverified"
FAKE_SBVERIFY_RC=1 expect_exit 1 "signed build fails with quarantine collision" "${base[@]}" "${sign[@]}"   --execute --cmdline-file "$cmdline" --output "$tmp/signed-bad2.efi"
if [[ ! -e "$tmp/signed-bad2.efi" ]] && grep -Fxq sentinel "$tmp/signed-bad2.efi.unverified"; then
  ok "quarantine collision removes output, keeps earlier artifact"
else
  bad "quarantine collision overwrote earlier artifact or kept output"
fi
rm -f -- "$FAKE_UKIFY_ARGV"
PATH=$nosbv_path expect_exit 2 'signed execute requires sbverify before building' "${base[@]}" "${sign[@]}" \
  --execute --cmdline-file "$cmdline" --output "$tmp/signed-nosbv.efi"
if [[ ! -e "$FAKE_UKIFY_ARGV" && ! -e "$tmp/signed-nosbv.efi" ]]; then
  ok 'missing sbverify refused before ukify ran'
else
  bad 'ukify ran although sbverify is missing'
fi

expect_exit 0 'sign accepts a public cert path in the repo' "${base[@]}" \
  --execute --sign --key "$key" --cert "$script" --output "$tmp/repo-cert.efi"

printf '\nPASS: %d  FAIL: %d\n' "$pass" "$fail"
(( fail == 0 ))
