#!/usr/bin/env bash
# Guard tests for scripts/build-qcow2.sh and build-qcow2-arm64.sh
# with fake podman/df: no root, no conversion, no boot. The scripts
# run from a temp copy so a dry run writing output/ would be caught.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tree/scripts" "$tmp/bin"
cp scripts/build-qcow2.sh scripts/build-qcow2-arm64.sh scripts/artifact-lib.sh "$tmp/tree/scripts/"

# Supply a fixed HEAD in the disposable script copies without a commit.
export FAKE_HEAD=0123456789012345678901234567890123456789
cat > "$tmp/bin/git" <<'FAKE'
#!/bin/bash
case "$*" in
  '-c safe.directory='*' rev-parse --verify HEAD') echo "$FAKE_HEAD" ;;
  *) exit 99 ;;
esac
FAKE
cat > "$tmp/bin/podman" <<'FAKE'
#!/bin/bash
# Fake podman: FAKE_EXISTS, FAKE_ARCH, FAKE_CREATED and FAKE_REVISION drive guards.
if [ "$1 $2" = "image exists" ]; then exit "${FAKE_EXISTS:-0}"; fi
if [ "$1 $2" = "image inspect" ]; then
  case "$*" in
    *'{{index .Config.Labels "org.opencontainers.image.revision"}}') echo "${FAKE_REVISION:-}" ;;
    *Architecture*) echo "${FAKE_ARCH:-amd64}" ;;
    *Created*) echo "${FAKE_CREATED:-}" ;;
    *Id*) echo "sha256:fakeid" ;;
  esac
  exit 0
fi
if [ "$1" = run ]; then
  case "${FAKE_BUILD:-ok}" in fail) exit 1 ;; noop) exit 0 ;; esac
  prev=""; out=""
  for a in "$@"; do case "$prev:$a" in -v:*:/output) out=${a%:/output} ;; esac; prev=$a; done
  [ -z "${FAKE_CFG_COPY:-}" ] || cp "$out/config.toml" "$FAKE_CFG_COPY"
  case "$*" in *anaconda-iso*) f=$out/bootiso/install.iso ;; *) f=$out/qcow2/disk.qcow2 ;; esac
  mkdir -p "$(dirname "$f")"
  echo "fake image $RANDOM $$ $(date +%s%N)" > "$f.new" && mv -f "$f.new" "$f"
  exit 0
fi
echo "fake podman: unexpected call: $*" >&2
exit 99
FAKE
cat > "$tmp/bin/df" <<'FAKE'
#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/fake 100000000 0 ${FAKE_FREE_KB:-100000000} 0% /"
FAKE
chmod +x "$tmp/bin/git" "$tmp/bin/podman" "$tmp/bin/df"

fresh=$(date -u -d '1 hour ago' '+%Y-%m-%d %H:%M:%S +0000 UTC')
stale=$(date -u -d '3 days ago' '+%Y-%m-%d %H:%M:%S +0000 UTC')
future=$(date -u -d '3 days' '+%Y-%m-%d %H:%M:%S +0000 UTC')
pass=0 fail=0

# check <label> <want-rc> <script> [args...]  (FAKE_* set by caller)
check() {
  local label="$1" want="$2" script="$3"; shift 3
  local rc=0
  PATH="$tmp/bin:$PATH" "$tmp/tree/scripts/$script" "$@" \
    >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ]; then
    pass=$((pass + 1))
  else
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"
    fail=$((fail + 1))
  fi
}

unset OX_QCOW2_SSH_PUBKEY_FILE FAKE_REVISION
export FAKE_EXISTS=0 FAKE_FREE_KB=100000000
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "x86 dry-run fresh" 0 build-qcow2.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "x86 wrong arch" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED="$stale" FAKE_REVISION="$FAKE_HEAD" check "x86 stale with matching revision accepted" 0 build-qcow2.sh --dry-run
FAKE_CREATED="$stale" FAKE_REVISION=abcdef check "x86 stale with mismatched revision refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED="$stale" FAKE_REVISION=unknown check "x86 stale with unknown revision refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED="$stale" FAKE_REVISION="$FAKE_HEAD-dirty" check "x86 stale with dirty revision refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED="$future" FAKE_REVISION="$FAKE_HEAD" check "x86 future with matching revision refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED=now FAKE_REVISION="$FAKE_HEAD" check "x86 invalid Created with matching revision refused" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale allowed" 0 build-qcow2.sh --dry-run --allow-stale
FAKE_CREATED="$(date -u -d '24 hours 30 minutes ago' '+%Y-%m-%d %H:%M:%S +0000 UTC')" \
  check "x86 age just over 24h refused" 2 build-qcow2.sh --dry-run
FAKE_CREATED="$(date -u -d '10 minutes' '+%Y-%m-%d %H:%M:%S +0000 UTC')" \
  check "x86 near-future image refused" 2 build-qcow2.sh --dry-run --allow-stale
FAKE_CREATED="now" check "x86 invalid Created refused even with override" 2 build-qcow2.sh --dry-run --allow-stale
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "arm64 dry-run fresh" 0 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "arm64 wrong arch" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$stale" check "arm64 stale refused" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$future" check "x86 future-dated refused" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$future" check "x86 future-dated refused with --allow-stale" 2 build-qcow2.sh --dry-run --allow-stale
FAKE_ARCH=arm64 FAKE_CREATED="$future" check "arm64 future-dated refused" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$future" check "arm64 future-dated refused with --allow-stale" 2 build-qcow2-arm64.sh --dry-run --allow-stale
FAKE_EXISTS=1 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "missing image" 2 build-qcow2.sh --dry-run
export FAKE_EXISTS=0
FAKE_FREE_KB=1048576 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "low disk" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "unknown flag" 2 build-qcow2.sh --bogus
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "help" 0 build-qcow2.sh --help

ssh-keygen -q -t ed25519 -N '' -C 'throwaway "comment"' -f "$tmp/test-key"
fingerprint=$(ssh-keygen -l -E sha256 -f "$tmp/test-key.pub" | awk '{print $2}')
read -r key_type key_blob _ < "$tmp/test-key.pub"
export FAKE_ARCH=amd64 FAKE_CREATED="$fresh"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/test-key.pub" check "SSH public key accepted" 0 build-qcow2.sh --dry-run
if grep -qF "SSH key fingerprint: $fingerprint" "$tmp/out" &&
   grep -qF 'test artifact. Do not publish' "$tmp/out" &&
   ! grep -qF -e "$key_blob" -e 'throwaway "comment"' "$tmp/out"; then
  pass=$((pass + 1))
else
  echo "FAIL dry-run key output should show only the fingerprint and artifact warning"
  fail=$((fail + 1))
fi
printf '%s %s' "$key_type" "$key_blob" > "$tmp/no-newline.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/no-newline.pub" check "SSH key without final newline" 0 build-qcow2.sh --dry-run
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/missing.pub" check "missing public key" 2 build-qcow2.sh --dry-run
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/test-key" check "private key refused" 2 build-qcow2.sh --dry-run
if grep -qF 'OPENSSH PRIVATE KEY' "$tmp/out"; then
  echo "FAIL private key header appeared in output"
  fail=$((fail + 1))
fi
cat "$tmp/test-key.pub" "$tmp/test-key.pub" > "$tmp/multiline.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/multiline.pub" check "multiple public keys refused" 2 build-qcow2.sh --dry-run
printf '%s %s\n\n' "$key_type" "$key_blob" > "$tmp/blank-line.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/blank-line.pub" check "extra blank line refused" 2 build-qcow2.sh --dry-run
printf 'ssh-unknown %s\n' "$key_blob" > "$tmp/unknown.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/unknown.pub" check "unrecognized key type refused" 2 build-qcow2.sh --dry-run
printf '%s AAAA\n' "$key_type" > "$tmp/malformed.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/malformed.pub" check "malformed key blob refused" 2 build-qcow2.sh --dry-run
printf '%s %s\0\n' "$key_type" "$key_blob" > "$tmp/nul.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/nul.pub" check "NUL byte refused" 2 build-qcow2.sh --dry-run

# --help: usage printed, no code leaked, exit 0, nothing written.
cp scripts/build-iso.sh "$tmp/tree/scripts/"
for s in build-qcow2.sh build-qcow2-arm64.sh build-iso.sh; do
  before=$(cd "$tmp/tree" && find . | sort)
  rc=0; PATH="$tmp/bin:$PATH" "$tmp/tree/scripts/$s" --help >"$tmp/out" 2>&1 || rc=$?
  after=$(cd "$tmp/tree" && find . | sort)
  if [ "$rc" -eq 0 ] && grep -qi 'usage' "$tmp/out" &&
     ! grep -qF 'set -euo pipefail' "$tmp/out" && [ "$before" = "$after" ]; then
    pass=$((pass + 1))
  else
    echo "FAIL $s --help: rc=$rc"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  fi
done

if [ -e "$tmp/tree/output" ] || [ -e "$tmp/tree/output-arm64" ]; then
  echo "FAIL dry run wrote output directories"; fail=$((fail + 1))
else
  pass=$((pass + 1))
fi


# --- real-build paths with a fake podman (no root) ---
# assert <label> <cmd...>: pass when the command succeeds.
assert() { local l=$1; shift; if "$@"; then pass=$((pass + 1)); else echo "FAIL $l"; tail -n 4 "$tmp/bout" 2> /dev/null | sed 's/^/    /'; fail=$((fail + 1)); fi; }
assert_not() { local l=$1; shift; if "$@"; then echo "FAIL $l"; fail=$((fail + 1)); else pass=$((pass + 1)); fi; }

# Call the shared guard directly to verify callers can still omit revision args.
. scripts/artifact-lib.sh
assert_not "guard without revision arguments refuses stale image" art_image_age_guard "$stale" 0 fake-image
assert "guard without revision arguments accepts explicit override" art_image_age_guard "$stale" 1 fake-image

mkdir -p "$tmp/t2/scripts" "$tmp/t2/.git"
cp scripts/build-qcow2.sh scripts/build-iso.sh scripts/artifact-lib.sh "$tmp/t2/scripts/"
# build-iso.sh rebrands before checksum/manifest; the fixture ISO is
# a placeholder, so stub the rebrand with a copy (real rebrand is
# covered in tests/rootless-iso-check.sh).
# shellcheck disable=SC2016 # literal $1/$2 in the stub script, no expansion intended
printf '#!/bin/bash\nset -euo pipefail\ncp -- "$1" "$2"\n' > "$tmp/t2/scripts/rebrand-iso.sh"
chmod +x "$tmp/t2/scripts/rebrand-iso.sh"
# Neutralize the root guard only in these disposable copies. PATH still
# points at fake Podman for every invocation of either copy.
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
sed -i 's/\$EUID -ne 0/0 -ne 0/g' "$tmp/t2/scripts/"build-{qcow2,iso}.sh
export FAKE_ARCH=amd64
printf '#!/bin/bash\nexit 0\n' > "$tmp/bin/qemu-img"; chmod +x "$tmp/bin/qemu-img"
field() { sed -n "s/^$2=//p" "$1" | tail -n 1; }
verify() { bash -c '. "$1"; art_verify "$2" "$3" 24' _ "$tmp/t2/scripts/artifact-lib.sh" "$@" > "$tmp/vout" 2>&1; }
build() { FAKE_CREATED="${FAKE_CREATED:-$fresh}" PATH="$tmp/bin:$PATH" "$tmp/t2/scripts/$1" "${@:2}" > "$tmp/bout" 2>&1; }
o="$tmp/t2/output/qcow2"

# qcow2: success writes disk, hash, manifest with sha256/size/format, and no config.toml or marker.
assert "qcow2 real build ok" build build-qcow2.sh
assert "qcow2 sha256 file matches manifest" test "$(awk '{print $1}' "$o/disk.qcow2.sha256")" = "$(field "$o/manifest.txt" sha256)"
assert "qcow2 manifest size_bytes" test "$(field "$o/manifest.txt" size_bytes)" = "$(stat -c %s "$o/disk.qcow2")"
assert "qcow2 manifest format+boot_tested" test "$(field "$o/manifest.txt" format)/$(field "$o/manifest.txt" boot_tested)" = "qcow2/no"
assert "qcow2 no BUILD-INCOMPLETE after success" test ! -e "$o/BUILD-INCOMPLETE.txt"
assert "qcow2 no lingering config.toml" test ! -e "$tmp/t2/output/config.toml"
assert "qcow2 artifact verifies" verify "$o" disk.qcow2
first_sha=$(field "$o/manifest.txt" sha256)

# qcow2 with an embedded public key: config.toml is 0600 + labelled while it exists, removed after; no key blob in manifest.
cfg_copy="$tmp/cfg.copy"
FAKE_CFG_COPY="$cfg_copy" OX_QCOW2_SSH_PUBKEY_FILE="$tmp/test-key.pub" assert "qcow2 keyed build ok" build build-qcow2.sh
assert "qcow2 keyed config.toml permissions are 0600" test "$(stat -c %a "$cfg_copy")" = 600
assert "qcow2 keyed config.toml labelled TEST ARTIFACT" grep -q 'TEST ARTIFACT' "$cfg_copy"
assert "qcow2 keyed config.toml carried the public key" grep -qF "$key_blob" "$cfg_copy"
assert "qcow2 keyed config.toml carries scoped bootc-status sudoers drop-in" grep -qF 'path = "/etc/sudoers.d/oxidation-bootc-status"' "$cfg_copy"
assert "qcow2 keyed sudoers scope is bootc status only" grep -qF 'oxidation ALL=(root) NOPASSWD: /usr/bin/bootc status --json' "$cfg_copy"
assert "qcow2 keyed config.toml removed after build" test ! -e "$tmp/t2/output/config.toml"
assert "qcow2 keyed manifest has fingerprint, no key blob" test "$(field "$o/manifest.txt" ssh_key_fingerprint)" = "$fingerprint" -a "$(grep -cF "$key_blob" "$o/manifest.txt")" = 0
assert "qcow2 keyed artifact verifies" verify "$o" disk.qcow2
assert "qcow2 rebuild regenerated hash" test "$(field "$o/manifest.txt" sha256)" != "$first_sha"

# qcow2 without a key: no sudoers drop-in either (test-artifact only).
FAKE_CFG_COPY="$cfg_copy" assert "qcow2 unkeyed rebuild ok" build build-qcow2.sh
assert "qcow2 unkeyed config.toml has no sudoers drop-in" test "$(grep -c sudoers "$cfg_copy")" = 0
assert "qcow2 unkeyed config.toml has no key" test "$(grep -c '^key =' "$cfg_copy")" = 0

# qcow2: failed rebuild leaves the old artifact (kept) but marked untrusted.
cp "$o/disk.qcow2" "$tmp/old.qcow2"
FAKE_BUILD=fail assert_not "qcow2 failed rebuild exits nonzero" build build-qcow2.sh
assert "qcow2 failed rebuild keeps old disk" cmp -s "$o/disk.qcow2" "$tmp/old.qcow2"
assert "qcow2 failed rebuild leaves BUILD-INCOMPLETE" test -s "$o/BUILD-INCOMPLETE.txt"
assert_not "qcow2 old artifact no longer verifies" verify "$o" disk.qcow2
assert "qcow2 verify names the marker" grep -q 'BUILD-INCOMPLETE' "$tmp/vout"
assert "qcow2 failed rebuild removes transient config.toml" test ! -e "$tmp/t2/output/config.toml"
# qcow2: builder exits 0 but leaves the old disk unchanged: still a failure.
FAKE_BUILD=noop assert_not "qcow2 unchanged-disk rebuild fails" build build-qcow2.sh
assert "qcow2 unchanged-disk names the cause" grep -q 'unchanged by this build' "$tmp/bout"
assert "qcow2 unchanged-disk keeps marker" test -s "$o/BUILD-INCOMPLETE.txt"
assert "qcow2 good rebuild clears marker and verifies" build build-qcow2.sh
assert "qcow2 marker cleared" test ! -e "$o/BUILD-INCOMPLETE.txt"
assert "qcow2 verifies again" verify "$o" disk.qcow2

# ISO: staleness, future, success manifest, no kickstart leakage, failed/noop rebuild.
i="$tmp/t2/output/bootiso"
FAKE_CREATED="$stale" assert_not "iso stale image refused" build build-iso.sh
assert "iso stale refusal says so" grep -q '>24h' "$tmp/bout"
FAKE_CREATED="$stale" FAKE_REVISION="$FAKE_HEAD" assert "iso stale with matching revision accepted" build build-iso.sh
assert "iso reports that matching HEAD overrides age" grep -qF "Image revision $FAKE_HEAD matches HEAD. Ignoring cache-hit Created age." "$tmp/bout"
FAKE_CREATED="$stale" assert "iso stale allowed with --allow-stale" build build-iso.sh --allow-stale
rm -rf "$tmp/t2/output"
FAKE_CREATED="$future" assert_not "iso future image refused" build build-iso.sh --allow-stale
assert "iso future refusal says so" grep -q 'future' "$tmp/bout"
printf 'text\n# SECRETMARK-do-not-leak\nrootpw --lock\n' > "$tmp/test.ks"
assert "iso real build ok" build build-iso.sh --kickstart "$tmp/test.ks"
assert "iso sha256 file matches manifest" test "$(awk '{print $1}' "$i/install.iso.sha256")" = "$(field "$i/manifest.txt" sha256)"
for k in image image_id arch image_created builder git_rev built_utc sha256 size_bytes boot_tested mode; do
  assert "iso manifest has $k" grep -q "^$k=." "$i/manifest.txt"
done
assert "iso manifest mode=kickstart, boot_tested=no" test "$(field "$i/manifest.txt" mode)/$(field "$i/manifest.txt" boot_tested)" = "kickstart/no"
assert_not "iso manifest leaks no kickstart contents" grep -q 'SECRETMARK\|rootpw' "$i/manifest.txt"
assert "iso artifact verifies" verify "$i" install.iso
cp "$i/install.iso" "$tmp/old.iso"
FAKE_BUILD=fail assert_not "iso failed rebuild exits nonzero" build build-iso.sh
assert "iso failed rebuild keeps old ISO" cmp -s "$i/install.iso" "$tmp/old.iso"
assert_not "iso old artifact no longer verifies" verify "$i" install.iso
FAKE_BUILD=noop assert_not "iso unchanged rebuild fails" build build-iso.sh
assert "iso good rebuild clears marker" build build-iso.sh
assert "iso verifies after good rebuild" verify "$i" install.iso
# A failed ownership handoff must keep the artifact marked incomplete.
cat > "$tmp/bin/chown" <<'FAKE'
#!/bin/bash
printf '%s\n' "$@" > "${FAKE_CHOWN_LOG:?}"
exit 1
FAKE
chmod +x "$tmp/bin/chown"
for spec in qcow2:disk.qcow2 iso:install.iso; do
  builder_type=${spec%%:*}
  artifact=${spec#*:}
  artifact_dir=$o
  if [[ "$builder_type" == iso ]]; then artifact_dir=$i; fi
  SUDO_UID=1234 SUDO_GID=2345 FAKE_CHOWN_LOG="$tmp/chown.args" \
    assert_not "$builder_type ownership failure propagates" build "build-$builder_type.sh"
  assert "$builder_type requests SUDO_UID:SUDO_GID" grep -qx '1234:2345' "$tmp/chown.args"
  assert "$builder_type requests ownership of the artifact" grep -q "/$artifact$" "$tmp/chown.args"
  assert_not "$builder_type remains untrusted after ownership failure" verify "$artifact_dir" "$artifact"
done
# ISO dry-run: no root needed, nothing written.
rm -rf "$tmp/t2/output"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
assert "iso dry-run ok" bash -c '"$1" --dry-run > /dev/null 2>&1' _ "$tmp/t2/scripts/build-iso.sh"
assert "iso dry-run wrote nothing" test ! -e "$tmp/t2/output"

echo "qcow2-guards: $pass pass, $fail fail (repo: $repo)"
[ "$fail" -eq 0 ]
