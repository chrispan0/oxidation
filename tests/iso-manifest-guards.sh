#!/usr/bin/env bash
# Exercise manifest failures with a text artifact and fake Podman.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/scripts" "$tmp/bin"
cp scripts/build-iso.sh scripts/artifact-lib.sh "$tmp/scripts/"
# The fixture ISO is a text placeholder, so stub the rebrand step
# (covered for real in tests/rootless-iso-check.sh) with a copy.
cat > "$tmp/scripts/rebrand-iso.sh" <<'FAKE'
#!/bin/bash
set -euo pipefail
cp -- "$1" "$2"
FAKE
chmod +x "$tmp/scripts/rebrand-iso.sh"
# Bypass the root check only in the disposable copy.
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
sed -i 's/\$EUID -ne 0/0 -ne 0/' "$tmp/scripts/build-iso.sh"

cat > "$tmp/bin/podman" <<'FAKE'
#!/bin/bash
set -euo pipefail
case "$1 $2" in
  'image inspect')
    case "$5" in
      '{{.Architecture}}') echo amd64 ;;
      '{{.Created}}') date -u '+%Y-%m-%dT%H:%M:%SZ' ;;
      '{{.Id}}') echo sha256:fake ;;
      *) exit 99 ;;
    esac
    ;;
  'run --rm')
    if [[ -n "${ECHO_CONFIG:-}" ]]; then
      cat "$FAKE_OUTDIR/config.toml" >&2
    fi
    printf 'placeholder artifact\n' > "${FAKE_OUTDIR:?}/bootiso/install.iso"
    ;;
  *) exit 99 ;;
esac
FAKE
cat > "$tmp/bin/df" <<'FAKE'
#!/bin/bash
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' \
  '/dev/fake 100000000 0 100000000 0% /'
FAKE
chmod +x "$tmp/bin/podman" "$tmp/bin/df"
export PATH="$tmp/bin:$PATH"
unset SUDO_UID SUDO_GID

stat() {
  if [[ "${fault:-}" == size && "$2" == %s ]]; then return 1; fi
  command stat "$@"
}
awk() {
  if [[ "${fault:-}" == checksum && "${2:-}" == */install.iso.sha256 ]]; then return 1; fi
  command awk "$@"
}
date() {
  # Let Podman report Created and let the start marker record its timestamp.
  if [[ "${fault:-}" == timestamp && -f "${FAKE_OUTDIR:?}/bootiso/install.iso.sha256" ]]; then
    return 1
  fi
  command date "$@"
}
export -f stat awk date

# shellcheck source=scripts/artifact-lib.sh
. "$tmp/scripts/artifact-lib.sh"
pass=0 fail=0
for scenario in success size checksum timestamp; do
  out="$tmp/$scenario"
  rc=0
  fault="$scenario" FAKE_OUTDIR="$out" \
    bash "$tmp/scripts/build-iso.sh" --output-dir "$out" > "$tmp/log" 2>&1 || rc=$?
  iso_dir="$out/bootiso"
  if [[ "$scenario" == success ]]; then
    if [[ $rc -eq 0 ]] && art_verify "$iso_dir" install.iso 24 >> "$tmp/log" 2>&1; then
      pass=$((pass + 1))
      continue
    fi
  elif [[ $rc -ne 0 && -s "$iso_dir/BUILD-INCOMPLETE.txt" &&
          -s "$iso_dir/install.iso.sha256" && ! -e "$iso_dir/manifest.txt" ]] &&
       grep -qF "ERROR: cannot record ISO $scenario" "$tmp/log"; then
    pass=$((pass + 1))
    continue
  fi
  printf 'FAIL %s (exit %s)\n' "$scenario" "$rc"
  cat "$tmp/log"
  fail=$((fail + 1))
done
# Use a synthetic marker, never a real credential. Even a noisy builder must
# not copy private config into the operator's terminal or a CI log.
out="$tmp/private"
# shellcheck disable=SC2016 # The crypt separators are literal.
printf 'user --name=admin --groups=wheel --iscrypted --password=$6$privateMarker$%086d\n' 0 > "$tmp/private.ks"
builder=(bash "$tmp/scripts/build-iso.sh" --kickstart "$tmp/private.ks" --output-dir "$out")
rc=0
preview=$("${builder[@]}" --dry-run 2>&1) || rc=$?
if [[ $rc == 2 && "$preview" == *'refusing to preview'* && "$preview" != *privateMarker* && ! -e "$out" ]]; then
  pass=$((pass + 1))
else
  echo 'FAIL private Kickstart preview guard'
  fail=$((fail + 1))
fi
if FAKE_OUTDIR="$out" ECHO_CONFIG=1 "${builder[@]}" > "$tmp/log" 2>&1 &&
   grep -qF 'privateMarker' "$out/config.toml" &&
   ! grep -qF 'privateMarker' "$tmp/log" "$out/bootiso/manifest.txt" &&
   [[ $(stat -c %a "$out/config.toml") == 600 && $(stat -c %a "$out/bootiso/install.iso") == 600 &&
      $(stat -c %a "$out/bootiso") == 700 ]] &&
   ! FAKE_OUTDIR="$out" "${builder[@]}" >/dev/null 2>&1; then
  pass=$((pass + 1))
else
  echo 'FAIL private Kickstart build or permissions'
  fail=$((fail + 1))
fi
# BIB cannot resolve distro "oxidation-1.0.0" from os-release, so the
# Anaconda build must force the AlmaLinux 10 installer repos.
dry=$(bash scripts/build-iso.sh --dry-run 2>/dev/null)
for repo_name in BaseOS AppStream CRB; do
  if [[ "$dry" == *"--force-repo https://repo.almalinux.org/almalinux/10/$repo_name/"*"/os/"* ]]; then
    pass=$((pass + 1))
  else
    printf 'FAIL dry-run missing --force-repo %s\n' "$repo_name"
    fail=$((fail + 1))
  fi
done
printf 'iso-manifest-guards: %s pass, %s fail\n' "$pass" "$fail"
[[ $fail -eq 0 ]]
