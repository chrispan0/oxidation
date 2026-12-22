#!/bin/bash
# Shared helpers, sourced by boot-test.sh, build-iso.sh, build-qcow2.sh and
# boot-proof.sh. Not meant to be run directly. Callers set their own shell
# options; sourcing this file only defines functions.

# art_field FILE KEY: last value of KEY= in a manifest, empty if absent.
art_field() { sed -n "s/^$2=//p" "$1" | tail -n 1; }

# art_image_age_guard CREATED ALLOW_STALE IMAGE [REVISION [HEAD_REV]]:
# Accept stale (>24h) image timestamps with an override or a clean revision
# matching HEAD. Always refuse future or unparseable timestamps.
art_image_age_guard() {
  local created=$1 allow=$2 image=$3 revision=${4:-} head_rev=${5:-} epoch age_h now
  now=$(date +%s)
  # Podman prints "... +0000 UTC"; GNU date rejects the trailing zone name.
  epoch=""
  if [[ "$created" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}[T\ ][0-9]{2}:[0-9]{2}:[0-9]{2} ]]; then
    epoch=$(date -d "${created% UTC}" +%s 2>/dev/null || true)
  fi
  if [[ -z "$epoch" ]]; then
    echo "ERROR: could not parse image Created time ($created); refusing" >&2
    return 1
  fi
  if (( epoch > now )); then
    echo "ERROR: image Created time ($created) is in the future; refusing (not overridable by --allow-stale)" >&2
    return 1
  fi
  age_h=$(( (now - epoch) / 3600 ))
  echo "Image age: ${age_h}h"
  if (( now - epoch > 86400 && allow == 0 )); then
    if [[ -n "$revision" && "$revision" != unknown && "$revision" != *-dirty &&
          -n "$head_rev" && "$revision" == "$head_rev" ]]; then
      echo "Image revision $revision matches HEAD. Ignoring cache-hit Created age."
      return 0
    fi
    echo "ERROR: image is >24h old. Refresh it, or pass --allow-stale if you really mean to convert this one:" >&2
    echo "  scripts/build-image.sh && podman save $image | sudo podman load" >&2
    return 1
  fi
}

# art_find_ovmf: print the first OVMF code firmware found, empty if none.
art_find_ovmf() {
  local f
  for f in /usr/share/edk2/ovmf/OVMF_CODE.fd \
           /usr/share/OVMF/OVMF_CODE_4M.fd \
           /usr/share/OVMF/OVMF_CODE.fd \
           /usr/share/edk2/x64/OVMF_CODE.fd \
           /usr/share/qemu-kvm/edk2-x86_64-code.fd; do
    if [[ -f "$f" ]]; then echo "$f"; return 0; fi
  done
}

# art_ovmf_firmware_args CODE VARS_COPY [dry-run]
# Populate art_firmware_args. The caller owns the private scratch directory
# containing VARS_COPY and can reuse the populated array across QEMU launches.
# shellcheck disable=SC2034 # The calling script consumes art_firmware_args.
art_ovmf_firmware_args() {
  local code=$1 vars_copy=$2 name=${1##*/} template=""
  art_firmware_args=()
  [[ -n "$code" ]] || return 0

  if [[ ${OX_OVMF_VARS_TEMPLATE+x} ]]; then
    template=$OX_OVMF_VARS_TEMPLATE
    if [[ ! -f "$template" || ! -r "$template" ]]; then
      echo "ERROR: OX_OVMF_VARS_TEMPLATE is not a readable file: '$template'" >&2
      return 1
    fi
  elif [[ "$name" == OVMF_CODE*.fd ]]; then
    template="${code%"$name"}OVMF_VARS${name#OVMF_CODE}"
  fi

  if [[ -n "$template" && ( -e "$template" || -L "$template" ) ]]; then
    if [[ ! -f "$template" || ! -r "$template" ]]; then
      echo "ERROR: OVMF VARS template is not a readable file: $template" >&2
      return 1
    fi
    if [[ ${3:-} != dry-run ]]; then
      if [[ -e "$vars_copy" || -L "$vars_copy" ]] ||
         ! (umask 077; set -o noclobber; cat -- "$template" > "$vars_copy") ||
         ! chmod 0600 -- "$vars_copy"; then
        echo "ERROR: could not create private OVMF VARS copy: $vars_copy" >&2
        return 1
      fi
    fi
    art_firmware_args=(
      -drive "if=pflash,format=raw,readonly=on,file=${code//,/,,}"
      -drive "if=pflash,format=raw,file=${vars_copy//,/,,}"
    )
  elif [[ "$name" == *_4M.* || "$name" == *_4M ]]; then
    echo "ERROR: split OVMF CODE $code requires an OVMF VARS template (expected ${template:-a matching VARS file}; set OX_OVMF_VARS_TEMPLATE)" >&2
    return 1
  else
    art_firmware_args=(-bios "$code")
  fi
}

# art_verify DIR ARTIFACT MAX_AGE_HOURS [EXPECT_FINGERPRINT]
# Check the sibling manifest.txt and ARTIFACT.sha256 of ARTIFACT in DIR.
# Prints the reason and returns 1 on any mismatch. Read-only.
art_verify() {
  local dir=$1 name=$2 max_h=$3 want_fp=${4:-}
  local art="$dir/$name" man="$dir/manifest.txt" sumf="$dir/$name.sha256"
  local f field actual recorded mh size built built_e now embedded fp format
  if [[ -e "$dir/BUILD-INCOMPLETE.txt" || -L "$dir/BUILD-INCOMPLETE.txt" ]]; then
    echo "verify: $dir/BUILD-INCOMPLETE.txt exists: a build started here and did not finish, so $name is not trustworthy" >&2
    return 1
  fi
  for f in "$art" "$man" "$sumf"; do
    [[ -f "$f" && -s "$f" ]] || { echo "verify: missing or empty $f" >&2; return 1; }
  done
  for field in image image_id arch git_rev built_utc sha256 size_bytes boot_tested format; do
    [[ -n "$(art_field "$man" "$field")" ]] || { echo "verify: manifest missing field: $field" >&2; return 1; }
    [[ "$(grep -c "^$field=" "$man")" == 1 ]] || { echo "verify: duplicate manifest field: $field" >&2; return 1; }
  done
  case "$name" in
    *.iso) format=anaconda-iso ;;
    *) format=qcow2 ;;
  esac
  [[ "$(art_field "$man" format)" == "$format" ]] || { echo "verify: expected format=$format for $name" >&2; return 1; }
  [[ "$(art_field "$man" boot_tested)" =~ ^(yes|no)$ ]] || { echo "verify: invalid boot_tested field" >&2; return 1; }
  actual=$(cd -- "$dir" && sha256sum < "$name") || return 1
  actual=${actual%% *}
  recorded=$(cat -- "$sumf") || return 1
  # sha256sum emits two spaces for a normal text-mode checksum.
  [[ "$recorded" == "$actual  $name" || "$recorded" == "$actual *$name" ]] ||
    { echo "verify: sha256 mismatch or invalid checksum entry for $name" >&2; return 1; }
  mh=$(art_field "$man" sha256)
  if [[ "$actual" != "$mh" ]]; then
    echo "verify: sha256 mismatch for $name (file $actual, manifest $mh)" >&2
    return 1
  fi
  size=$(stat -c %s -- "$art")
  if [[ "$size" != "$(art_field "$man" size_bytes)" ]]; then
    echo "verify: size mismatch for $name (file $size, manifest $(art_field "$man" size_bytes))" >&2
    return 1
  fi
  built=$(art_field "$man" built_utc)
  [[ "$built" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    { echo "verify: unparseable built_utc: $built" >&2; return 1; }
  built_e=$(date -u -d "$built" +%s 2>/dev/null) || { echo "verify: unparseable built_utc: $built" >&2; return 1; }
  now=$(date +%s)
  if (( built_e > now )); then
    echo "verify: built_utc $built is in the future; refusing" >&2
    return 1
  fi
  if (( now - built_e > max_h * 3600 )); then
    echo "verify: built_utc $built is older than ${max_h}h; rebuild, or widen --max-age-hours" >&2
    return 1
  fi
  embedded=$(art_field "$man" ssh_key_embedded)
  fp=$(art_field "$man" ssh_key_fingerprint)
  for field in ssh_key_embedded ssh_key_fingerprint; do
    if (( $(grep -c "^$field=" "$man") > 1 )); then
      echo "verify: duplicate manifest field: $field" >&2; return 1
    fi
  done
  if [[ "$format" == qcow2 && -z "$embedded" ]]; then
    echo "verify: manifest missing field: ssh_key_embedded" >&2
    return 1
  fi
  if [[ "$embedded" == yes ]]; then
    [[ "$fp" =~ ^SHA256:[A-Za-z0-9+/]+$ ]] || { echo "verify: ssh_key_embedded=yes but fingerprint is missing or malformed" >&2; return 1; }
  elif [[ -n "$fp" || ( -n "$embedded" && "$embedded" != no ) ]]; then
    echo "verify: ssh_key_embedded=$embedded is inconsistent with fingerprint '$fp'" >&2
    return 1
  fi
  if [[ -n "$want_fp" && ( "$embedded" != yes || "$fp" != "$want_fp" ) ]]; then
    echo "verify: embedded key fingerprint '$fp' (embedded=$embedded) is not the expected $want_fp" >&2
    return 1
  fi
  echo "verify: $name ok (sha256 $actual, built_utc $built, within ${max_h}h)"
}
