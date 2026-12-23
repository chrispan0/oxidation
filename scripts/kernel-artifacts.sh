#!/usr/bin/env bash
# Deterministic kernel artifact naming + unsigned manifest generation.
#
#   scripts/kernel-artifacts.sh name <version> <arch> <config> [git-short]
#       -> oxidation-kernel-<version>-<arch>-<config-hash8>[-<git-short>]
#   scripts/kernel-artifacts.sh manifest <dir> <name> [file...]
#       Writes <dir>/<name>.manifest.txt and <dir>/SHA256SUMS covering
#       the listed files (default: every regular file already in <dir>
#       except the manifest/SHA256SUMS themselves).
#
# Signing is a placeholder, deliberately: OXIDATION_KERNEL_SIGNING in
# kernel/pin.env is "disabled" until a real module-signing / Secure Boot
# key exists. The manifest records signing=disabled-unsigned and this
# script refuses to claim otherwise. A SHA256SUMS file proves integrity
# against accidental corruption only; it is not a signature.
# Exit codes: 0 ok, 1 failed, 2 usage / invalid input.
set -euo pipefail

cd "$(dirname "$0")/.."

# An env override may request signing, but until a signing
# implementation exists that request is refused below, never faked.
_signing_override="${OXIDATION_KERNEL_SIGNING:-}"
# OX_KERNEL_PIN selects an alternate pin file (kernel-dispatch-check
# --pin); default is the checkout pin. Values are validated by caller.
_pin_file="${OX_KERNEL_PIN:-kernel/pin.env}"
[ -f "$_pin_file" ] || { echo "no such pin file: $_pin_file" >&2; exit 2; }
# shellcheck disable=SC1090,SC1091
. "$_pin_file"
[ -z "$_signing_override" ] || OXIDATION_KERNEL_SIGNING="$_signing_override"

die() { echo "$*" >&2; exit 2; }

valid_token() { # version/arch/git-short: no path or shell metacharacters
    case "$1" in
        ''|*[!A-Za-z0-9._+-]*) return 1 ;;
        *) return 0 ;;
    esac
}

cmd="${1:-}"
case "$cmd" in
    name)
        if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
            die "usage: $0 name <version> <arch> <config> [git-short]"
        fi
        version="$2" arch="$3" config="$4" git_short="${5:-}"
        valid_token "$version" || die "invalid version: $version"
        valid_token "$arch" || die "invalid arch: $arch"
        [ -z "$git_short" ] || valid_token "$git_short" || \
            die "invalid git-short: $git_short"
        [ -f "$config" ] || die "no such config: $config"
        hash=$(sha256sum "$config" | cut -c1-8)
        name="$OXIDATION_KERNEL_ARTIFACT_PREFIX-$version-$arch-$hash"
        [ -z "$git_short" ] || name="$name-$git_short"
        printf '%s\n' "$name"
        ;;
    manifest)
        [ "$#" -ge 3 ] || die "usage: $0 manifest <dir> <name> [file...]"
        dir="$2" name="$3"
        shift 3
        valid_token "$name" || die "invalid artifact name: $name"
        [ -d "$dir" ] || die "no such directory: $dir"
        if [ "${OXIDATION_KERNEL_SIGNING:-disabled}" != "disabled" ]; then
            echo "OXIDATION_KERNEL_SIGNING=$OXIDATION_KERNEL_SIGNING but no" >&2
            echo "signing implementation exists yet; refusing to emit a" >&2
            echo "manifest that could be mistaken for signed. See" >&2
            echo "docs/kernel.md (Signing)." >&2
            exit 1
        fi
        files=("$@")
        if [ "${#files[@]}" -eq 0 ]; then
            while IFS= read -r f; do files+=("$f"); done < <(
                find "$dir" -maxdepth 1 -type f \
                    ! -name '*.manifest.txt' ! -name 'SHA256SUMS' \
                    -printf '%f\n' | sort
            )
        fi
        [ "${#files[@]}" -gt 0 ] || die "no files to manifest in $dir"
        sums="$dir/SHA256SUMS"
        for f in "${files[@]}"; do
            base=$(basename "$f")
            [ -f "$dir/$base" ] || die "no such file in $dir: $f"
        done
        sums_tmp=$(mktemp "$dir/.SHA256SUMS.XXXXXX")
        manifest_tmp=$(mktemp "$dir/.manifest.XXXXXX")
        trap 'rm -f -- "$sums_tmp" "$manifest_tmp"' EXIT
        for f in "${files[@]}"; do
            base=$(basename "$f")
            (cd "$dir" && sha256sum "$base") >> "$sums_tmp"
        done
        {
            echo "artifact=$name"
            echo "kernel_series=$OXIDATION_KERNEL_SERIES"
            echo "kernel_version_pin=$OXIDATION_KERNEL_VERSION"
            echo "rustc=$OXIDATION_KERNEL_RUSTC_VERSION"
            echo "bindgen=$OXIDATION_KERNEL_BINDGEN_VERSION"
            echo "arch=$OXIDATION_KERNEL_ARCH"
            echo "signing=disabled-unsigned"
            echo "secure_boot=not-enrolled"
            echo "module_loaded=not-tested"
            echo "files:"
            sed 's/^/  /' "$sums_tmp"
        } > "$manifest_tmp"
        mv -fT -- "$sums_tmp" "$sums"
        mv -fT -- "$manifest_tmp" "$dir/$name.manifest.txt"
        trap - EXIT
        echo "wrote $dir/$name.manifest.txt and $sums (unsigned)"
        ;;
    *)
        die "usage: $0 name|manifest ..."
        ;;
esac
