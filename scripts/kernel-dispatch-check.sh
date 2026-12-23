#!/usr/bin/env bash
# Dry-run validation for the manual kernel prototype dispatch
# (.github/workflows/kernel.yml, workflow_dispatch). No network, no
# download, no build, no signing keys: this only proves that the
# inputs Chris would dispatch resolve against kernel/pin.env, that the
# pinned toolchain pairing is internally consistent, and that the
# artifact name/manifest the run would upload are well-formed and
# honestly unsigned.
#
#   scripts/kernel-dispatch-check.sh [--prototype] [--full-build]
#                                    [--kernel-version X.Y[.Z]]
#                                    [--pin FILE]
#
# Defaults mirror the workflow_dispatch defaults (all false/blank).
# Exit codes: 0 ok, 1 validation failed, 2 usage / invalid input.
#
# Why series-lock the kernel_version override: rustc/bindgen are pinned
# for one kernel series (unstable rustc features). An override outside
# OXIDATION_KERNEL_SERIES would pair e.g. linux-6.15 with rustc 1.78
# and fail late in rustavailable with a confusing error. A series jump
# is a pin.env change (docs/kernel.md, "Bumping the pin"), not a
# dispatch input.
set -euo pipefail

cd "$(dirname "$0")/.."

prototype=false
full_build=false
kernel_version=""
pin_file="kernel/pin.env"

die() { echo "kernel-dispatch-check: $*" >&2; exit 2; }
# Each flag at most once: last-wins would hide a mistyped dispatch command.
seen=" "
once() { case "$seen" in *" $1 "*) die "duplicate option: $1" ;; esac; seen="$seen$1 "; }
fail() { echo "kernel-dispatch-check: FAIL: $*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prototype) once --prototype; prototype=true ;;
        --full-build) once --full-build; full_build=true ;;
        --kernel-version)
            once --kernel-version
            [ "$#" -ge 2 ] || die "--kernel-version needs a value"
            kernel_version="$2"; shift ;;
        --kernel-version=*) once --kernel-version; kernel_version="${1#*=}" ;;
        --pin)
            once --pin
            [ "$#" -ge 2 ] || die "--pin needs a value"
            pin_file="$2"; shift ;;
        --pin=*) once --pin; pin_file="${1#*=}" ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done

# An empty value is a mistake, not "use the default": the workflow only
# passes --kernel-version when the input is non-empty.
case "$seen" in *" --kernel-version "*)
    [ -n "$kernel_version" ] || die "--kernel-version needs a non-empty value" ;;
esac
[ -n "$pin_file" ] || die "--pin needs a non-empty value"

# --- dispatch input combination (workflows supply both flags for a full build) ---
if [ "$full_build" = true ] && [ "$prototype" != true ]; then
    fail "full_build=true requires prototype=true"
fi

# --- pin.env: strict KEY=value parse, never sourced blindly here ---
[ -f "$pin_file" ] || die "no such pin file: $pin_file"
series="" version_pin="" tarball_base="" rustc="" bindgen="" llvm="" arch=""
prefix="" signing="" checksum_signer="" seen_keys=" "
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        ''|'#'*) continue ;;
    esac
    case "$line" in
        *=*) ;;
        *) fail "pin file line is not KEY=value: $line" ;;
    esac
    key="${line%%=*}"
    value="${line#*=}"
    # Duplicate keys would silently last-win when pin.env is sourced by
    # the workflow/artifacts script; refuse instead of guessing.
    case "$seen_keys" in
        *" $key "*) fail "duplicate pin key: $key" ;;
    esac
    seen_keys="$seen_keys$key "
    # Values are bare tokens/URLs: no quotes, spaces, or substitution.
    case "$value" in
        ''|*[[:space:]\'\"\`\$\;]*) fail "unsafe pin value for $key" ;;
    esac
    case "$key" in
        OXIDATION_KERNEL_SERIES) series="$value" ;;
        OXIDATION_KERNEL_VERSION) version_pin="$value" ;;
        OXIDATION_KERNEL_TARBALL_BASE) tarball_base="$value" ;;
        OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR) checksum_signer="$value" ;;
        OXIDATION_KERNEL_RUSTC_VERSION) rustc="$value" ;;
        OXIDATION_KERNEL_BINDGEN_VERSION) bindgen="$value" ;;
        OXIDATION_KERNEL_LLVM_VERSION) llvm="$value" ;;
        OXIDATION_KERNEL_ARCH) arch="$value" ;;
        OXIDATION_KERNEL_ARTIFACT_PREFIX) prefix="$value" ;;
        OXIDATION_KERNEL_SIGNING) signing="$value" ;;
        *) fail "unknown pin key: $key (typo would be silently ignored)" ;;
    esac
done < "$pin_file"

for pair in "series:$series" "version:$version_pin" \
            "tarball_base:$tarball_base" "rustc:$rustc" \
            "bindgen:$bindgen" "arch:$arch" "prefix:$prefix" \
            "signing:$signing"; do
    [ -n "${pair#*:}" ] || fail "pin file missing ${pair%%:*}"
done

# Strict regexes, not globs: a glob like [0-9]*.[0-9]* lets "*" swallow
# extra dot segments, so 6.12.3.4 used to pass as a kernel version and
# would only fail late as a nonexistent tarball URL.
is_series() { [[ $1 =~ ^[0-9]+\.[0-9]+$ ]]; }          # X.Y only
is_version() { [[ $1 =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; } # X.Y[.Z]
is_semver() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }  # X.Y.Z exactly

is_series "$series" || fail "invalid series in pin (want X.Y): $series"
is_version "$version_pin" || fail "invalid version in pin: $version_pin"
is_semver "$rustc" || fail "rustc pin is not X.Y.Z: $rustc"
is_semver "$bindgen" || fail "bindgen pin is not X.Y.Z: $bindgen"
[[ $llvm =~ ^[1-9][0-9]*$ ]] || fail "LLVM pin is not a positive major version: $llvm"
[[ $checksum_signer =~ ^[0-9A-F]{40}$ ]] || fail "checksum signer pin must be a 40-character uppercase GPG fingerprint"
[[ $prefix =~ ^[a-z0-9][a-z0-9-]*$ ]] || \
    fail "invalid artifact prefix in pin: $prefix"
case "$arch" in
    x86_64|arm64) ;;
    *) fail "unsupported arch pin: $arch (workflow is x86_64/arm64)" ;;
esac
# No signing key exists; anything else would fake a signed artifact.
[ "$signing" = "disabled" ] || \
    fail "OXIDATION_KERNEL_SIGNING=$signing but no signing key/implementation exists"

# Series consistency: pinned version and tarball directory must agree
# with the series the toolchain was pinned for.
case "$version_pin" in
    "$series"|"$series".*) ;;
    *) fail "pinned version $version_pin is outside series $series" ;;
esac
major="${series%%.*}"
expected_base="https://cdn.kernel.org/pub/linux/kernel/v$major.x"
[ "$tarball_base" = "$expected_base" ] || \
    fail "tarball base $tarball_base != $expected_base for series $series"

# --- resolve the dispatch inputs exactly as the workflow does ---
version="$version_pin"
if [ -n "$kernel_version" ]; then
    is_version "$kernel_version" || \
        fail "invalid kernel_version input: $kernel_version"
    case "$kernel_version" in
        "$series"|"$series".*) ;;
        *) fail "kernel_version $kernel_version is outside pinned series $series; rustc $rustc/bindgen $bindgen are pinned for $series (bump kernel/pin.env instead)" ;;
    esac
    version="$kernel_version"
fi

# --- artifact name + unsigned manifest dry-run (temp dir only) ---
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/kernel-artifacts"
cp kernel/config.fragment "$tmp/kernel-artifacts/kernel.config"
git_short=$(git rev-parse --short HEAD 2>/dev/null || echo dryrun)
pin_abs=$(realpath -m -- "$pin_file")
artifact_name=$(OX_KERNEL_PIN="$pin_abs" scripts/kernel-artifacts.sh name "$version" "$arch" \
    "$tmp/kernel-artifacts/kernel.config" "$git_short")
OX_KERNEL_PIN="$pin_abs" scripts/kernel-artifacts.sh manifest "$tmp/kernel-artifacts" \
    "$artifact_name" >/dev/null
manifest="$tmp/kernel-artifacts/$artifact_name.manifest.txt"
grep -qx 'signing=disabled-unsigned' "$manifest" || \
    fail "manifest does not record signing=disabled-unsigned"
grep -qx 'secure_boot=not-enrolled' "$manifest" || \
    fail "manifest does not record secure_boot=not-enrolled"
grep -qx 'module_loaded=not-tested' "$manifest" || \
    fail "manifest does not record module_loaded=not-tested"
(cd "$tmp/kernel-artifacts" && sha256sum -c SHA256SUMS >/dev/null) || \
    fail "dry-run SHA256SUMS does not verify"

# --- report: resolved inputs + the exact dispatch command ---
echo "kernel dispatch dry-run: OK"
echo "  prototype=$prototype full_build=$full_build"
echo "  kernel=linux-$version (series $series, $tarball_base/linux-$version.tar.xz)"
echo "  kernel.org checksum signer=$checksum_signer (kernel/pin.env)"
echo "  toolchain=rustc $rustc + rust-src, bindgen-cli $bindgen, LLVM $llvm (kernel/pin.env)"
echo "  arch=$arch artifact=$artifact_name (name preview; real run hashes merged .config)"
echo "  manifest=unsigned (signing=disabled-unsigned, secure_boot=not-enrolled, module_loaded=not-tested)"
echo "  stock AlmaLinux kernel: no CONFIG_RUST, cannot build/load Rust modules; this prototype does not change the shipped kernel"
if [ "$prototype" = true ]; then
    echo "  dispatch: gh workflow run kernel.yml -f prototype=true -f full_build=$full_build${kernel_version:+ -f kernel_version=$kernel_version}"
    if [ "$full_build" != true ]; then
        echo "  note: without full_build the module step is expected to fail (no kernel crate artifacts); that is reported, not gated"
    fi
else
    echo "  dispatch: gh workflow run kernel.yml -f prototype=true -f full_build=false   # recommended first run"
fi
