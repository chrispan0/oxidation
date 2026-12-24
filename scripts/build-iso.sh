#!/bin/bash
# Build an Anaconda installer ISO from a bootc image.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: scripts/build-iso.sh [--dry-run] [--allow-stale] [--public-beta] [--live-gui] [--kickstart FILE] [--output-dir DIR] [IMAGE]
Default image: localhost/oxidation:dev
Real builds require rootful Podman, a locally stored image, and >=20 GB free.
Dry-run prints the Podman command and config without invoking Podman, root, or writing files.
--public-beta renders the public interactive installer: graphical
Anaconda with the Localization, Network, Payloads, Storage, Timezone
and Users modules, root locked, and no embedded user, password or SSH
key. Language, keyboard, timezone, network/hostname, installation
destination and user creation are left for the person installing; the
Kickstart has no clearpart/autopart/part, so no disk is selected or
erased unattended. It is mutually exclusive with --kickstart and
--live-gui. The default (no flag) config is not a public ISO: it only
adds a credential-less oxidation user to the builder's own installer
defaults, so it is neither interactive nor able to log in.
Password-bearing Kickstarts cannot be previewed. A private build needs a new
bootiso directory and suppresses builder logs. Protect the config and ISO.
A real build refuses an image Created >24h ago unless its clean revision
matches HEAD or --allow-stale is set. Future or invalid timestamps always fail.
BOOTC_IMAGE_BUILDER_IMAGE overrides the builder image (digest-pinned by
release builds; unpinned warns).
A real build writes install.iso.sha256 and manifest.txt next to the ISO
(boot_tested=no; no Kickstart contents or keys). The built ISO is
rebranded before hashing (scripts/rebrand-iso.sh: volume label
OXIDATION_1_1_AZURE, Oxidation GRUB titles, /images/product.img
Anaconda branding overlay) and the build fails closed if rebranding
or its verification fails. While a build runs,
BUILD-INCOMPLETE.txt marks any older ISO in that directory as untrusted;
old files are never deleted, and a build that leaves the ISO unchanged fails.
Default output: output/bootiso/install.iso (output-arm64/ for arm64 images).
Dry-run uses the host architecture for the default output directory.
--live-gui renders the live installer GUI wiring (kernel append
oxidation.live=1 + systemd.wants=oxidation-installer-gui.service and a
non-destructive Kickstart with no clearpart/autopart). It is dry-run
only and mutually exclusive with --kickstart. Root cause: BIB's
[customizations.kernel] append sets installed-system kernel
arguments, not ISO-boot arguments, and BIB installer customizations
(kickstart contents, Anaconda modules) cannot inject files into
Anaconda's install.img, which is the installer environment rather
than the payload root filesystem and contains no Oxidation GUI unit
or binary. A real --live-gui build would therefore enable the GUI
on every boot of the installed system while never starting it in
the installer, so it is refused. The rootless proof ISO route
(scripts/build-iso-rootless-proof.sh --live-gui-args) injects the
GUI into install.img instead; see docs/installer-live.md.
HELP
}

usage_error() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
dry_run=false
live_gui=false
public_beta=false
allow_stale=0
image=
kickstart=
outdir=
caller=$PWD
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
while (( $# )); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --dry-run) dry_run=true; shift ;;
    --allow-stale) allow_stale=1; shift ;;
    --public-beta)
      [[ "$public_beta" == false ]] || usage_error "--public-beta may only be given once"
      public_beta=true; shift ;;
    --live-gui)
      [[ "$live_gui" == false ]] || usage_error "--live-gui may only be given once"
      live_gui=true; shift ;;
    --kickstart|--output-dir)
      [[ -n "${2:-}" && "$2" != -* ]] || usage_error "$1 needs a path"
      if [[ "$1" == --kickstart ]]; then
        [[ -z "$kickstart" ]] || usage_error "--kickstart may only be given once"
        kickstart=$2
      else
        [[ -z "$outdir" ]] || usage_error "--output-dir may only be given once"
        outdir=$2
      fi
      shift 2
      ;;
    -*) usage_error "unknown flag $1" ;;
    *)
      [[ -z "$image" && -n "$1" ]] || usage_error "expected one image reference"
      image=$1
      shift
      ;;
  esac
done
image=${image:-localhost/oxidation:dev}
builder=${BOOTC_IMAGE_BUILDER_IMAGE:-quay.io/centos-bootc/bootc-image-builder@sha256:d4898a27ad6376f2fb813b3600c16813f5765388edbc73e809eb4a61b031932d}
# shellcheck source=scripts/artifact-lib.sh
. "$repo/scripts/artifact-lib.sh"
mode=default-user
private_ks=false

if [[ "$public_beta" == true ]]; then
  [[ -z "$kickstart" ]] || usage_error "--public-beta and --kickstart are mutually exclusive: --public-beta renders its own interactive Kickstart"
  [[ "$live_gui" == false ]] || usage_error "--public-beta and --live-gui are mutually exclusive"
fi

if [[ "$live_gui" == true ]]; then
  [[ -z "$kickstart" ]] || usage_error "--live-gui and --kickstart are mutually exclusive: --live-gui renders its own non-destructive Kickstart"
  if [[ "$dry_run" != true ]]; then
    echo "ERROR: --live-gui is dry-run only: BIB [customizations.kernel] append sets installed-system kernel arguments (not ISO-boot), and BIB cannot inject the GUI unit/binary into Anaconda install.img, which lacks them. Use scripts/build-iso-rootless-proof.sh --live-gui-args for the install.img injection route, or re-run with --dry-run to inspect the rendered config." >&2
    exit 2
  fi
  # Fail closed if the unit/preset/listener wiring drifts from the
  # kernel arguments rendered below.
  "$repo/scripts/live-gui-check.sh" >/dev/null || {
    echo "ERROR: live GUI wiring check failed; run scripts/live-gui-check.sh for details" >&2
    exit 2
  }
fi

if [[ "$public_beta" == true ]]; then
  # Public beta installer. A custom Kickstart replaces the builder's
  # own unattended defaults (which answer locale/timezone and run
  # clearpart/autopart), so every destructive or credential decision
  # is left to the person at the graphical installer. No
  # [[customizations.user]]: user + installer.kickstart is unsupported,
  # and no account may ship in a public ISO. The Users module gives
  # the User Creation spoke; with root locked, the installer requires
  # creating an admin user before it will begin. That user logs in on
  # the console/Cockpit with the password they set; SSH stays key-only
  # (rootfs/etc/ssh/sshd_config.d/01-oxidation.conf).
  mode=public-beta
  config=$(cat <<'TOML'
[customizations.installer.modules]
enable = [
  "org.fedoraproject.Anaconda.Modules.Localization",
  "org.fedoraproject.Anaconda.Modules.Network",
  "org.fedoraproject.Anaconda.Modules.Payloads",
  "org.fedoraproject.Anaconda.Modules.Storage",
  "org.fedoraproject.Anaconda.Modules.Timezone",
  "org.fedoraproject.Anaconda.Modules.Users",
]

[customizations.installer.kickstart]
contents = """
# Oxidation OS public beta installer.
# Interactive graphical Anaconda: language, keyboard, timezone,
# network/hostname, installation destination and user creation are
# left for the person installing. No user, password or SSH key is
# embedded, and no disk is selected or erased by this Kickstart.
graphical
eula --agreed
rootpw --lock
selinux --enforcing
firewall --enabled --service=ssh --service=cockpit
services --enabled=sshd,firewalld,cockpit.socket
# ISO profile: Anaconda already provisioned user/key/hostname, so
# cloud-init (4 Python stages + metadata probing every boot) is
# off on ISO installs. The cloud/qcow2 image keeps it enabled;
# that is the seed-provisioning path. Re-enable on an ISO install
# with: systemctl enable cloud-init-local cloud-init cloud-config cloud-final
services --disabled=cloud-init,cloud-init-local,cloud-config,cloud-final
reboot
"""
TOML
  )
elif [[ "$live_gui" == true ]]; then
  # Dry-run only (enforced above). No [[customizations.user]] here:
  # user + installer.kickstart is an unsupported combination, and the
  # live GUI needs no login credential. The Kickstart deliberately has
  # no clearpart, autopart, partitioning, or ostreecontainer directive
  # (the builder supplies the image source), so this mode can never be
  # the destructive install path; that stays the reviewed --kickstart
  # flow. rootpw is locked and no password ships.
  mode=live-gui
  config=$(cat <<'TOML'
[customizations.kernel]
append = "oxidation.live=1 systemd.wants=oxidation-installer-gui.service"

[customizations.installer.kickstart]
contents = """
# Oxidation OS live installer GUI (dry run only).
# Non-destructive guard Kickstart: no clearpart, no autopart, no
# partitioning. A real install uses a reviewed answer-file Kickstart
# via --kickstart, never this file.
text
eula --agreed
rootpw --lock
selinux --enforcing
firewall --enabled --service=ssh
"""
TOML
  )
elif [[ -n "$kickstart" ]]; then
  # Never trace the config assignment or the write to config.toml.
  set +x
  [[ -f "$kickstart" && -r "$kickstart" ]] || usage_error "cannot read Kickstart file: $kickstart"
  mode=kickstart
  command -v python3 >/dev/null || usage_error "python3 is required to encode Kickstart in TOML"
  config=$(python3 - "$kickstart" "$dry_run" <<'PY'
import json
from pathlib import Path
import re
import sys

try:
    contents = Path(sys.argv[1]).read_bytes().decode("utf-8")
except (OSError, UnicodeError) as error:
    sys.exit(f"ERROR: cannot read Kickstart: {error}")
if sys.argv[2] != "true" and "AAAA...REPLACE-ME" in contents:
    sys.exit("ERROR: replace the example SSH key before building an ISO")
if "@@" in contents:
    sys.exit("ERROR: Kickstart contains unresolved placeholders (@@)")
# The ISO builder supplies its own ostreecontainer command for the local image.
# Remove the standalone renderer's source directive and keep its customizations.
generated = "# Oxidation OS Anaconda Kickstart template. Prefer the generated form."
if generated in contents.splitlines()[:2]:
    contents = re.sub(r"^ostreecontainer --url=[^\s]+ --transport=registry\r?\n", "", contents, count=1, flags=re.M)
if re.search(r"^[ \t]*ostreecontainer(?:\s|$)", contents, re.M):
    sys.exit("ERROR: omit ostreecontainer in custom Kickstart files; the ISO builder supplies it")

print("[customizations.installer.kickstart]")
print('contents = """')
# Encode each line as a basic string, retaining literal LF between lines.
# Every embedded quote and backslash is escaped, including triple quotes.
print("\n".join(json.dumps(line, ensure_ascii=False)[1:-1].replace("\x7f", r"\u007f")
                for line in contents.split("\n")), end='"""\n')
PY
  ) || exit 2
  # Check the exact content being built, not the filename or a second read.
  if [[ "$config" == *--iscrypted* || "$config" == *--password* || "$config" =~ \$[[:alnum:]]+\$ ]]; then
    if "$dry_run"; then
      usage_error "refusing to preview a Kickstart containing credentials"
    fi
    private_ks=true
    echo 'WARNING: private Kickstart. Keep config.toml and the ISO private. Builder logs suppressed.' >&2
  fi
else
  config=$(cat <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
# Installer ISOs must never ship a known password.
TOML
  )
fi

if "$dry_run"; then
  arch=$(uname -m)
else
  if [[ $EUID -ne 0 ]]; then
    echo "ERROR: bootc-image-builder needs rootful podman." >&2
    exit 1
  fi
  arch=$(podman image inspect "$image" --format '{{.Architecture}}' 2>/dev/null) || {
    echo "ERROR: image $image not in rootful storage. Build/load it first." >&2
    exit 1
  }
  created=$(podman image inspect "$image" --format '{{.Created}}')
  image_id=$(podman image inspect "$image" --format '{{.Id}}')
  revision=$(podman image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' 2>/dev/null) || revision=
  head_rev=$(git -c safe.directory="$repo" -C "$repo" rev-parse --verify HEAD 2>/dev/null) || head_rev=
  echo "Image: $image Revision: ${revision:-unknown}"
  echo "Id: $image_id Arch: $arch Created: $created"
  art_image_age_guard "$created" "$allow_stale" "$image" "$revision" "$head_rev" || exit 2
fi
case "$builder" in
  *@sha256:[0-9a-f]*) ;;
  *) if "$dry_run"; then echo "WARN: builder image $builder is not digest-pinned; a real privileged build would refuse it" >&2;
     else echo "ERROR: builder image $builder is not digest-pinned; refusing privileged execution of a mutable tag. Set BOOTC_IMAGE_BUILDER_IMAGE=<image>@sha256:<digest>" >&2; exit 2; fi ;;
esac
case "$arch" in
  amd64|x86_64) default_outdir=output; repo_arch=x86_64 ;;
  arm64|aarch64) default_outdir=output-arm64; repo_arch=aarch64 ;;
  *) echo "ERROR: unsupported architecture: $arch" >&2; exit 1 ;;
esac
# BIB's legacy Anaconda path derives the distro from os-release
# ID+VERSION_ID ("oxidation-10") and fails manifest generation with
# "requested repository not found" because no such distro exists in its
# repo registry (osbuild/bootc-image-builder#690: ID_LIKE is not
# consulted). Oxidation is an AlmaLinux 10 derivative, so point the
# installer depsolve at the AlmaLinux 10 repos explicitly. These repos
# are build-time only and are not configured in the installed system.
# OX_FORCE_REPO_BASE overrides the mirror base (no trailing slash).
force_repo_base=${OX_FORCE_REPO_BASE:-https://repo.almalinux.org/almalinux/10}
force_repo_args=()
for repo_name in BaseOS AppStream CRB; do
  force_repo_args+=(--force-repo "$force_repo_base/$repo_name/$repo_arch/os/")
done
if [[ -z "$outdir" ]]; then
  outdir="$repo/$default_outdir"
elif [[ "$outdir" != /* ]]; then
  outdir="$caller/$outdir"
fi

[[ "$outdir" != *:* ]] || usage_error "--output-dir must not contain ':'"

tty_args=()
[[ -t 0 && -t 1 && "$private_ks" == false ]] && tty_args=(-it)
cmd=(podman run --rm "${tty_args[@]}" --privileged
  --security-opt label=type:unconfined_t
  -v "$outdir:/output"
  -v /var/lib/containers/storage:/var/lib/containers/storage
  "$builder"
  --type anaconda-iso --local --config /output/config.toml \
  "${force_repo_args[@]}" "$image")
if "$dry_run"; then
  printf 'Command:'
  printf ' %q' "${cmd[@]}"
  printf '\nA real build would also: refuse an image older than 24h (or future-dated), write\n%s and\n%s, and leave boot_tested=no.\nNothing written, converted, or boot-tested.\n' \
    "$outdir/bootiso/install.iso.sha256" "$outdir/bootiso/manifest.txt"
  if [[ "$live_gui" == true ]]; then
    printf '\nWARN: --live-gui config below is a preview of a config that must not be built as-is: the kernel append would land on the installed system and install.img still lacks the GUI unit/binary.\n'
  fi
  printf '\n%s\n%s\n' "$outdir/config.toml" "$config"
  exit 0
fi

# Check the destination filesystem even when the output directory is new.
disk_path=$outdir
until [[ -d "$disk_path" ]]; do disk_path=$(dirname -- "$disk_path"); done
free_gb=$(df -Pk -- "$disk_path" | awk 'NR==2 {print int($4/1024/1024)}')
echo "Free disk: ${free_gb} GB"
[[ "$free_gb" -ge 20 ]] || { echo "ERROR: need >=20 GB free (build budget), have ${free_gb} GB" >&2; exit 1; }

echo "Building anaconda-iso for arch=$arch into $outdir/"
mkdir -p -- "$outdir"
# Serialize both builders that share this directory and config.toml.
exec {build_lock}<"$outdir"
flock --nonblock "$build_lock" || usage_error "another build is using $outdir"
iso_dir=$outdir/bootiso
iso=$iso_dir/install.iso
if "$private_ks"; then
  # Protect the artifact even while Podman is writing it or if the build fails.
  mkdir -m 700 -- "$iso_dir" || usage_error "use a fresh --output-dir for a private ISO"
else
  mkdir -p -- "$iso_dir"
fi
config_tmp=$(mktemp -- "$outdir/.config.toml.XXXXXX")
trap 'rm -f -- "$config_tmp"' EXIT
printf '%s\n' "$config" > "$config_tmp"
mv -fT -- "$config_tmp" "$outdir/config.toml"
# Old artifacts stay (never deleted), but the marker makes verifiers refuse
# them until this build finishes and regenerates hash + manifest.
marker=$iso_dir/BUILD-INCOMPLETE.txt
if [[ -f "$iso_dir/boot-proof-iso.txt" ]]; then
  proof_backup=$(mktemp -- "$iso_dir/boot-proof-iso.txt.prev-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
  mv -fT -- "$iso_dir/boot-proof-iso.txt" "$proof_backup"
  echo "Moved the previous ISO boot proof to $proof_backup (rebuild invalidates it)"
fi
pre_id=$(stat -c '%i:%s:%.9Y' -- "$iso" 2>/dev/null || echo none)
printf 'A build of %s started %s and has not finished.\nAny install.iso here may be an older build; its manifest.txt/.sha256 must not be trusted.\n' \
  "$image" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$marker"
if "$private_ks"; then
  # The external builder may quote its input even in errors.
  "${cmd[@]}" >/dev/null 2>&1 || { echo 'ERROR: private ISO build failed' >&2; exit 1; }
  chmod 600 -- "$iso"
else
  "${cmd[@]}"
fi
[[ -s "$iso" ]] || { echo "ERROR: builder produced no $iso; $marker left in place" >&2; exit 1; }
if [[ "$(stat -c '%i:%s:%.9Y' -- "$iso")" == "$pre_id" ]]; then
  echo "ERROR: $iso is unchanged by this build (an older artifact); $marker left in place, old files kept" >&2
  exit 1
fi
# Rebrand before hashing/manifest: the builder's installer
# environment carries base-distro GRUB titles, volume label and
# Anaconda branding. rebrand-iso.sh verifies fail-closed; on failure
# the marker stays and no checksum/manifest is written.
"$repo/scripts/rebrand-iso.sh" "$iso" "$iso_dir/.install-rebranded.iso" || {
  echo "ERROR: ISO rebrand failed; $marker left in place, no checksum/manifest written" >&2
  exit 1
}
mv -fT -- "$iso_dir/.install-rebranded.iso" "$iso"
if "$private_ks"; then
  chmod 600 -- "$iso"
fi
ls -lh -- "$iso"
(cd -- "$iso_dir" && sha256sum install.iso > install.iso.sha256)
cat -- "$iso_dir/install.iso.sha256"
# Collect required manifest values before writing it so a failed lookup
# leaves BUILD-INCOMPLETE.txt in place.
if ! iso_sha256=$(awk '{print $1}' "$iso_dir/install.iso.sha256") ||
  ! [[ "$iso_sha256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "ERROR: cannot record ISO checksum" >&2; exit 1
fi
if ! iso_size=$(stat -c %s -- "$iso") || ! [[ "$iso_size" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: cannot record ISO size" >&2; exit 1
fi
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) ||
  { echo "ERROR: cannot record ISO timestamp" >&2; exit 1; }
{
  echo "image=$image"
  echo "image_id=$image_id"
  echo "arch=$arch"
  echo "image_created=$created"
  echo "builder=$builder"
  echo "git_rev=${head_rev:-unknown}"
  echo "built_utc=$built_utc"
  echo "format=anaconda-iso"
  echo "sha256=$iso_sha256"
  echo "size_bytes=$iso_size"
  echo "mode=$mode"
  echo "iso_volume_id=OXIDATION_1_1_AZURE"
  echo "anaconda_branding=product.img"
  echo "boot_tested=no"
} > "$iso_dir/manifest.txt"
if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
  chown "$SUDO_UID:$SUDO_GID" -- "$iso_dir" "$iso" "$iso_dir/install.iso.sha256" "$iso_dir/manifest.txt"
fi
rm -f -- "$marker"
echo "Wrote $iso_dir/install.iso.sha256 and manifest.txt (boot_tested=no)"
