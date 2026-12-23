#!/bin/bash
# Inject the Oxidation live installer GUI into an Anaconda install.img.
#
# Root cause this works around: Anaconda's /images/install.img is the
# installer environment (built by lorax/osbuild from distro repos), not
# the payload root filesystem, so it contains no Oxidation unit or
# binary and a kernel append alone cannot start the GUI there.
# bootc-image-builder has no config knob for this either: its
# installer customizations are only kickstart contents and Anaconda
# module enable/disable, and [customizations.kernel] append sets
# installed-system kernel arguments, not ISO-boot arguments.
#
# Method: squashfs pseudo-file transcode (unsquashfs -pf | mksquashfs
# -pf), which preserves modes, owners, hardlinks, device nodes and
# xattrs (including security.selinux) without a rootful extract.
# A plain extract+resquash as a non-root user would mangle ownership
# and SELinux labels, and mksquashfs append cannot add files into
# existing directories (it creates usr_1), so neither is used.
# The two injected files are root-owned with SELinux labels
# systemd_unit_file_t (unit, 0644) and bin_t (binary, 0755).
# Compression type and block size are copied from the source image;
# an unrecognised compression fails closed.
#
# Exit: 0 injected and verified, 1 verification/input failure,
# 2 usage, 3 missing tool or unreadable squashfs (inconclusive).
set -uo pipefail

usage() {
  cat <<'USAGE'
Usage: scripts/inject-live-gui-install-img.sh IN.img OUT.img UNIT.service BINARY
Injects UNIT as /usr/lib/systemd/system/oxidation-installer-gui.service
and BINARY as /usr/libexec/oxidation-installer into a copy of the
Anaconda install.img squashfs at OUT.img (must not exist).
Env: OX_UNSQUASHFS_BIN OX_MKSQUASHFS_BIN
Exit: 0 ok; 1 failure; 2 usage; 3 inconclusive.
USAGE
}
die() { echo "ERROR: $*" >&2; exit "${2:-1}"; }

case "${1:-}" in -h|--help) usage; exit 0 ;; esac
(( $# == 4 )) || { usage >&2; exit 2; }
in_img=$1 out_img=$2 unit_file=$3 binary_file=$4
unsquashfs_bin=${OX_UNSQUASHFS_BIN:-unsquashfs}
mksquashfs_bin=${OX_MKSQUASHFS_BIN:-mksquashfs}
for tool in "$unsquashfs_bin" "$mksquashfs_bin"; do
  command -v "$tool" >/dev/null 2>&1 || die "missing tool: $tool" 3
done
[[ -f "$in_img" && -s "$in_img" ]] || die "input install.img missing or empty: $in_img" 3
[[ ! -e "$out_img" ]] || die "refusing to overwrite existing $out_img"
[[ "$in_img" != "$out_img" ]] || die "input and output must differ" 2
[[ -f "$unit_file" && -s "$unit_file" ]] || die "unit file missing or empty: $unit_file"
[[ -f "$binary_file" && -s "$binary_file" ]] || die "installer binary missing or empty: $binary_file"
grep -Fxq 'ConditionKernelCommandLine=oxidation.live=1' "$unit_file" ||
  die "unit lacks the oxidation.live=1 boot gate: $unit_file"
grep -Eq '^ExecStart=/usr/libexec/oxidation-installer( |$)' "$unit_file" ||
  die "unit ExecStart does not run /usr/libexec/oxidation-installer: $unit_file"
[[ "$(head -c 4 -- "$binary_file")" == $'\177ELF' ]] ||
  die "installer binary is not an ELF executable: $binary_file"

# Stage copies under a space-free path: pseudo-file definitions embed
# the source path after `cat`, so a unit/binary path containing
# whitespace (e.g. an --output-dir with spaces) would corrupt the def.
tmp_out=""
stage_dir=$(mktemp -d /tmp/oxidation-inject.XXXXXXXX) ||
  die "cannot create staging directory"
trap '[ -n "${tmp_out:-}" ] && rm -f -- "$tmp_out"; rm -rf -- "$stage_dir"; true' EXIT
cp -- "$unit_file" "$stage_dir/unit.service" ||
  die "cannot stage unit file: $unit_file"
cp -- "$binary_file" "$stage_dir/oxidation-installer" ||
  die "cannot stage installer binary: $binary_file"
unit_file="$stage_dir/unit.service"
binary_file="$stage_dir/oxidation-installer"

stat_out=$("$unsquashfs_bin" -stat "$in_img" 2>/dev/null) ||
  die "unsquashfs cannot read $in_img" 3
compression=$(awk '/^Compression / {print $2}' <<<"$stat_out")
block_size=$(awk '/^Block size / {print $3}' <<<"$stat_out")
dict_size=$(awk '/Dictionary size / {print $3}' <<<"$stat_out")
inodes_before=$(awk '/^Number of inodes / {print $4}' <<<"$stat_out")
[[ "$block_size" =~ ^[0-9]+$ && "$inodes_before" =~ ^[0-9]+$ ]] ||
  die "cannot parse unsquashfs -stat for $in_img" 3
comp_args=(-b "$block_size")
case "$compression" in
  xz)
    comp_args+=(-comp xz -Xbcj x86)
    [[ "$dict_size" =~ ^[0-9]+$ ]] && comp_args+=(-Xdict-size "$dict_size")
    ;;
  gzip|zstd|lz4|lzo|lzma) comp_args+=(-comp "$compression") ;;
  *) die "unsupported install.img compression: ${compression:-unknown}" 3 ;;
esac

listing_before=$("$unsquashfs_bin" -l "$in_img" 2>/dev/null) ||
  die "unsquashfs cannot list $in_img" 3
for dir in usr/lib/systemd/system usr/libexec; do
  grep -Eq "(^|/)$dir\$" <<<"$listing_before" ||
    die "install.img lacks /$dir; not an Anaconda installer rootfs?"
done
if grep -Eq '(^|/)usr/(lib/systemd/system/oxidation-installer-gui\.service|libexec/oxidation-installer)$' <<<"$listing_before"; then
  die "install.img already contains the Oxidation GUI; refusing to inject twice"
fi

out_dir=$(dirname -- "$out_img")
[[ -d "$out_dir" ]] || die "output directory does not exist: $out_dir"
tmp_out=$(mktemp -- "$out_dir/.install-img-injected.XXXXXXXX") ||
  die "cannot create temp file in $out_dir"
rm -f -- "$tmp_out"

# Pseudo-file definitions: root-owned unit/binary plus SELinux labels,
# matching how lorax labels systemd units and libexec binaries.
unit_def="usr/lib/systemd/system/oxidation-installer-gui.service f 0644 0 0 cat $unit_file"
unit_xattr='usr/lib/systemd/system/oxidation-installer-gui.service x security.selinux=0tsystem_u:object_r:systemd_unit_file_t:s0\000'
bin_def="usr/libexec/oxidation-installer f 0755 0 0 cat $binary_file"
bin_xattr='usr/libexec/oxidation-installer x security.selinux=0tsystem_u:object_r:bin_t:s0\000'

echo "Transcoding $in_img ($compression, block $block_size) with GUI unit+binary injected"
if ! "$unsquashfs_bin" -pf - "$in_img" 2>/dev/null |
     "$mksquashfs_bin" - "$tmp_out" -pf - -noappend -quiet -exit-on-error \
       "${comp_args[@]}" \
       -p "$unit_def" -p "$unit_xattr" -p "$bin_def" -p "$bin_xattr" >/dev/null; then
  die "squashfs transcode failed; no output written"
fi
[[ -s "$tmp_out" ]] || die "transcode produced no output"

# Verify: exactly the two GUI paths added, nothing else changed in the
# listing, inode count +2, root ownership and modes as injected.
# LC_ALL=C on comm and sort alike: both collate by locale, and the
# expected list below is in byte order. Under en_US collation sort
# puts usr/libexec before usr/lib/systemd (punctuation ignored),
# which would reject the exact two intended paths.
listing_after=$("$unsquashfs_bin" -l "$tmp_out" 2>/dev/null) ||
  die "cannot list injected install.img"
added=$(LC_ALL=C comm -13 <(LC_ALL=C sort <<<"$listing_before") <(LC_ALL=C sort <<<"$listing_after"))
removed=$(LC_ALL=C comm -23 <(LC_ALL=C sort <<<"$listing_before") <(LC_ALL=C sort <<<"$listing_after"))
[[ -z "$removed" ]] || die "injection dropped paths from install.img: $removed"
expected_added=$(printf 'squashfs-root/usr/lib/systemd/system/oxidation-installer-gui.service\nsquashfs-root/usr/libexec/oxidation-installer')
[[ "$(LC_ALL=C sort <<<"$added")" == "$expected_added" ]] ||
  die "injection added unexpected paths: ${added:-none}"
inodes_after=$("$unsquashfs_bin" -stat "$tmp_out" 2>/dev/null |
  awk '/^Number of inodes / {print $4}')
[[ "$inodes_after" == $((inodes_before + 2)) ]] ||
  die "inode count $inodes_before -> ${inodes_after:-unknown}, expected +2"
ll_after=$("$unsquashfs_bin" -ll "$tmp_out" 2>/dev/null) ||
  die "cannot stat injected install.img"
grep -Eq '^-rw-r--r-- root/root .* squashfs-root/usr/lib/systemd/system/oxidation-installer-gui\.service$' <<<"$ll_after" ||
  die "injected unit is not root-owned 0644"
grep -Eq '^-rwxr-xr-x root/root .* squashfs-root/usr/libexec/oxidation-installer$' <<<"$ll_after" ||
  die "injected binary is not root-owned 0755"

mv -- "$tmp_out" "$out_img"
tmp_out=""
echo "Injected GUI into $out_img (inodes $inodes_before -> $inodes_after, $compression preserved)"
echo "Boot evidence still required: scripts/live-gui-iso-check.sh plus an ISO boot probe."
