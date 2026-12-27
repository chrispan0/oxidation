#!/bin/sh
# youki discovery for scripts/pure-boot-update-proof.sh (sourced, not run).
#
# The boot-update youki leg runs rootless on the DEV HOST, not in the
# Pure guest. On a systemd host the shipped Pure youki build
# (--no-default-features --features v2,seccomp, no systemd; Pure PID 1
# is Rust and delegates a cgroup subtree, docs/pure-containers.md)
# cannot place the container: omitted linux.cgroupsPath fails with
# "systemd cgroup feature is required, but was not enabled during
# compile time", and an explicit delegated path fails cgroup.procs
# EPERM (measured 2026-12-26). That leg needs the host-proof build
# (YOUKI_SYSTEMD=1, never shipped). Selecting the shipped binary on a
# systemd host therefore wastes the whole QEMU proof and fails late;
# discovery must prefer the host build and reject known/stamped
# no-systemd candidates there, so the leg SKIPs loudly with the exact
# build command instead. Shipped features are unchanged by this file.
#
# packaging/youki/build-youki.sh stamps <out>/youki-features.txt next
# to bin/youki; a stamp without "systemd" is proof of a no-systemd
# build wherever the binary was copied from. No stamp = unknown
# (e.g. a distro youki on PATH): auto-discovery still accepts it,
# except at the known shipped-build paths below.
#
# resolve_youki_for_proof REPO sets YOUKI (may be empty = loud SKIP),
# YOUKI_SEARCHED and YOUKI_REJECTED. Returns 1 only for an explicit
# OX_YOUKI/OX_PURE_YOUKI_BIN override that cannot run the leg
# (not executable, or stamped no-systemd on a systemd host): an
# explicit choice fails closed early, never silently skips.
# OX_YOUKI_HOST_SYSTEMD=0|1 overrides host detection (tests).

youki_host_is_systemd() {
    case "${OX_YOUKI_HOST_SYSTEMD:-}" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    [ -d /run/systemd/system ]
}

# Print the stamped feature list for a youki binary, or nothing.
youki_stamped_features() {
    _ysf_dir=$(dirname -- "$1")
    for _ysf in "$_ysf_dir/../youki-features.txt" "$_ysf_dir/youki-features.txt"; do
        if [ -f "$_ysf" ]; then
            cat "$_ysf"
            return 0
        fi
    done
    return 0
}

# 0 = stamped with systemd, 1 = stamped without, 2 = unstamped/unknown.
youki_systemd_feature() {
    _ysfeat=$(youki_stamped_features "$1")
    [ -n "$_ysfeat" ] || return 2
    case ",$_ysfeat," in
        *systemd*) return 0 ;;
        *) return 1 ;;
    esac
}

resolve_youki_for_proof() {
    _ry_repo=$1
    YOUKI=
    YOUKI_SEARCHED=
    YOUKI_REJECTED=
    if [ -n "${OX_YOUKI:-}" ] || [ -n "${OX_PURE_YOUKI_BIN:-}" ]; then
        YOUKI=${OX_YOUKI:-$OX_PURE_YOUKI_BIN}
        if [ ! -x "$YOUKI" ]; then
            echo "FAIL: youki override $YOUKI is not executable (OX_YOUKI/OX_PURE_YOUKI_BIN set); refusing to skip silently" >&2
            YOUKI=
            return 1
        fi
        youki_systemd_feature "$YOUKI"
        if [ $? -eq 1 ] && youki_host_is_systemd; then
            echo "FAIL: youki override $YOUKI is stamped no-systemd ($(youki_stamped_features "$YOUKI")) but this is a systemd host; the shipped Pure build cannot run this leg rootless here. Build the host-proof variant (never shipped) and point OX_YOUKI at it:" >&2
            echo "  YOUKI_MUSL=1 YOUKI_SYSTEMD=1 packaging/youki/build-youki.sh output/youki-host" >&2
            YOUKI=
            return 1
        fi
        return 0
    fi
    # Preferred: host-proof build first (known systemd feature),
    # then PATH / cargo installs (unknown unless stamped).
    for _ry_cand in \
        "$_ry_repo/output/youki-host/bin/youki" \
        "$(command -v youki 2>/dev/null || true)" \
        "${HOME:-/nonexistent}/.cargo/bin/youki"; do
        [ -n "$_ry_cand" ] || continue
        YOUKI_SEARCHED="$YOUKI_SEARCHED $_ry_cand"
        [ -x "$_ry_cand" ] || continue
        youki_systemd_feature "$_ry_cand"
        if [ $? -eq 1 ] && youki_host_is_systemd; then
            YOUKI_REJECTED="$YOUKI_REJECTED $_ry_cand(no-systemd-stamp)"
            continue
        fi
        YOUKI=$_ry_cand
        return 0
    done
    # Known shipped-build locations (bundle cache / rootfs build):
    # correct inside Pure, unusable for this host leg on systemd.
    for _ry_cand in \
        "$_ry_repo/output/youki/bin/youki" \
        "$_ry_repo/youki-build/bin/youki" \
        "$_ry_repo/../youki-build/bin/youki"; do
        YOUKI_SEARCHED="$YOUKI_SEARCHED $_ry_cand"
        [ -x "$_ry_cand" ] || continue
        if youki_host_is_systemd; then
            youki_systemd_feature "$_ry_cand"
            if [ $? -ne 0 ]; then
                YOUKI_REJECTED="$YOUKI_REJECTED $_ry_cand(shipped-no-systemd)"
                continue
            fi
        fi
        YOUKI=$_ry_cand
        return 0
    done
    return 0
}
