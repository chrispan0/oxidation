#!/bin/bash
# Install the fc-match shim Plymouth's label-freetype plugin needs in the
# initramfs to render any splash text. See
# rootfs/usr/libexec/oxidation-fc-match and docs/boot-splash.md.
check() {
    [[ -x /usr/libexec/oxidation-fc-match ]] || return 1
    return 0
}

depends() {
    echo plymouth
    return 0
}

install() {
    inst_simple /usr/libexec/oxidation-fc-match /usr/bin/fc-match
}
