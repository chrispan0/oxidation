# Oxidation OS - bootable container (bootc) image definition
# Base pinned by digest; bump deliberately, see docs/base-image.md
ARG SUDO_RS_VERSION=0.2.16
ARG STARSHIP_VERSION=1.28.1
ARG ZOXIDE_VERSION=0.11.0
ARG BOTTOM_VERSION=0.15.0
ARG BASE_IMAGE=quay.io/almalinuxorg/almalinux-bootc:10@sha256:1006130a05d9cee08e07d25bebeacdd708d1f94281f09f7a1211436fe520cfcf

# --- Rust builder: compile Oxidation userspace against EL10 glibc ---
FROM ${BASE_IMAGE} AS builder
RUN dnf install -y --setopt=install_weak_deps=False cargo rust gcc && dnf clean all
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY installer/oxidation.ks.in ./installer/oxidation.ks.in
COPY installer/gui/index.html ./installer/gui/index.html
# oxidation-ssh-beta (russh, port 2222) ships installed but disabled:
# preset off, no User= drop-in, no host key, no firewall opening until
# an operator runs oxidation-ssh-beta-enable. OpenSSH on port 22 is
# the supported login path and the rollback (docs/ssh-russh-beta.md).
# oxidation-telemetry ships with HTTPS (rustls feature; the workspace
# build above is the no-TLS default, so rebuild it after) plus a weekly
# timer that is a no-op unless the operator opted in at install
# (asked, default no) or via `oxidation-telemetry opt-in`.
# Cache mounts (never in a layer): on a persistent builder (laptop,
# BITSoc, self-hosted) the registry and target dir survive between
# builds, so a crates-only change recompiles only what changed. On an
# ephemeral GitHub runner they start empty and cost nothing. Cargo
# fingerprint checks decide reuse; --no-cache still forces a clean build.
RUN --mount=type=cache,id=oxidation-cargo-registry,target=/tmp/cargo/registry \
    --mount=type=cache,id=oxidation-cargo-git,target=/tmp/cargo/git \
    --mount=type=cache,id=oxidation-cargo-target,target=/src/target,sharing=locked \
    CARGO_HOME=/tmp/cargo cargo build --release --workspace && \
    install -Dm0755 target/release/oxctl /out/usr/bin/oxctl && \
    install -Dm0755 target/release/oxpkg /out/usr/bin/oxpkg && \
    install -Dm0755 target/release/oxidation-agent /out/usr/libexec/oxidation-agent && \
    install -Dm0755 target/release/oxidation-web /out/usr/libexec/oxidation-web && \
    install -Dm0755 target/release/oxidation-installer /out/usr/libexec/oxidation-installer && \
    install -Dm0755 target/release/oxidation-firstboot /out/usr/libexec/oxidation-firstboot && \
    install -Dm0755 target/release/oxidation-init /out/usr/libexec/oxidation-init && \
    install -Dm0755 target/release/oxidation-backup /out/usr/libexec/oxidation-backup && \
    install -Dm0755 target/release/oxidation-fw /out/usr/libexec/oxidation-fw && \
    install -Dm0755 target/release/oxidation-guard /out/usr/libexec/oxidation-guard && \
    install -Dm0755 target/release/oxidation-log /out/usr/libexec/oxidation-log && \
    install -Dm0755 target/release/oxidation-update /out/usr/libexec/oxidation-update && \
    install -Dm0755 target/release/oxidation-ssh-beta /out/usr/libexec/oxidation-ssh-beta && \
    CARGO_HOME=/tmp/cargo cargo build --release -p oxidation-telemetry --features rustls && \
    install -Dm0755 target/release/oxidation-telemetry /out/usr/bin/oxidation-telemetry

# --- Self-built Rust tools: own stage, independent of crates/ ---
# This used to be a second RUN in the builder stage, so every crates/
# change invalidated the layer chain and rebuilt sudo-rs, starship,
# zoxide and bottom from source on every image build. As its own stage
# it only rebuilds when a pinned version below changes (with a layer
# cache) and can build in parallel with the workspace stage
# (podman build --jobs 2 on many-core hosts).
# Self-built Rust tools missing from EL10/EPEL (see docs/rust-tools.md).
# Versions pinned; --locked uses each crate's published Cargo.lock.
# sudo-rs is staged in /usr/libexec/oxidation-rust and swapped onto
# /usr/bin/sudo (+su, /usr/sbin/visudo) in the final stage AFTER dnf,
# so no package transaction can overwrite it. The EL10 C originals are
# preserved as sudo-c/su-c/visudo-c (fallback, docs/rust-swaps.md);
# sudo-rs/su-rs/visudo-rs remain as compat symlinks.
FROM ${BASE_IMAGE} AS rust-tools
ARG SUDO_RS_VERSION
ARG STARSHIP_VERSION
ARG ZOXIDE_VERSION
ARG BOTTOM_VERSION
RUN dnf install -y --setopt=install_weak_deps=False cargo rust gcc pam-devel && dnf clean all
RUN --mount=type=cache,id=oxidation-cargo-registry,target=/tmp/cargo/registry \
    --mount=type=cache,id=oxidation-cargo-git,target=/tmp/cargo/git \
    --mount=type=cache,id=oxidation-rust-tools-target,target=/tmp/rust-tools-target,sharing=locked \
    export CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/rust-tools-target && \
    export CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/rust-tools-target && \
    cargo install --locked --root /tmp/rust-tools --version "${SUDO_RS_VERSION}" sudo-rs --features pam-login && \
    cargo install --locked --root /tmp/rust-tools --version "${STARSHIP_VERSION}" starship && \
    cargo install --locked --root /tmp/rust-tools --version "${ZOXIDE_VERSION}" zoxide && \
    cargo install --locked --root /tmp/rust-tools --version "${BOTTOM_VERSION}" bottom && \
    strip /tmp/rust-tools/bin/sudo /tmp/rust-tools/bin/su /tmp/rust-tools/bin/visudo \
          /tmp/rust-tools/bin/starship /tmp/rust-tools/bin/zoxide /tmp/rust-tools/bin/btm && \
    install -Dm4755 /tmp/rust-tools/bin/sudo /out/usr/libexec/oxidation-rust/sudo && \
    install -Dm4755 /tmp/rust-tools/bin/su /out/usr/libexec/oxidation-rust/su && \
    install -Dm0755 /tmp/rust-tools/bin/visudo /out/usr/libexec/oxidation-rust/visudo && \
    install -Dm0755 /tmp/rust-tools/bin/starship /out/usr/bin/starship && \
    install -Dm0755 /tmp/rust-tools/bin/zoxide /out/usr/bin/zoxide && \
    install -Dm0755 /tmp/rust-tools/bin/btm /out/usr/bin/btm && \
    du -sh /out/usr/libexec/oxidation-rust/sudo /out/usr/libexec/oxidation-rust/su /out/usr/libexec/oxidation-rust/visudo \
           /out/usr/bin/starship /out/usr/bin/zoxide /out/usr/bin/btm

# --- Oxidation OS image ---
FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="Oxidation OS" \
      org.opencontainers.image.description="Rust-first server Linux, RHEL-compatible, atomic, SELinux enforcing" \
      org.opencontainers.image.source="https://github.com/chrispan0/oxidation" \
      org.opencontainers.image.version="2.1.0-alpha" \
      containers.bootc=1

# Server packages, rootfs overlay, Plymouth splash and SELinux module in
# ONE layer (docs/image-size.md). Every extra dnf/semodule layer recopies
# the whole rpmdb.sqlite (~43 MB) and SELinux policy store (~16 MB) into
# the image even though only the final copy is ever used, so package
# install, overlay, policy compile and the initramfs rebuild must stay in
# a single RUN. The overlay is copied in after dnf so Oxidation configs
# (cloud-init, firewalld, sshd, plymouth, selinux) win over package files,
# exactly as the old COPY-after-install order did. selinux-policy-devel is
# build-only and removed again in the same layer, so the shipped image
# carries just the compiled module. dnf-plugins-core and
# selinux-policy-targeted-extra are named explicitly: they used to arrive
# as side effects of the old split transactions (epel-release weak deps /
# selinux-policy-devel) and must not silently drop out of the image.
# The google-noto-sans-*-vf-fonts set covers the scripts Anaconda's
# language list offers (Ethiopic/Amharic, Arabic, Hebrew, Indic, Thai,
# Lao, Khmer, Myanmar, Armenian, Georgian, Cherokee, Canadian
# Aboriginal, Thaana, Syriac) for the installed system. The installer
# rootfs is a separate package set and does not inherit payload
# fonts (verified in the 1.0 Azure install.img), so copies of these
# fonts also ride the product.img overlay
# (installer/anaconda-branding/usr/share/fonts/). Latin/Greek/
# Cyrillic (Noto Sans VF) and CJK come from
# the base/installer already. ntpd-rs (EPEL, Rust) replaces chrony
# for time sync; rootfs/etc/ntpd-rs/ntp.toml points it at Canada's
# national NTP service (time.nrc.ca) and chrony is removed below so
# two daemons never discipline the clock. sudo is named explicitly:
# its PAM services (/etc/pam.d/sudo, sudo-i), /etc/sudoers and the C
# faillock: authselect local with-faillock is selected in the RUN below
# (the base profile ships without it, so wrong-password lockout was
# inert on the 2026-12-24 enforcing proof VM until enabled in-VM);
# rootfs/etc/security/faillock.conf pins deny/unlock explicitly.
# fallback binaries (sudo-c) must not depend on base-image contents.
# Builder outputs are copied AFTER the dnf layer below, not before:
# copying them first invalidated the whole package/overlay/SELinux/
# dracut layer on every crates/ change. The overlay and package set do
# not depend on the Oxidation binaries (no path overlap), so the dnf
# layer now only rebuilds when packages, rootfs/ or selinux/ change.
COPY rootfs/ /tmp/oxidation-rootfs/
COPY selinux/ /tmp/oxidation-selinux/
RUN dnf install -y --setopt=install_weak_deps=False epel-release && \
    dnf install -y --setopt=install_weak_deps=False \
      uutils-coreutils fish ripgrep fd-find bat duf git-delta helix lsd atuin \
      cockpit cockpit-podman cockpit-selinux \
      cloud-init firewalld openssh-server ntpd-rs sudo kexec-tools \
      google-noto-sans-ethiopic-vf-fonts google-noto-sans-arabic-vf-fonts \
      google-noto-sans-hebrew-vf-fonts google-noto-sans-armenian-vf-fonts \
      google-noto-sans-georgian-vf-fonts google-noto-sans-bengali-vf-fonts \
      google-noto-sans-devanagari-vf-fonts google-noto-sans-gujarati-vf-fonts \
      google-noto-sans-gurmukhi-vf-fonts google-noto-sans-kannada-vf-fonts \
      google-noto-sans-malayalam-vf-fonts google-noto-sans-oriya-vf-fonts \
      google-noto-sans-sinhala-vf-fonts google-noto-sans-tamil-vf-fonts \
      google-noto-sans-telugu-vf-fonts google-noto-sans-thai-vf-fonts \
      google-noto-sans-lao-vf-fonts google-noto-sans-khmer-vf-fonts \
      google-noto-sans-myanmar-vf-fonts google-noto-sans-cherokee-vf-fonts \
      google-noto-sans-canadian-aboriginal-vf-fonts \
      google-noto-sans-thaana-vf-fonts google-noto-sans-syriac-vf-fonts \
      google-noto-sans-symbols-vf-fonts \
      podman qemu-guest-agent \
      selinux-policy-targeted selinux-policy-extra policycoreutils \
      dnf-plugins-core \
      NetworkManager NetworkManager-wifi wpa_supplicant \
      plymouth plymouth-plugin-script plymouth-plugin-label \
      policycoreutils-python-utils selinux-policy-devel \
    && { test -n "$(find /usr/lib64/plymouth -maxdepth 1 -type f -name 'label*.so' -print -quit)" \
         || { echo 'Missing Plymouth label plugin (label*.so) in /usr/lib64/plymouth' >&2; exit 1; }; } \
    && cp -a /tmp/oxidation-rootfs/. / \
    && plymouth-set-default-theme oxidation \
    && make -C /tmp/oxidation-selinux \
    && semodule -i /tmp/oxidation-selinux/oxidation.pp \
    && semanage port -a -t oxidation_agent_port_t -p tcp 9109 \
    && semanage port -a -t oxidation_web_port_t -p tcp 9091 \
    && semanage port -a -t oxidation_ssh_port_t -p tcp 2222 \
    && authselect select local with-faillock --force \
    && grep -q pam_faillock.so /etc/pam.d/system-auth \
    && grep -q pam_faillock.so /etc/pam.d/password-auth \
    && rm -rf /var/lib/authselect/backups \
    && mkdir -p /usr/lib/bootc/kargs.d \
    && printf 'kargs = ["rhgb", "quiet"]\n' > /usr/lib/bootc/kargs.d/10-oxidation-plymouth.toml \
    && kver="$(basename /usr/lib/modules/*)" \
    && dracut --force --no-hostonly --reproducible "/usr/lib/modules/${kver}/initramfs.img" "${kver}" \
    && lsinitrd "/usr/lib/modules/${kver}/initramfs.img" > /tmp/initrd.lst \
    && { grep -q 'usr/lib64/plymouth/label-freetype.so' /tmp/initrd.lst \
         && grep -q 'usr/share/fonts/Plymouth.ttf' /tmp/initrd.lst \
         && grep -Eq 'usr/bin/fc-match$' /tmp/initrd.lst \
         || { echo 'initramfs lacks Plymouth text support (label-freetype, Plymouth.ttf, fc-match shim)' >&2; exit 1; }; } \
    && dnf remove -y selinux-policy-devel chrony python-unversioned-command \
    && dnf clean all \
    && rm -rf /tmp/oxidation-rootfs /tmp/oxidation-selinux /tmp/initrd.lst \
              /var/cache/* /var/log/* /var/lib/dnf /var/lib/selinux \
              /var/lib/plymouth /var/spool/plymouth

COPY --from=builder /out/ /
COPY --from=rust-tools /out/ /
# sudo-rs swap and uutils links: after dnf (no package transaction can
# overwrite them) and after the builder copies they depend on. Small
# layer: only the swapped/linked paths are recopied.
RUN cp -a /usr/bin/sudo /usr/bin/sudo-c \
    && cp -a /usr/bin/su /usr/bin/su-c \
    && cp -a /usr/sbin/visudo /usr/sbin/visudo-c \
    && install -m 4755 -o root -g root /usr/libexec/oxidation-rust/sudo /usr/bin/sudo \
    && install -m 4755 -o root -g root /usr/libexec/oxidation-rust/su /usr/bin/su \
    && install -m 0755 -o root -g root /usr/libexec/oxidation-rust/visudo /usr/sbin/visudo \
    && ln -sf sudo /usr/bin/sudo-rs \
    && ln -sf su /usr/bin/su-rs \
    && ln -sf ../sbin/visudo /usr/bin/visudo-rs \
    && rm -rf /usr/libexec/oxidation-rust \
    && mkdir -p /usr/libexec/gnu-coreutils \
    && for uu in /usr/bin/uu_*; do \
         name="${uu#/usr/bin/uu_}"; \
         case "$name" in cp|mv|rm|df|stdbuf) continue ;; esac; \
         [ -e "/usr/bin/$name" ] || continue; \
         ln -f "/usr/bin/$name" "/usr/libexec/gnu-coreutils/$name"; \
         ln -sf "uu_$name" "/usr/bin/$name"; \
       done

# Identity: EL10 repos/compat underneath, Oxidation branding on every
# user-visible surface (os-release drives Cockpit branding selection via
# ID=oxidation -> /usr/share/cockpit/branding/oxidation). Vendor fields
# naming the upstream base are deleted, not rewritten. VERSION_ID is
# the EL platform version ("10"), the derivative convention:
# bootc-image-builder loads distro definitions for ID+VERSION_ID and
# ID_LIKE, and only rhel-10 exists (oxidation-1.0.0 fails parsing,
# oxidation-1.0 has no definitions; Beta ISO runs 51358472092 and
# 51361442641). The Oxidation version lives in VERSION/PRETTY_NAME,
# which Cockpit, the web UI and telemetry display.
# dnf $releasever stays 10 because it comes from the installed
# system-release package, verified 2026-12-23, and ID_LIKE/PLATFORM_ID
# stay for EL10 compatibility detection. The release-file contents and
# dnf repo display names are Oxidation; repo URLs, GPG keys and package
# vendor metadata remain the upstream EL10 ones.
RUN sed -i \
      -e 's/^NAME=.*/NAME="Oxidation OS"/' \
      -e 's/^VERSION=.*/VERSION="2.1.0-alpha"/' \
      -e 's/^VERSION_ID=.*/VERSION_ID="10"/' \
      -e 's/^PRETTY_NAME=.*/PRETTY_NAME="Oxidation OS 2.1.0-alpha"/' \
      -e 's/^ID=.*/ID="oxidation"/' \
      -e 's/^ID_LIKE=.*/ID_LIKE="rhel centos fedora"/' \
      -e 's/^ANSI_COLOR=.*/ANSI_COLOR="0;36"/' \
      -e 's|^HOME_URL=.*|HOME_URL="https://github.com/chrispan0/oxidation"|' \
      -e '/^LOGO=/d; /^CPE_NAME=/d; /^DOCUMENTATION_URL=/d; /^SUPPORT_URL=/d' \
      -e '/^BUG_REPORT_URL=/d; /^VENDOR_NAME=/d; /^VENDOR_URL=/d' \
      -e '/^ALMALINUX_/d; /^REDHAT_SUPPORT_/d; /^SUPPORT_END=/d; /^RELEASE_TYPE=/d' \
      /usr/lib/os-release \
    && printf '%s\n' 'LOGO="oxidation"' 'VARIANT="Bronze"' 'VARIANT_ID="bronze"' \
         'CPE_NAME="cpe:/o:oxidation:oxidation:2.1.0-alpha"' \
         'DOCUMENTATION_URL="https://github.com/chrispan0/oxidation/tree/main/docs"' \
         'BUG_REPORT_URL="https://github.com/chrispan0/oxidation/issues"' \
         'VENDOR_NAME="Oxidation OS"' 'VENDOR_URL="https://oxidation.me/"' \
         >> /usr/lib/os-release \
    && printf 'Oxidation OS release 2.1.0-alpha (Bronze)\n' > /etc/almalinux-release \
    && printf 'cpe:/o:oxidation:oxidation:2.1.0-alpha\n' > /etc/system-release-cpe \
    && for repo_file in /etc/yum.repos.d/almalinux-*.repo; do \
         [ -e "$repo_file" ] || continue; \
         sed -i -e 's/^name=AlmaLinux \$releasever - /name=Oxidation OS 1.1 Azure (EL10 /' \
                -e '/^name=Oxidation OS 1.1 Azure/ s/$/)/' "$repo_file"; \
       done \
    && systemctl disable kdump.service bluetooth.service sssd.service irqbalance.service bootc-fetch-apply-updates.timer \
    && systemctl disable cockpit.socket oxidation-web.service \
    && systemctl enable oxidation-agent oxidation-ca-trust oxidation-etc-repair sshd firewalld oxidation-web.socket cloud-init-local cloud-init cloud-config cloud-final qemu-guest-agent ntpd-rs NetworkManager oxidation-kdump.timer oxidation-cockpit-issue.timer podman.socket oxidation-update-stage.timer oxidation-telemetry.timer \
    && systemctl set-default multi-user.target

# bootc/ostree hygiene: no mutable state baked into /var or /home.
# Per-instance identity must not ship in the image: purge SSH host keys
# (regenerated by sshd-keygen.target / cloud-init on first boot), the
# machine-id (systemd generates a fresh one; empty file = uninitialized),
# the systemd random seed, and any NetworkManager connection profiles
# (bound to a build/proof NIC; NM auto-creates a DHCP wired profile
# on boot and cloud-init renders its own), so clones never share an
# identity or a dead NIC profile. No hostname is baked in either:
# the builder masks /etc/hostname, so the booted name comes from
# kickstart/cloud-init/the operator (rootfs/etc/hostname is the
# installer-side default, "oxidation").
RUN rm -rf /var/cache/* /var/log/* /var/lib/dnf /var/lib/cloud /tmp/* /run/* 2>/dev/null; \
    rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
          /etc/NetworkManager/system-connections/*.nmconnection \
          /var/lib/systemd/random-seed; \
    : > /etc/machine-id; \
    bootc container lint

# Stamp the revision so the freshness guard can recognize cache-hit rebuilds.
ARG OX_GIT_REV=unknown
LABEL org.opencontainers.image.revision="$OX_GIT_REV"
