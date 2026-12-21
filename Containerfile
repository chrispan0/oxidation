# Oxidation OS - bootable container (bootc) image definition
# Base pinned by digest; bump deliberately, see docs/base-image.md
ARG BASE_IMAGE=quay.io/almalinuxorg/almalinux-bootc:10@sha256:b4d7a7f3d3d7a5f655f6b7b0e699f0cf5a707985c95c74f970ecc3f4c3a7ca3e

# --- Rust builder: compile Oxidation userspace against EL10 glibc ---
FROM ${BASE_IMAGE} AS builder
RUN dnf install -y --setopt=install_weak_deps=False cargo rust gcc && dnf clean all
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN CARGO_HOME=/tmp/cargo cargo build --release --workspace && \
    install -Dm0755 target/release/oxctl /out/usr/bin/oxctl && \
    install -Dm0755 target/release/oxpkg /out/usr/bin/oxpkg && \
    install -Dm0755 target/release/oxidation-agent /out/usr/libexec/oxidation-agent && \
    install -Dm0755 target/release/oxidation-installer /out/usr/libexec/oxidation-installer && \
    install -Dm0755 target/release/oxidation-init /out/usr/libexec/oxidation-init

# --- Oxidation OS image ---
FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="Oxidation OS" \
      org.opencontainers.image.description="Rust-first server Linux, RHEL-compatible, atomic, SELinux enforcing" \
      org.opencontainers.image.source="https://github.com/chrispan0/oxidation" \
      org.opencontainers.image.version="0.1.0-dev" \
      containers.bootc=1

# Server packages: admin UI, provisioning, firewall, containers, guest agent
RUN dnf install -y epel-release && dnf install -y --setopt=install_weak_deps=False \
      uutils-coreutils fish ripgrep fd-find bat duf git-delta helix lsd atuin \
      cockpit cockpit-podman cockpit-selinux \
      cloud-init firewalld openssh-server \
      podman qemu-guest-agent \
      selinux-policy-targeted policycoreutils \
      NetworkManager \
    && dnf clean all \
    && rm -rf /var/cache/* /var/log/* /tmp/*

# Oxidation Rust userspace + rootfs overlay (branding, SELinux, firewall, cloud-init)
COPY --from=builder /out/ /
COPY rootfs/ /

# Plymouth boot splash + SELinux policy module (docs/boot-splash.md, selinux/).
# Theme files arrive via rootfs/ above; selinux-policy-devel is build-only
# and removed again so the shipped image carries just the compiled module.
COPY selinux/ /tmp/oxidation-selinux/
RUN dnf install -y --setopt=install_weak_deps=False \
      plymouth plymouth-plugin-script policycoreutils-python-utils selinux-policy-devel \
    && plymouth-set-default-theme oxidation \
    && make -C /tmp/oxidation-selinux \
    && semodule -i /tmp/oxidation-selinux/oxidation.pp \
    && semanage port -a -t oxidation_agent_port_t -p tcp 9109 \
    && mkdir -p /usr/lib/bootc/kargs.d \
    && printf 'kargs = ["rhgb", "quiet"]\n' > /usr/lib/bootc/kargs.d/10-oxidation-plymouth.toml \
    && kver="$(basename /usr/lib/modules/*)" \
    && dracut --force --no-hostonly --reproducible "/usr/lib/modules/${kver}/initramfs.img" "${kver}" \
    && dnf remove -y selinux-policy-devel \
    && dnf clean all \
    && rm -rf /tmp/oxidation-selinux /var/cache/* /var/log/* /var/lib/selinux /var/lib/plymouth /var/spool/plymouth

# Identity: keep Alma repos/compat, present as Oxidation
RUN sed -i \
      -e 's/^NAME=.*/NAME="Oxidation OS"/' \
      -e 's/^PRETTY_NAME=.*/PRETTY_NAME="Oxidation OS 0.1 (AlmaLinux 10 base)"/' \
      -e 's/^ID=.*/ID="oxidation"/' \
      -e 's/^ID_LIKE=.*/ID_LIKE="rhel centos fedora"/' \
      /usr/lib/os-release \
    && systemctl enable oxidation-agent sshd firewalld cockpit.socket cloud-init cloud-config cloud-final qemu-guest-agent podman.socket \
    && systemctl set-default multi-user.target

# bootc/ostree hygiene: no mutable state baked into /var or /home
RUN rm -rf /var/cache/* /var/log/* /var/lib/dnf /var/lib/cloud /tmp/* /run/* 2>/dev/null; \
    bootc container lint
