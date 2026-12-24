# Oxidation: Rust everywhere (honest scope)

Goal (Chris, Dec 20 2026): plastered with Rust, services and kernel included.
Reality: nobody rewrites the Linux kernel in a session, and a from-scratch kernel
(Redox/Theseus style) has no RHEL drivers, SELinux, or VPS hardware support.
Oxidation therefore maximizes Rust in layers, in this order:

## Layer 1 - our services (Rust, shipping)
oxctl, oxpkg, oxidation-agent (liveness, readiness, and metrics on HTTP port 9109), oxidation-installer,
oxidation-init (PID 1 supervisor, container-proven, host parity pending).

## Layer 2 - packaged Rust userspace (shipping where EL10/EPEL provides it)
uutils coreutils, sudo-rs, ripgrep, fd, bat, eza, starship, zellij, bottom,
dust, duf, procs, hyperfine, zoxide, tealdeer, xh, delta - exact set is whatever
installs cleanly in the image build; Containerfile is source of truth.
Dec 24, 2026: sudo-rs is /usr/bin/sudo and uutils is the default for most
coreutils (GNU cp/mv/rm/df/stdbuf kept), ntpd-rs replaces chrony, and
socket-activated oxidation-web replaces Cockpit as default admin UI.
GNU/C fallbacks remain installed; matrix and rollback in rust-swaps.md.
dnf5 does not exist in EL10 repos yet, so dnf4/Python stay for now.

## Layer 3 - system services (roadmap)
- SSH: OpenSSH remains the shipped sshd on port 22. russh runs as an opt-in beta on port 2222 ([design + limits](ssh-russh-beta.md), [evaluation](ssh-russh-evaluation.md), [`crates/oxidation-ssh`](../crates/oxidation-ssh)); installed but preset-disabled until `oxidation-ssh-beta-enable`.
- Firewall: Rust agent over nftables netlink; firewalld stays as compat API.
- Updates: `oxpkg auto-update` stages via bootc with pre/post-stage
  health checks and compensating rollback (no post-boot watchdog);
  `oxidation-agent` only reports the reboot-window decision.
- Cockpit: Rust backend plugin first, full Rust admin UI alpha.
- Init: oxidation-init must pass cgroup v2, socket activation, journal,
  SELinux, watchdog parity before replacing systemd as host PID 1.

## Layer 4 - kernel (roadmap, no fake claims)
- Ship EL10 kernel with Rust subsystem enabled where upstream supports it
  (CONFIG_RUST, Rust drivers/modules), custom config fragment in kernel/.
- Out-of-tree Rust module skeleton in kernel/oxidation-hello/ for learning/CI.
- Long-term research track: follow Linux Rust driver merges; evaluate Redox
  (microkernel, own drivers) and Theseus lessons. A Rust kernel that boots
  arbitrary VPS hardware with RHEL compat is a multi-year, multi-person effort.

## What remains C, and why
Kernel core, glibc, systemd (for now), OpenSSH, NetworkManager, podman (Go),
Cockpit (C/JS). Each has a named Rust replacement path above or is upstream
infrastructure where compatibility beats novelty.

## Speed claim
Rust tools start faster and use less memory than Python/JS equivalents
(dnf, Ansible, Cockpit backends). Kernel/package speed is AlmaLinux-equal
until Layer 3/4 land. Benchmarks in docs/benchmarks.md, measured not promised.
