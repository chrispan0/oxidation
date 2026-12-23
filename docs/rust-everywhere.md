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
GNU coreutils/sudo remain as fallback until parity tests pass (SELinux contexts,
scriptlets, POSIX edge cases). Default PATH prefers Rust tools.

## Layer 3 - system services (roadmap)

Staged per the 2026-12-23 decisions in [rust-swaps.md](rust-swaps.md):
prototype/opt-in first, default with the incumbent kept as fallback,
fallback removal only by a later decision. Nothing here changes the
Azure beta image.

- SSH: [russh evaluation](ssh-russh-evaluation.md) and [`crates/oxidation-ssh`](../crates/oxidation-ssh) (prototype, not shipped). OpenSSH remains the shipped sshd and stays installed as backup; the Rust server is an installer choice.
- NTP: Statime (formerly ntpd-rs), stable line only, dual-run against chrony before it becomes the default. `crates/oxidation-ntp` is the config prototype.
- Network: no drop-in Rust NetworkManager replacement exists, so `crates/oxidation-net` prototypes our own netlink daemon model (wired server scope first) while NetworkManager stays shipped.
- Firewall: Rust agent over nftables netlink; firewalld stays as compat API.
- Updates: `oxpkg auto-update` stages via bootc with pre/post-stage
  health checks and compensating rollback (no post-boot watchdog);
  `oxidation-agent` only reports the reboot-window decision.
- Cockpit: `oxidation-web` is the Rust replacement track; Cockpit is dropped only at workflow parity.
- musl: static musl builds for Oxidation's own binaries where no PAM/NSS/dlopen is needed; glibc stays the system libc for RHEL compatibility.
- Init: systemd stays PID 1 (Chris, 2026-12-23). oxidation-init is a frozen container/research prototype, not a host replacement track.

## Layer 4 - kernel (roadmap, no fake claims)
- Ship EL10 kernel with Rust subsystem enabled where upstream supports it
  (CONFIG_RUST, Rust drivers/modules), custom config fragment in kernel/.
- Out-of-tree Rust module skeleton in kernel/oxidation-hello/ for learning/CI.
- Long-term research track: follow Linux Rust driver merges; evaluate Redox
  (microkernel, own drivers) and Theseus lessons. A Rust kernel that boots
  arbitrary VPS hardware with RHEL compat is a multi-year, multi-person effort.

## What remains C, and why
Kernel core, glibc, systemd, Plymouth, RPM/DNF, OpenSSH (backup),
NetworkManager (until the Rust daemon reaches parity), podman (Go),
Cockpit (until `oxidation-web` reaches parity). systemd, Plymouth,
RPM/DNF, and glibc are kept by decision, not by omission; the rest
have a named Rust replacement path above.

## Speed claim
Rust tools start faster and use less memory than Python/JS equivalents
(dnf, Ansible, Cockpit backends). Kernel/package speed is AlmaLinux-equal
until Layer 3/4 land. Benchmarks in docs/benchmarks.md, measured not promised.
