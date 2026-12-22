# Phase 2 build report (2026-12-20)

Steps done, each a signed commit pushed to main:
1. Base decision: AlmaLinux 10 bootc pinned digest (docs/base-image.md).
2. Rootfs overlay: SELinux enforcing, firewalld ssh+cockpit, cloud-init, branding, presets.
3. Containerfile: Rust builder stage on EL10, cockpit/cloud-init/firewalld/podman/qemu-guest-agent, oxctl/oxpkg/agent/installer in image, os-release Oxidation.
4. Scripts: build-image, build-qcow2, boot-test + docs/build.md.
5. Fix CARGO_HOME (bootc /root symlink broke cargo cache lock).
6. Fix /var dnf/cloud state, bootc lint now fails build on warning.

Build result: SUCCESS
- localhost/oxidation:dev, 1.67 GB, image 49721604bec7
- bootc container lint: 14 checks passed, 1 skipped, 0 warnings
- Smoke: oxctl status runs in image; os-release NAME=Oxidation OS ID=oxidation;
  SELINUX=enforcing; sshd/firewalld/cockpit.socket/cloud-init enabled.
- Disk: 335 GB free before/after (88% used), build used about 1 GB net. Under 20 GB budget.

qcow2 / QEMU boot test: BLOCKED, not faked
- bootc-image-builder pulled OK, then refused: must run in rootful (not rootless) podman.
- Laptop sudo requires password (no passwordless sudo), so rootful build cannot run unattended.
- KVM present (/dev/kvm), OVMF present, qemu present. Once qcow2 exists boot-test.sh should work.
- Unblock: Chris runs sudo scripts/build-qcow2.sh once (needs image in rootful storage:
  sudo podman pull/build first, or podman save | sudo podman load), then scripts/boot-test.sh.
