# Architecture
Core: EL10 bootc/OSTree OCI image, immutable /usr, /etc 3-way merge, /var persistent.
Kernel/glibc/systemd/SELinux/firewalld/NetworkManager upstream (RHEL compat).
Rust: oxctl, oxpkg (RPM-compat wrapper), installer/first-boot wizard, agent, Cockpit plugin + Rust web UI later, uutils/sudo-rs evaluated with fallback.
Approved 14: atomic updates/rollback; signed packages/images+SBOM (cosign/Syft SPDX); immutable rootfs; cloud-init+Ignition; Secure Boot+TPM measured boot (UKI later); first-boot wizard; oxctl+Cockpit-compatible API+Rust web UI; SELinux enforcing default; fast boot target <5s to SSH on reference VPS (measure, do not promise); live rescue image; automatic security updates staged reboot w/ health-check auto-rollback; built-in observability (metrics/logs/health); ARM64+x86_64 (x86_64 first, note EL10 x86-64-v3); reproducible builds (pinned digests, SOURCE_DATE_EPOCH, provenance).
Images: qcow2 primary VPS, raw, ISO (Anaconda/bootc), later AMI/VHD/GCE/VMDK via bootc-image-builder from same signed digest.
Init decision open: systemd PID1 recommended MVP; oxidation-init is research stub.
Package decision open: RPM-native (dnf/bootc) recommended; oxpkg wraps, not reimplements solver.
