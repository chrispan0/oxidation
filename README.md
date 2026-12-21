# Oxidation OS
Rust-forward, RHEL-compatible, image-mode server distro staging.
Not a new kernel, not a RHEL rebuild. Linux kernel + EL10-family bootc base,
immutable rootfs, atomic updates/rollback, Rust userspace tooling.
See docs/architecture.md, docs/roadmap.md, docs/decisions.md.
Build: cargo build --workspace && cargo test --workspace
