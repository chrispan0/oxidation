# Benchmarks (measured, laptop container, Dec 20 2026)
- Image size: 1.67 GB before Rust tools -> 1.8 GB after (uutils, fish, rg, fd, bat, helix, lsd, atuin, delta, duf)
- Image build: ~61-67s cached layers
- bootc lint: 13 passed, 1 skipped, 1 warning (/var SELinux module state from package installs)
- oxctl status / agent --once: instant (<50ms, std-only static-ish binaries ~300-500KB)
- Boot time: NOT measured yet, qcow2 blocked on rootful podman (sudo password)
- Kernel speed: AlmaLinux-equal, no claim otherwise
