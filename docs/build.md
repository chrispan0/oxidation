# Building Oxidation OS

1. Image: `scripts/build-image.sh` -> `localhost/oxidation:dev` (bootc OCI image).
   Base AlmaLinux 10 bootc pinned by digest, Rust crates built in builder stage.
2. Disk: `sudo scripts/build-qcow2.sh` -> `output/qcow2/disk.qcow2` via bootc-image-builder.
   Needs rootful podman, privileged builder, roughly 15 GB free.

   Run it from the repo root, with a current image in rootful storage.
   The relative `scripts/...` path only resolves inside the checkout:
   on 2026-12-21 the `podman save | sudo podman load` half succeeded
   from `~`, then `sudo scripts/build-qcow2.sh` failed immediately
   (no `~/scripts`), so no qcow2 was built. Exact sequence:

   ```sh
   cd ~/Oxidation
   scripts/build-image.sh   # refresh localhost/oxidation:dev from main
   podman save localhost/oxidation:dev | sudo podman load
   sudo scripts/build-qcow2.sh
   ls -lh output/qcow2/disk.qcow2
   scripts/boot-test.sh --check
   ```

   Do not skip the rebuild: a stale `:dev` tag converts fine and
   silently boot-tests an old image.
3. Boot test: `scripts/boot-test.sh`, SSH forwarded to localhost:2222, Cockpit :9090.
4. VPS: upload qcow2/raw to provider custom image, cloud-init injects user/keys.
   Later: AMI/VHD/GCE/VMDK from same signed digest, cosign + SBOM in CI.

Disk budget: base about 0.9 GB compressed, built image a few GB, qcow2 sparse.
Abort/pause if a step would need over 20 GB on the build host.

## ARM64

`scripts/build-arm64.sh` builds `localhost/oxidation:dev-arm64`. The
pinned base digest is a multi-arch index including arm64, and the
Containerfile has no arch-specific downloads. On an x86_64 host the
build still needs qemu-aarch64 binfmt registration (admin once, no
rootless route): without it the arm64 base pulls fine rootless but
every RUN step dies with `Exec format error`. Until that is enabled,
the native `ubuntu-24.04-arm` matrix job in `.github/workflows/image.yml`
is the ARM64 build/lint/smoke proof; qcow2/ISO/boot-test for arm64
remain unproven.
