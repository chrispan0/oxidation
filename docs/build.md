# Building Oxidation OS

1. Image: `scripts/build-image.sh` -> `localhost/oxidation:dev` (bootc OCI image).
   Base AlmaLinux 10 bootc pinned by digest, Rust crates built in builder stage.
2. Disk: `sudo scripts/build-qcow2.sh` -> `output/qcow2/disk.qcow2` via bootc-image-builder.
   Needs rootful podman, privileged builder, roughly 15 GB free.
3. Boot test: `scripts/boot-test.sh`, SSH forwarded to localhost:2222, Cockpit :9090.
4. VPS: upload qcow2/raw to provider custom image, cloud-init injects user/keys.
   Later: AMI/VHD/GCE/VMDK from same signed digest, cosign + SBOM in CI.

Disk budget: base about 0.9 GB compressed, built image a few GB, qcow2 sparse.
Abort/pause if a step would need over 20 GB on the build host.
