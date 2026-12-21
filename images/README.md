# Images

bootc-image-builder: qcow2/raw/ISO MVP; AMI/VHD/GCE alpha. Same signed digest.

Variants, build scripts, outputs, and honest status (built vs scripted
vs blocked) are documented in `images/variants.md`. In short:

- x86_64 OCI image: `scripts/build-image.sh` (built, phase 2)
- x86_64 qcow2: `sudo scripts/build-qcow2.sh` (blocked on rootful podman)
- ARM64 OCI image: `scripts/build-arm64.sh` (scripted, untested)
- ARM64 qcow2: `sudo scripts/build-qcow2-arm64.sh` (scripted, untested)
- Installer ISO: `sudo scripts/build-iso.sh [image]` (scripted, untested)
