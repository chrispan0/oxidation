# Base image decision (Phase 2, 2026-12-20)

Chosen: AlmaLinux 10 bootc, pinned by digest.
- Image: quay.io/almalinuxorg/almalinux-bootc:10
- Index digest: sha256:b4d7a7f3d3d7a5f655f6b7b0e699f0cf5a707985c95c74f970ecc3f4c3a7ca3e (2026-12-19)
- Architectures: amd64, amd64_v2, arm64. The v2 variant matters for older/cheap VPS CPUs; EL10 default is x86-64-v3.
- Size: about 860 MiB compressed for amd64 (10.3), smallest of the candidates checked.
- RHEL-compatible EL10 userland, SELinux, firewalld, Cockpit, dnf/RPM.
- Status: official AlmaLinux bootc images, still labelled experimental upstream. Track upstream; do not fork silently.

Alternatives checked:
- CentOS Stream 10 bootc (quay.io/centos-bootc/centos-bootc:stream10, digest sha256:0df2ed8fd881b36b34f559c59eb5c4a51992f69b1ce05203307ce29ed1a76f87): most official RHEL-family bootc base, several GB, x86-64-v3 only. Fallback if Alma bootc stalls.
- Fedora bootc 43 (quay.io/fedora/fedora-bootc:43, digest sha256:836e4f50ba2840c7bd01639ebcddc3f85b9e1c32388d83442065a216b133aff7): newest packages, short lifecycle, not RHEL-compatible. Dev/reference only.
- Rocky Linux: no official bootc base image found.

Update policy: bump pinned digest deliberately in its own signed commit, with boot test result in commit body.
