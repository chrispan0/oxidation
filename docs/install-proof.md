# Install proof: fresh ISO install plus NoCloud seed first boot

This page records what the scripted install proof does and does
not prove, and the result of the 2026-12-24 run on the integration
branch. It exists because a real failure hid here: an
Anaconda-installed system shipped with a 0-byte CA bundle and
0-byte SSH host keys in `/etc`, so cloud-init crashed importing
`requests` against the empty bundle, the NoCloud seed never
provisioned a key, and SSH never came up
([perf-slim.md](perf-slim.md)). The fixes are a kickstart `%post`
repair, `oxidation-ca-trust.service`, and
`oxidation-etc-repair.service` ordered before cloud-init. This
proof is the retest of that exact shape.

## The run

```sh
scripts/build-image.sh localhost/oxidation:install-proof
scripts/build-iso-rootless-proof.sh \
  --image localhost/oxidation:install-proof \
  --ssh-pubkey-file /path/to/throwaway.pub \
  --output-dir output/install-proof-iso
scripts/iso-install-test.sh --seed-first-boot \
  --key /path/to/throwaway \
  --log-dir output/install-proof \
  output/install-proof-iso/oxidation-proof.iso
```

The rootless proof ISO remasters a checksum-pinned AlmaLinux boot
ISO with the Oxidation image embedded as an OCI layout and an
unattended kickstart. It is not a bootc-image-builder ISO, and it
embeds the throwaway public key, so it is a test artifact that is
never published. Public media is keyless
([installer.md](installer.md)). The target is a new scratch qcow2
file; no real disk is touched, and no sudo is needed.

Three phases, one QEMU/UEFI VM shape (2 vCPU, 4 GiB):

1. Install from the ISO to the empty scratch disk. QEMU exiting
   cleanly after the kickstart poweroff is the finished signal; an
   exit under 60 s cannot be an install and fails.
2. First boot of the installed disk with a NoCloud (`cidata`) seed
   attached: instance-id `oxidation-install-proof-1`, hostname
   `oxidation-proof`, the throwaway key, and a `write_files`
   marker. Probes over key-only SSH must all pass:
   - `cloud-init status --wait` exits 0, hostname is
     `oxidation-proof`, seed marker present (the seed was consumed,
     not ignored);
   - key-only SSH as `oxidation`, sshd
     `passwordauthentication no`;
   - `sudo -n true` works (NOPASSWD; the key is root-equivalent,
     as on other cloud images);
   - SELinux `Enforcing`, systemd `running`, 0 failed units;
   - CA bundle and SSH host key are non-empty files, host key
     fingerprint reported;
   - telemetry reports disabled;
   - PID 1 is systemd and a booted bootc deployment is reported.
3. Guest poweroff, then a reboot with no seed attached. SSH,
   hostname, seed marker, SELinux, 0 failed units, and the exact
   host key fingerprint from phase 2 must all persist.

Any probe failure fails the run with the serial log tail. A
timeout in phase 1 exits 3 (inconclusive), which is not proof the
ISO is broken.

## What this does not prove

- The bootc-image-builder ISO route (rootful Podman or CI). The
  payload image and kickstart repair are shared; the ISO
  construction is not.
- Secure Boot, the live GUI installer, or bare-metal hardware.
  Bare-metal Wi-Fi cannot associate yet
  ([bare-metal.md](bare-metal.md)).
- Provider datasources (DigitalOcean, Hetzner, Vultr, Oracle).
  Only NoCloud is exercised here.
- Upgrade or rollback. That path has its own lab and its own
  stated gaps ([update.md](update.md)).

## Result: 2026-12-24

Passed on the second run. The first run is kept in the record
because it found a real bug.

- Base: integration branch `integrate/swarm-20261224` at
  `007e1e3` (CA-trust and host-key repair, speed-slim, and Rust
  swaps merged; not yet on `main` at run time).
- Image: `localhost/oxidation:install-proof-20261224`, id
  `b8434a34f8520021410501bd8c8d8688dfd6c217a06fa048c026a5db1f155751`,
  2.02 GB, bootc lint 13 passed / 1 skipped / 1 warning.
- ISO: rootless proof ISO, 2,104,164,352 bytes, SHA-256
  `3603b76d30362103173db558301fcd63052592c53d43216e4889c66b782e1de4`,
  manifest mode `rootless-proof-not-bib`, throwaway key embedded.
  Test artifact only; not published.
- Host: laptop, QEMU/KVM, 2 vCPU / 4 GiB guest, under parallel
  swarm load (load average 16-44 during the runs). Install wall
  time is therefore not a benchmark.

First run (image `71431a604e57`, install 447 s): cloud-init
consumed the NoCloud seed, set hostname `oxidation-proof`,
installed the key, and generated host keys, but
`cloud-init status --wait` returned rc 2 (degraded):
`cc_resizefs` warned that `/dev/composefs` did not exist. The
bootc root is composefs and `bootc-generic-growpart.service` owns
growth, so the shipped cloud config now sets
`resize_rootfs: false`, guarded by `tests/security-config.sh`.

Second run, after that fix (install 491 s):

```text
ISO install test PASSED (scratch disk only; not Secure Boot, live GUI, or BIB provenance)
  pid1:         systemd
  systemd:      running
  selinux:      Enforcing
  seed:         NoCloud cidata consumed on first boot (hostname oxidation-proof, marker present)
  cloud-init:   done (status --wait rc 0)
  sudo:         NOPASSWD (sudo -n true)
  sshd:         passwordauthentication no
  failed units: 0 (first boot and seedless reboot)
  ca bundle:    182304 bytes
  host key:     411 bytes, SHA256:UHfl3cYgJ/XRFSncdQV5sO+9Or+fZeEdI1UUgkQCX2g (unchanged across seedless reboot)
  telemetry:    disabled
```

That is the full claim: a fresh ISO install to a scratch disk,
first boot with a NoCloud seed, and a seedless reboot all pass
the probes above on this branch. It does not upgrade any claim
in the "does not prove" list.
