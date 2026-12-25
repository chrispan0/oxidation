# Oxidation Pure 2.0 BETA — containers in alpha

Status: alpha design + measured proof, 2026-12-24 evening. Containers are
in alpha, not deferred. This doc records what was proven, what the stack
is, and what is still not true. Nothing here is a marketing claim.

## Stack decision

| Layer | Alpha choice | Why |
|---|---|---|
| Low-level OCI runtime | **youki 0.9.0, built by us** `--no-default-features --features v2,seccomp` | Rust, OCI spec 1.1.0. Release build forces systemd cgroup manager rootless and loads an eBPF device program that fails EPERM unprivileged; our build drops `systemd` + `cgroupsv2_devices` and runs rootless with no systemd (QEMU proof below). |
| Policy layer | **`oxidation-contain`** (this repo, `#![forbid(unsafe_code)]`) | youki's generated spec has no seccomp profile and youki silently ignores unknown syscall names. Policy must fail closed above the runtime. |
| Image pull | OCI registry pull + **keyless cosign verify before unpack** | Implemented in `oxidation-contain::pull` (below): zero-dependency core, rustls HTTPS behind the `https` feature, cosign CLI invocation contract behind a verifier trait. Shipped Pure still needs the `sigstore`-crate verifier behind that trait; Podman/cosign CLI are dev/donor proof only, not shipped (Go, not Pure). |
| Storage | overlayfs: image layers = lowerdirs, container writable layer = upperdir, volumes = bind mounts | Proven rootless + rootful; lower layer unchanged after container writes. Rootless uses native overlay in a user namespace (kernel ≥5.11 path), fuse-overlayfs only as fallback. |
| Networking | bridge + veth per container, nftables guard (forward **and** input chains) | Proven with counters. Rootless: pasta-style user-mode networking or slirp; bridge/veth rootless needs a privileged helper, not in alpha. |
| Compose-like UX | **`oxctl compose` subset, our own Rust** — see below | No Python/Go compose in a fully-Rust userspace. |

Named non-Rust exceptions in this stack: Linux kernel, glibc, and
libseccomp (C, linked by youki's `seccomp` feature). The musl release
binary statically links libseccomp 0.4.0; our build links it dynamically.
"Zero unsafe" means Oxidation crates only — youki upstream contains
unsafe internally, as does every OCI runtime.

## Seccomp: the alpha blocker, root cause and fix

Measured 2026-12-24, BITSoc (kernel 6.19.14, cgroup v2) and QEMU:

- `youki spec` generates a config with **no `linux.seccomp` at all**.
  Container from it: `Seccomp: 0`, `unshare -U` succeeds. **This was
  the blocker** — not a missing backend. Any alpha path that starts
  from a generated spec without injecting a profile ships unconfined.
- With a profile present, youki 0.9.0 enforces it rootless and
  rootful, on the host and in QEMU: `Seccomp: 2`, `Seccomp_filters: 1`,
  denied `unshare(CLONE_NEWUSER)` returns EPERM (exit 1 vs exit 0
  unconfined — the discriminator, since creating a user namespace
  needs no capability, so caps cannot explain the failure).
- The containers/common default profile (default action ERRNO, 479
  syscall names) loads and runs busybox fine both modes. Note it
  **allows** `unshare -U` (nested user namespaces) — compatible, but
  weaker. Alpha default = this profile, vendored and pinned by hash.
  `oxidation-strict` (default-allow, deny list incl. `unshare`,
  `keyctl`, `bpf`, `mount`, `kexec_load`, `perf_event_open`, `ptrace`)
  is opt-in; it breaks nested rootless containers by design.
- **Fail-closed gap in youki:** a profile naming a bogus syscall is
  silently accepted — filter installs, container runs, intended deny
  never happens. Bogus action / empty profile do error out.
  `oxidation-contain::validate_syscall_names` rejects unknown names
  before the spec reaches youki. Upstream issue candidate.
- `SCMP_ACT_KILL_PROCESS` works (SIGSYS, "Bad system call").
- Seccomp is mandatory in alpha. Unconfined requires an explicit
  opt-in flag and prints a warning; there is no silent downgrade path
  (`resolve_seccomp` + tests).

## Image pull + keyless verify (measured)

- Rootless pull `docker.io/library/busybox:latest`: 1.275 s on BITSoc,
  digest `sha256:60b3536c…`, config `62fb3ecf…`.
- Keyless verify of our own image, cosign CLI (donor proof):
  `cosign verify --certificate-identity-regexp
  "https://github.com/chrispan0/oxidation/.github/workflows/.*"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ghcr.io/chrispan0/oxidation:latest` → **pass in 1.97 s**, manifest
  digest `sha256:641e18a2…`, identity
  `publish.yml@refs/tags/v1.1.0`, transparency log verified.
- Negative test: wrong identity regexp → exit 12, "no matching
  signatures". Alpha rule: verify by digest, identity pinned to the
  expected workflow/repo, verify **before** unpack, refuse on failure.
  Unsigned third-party images: allowed only with explicit
  `--allow-unsigned`, warning printed. Never silent.

### Implementation (staging, 2026-12-24)

`oxidation-contain::pull` + `oxidation-contain-pull` CLI
(`--features https`):

- Reference parsing (Docker Hub shorthand, digest pins; no
  scheme/credentials/uppercase), manifest + index fetch with
  platform selection (BuildKit attestation manifests never
  selected), anonymous Bearer token flow, https-only redirects
  with `Authorization` stripped cross-host, content-addressed
  store (`blobs/sha256/<hex>`, manifest written last) verifying
  size + SHA-256 of config and every layer. Stored blobs are
  re-verified before reuse, not trusted.
- Security order: unsigned without explicit `--allow-unsigned`
  refuses **before any network**; with a cosign policy the
  manifest digest is resolved first and verified **by digest**
  (pinned `--certificate-identity-regexp` + `--certificate-oidc-issuer`,
  Rekor tlog verification on — no `--insecure-ignore-tlog` /
  `--insecure-ignore-sct` anywhere, argv asserted in tests)
  **before any config/layer blob is fetched**. Cosign failure
  stores nothing.
- Core is zero-dependency (in-tree SHA-256 + bounded JSON) so
  policy/digest logic tests offline against a mock registry
  with real fixture digests; HTTPS is rustls (ring, native
  roots, same pins as oxidation-telemetry) behind the feature.
  Manifests/tokens are buffered with caps; blobs stream to a
  temp file in the store hashing as bytes land, capped at the
  descriptor size before each write, renamed into the
  content-addressed path only after size + SHA-256 match, so
  multi-GB layers never sit in memory and a failed pull leaves
  no partial blob. Stored blobs re-verify streaming on reuse.
  Live streaming proof (laptop, 2026-12-24): busybox pull
  1.9 s, stored digests match independent `sha256sum`.
- Live proof (laptop, 2026-12-24): `oxidation-contain-pull
  busybox:latest --allow-unsigned` pulled in 2.2 s, manifest
  `sha256:60b3536c…` and config `62fb3ecf…` matching the Podman
  pull above, layer `sha256:0fbb9108…`, 2,226,101 bytes;
  stored blobs re-verified with independent `sha256sum`.
  Unsigned without the flag refused (exit 1, no network).
  `ghcr.io/chrispan0/oxidation:latest` with the cosign policy
  fetched the manifest, invoked the verifier, and failed
  closed with an empty store because no cosign binary exists
  on the laptop — the keyless pass itself remains the CLI
  donor proof above until the sigstore-crate verifier lands.
- Not done: private-registry credentials, GC/refcounting.
  Pull stops at verified blobs; unpacking is below.

## Layer unpacking (implemented, fuzz target owed CI time)

`oxidation-contain::unpack` + in-tree `inflate` (gzip/DEFLATE,
zero-dependency, safe Rust): streaming tar extraction treating
the layer as hostile even when digest-verified. Relative paths
only, no `..` anywhere; symlink parents resolve inside the
destination with container semantics (absolute targets re-root),
bounded hops, escape is an error; file entries never write
through a symlink; hardlink targets must be regular files inside
the destination; device nodes/FIFOs refused by default (skip is
an explicit, counted policy); setuid/setgid stripped unless
policy allows; whiteouts and opaque dirs honoured; entry/file/
total byte caps checked from headers before data lands; header
checksums and gzip CRC-32/ISIZE verified. GNU longname and pax
path/linkpath/size honoured; sparse files refused by name.
Ownership and xattrs are not applied (rootless ID mapping is the
runtime's job; xattr policy does not exist yet). Residual race:
path-based std fs calls, so the destination must be private
during unpack; dirfd-relative opens need std support this crate
will not fake with unsafe. Fuzz target `contain_unpack`
(raw tar + tar+gzip validation, tight caps) is wired into the
fuzz workflow matrix; unit tests cover traversal, symlink and
hardlink escape, device nodes, setuid, whiteouts, pax/GNU
longname, caps and corruption.

## Networking: bridge/veth + guard (measured, rootful)

Bridge `oxbr0` 10.99.77.1/24, two netns containers via veth, direct
youki with `network` namespace path, default seccomp profile:

- Container A ping gateway 0.117 ms avg, ping peer B 0.057 ms,
  TCP wget to peer listener: `peer-ok`. Peer + gateway work.
- Egress `wget http://1.1.1.1` times out; nft forward counter:
  **3 packets dropped** (`iifname oxbr0 oifname != oxbr0 drop`).
- **Forward rules do not protect the host.** First run: container
  pinged the host LAN address successfully (INPUT chain, not
  FORWARD). Fix, now in `render_nft_guard`: input chain drops
  bridge→host except declared gateway services (DNS udp/53, ICMP echo
  to gateway). Re-test: host LAN ping 100% loss, input drop counter
  **12 packets**, gateway ping still works.
- Unsolicited inbound off-bridge dropped (`ct state !=
  established,related`), policy stays `accept` on both chains and
  rules match only our bridge — host Docker/Podman forwarding is
  untouched. Guard tables are removed with the network.
- Known gap: TCP to a gateway service was blocked by the host's own
  firewalld input rules (new bridge not in a trusted zone). Alpha must
  integrate with the host firewall story (Pure has no firewalld;
  `oxidation-fw` owns the nft table, so this is a design task, not a
  blocker) and declare gateway services explicitly.
- Alpha default: **no egress**. A network opts into egress explicitly;
  NAT/masquerade is then added for that bridge only. DNS: gateway
  resolver service or explicit upstream, declared per network.
- Rootless networking alpha: pasta (present on BITSoc/laptop) for
  outbound + port-forward; bridge/peer networking rootless is out of
  alpha scope and must be labelled as such in UX, not silently absent.

## Storage (measured)

- Podman+youki rootless and rootful: overlay on `/`, container writes
  land in upperdir, image lowerdir unchanged. Manual rootless overlay
  mount in a user namespace also proven (`LOWER_UNCHANGED`).
- `--read-only` rootfs + tmpfs `/tmp` + bind volume: root write fails
  `Read-only file system`, volume write persists to host. Alpha
  default: read-only rootfs is opt-in per container (too many images
  assume writable `/etc`), writable layer always overlay upperdir,
  volumes explicit bind mounts with `:Z`-equivalent relabel decision
  pending SELinux policy for Pure.
- Layout alpha: `/var/lib/oxidation/containers/{images,layers,containers,volumes}`
  rootful, `~/.local/share/oxidation/containers/…` rootless. Layers
  content-addressed by diff ID, shared across images, GC by reference
  count. Quotas: project quotas / overlay metacopy are post-alpha.

## Rootless + rootful proof, incl. QEMU (measured)

Host (BITSoc): direct youki bundle, 6/6 matrix pass
(rootless/rootful × none/deny/default), wall 0.06–0.11 s per run.
Podman+youki rootless 0.489 s full run; rootful overlay + seccomp pass.

QEMU (1 GiB, 2 vCPU, kernel 6.19.14, 7.6 MiB busybox+youki initramfs,
no systemd, 12–14 s wall per boot):

- Rootful deny: `Seccomp: 2`, unshare blocked. Rootful none:
  `Seccomp: 0`, unshare allowed. Control pair proves the filter, not
  the environment, does the blocking.
- Rootless deny with **our youki build**: pass, same markers. Getting
  there required, in order: `linux.cgroupsPath` into a delegated
  subtree (else systemd manager forced), session cgroup sibling
  (no-internal-process rule), and dropping `cgroupsv2_devices`
  (eBPF EPERM). All three are alpha requirements, now documented.
- `pivot_root` fails EINVAL on ramfs/tmpfs rootfs in initramfs;
  `--no-pivot` used in QEMU. On a real Pure rootfs (ext4/erofs)
  pivot works as on the host. Alpha init must not assume pivot in
  initramfs-resident containers.

## Compose-like UX decision

Decision: **`oxctl compose` — a small, honest subset in Rust**, not
podman-compose (Python), not Docker Compose (Go), not nerdctl
(containerd stack). Alpha subset: `services` with `image`, `command`,
`environment`, `ports` (rootful publish / rootless forward),
`volumes`, `depends_on` (start order only, no health conditions),
one bridge network per project with the guard above, service-name DNS
via gateway resolver. Explicitly out of alpha, erroring by name rather
than ignored: `build`, `healthcheck`, `deploy`, secrets/configs,
profiles, `extends`. Unknown keys are a hard error — silent ignore is
how compose files lie. `oxctl container run/ps/logs/exec/stop/rm` is
the single-container surface under it; both drive
`oxidation-contain` → youki. Podman remains a dev/donor tool on
Fedora hosts, never a Pure dependency or a claim.

## Compose subset (implemented, measured 2026-12-24)

`oxidation-contain::compose` (YAML subset parser, plan, OCI spec
rendering) + `oxctl compose up/down/ps/config`. Unknown and
unsupported keys error by name. Pull writes a ref index
(`refs/<image>.json`, last, after manifest+blobs verify);
compose resolves through it, re-hashes the manifest, streams
size+SHA-256 verification of config and each layer immediately
before unpack, and prints whether the image was cosign-verified
at pull or pulled unsigned. Spec: strict seccomp deny profile
(mandatory, no compose unconfined opt-in), default caps,
noNewPrivileges, masked/readonly paths, private netns.

Measured on BITSoc, rootless, busybox (manifest
`sha256:60b3536c...`, pulled `--allow-unsigned` on the laptop):
two services with depends_on, environment, read-only bind
volume and a declared port. `up` started cache then web, `ps`
showed both running, web log showed `Seccomp: 2`, volume file
read, env present, `unshare -U` denied EPERM; `down` stopped
both, second `down` reported not running. Caveat measured the
same night: on a systemd host the no-systemd youki build fails
rootless cgroup placement (`cgroup.procs` EPERM writing from
the intermediate process, both `user@.service` and `app.slice`
paths); the systemd-manager release build works with
`linux.cgroupsPath` omitted (`oxctl compose --cgroups-path
none`). Pure has no systemd and the QEMU proof used a delegated
path, so the default stays the delegated `app.slice` path, but
rootless cgroup placement on systemd hosts is a recorded gap,
not a solved claim. Port publishing and service-name DNS are
parsed/recorded, not wired.

## Isolation limits — honest until proven otherwise

- Seccomp is now proven enforced, but the **default profile allows
  nested user namespaces** and ~479 syscalls. It is a filter, not a
  sandbox boundary claim. Strict profile exists; compatibility cost
  is real.
- No LSM policy for Pure containers yet (no SELinux/AppArmor profile
  proven in QEMU). Caps + seccomp + namespaces + masked/readonly
  paths only. Do not claim MAC confinement.
- Rootless device control: no eBPF device controller (dropped);
  device nodes + caps only. Rootful device rules untested in QEMU.
- Kernel is shared. A kernel exploit is a container escape; nothing
  here changes that. No microVM/Kata claim.
- Image trust: keyless verify proven for our GHCR image only.
  Third-party unsigned images and tag mutability (pin digests)
  remain. Layer tar extraction attacks (path traversal, device
  nodes, setuid) are handled by the unpacker above; it needs
  fuzz CI time before beta claims.
- Networking guard proven for IPv4 bridge; IPv6, DNS rebinding via
  gateway resolver, and port-publish rules are unproven.
- Resource limits (memory/pids/cpu cgroup values) are settable via
  spec but not yet measured under load; OOM behaviour unproven.
- youki is CNCF sandbox, younger than runc/crun. Checkpoint/restore,
  exec into paused container, and live update are untested here.

## Build recipe (alpha)

```sh
# youki: no systemd, no eBPF devices, seccomp on. Needs libseccomp.
cargo install --locked youki --version 0.9.0 \
  --no-default-features --features v2,seccomp
# oxidation-contain: zero unsafe, no deps yet
cargo test -p oxidation-contain
cargo test -p oxidation-contain --features https
cargo build -p oxidation-contain --features https  # oxidation-contain-pull
```

Measured: laptop build (nice 15, 4 jobs) ~75 s; crate tests 18/18 core, 22/22 with `https` (2026-12-24 staging).
youki release tarball sha256 `5b6b60af…`, binary `e9496c6c…`;
our build sha256 `b263e2ef…` (dynamic glibc+libseccomp).
