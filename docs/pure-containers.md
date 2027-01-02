# Oxidation Pure 2.4.0-alpha Bronze — containers in alpha

Status: alpha design + measured proof, 2026-12-24 evening; shipped in
the rootfs the same night (below). Containers are in alpha, not
deferred. This doc records what was proven, what the stack is, and
what is still not true. Nothing here is a marketing claim.

## Shipped in the rootfs (2026-12-24 night, measured)

Both builders now ship containers by default, the same way brush
and coreutils ship: pinned build, static-musl check, size budget
that fails the build on growth.

- `oxidation-contain-pull`: 2,167,536 bytes stripped
  (budget `OX_PURE_CONTAIN_PULL_BUDGET_BYTES`, default
  3,000,000). It is behind oxidation-contain's `https` feature;
  `scripts/pure-build-vm.sh` and the alpha-artifacts workflow
  enable that feature explicitly, and both builders fail closed
  if the binary is missing instead of shipping a rootfs that
  cannot pull. The unsigned-pull refusal now runs before TLS
  transport construction, so a missing CA bundle cannot mask it.
- `oxctl compose` (up/down/ps/config): already in oxctl
  (1,143,552 bytes); its default image store now matches the
  pull CLI's (`~/.local/share/oxidation/containers`; it
  previously appended `/store`, so pull-then-compose could not
  find the image by default).
- youki 0.9.0 static-musl: 8,740,376 bytes stripped (budget
  `OX_PURE_YOUKI_BUDGET_BYTES`, default 12,000,000), built by
  `packaging/youki/build-youki.sh` with `YOUKI_MUSL=1`.
  libseccomp is linked statically from pinned Alpine
  libseccomp-static/-dev 2.6.2-r0 packages (SHA256-pinned,
  fail closed) -- an interim pin until libseccomp is built
  from pinned source. The VM builder builds it by default
  (`OX_PURE_ALLOW_NO_YOUKI=1` is the labelled fallback); the
  rootfs assembler takes `--youki`. The dynamic glibc build is
  dev/donor only and is refused by the static check.
- `/etc/subuid` + `/etc/subgid`: `oxidation:100000:65536`, so
  compose can render the range mapping. Range mapping is
  written by the setuid-root `newuidmap`/`newgidmap` helpers
  Pure now ships (`oxidation-contain::idmap`, safe Rust,
  451,360 bytes each stripped, budget 1,000,000, installed
  4755 by both builders, fail closed if missing). The helpers
  authorize against the caller's *real* uid/gid (never the
  effective root id), require the target process to be owned
  by the caller, open the map file before validating so pid
  reuse cannot redirect the write, and refuse any outside
  range beyond the subordinate range plus the single self id.
  On a host without the helpers oxctl still falls back to
  single-ID rootless mapping and prints that it did.
- CA bundle: `--ca-bundle` / `OX_PURE_CA_BUNDLE` installs
  `/etc/ssl/certs/ca-certificates.crt` for rustls-native-certs.
  CI passes the runner's Mozilla bundle for now; a pinned,
  inventoried bundle is still owed. Without one, pull fails
  closed on certificate loading and the build says so.

Rootfs with containers: 46 MiB on disk, tarball 20,475,972
bytes (laptop proof build, Fedora CA bundle 182,304 bytes).
VM bundle rootfs 49 MiB uncompressed, initramfs ~20 MiB.

In-guest proof (QEMU on BITSoc, 1 GiB, 2 vCPU, direct kernel,
boot to services 5.41 s, SSH as `oxidation`): binaries present
at the sizes above, `youki --version` 0.9.0, unsigned pull
refused before network, live `busybox:latest --allow-unsigned`
pull in 0.799 s (manifest `sha256:60b3536c...`, config
`sha256:62fb3ecf...`, layer `sha256:0fbb9108...`, 2,226,101
bytes, matching the earlier host proofs), `oxctl compose
config` resolving the same store pull wrote to.

In-guest `compose up` runs (2026-12-25, QEMU on the laptop,
1 GiB, 2 vCPU, direct kernel, proof script
`scripts/pure-compose-qemu-proof.py`): PID 1 delegates
`/sys/fs/cgroup/oxidation.slice/user-1000.slice` to the admin
(directory + `cgroup.procs`/`cgroup.subtree_control`/
`cgroup.threads` chowned, cpu/io/memory/pids enabled top-down
through `oxidation.slice` and `app.slice`; controller limit
files in the slice root stay root-owned). The ssh and console
session services live inside that subtree
(`user-1000.slice/ssh.service`, `console.service`) as siblings
of the container cgroups -- cgroup v2 migration requires write
access to the common ancestor of source and destination, so a
session outside the delegated subtree could not move a
container into it; system services (`agent.service`,
`web.service`) stay root-owned siblings the admin cannot
write, verified in-guest. `oxctl compose` defaults
`cgroupsPath` to the delegated
`app.slice/oxcompose-<project>-<service>` when the slice
exists (systemd user-slice path remains the dev-host
fallback). Two busybox services (depends_on, environment,
read-only bind volume) came up in-guest after a live pull:
`ps` both running, container `uid_map`/`gid_map` showing the
range extents (`0 1000 1`, `1 100000 65536`), `Seccomp: 2`, container cgroups populated
under `app.slice`, `down` stopping both and a second `down`
clean. Two measured caveats from that proof: (1) on the
initramfs/ephemeral-var boot the container rootfs sits on
ramfs (fstype `rootfs`), where `pivot_root` is EINVAL, so
compose detects tmpfs/ramfs/rootfs rootfs filesystems and
passes youki `--no-pivot` with a printed note -- the chroot
jail is weaker than pivot, and an installed-disk (ext4 var)
boot keeps pivot; (2) youki's rootless setup denies
`setgroups` in the container (measured
`/proc/self/setgroups` = `deny`), so `su`/`gosu`-style group
initialisation fails in-container even with the range map;
even `setuidgid` fails on its setgroups call. That is a youki rootless
behaviour to revisit upstream, recorded here rather than
hidden. The helpers' refusal paths are also proven in-guest:
mapping id 0, and mapping root's id onto the caller's own
pid, both refused before the kernel is asked.

Installed-disk `compose up` is also proven (2026-12-31,
guest proof for 1b2c9d4/c9bd68a): SELinux enforcing boot
with no permissive fallback, uid 1000
`unshare(CLONE_NEWUSER)` succeeding after switch_root
moved the slot root onto `/` with `MS_MOVE` (the earlier
plain `chroot("/sysroot")` left every guest process
chrooted, and the kernel refuses user-namespace creation
from a chrooted caller with EPERM), slot root mounted
`ro,nodev,noatime` with no `nosuid` so the setuid
`newuidmap`/`newgidmap` helpers keep mode 4755 privilege
on exec, and `oxctl compose up`/`ps`/`down` completing
with 0 AVCs. This supersedes the direct-kernel-only
in-guest compose proof above for installed disks; the
ramfs `--no-pivot` caveat still applies to
initramfs/ephemeral-var boots only.

## Stack decision

| Layer | Alpha choice | Why |
|---|---|---|
| Low-level OCI runtime | **youki 0.9.0, built by us** `--no-default-features --features v2,seccomp` | Rust, OCI spec 1.1.0. Release build forces systemd cgroup manager rootless and loads an eBPF device program that fails EPERM unprivileged; our build drops `systemd` + `cgroupsv2_devices` and runs rootless with no systemd (QEMU proof below). |
| Policy layer | **`oxidation-contain`** (this repo, `#![forbid(unsafe_code)]`) | youki's generated spec has no seccomp profile and youki silently ignores unknown syscall names. Policy must fail closed above the runtime. |
| Image pull | OCI registry pull + **keyless cosign verify before unpack** | Implemented in `oxidation-contain::pull` (below): zero-dependency core, rustls HTTPS behind the `https` feature, cosign CLI invocation contract behind a verifier trait. The pull CLI ships in the rootfs; shipped Pure still needs the `sigstore`-crate verifier behind that trait, so a cosign-policy pull in the guest fails closed (no cosign binary) and unsigned pulls need the explicit flag. Podman/cosign CLI are dev/donor proof only, not shipped (Go, not Pure). |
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
`mem_limit`/`cpus`/`pids_limit` (cgroup limits rendered into the
OCI spec; `deploy.resources` errors by name and points at these
keys), one bridge network per project with the guard above, service-name DNS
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
unsupported keys error by name. Input caps, also named errors:
at most 250 services per project (the project subnet's capacity)
and at most 1 MiB of compose file. Pull writes a ref index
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
not a solved claim. Port publishing, service-name DNS and
named volumes are wired below.

## Compose networking + named volumes (implemented, measured 2026-12-25)

`scripts/pure-compose-net-proof.sh`, busybox, **crun as the
labelled OCI-runtime substitute** on dev hosts (youki in-guest
is the QEMU proof below; the spec surface used -- netns/userns
paths, bind mounts, seccomp -- is the same): 25/25 checks
rootless and 25/25 rootful on BITSoc (2026-12-25, dual-stack
with the nft guard below). Two services, published TCP+UDP on
IPv4 and `[::1]`, named volume. In-guest, the same workload
runs under youki + SELinux enforcing in
`scripts/pure-compose-qemu-proof.py` (see the SELinux soak,
`scripts/pure-selinux-soak.py --compose-boots N`).

Architecture, and why: a container cannot join a network
namespace owned by a sibling user namespace (measured EPERM
with crun), and rootless bridge/veth to the host needs a
privileged helper Pure does not have. So each project gets a
daemon tree owned by oxctl:

- `net-daemon` (host netns) binds published host ports and
  proxies each TCP connection / UDP client session over a unix
  socket to the holder. Binding happens before any container
  starts, so a host-port conflict fails the whole `up`.
- `net-holder` (new user+network namespace; rootless the
  holder is range-mapped by the daemon via newuidmap/newgidmap
  or single-ID, rootful it is identity-mapped 0..65536 so
  devpts gid 5 exists in the userns) owns bridge `oxbr0`
  10.99.77.1/24 + fd10:9977::1/64 (project ULA mirroring the
  IPv4 digits), serves DNS on both gateways, and connects proxy
  requests to the declared container address/port only -- the
  unix socket validates targets against the publish list, so
  it is not a general bridge SSRF. Bridge/veth/address/route
  setup is our rtnetlink codec (`oxidation-contain::netlink`),
  no `ip` binary; `/sys/class/net` cannot be used for ifindex
  there (it reflects the sysfs mount's netns, measured).
- `net-child` per service holds its netns open; the container
  joins that netns and the holder userns (shared single-ID
  mapping, same as the existing rootless fallback; range
  subuid mapping does not apply in networked mode).
- The bridge has **no external interface**: egress and
  host-LAN access are impossible by construction, not merely
  filtered. Measured: `wget http://1.1.1.1` from web fails
  (network unreachable), peer `nc cache 6379` by name works,
  `nslookup cache` answers 10.99.77.2 and fd10:9977::2 from
  the gateway resolver, ping and ping6 by name work, both
  gateways answer (gateway as `host.containers.internal`).
- DNS (`oxidation-contain::dns`, fuzz target `contain_dns`):
  authoritative-only project zone, RA=0, no upstream, A and
  AAAA answers, served on both gateway addresses (a query
  over IPv6 transport to fd10:9977::1 is in the proof).
  External names are NXDOMAIN, never forwarded, so there is
  no DNS egress and no rebinding onto private addresses.
  Generated `/etc/hosts` + `/etc/resolv.conf` (both
  nameservers) are bind-mounted read-only as the belt to that
  braces.
- Publishing guards: duplicate host ip:port/proto across
  services is refused at parse, family-aware (a bare
  `8080:80` is the IPv4 wildcard only and coexists with
  `[::1]:8080:80`; `[::]` overlaps specific IPv6 binds);
  privileged host ports rootless are refused at `up`;
  loopback publishes bind loopback only (measured with `ss`),
  and IPv6 publishes bind V6ONLY so `[::1]:18081` never
  answers on 127.0.0.1 (measured; SO_REUSEADDR is set so
  down/up does not hit TIME_WAIT EADDRINUSE). IPv6 host
  publishes use bracket syntax (`"[::1]:18081:8080"`; zone
  ids refused) and are proxied to the container's IPv4
  project address -- the proxy is family-agnostic, unlike
  DNAT. Container sees proxy connections from the gateway
  address, not the original client -- recorded, not hidden.
- The nft guard is applied by `up`, inside the holder netns:
  table `inet oxidation_compose_guard`, forward + input
  chains at priority -10, encoded directly over nfnetlink
  (`oxidation-contain::guard`, no `nft` binary), atomically
  replaced on each holder start and removed with the holder
  netns on `down`. The holder owns that netns rootful and
  rootless alike (it is root in its userns either way), so
  enforcement does not depend on host privilege; if the
  kernel rejects the batch the holder exits and `up` fails
  closed where networking is promised -- there is no silent
  unguarded fallback, and a pre-guard daemon is refused on
  re-up until `down`. Enforced: peer traffic, gateway
  DNS/ICMP, established replies to the holder (publish proxy
  backend), no egress off-bridge, unsolicited bridge->holder
  and bridge-inbound dropped, all with counters. Measured
  2026-12-25 rootless: live table read back in the holder
  netns (`nsenter -U --preserve-credentials`), input
  established/DNS/ICMP counters counting (2026-12-25
  dual-stack run: ICMPv6 echo and ND-solicit accepts counted,
  input drop counted the blocked holder-port probes both
  families), forward
  counters stay at zero in this topology (peer traffic is
  bridge-local and egress dies at routing -- the forward
  chain is defence in depth if routing ever changes, not the
  mechanism that blocks egress today). No table is installed
  in the host netns: the bridge is not there, so a host table
  would be inert, and the host guard table is never touched.
  The DNAT rendering (`render_nft_guard_publish`, destination-
  matched so a loopback publish is never exposed externally)
  remains the auditable statement of the equivalent rootful
  host-bridge policy and passes `nft -c`; compose does not
  apply it, because publishing is proxied -- no DNAT anywhere,
  and the container still sees the gateway as the publish
  source address.
- Named volumes: declared under top-level `volumes:` (driver/
  external/labels options error by name), stored at
  `<state>/volumes/<name>` mode 0700, persist across `down`,
  removed only by `down --volumes`. Undeclared names,
  anonymous volumes, duplicate targets and kernel-filesystem
  targets (`/proc`, `/sys`, `/dev`) are refused by name; a
  symlinked volume dir is refused, and the canonical path
  must stay under the state volumes root. Measured: counter
  in the volume survives down/up (1 -> 2), `down --volumes`
  removes it, published port closes after down.
- Fail-closed: if networking cannot be set up and the file
  declares published ports or multiple services, `up` errors
  instead of running unnetworked. A single service with no
  ports may fall back to a private netns with a printed
  warning. A daemon running with a different plan blocks
  `up` until `down`.

- Fail-closed guard: if nfnetlink guard application fails
  in the holder (for example a kernel without nftables
  available to the userns), networking setup fails; a file
  declaring ports or peer services then refuses to run
  unnetworked, and a single no-port service falls back to a
  private netns only with a printed warning.

Gaps, honest: source-IP preservation for published ports;
IPv6 egress/NAT66 and SLAAC on the host LAN (the project ULA
is isolated by construction, like the IPv4 subnet); egress
opt-in (deliberately absent -- a network that needs
egress needs a designed NAT/allowlist story, not a flag
flip); a rootful host-bridge topology with DNAT publishing
(not planned while holder+proxy covers rootful and rootless
with one code path); UDP sessions are per client address
with a 256-session cap, no ICMP publish.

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
- Networking guard proven dual-stack, applied in the holder
  netns rootful and rootless (measured both, counters above)
  and in-guest under SELinux enforcing (guard marker + audit
  ruleset + blocked holder-port probes; Pure has no `nft`
  binary for live counters in-guest). DNS rebinding is closed
  by construction (zone-only A/AAAA answers, no upstream) and
  port publishing is proven via the holder proxy both
  families; the rootful DNAT rendering is family-matched
  (cross-family DNAT refused at render) and deliberately not
  applied (no host bridge).
- Resource limits: `mem_limit`/`cpus`/`pids_limit` parse, render
  into `linux.resources`, and `oxctl compose up` refuses plainly
  when limits are declared but no delegated cgroup subtree is
  writable (never starts unlimited behind the file's back). The
  QEMU proof checks web's leaf `memory.max`/`cpu.max`/`pids.max`;
  behaviour under load and OOM-kill behaviour are not yet
  measured.
- youki is CNCF sandbox, younger than runc/crun. Checkpoint/restore,
  exec into paused container, and live update are untested here.

## Build recipe (alpha)

```sh
# youki shipped build: static musl, static libseccomp (pinned
# Alpine packages, SHA256-verified), no systemd, no eBPF devices.
YOUKI_MUSL=1 packaging/youki/build-youki.sh output/youki
# youki dev/donor build: dynamic glibc + libseccomp, never shipped.
packaging/youki/build-youki.sh output/youki-dev
# youki host-proof build for pure-boot-update-proof.sh on systemd
# dev hosts (adds the systemd cgroup feature), never shipped:
YOUKI_MUSL=1 YOUKI_SYSTEMD=1 packaging/youki/build-youki.sh output/youki-host
# oxidation-contain: zero unsafe
cargo test -p oxidation-contain
cargo test -p oxidation-contain --features https
cargo build -p oxidation-contain --features https  # oxidation-contain-pull
# Rootfs with containers (assembler form):
scripts/pure-build-rootfs.sh --oxidation-bin <musl-release-dir> \
  --coreutils <coreutils> --brush <brush> \
  --youki output/youki/bin/youki --ca-bundle <ca-bundle.pem> \
  --out <rootfs> --tarball <rootfs.tar.gz>
```

Measured: laptop build (nice 15, 4 jobs) ~75 s; crate tests 48/48 with `https` (incl. idmap helper tests), oxctl 58/58, oxidation-init 127 unit + 56 parity (2026-12-25).
youki release tarball sha256 `5b6b60af…`, binary `e9496c6c…`;
dev build sha256 `b263e2ef…` (dynamic glibc+libseccomp);
shipped musl build static-pie, 11,646,536 bytes unstripped /
8,740,376 stripped, `libseccomp: unknown` in `--version`.
