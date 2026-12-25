# Oxidation Pure: network, SSH, firewall

Canonical for SSH and network configuration. The firewall
section here is a summary; guard design and numbers are
canonical in [pure-guard.md](pure-guard.md). Docs map:
[README.md](README.md).

Pure is the final Oxidation: a fully Rust userspace on a Linux
kernel, replacing the AlmaLinux/bootc/systemd appliance. Appliance
Rust components are donor code. This document covers the three
core-product components that replace what the appliance borrowed
from OpenSSH, NetworkManager/dhclient/systemd-resolved and
firewalld (all C):

| Concern | Appliance donor | Pure component |
|---|---|---|
| SSH server | OpenSSH on 22, russh beta on 2222 | `oxidation-ssh` profile=pure on **22**, russh 0.67.1 pinned |
| File transfer | OpenSSH `sftp-server` binary | native SFTP v3 in `oxidation-ssh::sftp`, confined to home |
| Auth throttling | OpenSSH `PerSourcePenalties` | `oxidation-ssh::penalty` |
| Login audit | auditd | hash-chained audit log, `oxidation-ssh::audit` |
| DHCPv4 | dhclient / NetworkManager | `oxidation-net::dhcp` |
| DNS | systemd-resolved / glibc | `oxidation-net::dns` stub resolver + resolv.conf render |
| Link config | NetworkManager / iproute2 | `oxidation-net::link` rtnetlink codec + executor |
| Firewall | firewalld | `oxidation-guard` default-deny nftables (docs/pure-guard.md) |
| Wi-Fi | wpa_supplicant / iwd | **gap** — see below |

Trunk-based: this lands on `main` in small signed commits through
the integration queue; incomplete pieces are feature-flagged
(profile/config switches), `main` stays buildable. Proof:
`scripts/pure-network-proof.sh` (loopback + throwaway net
namespace; touches no host network state).

## SSH (profile=pure)

Single-admin, Ed25519 key/certificate-only (CA + principals +
critical options enforced), no password/keyboard-interactive,
no forwarding/agent/X11, one channel, hard caps on connections,
packet size, buffered input, auth attempts and session lifetime.
Algorithm profile is compiled in, not negotiated down: ML-KEM
hybrid + Curve25519 kex, ChaCha20-Poly1305 / AES-256-GCM, Ed25519
host keys. RSA/ECDSA/DSA/DH/CBC/3DES/SHA-1 code is not in the
binary (russh feature selection).

Production gates added for Pure:

- **Per-source penalties** (`penalty.rs`): signed failures
  accumulate per IP (default 5 in 10 min → 60 s ban, doubling to
  1 h cap); pre-auth drops count double (the `crash` analogue);
  failures aggregate per /24 (v4) and /64 (v6) so address rotation
  inside a block does not reset the budget; a success clears the
  IP count but not the subnet count; hammering during a ban does
  not extend it; the table is bounded with permissive overflow
  (OpenSSH semantics). Banned sources are refused before the SSH
  banner. Config: `penalty_threshold`, `penalty_subnet_threshold`,
  `penalty_base_ban_secs`, `penalty_max_ban_secs`.
- **Audit log** (`audit.rs`): every auth accept/reject, penalty
  ban/refusal, session and subsystem event is appended as JSON
  lines with a SHA-256 hash chain (each record covers the previous
  hash; deletion/reorder/edit breaks verification).
  `oxidation-ssh-beta verify-audit PATH` checks a log. The daemon
  resumes the chain after restart and **refuses to start on a
  broken chain**. Command text is never recorded. Limitation,
  honestly: a root compromise can rewrite the whole chain —
  shipping the log off-box is an operator duty, same as auditd.
- **Native SFTP** (`sftp.rs`): protocol v3 server in-process,
  confined to the admin home (chroot path resolution, canonical
  confinement re-checked per operation, symlink escape refused,
  setuid bits stripped from SETSTAT, handle/packet caps).
  Symlink creation is refused (v3 argument-order history + escape
  risk). Residual TOCTOU between confinement check and open needs
  openat2-style resolution — a syscall-crate decision, tracked as a
  gate below.

### Privilege separation: design and current state

Current state (both profiles): the daemon runs *as* the admin
user, refuses root and any other uid, spawns the shell directly.
There is no setuid path to get wrong, but a pre-auth parser
compromise is an admin-account compromise. That is the top SSH
gate for Pure beta.

Target design, split along the Pure init boundary (init owns
uid transitions; the daemon never needs setuid itself):

1. **Monitor** (dedicated `_oxidation-sshd` user, no shell, no
   home): owns the listening socket on 22, the host key, the
   penalty table and the audit log. Accepts connections, applies
   the penalty gate, and hands each accepted socket to a worker.
2. **Pre-auth worker** (same unprivileged user, one process per
   connection, seccomp + Landlock where available): runs russh
   key exchange and auth against authorized_keys/CA data the
   monitor passes read-only. It cannot read the host private key
   from disk; host-key signing is an RPC to the monitor
   (sign-this-exchange-hash), so a worker compromise yields a
   signing oracle for live exchanges, not the key. *Blocker:*
   russh's server config takes `Vec<PrivateKey>`; a remote-signer
   hook does not exist upstream today. Options: upstream a signer
   trait to russh, or keep the host key in the worker but drop
   every other privilege (still strictly better than admin-user).
   Upstreaming is the right answer; until then the worker holds
   the host key and nothing else.
3. **Session process** (admin user): after the monitor validates
   the auth result (worker cannot self-approve: monitor re-checks
   the key fingerprint against authorized_keys), init/monitor
   spawns the session as the admin with the channel plumbing.
   SFTP runs in the session process, confined as today.

What exists now toward this: penalty table and audit chain are
already monitor-shaped (single owner, injected clock, serializable
events); the per-connection process model exists in socket-
activation mode; auth verification is a pure function of
(authorized_keys, fingerprint, peer) that the monitor can re-run.
Missing: monitor/worker split itself, fd passing from monitor to
worker (init track), russh signer hook, seccomp/Landlock profile.

### PAM-equivalent gap

No PAM session, no `pam_systemd` user session, no loginuid, no
`/run/user/$UID` creation, no MOTD/lastlog, no account expiry or
password aging (key-only by design), no `pam_limits`. Pure's
answer is init-owned session setup: cgroup per session, runtime
dir, environment, resource limits — the init track's contract.
Until that lands, SSH sessions are plain processes with a clean
environment; anything expecting a systemd user session (user
services, lingering) will not work. This is a beta gate, not a
final-product acceptance.

## Network (`oxidation-net`)

- **DHCPv4 client + renewal supervisor**: full DORA + renew (T1) /
  rebind (T2) / release, and `oxidation-netd dhcp --supervise`
  keeps the lease alive (unicast renew at T1 with the wait bounded
  by the T2 deadline, retry-halving to T2, broadcast rebind, retry
  to expiry, drop address/route and re-acquire on NAK or expiry,
  transition plan + resolv.conf re-applied on every fresh lease).
  Proof: `scripts/pure-dhcp-renewal-proof.sh` — fake server, 6s
  leases, renew ACK, renew NAK -> re-acquire, ignored unicast ->
  broadcast rebind, `--apply` address/route checked in a netns
  (BITSoc, 2026-12-24). xid+chaddr+cookie validation, unrelated broadcast
  traffic ignored, NAK restart with backoff, exponential backoff
  with jitter, lease validation (contiguous mask, sane T1/T2
  clamps, hostname/domain charset filtering before they reach
  config files). Evaluated `dhcproto`/`dhcp4r`: codec libraries,
  not clients — the reliability-critical state machine would still
  be ours, so the codec is ours too and the dependency count is
  zero. **Gate:** broadcast from an unconfigured interface needs
  `SO_BINDTODEVICE` + raw/packet socket handling that safe std
  cannot express; unicast (renewal, proof) works today. The
  socket-option path goes through the same safe-fd class of
  workaround as SSH socket activation, or a pinned `nix` call —
  decision with the init track, since init may hand netd a
  pre-bound socket instead.
- **DNS stub resolver**: A/AAAA/CNAME/PTR/MX/TXT/SRV, compression-
  pointer hardening (backwards-only pointers, jump budget),
  id/question-echo/source validation, TC-bit TCP retry, TTL cache
  with negative caching from SOA, search domains, resolv.conf
  rendering. Evaluated `hickory-dns`: a full recursive/authoritative
  stack with DoH/DoT/DoQ and DNSSEC — far more than a stub needs,
  with a large dependency tree in the most exposed path. Gaps:
  no DNSSEC validation (upstream resolver trusted, standard stub
  posture), no DoT/DoH yet (needs the TLS stack decision from the
  web track).
- **Link manager**: /sys discovery (MAC, carrier, MTU, wireless
  detection), rtnetlink codec for link-up / address / default
  route with ACK parsing, ordered apply plans (dry-run printable).
  Evaluated `rtnetlink` crate: async-first, broad; Pure needs
  three synchronous request types. The netlink socket goes through
  `nix` safe wrappers (already in the workspace tree via
  portable-pty; pinned exactly). **`nix` contains `unsafe`
  internally** — flagged exception, same class as russh/tokio/
  portable-pty internals. Oxidation code itself is zero-`unsafe`
  (workspace lint denies it).

### Wi-Fi gap (honest)

There is no production Rust WPA supplicant. wpa_supplicant and
iwd are C; the kernel's nl80211 interface is usable from Rust,
but WPA2/WPA3 supplicant logic (4-way handshake, SAE for WPA3,
EAP methods, roaming, PMK caching) is a large, security-critical
protocol implementation that does not exist in the Rust ecosystem
in maintained form. Options, in order of honesty:

1. **Wired-first Pure** (current): server-enterprise installs are
   overwhelmingly wired; `oxidation-netd` detects wireless
   interfaces and says so instead of failing obscurely.
2. Ship iwd as a contained C exception for Wi-Fi installs —
   breaks "fully Rust userspace" and must be labelled as such.
3. Write a Rust supplicant: WPA2-PSK first (EAPOL + 4-way
   handshake is tractable), WPA3-SAE later (dragonfly is the hard
   part). Multi-month, needs interop testing against real APs.

Recommendation: (1) for alpha/beta, decide (2) vs (3) before
final based on whether Pure targets any Wi-Fi-first hardware.
Do not claim Wi-Fi support until one of these is real.

## Firewall (`oxidation-guard`)

One guard design, reconciled from PR #27 (`oxidation-fw nft-*`)
and PR #28 (`oxidation-guard`); decision record in
docs/pure-guard.md. Default-deny `inet oxidation_guard` table
rendered in Rust, applied over direct nfnetlink as one atomic
batch (no `nft` binary; docs/pure-guard.md): input drop (loopback,
established/related, DHCP replies for `oxidation-net`, essential
ICMP/ICMPv6 incl. NDP with rate-limited echo, SSH with optional
`ssh_sources` CIDR restriction and a per-source new-connection
meter, rate-limited drop logging), forward drop, output accept.
SSH-only by default; web ports open only when the operator adds
them to `allow_tcp`. `render`/`check` change nothing; `apply` is
the explicit commit. The hand-rolled NFNL writer landed in track B
(the `nftables` crate was rejected: it still shells out to `nft`);
netns proof diffs kernel state against the rendered ruleset.

## Timeline (this track)

Estimates are engineering time on this track only, assuming the
init track delivers uid transitions + socket handoff; they are
not calendar promises.

- **Alpha (now, this landing):** russh default SSH on 22 in
  profile=pure with penalties + audit + native SFTP; DHCP/DNS/link
  as above with renewal-supervisor proof; nfnetlink default-deny
  with netns proof.
  Wired only. Single admin user. No privsep split yet.
- **Beta gates (~4–8 weeks of track work):** monitor/worker
  privsep (host key in worker until russh signer hook lands),
  DHCP broadcast socket path, init session contract
  (PAM-equivalent), openat2 SFTP confinement, QEMU end-to-end boot
  proof (DHCP lease → SSH login → SFTP → firewall dump in one VM),
  soak + fuzzing of DHCP/DNS/SFTP parsers, cargo-audit cadence for
  russh/nix pins.
- **Final gates (~3–6 months, Wi-Fi decision dependent):** russh
  signer-hook privsep (host key never in worker), DoT, multi-user
  support decision, Rust WPA2 supplicant (decided, see Wi-Fi gap),
  external security review of the SSH path.

Blockers that can move these numbers: russh upstream signer hook,
init track session/uid contract, Wi-Fi scope decision, TLS stack
choice (DoT).

## Dependency / unsafe ledger

- `russh =0.67.1` exact pin (ring backend; ML-KEM hybrid, AES-GCM;
  no RSA/ECDSA/DH/CBC code compiled in). Contains unsafe internally.
- `portable-pty =0.9.0` exact pin (PTY allocation). Unsafe inside.
- `nix =0.31.4` exact pin, `net`+`socket` features only, for the
  AF_NETLINK socket. Unsafe inside. Already in the tree via
  portable-pty before this track.
- `oxidation-net`, `oxidation-ssh`, `oxidation-guard` themselves:
  zero `unsafe` (workspace `unsafe_code = "deny"`), zero new
  transitive dependencies beyond the nix pin above.
- Runtime C binaries still invoked: `nft` (apply time only, gate
  above). No OpenSSH, no dhclient, no firewalld in Pure.
