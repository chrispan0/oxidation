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
The contract itself is now code: `oxidation-ssh::privsep` defines
the roles (only the monitor approves auth or spawns sessions; the
worker cannot read the host key file; no role gets forwarding),
the worker claim wire format (strict parser; there is no approval
field and `approved=1` is a parse error), monitor re-check of the
claimed fingerprint against its own authorized set, replay/ban/
deadline refusal with claim consumption, the bounded non-root
`SessionSpec`, and the session environment allowlist (loader
variables dropped). Proof tests cover worker self-approval,
replay, ban/expiry, wire junk, env injection and root/escaping
session specs. Missing: the monitor/worker process split itself,
fd passing from monitor to worker (init track), russh signer hook,
seccomp/Landlock profile. Until the split lands the daemon is
still one admin-user process and no privsep claim is made.

Decisions (Chris, 2026-12-24) encoded here: session shell target
is brush as `/bin/sh` (oxsh interim in alpha); SELinux permissive
in alpha, enforcing is a beta gate (`SelinuxMode::beta_gate`);
the Microsoft-signed shim is an accepted C exception (boot chain,
not SSH); Wi-Fi will be a Rust WPA2 supplicant (wired-first until
it exists, no wpa_supplicant/iwd exception); Intel firmware is
optional, not baked by default; youki is proof-only. None of
these widen the SSH/session contract above.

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

### Wi-Fi: Rust WPA2 supplicant (decided)

Decision (Chris, 2026-12-24): Pure Wi-Fi is a **Rust WPA2
supplicant**, implemented in oxidation-net. No iwd or
wpa_supplicant C exception. Status: **decided, not implemented** —
alpha is wired-only and nothing in this section is a working
feature yet.

Planned shape, WPA2-PSK first:

- nl80211 over generic netlink (same safe-netlink discipline as
  the guard's nfnetlink backend): scan, authenticate, associate.
- EAPOL 4-way handshake in Rust: PMK from PBKDF2(passphrase, SSID),
  PTK derivation, MIC verification, GTK install via
  NL80211_CMD_NEW_KEY. Crypto from the same pinned RustCrypto/ring
  family already in the tree; zero unsafe in Oxidation code.
- After association, the existing DHCP supervisor takes over
  unchanged; the guard's DHCP-reply accept already covers it.
- Config: SSID + passphrase in a root-only file on var, never in
  the image; `oxidation-netd wifi` CLI mirrors the dhcp verbs.
- WPA3-SAE, enterprise EAP, and roaming are later, harder, and
  explicitly not alpha. Intel firmware for iwlwifi comes from the
  optional firmware bundle (not in the base image), with licensing
  inventory before anything ships.
- Proof bar before any Wi-Fi claim: mac80211_hwsim or real-hardware
  association + DHCP lease + guard posture, in a netns/VM proof
  script like the DHCP renewal proof.

Until then `oxidation-netd` reports wireless interfaces as
unsupported with this decision named, instead of failing obscurely.

