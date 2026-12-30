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
  1 h cap); a session that ends unauthenticated after only
  unsigned interaction (none-auth query and/or key probes) counts
  one failure, while a connection with no auth interaction at
  all counts double (the `crash` analogue);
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
  broken chain**. One exception, learned the hard way
  (2026-12-27: SSH dead across reboots on an installed disk after
  polling abuse plus VM kills, fresh install fine): appends are
  not fsynced (an fsync per refused connection is a disk
  amplifier for a flooder), so a power cut can persist a prefix
  of the final record. An unterminated final chunk is a torn
  write, not tampering: startup truncates it loudly
  (`audit_torn_tail_truncated`) and resumes from the last
  verified record, instead of bricking SSH until someone
  hand-edits the log on the console. A broken *complete* record
  still refuses. The indistinguishable case -- a log-writer
  truncating the last record mid-line to hide it -- is covered
  by the off-box shipping duty below, since that writer could
  delete the file outright. Command text is never recorded. Limitation,
  honestly: a root compromise can rewrite the whole chain —
  shipping the log off-box is an operator duty, same as auditd.
- **Native SFTP** (`sftp.rs`): protocol v3 server in-process,
  confined to the admin home (relative paths root-relative,
  absolute paths accepted in real-home and legacy root-relative
  spellings, REALPATH answers the real home path so OpenSSH
  relative puts land in the home, canonical confinement
  re-checked per operation, symlink escape refused, setuid bits
  stripped from SETSTAT, handle/packet caps). The SFTP seccomp
  allowlist includes legacy `SYS_open` on x86_64: musl `open()`
  emits it, and without it every SFTP open in the shipped musl
  guest died EPERM while glibc host tests passed (2026-12-25).
  Symlink creation is refused (v3 argument-order history + escape
  risk). Residual TOCTOU between confinement check and open needs
  openat2-style resolution — a syscall-crate decision, tracked as a
  gate below.

### Privilege separation: design and current state

Current state: the default daemon still runs *as* the admin user
and refuses root. The opt-in privsep staging mode
(`serve --privsep --listen ADDR`, now the Pure init service line)
splits it into three processes with real uid drops:

1. **Monitor** (root): owns the listening socket, the host key
   file, `authorized_keys`, the penalty table and the audit log.
   Accepts connections, applies the penalty gate, execs one
   worker per connection, and is the only process that can
   approve authentication or spawn a session. Config/host
   key/audit files may be root- or admin-owned at 0600 (Pure
   firstboot writes them admin-owned today; root ownership is
   the migration target, and either way the worker cannot read
   them).
2. **Pre-auth worker** (`oxidation-ssh` account, uid 999 in
   Pure, `nobody` fallback; one process per connection, cleared
   environment, `no_new_privs`): runs russh key exchange and
   auth on the client socket inherited as stdin, talking to the
   monitor over a length-prefixed-frame Unix socketpair
   inherited as stdout. It never reads `authorized_keys`:
   unsigned probes and signed-auth evidence go to the monitor,
   which re-checks the fingerprint, restrictions, source CIDRs,
   expiry, penalty state, deadline, per-connection nonce and
   replay set against its own copy before approving. There is
   no approval field for a compromised worker to forge;
   wrong-direction messages kill the connection and are
   audited. *Blockers, honestly:* russh's server config takes
   `Vec<PrivateKey>` with no remote-signer hook, so the monitor
   passes the host key to the worker in memory over IPC — the
   worker cannot read the key *file*, but a compromised worker
   holds the key material for its connection. Likewise russh
   0.67.1 verifies the client auth signature internally and
   exposes no raw signature/session id, so evidence is the
   verified fingerprint bound to the monitor nonce; when
   signature evidence is present the monitor verifies the
   RFC 4252 Ed25519 signature itself against the authorized key
   blob, and `privsep_require_signature=yes` makes that
   mandatory (failing closed for every login until the upstream
   hook exists — the beta gate switch). Signature-hook
   assessment (2026-12-25, russh =0.67.1 source): there is no
   hook to enable — `VerifiedPublicKey`/`PublicKeyOffer` carry
   only key + algorithm, `Session` exposes no exchange
   hash/session id, and the certificate callback never sees the
   auth signature; it needs an upstream additive change (both
   structs are `#[non_exhaustive]`). The hook alone would not
   bind evidence to the connection either: the session id would
   still be worker-asserted and the monitor nonce is not in the
   signed data, so the monitor now consumes each verified
   (session id, signature) pair exactly once (bounded,
   fail-closed) — a pair captured from a legitimate login is
   dead afterwards. True binding needs the monitor in the KEX
   transcript (remote signer / exchange-hash verification), the
   same upstream gate as the host key. Certificates fail
   closed in privsep mode until certificate evidence is
   forwarded to the monitor; the single-process daemon still
   does certificates.
3. **Session helper** (admin user, exec'd by the monitor only
   after approval, one-time session token): runs the
   shell/exec/PTY or the native SFTP server confined to the
   admin home. Channel bytes flow worker <-> helper over a
   socketpair whose fd the monitor passes to the worker via
   SCM_RIGHTS; the worker spawns nothing and holds no admin
   credential. Environment is monitor-constructed from an
   allowlist (loader variables dropped). Supplementary groups
   are cleared by the uid drop.

Seccomp/Landlock are enforced on the worker
(`crates/oxidation-ssh/src/sandbox.rs`, applied after the Init
frame/host-key parse and runtime construction — tokio's signal
driver needs a socketpair the allowlist denies — before
`block_on` and before any client byte is read):
Landlock deny-all filesystem (ABI v3) + TCP bind/connect (ABI
v4) with no allow rules, then a seccomp allowlist for the
russh/tokio syscall set on inherited fds (default `EPERM`;
`execve`/`openat`/`socket`/`connect`/`ptrace`/`mount` and
privilege/namespace/module syscalls absent;
`fcntl`/`ioctl`/`prctl` argument-filtered). Safe-API crates
only (`landlock` =0.4.8, `seccompiler` =0.5.0, `libc` for
syscall constants; all contain `unsafe` internally, Oxidation
code stays zero-unsafe, no libseccomp C dependency in the musl
build). Either layer failing — including Landlock reporting
less than fully enforced — refuses to serve: fail closed,
which needs Landlock ABI v4 (Linux 6.7+; the Pure EL10 kernel
qualifies). The worker logs `privsep_worker_sandbox
landlock=fully_enforced seccomp_syscalls=<n>` per connection.
Unit tests prove the allowlist excludes the dangerous set and,
in a child process, that exec/open/write/socket are denied
while inherited fds and threads still work.

The session helper is sandboxed per kind (same module, same
fail-closed rule, logs `privsep_session_sandbox kind=...`):
SFTP gets Landlock read/write/create/remove/rename/truncate
beneath the admin home only — no `Execute`, no symlink/device/
socket/fifo creation — plus a seccomp allowlist with exactly
the native SFTP file syscalls (still no exec/socket/ptrace/
privilege), applied before any SFTP byte is read. That is
kernel enforcement behind the server's own confinement: a
path-check bug or the known check/open TOCTOU cannot reach
outside the home, and an uploaded file cannot be executed by
the helper. Shell/exec cannot be confined that way without
breaking the admin session (whole system, setuid `sudo`), so
the helper spawns the shell first and then sandboxes *itself*
(Landlock deny-all + proxy allowlist; `kill` argument-filtered
to the session child pid, `wait4` to reap it, `TIOCSWINSZ` for
PTY resize) before its proxy threads start. Landlock/seccomp
bind the calling thread and its future children, never the
already-exec'd shell, so the session is untouched while the
helper code parsing worker-controlled frames cannot open,
exec, socket, or signal anything but its child. Sandbox
failure kills the just-spawned shell and refuses the session.
The single-process beta daemon has no helper and no such
sandbox — a stated beta limit, not a Pure one.

Proof: `scripts/ssh-privsep-itest.sh` runs the real root
monitor in a user namespace (monitor uid 0, worker uid 65534,
session uid 1000) covering session identity/environment,
host key and config unreadable by the session, unauthorized
key rejection, forced-command enforcement, PTY and SFTP.
Unit tests cover forged approvals, signature
accept/forgery/replay, nonce binding, framing bounds, fd
passing and sandbox denial probes. `--privsep-allow-unprivileged-monitor` is a test-only
escape hatch with no uid drops; it is loudly logged and never
the Pure default. QEMU installed-disk proof
(`scripts/pure-install-proof.py`, PASS 2026-12-24 on
QEMU/KVM, EL10 6.12 kernel, static-musl bundle): privsep SSH
on port 22 with monitor uid 0, worker `oxidation-ssh(999)`
logging `landlock=fully_enforced` + seccomp, session uid
1000, monitor-approved auth; installer key login, SFTP
marker write, seed-key and fresh unauthorized-key rejection,
guard-blocked web, reboot persistence. The proof paces SSH
sessions for the guard meter and drains the serial console
continuously (daemon stderr is the console; an undrained
serial socket wedges guest sessions).

Decisions (Chris, 2026-12-24, updated 2026-12-25) encoded here:
brush ships as `/bin/sh` and the login shell (oxsh is the
console authenticator and explicit fallback); SELinux tries
enforcing in alpha with a documented permissive fallback, and
the zero-AVC enforcing soak is the beta gate
([pure-selinux-gates.md](pure-selinux-gates.md)); the
Microsoft-signed shim is an accepted C exception (boot chain,
not SSH); Wi-Fi is a Rust WPA2 supplicant (hwsim-proven,
wired-only claim until a live AP passes, no
wpa_supplicant/iwd exception); Intel firmware is optional,
not baked by default; containers (youki + oxidation-contain)
are in alpha scope and ship in the rootfs. None of these
widen the SSH/session contract above.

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

