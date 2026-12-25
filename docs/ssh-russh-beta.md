# russh beta SSH (port 2222) — opt-in, OpenSSH stays default

Status: **beta, opt-in only.** OpenSSH on port 22 is the shipped,
supported login path and the rollback. `oxidation-ssh-beta` ships in
the image installed but disabled: preset off, no `User=` drop-in, no
host key, no firewall opening. Nothing listens on 2222 until an
operator runs the enable script. This is the side-by-side soak the
[russh evaluation](ssh-russh-evaluation.md) called for; it is not a
replacement claim and must not be described as one.

## Enable / disable / status

```sh
sudo oxidation-ssh-beta-enable enable <admin-user>   # opt in
ssh -p 2222 <admin-user>@<host>                      # test
sudo oxidation-ssh-beta-enable status
sudo oxidation-ssh-beta-enable disable               # rollback (keeps key/config)
sudo oxidation-ssh-beta-enable disable --purge       # rollback + delete key/config
```

Enable refuses to proceed unless the admin has an `ssh-ed25519` key in
`~/.ssh/authorized_keys` (or a trusted CA file is provisioned), then:
generates an Ed25519 host key at `/etc/oxidation/ssh-beta/host_key`
(0600, admin-owned, never overwritten), writes the config (0600).
The directory itself is root-owned, mode 0710 with admin-group
traversal: the admin-run daemon reads its files, but the admin
cannot plant symlinks for the root enable script to follow, and
the script refuses pre-existing symlink entries. Provisioning a
`trusted_user_ca_keys` file is therefore a root operation too.
runs `oxidation-ssh-beta check` **as the admin user** and aborts
before any network change if it fails, writes the systemd `User=`
drop-in, adds the firewalld service `oxidation-ssh-beta` (2222/tcp)
to the default zone, and enables `oxidation-ssh-beta.socket`.
Disable stops the socket and removes the firewall service. Neither
path touches OpenSSH, port 22, or `sshd_config`.

## Design

- **Library, pinned.** russh `=0.67.1` exactly (never floated; the
  2026 advisory cadence is why), `default-features = false`,
  features `ring`, `kex-mlkem`, `cipher-aes-gcm`. No RSA, ECDSA, DSA,
  DH, CBC, 3DES or SHA-1 code is compiled in. `cargo audit` runs in
  CI (`.github/workflows/security.yml`) over the whole lockfile.
- **Algorithms.** KEX `mlkem768x25519-sha256`, then
  `curve25519-sha256`. Ciphers `chacha20-poly1305@openssh.com`, then
  `aes256-gcm@openssh.com`. Host/user/CA keys Ed25519 only.
  Compression off. Rekey at 256 MiB or 1 h.
- **Single admin, key/cert only.** The config names one
  `admin_user`. Password and keyboard-interactive are not in the
  offered method set at all. Agent, X11, TCP/streamlocal forwarding
  (local and remote) are refused at the handler. One session channel
  and one child process per connection.
- **Runs as the admin, refuses root.** systemd socket activation
  (`Accept=yes`) spawns one process per connection with the admin
  `User=` drop-in; the daemon additionally refuses euid 0 and any uid
  that is not the configured admin. There is no setuid path. The
  shell is spawned directly (real PTY via `portable-pty`, resize
  supported; exec/shell/SFTP; exit status propagated).
- **Caps.** Socket: `MaxConnections=32`,
  `MaxConnectionsPerSource=4`. Service: `MemoryMax=2G`,
  `TasksMax=512`, `LimitNOFILE=4096`, `RuntimeMaxSec=7d`. Daemon:
  30 s auth deadline (configurable 5–120), 3 signed auth failures
  then disconnect (unsigned key probes capped at 32 and do not burn
  the signed budget, so a large agent keyring still works), 600 s
  idle timeout, 24 h max session, 32 KiB max packet, 256 KiB channel
  window pacing stdin/SFTP input (a slow consumer throttles the
  client instead of disconnecting it), 256 KiB bounded stdin
  handoff queue.
  `--listen` test mode enforces the same global/per-IP caps
  in-process and refuses port 22.
- **authorized_keys, fail-closed.** Reloaded on every auth attempt.
  StrictModes-style checks: home/`.ssh` not group/world-writable,
  file admin-owned, mode ≤0600, no symlinks. Only `ssh-ed25519`
  lines authenticate; other well-formed key types are skipped.
  Enforced options: `restrict`, `pty`/`no-pty`, `command="..."`
  (with `SSH_ORIGINAL_COMMAND`), `expiry-time="..."`,
  `from="CIDR,..."`, and the `no-*-forwarding`/`no-user-rc` family
  (always off anyway). **Any other option — `environment=`,
  `permitopen=`, `cert-authority`, `principals=`, `tunnel=`, pattern
  `from=` — rejects the whole file.** Keys that need those keep
  working on OpenSSH port 22.
- **Certificates.** Optional `trusted_user_ca_keys` file (bare
  Ed25519 CA keys, root- or admin-owned, never group/world-writable).
  russh verifies user-cert type, validity window, CA signature and
  key ownership; the daemon verifies the CA is trusted, the
  principal is the admin, and every critical option
  (`force-command`, `source-address` enforced; unknown critical
  option = reject). `permit-pty` is honoured; other `permit-*`
  extensions are never granted; unknown extensions reject.
- **Host key.** Ed25519, unencrypted, mode 0600, admin-owned, no
  symlink, generated at opt-in, fingerprint printed by enable and by
  `oxidation-ssh-beta check`. Rotation: disable, replace the key
  file, enable; clients will see a changed host key (expected —
  verify the new fingerprint out of band).
- **SFTP** is served by OpenSSH's `sftp-server` binary at a fixed
  absolute path (no shell, no client-chosen program), so `sftp`,
  modern `scp` and `rsync` work. Forced-command keys get no
  subsystem. A native SFTP implementation is a gate item below.
- **Logging.** One structured line per event to the journal
  (`event=auth_accept peer=... method=... identity=SHA256:...`).
  Key material and command text are never logged.
- **SELinux.** Own domain `oxidation_ssh_t`, exec type, config type
  for `/etc/oxidation/ssh-beta`, port type for 2222 (labelled in the
  Containerfile). Never `sshd_t`, never unconfined. Policy compiles
  against EL10 headers; enforcing soak done 2026-12-24 (exec/SFTP/wrong-key/silent-client
  on an enforcing VM; AVCs collected and granted narrowly).
- **Zero unsafe** in Oxidation code (workspace lint denies it).
  Unsafe lives inside dependencies (`russh-cryptovec`, tokio,
  `portable-pty`), same as every other Oxidation daemon's stack.

## Exact limits (read before enabling)

1. **No PAM session.** No `pam_systemd` user session, no PAM account
   checks (expired password, `pam_access`, faillock), no MOTD/lastlog,
   no auditd login record, no `loginuid`. Journal lines are the only
   auth record. If your compliance story needs PAM/audit, stay on 22.
2. **No privilege separation.** The pre-auth parser runs as the admin
   user. A parser compromise is an admin-account compromise (it can
   read the host key and home directory). OpenSSH's privsep +
   signing broker do not exist here yet. This is the single biggest
   reason the beta is opt-in on 2222 and OpenSSH stays on 22.
3. **Shell stays in `oxidation_ssh_t`** under SELinux (no
   `pam_selinux` transition to the user domain). The domain grants a
   working admin shell; shadow reads stay denied to the domain, so
   sudo from a russh session fails closed at PAM account checks
   (even NOPASSWD entries) -- use OpenSSH on 22 for sudo. Granting
   the pre-auth daemon domain shadow access is not an option.
   Exotic operations may hit AVCs. Collect them
   (`ausearch -m avc -ts recent`) instead of loosening blindly.
4. **Ed25519 only.** RSA/ECDSA/FIDO (`sk-*`) keys cannot log in here.
   They keep working on port 22. FIDO support is a gate item.
5. **One channel, one process.** No multiplexed sessions
   (`ControlMaster` second sessions are refused), no forwarding of
   any kind, no agent, no X11. `ssh -L/-R/-D/-A/-X` will fail by
   design.
6. **Sandbox vs sudo tradeoff.** The unit caps memory/tasks but does
   not set `NoNewPrivileges`/`ProtectSystem`/`ProtectHome`, because
   the process spawns your login shell and those would break `sudo`
   and normal session writes. `PrivateTmp=yes` means the session
   `/tmp` is private.
7. **Signal requests** INT/TERM/HUP terminate the child; other
   signals are logged, not delivered. PTY modes from the client are
   not applied (the PTY gets default termios).
8. **Config is not `sshd_config`.** `/etc/oxidation/ssh-beta/config`
   is a strict `key=value` file (`admin_user`, `host_key`,
   `authorized_keys`, `trusted_user_ca_keys`, `allow_pty`,
   `auth_timeout_secs`, `max_auth_attempts`, `idle_timeout_secs`,
   `max_session_secs`). Unknown keys refuse startup.
9. **Silent systemd-accepted clients are dropped at the auth
   deadline.** The accepted socket (stdin/stdout under `Accept=yes`)
   is duplicated through the safe fd API and driven as a real
   `tokio::net::TcpStream`, so pre-auth reads are cancellable: a
   client that connects and sends nothing is disconnected at
   `auth_timeout_secs`, process and socket included. Stdin/stdout
   that are not the same accepted connection fail closed at startup.
   Regression-covered by the silent-client case in
   `scripts/ssh-beta-itest.sh`.

## Measured (laptop loopback, 2026-12-24, publish whatever it shows)

Same host/user Ed25519 keys, same KEX/cipher lists, `ssh true`
(client startup included, 3 warmups + 20 samples, Fedora laptop,
user-mode OpenSSH `UsePAM=no` on 22026 vs beta `--listen` on 22025):

| | median | min | p90 |
|---|---:|---:|---:|
| russh beta | 55.8 ms | 54.9 ms | 56.9 ms |
| OpenSSH | 131.8 ms | 128.7 ms | 134.9 ms |

Listener RSS ≈4.6 MiB both; OpenSSH forks a ≈9.8 MiB session child,
the beta serves in-process in `--listen` mode (production
`Accept=yes` is one process per connection). Binary 2.74 MB stripped.
Caveats: loopback only, one laptop, shell startup included, OpenSSH
privsep/penalty behaviour included. This says the beta is not slower
at handshake+exec on this setup; it is **not** a general "faster SSH"
claim. Re-measure on the VM harness before any public number.

## Regression coverage

- Unit: config/authorized_keys/CA parsers (fail-closed options,
  expiry, CIDR), connection/input caps under flood, deterministic
  mutation fuzzing of both parsers (no panics), algorithm allowlists,
  port-22 refusal.
- Live (`scripts/ssh-beta-itest.sh`, OpenSSH client against the
  daemon): exec + exit codes, PTY shell, SFTP upload, local/remote
  forwarding refused, agent forwarding absent, password and wrong
  key refused, many-agent-keys then right key, ML-KEM KEX proposal,
  rekey, certificate accept/wrong-principal reject, forced command,
  unknown-option file poisoning.
- Not yet: standing pre-auth protocol fuzzing (cargo-fuzz against
  russh server state machine), channel/rekey flood soak under the
  systemd caps, SELinux enforcing boot test, VM-harness benchmark.

## Gates before any default discussion

Pin ≥0.67.1 with a demonstrated 72 h advisory-response path;
`cargo audit`/deny in CI (audit done, deny pending); regression tests
for each Dec 2026 advisory class under caps; standing pre-auth
fuzzing; privsep helper that re-verifies auth before PAM
session/setuid (or signing-broker host key + unprivileged parser);
PAM + auditd records; SELinux enforcing with zero AVCs in normal
use; FIDO keys; native SFTP; OpenSSH parity matrix
(certs/options/scp/rsync/git/PTY/throttling); one release cycle of
2222 soak; one-command rollback (done: `disable`); published
same-host benchmark including losses. Until then: **OpenSSH default
on 22, russh opt-in beta on 2222.**
