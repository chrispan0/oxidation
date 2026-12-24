# russh SSH evaluation

December 2026

OpenSSH remains the shipped SSH daemon on port 22. Update (beta
track): the side-by-side trial now exists as an opt-in daemon —
`oxidation-ssh-beta` on port 2222, installed but preset-disabled,
enabled only via `oxidation-ssh-beta-enable`. See
[ssh-russh-beta.md](ssh-russh-beta.md) for design, exact limits
(no PAM session, no privsep yet), measured numbers and the gates
that still block any default discussion. The evaluation below is
the record that led there; where it says "prototype", read it as
history.

## Library and build profile

russh is an Apache-2.0 asynchronous SSH2 client and server library for Tokio.
Its protocol implementation uses safe Rust, with some unsafe code in its
`russh-cryptovec` dependency. Production adopters include the Warpgate bastion
and Devolutions Gateway. [russh project documentation](https://docs.rs/crate/russh/0.67.1)
and [CryptoVec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0153.html).

Upstream requires exactly one crypto backend. It recommends the default
`aws-lc-rs` backend for most setups and documents `ring` as a minimal
Ed25519, Curve25519, and ChaCha20-Poly1305 profile. russh 0.66 puts optional
algorithms behind Cargo features, including the post-quantum hybrid
`mlkem768x25519-sha256` behind `kex-mlkem`. Legacy algorithms are opt-in.
[Upstream algorithm and backend documentation](https://docs.rs/crate/russh/0.67.1/source/README.md).

The beta daemon pins russh `=0.67.1` with `default-features = false`
and features `ring`, `kex-mlkem`, `cipher-aes-gcm`: Ed25519-only
host/user/CA keys, ML-KEM + Curve25519 KEX, ChaCha20-Poly1305 /
AES-256-GCM. RSA, ECDSA, DH, CBC, 3DES and SHA-1 code is not
compiled in. The allowlists in the crate are the enforced profile,
not a candidate.

## Security history

russh is actively maintained and has patched reported issues quickly. Its
heavy 2026 advisory cadence includes many denial-of-service, resource
exhaustion, and agent issues, alongside authentication and channel handling
fixes. This evaluation found no public record of a formal third-party audit.
[Upstream security advisories](https://github.com/Eugeny/russh/security/advisories).

| Fixed release | Advisory and issue |
| --- | --- |
| 0.60.1 | Pre-authentication denial of service in keyboard-interactive authentication, found with `cargo-fuzz`. [CVE-2026-42189 and discovery report](https://blog.leavitt.dev/posts/cve-2026-42189-russh/) |
| 0.61.0 | Resource exhaustion in allocation-first parsing. [CVE-2026-48110](https://github.com/advisories/GHSA-4r3c-5hpg-58qr) |
| 0.62.6 | Server authentication attempt limit enforcement. [CVE-2026-102825](https://nvd.nist.gov/vuln/detail/CVE-2026-102825) |
| 0.63.1 | Client callbacks for unknown channels. [CVE-2026-102823](https://github.com/advisories/GHSA-47hw-gvq5-r2gm) |
| 0.63.2 | Memory exhaustion during rekey. [CVE-2026-102821](https://github.com/advisories/GHSA-35g8-35p8-c8fw) |
| 0.64.0 | RSA signature algorithm mismatch during public-key authentication. [CVE-2026-111062](https://nvd.nist.gov/vuln/detail/CVE-2026-111062) |
| 0.65.0 | High-severity agent confirmation bypass. [CVE-2026-116794](https://github.com/advisories/GHSA-vp5q-ff62-jwqv) |
| 0.65.1 | Host-key verification ordering and agent lock enforcement. [CVE-2026-128087](https://github.com/advisories/GHSA-9264-jvgf-6w2f), [CVE-2026-128088](https://github.com/advisories/GHSA-736f-c93q-9fwx) |
| 0.66.0 | Certificate-type confusion and an agent lock issue. [GHSA-x27v-4rm5-89m6](https://github.com/Eugeny/russh/security/advisories/GHSA-x27v-4rm5-89m6), [GHSA-x28r-6p66-v6mv](https://github.com/Eugeny/russh/security/advisories/GHSA-x28r-6p66-v6mv) |

OpenSSH brings decades of hardening, privilege separation, and EL10 vendor
security backports. Its EL10 packaging integrates SELinux policy, PAM, and
audit logging. A replacement must provide equivalent system controls around
the SSH protocol library. [RHEL 10.2 release notes](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/10.2_release_notes/)
and [Red Hat backporting practice](https://access.redhat.com/security/updates/backporting).

## Threat model

| Threat | Controls required for a trial |
| --- | --- |
| Unauthenticated network attacker | Isolate pre-authentication code, bound packet parsing, enforce handshake and authentication deadlines, and fuzz the pre-authentication state machine. |
| Authentication bypass | Enforce key authorization, certificate principals and restrictions, and consistent algorithm checks. Verify PAM account decisions and audit records. |
| Resource exhaustion | Cap unauthenticated connections, concurrent sessions, channels, packet sizes, and buffered bytes. Verify throttling and cleanup under load. |
| Host key compromise | Restrict key access with file permissions and SELinux contexts. Test rotation, revocation, and recovery. |
| Session or channel abuse | Authorize channel types explicitly, isolate user sessions, and enforce per-session limits and forwarding rules. |
| Agent forwarding | Disable forwarding by default. Verify confirmation and lock enforcement before allowing it. |
| Supply chain compromise | Pin the evaluated release and dependency graph, audit dependencies in CI, and exercise the emergency update path. |

## Replacement gates

- Verify PAM account and session handling, auditd events, and SELinux types
  and contexts for the daemon, sessions, files, and trial port.
- Match `authorized_keys` options and SSH certificate handling. Document and
  test host key provisioning, permissions, rotation, and recovery.
- Verify SFTP and SCP and enforce port, agent, and X11 forwarding policy.
- Test authentication throttling and resource limits. Provide `sshd_config`
  compatibility or an explicit configuration migration.
- Run protocol fuzzing and `cargo-audit` in CI. Pin the evaluated version and
  maintain a fast update path given the advisory cadence.
- Run a side-by-side trial on port 2222 while OpenSSH serves port 22. Verify
  client interoperability, operational behavior, and rollback.

**Verdict** - OpenSSH remains the shipped sshd on port 22; russh
runs as an opt-in beta on port 2222 for the side-by-side soak.
Re-evaluate replacement only after the parity gates in
[ssh-russh-beta.md](ssh-russh-beta.md) pass.

## sshd_config render and audit (prototype)

The evaluation crate can render an `sshd_config` snippet from its auth,
limits, and algorithm policy, and audit existing `sshd_config` text against
that policy (password/keyboard-interactive auth, `MaxAuthTries`,
`PermitRootLogin`, algorithm lists), honouring first-obtained-value
semantics. Both are pure functions: nothing is applied, no sockets are
bound, and OpenSSH remains the shipped SSH server.
