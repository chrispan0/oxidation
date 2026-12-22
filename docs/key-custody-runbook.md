# Key custody runbook (future procedure, not in force)

Status, stated plainly:

- **No production Secure Boot key exists.** No module-signing key, PCR
  policy key, or any other Oxidation signing key exists either.
- **No key or certificate of any kind was generated in wave 25**, not even
  a disposable or test one. This document was written without running any
  key-generation, enrollment, or signing command.
- **Nothing is signed.** No UKI, kernel, module, or image produced from
  this repository carries an Oxidation signature today.
- **This runbook authorizes nothing.** It describes a procedure to be
  reviewed and amended. No step below may be executed until Chris
  approves a specific ceremony (date, participants, artifacts) in a
  signed commit or a dated entry in the ceremony log (section 14).
- The stock AlmaLinux kernel has no `CONFIG_RUST` and cannot load Rust
  modules. The custom kernel is a prototype only (`docs/kernel.md`), so
  there is currently nothing to sign with a module key.

Context and the approved direction (shim first, Oxidation's own keys
later) are in `docs/secure-boot.md`. That document's "Keys" section lists
the rules this runbook turns into steps. If the two disagree, fix the
disagreement before any ceremony; do not pick the more convenient one.

## 1. Scope and non-goals

In scope: custody of the future keys that make an Oxidation UKI (and later
kernel modules) trusted by shim, MOK, or firmware `db`; how they are
created, stored, used, backed up, rotated, revoked, and audited.

Out of scope: the cosign image key (`docs/supply-chain.md`), the git SSH
signing key, TLS keys. These are separate keys with separate custody; the
rule in `docs/secure-boot.md` stays: compromise of one must not imply any
other. Also out of scope: submitting a shim to Microsoft's signing
service (not planned for v1).

## 2. Roles and dual control

| Role | Duty | Today |
|------|------|-------|
| Key owner | Approves ceremonies, owns the decision to revoke | Chris |
| Ceremony operator | Performs the steps, reads the script aloud | not assigned |
| Witness | Second person present; checks each step against the script; co-signs the log | not assigned |
| Escrow holder (n of them) | Holds one share of the backup wrap secret (section 8) | not assigned |
| Signing-station operator | Runs routine signing after the ceremony | not assigned |
| Reviewer | Reads the audit log on a schedule; not the operator | not assigned |

Rules:

- No one person can both create and use the key unobserved. Ceremony
  needs an operator and a witness; recovery needs k escrow holders.
- Single-maintainer reality: the project has one maintainer today, so
  the dual-control rules cannot be met. That is a blocker, not a detail
  to waive silently. If Chris chooses to proceed without a second person,
  that is an explicit, dated, written risk acceptance in the ceremony log.
- Succession: name who can act if the key owner is unavailable, before
  the first ceremony (`docs/secure-boot.md` open questions).

## 3. Trust-anchor decision: PK/KEK/db vs MOK vs shim

Decide once, record the decision and date here, and do not revisit it
during a ceremony.

| Option | What it means | Fits when | Costs |
|--------|---------------|-----------|-------|
| shim + MOK (current plan) | Oxidation key is enrolled per machine into MOK; Microsoft-signed shim from the upstream chain stays | General users on arbitrary hardware | Per-machine enrollment (MokManager), user must verify the fingerprint out of band; MOK trust covers anything the key signs |
| Firmware db (own PK/KEK/db) | Oxidation controls firmware variables on machines it owns | Fleets we physically control | We also own PK and KEK custody and dbx handling; wrong enrollment can leave a machine unbootable; never for machines we do not control |
| Own shim signed by us | A shim we build and sign, trusted via db or MOK | Only if we must control the shim | Shim build/review burden; not planned for v1 |
| Microsoft-signed own shim | Submission to the UEFI signing service | Zero-touch boot on arbitrary hardware | Long audited process; explicitly out of scope until a user base needs it |

Current decision (from `docs/secure-boot.md`): shim first; MOK for
phase 2; firmware db only for controlled fleets. Reconfirm against the
actual shim and firmware behavior at ceremony time. The positive MOK
enrollment case is still untested (recorded test, case f only shows
refusal with an empty MOK list), so do not assume it works until it has
been tested with a disposable key in QEMU and then on one real machine.

## 4. Key inventory (one purpose per key)

| Key | Purpose | Trust path |
|-----|---------|------------|
| UKI signing key | Signs UKIs | MOK or db (section 3) |
| Module signing key | Signs kernel modules for the custom kernel | Kernel built-in keyring; custom kernel only, prototype today |
| PCR policy key | Signs predicted PCR values for TPM unlock | systemd PCR signature policy; separate from the Secure Boot key |
| PK, KEK | Only if firmware db route is chosen | Firmware |

Never reuse a key across rows. A key that signs UKIs must not also sign
modules or PCR policies.

## 5. Preconditions checklist (all must be true before a ceremony)

- [ ] Chris has approved this specific ceremony in writing (signed commit
      or ceremony-log entry).
- [ ] Section 3 decision recorded; shim/MOK behavior tested with a
      disposable key in QEMU and on hardware.
- [ ] Hardware token(s) chosen and procured: a primary and a backup, same
      model, tamper-evident packaging checked on opening.
- [ ] Operator, witness, and escrow holders named and available.
- [ ] Ceremony script written, reviewed by someone other than its author,
      and committed with a signed commit before the day.
- [ ] Revocation and rescue path rehearsed with test material
      (section 11), including a bootable upstream-chain rescue entry.
- [ ] Signing station built and checked (section 10).
- [ ] Expiry/rotation dates chosen and calendared (section 11).
- [ ] Audit log location and format fixed (section 14).

## 6. Offline ceremony

Environment:

- A dedicated machine that is never joined to a network and has no
  persistent writable storage in use (boot from read-only media whose
  hash was verified beforehand). Radios disabled or removed.
- Two people in the room; phones and other recorders per the ceremony
  script's rule; a written transcript kept by the witness.
- The script lists every command to be typed. Anything not in the
  script is not run. The operator reads each step, the witness confirms.

Outline (the script, not this document, carries the exact commands):

1. Verify the media and tool hashes against values recorded in advance.
2. Initialize the token(s) (PIN and PUK set by their holders, never
   written next to the token). Prefer generating the key inside the
   token so it is non-exportable.
3. If the token cannot generate a non-exportable key and a software key
   is the only option, generate it only into encrypted, memory-backed
   storage on the ceremony machine, wrap it for backup (section 8), load
   it into the tokens, and destroy every plaintext copy. Record that
   this weaker path was taken and why.
4. Create the certificate. Record its SHA-256 fingerprint in the
   transcript, read aloud, and compared by the witness.
5. Create the encrypted backup and the escrow shares (section 8).
6. Sign a harmless test object with the new key and verify it with the
   public certificate on a separate machine.
7. Export only the public certificate. Publish it with its fingerprint in
   `docs/secure-boot.md` in one signed commit; verify the commit signature
   as `docs/secure-boot.md` already requires.
8. Both people sign the transcript; its hash goes into the audit log.

## 7. HSM / PKCS#11 specifics

- Keys non-exportable; signing requests go to the token. `sbsign` can use
  a PKCS#11 engine and `pesign` can use NSS tokens (verify the exact
  options against the installed tool versions before relying on them;
  EL10 package availability is still an open item in `docs/secure-boot.md`).
- PIN entry on a signing station only, never via CI variables, scripts
  with the PIN in argv, or environment files.
- Rate-limit and lock behavior of the token (retry counters) is
  documented in the script; after a lockout, recovery is via the backup
  token, not by guessing.
- A backup token is provisioned in the same ceremony and stored apart
  from the primary (section 9).

## 8. Backup and escrow

- Backup artifact: the key (if software) or the token's vendor-supported
  backup, encrypted with a random wrap secret. The wrap secret never
  exists on the media it protects.
- Escrow: split the wrap secret into n shares with a k-of-n threshold
  (for example 3 of 5; pick k and n in the ceremony script). Each share
  goes to a different named holder, on separate physical media, in
  separate locations. No holder gets two shares. Holders sign for
  receipt in the audit log.
- Encrypted backup media: two copies in two locations, never stored
  with the shares.
- Restore drill, at least yearly and after any holder change: k holders
  reconstruct the wrap secret and restore a **test** backup (never the
  production one) on the ceremony machine. Record the result.
- Losing the key without a working backup means a new key and a full
  rotation (section 11); say so in the advisory rather than hiding it.

## 9. Storage and handling

- At rest: tokens and backup media in locked storage in two locations,
  tamper-evident bags, inventory sheet checked at each access.
- Never: the repository, a CI secret, a build host, a laptop home
  directory, a cloud drive, email, chat, or a password manager entry
  holding a raw private key.
- Decommission: a retired token is wiped and, if it cannot be verified
  wiped, physically destroyed; media likewise. Log it.

## 10. Signing station rules

Signing is a separate, routine act from the ceremony.

- Dedicated machine, minimal OS, no build tools, no browser, network
  disabled except an explicitly approved transfer step.
- **Never CI.** No signing in GitHub Actions on pull requests, tags, or
  any workflow that other contributors can influence. Any future CI
  signing must be environment-gated with required reviewers and use a
  token or HSM the workflow cannot export from, per `docs/secure-boot.md`.
- **Never the repo checkout.** The station does not hold a writable
  clone, and the build host never holds the key or PIN.
- **Never a raw key on the build host.** The build host produces an
  unsigned UKI (`scripts/build-uki.sh` unsigned path) and its input
  hashes; it does not sign.
- Flow: unsigned artifact and its SHA-256 and build record arrive on
  read-only media; the operator and witness compare the hash to the
  build record; sign; verify the result with `sbverify --cert` (or
  `scripts/verify-secure-boot.sh --require-verified --cert CERT FILE`);
  log; move the signed file out by hash.
- Every signing is an audit-log entry (section 14). Unlogged signatures
  are treated as compromise indicators.

## 11. Rotation, expiry, revocation

Rotation (planned):

1. Run a new ceremony (sections 5 to 8) for the new key.
2. Enroll the new certificate alongside the old one (MOK or db).
3. Ship UKIs signed by the new key and keep an upstream-chain rescue
   entry bootable.
4. Only after hosts have the new trust, revoke the old key.

Expiry: calendar expiry at creation and rotate well before it, at least
12 months ahead for the first rotation drill. Many firmware stacks do not
enforce certificate expiry the way TLS does; do not depend on that.

Revocation:

- MOK: `mokutil --delete` followed by confirmation in MokManager at
  reboot. Makes artifacts signed by that key unbootable on that machine,
  so the rescue entry must exist first.
- Firmware db: add the certificate or binary hash to `dbx`. Check the
  current firmware and shim guidance at the time; do not assume a
  procedure from this document.
- Shim generation-based revocation (SBAT) may apply to shim components.
  Read the shim documentation current at that time before relying on it.
- Hosts that are offline or unreachable keep trusting the old key until
  updated. The advisory must say so.

## 12. Compromise response

Triggers: lost or stolen token, unexplained signature in the audit log,
signing station tampering, escrow holder compromise, a suspected plaintext
key copy.

1. **Freeze**: stop all signing; record the time and who decided.
2. **Preserve**: do not wipe the station or token; take notes and images
   if feasible.
3. **Scope**: list every artifact signed since the last trusted point
   using the audit log; compare hashes with published ones.
4. **Revoke and rotate**: new ceremony; ship artifacts signed by the new
   key plus the rescue entry; revoke the old key (section 11).
5. **Advise**: publish what was exposed, what was revoked, and which
   hosts remain trusting the old key until updated. No minimizing.
6. **Review**: write up the cause and amend this runbook.

If an escrow share is lost but fewer than k shares are exposed, reissue
shares in a new ceremony; if k or more may be exposed, treat the wrap
secret as compromised and rotate the key.

## 13. Test versus production separation

- Test keys are disposable and are the only key activity that exists
  today (`docs/secure-boot.md`, recorded test). They are generated fresh
  per run outside the repository, marked `DO NOT TRUST`, enrolled only
  into a copy of an OVMF VARS template, and deleted afterwards.
- Test tokens are physically distinct from production tokens and are
  never loaded with production material or used to rehearse with
  production PINs.
- Test certificates are never enrolled into real firmware or a real MOK
  list, never published as Oxidation keys, and never committed.
- Test and production use different certificate names, different
  fingerprints, different storage, and different logs. A test fingerprint
  in a log identifies that run only.

## 14. Audit log

Kept outside CI, append-only in practice (new entries only), with a hash
of each period's log committed in a signed commit.

Ceremony entries: date, location, operator, witness, approval reference,
script commit, tool and media hashes, transcript hash, certificate
fingerprint, token serials, escrow receipts.

Signing entries: UTC time, operator, witness, key fingerprint, artifact
name, input SHA-256, output SHA-256, build commit, verification result.

Other entries: restore drills, rotations, revocations, decommissioning,
access to stored media, risk acceptances.

Review: the reviewer reads the log at least quarterly and reconciles
signatures found in released artifacts with signing entries.

## 15. Open decisions (all need Chris)

- Second person and escrow holders (single maintainer today).
- HSM/token model and vendor.
- Trust-anchor route confirmation (section 3) after MOK enrollment is
  tested.
- Key algorithm and certificate lifetime (current guidance in
  `docs/secure-boot.md`: RSA-3072 preferred, SHA-256).
- Where the audit log lives and who can append.
- Whether any CI signing is ever acceptable; default answer is no.

## 16. Approval record (intentionally blank)

No ceremony is approved. When one is, copy this block into the ceremony
log, not into this file:

```
Ceremony approval
  Approved by:        (key owner)
  Date:
  Scope (keys):
  Operator / witness:
  Script commit:
  Risk acceptances:
```
