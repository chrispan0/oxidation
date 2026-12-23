# Key custody runbook

**Production key generated 2026-12-22** in a solo ceremony with Chris
present, overriding the witness/HSM/rehearsal gates below at his explicit
direction. The encrypted private key is recorded as stored by Chris in
1Password and locally, and never committed. This repository can only show
the public half. **No restore test of the backup is recorded here. Section 8
requires one before anyone enrolls the certificate.** Public certificate `brand/secure-boot/oxidation-sb.{crt,der}`,
SHA-256 fingerprint `C6:C5:A4:11:D7:74:36:59:85:79:7F:75:76:27:AD:6E:DD:4C:70:D7:63:6A:27:CB:4B:ED:4F:99:FE:A7:C2:41`.
No Oxidation-signed UKI, kernel, module, or image is shipped yet. The
[recorded OVMF test](secure-boot.md#recorded-disposable-key-test-2026-12-21-wave-11)
used disposable test material.

On 2026-12-22, Chris approved offline Secure Boot signing and storage
of an encrypted signing-key backup in 1Password. The rest of this runbook
is the procedure for replacement keys, signing, rotation, and recovery.
**Do not generate a replacement production key without Chris present for generation and for saving and
confirming the encrypted backup in 1Password during the same ceremony.**

Use the [ceremony checklist](key-ceremony-checklist.md) with this runbook.
Before any ceremony, Chris must approve its date, participants,
artifacts, trust path, and exact procedure in the restricted ceremony log.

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

Each ceremony and signing session requires a distinct operator and
independent witness throughout. The witness can halt the session and
must attest to its result. Backup access additionally requires the
escrow quorum in section 8. Neither approval nor a risk acceptance
substitutes for a missing witness or share. The 2026-12-22 ceremony did not
meet this rule. Before the next ceremony, name a
delegate with authority to freeze signing and coordinate recovery and
revocation if the owner is unavailable.

## 3. Trust-anchor decision

| Route | Trust and operational cost |
|-------|----------------------------|
| Upstream shim (phase 1) | Stock firmware trusts the EL shim chain. Oxidation holds no boot signing key. |
| Upstream shim + MOK (phase 2 default) | Adds trust per host through MokManager without taking ownership of firmware keys. Operators verify the fingerprint through an independent authenticated channel. Enrollment and removal require per-host confirmation and verification after reboot. |
| Own PK/KEK/db (controlled fleets only) | PK controls platform ownership and KEK updates. PK or an authorized KEK signs updates to the allowlist `db` and denylist `dbx`. A separate UKI signer is trusted through `db`. This adds firmware-specific recovery, authenticated updates, inventory, and upstream revocation maintenance. |

For a controlled fleet, record which OEM and Microsoft entries are
retained for upstream rescue, dual boot, and firmware devices. Preserve
current revocations and prove a vendor-supported recovery route on each
supported firmware family before rollout. Keep PK and KEK offline under
separate custody records and reserve them for variable management. Own
shim and Microsoft submission are outside the v1 plan. [UEFI Secure Boot
and Driver Signing](https://uefi.org/specs/UEFI/2.11/32_Secure_Boot_and_Driver_Signing.html)

Record the route, target versions, and recovery owner in the approved
ceremony record. Positive MOK enrollment remains untested. Case f in
[Secure Boot](secure-boot.md) only shows rejection with an empty MOK
list. Section 5 requires route-specific rehearsal evidence.

## 4. Key inventory (one purpose per key)

| Key | Purpose | Trust path |
|-----|---------|------------|
| UKI signing key | Signs UKIs | MOK or db (section 3) |
| Module signing key | Signs kernel modules for the custom kernel | Kernel built-in keyring; custom kernel only, prototype today |
| PCR policy key | Signs predicted PCR values for TPM unlock | systemd PCR signature policy; separate from the Secure Boot key |
| PK, KEK | Only if firmware db route is chosen | Firmware |

Never reuse a key across rows. A key that signs UKIs must not also sign
modules or PCR policies.

## 5. Preconditions

Confirm Chris will be present throughout and has access to the
approved restricted 1Password vault. Rehearse the wrapped backup
transfer, save, retrieval, and offline restore with disposable
material. Complete and record the readiness and rehearsal gates in the
[ceremony checklist](key-ceremony-checklist.md). Stop on a missing
approval, participant, quorum, or rehearsal result. The owner must
approve any revised procedure before a halted ceremony can resume.

## 6. Offline ceremony

1. Chris, the operator, and the witness confirm the approval and
   vault access before any production key generation. The operator
   and witness verify the approved script revision, boot media
   and tool hashes, device inventory, and intact seals. Use a dedicated
   offline machine booted from verified read-only media, with radios,
   swap, and persistent logging disabled.
2. Follow the reviewed procedure with the witness checking every step.
   Keep the signing key inside the approved hardware boundary. Stop and
   quarantine material on any mismatch, unexpected output, or loss of
   oversight. Record the event without copying secret-bearing output.
3. Verify the certificate's SHA-256 fingerprint over its DER encoding on
   a separate system. With the witness, verify a controlled signing
   challenge using that certificate. With Chris present, save the
   encrypted backup to 1Password and validate recovery as described
   in section 8 before any enrollment.
4. Seal and inventory all devices and media. Limit publication to the
   approved public certificate and sanitized evidence. Operator and witness sign
   the restricted transcript. The owner approves release of the public
   certificate and fingerprint after reviewing the evidence.

## 7. HSM / PKCS#11 specifics

- Require a hardware token or HSM with non-exportable signing keys and
  a tested vendor-supported backup or replication path that keeps
  plaintext key material inside the hardware boundary.
- Verify the exact hardware, firmware, tooling and token policy in the
  rehearsal. Tool interoperability and EL10 package availability are
  still open. Document PIN retry limits and lockout recovery.
- Enter PINs through the approved local prompt or hardware interface.
  Keep PINs and recovery credentials out of arguments, environment
  variables, transcripts and CI.

## 8. Backup and escrow

- Proposed minimum is **2-of-3 distinct escrow holders**. Record the
  final threshold in the approval. Each holder controls one component
  of an independent recovery quorum. Require that quorum for every
  backup activation, including a standby token. A standby token that
  one person can activate fails the custody gate.
- Create an authenticated, encrypted backup on the offline station
  using the approved hardware backup mechanism. Transfer only the
  wrapped backup to the vault access device. With Chris present, save
  it as an attachment in the approved restricted 1Password vault.
  Confirm retrieval and compare the encrypted file's SHA-256 with the
  offline original. Record the save and verification in the restricted
  log. Clear staging copies of the encrypted file from the transfer
  device according to the approved procedure.
- Store recovery quorum components separately from the 1Password
  backup and from one another. Keep the signing station offline and
  access 1Password from a separate device.
- Before initial enrollment, retrieve the encrypted 1Password backup,
  verify its hash, and transfer it to the offline station. Restore to
  compatible hardware under the approved quorum and verify the public
  certificate fingerprint and a controlled signing challenge. Re-seal
  the recovered hardware or decommission it and record the disposition.
  Rehearse with disposable material at least annually and after any
  holder, hardware or procedure change. A failed save or restore blocks
  enrollment and triggers review for keys already deployed.
- Loss of the primary without a working backup requires a replacement
  key and re-enrollment via the independent rescue path.

## 9. Storage and handling

- Seal tokens and media in separate locked locations. Log each access,
  seal change and transfer. Retire hardware and media using the
  approved sanitization or destruction procedure and log the result.
- Never commit private keys, PINs, PUKs, enrollment passwords, recovery
  credentials, escrow shares, wrapped key backups, token exports,
  production firmware variable dumps or update payloads, disposable
  certificates, or raw ceremony transcripts. This applies to fixtures,
  encrypted blobs, generated files and Git history. Keep custody
  material out of build hosts, CI, general-purpose cloud drives, chat
  and email. 1Password is the approved destination for the wrapped
  backup. Never write a plaintext private key to laptop disk or other
  general-purpose storage, including during backup transfer or restore.
- Public production certificates and SHA-256 fingerprints may be
  published after ceremony sign-off. Use a verified signed commit and
  an independent authenticated fingerprint channel for enrollment.

## 10. Signing station rules

Signing is a separate, routine act from the ceremony.

- Dedicated machine, minimal OS, no build tools or browser, and
  networking disabled. Use approved removable media for transfers.
- Keep production signing offline and outside CI. Any future change
  requires a separate custody review and explicit owner approval.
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

Calendar a bounded overlap window and a rotation date before the first
enrollment. Certificate expiry alone is insufficient to remove trust.

1. Approve a replacement ceremony. With Chris present, generate the
   replacement offline, save its encrypted backup in 1Password, and
   verify offline restore under section 8. Prove the upstream-chain
   rescue boot and LUKS recovery on each rollout cohort before changing
   trust.
2. Add the replacement certificate alongside the old one. On canaries,
   verify the new UKI boots with Secure Boot enabled and that rescue and
   rollback entries are usable. Roll out in cohorts and track results
   per host. Re-sign any rollback UKI needed after retirement.
3. At the approved cutoff, remove or revoke the old trust. Verify after
   reboot that the retired signer is rejected, the replacement and
   rescue boot, and TPM-bound unlock works or can be re-enrolled.
   Keep unreachable hosts on the pending list until verified.
4. Retire the old private key and backups, including the retired
   1Password attachment, after evidence retention requirements are
   met. Record their disposition and retain the public fingerprint
   and audit record.

For MOK, stage deletion with `mokutil --delete`, confirm in MokManager,
and verify that no other trust path still accepts the signer. For
firmware, remove the old allowlist entry and apply a tested, authenticated
`dbx` update when a deny entry is required. Validate the deny entry's
format and scope on canaries and preserve existing revocations. SBAT
revokes component generations. [mokutil manual](https://github.com/lcp/mokutil/blob/master/man/mokutil.1)
[shim SBAT specification](https://github.com/rhboot/shim/blob/main/SBAT.md)

## 12. Compromise response

1. Freeze affected signing and release promotion immediately. Notify
   the owner or delegate and record the incident time and fingerprints.
2. Isolate affected hosts, hardware, credentials, backups and media.
   Preserve logs, artifacts and custody records under restricted access.
   Identify the last trusted signing event and reconcile artifact
   hashes, affected trust paths and enrolled hosts.
3. Switch to the verified independent rescue path and distrust the
   affected signer on reachable hosts as soon as rescue is available.
   Do not wait for normal rotation overlap. For a compromised KEK,
   use the trusted PK to remove it and reconcile db/dbx with the known
   good baseline. For a compromised PK, follow the rehearsed platform
   recovery procedure and re-establish the full trust hierarchy.
4. Publish an advisory through the established release or security
   channel with affected fingerprints, actions and unresolved hosts.
   Restore service with clean equipment and a separately approved
   replacement ceremony. Track per-host evidence and any remaining
   exposure before closing the incident.

Missing or exposed escrow material triggers a freeze and inventory.
If exposure is demonstrably below quorum and key material remains
protected, rewrap the backup with fresh quorum components and retire
the old recovery set. If exposure could meet quorum or plaintext could
have escaped, treat the signing key as compromised.

## 13. Test versus production separation

The existing QEMU harness uses disposable material in a per-run OVMF
VARS copy. A future separately approved hardware rehearsal must use a
dedicated, resettable lab machine outside the production fleet. Isolate
test tokens, storage, certificates and logs from production. Confirm
temporary trust removal and restoration of the baseline after each
rehearsal. Keep test certificates out of Git and release channels.

## 14. Audit log

Keep a restricted append-only log outside Git and CI. Publish only an
approved integrity digest if independent audit anchoring is needed.

Ceremony entries: date, location, operator, witness, approval reference,
script commit, tool and media hashes, transcript hash, certificate
fingerprint, token serials, escrow receipts.

Signing entries: UTC time, operator, witness, key fingerprint, artifact
name, input SHA-256, output SHA-256, build commit, verification result.

Other entries: restore drills, rotations, revocations, decommissioning,
access to stored media, risk acceptances.

Review: the reviewer reads the log at least quarterly and reconciles
signatures found in released artifacts with signing entries.

## 15. Decision packet for Chris

The offline signing and encrypted 1Password backup decision is
approved. The first key was generated before the choices below were
recorded here, so they still apply to signing sessions, enrollment, and any
replacement ceremony, which also needs the approval in section 16.

| # | Decision | Options | Recommended default | Blocked until decided |
|---|----------|---------|---------------------|-----------------------|
| 1 | Positive MOK rehearsal | Rehearse first / skip (not acceptable) | Disposable-key MOK enroll and remove in QEMU, then on a dedicated lab machine, before any ceremony | Trust route confirmation, ceremony |
| 2 | Witness, delegate, escrow holders | Recruit two trusted people / stay solo (no ceremony) | Chris plus two others: at least one witnesses, all three hold one share each; name a delegate. **Single maintainer blocks this today** | Ceremony, quorum, signing sessions |
| 3 | Trust route (section 3) | Upstream shim only / shim + MOK / own PK-KEK-db | Upstream shim for phase 1, shim + MOK for phase 2; own PK-KEK-db only for fleets we control | Enrollment docs, rescue rehearsal, key inventory |
| 4 | HSM or token model | Offline hardware token or HSM models | PKCS#11 token or HSM with a portable wrapped backup compatible with section 8. Pick the vendor after backup and restore are rehearsed | Ceremony script, backup drill, purchase |
| 5 | Signing profile and certificate lifetime | RSA-2048 / RSA-3072 / RSA-4096; lifetime in years | RSA-3072 with SHA-256, confirmed on target firmware, shim and tools; 3-year certificate, rotate at 2 years | Certificate generation, rotation calendar |
| 6 | Recovery quorum | 1-of-n (fails section 8) / 2-of-3 / 3-of-5 | 2-of-3 distinct holders | Backup format, restore drill |
| 7 | Audit log location | Paper ledger / offline encrypted append-only storage / git or CI (not allowed) | Signed paper ledger kept sealed, plus an offline encrypted copy; operator appends, witness co-signs, reviewer reads; publish only an integrity digest | Ceremony and signing entries |

Decide 1 and 2 first. They gate everything else.

## 16. Approval record (intentionally blank)

No further ceremony is approved. When one is, copy this block into the
ceremony log, not into this file:

```
Ceremony approval
  Approved by:        (key owner)
  Date:
  Scope (key purpose, trust path, artifacts):
  Operator / witness:
  Script commit:
  Custody quorum / recovery owner:
  Rehearsal evidence / stop conditions:
```
