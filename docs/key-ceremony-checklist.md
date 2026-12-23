# Secure Boot key ceremony checklist

**Template for the next ceremony. None is approved.** The first production
key was generated on 2026-12-22 without completing this checklist
([record](key-custody-runbook.md)). The unticked boxes are not evidence
about that key. Record results and signatures in the restricted ceremony log.
The [key custody runbook](key-custody-runbook.md) defines the procedure.

## Readiness

- [ ] Owner approves the purpose, trust path, date, authorized participants,
  target firmware and shim versions, and reviewed script revision.
- [ ] Confirm Chris is present for offline production key generation and
  the 1Password save. Stop before generation if Chris or the approved
  restricted vault is unavailable.
- [ ] Assign distinct operator and witness, escrow holders, and emergency
  delegate. Record the approved recovery threshold and verify availability.
- [ ] Record hardware inventory, approved tool and media hashes, signing
  station isolation, backup locations, and credential handling.
- [ ] Attach passing rehearsal evidence for the selected trust path and
  the restore, rotation and compromise scenarios below. Record the
  retirement deadline, rollout cohorts, recovery owner and contact path.

## Ceremony and closeout

- [ ] Verify identities, quorum, script, hashes and seals. Stop and
  quarantine on mismatches, unexpected output or loss of oversight.
- [ ] Witness hardware custody and verify the DER certificate SHA-256
  fingerprint and controlled signing challenge independently.
- [ ] With Chris present, save the wrapped backup in the approved
  1Password vault, retrieve it, and verify its hash. Restore offline
  under quorum control and verify the public fingerprint and a signing
  challenge. Seal, inventory and record custody handoffs.
- [ ] Operator and witness sign the transcript. Owner reviews evidence
  before authorizing enrollment or publication of the public certificate
  and fingerprint. Review proposed Git content against the
  [repository exclusions](key-custody-runbook.md#9-storage-and-handling).

## Acceptance tests for a future rehearsal

Each case requires a separately approved rehearsal. Use mock records for
a tabletop exercise. For cryptographic and boot tests use disposable
material and isolated QEMU or dedicated lab hardware. Record the
environment, expected and observed results, evidence and witness. All
cases below are pending as ceremony acceptance tests.

| Case | Expected result |
|------|-----------------|
| Missing witness or quorum | Operator stops. A lone holder and any set below threshold cannot activate the backup or standby token. |
| Backup recovery | The authorized quorum restores from each backup copy, matches the public fingerprint, and rejects a damaged copy. |
| MOK lifecycle | Positive boot after MokManager confirmation with Secure Boot enabled. Signer rejected before enrollment and after confirmed removal. Independent upstream rescue still boots. |
| Fleet firmware lifecycle, if selected | Authorized variable changes apply, unrelated required trust and existing revocations survive, and the denied signer is rejected. Vendor-supported recovery restores a known-good trust baseline with Secure Boot enabled. |
| Planned rotation | Replacement boots during overlap and after retirement. Old signer is rejected after retirement. Independent rescue boots and TPM-bound unlock is verified or recovered using the LUKS recovery path. |
| Compromise with offline hosts | Signing and promotion stop, evidence is preserved, reachable hosts distrust the signer after rescue, and unreachable hosts stay pending in the incident record. |
| Repository review | A mock change that proposes committing backup blobs, credentials, test certificates or transcripts is rejected. Only approved public certificates and associated fingerprints pass the custody gate. |
