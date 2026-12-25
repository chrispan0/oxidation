# Secure Boot, UKI signing, and TPM measured boot

**A production public certificate exists. Nothing is signed with it yet**,
so there is no reason to enroll it today. The maintainer records that the
key was generated on 2026-12-22 in a solo ceremony and that the encrypted
private key is kept outside this repository. Public certificate:
`brand/secure-boot/oxidation-sb.crt` (PEM) and
`brand/secure-boot/oxidation-sb.der` (DER), CN=Oxidation OS Secure Boot
Signing Key, valid 2026-12-23 to 2029-12-22 UTC. SHA-256 fingerprint:

`C6:C5:A4:11:D7:74:36:59:85:79:7F:75:76:27:AD:6E:DD:4C:70:D7:63:6A:27:CB:4B:ED:4F:99:FE:A7:C2:41`

The shipped image uses systemd as PID 1. `oxidation-init` is a prototype.
The image and CI do not build an Oxidation UKI yet, and no
Oxidation-signed boot artifact ships yet.

The [recorded OVMF test](#recorded-disposable-key-test-2026-12-21-wave-11)
used disposable material and showed firmware `db` acceptance, rejection
of unsigned or untrusted artifacts with Secure Boot enabled, and shim
rejection with an empty MOK list. Positive MOK enrollment remains untested.
The stock AlmaLinux kernel lacks `CONFIG_RUST`. The custom kernel is a
prototype. See [the kernel design](kernel.md).

Decision (Chris): **shim first, Oxidation's own keys later.** Phase 1
relies on the upstream EL10 shim/GRUB/kernel chain, which already boots
under stock firmware `db`. Phase 2 (beta, per `docs/roadmap.md`) adds an
Oxidation-signed Unified Kernel Image (UKI), enrolled per-machine via MOK
or, for fleets we control, via firmware `db`. Microsoft signing of an
Oxidation shim is outside the v1 plan.

## The boot chain

### Phase 1 (today's target): upstream shim chain

```
UEFI firmware (PK/KEK/db, Microsoft + vendor keys)
  -> shimx64.efi          (Microsoft-signed, AlmaLinux/EL10 build)
     -> grubx64.efi       (signed by the EL vendor key in shim's vendor_db)
        -> vmlinuz        (EL kernel, vendor-signed; lockdown=integrity
                           is enabled automatically under Secure Boot)
           -> initramfs   (unsigned in the classic GRUB flow; neither the
                           signed kernel nor lockdown authenticates it, so
                           it has no integrity beyond the disk contents)
              -> bootc/OSTree deployment (immutable /usr, rollback)
```

Notes that matter:

- shim verifies GRUB and the kernel against its embedded vendor
  certificate and the Machine Owner Key (MOK) list; firmware only ever
  checks shim against `db`. That indirection is the whole point of shim.
- `bootc` does not change this chain: bootc/OSTree manages deployments
  and bootloader entries (BLS entries under `/boot/loader/entries`), GRUB
  still loads kernel+initrd. An OCI image signature (cosign, see
  `docs/supply-chain.md`) authenticates the *update*, not the *boot*;
  the two are complementary, neither substitutes for the other.
- Plymouth (`docs/boot-splash.md`) runs from the initramfs and inherits
  whatever integrity the initramfs has, in phase 1, none beyond disk
  contents. Do not claim splash/theme integrity before UKI.
- Kernel lockdown: with Secure Boot on, EL kernels enable
  `lockdown=integrity` (no unsigned modules, no `/dev/mem`, restricted
  kexec/hibernation). Any Oxidation kernel module work
  (`kernel/`, `docs/rust-tools.md`) must assume modules need signing with
  a key the kernel trusts, or must not ship as loadable modules.

### Phase 2 (beta): Oxidation UKI

```
UEFI firmware
  -> shimx64.efi          (unchanged, Microsoft-signed)
     -> systemd-stub UKI  (single PE binary: stub + kernel + initramfs
        |                   + cmdline + os-release/splash, signed with
        |                   the Oxidation key enrolled in MOK or db)
        -> bootc/OSTree deployment
```

- A UKI folds kernel, initramfs, and kernel command line into one signed
  PE binary, closing the unsigned-initrd/cmdline gap of phase 1. The
  embedded cmdline is measured (PCR 11/12, below) and cannot be edited
  at the GRUB prompt without invalidating the signature, which also
  means rescue cmdline edits need a separately signed rescue UKI (see
  Recovery).
- GRUB can chainload a UKI, or `systemd-boot` can load it directly.
  EL10's default is GRUB; switching bootloaders is a separate decision
  and is **not** made here. `scripts/build-uki.sh` only produces the UKI
  artifact; installing it into the ESP and wiring boot entries is future
  installer/bootc work.
- Addon UKIs (`.addon.efi`, signed cmdline/initrd extensions) are noted
  as a possible later mechanism for per-site cmdline, not planned now.

## Key custody

Phase 1 relies on upstream EL10 trust. For phase 2, upstream shim + MOK
preserves stock platform ownership and requires per-machine enrollment,
fingerprint verification and removal. Own PK/KEK/db is reserved for
controlled fleets with validated firmware recovery and capacity to
maintain authenticated db/dbx updates. See the [trust-anchor
decision](key-custody-runbook.md#3-trust-anchor-decision).

Production signing requires separate custody for each key purpose,
offline hardware-backed signing under dual control, quorum-controlled
recovery, and a boot-tested rescue and revocation path. Chris approved
offline signing with an encrypted backup stored in 1Password on
2026-12-22. **Do not generate a replacement key without Chris present
for the offline generation and the 1Password save and confirmation
during the same ceremony.** The offline station creates the wrapped
backup. Chris saves it from a separate device with vault access.
Restore offline under the approved quorum and verify the fingerprint
and a signing challenge before enrollment. During rotation, repeat
the backup and restore check for the replacement. Revoke the retired
signer's trust after the rollout and verify rejection on reboot.
Keep the private key out of the repository, CI, and plaintext laptop
storage. Never commit private keys, encrypted backups, escrow
shares, credentials, exports, disposable certificates, or raw ceremony
records. Publish only approved public certificates and fingerprints
through the reviewed ceremony process. See the [key custody
runbook](key-custody-runbook.md) and [ceremony checklist](key-ceremony-checklist.md).

The disposable QEMU harness generates fresh test-only material outside
the checkout and confines its trust to a per-run OVMF VARS copy. Deletion
of temporary files is best effort on CoW and SSD storage. A future
hardware rehearsal requires separate approval and dedicated resettable lab
hardware.

## Building and signing a UKI

`scripts/build-uki.sh` rejects duplicate or conflicting options, output
paths that alias inputs, and execute-mode output under ESP paths. Kernel
command lines are world-readable in the UKI. The builder rejects secret
assignments (`password`, `passwd`, `passphrase`, `secret`, `token`, and
`api`/`access`/`auth`/`private`/`signing` followed by `key`, `token`, or
`secret`, with optional `-`, `_`, or `.`) in inline text in both modes and
checks command-line files with the same pattern only in execute mode.
Ordinary options such as `root=UUID=`, `console=`, `rd.luks.uuid=` and
`rd.luks.key=<path>` are not matched. The match is a name heuristic, not a
guarantee: a secret passed under another name is not detected. Execute
mode warns when the command line is omitted. CI exercises these guards
with fake ukify and fake sbverify (no real signature is made or checked).

Execute-mode refusals (exit 2): empty kernel, initrd, stub,
command-line file, os-release, key, or certificate; an existing output or a
dangling-symlink output; output on a vfat filesystem, checked on the
resolved parent (nearest existing ancestor when the directory is not yet
created); a signing key readable or writable by group or others (mode
must be `0600`-like; this used to be a warning); and `--sign` without
`sbverify` installed. Dry-run reads no key material and does not inspect
key permissions.

Signed builds fail closed: after building, `sbverify --cert CERT OUTPUT`
must pass. On failure the script exits 1, moves the output to
`OUTPUT.unverified` (or removes it), and prints an error; it never prints
a success message for an unverified UKI. A pass means the signature
matches that certificate. It does not show that firmware or MOK trusts the
certificate, or that the UKI boots. Unsigned builds still print that the
UKI is NOT bootable under Secure Boot without MOK/db trust.

`scripts/build-uki.sh` wraps `systemd-ukify` (preferred; `ukify` on some
distros) and reports missing tooling. It defaults to dry-run.
The file-key signing path is covered by fixture tests. Production
builds must hand off an unsigned UKI and build record to the offline
signing station described in the runbook. Hardware integration remains
unverified.

Caveats:

- EL10 tooling availability (`systemd-ukify`, `sbsigntools`, `pesign`,
  `mokutil` package names) must be confirmed inside the built image
  before this is wired into the Containerfile; the scripts check for the
  tools and fail with a clear message rather than assuming.
- PCR signing for measured boot (`ukify --pcr-private-key`, systemd-pcr
  policy) is a *different* key from the Secure Boot key; see below.
- Reproducibility: UKI builds should pin `SOURCE_DATE_EPOCH` and record
  input hashes (kernel, initrd, cmdline) next to the artifact, matching
  the supply-chain posture in `docs/supply-chain.md`.

## Verification

`scripts/verify-secure-boot.sh` checks, read-only:

- Secure Boot state on a booted host (`mokutil --sb-state`, efivar
  fallback only when `mokutil` is not installed), enrolled MOKs
  (`mokutil --list-enrolled`) when available. A failing `mokutil` leaves
  the state `unknown`; it is never counted as a performed check.
- A PE binary's signature against a certificate with `sbverify --cert`.
  Only a passing `sbverify` prints `PASS` and counts as verified.
  `pesign -S -i` output is a listing, labelled as such: it never counts as
  verification, never substitutes for a missing `sbverify` when `--cert`
  is given (that is a `FAIL`), and a `pesign` failure on a supplied file is
  a `FAIL`. Without `--cert`, files print `UNVERIFIED`.
- It never modifies firmware variables, MOK, or the ESP.

Default mode is report-only for host state (disabled or unknown Secure
Boot does not change the exit status) and exits 1 on any failed requested
verification. Strict flags fail closed:

| Flag | Fails (exit 1) unless |
|------|----------------------|
| `--require-secure-boot` | Secure Boot state is positively `enabled` |
| `--require-verified` (needs `--cert`) | at least one FILE is given and every FILE verifies with `sbverify` |
| `--strict` | both of the above |

Usage errors exit 2: duplicate `--cert`, an option-like `--cert` value,
empty or non-regular certificate or file arguments, strict flags without
`--cert`. `--` ends option parsing. The tests
(`tests/verify-secure-boot-check.sh`) use PATH-stubbed `mokutil`,
`sbverify`, `pesign` and dummy files, so they cover the decision logic,
not the real tools.

Expected phase-1 result on real hardware: Secure Boot enabled, shim/GRUB/
kernel verify against the vendor cert, no Oxidation cert enrolled.
Anything stronger claimed before phase 2 lands is a bug in the claim.

## TPM measured boot and PCR policy

Measured boot records hashes of boot components into TPM PCRs; it does
not by itself block boot (that is Secure Boot's job). It lets secrets
(LUKS keys via `systemd-cryptenroll --tpm2-device=auto`) or a remote
attester decide whether the boot path is the expected one.

PCR reference (TPM 2.0, SHA-256 bank; firmware/shim/systemd conventions):

| PCR | Contents (typical) | Policy relevance |
|-----|--------------------|------------------|
| 0   | Firmware code (CRTM, UEFI firmware) | Changes on firmware update |
| 2   | Option ROMs / external code | Rarely useful to seal to |
| 4   | Boot manager code (shim, GRUB/systemd-boot, UKI stub path) | Core boot-path identity |
| 7   | Secure Boot state: PK/KEK/db/dbx and whether SB is enabled | **Seal to this**: binds secret to SB on + expected db |
| 9   | Kernel + initrd as loaded by GRUB (classic flow) | Changes every kernel update |
| 11  | UKI sections measured by systemd-stub (kernel/initrd/cmdline…) | UKI identity; use signed PCR policy |
| 12  | Kernel cmdline / credentials (systemd) | Sensitive to cmdline edits |
| 14  | shim MOK list / MokList measurements | Changes when MOKs are enrolled |

Policy guidance:

- **LUKS sealing (phase 2):** seal to PCR 7 (+ 14 if MOK-enrolled) first;
  that survives kernel updates. Sealing directly to PCR 9/11 breaks on
  every kernel/UKI update unless paired with a signed PCR policy
  (`systemd-pcrlock` / `ukify` PCR signatures, `tpm2_policy_signed`),
  which is the intended end state: the UKI carries a signature over
  predicted PCR 11 values, so updates signed by the PCR key unlock
  without re-enrollment.
- Always keep a recovery passphrase slot on LUKS; TPM unlock is a
  convenience, never the only way in. Firmware updates, dbx updates, and
  MOK changes *will* change PCRs and must be treated as planned
  re-enrollment events (`systemd-cryptenroll --wipe-slot=tpm2` + re-add),
  documented in the upgrade runbook when this ships.
- Attestation (remote verifier, quote over PCRs with an AK) is beta
  scope; no verifier exists today. Do not claim attestation.
- TPM presence is already probed by the installer `--check`
  (`docs/installer.md`); that probe is informational, not enforcement.

## MOK enrollment (user guide, phase 2)

**Not needed today.** No Oxidation-signed UKI exists, and enrollment has
not been tested in QEMU or on hardware. Enrolling the certificate now adds
trust and gives you nothing. Once a signed UKI ships, a user installing it
on their own machine will:

1. Download `brand/secure-boot/oxidation-sb.der` and verify its SHA-256
   fingerprint is `C6:C5:A4:11:D7:74:36:59:85:79:7F:75:76:27:AD:6E:DD:4C:70:D7:63:6A:27:CB:4B:ED:4F:99:FE:A7:C2:41`
   (`openssl x509 -inform DER -in oxidation-sb.der -noout -fingerprint -sha256`).
   The PEM form `sbverify` expects is `brand/secure-boot/oxidation-sb.crt`.
2. Enroll: `sudo mokutil --import oxidation-sb.der` and set a one-time
   enrollment password when prompted. This only *stages* the request.
3. Reboot. shim's MokManager (blue screen) appears: press a key
   within the prompt window, then **Enroll MOK → Continue → Yes**,
   enter the one-time password, then **Reboot**. Measured in the
   QEMU rehearsal (2026-12-25, shim 15.8): letting the prompt
   expire consumes the staged request and the "Enroll MOK" entry
   disappears, contrary to what this guide previously claimed.
   If that happens, re-run `mokutil --import` and reboot again.
4. Verify after boot: `mokutil --list-enrolled` shows the Oxidation
   cert; `mokutil --sb-state` reports Secure Boot enabled;
   `scripts/verify-secure-boot.sh --strict --cert oxidation-sb.crt <uki>`
   passes (exit 0, `PASS` line from `sbverify`).
5. Removal: `sudo mokutil --delete oxidation-sb.der`, reboot, confirm in
   MokManager. Confirm the retired signer is rejected after reboot. Check for
   other trust paths and verify the upstream-chain rescue entry first.

Warnings: enrolling a MOK trusts that key for *any* binary it signs,
including kernels with lockdown relaxed. Only enroll keys whose
fingerprint you verified out-of-band. Never enroll a key someone sent
you unsolicited.

## Recovery

- **UKI won't boot / signature rejected:** select the phase-1 GRUB entry
  (upstream chain) in the boot menu. Keep it available in the ESP and
  verify it can boot independently of the UKI signer. From a rescue boot, check
  `mokutil --list-enrolled`, Secure Boot state, and re-verify the UKI
  with `scripts/verify-secure-boot.sh` before re-enrolling anything.
- **Forgot MOK enrollment password:** from a booted system, cancel the
  pending import with `mokutil --revoke-import` and re-import with a new
  password. `--reset` requests removal of the enrolled MOK list after
  confirmation. [mokutil manual](https://github.com/lcp/mokutil/blob/master/man/mokutil.1)
- **TPM/LUKS won't unlock after update:** use the recovery passphrase,
  then re-enroll the TPM slot against the new PCR values. If no recovery
  passphrase exists, the data is gone by design, which is why the
  passphrase slot is mandatory above.
- **Key compromise:** freeze signing and release promotion, switch to
  independent rescue, and distrust the affected signer as soon as rescue
  is available. Track unreachable hosts until verified. Follow the
  [compromise response](key-custody-runbook.md#12-compromise-response).
- **Secure Boot accidentally disabled in firmware:** PCR 7 changes, TPM
  unlock fails closed, `verify-secure-boot.sh` reports disabled.
  Re-enable in firmware setup; no re-enrollment needed if db/MOK are
  unchanged.

## Recorded disposable-key test (2026-12-21, wave 11)

`scripts/secure-boot-signed-uki-test.sh --run` on the Fedora laptop
(`fedora`, Fedora 45, `edk2-ovmf-20261117-3.fc45`,
`qemu-system-x86-11.1.3-1.fc45`, `/dev/kvm`, KVM accel), firmware
`/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd` (SHA-256 `f02bffe5…`) +
per-run copies of `OVMF_VARS.secboot.fd` (`63c76c84…`, template
unchanged). Signing/enrollment tools were **not installed**: Fedora
RPMs (`sbsigntools-0.9.5`, `systemd-ukify-262.2`,
`systemd-boot-unsigned-262.2` stub, `python3-virt-firmware-26.12` +
`virt-sb-certs`, `busybox-1.38.0` static, `shim-x64-16.1-7`,
`grub2-efi-x64-2.12-84`) were fetched with `dnf download`, verified
with `rpm --checksig` (digests/signatures OK for all eight), and
extracted under `/tmp`; the script takes them via `OX_UKIFY`/`OX_SBVERIFY`/
`OX_SBSIGN`/`OX_VIRT_FW_VARS`/`--stub`/`--busybox` overrides. Kernel:
host `/boot/vmlinuz-7.3.7-300.fc45.x86_64` with a tiny busybox initrd
that prints the SecureBoot efivar and a marker, then powers off.
Disposable cert fingerprint (that run only, key deleted after):
`CF:CF:BF:69:…:50:A1`; signed UKI SHA-256 `dc0b2e30…`.

Enrollment note that cost a first attempt: `virt-fw-vars
--enroll-cert` sets only PK/KEK. A disposable-only `db` needs
`--microsoft-kek none --microsoft-db none --no-microsoft -d db
--add-db <guid> test.der` as well; without it the stock Microsoft db
entries remain and case c would not be a clean negative.

| Case | Setup | Result |
|---|---|---|
| a | signed UKI, disposable cert in PK/KEK/db of VARS copy, SB on | **boots**; in-guest `SecureBoot efivar bytes: 6 0 0 0 1`, marker reached |
| b | unsigned UKI, same enrolled VARS, SB on | **rejected**: `BdsDxe: failed to load …: Access Denied -- rejected probably by Secure Boot` |
| c | signed UKI, stock VARS template copy, SB on | **rejected**: same `Access Denied` (signer not in stock db) |
| d | unsigned UKI, SB-off VARS copy (`SecureBootEnable` false) + harness `--secure-boot off` | **boots**; in-guest efivar `6 0 0 0 0` (negative control) |
| e | Microsoft-signed shim (`Microsoft Corporation UEFI CA 2011`) + Fedora GRUB (`fedora-signer-20250530`), stock VARS, SB on | **boots to `GRUB version 2.12`** prompt |
| f | shim + disposable-signed UKI as `grubx64.efi`, stock VARS, SB on | **rejected by shim**: `Verification failed: (0x1A) Security Violation` |

Also verified before booting: `sbverify --cert` passes the signed UKI
and fails both the unsigned UKI and a one-byte-tampered copy. All six
cases PASS, script exit 0; guard/dry-run suite
`tests/secure-boot-signed-uki-test-check.sh` 33/33.

Honest limits: this proves chain mechanics on this host/firmware with
a disposable key enrolled into PK/KEK/db of a VARS copy. It does
**not** prove a production Oxidation key, MOK enrollment (untested in
QEMU or on hardware, including the interactive MokManager flow), EL10
tooling inside the bootc image, TPM/PCR policy, or boot on any
physical machine. The initrd/kernel are test fixtures, not an
Oxidation image.

## CI

`.github/workflows/secure-boot.yml` runs on push/PR touching the
Secure Boot tooling and on manual dispatch, dry-run only, and uses
**no secrets**: it shellchecks the scripts, runs their dry-run/help
paths and guard tests, and validates that no key material is tracked
in git (previously manual-only, so that check could sit unrun while
the tooling changed). Production signing is an offline custody operation.

### QEMU harness guards (wave 25)

`scripts/secure-boot-qemu-test.sh` (details in
`docs/secure-boot-qemu-test.md`) now attaches `--disk` images with
`snapshot=on`, so guest writes are discarded and the image is not
modified; `--disk-writable` opts out with a loud warning. Duplicate
options and `--run` with `--dry-run` are refused. `--run` refuses to start
without `sha256sum` (the VARS template-unchanged check is fail-closed),
and the per-run VARS copy is created mode 0600. A success marker under
`--secure-boot off` or a non-`secboot` OVMF CODE image prints that
Secure Boot enforcement is NOT proven. The tests use a fake QEMU; no VM
was booted for this change.

## Open questions / blockers

Remaining ceremony, trust route, and HSM choices are tracked in the
[decision packet](key-custody-runbook.md#15-decision-packet-for-chris).

- Confirm EL10 package names/availability for `systemd-ukify`,
  `sbsigntools`, `pesign`, `mokutil` inside the bootc image, and whether
  UKI assembly happens in-image, in CI, or in bootc-image-builder.
- Decide bootloader story for UKI (GRUB chainload vs systemd-boot) with
  the installer/bootc entry management, including A/B deployment entries
  pointing at per-deployment UKIs.
- HSM choice and who holds the key (single maintainer today: bus factor
  is a real risk for a db/MOK key; document succession before shipping).
- QEMU/OVMF test with Secure Boot enabled: the disposable-key,
  db-enrolled variant is done (recorded test above, wave 11). Still
  owed: positive MOK and removal rehearsals in QEMU and on dedicated lab
  hardware, then a separately approved production pilot and EL10
  package-name confirmation inside the bootc image (Fedora names are
  verified: `sbsigntools`, `systemd-ukify`, `systemd-boot-unsigned`,
  `python3-virt-firmware` + `virt-sb-certs`, `mokutil`).

## Production-key MOK boot test (2026-12-23)

Chris signed a test UKI offline with the production key (private key
never left his custody; only the signed `.efi` was used here).
Verified on the Fedora laptop in QEMU/OVMF (KVM, q35, SMM, secboot
OVMF) via Microsoft-signed shim 16.1-7, with the production public
certificate (`brand/secure-boot/oxidation-sb.der`, SHA-256 fingerprint
`C6:C5:A4:11:D7:74:36:59:85:79:7F:75:76:27:AD:6E:DD:4C:70:D7:63:6A:27:CB:4B:ED:4F:99:FE:A7:C2:41`)
enrolled into `MokList` of a throwaway VARS copy (`virt-fw-vars
--add-mok`, `SecureBootEnable` true):

| case | setup | result |
|---|---|---|
| prod-boot | shim + test UKI signed with the production key, MokList(prod cert), SB on, QEMU/OVMF test only | **boots in this QEMU test**; marker `OXIDATION_SB_MOK_BOOT_OK`, in-guest SecureBoot efivar `6 0 0 0 1` |
| prod-nomok | shim + test UKI signed with the production key, stock VARS (no MokList), SB on | **rejected by shim**: `Verification failed: (0x1A) Security Violation` |
| prod-unsigned | shim + unsigned test UKI, MokList(prod cert), SB on | **rejected by shim**: same `Verification failed` |

Also verified: `sbverify --cert oxidation-sb.crt` passes the signed
UKI (SHA-256 `a0fb8ba5860e9279e13dc4bd6e5851a854c02eb03e1fdc65608afb6bc707e618`)
and fails the unsigned UKI
(`f84ee85e40e6656af08526bb91d713fe20a4c2e13cc46949a62851e09127cb3c`).
Evidence logs retained on the laptop at `/tmp/ox-sb-prod-evidence/`
(not committed; test UKI is a host-kernel + busybox fixture, not an
Oxidation image, and is not shipped).

Honest limits: this proves the production key/cert pair signs a UKI
that shim trusts via MOK in QEMU. It does **not** prove interactive
MokManager enrollment, boot on physical hardware, EL10 in-image
tooling, or a signed Oxidation release artifact.

## MokManager QEMU rehearsal (2026-12-25, throwaway key)

`scripts/mokmanager-qemu-rehearsal.sh --run` on bitsoc-svr
(Fedora 42, QEMU 9.2.4, KVM q35/SMM, secboot OVMF, shim-x64 15.8
+ mmx64.efi from the Fedora package, signing tools extracted from
signature-verified RPMs, host-kernel + busybox UKI fixtures).
The throwaway cert was staged by a real guest `mokutil --import`
(SecureBootEnable toggled off in the VARS copy for that unsigned
staging boot only, back on before MokManager) and enrolled
through the MokManager UI driven by QEMU monitor `sendkey`, with
a screendump per screen:

| case | result |
|---|---|
| signed UKI via shim, before enrollment | rejected: `Verification failed: (0x1A) Security Violation` |
| guest `mokutil --import` | `OX_MOK_STAGE_OK`; `--list-new` shows the throwaway cert |
| MokManager enrollment | Enroll MOK → Continue → Yes → one-time password → Reboot |
| signed UKI after enrollment | boots; SecureBoot efivar `6 0 0 0 1`; `mokutil --sb-state` enabled; `--list-enrolled` shows the cert |
| unsigned UKI after enrollment | rejected: same `Verification failed` |
| VARS template | SHA-256 unchanged; enrollment lived in the copy |

The throwaway private key was shredded after the run; the
production key was not touched. Limits: the staging guest was
unsigned (on hardware, staging runs in the installed OS under
the vendor shim chain), the UKIs are fixtures rather than Pure
artifacts, shim 15.8 predates the laptop's 16.1, and physical
firmware remains unproven. Two findings for the installer: the
Pure ESP previously had no shim/MokManager layout at all
(`oxidation-pure-install --shim/--mokmanager/--sb-cert` now
writes shim as `BOOTX64.EFI`, `mmx64.efi` beside it, signed
`oxidation-boot` as `grubx64.efi`, cert at
`EFI/oxidation/oxidation-sb.der`), and the initrd plus
`slot.conf` are unsigned, so this chain proves bootloader and
kernel origin, not initrd integrity (UKI is the fix shape; see
[pure-bare-metal-test-plan.md](pure-bare-metal-test-plan.md)).
