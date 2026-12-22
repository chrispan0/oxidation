# Secure Boot, UKI signing, and TPM measured boot

Status: **design + tooling, plus one recorded disposable-key test.
No production artifact is shipped or signed yet.** No Oxidation
Secure Boot (production) key exists, no UKI is built by the image or CI
today, and no host should be described as booting an Oxidation-signed
artifact. What has been proven (2026-12-21, below) is the chain
mechanics with a throwaway key enrolled only into a throwaway OVMF VARS
copy: a signed UKI boots under Secure Boot, unsigned/unknown-signed
artifacts are rejected, and shim rejects a disposable signer when its
MOK list is empty (the positive MOK-enrolled case is still untested). This document records the intended chain, the
key-handling rules that must be in place before the first real signature,
and the guarded scripts (`scripts/build-uki.sh`,
`scripts/verify-secure-boot.sh`, `.github/workflows/secure-boot.yml`) that
implement the mechanics in dry-run form.

Honest state, wave 25: no production key exists and none was generated
this wave; nothing is signed; the scripts and their tests below were
exercised with stub tools and dummy files only (no real signature was
created or verified by them). The stock AlmaLinux kernel has no
`CONFIG_RUST` and cannot load Rust modules; the custom kernel is a
prototype (`docs/kernel.md`). The future custody procedure is written
down in [key-custody-runbook.md](key-custody-runbook.md); it authorizes
nothing, and any ceremony needs Chris's explicit approval.

Decision (Chris): **shim first, Oxidation's own keys later.** Phase 1
relies on the upstream EL10 shim/GRUB/kernel chain, which already boots
under stock firmware `db`. Phase 2 (beta, per `docs/roadmap.md`) adds an
Oxidation-signed Unified Kernel Image (UKI), enrolled per-machine via MOK
or, for fleets we control, via firmware `db`. We do not plan to submit a
shim to Microsoft's UEFI signing service in v1; that is a long, audited
process and is explicitly out of scope until there is a user base that
needs zero-touch boot on arbitrary hardware.

## The boot chain

### Phase 1 (today's target): upstream shim chain

```
UEFI firmware (PK/KEK/db, Microsoft + vendor keys)
  -> shimx64.efi          (Microsoft-signed, AlmaLinux/EL10 build)
     -> grubx64.efi       (signed by the EL vendor key in shim's vendor_db)
        -> vmlinuz        (EL kernel, vendor-signed; lockdown=integrity
                           is enabled automatically under Secure Boot)
           -> initramfs   (unsigned in the classic GRUB flow; integrity
                           rests on the signed kernel + lockdown, not on
                           a signature over the initrd)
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
  whatever integrity the initramfs has — in phase 1, none beyond disk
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
  at the GRUB prompt without invalidating the signature — which also
  means rescue cmdline edits need a separately signed rescue UKI (see
  Recovery).
- GRUB can chainload a UKI, or `systemd-boot` can load it directly.
  EL10's default is GRUB; switching bootloaders is a separate decision
  and is **not** made here. `scripts/build-uki.sh` only produces the UKI
  artifact; installing it into the ESP and wiring boot entries is future
  installer/bootc work.
- Addon UKIs (`.addon.efi`, signed cmdline/initrd extensions) are noted
  as a possible later mechanism for per-site cmdline, not planned now.

## Keys: generation, storage, HSM

Rules that apply before any real key exists:

1. **No private key material in this repo, ever.** `.gitignore` already
   covers `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`; this change adds
   `*.p12`, `*.pfx`, and `signing-keys/`. Public certificates (`.crt`,
   `.cer`, `.der`) may be committed once a real key exists — they are
   how users verify — but only with the fingerprint recorded in this
   document in the same signed commit.
2. **Generate offline.** The Oxidation Secure Boot key (RSA-2048 minimum,
   RSA-3072 preferred for a long-lived db/MOK key; SHA-256) is generated
   on an air-gapped or at least non-CI machine, e.g.:

   ```sh
   # Example only — do not run this to create the production key casually.
   openssl req -newkey rsa:3072 -nodes -keyout oxidation-sb.key \
     -new -x509 -sha256 -days 3650 \
     -subj "/CN=Oxidation Secure Boot/" -out oxidation-sb.crt
   openssl x509 -in oxidation-sb.crt -outform DER -out oxidation-sb.der
   ```

   `-nodes` leaves the key unencrypted on disk; encrypt it at rest
   (`openssl pkcs8 -topk8` with a strong passphrase, or store only inside
   the HSM/token below) and shred plaintext copies.
3. **Storage, in order of preference:**
   - Hardware token / HSM with PKCS#11 (e.g. YubiKey PIV, Nitrokey HSM,
     cloud HSM for CI signing later). `sbsign` supports `--engine pkcs11`
     / OpenSSL PKCS#11 providers; `pesign` supports NSS databases and
     tokens. Signing then never exposes the raw key to the build host.
   - Encrypted offline backup (LUKS volume or age-encrypted file) in two
     physical locations, passphrase held separately from the media.
   - Never: a CI secret in plaintext for the production key, a laptop
     home directory, or this repo. A *throwaway test key* in CI secrets
     is acceptable only if it is clearly named test-only and never
     enrolled anywhere real — the default CI workflow uses no key at all.
4. **Separation:** the Secure Boot key is not the cosign/image key, not
   the git SSH signing key, and not a TLS key. Compromise of one must
   not imply the others.
5. **Revocation plan before first use:** know how to add the cert hash to
   `dbx` (firmware) or delete it from MOK (`mokutil --delete`), and keep
   a signed rescue image bootable under the upstream chain so revoking
   our key does not brick installed hosts. Key rotation = enroll new
   cert alongside old, ship UKIs signed by new, then revoke old.
6. **Expiry:** calendar the certificate expiry when created; an expired
   db/MOK cert still verifies existing signatures on most firmware
   (Secure Boot does not check expiry the way TLS does), but do not rely
   on that — rotate before expiry.

### Key custody decision (approved path)

The approved path remains **shim first, Oxidation's own keys later**
(decision at the top of this document), with custody split by phase:

- **Phase 1:** no Oxidation key custody at all. Trust is the upstream
  EL shim/GRUB/kernel chain under stock firmware `db`. Nothing to
  generate, store, or lose — and correspondingly, phase 1 ships no
  Oxidation-signed UKI, kernel, or module; needing one is exactly the
  phase-2 trigger.
- **Phase 2:** the Oxidation UKI key is enrolled per-machine via **MOK**
  (user-visible, revocable with `mokutil --delete`, no firmware-vendor
  involvement). Direct firmware `db` enrollment is only for fleets we
  physically control, where PK/KEK custody is also ours. We do not
  submit our own shim to Microsoft's UEFI signing service in v1.
  Case f of the recorded test below shows why enrollment is not
  optional: with an empty MOK list, shim refused a disposable-signed
  binary (`Verification failed: (0x1A) Security Violation`). It does
  not show the positive case — the same binary booting once its key
  is in MOK — and MOK enrollment itself (QEMU or hardware, including
  the interactive MokManager flow) is still untested.
- **Production key custody** (the step-by-step future procedure is in
  [key-custody-runbook.md](key-custody-runbook.md); it authorizes
  nothing) (before the first real signature, rules 1–6 above): generated offline, RSA-3072, private key only on a
  PKCS#11 hardware token/HSM or encrypted offline media in two physical
  locations, passphrase held separately, fingerprint published in this
  document in the same commit that adds the public cert (repo commits
  are SSH-signed; verify the signature on that commit),
  revocation/rescue path rehearsed, expiry calendared, succession
  documented (single maintainer = bus-factor risk). Until every item
  is in place, there is no production key — test keys are not a
  shortcut around this list.
- **Disposable test keys** are the one exception, under strict rules
  (`scripts/secure-boot-signed-uki-test.sh` enforces them): generated
  fresh per run in a private temp directory outside the repo, CN
  marked `DO NOT TRUST`, enrolled only into a copy of the OVMF VARS
  template (never the template, never real firmware, never a MOK list
  on a real machine), private key deleted on exit (shred, best
  effort — unreliable on CoW/SSD storage, which is why the key must
  only ever be trusted by a throwaway VARS copy) even when artifacts
  are kept, never committed, never reused across runs, and never
  described as an Oxidation key. A disposable cert fingerprint in a
  test log identifies that run only; it must never be enrolled anywhere
  real.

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
distros) and falls back to reporting what is missing. It is dry-run by
default and refuses to sign without explicit flags and existing key
files. Sketch of the real invocation it guards:

```sh
systemd-ukify build \
  --linux=vmlinuz --initrd=initramfs.img \
  --cmdline=@cmdline.txt --os-release=@os-release \
  --stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
  --secureboot-private-key=oxidation-sb.key \
  --secureboot-certificate=oxidation-sb.crt \
  --output=oxidation.efi
# or sign an unsigned UKI afterwards:
sbsign --key oxidation-sb.key --cert oxidation-sb.crt \
  --output oxidation.signed.efi oxidation.efi
```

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
not by itself block boot (that is Secure Boot's job) — it lets secrets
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

For a user installing an Oxidation UKI on their own machine:

1. Download `oxidation-sb.der` and verify its SHA-256 fingerprint against
   the value published in this document / release notes (to be filled in
   when a real key exists — there is none today).
2. Enroll: `sudo mokutil --import oxidation-sb.der` and set a one-time
   enrollment password when prompted. This only *stages* the request.
3. Reboot. shim's MokManager (blue screen) appears: **Enroll MOK →
   Continue → Yes**, enter the one-time password, then **Reboot**.
   If you miss it, the request stays staged; `mokutil --list-new` shows
   it and the next reboot offers MokManager again.
4. Verify after boot: `mokutil --list-enrolled` shows the Oxidation
   cert; `mokutil --sb-state` reports Secure Boot enabled;
   `scripts/verify-secure-boot.sh --strict --cert oxidation-sb.crt <uki>`
   passes (exit 0, `PASS` line from `sbverify`).
5. Removal: `sudo mokutil --delete oxidation-sb.der`, reboot, confirm in
   MokManager. Deleting the MOK makes Oxidation UKIs unbootable on that
   machine — keep an upstream-chain rescue entry first.

Warnings: enrolling a MOK trusts that key for *any* binary it signs,
including kernels with lockdown relaxed. Only enroll keys whose
fingerprint you verified out-of-band. Never enroll a key someone sent
you unsolicited.

## Recovery

- **UKI won't boot / signature rejected:** firmware/shim falls back to
  the next boot entry; keep the phase-1 GRUB entry (upstream chain) as a
  permanent fallback entry in the ESP. From a rescue boot, check
  `mokutil --list-enrolled`, Secure Boot state, and re-verify the UKI
  with `scripts/verify-secure-boot.sh` before re-enrolling anything.
- **Forgot MOK enrollment password:** it is one-time and only gates the
  staged request; cancel with `mokutil --revoke-import` (or
  `--reset` for all staged requests) from a booted system and re-import.
  It is not a firmware password and cannot lock you out by itself.
- **TPM/LUKS won't unlock after update:** use the recovery passphrase,
  then re-enroll the TPM slot against the new PCR values. If no recovery
  passphrase exists, the data is gone by design — which is why the
  passphrase slot is mandatory above.
- **Key compromise:** revoke via MOK deletion / `dbx` update, rotate per
  the key section, and ship a UKI signed by the new key plus a fallback
  upstream-chain entry. Hosts that cannot be reached keep trusting the
  old key until updated; say so plainly in the advisory.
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
the tooling changed). Real signing in CI
is intentionally not wired: it waits on the HSM/PKCS#11 decision above,
and any future signing job must be environment-gated with required
reviewers, never triggered by pull requests or tags alone.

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

- Confirm EL10 package names/availability for `systemd-ukify`,
  `sbsigntools`, `pesign`, `mokutil` inside the bootc image, and whether
  UKI assembly happens in-image, in CI, or in bootc-image-builder.
- Decide bootloader story for UKI (GRUB chainload vs systemd-boot) with
  the installer/bootc entry management, including A/B deployment entries
  pointing at per-deployment UKIs.
- HSM choice and who holds the key (single maintainer today — bus factor
  is a real risk for a db/MOK key; document succession before shipping).
- QEMU/OVMF test with Secure Boot enabled: the disposable-key,
  db-enrolled variant is done (recorded test above, wave 11). Still
  owed: an enrolled-test-MOK variant (positive shim case), the same
  chain with a real Oxidation key via MOK on real hardware, and EL10
  package-name confirmation inside the bootc image (Fedora names are
  verified: `sbsigntools`, `systemd-ukify`, `systemd-boot-unsigned`,
  `python3-virt-firmware` + `virt-sb-certs`, `mokutil`).
