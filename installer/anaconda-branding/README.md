# Anaconda installer branding (product.img)

This tree is packed by `scripts/build-anaconda-product-img.sh` into
`/images/product.img` on the installer ISO by
`scripts/rebrand-iso.sh`. Anaconda's dracut code fetches
`images/product.img` from the install media, unpacks it to
`/updates`, and copies it over the installer root filesystem before
Anaconda starts. That is the supported branding overlay: it replaces
files in the installer environment without rebuilding or transcoding
the base `install.img`.

What it rebrands, and why each file exists:

- `.buildstamp` — Anaconda product name/version. Drives the hub
  header ("OXIDATION 1.0 INSTALLATION"). `Product=Oxidation` is one
  word on purpose: Anaconda shortens multi-word product names to
  initials for device names, so "Oxidation OS" would name the default
  volume group `oo`.
- `usr/lib/os-release`, `etc/issue`, `etc/issue.net`, `etc/motd`,
  `etc/almalinux-release`, `etc/system-release-cpe` — installer
  environment identity. The release-file name stays (the
  `redhat-release`/`system-release` symlinks point at it); only its
  contents change. `ID_LIKE` and `PLATFORM_ID=platform:el10` stay for
  EL10 compatibility detection.
- `etc/anaconda/profile.d/oxidation.conf` — Anaconda profile matched
  by `os_id=oxidation`. Mirrors the base EL10 profile's payload and
  storage behaviour, with `efi_dir=oxidation` (the installed EFI
  vendor directory), the Oxidation stylesheet and EULA.
- `usr/share/anaconda/pixmaps/sidebar-logo.png` (hexagon mark, no
  substitute-font wordmark), `sidebar-bg.png` and `topbar-bg.png`
  (flat Charcoal, no gradients), `oxidation.css` and `redhat.css`
  (same content; the second replaces the base profile stylesheet).
- `etc/anaconda.repos.d/almalinux-*.repo` — same filenames and repo
  ids as the base installer so they replace rather than duplicate.
  Visible `name=` fields are Oxidation; mirror URLs and the GPG key
  path are the upstream EL10 mirrors, unchanged. `$releasever` is
  pinned to `10` because the installer `VERSION_ID` is now the
  Oxidation version.
- `usr/share/oxidation/EULA` — license text for the profile.

Not hidden, by design: upstream mirror URLs and signing-key paths in
the repo files, package vendor metadata in the payload, and the
honest base attribution in the project docs. Visible installer
surfaces (GRUB menu, ISO volume label, Anaconda hub/sidebar/header,
EFI directory) carry Oxidation branding only; `scripts/rebrand-iso.sh`
handles the GRUB menu and volume label and verifies the result.
