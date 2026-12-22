# Boot splash (Plymouth) and SELinux policy wiring

Status: wired into the Containerfile, compile/install/dracut verified
against the AlmaLinux 10 bootc base image. **Not yet QEMU boot-tested**,
so do not claim a branded boot until the checklist below passes.

## Plymouth theme `oxidation`

- Theme files ship in the image via the rootfs overlay:
  `rootfs/usr/share/plymouth/themes/oxidation/` (descriptor, script
  plugin theme, hexagon-ring logo PNGs, progress bar PNGs). Artwork
  source of truth is `brand/plymouth/oxidation/`; keep the copies in
  sync (`python3 brand/generate-exports.py` regenerates the PNGs).
- Design per `brand/BRAND.md`: flat Charcoal `#0E1514`, centred
  two-tone hexagon ring (Rust `#C75124`, one Verdigris `#2E8B7A`
  segment), "Oxidation OS" wordmark in Bone, thin flat Verdigris
  progress bar, no spinner, no gradients. Boot messages bottom-left,
  password prompt as asterisks.
- `rootfs/etc/plymouth/plymouthd.conf` sets `Theme=oxidation`.
- Containerfile installs `plymouth` + `plymouth-plugin-script`, runs
  `plymouth-set-default-theme oxidation` (fails the build if the theme
  is missing/misnamed), writes bootc kargs `rhgb quiet`
  (`/usr/lib/bootc/kargs.d/10-oxidation-plymouth.toml`), and rebuilds
  the initramfs with `dracut --no-hostonly` so the theme is embedded.
  Verified: `lsinitrd` on a test rebuild lists the oxidation theme.
- Fonts: Space Grotesk / JetBrains Mono are not in the Alma base repos,
  so the script's font names fall back to Plymouth's default face in
  the initramfs. Packaging the brand fonts (EPEL or vendored) is a
  follow-up; layout does not depend on them.

## SELinux module `oxidation`

- `selinux/oxidation.{te,fc,if}`: confined `oxidation_agent_t` domain
  (state/log/config, TCP 9109 bind via `oxidation_agent_port_t`,
  read-only `systemctl`/`bootc` probes) and `oxctl_exec_t` for the
  operator CLI (no domain, no transition, no extra privilege).
  Detail and rules: `selinux/README.md`.
- Containerfile compiles it with `selinux-policy-devel` (removed again
  in the same layer) and installs it with `semodule -i` plus `semanage port -a -t
  oxidation_agent_port_t -p tcp 9109` (portcon is not allowed in a
  loadable module), so it lands
  in the shipped policy store. Verified against the base image:
  module compiles, `semodule -l` lists `oxidation`, and
  `matchpathcon` labels `/usr/libexec/oxidation-agent` as
  `oxidation_agent_exec_t`.

## Test checklist (not yet run)

- [ ] QEMU boot of the built image at 800x600, 1024x768, 1920x1080:
      mark centred, bar advances, no gradient/banding
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt (if encrypted install): bullets only, re-prompt works
- [ ] `getenforce` = Enforcing; `ps -eZ` shows agent in
      `oxidation_agent_t`; `curl 127.0.0.1:9109/healthz` answers
- [ ] No AVC denials for the agent: `ausearch -m avc -ts recent`
- [ ] `oxctl status` runs as admin and as a confined user
