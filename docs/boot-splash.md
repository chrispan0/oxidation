# Boot splash (Plymouth) and SELinux policy wiring

Status: wired into the Containerfile, compile/install/dracut verified
against the AlmaLinux 10 bootc base image. One
[QEMU capture](#qemu-capture-2026-12-22) at 1024x768 shows the mark and
progress bar, but **no text renders**, and it needed an extra kernel
argument. Do not claim a branded boot until the checklist below passes.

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
- **Known defect, no text:** the image has no Plymouth label plugin (no
  `label*.so` in `/usr/lib64/plymouth` or the initramfs), which Plymouth
  needs to draw text. That is the likely reason the wordmark is missing
  from the capture below. Boot messages and the LUKS prompt use the same
  `Image.Text` call, so expect them to be invisible too (not tested).
  The fix belongs in the Containerfile: install the label plugin, rebuild
  the initramfs, and capture again.
- Fonts: Space Grotesk / JetBrains Mono are not in the Alma base repos
  and are not packaged. Once the label plugin is present, the script's
  font names should fall back to a default face. Packaging the brand
  fonts (EPEL or vendored) is a follow-up.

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

## QEMU capture (2026-12-22)

Artifact: `output/qcow2-rootless/disk.qcow2`, built 2026-12-22T18:38:04Z
from commit `c2f7209` (sha256 `394e20b0...6437`, throwaway SSH key, not
BIB). It predates the current `main`. Headless QEMU with KVM, OVMF, a
1024x768 VGA device, and `snapshot=on`; frames came from the monitor's
`screendump`. The disk hash was the same before and after. The frames
were not archived.

1. **Artifact as built: no graphical splash.** The screen showed
   Plymouth's text view of systemd messages, then the login prompt. The
   proof Kickstart boots with `console=tty0 console=ttyS0,115200`, and
   Plymouth drops to text when a serial console is configured.
2. **With `plymouth.ignore-serial-consoles` added in the GRUB editor for
   that boot only: the theme rendered.**
   - Background is one flat colour, `#0E1413` (`#0E1514` after the
     script's rounded floats), with no gradient or banding.
   - The two-tone hexagon ring is centred horizontally (x 407 to 616) and
     sits above the middle, as the script intends. The 480x4 bar is
     centred at x 272 to 751.
   - The bar advanced steadily from 14 to 136 of 480 pixels over 24
     seconds. The capture ended before the boot finished, so the end of
     the splash was not seen.
   - The "Oxidation OS" wordmark is **missing**. See the known defect
     above.

Not covered: any other resolution, a boot without the extra argument on a
system with no serial console, a boot without `quiet`, LUKS, and the
fallback when Plymouth fails.

## Test checklist

Only the first box is backed by evidence, and only at that resolution.

- [x] 1024x768 in QEMU, with `plymouth.ignore-serial-consoles`: mark
      centred, bar advances, no gradient/banding
- [ ] Wordmark renders (**failed** 2026-12-22, no label plugin)

- [ ] QEMU boot of the built image, unmodified kernel arguments, at
      800x600, 1024x768, 1920x1080:
      mark centred, bar advances, no gradient/banding
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt (if encrypted install): bullets only, re-prompt works
- [ ] `getenforce` = Enforcing; `ps -eZ` shows agent in
      `oxidation_agent_t`; `curl 127.0.0.1:9109/healthz` answers
- [ ] No AVC denials for the agent: `ausearch -m avc -ts recent`
- [ ] `oxctl status` runs as admin and as a confined user
