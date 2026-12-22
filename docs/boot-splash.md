# Boot splash (Plymouth) and SELinux policy wiring

The wordmark **renders** in a QEMU capture of a rebuilt image at
1024x768 (see [capture 2](#qemu-capture-2-2026-12-22-label-plugin--fc-match-shim)).
It took two fixes: `plymouth-plugin-label` in the Containerfile
(`6200383`), which alone was not enough, and an initramfs-only
`fc-match` shim, without which Plymouth's label-freetype plugin cannot
load any font in the initramfs. An earlier
[QEMU capture](#qemu-capture-2026-12-22) showed the mark and progress
bar with an extra kernel argument and no wordmark.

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
- Containerfile installs `plymouth`, `plymouth-plugin-script`, and
  `plymouth-plugin-label`. The build fails if `/usr/lib64/plymouth`
  contains no `label*.so` after installation. It then runs
  `plymouth-set-default-theme oxidation` (fails the build if the theme
  is missing/misnamed), writes bootc kargs `rhgb quiet`
  (`/usr/lib/bootc/kargs.d/10-oxidation-plymouth.toml`), and rebuilds
  the initramfs with `dracut --no-hostonly` so the theme is embedded.
  The build then fails unless `lsinitrd` shows `label-freetype.so`,
  `/usr/share/fonts/Plymouth.ttf`, and `/usr/bin/fc-match` in the
  initramfs.
- The label plugin alone does not render text in the initramfs.
  Plymouth tries `label-pango.so` first (not embedded by dracut), then
  falls back to `label-freetype.so`, which `popen()`s
  `/usr/bin/fc-match -f %{file}` (or `... monospace` for Mono font
  names) and `FT_New_Face()`s the printed path. It only falls back to
  `/usr/share/fonts/Plymouth.ttf` when `popen` itself fails, which
  never happens while `/bin/sh` is in the initramfs, so with no
  `fc-match` binary the path is empty and every `Image.Text` call
  (wordmark, boot messages, LUKS prompt) draws nothing. The
  `49oxidation-plymouth` dracut module therefore installs
  `rootfs/usr/libexec/oxidation-fc-match` as `/usr/bin/fc-match` in
  the initramfs only; it prints the `Plymouth.ttf` /
  `Plymouth-monospace.ttf` path with no trailing newline (the plugin
  passes the `fgets` buffer to `FT_New_Face` verbatim). The real
  `fc-match` in the root filesystem is untouched. Upstream fix would
  be label-freetype falling back when `fc-match` prints nothing.
- Fonts: Space Grotesk / JetBrains Mono are not in the Alma base repos
  and are not packaged. `plymouth-plugin-label` pulls in Noto Sans and
  Red Hat Text variable fonts; dracut's populate script links
  `Plymouth.ttf` and `Plymouth-monospace.ttf` to Noto Sans, so all
  splash text currently renders in Noto Sans. Packaging the brand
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
   - The "Oxidation OS" wordmark was **missing** in this capture, which
     predates the label plugin fix.

Not covered: any other resolution, a boot without the extra argument on a
system with no serial console, a boot without `quiet`, LUKS, and the
fallback when Plymouth fails.

## QEMU capture 2 (2026-12-22, label plugin + fc-match shim)

Direct kernel+initramfs boot of the image's own
`vmlinuz`/`initramfs.img` in headless QEMU (KVM, 1024x768 VGA,
`rhgb quiet plymouth.ignore-serial-consoles`, serial console for the
Plymouth debug log), frames from the monitor's `screendump`. This
proves the initramfs splash; it is not an installed-disk boot with
unmodified kernel arguments.

1. **Image built at `6200383`** (label plugin, no shim;
   `localhost/oxidation:plymouth-6200383`, image
   `5c8aaa63d3d4`, initramfs sha256 `debfa209...cc65`): mark and bar
   render, wordmark still **missing**, bar at y 520-523 (text height
   0), zero Bone pixels in the y 480-620 band. Serial debug:
   `Could not load module "/usr/lib64/plymouth/label-pango.so"`, then
   `label-freetype ... set_font_f: Could not load font, error 1`.
   The initramfs did contain `label-freetype.so` and
   `Plymouth.ttf -> NotoSans[wght].ttf`; the missing piece was
   `fc-match`, per the mechanism above.
2. **Same image plus the fc-match shim** (rebuilt image
   `eda85c8910e9`, initramfs sha256 `ee4b48f2...d5aa`, unmodified
   theme script): "Oxidation OS" renders centred in Bone, 1485 Bone
   pixels in the band, bounding box x 399-624, y 507-535, bar moved
   down to y 571-574 and advancing, background flat `#0E1413`.
   Serial debug: `Text 'Oxidation OS' has dimensions 232x51`, no
   `Could not load font`. Frame `frame-021.png` sha256
   `abfe803d...623e` (capture kept under
   `output/plymouth-capture/direct-rebuilt-fix/` on the build host,
   not in git).

## Test checklist

Only the first two boxes are backed by evidence, and only at that
resolution, with the extra kernel argument.

- [x] 1024x768 in QEMU, with `plymouth.ignore-serial-consoles`: mark
      centred, bar advances, no gradient/banding
- [x] Wordmark renders (capture 2, direct initramfs boot, Noto Sans
      fallback face)

- [ ] QEMU boot of the built image, unmodified kernel arguments, at
      800x600, 1024x768, 1920x1080:
      mark centred, bar advances, no gradient/banding
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt (if encrypted install): bullets only, re-prompt works
- [ ] `getenforce` = Enforcing; `ps -eZ` shows agent in
      `oxidation_agent_t`; `curl 127.0.0.1:9109/healthz` answers
- [ ] No AVC denials for the agent: `ausearch -m avc -ts recent`
- [ ] `oxctl status` runs as admin and as a confined user
