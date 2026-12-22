# Plymouth splash: Oxidation theme

Spec and theme files for the boot splash described in `../BRAND.md`.
**Status: installed in the image, partly seen in QEMU.** The bootc image
ships this theme as its Plymouth default and embeds it in the initramfs. One
QEMU capture at 1024x768 on 2026-12-22 shows the mark and progress bar, but
the wordmark did not render, and the capture needed an extra kernel argument.
Details and the known defect are in
[`docs/boot-splash.md`](../../docs/boot-splash.md). Do not claim a branded
boot until the checklist below passes.

## Design

- Flat Charcoal `#0E1514` background, top and bottom identical. No gradient.
- Centred hexagon-ring mark (`oxidation/logo-256.png`, or `logo-512.png` on
  framebuffers 1920px and wider), transparent PNG over the charcoal field.
- "Oxidation OS" wordmark below the mark in Bone `#F4E9DC`. The script asks
  for Space Grotesk, which is not packaged in the image. **Not rendering
  today:** the image also lacks Plymouth's label plugin, which draws text, so
  there is no wordmark in any face.
- Progress: thin flat Turquoise `#2E8B7A` bar (480x4) on a Bone-at-25%-alpha
  track. No spinner.
- Boot messages bottom-left, Bone at reduced opacity, JetBrains Mono 13.
- Password (LUKS) prompt in Bone with asterisk bullets. Rust `#C75124` is
  reserved for a failed attempt; the current script does not yet colour the
  re-prompt, that is a TODO for the QEMU test pass.
- Fallback if Plymouth fails: plain charcoal with Bone mono text, never a
  vendor logo. That fallback is a kernel/initramfs configuration matter, not
  something this theme can guarantee by itself.

## Files

| File | Purpose |
|---|---|
| `oxidation/oxidation.plymouth` | Theme descriptor (script plugin) |
| `oxidation/oxidation.script` | Splash logic: mark, wordmark, bar, prompt |
| `oxidation/logo-256.png` / `logo-512.png` | Mark renders, generated |
| `oxidation/progress-fill.png` / `progress-track.png` | Flat bar, generated |

Regenerate the PNGs with `python3 brand/generate-exports.py`.

## How it is installed

The image build does all of this; there is nothing to install by hand on a
running system.

- `rootfs/usr/share/plymouth/themes/oxidation/` is the copy that ships. This
  directory is the source of truth, so keep the two identical.
- `rootfs/etc/plymouth/plymouthd.conf` sets `Theme=oxidation`.
- The `Containerfile` installs `plymouth` and `plymouth-plugin-script`, runs
  `plymouth-set-default-theme oxidation`, sets the `rhgb quiet` kernel
  arguments, and rebuilds the initramfs with `dracut --no-hostonly`.
  `lsinitrd` on a test rebuild listed the theme.
- Not installed: the label plugin and the Space Grotesk / JetBrains Mono
  fonts.

## Test checklist

Only the first box is backed by evidence, and only at that resolution.

- [x] 1024x768 in QEMU, with `plymouth.ignore-serial-consoles` added: mark
      centred, bar advances, no gradient or banding
- [ ] Wordmark renders (**failed** 2026-12-22, no label plugin)
- [ ] QEMU at 800x600, 1024x768, 1920x1080, and HiDPI scale 2, with the
      image's own kernel arguments
- [ ] Mark centred, bar advances, no gradient or banding on the charcoal
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt: bullets only, wrong password re-prompts
- [ ] Plymouth disabled/failing: plain charcoal fallback, no vendor logo
