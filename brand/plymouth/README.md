# Plymouth splash: Oxidation theme

Spec and theme files for the boot splash described in `../BRAND.md`.
**Status: assets only.** This theme is not yet installed in the bootc image,
not in any initramfs, and not tested in QEMU. Do not claim a branded boot
until the test below passes.

## Design

- Flat Charcoal `#0E1514` background, top and bottom identical. No gradient.
- Centred hexagon-ring mark (`oxidation/logo-256.png`, or `logo-512.png` on
  framebuffers 1920px and wider), transparent PNG over the charcoal field.
- "Oxidation OS" wordmark below the mark in Bone `#F4E9DC`. The script asks
  for Space Grotesk; if the font is not packaged into the initramfs Plymouth
  falls back to a default face, so packaging the font is part of wiring this
  into the image.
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

## Install (once image wiring is in scope)

Copy `oxidation/` to `/usr/share/plymouth/themes/oxidation/` in the image,
install `plymouth` and the Space Grotesk / JetBrains Mono fonts, set the
default theme (`plymouth-set-default-theme oxidation`), and rebuild the
initramfs in the image build. On an image-mode system this all belongs in
the Containerfile/rootfs, not in a running system.

## Test checklist (not yet run)

- [ ] QEMU at 800x600, 1024x768, 1920x1080, and HiDPI scale 2
- [ ] Mark centred, bar advances, no gradient or banding on the charcoal
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt: bullets only, wrong password re-prompts
- [ ] Plymouth disabled/failing: plain charcoal fallback, no vendor logo
