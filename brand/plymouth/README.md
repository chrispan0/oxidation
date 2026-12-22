# Plymouth splash: Oxidation theme

Spec and theme files for the boot splash described in `../BRAND.md`.
**Status: installed in the image, seen in QEMU.** The bootc image
ships this theme as its Plymouth default and embeds it in the initramfs.
QEMU captures at 1024x768 on 2026-12-22 show the mark, wordmark and
progress bar, with an extra kernel argument for the serial console.
Details are in [`docs/boot-splash.md`](../../docs/boot-splash.md). Do
not claim a branded boot until the checklist below passes.

## Design

- Flat Charcoal `#0E1514` background, top and bottom identical. No gradient.
- Centred hexagon-ring mark (`oxidation/logo-256.png`, or `logo-512.png` on
  framebuffers 1920px and wider), transparent PNG over the charcoal field.
- "Oxidation OS" wordmark below the mark in Bone `#F4E9DC`. The script asks
  for Space Grotesk, which is not packaged in the image, so it renders in
  the Noto Sans fallback face via Plymouth's label-freetype plugin.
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
- The `Containerfile` installs `plymouth`, `plymouth-plugin-script` and
  `plymouth-plugin-label`, runs `plymouth-set-default-theme oxidation`,
  sets the `rhgb quiet` kernel arguments, and rebuilds the initramfs
  with `dracut --no-hostonly`. A dracut module installs an
  initramfs-only `fc-match` shim, without which the label-freetype
  plugin loads no font and all splash text is blank; the build fails
  unless `lsinitrd` shows the plugin, font and shim.
- Not installed: the Space Grotesk / JetBrains Mono fonts.

## Test checklist

Only the first box is backed by evidence, and only at that resolution.

- [x] 1024x768 in QEMU, with `plymouth.ignore-serial-consoles` added: mark
      centred, bar advances, no gradient or banding
- [x] Wordmark renders (2026-12-22, direct initramfs boot, Noto Sans)
- [ ] QEMU at 800x600, 1024x768, 1920x1080, and HiDPI scale 2, with the
      image's own kernel arguments
- [ ] Mark centred, bar advances, no gradient or banding on the charcoal
- [ ] Boot without `quiet`: messages bottom-left, legible
- [ ] LUKS prompt: bullets only, wrong password re-prompts
- [ ] Plymouth disabled/failing: plain charcoal fallback, no vendor logo
