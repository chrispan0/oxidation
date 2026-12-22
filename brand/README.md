# Brand exports

Generated assets for the kit in [BRAND.md](BRAND.md). Flat two-tone only,
no gradients: Rust `#C75124` hexagon ring, one Turquoise `#2E8B7A` segment,
Charcoal `#0E1514`, Bone `#F4E9DC`.

Regenerate everything below (except the hand-written Plymouth script and
descriptor) from `logo.svg`:

```sh
python3 brand/generate-exports.py   # Pillow only, no rsvg/inkscape needed
```

The generator parses the eight hexagon polygons out of `logo.svg`, draws
them supersampled, and downscales, so exports cannot drift from the source
mark. Re-run it after any `logo.svg` change and commit the results.

## Icons and favicons

| File | Size | Use |
|---|---|---|
| `favicon.svg` | vector | Modern browsers (copy of `logo.svg`) |
| `favicon-16.png` / `favicon-32.png` / `favicon-48.png` | 16 / 32 / 48 | Browser tab, shortcuts |
| `favicon.ico` | 16+32+48 | Legacy bundle |
| `apple-touch-icon.png` | 180 | iOS home screen, charcoal, extra padding |
| `icon-192.png` / `icon-512.png` | 192 / 512 | PWA, Cockpit plugin |
| `icon-1024.png` | 1024 | Press kit, social avatar master |
| `logo-mono-bone.svg` | vector | All-Bone on Charcoal, one-colour use |
| `logo-mono-charcoal.svg` | vector | All-Charcoal on Bone, one-colour use |

## Wallpaper

`wallpaper/wallpaper.svg` is the 5120x2880 master source: flat charcoal
field, mark lower-right at 18% of width, 4% safe zone, no text, no texture,
no gradient. Committed PNG exports: `wallpaper-3840x2160.png` and
`wallpaper-1920x1080.png`. The other sizes in BRAND.md (2560x1440,
3440x1440, 2732x2048, phone) are not exported yet; add them to the
generator when a package actually ships them. No wallpaper package exists
in the image yet.

## Plymouth boot splash

Theme files and spec in [plymouth/README.md](plymouth/README.md). Assets
only: not wired into the image, not QEMU-tested yet.

## Still open (from BRAND.md checklist)

- Wordmark lockups (horizontal, stacked) as SVG: needs Space Grotesk
  outlined or packaged; not faked with a substitute font.
- Wallpaper package and remaining export sizes.
- Plymouth theme package and QEMU test.
- Press kit zip.
