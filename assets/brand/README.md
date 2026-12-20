# Radix brand assets

The Radix mark combines a split-pillar geometric **R** (root of trust and access gate) with a cyan-to-sky diagonal radix branch inside a faceted indigo tile.

## Vector masters (SVG)

| File | Purpose |
| --- | --- |
| `radix-mark.svg` | Primary square app icon and console sidebar mark (`64×64` viewBox) |
| `radix-favicon.svg` | Full-bleed browser tab favicon tuned for crisp `16×16` legibility |
| `radix-icon-maskable.svg` | Full-bleed maskable icon with geometry centered in the 80% safe zone |
| `radix-monochrome.svg` | Single-color `currentColor` mark for print, docs, and pinned tabs |
| `radix-logo-light.svg` | Horizontal lockup (mark + wordmark) for light surfaces |
| `radix-logo-dark.svg` | Horizontal lockup (mark + wordmark) for dark surfaces |

## Raster and platform icons

| File | Format / sizes | Purpose |
| --- | --- | --- |
| `favicon.ico` | Multi-size ICO (`16`, `32`, `48`) | Browser tabs and legacy bookmarks |
| `radix-icon-16.png`, `32.png`, `48.png` | PNG | Browser tab fallbacks and desktop toolbars |
| `radix-icon-64.png`, `128.png`, `256.png` | PNG | Desktop notifications and packaging |
| `radix-icon-180.png` | PNG (`180×180`) | Apple Touch Icon (`apple-touch-icon.png`) |
| `radix-icon-192.png`, `512.png` | PNG (`192×192`, `512×512`) | Web App Manifest / PWA and Android launcher icons |
| `radix-icon-maskable-512.png` | PNG (`512×512`) | Android adaptive / maskable PWA icon |
| `radix-icon-1024.png` | PNG (`1024×1024`) | High-resolution master app icon |
| `radix.icns` | macOS ICNS (`16`–`1024`) | macOS application bundle icon |
| `radix-logo-light.png`, `radix-logo-dark.png` | PNG (`744×256`) | Documentation, presentations, and light/dark headers |
| `site.webmanifest` | Web App Manifest | Standalone browser app metadata and icon declarations |

## Color palette

- Primary tile gradient: `#4E58FF` → `#2E34C8` → `#141856`
- Primary monogram: `#FFFFFF`
- Radix branch accent: `#6AF7E8` → `#38BDF8`
- Console runtime copies live in `crates/radix-server/assets/console/` and are embedded directly in `radix-server`.
