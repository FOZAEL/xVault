# xVault — Chrome Web Store Assets

All Chrome Web Store deliverables are pre-rendered at exact store specifications (24-bit RGB without alpha for screenshots and promo tiles; 32-bit RGBA with transparent background for app icons).

## Inventory

### App Icon
| File | Dimensions | Format | Notes |
|---|---|---|---|
| `icon.svg` | `128×128` vector | SVG | Source artwork (`96×96` centered mark, `16px` transparent safe margin) |
| `icon-128.png` | `128×128` | PNG (RGBA, transparent) | Chrome Web Store icon |
| `icon-48.png` | `48×48` | PNG (RGBA, transparent) | Extension manifest / Chrome UI |
| `icon-32.png` | `32×32` | PNG (RGBA, transparent) | Extension toolbar (HiDPI) |
| `icon-16.png` | `16×16` | PNG (RGBA, transparent) | Extension toolbar (1×) |

### Wordmarks (SVG)
- `wordmark-horizontal-light.svg` — Horizontal lockup for light backgrounds
- `wordmark-horizontal-dark.svg` — Horizontal lockup for dark backgrounds
- `wordmark-stacked-light.svg` — Stacked lockup for light backgrounds
- `wordmark-stacked-dark.svg` — Stacked lockup for dark backgrounds

### Promotional Tiles
| File | Dimensions | Format | Notes |
|---|---|---|---|
| `promo-small-440x280.png` | `440×280` | PNG (24-bit RGB, no alpha) | Small promo tile with logo and tagline |
| `promo-marquee-1400x560.png` | `1400×560` | PNG (24-bit RGB, no alpha) | Featured marquee banner |

### Store Screenshots (`1280×800`, 24-bit RGB, no alpha)
1. `screenshot-01-vault.png` — **"Your vault, your server"** (Web vault, light mode)
2. `screenshot-02-autofill.png` — **"One-click autofill"** (In-page autofill panel on a login page, dark mode)
3. `screenshot-03-popup.png` — **"Post-quantum encryption"** (Extension popup + cryptographic architecture)
4. `screenshot-04-health.png` — **"Workspaces for every secret type"** (Vault health + secret types + tags)
5. `screenshot-05-passkeys.png` — **"Passkey and YubiKey unlock"** (Passkeys & YubiKey management + extension unlock, dark mode)

### Brand Preview Sheet
- `brand-sheet.png` — Visual scale test (`128px`, `48px`, `32px`, `16px`), simulated light/dark Chrome toolbars, and all four SVG wordmarks.

## Brand Palette
- **Obsidian / Graphite**: `#09090b`, `#111115`, `#18181b`
- **Paper / Light Surface**: `#ffffff`, `#fafafa`, `#f4f4f5`
- **Accent (Emerald)**: `#10b981` (mid), `#34d399` (dark-mode highlight), `#059669` (light-mode text/accent)

## Framing Raw Captures from a Live Build
The generator (`generate.mjs`) supports framing your own raw build screenshots automatically:

1. Create `assets/chrome-web-store/raw/` and drop any of:
   - `01-vault.png`
   - `02-autofill.png`
   - `03-popup.png`
   - `04-health.png`
   - `05-passkeys.png`
2. Re-run:
   ```sh
   node assets/chrome-web-store/generate.mjs
   ```
Any file present in `raw/` replaces the corresponding UI inside the framed `1280×800` template.
