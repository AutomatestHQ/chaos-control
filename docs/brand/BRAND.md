# ChaosControl Identity — Caliber Design System v2.0

**ChaosControl** (*by [Automatest](https://www.automatest.org/)*) uses the **Caliber Design System v2.0** (`data-geometry="caliber-v1"`) synchronized with [`AutomatestHQ/chaos-engine#1270`](https://github.com/AutomatestHQ/chaos-engine/issues/1270).

The pure-symbol **ChaosControl Mark** pairs an **Anodized Titanium (`#526378`)** upper workstation clasp and a **Deep Navy (`#00335C`)** lower mobile clasp interlocking around a **Cyber Garnet (`#C4162A`)** central `45°` diamond lock on a universal **Calm Canvas (`#FFFFFF`)** tile (`0%` Sapphire `#005596`, `0` embedded micro-text).

## Color-Partition Law (Binding)

| Token | Hex | Contrast on `#FFFFFF` | Binding Scope |
| --- | --- | --- | --- |
| Calm Canvas | `#FFFFFF` | — | Universal opaque icon tile & `108x108dp` Android adaptive background |
| Tile Keyline | `#CBD5E1` | — | Light-surface tile border and `favicon.svg` keyline stroke |
| Deep Navy | `#00335C` | `12.90:1` AAA | Shared structural steel (lower mobile clasp) |
| Cyber Garnet | `#C4162A` | `6.01:1` AA | AI Signature — central `45°` diamond lock (`Chaos*` + `Automatest` only) |
| Anodized Titanium | `#526378` | `5.98:1` AA | Chaos secondary machined metal (upper workstation clasp) |
| Stealth Obsidian | `#0F172A` | `17.85:1` AAA | Dark canvas background for dark lockups and architecture diagrams |

- **Forbidden in `ChaosControl`:** `#005596` Krypton Sapphire (`SHAFT` / `Automatest` exclusive) and legacy Quantum Mandate hexes (`#06080D`, `#10141C`, `#FF3B4D`).
- **WCAG 2.2 SC 1.4.11 Contrast Governance (Cyber Garnet `#C4162A`):** Locked `#C4162A` retains `6.01:1` AA on `#FFFFFF` and with `#FFFFFF` label text, but standalone `#C4162A` strokes on Stealth Obsidian `#0F172A` (`2.97:1`) and elevated `#162033` (`2.71:1`) sit marginally below the `3.0:1` non-text UI boundary threshold. Do **not** mutate the locked brand token; pair critical interactive boundaries on dark surfaces with neutral `#64748B` (`3.75:1` on `#0F172A`, `3.42:1` on `#162033`) or `#FFFFFF` (`17.85:1` on `#0F172A`) framing. Audited Garnet surfaces: `docs/brand/bridge-architecture.svg` (`.card-core` / `.bus-garnet`, static non-interactive diagram), `ChaosGuideOverlayManager.java` target-highlight outline (transient), the persistent **Stop Guide** pill stroke (dark standalone `#C4162A` on translucent `0xEE0F172A`, worst-case `#1F2638` over `#FFFFFF` = `2.51:1`; now framed in dark mode with `ThemePalette.hudLabelStroke` `#64748B` = `3.17:1`, matching canvas annotation label pills), and `#C4162A` primary buttons (dark standalone on `bgCard` `#162033` = `2.71:1`; `MainActivity.stylePrimaryButton` now frames dark mode with `ThemePalette.border` `#64748B` = `3.42:1` on `#162033`, `3.75:1` on `#0F172A`).

## Asset Map

| Asset | Use |
| --- | --- |
| [`symbol-primary.svg`](symbol-primary.svg) | Canonical `caliber-v1` ChaosControl symbol (`1024x1024` on `#FFFFFF` tile; byte-identical to `chaos-engine/docs/brand/chaoscontrol/symbol-primary.svg`) |
| [`lockup-light.svg`](lockup-light.svg) | Horizontal lockup on Calm Canvas (`#FFFFFF`) |
| [`lockup-dark.svg`](lockup-dark.svg) | Horizontal lockup on Stealth Obsidian (`#0F172A`) with `#FFFFFF`-plated tile |
| [`favicon.svg`](favicon.svg) | Light browser tab icon (`#FFFFFF` + `#CBD5E1` keyline) |
| [`play-store-512.png`](play-store-512.png) | Full-bleed `512x512` opaque `#FFFFFF` RGB Play Store icon (`0` pre-baked rounded corners/shadows) |
| [`bridge-architecture.svg`](bridge-architecture.svg) | Animated E2EE Relay & Drive Queue Bus bridge diagram (`@media (prefers-reduced-motion: no-preference)`) |
| [`brand-manifest.json`](brand-manifest.json) | Machine-readable SHA-256 registry for `docs/brand/` and Android vector icons |

## Android Adaptive, Monochrome & Status Icons

- `android-app/src/main/res/drawable/ic_launcher_background.xml`: Solid `#FFFFFF` `108dp x 108dp` vector.
- `android-app/src/main/res/drawable/ic_launcher_foreground.xml`: Binary-exact `0.0703125` (`72/1024`) group scale at `(18, 18)` keeping the entire emblem inside Android's `66dp` safe zone (`r_max < 33dp`).
- `android-app/src/main/res/drawable/ic_launcher_monochrome.xml`: Pure `#000000` single-color silhouette for Android 13–16+ Material You themed icons.
- `android-app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml` & `ic_launcher_round.xml`: Wire background, foreground, and `<monochrome>` with zero raster PNG overrides.
- `android-app/src/main/res/drawable/ic_stat_chaoscontrol.xml`: Transparent `24dp x 24dp` single-color `#FFFFFF` notification & Quick Settings glyph.

## Construction & Verification

- Every first-party SVG uses `data-geometry="caliber-v1"`, `data-product="chaos-control"`, and pure `M/L/H/V/Z` polygonal paths for the symbol geometry.
- Keep clear space equal to `0.25w` around square marks and `0.5h` around horizontal lockups.
- Validate icon safe-zone geometry, Color-Partition Law, and SHA-256 parity with `python3 -m unittest tests/test_launcher_icon_subbadge.py -v`.
