# Pulse by Halonyx brand kit, v2

## Identity
- **Product name:** Pulse
- **Lockup:** Pulse by Halonyx
- **Parent platform:** Halonyx
- **Tagline (unchanged from v1, under review):** Communication without boundaries.
- **Context:** a native, cross-platform desktop client for Linux, macOS and Windows, built with Rust.

Write **Pulse by Halonyx** on first mention, then **Pulse**. Use lowercase `pulse` only in the visual wordmark. Suggested repository and crate name: `halonyx-pulse`.

## The mark
One continuous waveform. It exists in two sanctioned stroke weights. Do not draw any other weight.

| Weight | Stroke (mark units) | Stroke as share of mark width | Use |
|---|---|---|---|
| Standard | 18 | 9% | Logos, app icons at 48 px and above, covers, documents |
| Bold | 32 | 15% | App icons at 32 px and below, favicon, tray and menu bar glyphs |

Clear space around any logo equals the stroke thickness of the mark in use. The SVG files already include it.
Minimum sizes: full lockup 96 px wide, standalone mark 12 px wide (Bold weight), app icon 16 px.

## Colour tokens
| Token | Hex | Role |
|---|---|---|
| Signal Ink | `#080B0C` | Primary dark background, text on light and on lime |
| Ink Raised | `#182124` | Dividers, cards, inputs and decorative rings on Signal Ink |
| Paper | `#F7F8F8` | Primary light background |
| White | `#FFFFFF` | Text and reversed logo on dark, cards on Paper |
| Signal Lime | `#D8FF4F` | Accent: mark on dark, active state, primary button fill |
| Soft Signal | `#A7B0B2` | Secondary text on dark |
| Mist | `#D4DADB` | Body and tertiary text on dark |
| Soft Ink | `#657073` | Secondary text on light |

v1 used `#657073`, `#D4DADB` and `#182124` in its files without listing them. They are tokens now.

### Contrast (WCAG 2.x, computed from the hex values)
| Foreground | Background | Ratio | Verdict |
|---|---|---|---|
| Signal Lime | Signal Ink | 17.24:1 | Pass, all text sizes |
| White | Signal Ink | 19.75:1 | Pass |
| Mist | Signal Ink | 13.96:1 | Pass |
| Soft Signal | Signal Ink | 8.93:1 | Pass |
| Signal Ink | Paper | 18.56:1 | Pass |
| Signal Ink | Signal Lime | 17.24:1 | Pass (use for text on lime buttons) |
| Soft Ink | Paper | 4.79:1 | Pass for body text |
| Soft Ink | White | 5.10:1 | Pass for body text |
| Soft Signal | Paper | 2.08:1 | Fail, do not use |
| Signal Lime | Paper | 1.08:1 | Fail, do not use |
| Ink Raised | Signal Ink | 1.21:1 | Decorative only, never carries information |

### Rules for light surfaces
- The mark and text are Signal Ink. Secondary text is Soft Ink.
- Signal Lime is never text or a thin line on Paper or White. On light surfaces it appears only as a filled shape (button, badge, selection) with Signal Ink text on it.
- Use the light wordmark on light backgrounds and the dark or accent wordmark on dark ones.

## Typography
Inter, preferred. Fallback: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif. Inter is licensed under the SIL Open Font License, so it can be bundled in the app. Bundle it rather than relying on the system.
Wordmark: lowercase `pulse`, Inter Bold, tight tracking. Label: uppercase `BY HALONYX`, Inter SemiBold, wide tracking. All logo and cover text in this kit is converted to outlines, so the files do not depend on the font being installed.

## Do not
Stretch, rotate, add shadows or gradients to the mark, place it on busy backgrounds, or recreate the waveform at a different stroke weight. Do not use Signal Lime on a light surface except as a fill.

## Asset inventory
| Folder | Contents |
|---|---|
| `logos/` | Transparent SVG marks and wordmarks for dark, light and accent use. `png/` has raster exports. `mono/` has pure black and white versions. |
| `icons/` | App icon SVGs (standard and bold), favicon, PNG set 16 to 1024, `windows/pulse.ico`, `macos/pulse.icns`, `macos/pulse-macos-1024.png`, `linux/hicolor/` tree including a symbolic icon |
| `tray/` | macOS template images, Windows tray `.ico`, Linux symbolic SVG and white/black PNGs |
| `social/` | Cover (SVG and PNG), brand preview sheet |
| `rust/` | `pulse_theme.rs`, egui theme built from the tokens |

## Platform notes
- **Windows:** `pulse.ico` holds 16, 24, 32, 48, 64, 128 and 256 px frames, drawn separately (Bold weight at 32 and below). Use `pulse-tray.ico` for the notification area. It keeps the dark tile, so it stays visible on light and dark taskbars.
- **macOS:** `pulse.icns` uses the 824 px body inset on a 1024 canvas, so it sits at the same size as other Dock icons. The menu bar uses `pulseTemplate.png` and `pulseTemplate@2x.png`: black on transparent, and macOS tints them. The `.icns` container was written by script with PNG payloads and has not been opened on a Mac. Run `iconutil` or open it in Finder once before shipping.
- **Linux:** copy `icons/linux/hicolor/` into the icon theme path. Name the icon `halonyx-pulse` in the `.desktop` file. The symbolic icon is filled geometry with no strokes, so themes can recolour it.

## Open items before launch
1. **Name:** "Pulse" is heavily used in software, and PulseAudio ships on most Linux desktops. Check trademarks, crates.io, package managers, domains and search results.
2. **Tagline:** "Communication without boundaries" says little about an encrypted messenger. Decide before public use. The cover is generated from one string and is easy to change.
3. **Mark similarity:** review against existing activity and heartbeat marks.
4. **Parent brand:** compare against the current Halonyx banner and favicon for consistency.
