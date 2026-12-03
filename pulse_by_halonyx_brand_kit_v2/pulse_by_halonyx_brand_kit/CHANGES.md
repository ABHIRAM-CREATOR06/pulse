# Changes from v1

## Fixed
- **App icon centring.** v1 placed the mark at about (262, 303) on a 512 px canvas: 9% too low and 6 px right. All icon sizes in v2 are centred with 0.0 px measured offset.
- **Small-size legibility.** v1 used a 1 px stroke at 16 px, and the mark filled about a third of the tile height. v2 adds a Bold weight (stroke 32) used at 32 px and below, with the mark at 75% of tile width.
- **Logo files.** v1 logos had a solid background rectangle baked in and live text that fell back to Arial. v2 logos are transparent and all text is outlined from Inter.
- **Palette.** Added Ink Raised, Mist and Soft Ink, which v1 files already used but did not list. Added computed contrast ratios and rules for light surfaces.
- **Social cover.** Mark and wordmark spacing opened up, tagline moved closer, rings recentred and no longer clipped.
- **Preview sheet.** Shows the full palette, light and dark lockups, icon sizes and tray glyphs, set in Inter.

## Added
- Pure black and white logo versions, PNG exports of logos.
- `.ico` for Windows, `.icns` and a 1024 px inset PNG for macOS, Linux hicolor tree.
- Tray assets: macOS template images, Windows tray icon, Linux symbolic icon.
- `rust/pulse_theme.rs`.

## Not changed
- The waveform shape, the Standard stroke weight, the palette hex values and the tagline.

## Not verified
- `pulse.icns` has not been opened on macOS.
- `pulse_theme.rs` has not been compiled. The sandbox has no Rust toolchain.
