# Desktop visual tokens

Pulse uses native egui widgets. The theme in `pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/rust/pulse_theme.rs` defines the equivalent of the requested root and component tokens in logical points. One point corresponds to one logical pixel at the default interface scale. Windows display scaling remains active.

## Typography and spacing

| Token | Default logical size |
| --- | --- |
| `BASE_SIZE`, `BODY` | 16 |
| `META`, `LABEL` | 14, 12 |
| `PAGE_TITLE`, `EMPTY_TITLE` | 28, 32 |
| `EMPTY_BODY`, `WORDMARK` | 18, 24 |
| `BODY_LINE`, `META_LINE`, `TITLE_LINE`, `EMPTY_LINE` | 24, 20.3, 33.6, 28.8 |
| `SPACE_1`, `SPACE_2`, `SPACE_3`, `SPACE_4`, `SPACE_6`, `SPACE_8`, `SPACE_10` | 4, 8, 12, 16, 24, 32, 40 |
| `TARGET`, `SIDEBAR`, `CARD_WIDTH` | 44, 272, 640 |
| `ICON_SMALL`, `ICON_LARGE` | 20, 64 |

`DEFAULT_INTERFACE_SCALE` is 1.0. `apply_interface_scale` is the hook for a future interface size setting and scales text, spacing, and controls together. Windows uses the installed Segoe UI Semibold face when available. Other platforms use the egui proportional fallback.

## Dark theme contrast

Ratios use WCAG relative luminance and the solid theme colors. All listed text combinations exceed 4.5:1.

| Text | Window `#080B0C` | Panel `#182124` | Card `#223135` |
| --- | ---: | ---: | ---: |
| Primary `#FFFFFF` | 19.75:1 | 16.38:1 | 13.47:1 |
| Secondary `#D4DADB` | 13.96:1 | 11.59:1 | 9.53:1 |
| Tertiary `#A7B0B2` | 8.93:1 | 7.41:1 | 6.09:1 |

The active navigation and primary action use `#080B0C` text on `#D8FF4F`, at 17.24:1.

## Visual previews

These are rendered UI previews using the native theme and visual components. The before views reconstruct the previous layout. Windows display scaling and screen limits affected the captured dimensions.

| Requested window size | Before | After |
| --- | --- | --- |
| 1280×720 | [Before](images/desktop-visual/before-1280x720.png) | [After](images/desktop-visual/after-1280x720.png) |
| 1920×1080 | [Before](images/desktop-visual/before-1920x1080.png) | [After](images/desktop-visual/after-1920x1080.png) |

The 1280×720 previews are 1600×900 physical pixels at 125% display scaling. The larger previews were captured at the available 1920×1080 screen limit. A [light theme preview](images/desktop-visual/light-1280x720.png) is also available.
