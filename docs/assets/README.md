<!--
title: Documentation assets
audience: developer
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-12-20
-->

# Documentation assets

Images used by the README and the docs.

| File | What it is |
|---|---|
| `logo.svg` | The mark: a bee inside a honeycomb cell, flat, in the console palette. Source of truth for the console favicon and navigation mark (`crates/console/src/templates/macros.html#brand_mark`) |
| `logo-lockup-dark.svg`, `logo-lockup-light.svg` | The mark beside the PROPOLIS wordmark, set in Hanken Grotesk (SIL OFL; licence in `crates/console/src/fonts/OFL-HankenGrotesk.txt`) at weight 640 with 0.22 em tracking and converted to outlines so it renders without the font. Dark-text and light-text variants for the README's light and dark themes |
| `logo-glow.png` | The glowing hexagon version on black, 640 px, for dark backgrounds |
| `logo-flat.png` | The small flat version of the same hexagon bee |
| `social-preview.png` | 1280 by 640 image for the repository's social preview; upload it under Settings, Social preview |
| `screenshots/console-*.png` | Console screens used in the [console tour](../getting-started/console-tour.md) and [first capture](../getting-started/first-capture.md) |

The screenshots show generated demo data from the reserved documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737), never real traffic or a real host.
Regenerate them by running the console against a scratch database and capturing each page at
1440 by 900.
