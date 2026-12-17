# AnonSurf v3.0 Design Direction (`DESIGN.md`)

## Design Read
Reading this as: desktop privacy utility for Windows users, in a Google Material You (Material Design 3) tonal surface language, dial **ENERGY 2 / RHYTHM 2 / MOTION 2**.

## Product Purpose & Identity
AnonSurf turns Windows into an opt-in Tor privacy gateway in one click, supporting either a Full-System Wintun + WFP kill-switch tunnel or zero-admin system proxy fallback. Its interface does one job well: let the user connect, inspect their verified Tor exit identity, rotate or skip exit relays, audit leak protections, and disconnect cleanly with zero ambiguity.

## Aesthetic & Material You (M3) System

### 1. Color Seeds & Tonal Surfaces
Four user-selectable Material You tonal seed palettes, each supporting full Light and Dark themes derived from `system`, `light`, or `dark`:
- **Deep Sage Teal (Default)** (`teal`): Primary `#006A60` (Light) / `#7CD7CA` (Dark)
- **Slate Indigo** (`indigo`): Primary `#3B5BA9` (Light) / `#B2C5FF` (Dark)
- **Warm Terracotta** (`terracotta`): Primary `#8E4A32` (Light) / `#FFB59C` (Dark)
- **Deep Plum** (`plum`): Primary `#7A4A6E` (Light) / `#EAB4DA` (Dark)

All text-on-surface and text-on-container pairs enforce WCAG AA (`>= 4.5:1` normal text, `>= 3.0:1` large text and interactive boundaries). Zero gradients, zero neon glows, zero glassmorphism walls, zero background grids.

### 2. Typography
- **UI Font**: `"Google Sans Text", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif`
- **Monospace (literal data only)**: `"Cascadia Mono", "Consolas", monospace` with `font-variant-numeric: tabular-nums`, strictly reserved for verified IP addresses, local port mappings, relay fingerprints, and raw diagnostics log lines.

### 3. Shape Hierarchy
- `28px` stadium: reserved exclusively for the single primary connection CTA (`Connect to Tor` / `Cancel connection` / `Disconnect`).
- `20px`: surface cards and modal dialogs.
- `12px`: list rows, chips, segmented controls, and text inputs.
- `8px`: log viewport and inline code snippets.
- `0px`: frameless desktop window boundary.

### 4. Elevation & Containment
- Tonal surface stepping (`surface` -> `surface-container-low` -> `surface-container` -> `surface-container-high`) separates sections instead of drop shadows.
- Elevation shadow is used strictly for floating modal dialogs and the transient snackbar.
- Maximum one primary high-emphasis button per viewport. Secondary actions sit in tonal buttons, switches, or progressive disclosure sheets (`Settings`, `Diagnostics`).

### 5. Iconography & Identity Motif
- **Icons**: Clean inline Material Symbols Rounded SVGs on a 24px viewBox. Zero emojis anywhere in UI copy.
- **Identity Motif**: Concentric Onion Shield nested inside a single determinate Material 3 circular progress ring. The ring sweeps smoothly from 0% to 100% only while bootstrapping Tor; once connected or idle, it rests calmly with zero endless pulse animations.

## Decision Rationale (R-31)
| Decision | One-Line Purpose |
|---|---|
| Material You tonal palettes (4 seeds) | Gives users authentic M3 personalization while bounding each viewport to 1 primary accent + tonal neutrals. |
| Single primary stadium CTA (`28px`) | Establishes one unmistakable focal point on the main screen without competing buttons. |
| Silent readiness (no header status pills) | Healthy disconnected or idle states stay quiet; status surfaces only in the hero shield or actionable errors. |
| Progressive disclosure (`Settings`, `Diagnostics`) | Keeps dual-mode tunnel options, split tunneling, bridges, leak self-audit, leak counters, ports, circuits, and raw logs accessible without crowding the primary connection flow. |
| Compact exit action (`Skip exit` pill + WebRTC/Tor Browser note) | Surfaces exit-block recovery and browser-fingerprint reality checks without adding extra top-level buttons or promotional banners. |
| Tabular monospace strictly on IPs/ports/logs | Improves legibility of numeric addresses and ports without turning headings into decorative terminal cosplay. |
| Determinate progress ring without idle pulse | Communicates genuine Tor bootstrap progress while honoring calm desktop ergonomics (zero perpetual motion). |
