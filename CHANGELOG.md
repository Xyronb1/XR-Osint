# Changelog

All notable changes to XR Osint. Versions follow the app's own numbering.

## v13.1 — 2026-11-27

### Fixed
- The scan footer no longer lets a long status message overlap the per-platform progress counters. The status text is clipped instead.

### Changed
- The window and taskbar icon now load from `assets/xr_osint.ico` when running from source.

## v13 — 2026-11-26

### Added
- New **signature XR logo**: white Segoe Script on black, with a tapered underline. It is used as the app icon (16–256 px, with a bold variant for small sizes) and as the sidebar brand mark.

## v12 — 2026-11-26

### Added
- Completely redesigned interface: **sidebar navigation**, borderless **rounded cards**, custom **dropdowns** and **segmented controls**.
- **Platform badges** and **status dots** in the results tree, collapsible platform groups with found / total counts.
- **Result detail drawer** with verification rationale, candidate derivation, HTTP status, confidence score and quick actions.
- **Progress ring** with ETA, taskbar flash and a notification when a scan finishes.
- **Copy Found** button that copies every confirmed profile link to the clipboard.
- **Send to Scan** from history, history count badge in the sidebar.
- The window remembers its size and position, and starts maximized by default.

### Fixed
- The window could open taller than the screen on 125% scaling.
- Dropdown popups now close on outside clicks, close when switching apps, and support the keyboard.

## v11 — 2026-11-23

### Fixed
- The "All" filter hid *Access denied* and *Unverified* results.
- The adaptive pacer kept extending the wait for every rejected call during a cooldown, which could lock a platform for minutes.
- The canary check could confirm sites that answered with a non-2xx status.
- JPEG quality estimates were too high, because zigzag-ordered quantization tables were compared to a natural-order reference.
- Every portrait phone photo was falsely flagged as a thumbnail mismatch.
- The file type was chosen by extension instead of magic bytes, so a PNG named `.jpg` was never parsed.
- Appended ZIP / motion-photo data was mis-detected, because the wrong JPEG end marker was used.
- The PNG `tIME` chunk and most of the timeline audit (file time, camera vs GPS clock) never ran.
- TikTok reported unknown states as *Not found*, and Roblox silently dropped usernames after a cooldown.
- Reverse geocoding updated the UI from a background thread.
- A slow photo analysis could overwrite the result of a newer one.
- Theme switching left several widgets in the old colors.
