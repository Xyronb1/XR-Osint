# Changelog

All notable changes to XR Osint. Versions follow the app's own numbering.

## v14.1 — 2026-12-06

### Added
- **E-mail & Phone page.** E-mail: MX / SPF / DMARC over DNS-over-HTTPS with provider detection, Gravatar profile, GitHub accounts found through commit search, PGP keys (keys.openpgp.org, keyserver.ubuntu.com), breach check (XposedOrNot, or Have I Been Pwned with `HIBP_API_KEY`), free / custom / disposable domain detection, canonical form, search links and one-click username pivots. Phone: libphonenumber analysis (validity, country, region, original carrier, line type, time zones, formats) with WhatsApp, Telegram, Truecaller and search links. Copy and TXT export.
- **Face comparison** on the Photo page: OpenCV YuNet finds the faces, SFace scores the closest pair against the reference threshold (0.363). Runs offline; the models download once and are SHA-256 checked.
- **Automated tests** (`tests/test_core.py`, pytest): e-mail parsing, phone analysis, PGP and SSH parsing, GitHub variations, site tiers.

### Changed
- **Site calibration re-run** for every site that hit a network error in v14.0: 13,618 sites now have a definite answer, 11,803 pass and 1,726 that failed are skipped by default.
- Version 14.1; new requirements `phonenumbers` and `opencv-python-headless` (both optional when running from source).

### Fixed
- **Blurry taskbar icon** on scaled displays: the window now gets DPI-sized icons straight from the .ico instead of an upscaled 32 px frame.
- **White title bar flash at start-up**: the window stays invisible until the dark title bar and the whole UI are ready. Dialogs get the same treatment.

## v14.0 — 2026-12-05

### Added
- **GitHub as a core platform** with its own variation rules (letters, digits, single hyphens) and checker: profile page verification, numeric GitHub ID, profile fields, top repositories and languages, **e-mail addresses from commits and GPG keys**, and SSH key fingerprints. E-mails and keys also appear in the identity profile and exports. An optional `GITHUB_TOKEN` environment variable raises the API limit.
- **Intelligence engine** with the Sherlock and Maigret site databases (both MIT) converted into one registry: 15,127 sites. 4,231 gave a definite answer in the bundled live calibration; 3,234 passed and 969 that failed are skipped by default. New scan tiers: **Sherlock**, **Mega** (Sherlock + Maigret sites ranked in the top 100k) and **Maximum** (every site).
- **Self-validating probe**: every positive hit is re-checked against a random canary handle. Sites that report made-up handles as existing are discarded as soft-404 instead of shown as found.
- **Site calibration** (Settings → Site Databases): each site's known-claimed handle must be found and a random handle must be missing; broken sites are skipped automatically. Results are kept between runs.
- **Site database sync**: pulls the latest Sherlock and Maigret data from GitHub on demand.
- **Profile data extraction** from found pages: display name, bio, location, avatar, followers, join date and website, read from Open Graph / Twitter meta tags, JSON-LD, schema.org microdata and JSON APIs.
- **Link pivots**: accounts linked from a profile are verified on their own site; strongly linked new handles (seen on 2+ profiles or resembling the target) get a recursive scan.
- **Avatar correlation**: profile pictures are compared with perceptual hashes (dHash + aHash) and matching clusters across platforms are reported.
- **Identity profile** dialog and export section: names, locations, bios, websites, join dates, linked accounts and avatar clusters merged across every found account.
- **Photo deep intel**: SHA-1 / pHash / dHash / aHash, dominant colours, **Error Level Analysis heatmap** with block statistics, embedded strings (URLs, e-mails, file paths, OS user names, document IDs, editor signatures), device fingerprint and crop factor, **Plus Code**, NOAA **sun elevation** at the capture time and place (flags a bright photo "taken at night") and a time-zone consistency check.
- Photo panel: **Load from URL**, **Bing** and **TinEye** reverse search (the image URL is used directly, nothing is uploaded) and an **ELA viewer**.
- Settings for parallel workers (8–64), request timeout, NSFW sites, profile data, pivots, recursive search, avatar matching and skipping broken sites.

### Changed
- Global scans run on a host-aware thread pool (one slow host can't stall the scan) and stop cleanly when cancelled, even while a new scan starts.
- Streamed page reads have a hard total deadline, so a slow-drip server can no longer pin a worker.
- HTML / TXT / JSON exports include the extracted profile data and the identity profile.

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
