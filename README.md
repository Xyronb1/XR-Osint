<div align="center">

<a id="top"></a>

<img src="assets/banner.png" alt="XR Osint — username & photo intelligence suite for Windows" width="100%" />

<br />

**One window to hunt a username across 15,000+ sites, investigate an e-mail address or phone number,<br />and pull every trace out of a photo: EXIF, GPS, edit history, hidden payloads and faces.**

<br />

<a href="../../releases/latest"><img src="https://img.shields.io/badge/download-windows%20.zip-ffffff?style=for-the-badge&labelColor=000000" alt="Download" /></a>
<a href="#quick-start"><img src="https://img.shields.io/badge/run-from%20source-ffffff?style=for-the-badge&labelColor=000000" alt="Run from source" /></a>

<br /><br />

<a href="../../releases/latest"><img src="https://img.shields.io/badge/release-v14.1-000000?style=flat-square&logo=github&logoColor=white" alt="Latest release v14.1" /></a>
<img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-000000?style=flat-square&logo=windows&logoColor=white" alt="Platform" />
<img src="https://img.shields.io/badge/python-3.10%2B-000000?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+" />
<img src="https://img.shields.io/badge/GUI-Tkinter-000000?style=flat-square" alt="Tkinter" />
<img src="https://img.shields.io/badge/sites-15k%2B-000000?style=flat-square" alt="15,127 sites (Sherlock + Maigret + built-in)" />
<img src="https://img.shields.io/badge/UI-EN%20%7C%20TR%20%7C%20RU-000000?style=flat-square" alt="Languages" />
<img src="https://img.shields.io/badge/license-Apache--2.0-000000?style=flat-square" alt="Apache License 2.0" />

<br /><br />

[Features](#features) ·
[Screenshots](#screenshots) ·
[How it works](#how-it-works) ·
[Quick start](#quick-start) ·
[Usage](#usage) ·
[Privacy & OPSEC](#privacy--opsec) ·
[Architecture](#architecture) ·
[FAQ](#faq) ·
[Roadmap](#roadmap)

</div>

<br />

<img src="assets/demo.gif" alt="XR Osint walkthrough: type a username, watch the live scan, open a result, analyze a photo, browse history and switch themes" width="100%" />

<br />

> [!NOTE]
> **New in v14.1:** an **E-mail & Phone** page (Gravatar, GitHub commit search, PGP keys, breach check, mail server DNS; phone country, carrier, line type and messenger links), **face comparison** between two photos (runs fully offline), a fully re-run site calibration (**11,803 sites verified**), a sharp taskbar icon on high-DPI screens and no more white title bar flash at start-up.
>
> **v14.0:** an intelligence engine with **15,127 sites** from the Sherlock and Maigret databases, a canary self-check on every hit, live site calibration, profile data extraction, link pivots with recursive search, avatar matching, a merged **identity profile**, and deep photo intel (ELA heatmap, perceptual hashes, embedded strings, sun position, Plus Code). See [the changelog](CHANGELOG.md).

## Why XR Osint?

Username OSINT usually means juggling a terminal tool for usernames, another one for EXIF, a map tab and a spreadsheet. XR Osint puts the whole loop in one native Windows app:

- **It guesses like a human.** A target rarely uses the same handle everywhere. XR Osint generates realistic variations (`john_doe`, `johndoe`, `j.doe`, `jdoe_`, vowel drops, swapped tokens…), respecting every platform's own username rules, and checks them all.
- **It searches everywhere.** 15,127 sites from the Sherlock and Maigret databases plus 77 hand-tuned checkers, live-tested against a known account and a random name (11,803 verified), so broken sites are skipped, and every hit is re-checked with a canary handle.
- **It refuses to lie to you.** Every probe ends in one of eleven explicit states. A login wall is *Unverified*, not *Not found*. A 403 is *Access denied*, not *Missing*. Soft-404 pages are caught by comparing the target against a random "canary" handle.
- **It reads photos like a forensic tool.** Beyond EXIF and GPS it parses the raw JPEG/PNG/WebP structure: quantization tables, compression quality, ICC profiles, XMP edit history, embedded thumbnails, appended ZIP payloads and AI / C2PA markers.
- **Everything stays local.** Results live in a local SQLite file. Tokens are encrypted with Windows DPAPI. Nothing is uploaded unless you explicitly confirm a visual search.

<br />

## Features

<table>
<tr>
<td width="50%" valign="top">

### Username scan
- **Core mode**: Instagram, TikTok, Twitter (X), YouTube, Steam, Roblox and **GitHub**, each with a dedicated checker and its own username variations
- **Variation engine**: 60 / 180 / 450 candidates (Quick / Standard / Deep), per-platform length and character rules
- **Global mode**: 71 hand-tuned catalog sites in 5 categories, plus the **Sherlock**, **Mega** (top-100k Maigret sites) and **Maximum** tiers: up to 15,127 sites
- **Canary self-check** on every hit and **site calibration** that skips broken sites
- **Profile data**: name, bio, location, avatar, followers, join date and website from meta tags, JSON-LD, microdata and JSON APIs
- **Link pivots + recursive search**, **avatar correlation** (perceptual hashes) and a merged **identity profile**
- **Deep Variations** button: a fresh layer of candidates that skips everything already scanned
- **Auto cycles**: re-scan every 15–300 s for a set number of rounds
- **Cross-platform correlation**: flags display names that repeat on 2+ platforms (heuristic, clearly labelled)
- **Second-chance retry** on catalog sites for transient results (rate limit, timeout, connection error, unverified) with alternate user agents

</td>
<td width="50%" valign="top">

### E-mail & phone intelligence
- **Mail server**: MX records, the provider behind them (Google, Microsoft 365, Yandex, Proton…), SPF and DMARC; a domain without MX is flagged as fake
- **Gravatar** profile: username, name, location, bio, linked accounts and avatar
- **GitHub commit search**: accounts that committed with the address, their repos and the names used
- **PGP keys** from keys.openpgp.org and keyserver.ubuntu.com
- **Breach check** with the free XposedOrNot API, or Have I Been Pwned when `HIBP_API_KEY` is set: breach names, dates and leaked data types (never passwords)
- Free / custom / **disposable** domain detection, Gmail dot and `+tag` canonical form
- One-click **username pivot**: handles found for the address start a username scan
- **Phone numbers** (offline, libphonenumber): validity, country and region, original carrier, line type (mobile, landline, VoIP…), time zones, every format, WhatsApp / Telegram / Truecaller and search links

### Results & reporting
- Grouped, collapsible table with **platform badges** and **status dots**
- **Result detail drawer**: verification rationale, how the candidate was derived, HTTP status, confidence score
- Quick actions: open in an isolated/private browser, copy URL or username, Google dork, Roblox deep intel
- **Copy Found**: every confirmed profile link to the clipboard in one click
- Filters: All / Found / Verified only, show or hide missing, live search
- **Export** to HTML (styled audit report), TXT, JSON and CSV (spreadsheet-injection safe)
- Live **progress ring**, ETA and per-platform counters, taskbar flash when a scan finishes

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Photo & EXIF forensics
- EXIF, GPS (decimal + DMS, altitude, heading, GPS UTC time) and camera settings
- **Reverse geocoding** to a street address (OpenStreetMap Nominatim)
- One-click **Google Maps, OpenStreetMap, Bing, Yandex and Street View**
- JPEG structure: APP segments, **DQT quality estimate**, SOF, Huffman tables, ICC profile
- PNG chunks (`tIME`, `iTXt`, `iCCP`, C2PA) and WebP (`VP8`, `VP8L`, `VP8X`)
- **XMP edit history**, Photoshop 8BIM / IPTC, embedded IFD1 thumbnail with perceptual-hash mismatch check
- **Timeline audit**: camera clock vs GPS UTC vs file system timestamps
- Trailing-data / **polyglot detection** (ZIP, RAR, 7z appended after the image)
- **Deep intel**: SHA-1 / pHash / dHash / aHash, dominant colours, **ELA heatmap**, embedded strings (paths, OS user names, e-mails, URLs), crop factor, **Plus Code**, **sun elevation** and time-zone checks
- **Load from URL**, Google Lens, Yandex, **Bing** and **TinEye** reverse search
- **Face comparison**: finds every face in two photos (OpenCV YuNet) and scores the closest pair (SFace, cosine threshold 0.363); runs on your PC, nothing is uploaded
- **AI / C2PA trace** detection, platform-origin hints from file names (WhatsApp, Telegram, screenshots)
- HEIC/HEIF support, 100 MB and 50 MP safety limits

</td>
<td width="50%" valign="top">

### Privacy, network & UX
- **Proxy / Tor** routing (HTTP, SOCKS4a, SOCKS5h with DNS-leak-safe upgrade) and a built-in connection test
- Optional **Twitter (X) API v2** bearer token, stored encrypted with **Windows DPAPI**
- Links open in **Tor Browser, Brave, Firefox or Chrome private mode** when available
- **OPSEC-safe visual search**: the photo is re-encoded without EXIF/GPS before a confirmed upload
- **Sidebar UI** with rounded cards, custom dropdowns, light and dark themes
- **English, Turkish and Russian** interface, switchable at runtime
- Keyboard shortcuts, remembered window size, local scan history with search
- DPI-aware layout, starts maximized and remembers your last window size

</td>
</tr>
</table>

<br />

## Screenshots

<div align="center">

<img src="assets/screenshots/scan-detail.png" alt="Username scan results with the detail drawer open on a GitHub hit" width="100%" />

<sub><b>Username scan:</b> grouped results with platform badges and status dots. Clicking a row opens the detail drawer with the verification rationale and quick actions.</sub>

<br /><br />

<img src="assets/screenshots/scan-progress.png" alt="A scan in progress with the progress ring at 46 percent and an ETA" width="100%" />

<sub><b>Live scan:</b> the progress ring, ETA, and per-platform counters update as results stream in. Found profiles are pinned to the top.</sub>

<br /><br />

<img src="assets/screenshots/contact-intel.png" alt="The E-mail and Phone page with a fictional demo address: mail server, Gravatar and GitHub results" width="100%" />

<sub><b>E-mail & Phone:</b> mail server and provider, Gravatar profile, GitHub accounts that committed with the address, PGP keys, known breaches and one-click username pivots (demo data).</sub>

<br /><br />

<img src="assets/photo-pair.png" alt="Photo analysis: EXIF and GPS tags on the left, deep forensic findings on the right" width="100%" />

<sub><b>Photo & EXIF:</b> GPS with a reverse-geocoded address, camera data and 37 tags (left). Deep forensic findings: timeline audit, JPEG quantization fingerprints, map links (right).</sub>

<br /><br />

<img src="assets/themes.png" alt="The same scan in the dark and the light theme" width="100%" />

<sub><b>Themes:</b> dark and light, switchable from the sidebar without a restart.</sub>

<br /><br />

<table>
<tr>
<td width="50%" align="center" valign="top">
<img src="assets/screenshots/history.png" alt="Scan history with a saved scan opened" width="100%" /><br />
<sub><b>History:</b> every scan is stored locally. Filter it, reopen it or send the target back to a new scan.</sub>
</td>
<td width="50%" align="center" valign="top">
<img src="assets/screenshots/settings.png" alt="Settings page with appearance, engine, network and API sections" width="100%" /><br />
<sub><b>Settings:</b> language, theme, default depth, auto cycles, proxy / Tor, Wikimedia UA contact and API token.</sub>
</td>
</tr>
</table>

</div>

<br />

## How it works

### 1. The username pipeline

```mermaid
flowchart LR
    A([Target username]) --> B{Scope}
    B -- "Core 7" --> C["Variation engine<br/>60 · 180 · 450 candidates<br/>per-platform rules"]
    B -- "Global / category" --> D["Exact handle<br/>(+2 variants on Deep)"]
    C --> E["Adaptive pacer<br/>per-platform interval + jitter<br/>429 back-off · Retry-After"]
    D --> E
    E --> F["Dedicated checkers<br/>Instagram · TikTok · X<br/>YouTube · Steam · Roblox · GitHub"]
    E --> G["Catalog prober<br/>71 sites · 5 layers"]
    E --> G2["Intelligence engine<br/>Sherlock + Maigret rules<br/>canary self-check"]
    F --> H["Classifier<br/>11 states → confidence score"]
    G --> H
    G2 --> H
    H --> I["Retry round<br/>transient states only"]
    I --> P["Profile data · link pivots<br/>recursive search · avatar hashes"]
    P --> J["Identity profile<br/>names · places · linked accounts"]
    J --> K[("SQLite history")]
    J --> L["Table · detail drawer<br/>HTML · TXT · JSON · CSV"]
```

**Variation engine.** The input is ASCII-folded (`ş → s`, `ı → i`), split into tokens (by separators or camelCase) and expanded in tiers, highest-value first: exact forms, token combinations and swaps (`john_doe`, `doejohn`, `j.doe`), vowel drops (`jhn_d`), human edits (`johndoe_`, `xjohndoe`, doubled letters) and number suffixes. Each platform gets only valid candidates: X allows 15 characters, Roblox needs 3–20, dots are only kept where the platform accepts them.

**Adaptive pacer.** Every platform has its own request interval plus random jitter. A `429` multiplies the interval by 1.65 (up to 5×) and honours the server's `Retry-After` header (capped at 120 s). Successful requests slowly decay the penalty. Calls that would wait longer than 8 s are reported as *Rate limited* instead of blocking the scan.

**Dedicated checkers** use the most reliable public signal for each platform:

| Platform | Signal |
|---|---|
| Instagram | Profile page fetched with a link-preview user agent, profile meta tags parsed |
| TikTok | `webapp.user-detail` rehydration JSON, with a link-preview fallback |
| Twitter (X) | Official API v2 when a bearer token is set, otherwise availability endpoint + page checks |
| YouTube | `@handle` channel page with a consent cookie |
| Steam | Vanity profile page (`/id/…`) |
| Roblox | Users API bulk lookup, 50 usernames per request, with a mirror endpoint |
| GitHub | Profile page (true 404s, reserved routes rejected), then the REST API: numeric ID, profile fields, top repositories and languages, **commit e-mails**, SSH key fingerprints and GPG key user IDs. Set `GITHUB_TOKEN` in the environment to raise the API limit from 60 to 5000 requests per hour |

### 2. How a catalog site is verified

Generic "status code" checks produce a lot of false positives, because many sites answer `200 OK` for any username. Each of the 71 catalog sites goes through five layers:

```mermaid
flowchart TB
    L1["<b>1 · Syntax</b><br/>site regex: impossible handles never hit the network"] --> L2
    L2["<b>2 · Pacing & headers</b><br/>adaptive pacer · site-specific user agent"] --> L3
    L3["<b>3 · Request</b><br/>status code · subdomain TLS check · 429 back-off"] --> L4
    L4["<b>4 · Redirect guard</b><br/>redirected to home or login? → not found"] --> L45
    L45["<b>4.5 · Canary test</b><br/>same request for a random non-existent handle<br/>compare status · length · title · HTML skeleton"] --> L5
    L5["<b>5 · Presence</b><br/>handle in page title · presence strings · persona extraction"] --> R{{"Confirmed · Suspicious · Unverified · Not found"}}
```

The **canary test** is what kills soft-404s: if a made-up handle returns the same page skeleton as the target, the target is not treated as found.

### 2b. The intelligence engine (Sherlock + Maigret sites)

The Sherlock and Maigret site lists are converted into one rule format (status code, error/presence strings, redirect URL, probe URL, username regex). Each hit then has to survive XR Osint's own checks:

1. **Rule check**: the site's own signal says the profile exists.
2. **Canary**: the same request for a random handle must come back *not found*. If it is also "found", the site is lying and the hit is discarded as soft-404. If the canary can't be checked, the hit is only *Suspicious* (when the page title names the user) or *Unverified*.
3. **Calibration** (shipped with the release and re-runnable from Settings): every site's known-claimed handle must be found and a random one missing. Sites that fail are skipped.
4. **Profile data and pivots**: found pages are mined for name, bio, location, avatar, links to other accounts and join date. Linked accounts are verified on their own site, avatars are compared with perceptual hashes, and everything is merged into one identity profile.

### 3. Result states and confidence

| State | Score | Meaning |
|---|---:|---|
| ✓ Confirmed | `3` | Strong signal: API match, verified title or canary-differential |
| ✓ Medium (suspicious) | `2` | Page exists but the identity signal is weaker |
| Not found | `0` | Clean negative (404, error text, redirect to home) |
| Rate limited | `-1` | The platform throttled us; retried once at the end |
| Timeout / connection / network error | `-2` | Transport problem, not a verdict |
| Access denied | `-3` | `403` / WAF block, not a verdict |
| Unverified | `-4` | Login wall or ambiguous page: it may exist, it may not |

Negative scores are deliberately **not** counted as "not found", so a blocked platform never silently hides a real account.

### 4. The photo pipeline

```mermaid
flowchart LR
    P([Image file]) --> S{"Magic bytes"}
    S -- "FF D8" --> J["JPEG parser<br/>APPn · DQT · SOF · DHT · ICC<br/>EOI after SOS → trailing data"]
    S -- "89 PNG" --> N["PNG chunks<br/>tIME · iTXt · zTXt · iCCP · c2pa"]
    S -- "RIFF WEBP" --> W["WebP<br/>VP8 · VP8L · VP8X"]
    P --> X["Pillow + ExifRead<br/>EXIF · GPS · IFD1 thumbnail"]
    P --> M["XMP · 8BIM · IPTC"]
    J & N & W & X & M --> F["Forensic checks<br/>IJG quality · Laplacian sharpness<br/>dHash thumbnail match · timeline audit<br/>AI / C2PA traces · filename origin"]
    F --> G["GPS intel<br/>DMS · altitude · heading · UTC"]
    G --> O["Nominatim address<br/>map & Street View links"]
    F --> R["Tag table · forensic narrative · TXT report"]
```

The file type is chosen from the **magic bytes**, not the extension, so a PNG saved as `.jpg` is still parsed correctly. JPEG quality is estimated by comparing the quantization tables (in zigzag order) to the IJG reference table, which recovers the original encoder quality to within a point or two.

<br />

## Quick start

### Option 1: Download (recommended)

1. Open the [**latest release**](../../releases/latest) and download `XR-Osint-v14.1-win64.zip`.
2. Unzip it anywhere, for example `%LOCALAPPDATA%\Programs\XR Osint`.
3. Run `XR Osint.exe`.

> [!NOTE]
> The build is not code-signed. Windows SmartScreen or your antivirus may warn about it, because PyInstaller apps are a common false-positive target. Choose **More info → Run anyway**, allow it in your antivirus, or run it from source (below).
> The app is shipped as a folder (`onedir`) rather than a single self-extracting EXE on purpose: single-file builds are flagged far more often.

### Option 2: Run from source

**Requirements:** Windows 10 or 11 · [Python](https://www.python.org/) 3.10+ (tested on 3.12)

```powershell
git clone https://github.com/Xyronb1/XR-Osint.git
cd XR-Osint
python -m pip install -r requirements.txt
python xr_osint.pyw
```

Only `requests`, `urllib3` and `Pillow` are required. `pillow-heif` (HEIC photos), `ExifRead` (extra EXIF) and `PySocks` (SOCKS / Tor) are optional and enable extra features when installed.

### Option 3: Build the EXE yourself

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\build_exe.ps1
```

The script creates an isolated virtual environment in `.venv-build`, installs the dependencies and PyInstaller there, and writes the app to `dist\XR Osint\`. Nothing is installed globally.

<br />

## Usage

### Scanning a username

1. Type the handle in **Target username** and press <kbd>Enter</kbd> (or <kbd>F5</kbd>).
2. Pick a **Scope**: *Core 7 (variation mode)* for deep coverage of the seven main platforms, *All sites* for the 71 hand-tuned sites, one category, or the *Sherlock*, *Mega* and *Maximum* tiers for hundreds to thousands of sites.
3. Pick a **Depth** for Core 7: Quick (60), Standard (180) or Deep (450) candidates per platform.
4. Watch results stream in. Found profiles are pinned to the top of each group.
5. Click a result for the **detail drawer**, double-click to open it in a private browser, right-click for more actions.
6. **Deep Variations** runs another layer of fresh candidates. **Export** saves the report.

### Analyzing a photo

1. Open **Photo & EXIF** and click **Load Photo** (or the preview area, or <kbd>Ctrl</kbd> + <kbd>O</kbd>).
2. Read the cards on the left: file integrity, location & GPS, device & traces.
3. Switch between **EXIF & GPS Tags**, **Deep Forensic Analysis** and **Full Report**, and filter the tag table.
4. Use the quick actions: map, Street View, Google Lens / Yandex visual search, embedded thumbnail, save as TXT. Right-click **Open Map** for OpenStreetMap, Bing and Yandex.
5. **Compare Faces** asks for a second photo and shows the closest face pair with its similarity score. The face model (~39 MB, SHA-256 checked) downloads once on first use.

### Investigating an e-mail or phone number

1. Open **E-mail & Phone** and type an address or a number. The type is detected as you type.
2. For local numbers without a country code, pick the **Default country** first.
3. Press <kbd>Enter</kbd>. E-mail lookups run in parallel and take a few seconds; phone analysis is instant and offline.
4. Click a link to open it, or a highlighted **@username** to scan it on the Username page. **Copy Report** and **Save TXT** export the result.

### Keyboard shortcuts

| Shortcut | Action |
|---|---|
| <kbd>Enter</kbd> · <kbd>F5</kbd> | Start a scan |
| <kbd>Esc</kbd> | Stop the running scan / close the detail drawer |
| <kbd>Ctrl</kbd> + <kbd>F</kbd> | Focus the search box of the current page |
| <kbd>Ctrl</kbd> + <kbd>1</kbd> … <kbd>5</kbd> | Username · Photo · E-mail & Phone · History · Settings |
| <kbd>Ctrl</kbd> + <kbd>O</kbd> | Load a photo |
| <kbd>Ctrl</kbd> + <kbd>E</kbd> | Export the report |
| <kbd>Ctrl</kbd> + <kbd>C</kbd> | Copy the selected result's URL |

### Where data is stored

| What | Where |
|---|---|
| Scan history and settings | `%LOCALAPPDATA%\XR_OSINT\osint_history.db` (SQLite) |
| Error log (for `.pyw` runs without a console) | `%LOCALAPPDATA%\XR_OSINT\crash.log` |
| Twitter (X) token | in the same database, encrypted with Windows DPAPI (current user only) |

Delete the `XR_OSINT` folder to reset everything.

<br />

## Privacy & OPSEC

- **No telemetry.** The app only talks to the sites you scan, OpenStreetMap Nominatim (for reverse geocoding a photo's GPS) and, only after you confirm, the temporary image host used for visual search.
- **Visual search is opt-in and sanitized.** Before a photo is sent to Google Lens / Yandex it is decoded, re-encoded as a fresh JPEG (max 2048 px) **without any EXIF, GPS or camera serials**, and uploaded to a temporary host that deletes it after one hour. You confirm every upload.
- **E-mail lookups are queries.** Analyzing an address sends it to Gravatar, the GitHub API, two PGP keyservers, a DNS-over-HTTPS resolver and (if the breach check is on) XposedOrNot or Have I Been Pwned. Phone analysis and face comparison never leave your PC.
- **Proxy / Tor.** Set `socks5h://127.0.0.1:9050` to route scans through Tor. `socks5://` is upgraded to `socks5h://` automatically so DNS lookups don't leak. **Test Connection** shows your exit IP and whether it is a Tor exit.
- **Isolated browsing.** Result links open in Tor Browser, Brave, Firefox or Chrome private mode when one is installed, so your logged-in sessions don't touch the target's profile.
- **Secrets.** The optional API token is encrypted with Windows DPAPI and is never written in plain text unless DPAPI is unavailable (you are warned).

<br />

## Responsible use

XR Osint is built for **authorized** security research, threat intelligence, journalism, digital forensics, and checking **your own** digital footprint. It only reads information that is publicly available.

- Respect the terms of service of the platforms you query and the privacy laws that apply to you (GDPR, KVKK, CCPA…).
- Do not use it to stalk, harass, dox or target anyone.
- Treat correlations as **leads, not proof.** A matching display name is a heuristic, and every finding should be verified against primary sources before you draw conclusions.

On first launch the app asks you to accept these terms.

<br />

## Architecture

```mermaid
flowchart TB
    subgraph UI["Tkinter UI · custom kit"]
        SB["Sidebar · pages"] --- KIT["UIKit: RoundedCard · Dropdown · Segmented<br/>ModernButton · ChipToggle · ProgressRing · Badges"]
        SCAN["Scan page<br/>results tree · detail drawer"]
        PHOTO["Photo panel"]
        HIST["History"]
        SET["Settings"]
    end
    Q[["Thread-safe UI queue<br/>(safe_after → 40 ms pump)"]]
    subgraph Engine["Scan engine · worker threads"]
        VAR["generate_variations"] --> PACE["AdaptivePacer"]
        PACE --> CHK["check_* (7 platforms)"]
        PACE --> PROBE["probe_catalog_site + canary cache"]
    end
    subgraph Forensics["Photo engine · worker thread"]
        PFE["PhotoForensicEngine"] --> PARSE["JPEG / PNG / WebP / XMP parsers"]
    end
    DB[("SQLite<br/>scans · results · settings")]
    NET(("Internet<br/>via optional proxy / Tor"))
    SCAN --> Engine
    PHOTO --> Forensics
    Engine --> Q --> UI
    Forensics --> Q
    Engine --> DB
    HIST --> DB
    SET --> DB
    CHK & PROBE --> NET
```

| Part | Responsibility |
|---|---|
| **UI kit** | Anti-aliased rounded widgets drawn on Tk canvases (Pillow), a theme registry that recolors every widget live, DPI scaling |
| **Scan engine** | Variation generation, per-platform thread pools, pacing, classification, retries, correlation |
| **Photo engine** | Pure-Python structural parsers plus Pillow / ExifRead, forensic heuristics, geo intelligence |
| **Persistence** | One SQLite file for history and settings, DPAPI for secrets |

All network and parsing work runs on worker threads. Results reach the UI only through a queue that the main thread drains every 40 ms, so the interface never freezes and Tkinter is never touched from a background thread.

<details>
<summary><b>Project structure</b></summary>

```text
.
├── xr_osint.pyw            # the whole app: engine, forensics, UI (single file, ~9.9k lines)
├── requirements.txt
├── assets/
│   ├── xr_osint.ico        # app icon (16–256 px)
│   ├── logo.png · banner.png · social-preview.png
│   ├── demo.gif · themes.png · photo-pair.png
│   └── screenshots/        # README screenshots (fictional demo data)
├── packaging/
│   ├── build_exe.ps1       # isolated PyInstaller build (onedir)
│   └── version_info.txt    # Windows file version resource
├── CHANGELOG.md
├── SECURITY.md
└── LICENSE
```
</details>

### Tech stack

Python · Tkinter · [Pillow](https://python-pillow.org/) · [requests](https://requests.readthedocs.io/) · [pillow-heif](https://github.com/bigcat88/pillow_heif) · [ExifRead](https://github.com/ianare/exif-py) · SQLite · Windows DPAPI · [PyInstaller](https://pyinstaller.org/) for builds

<br />

## FAQ

<details>
<summary><b>Why does a profile show as "Unverified" when I know it exists?</b></summary>

Some platforms hide profiles behind a login wall or return the same page for every handle. Instead of guessing, XR Osint reports *Unverified*. Re-run with **Deep Variations**, use a proxy, or for X add an API v2 bearer token in **Settings**.
</details>

<details>
<summary><b>I get a lot of "Rate limited" results.</b></summary>

The platform is throttling your IP. The pacer already backs off and retries once at the end. Use **Quick** depth, scan fewer platforms at once, or route through a proxy.
</details>

<details>
<summary><b>My antivirus deleted or blocked the EXE.</b></summary>

Unsigned PyInstaller builds are a frequent false positive. Allow the `XR Osint` folder in your antivirus, or run `python xr_osint.pyw` from source, which needs no EXE at all.
</details>

<details>
<summary><b>Does it work on macOS or Linux?</b></summary>

The engine is plain Python, but the app uses Windows-only pieces (DPAPI, DWM title bar, Segoe fonts, `os.startfile`). It is built and tested for Windows 10 and 11.
</details>

<details>
<summary><b>Is the photo uploaded anywhere?</b></summary>

No, unless you click **Google Lens** or **Yandex OSINT** and confirm the prompt. Even then only a sanitized copy without metadata is uploaded, and it expires after one hour.
</details>

<br />

## Roadmap

- [ ] Code-signed release builds
- [ ] More dedicated checkers (Reddit, GitHub, Twitch) with API-level verification
- [ ] Batch mode: scan a list of usernames from a file
- [x] Sherlock + Maigret site databases with self-validation (v14)
- [x] E-mail & phone intelligence, face comparison (v14.1)
- [ ] Graph view of correlated accounts
- [ ] Full English translations for the remaining Turkish forensic messages
- [ ] Optional CLI for headless scans

Have an idea? [Open an issue](../../issues/new).

<br />

## Developers

<table>
<tr>
<td align="center" width="200">
<a href="https://github.com/Xyronb1"><img src="https://github.com/Xyronb1.png?size=192" width="96" height="96" alt="Xyronb1" /></a><br />
<a href="https://github.com/Xyronb1"><b>Xyron</b></a><br />
<sub>Creator · Lead developer</sub><br />
<sub>Vision, design and direction</sub>
</td>
<td align="center" width="200">
<a href="https://claude.ai"><img src="https://upload.wikimedia.org/wikipedia/commons/b/b0/Claude_AI_symbol.svg" width="96" height="96" alt="Claude logo" /></a><br />
<a href="https://claude.ai"><b>Claude</b></a><br />
<sub>AI pair programmer</sub><br />
<sub>by Anthropic</sub>
</td>
</tr>
</table>

<br />

## License

Released under the [Apache License 2.0](LICENSE). Free to use, modify and share, with the license and [NOTICE](NOTICE) kept intact. The license does not permit unlawful use: see [Responsible use](#responsible-use).

## Acknowledgements

Inspired by the open-source OSINT community, especially [Sherlock](https://github.com/sherlock-project/sherlock) and [Maigret](https://github.com/soxoj/maigret). The site lists of both projects (MIT License) are converted and bundled; their checking rules are re-implemented and extended, not copied as code. Built on [Pillow](https://github.com/python-pillow/Pillow), [requests](https://github.com/psf/requests), [pillow-heif](https://github.com/bigcat88/pillow_heif) and [ExifRead](https://github.com/ianare/exif-py). Reverse geocoding by [OpenStreetMap Nominatim](https://nominatim.org/) (© OpenStreetMap contributors). Claude logo via [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Claude_AI_symbol.svg) (CC0). Claude is a trademark of Anthropic.

<div align="center">
<br />
<sub>Every screenshot uses fictional demo data. No real accounts were scanned for this page.</sub>
<br /><br />
<a href="#top">Back to top ↑</a>
</div>
