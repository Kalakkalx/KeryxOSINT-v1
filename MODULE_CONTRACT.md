# KeryxOSINT Module Integration Contract

## 1. Normalized Return Schema (Modules 1–520)
Every check function in `modules/free_batch_*.py` must return:
```python
{"module": str, "category": str, "found": bool, "identifier": str, "url": str | None, "data": dict, "error": str | None}
```
- **Shared HTTP/DNS/XML Guards (`modules/free_batch_01.py`)**: `safe_get()`, `safe_post()`, `safe_head()`, `safe_json()`, `safe_xml()`, `resolve_dns_records()`, `make_result()` (`timeout=8`, `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT/1.0`, `verify=True` with SSL fallback, graceful `429`/error handling).
- `found=True` is set **only** when actual entity data exists (never on HTTP 200 empty arrays `[]`, `{"status": "fail"}`, or "not found" responses).

## 2. Batch Orchestrators & Master Entrypoint
- **Master Entrypoint (`modules/free_batch_01.py`)**:
  `run_all_free_modules(target_type: str, target_value: str, priority_selectors: dict | None = None, priority_keywords: list[str] | None = None) -> list[dict]`
  Normalizes/auto-detects `target_type` (`normalize_target_type()`), runs pinned priority selectors first, dispatches matching batch orchestrators via `ThreadPoolExecutor(max_workers=8)`, and deduplicates `(module, identifier, url)` hits.
- **Batch Runners (520 Modules Total)**:
  - `run_batch_01(target_type, target_value)` — `modules/free_batch_01.py` (Modules 1–20)
  - `run_batch_21_60(target_type, target_value)` — `modules/free_batch_21_60.py` (Modules 21–60)
  - `run_batch_61_90(target_type, target_value)` — `modules/free_batch_61_90.py` (Modules 61–90)
  - `run_batch_91_120(target_type, target_value)` — `modules/free_batch_91_120.py` (Modules 91–120)
  - `run_batch_121_150(target_type, target_value)` — `modules/free_batch_121_150.py` (Modules 121–150)
  - `run_batch_151_185(target_type, target_value)` — `modules/free_batch_151_185.py` (Modules 151–185)
  - `run_batch_186_220(target_type, target_value)` — `modules/free_batch_186_220.py` (Modules 186–220)
  - `run_batch_221_270(target_type, target_value)` — `modules/free_batch_221_270.py` (Modules 221–270)
  - `run_batch_271_320(target_type, target_value)` — `modules/free_batch_271_320.py` (Modules 271–320)
  - `run_batch_321_370(target_type, target_value)` — `modules/free_batch_321_370.py` (Modules 321–370: Document/Artifact Forensics + Dark/Onion/Paste/Stealer Intel)
  - `run_batch_371_420(target_type, target_value)` — `modules/free_batch_371_420.py` (Modules 371–420: Indian Corporate/KYB OSINT + Attack Surface/Cloud/Network Recon)
  - `run_batch_421_470(target_type, target_value)` — `modules/free_batch_421_470.py` (Modules 421–470: Geospatial/Imagery/Aviation/Maritime GEOINT + Multi-Chain Crypto/Web3 Forensics)
  - `run_batch_471_520(target_type, target_value)` — `modules/free_batch_471_520.py` (Modules 471–520: Messaging/Gaming/Social Graph OSINT + Behavioral/Stylometry/Permutators/Offline Feeds)

## 3. Target-Type Routing Table (All 520 Modules)
| `target_type` | Routed Batches | Covered Capabilities |
|---|---|---|
| `email` | `01`, `121_150`, `271_320`, `321_370`, `471_520` | XposedOrNot, HudsonRock, Gravatar+vCard+Hash, MX/disposable, OpenPGP, Ubuntu PGP, EmailRep, npm/PyPI, breach/paste/gist/Telegram dorks, disposable blocklist & provider classify |
| `username` | `01`..`370`, `471_520` | Social, Dev, Gaming, Link-in-Bio, Bluesky/Mastodon/WebFinger, Steam XML, Lichess, Chess.com, Modrinth, Letterboxd, Duolingo, freeCodeCamp, Dev.to, Medium, HN, Lobsters `invited_by`, HudsonRock Stealers, PullPush Reddit, mutations |
| `domain` | `21_60`, `91_120`, `121_150`, `186_220`, `221_270`, `271_320`, `321_370`, `371_420`, `471_520` | RDAP/NIXI `.in`, SPF/DMARC/DKIM, Subdomain Takeover, Headers Grade, CORS, SSL Expiry, Favicon `mmh3`, Cloudflare Origin Hints, CMS/WP/Laravel/Django, `.git`/`.env`/Swagger/Actuator/GraphQL/Sourcemaps, URLhaus/ThreatFox, OpenPhish/PhishTank, Typosquat A-records, BuiltWith/Netcraft/SecurityHeaders dorks |
| `url` | `91_120`, `186_220`, `271_320`, `321_370`, `421_470` (+ `domain`) | PDF/OOXML metadata, `.onion` Tor probe, GraphQL, YouTube/Vimeo upload timestamp, media HTTP headers, reverse image/perceptual hashes + domain checks |
| `ip` / `port` | `21_60`, `91_120`, `186_220`, `221_270`, `321_370`, `371_420`, `471_520` | Shodan InternetDB (incl. K8s & Elastic), ARIN RDAP, AWS/GCP/CF CIDRs, Feodo, ThreatFox, Tor Exits, Spamhaus DROP, CINSscore, blocklist.de, Emerging Threats, GreenSnow, BGPView, RIPEstat |
| `asn` | `21_60`, `91_120`, `186_220`, `271_320`, `371_420` | BGPView Peers, RIPEstat Prefixes, RDAP Autnum, PeeringDB, RIPE Atlas Probes |
| `gstin` / `pan` / `ifsc` / `rto` | `371_420` | Indian GSTIN checksum+State+PAN decoder (`gstin`), PAN entity decoder (`pan`), Razorpay IFSC lookup (`ifsc`), Indian RTO decoder (`rto`) |
| `postal` | `121_150`, `271_320`, `371_420` | Zippopotam, India Post 6-digit PIN Code API |
| `cve` / `package` | `221_270` | CISA KEV, EPSS, CIRCL, NVD, GHSA, Ubuntu, Red Hat, Debian, Exploit-DB, Nuclei (`cve`); OSV.dev, PyPI, npm, Crates, RubyGems, Packagist, NuGet, Maven, Go Proxy, pub.dev, Hex.pm (`package`) |
| `crypto` | `21_60`, `121_150`, `186_220`, `271_320`, `421_470` | Multi-chain detect, ENS, Unstoppable, Space ID, Bonfida `.sol`, TON, POAP, Snapshot DAO, Safe Multisig, Eth/Base/OP/Arb/Polygon Blockscout, Mempool.space UTXOs & Common-Input Cluster, OFAC Crypto Sanctions, Chainabuse, XRP, NEAR, Sui, Aptos, Tron, Wallet Timezone Heatmap |
| `hash` | `186_220`, `221_270`, `321_370` | CIRCL Hashlookup, MalwareBazaar, HIBP Pwned Passwords range, SSLBL JA3, ThreatFox |
| `company` / `lei` | `21_60`..`471_520` | MCA/DIN, SEBI, RBI, IBBI, IndianKanoon, GeM, Startup India, GLEIF, SEC EDGAR, OpenSanctions, OFAC, ICIJ, Ransomware.live, KYB Table, Reverse WHOIS |
| `person` | `21_60`..`520` | OpenSanctions, OFAC, Interpol, ICIJ, LittleSis, MCA Director DIN, SEBI, IndianKanoon, Academic (OpenAlex/ORCID/arXiv), Wikidata, PGP, Strava |
| `location` / `mmsi` | `21_60`, `121_150`, `271_320`, `421_470` | OpenSky bbox, NASA EONET, USGS Quakes, Overpass CCTV/Masts, Wikivoyage, Timezonefinder, Nominatim Polygon, Mapillary/KartaView/Street View, Wikimedia Geo, Open-Meteo, Maritime MMSI MID (`mmsi`) |
| `icao24` / `callsign` / `aircraft` / `vin` / `phone` | `21_60`, `121_150`, `186_220`, `271_320`, `371_420`, `421_470` | OpenSky Live (`icao24`), ADSBdb, FCC Ham, FAA N-Number, NHTSA (`vin`), libphonenumber & Indian Telecom Series (`phone`) |
| `image_url` / `steam_id` / `discord_invite` / `snowflake` / `keyword` | `151_185`..`520` | EXIF + ELA + dHash/pHash/wHash + C2PA AI + QR/OCR + Reverse Image Pivots (`image_url`), Steam XML (`steam_id`), Discord/X Snowflakes (`snowflake`), CISA/Ahmia/Ransomware/CelesTrak (`keyword`) |

## 4. Universal Email Harvester (`modules/email_harvester.py`)
- Wired into `_run_deep_scan_job()` and `_run_dark_scan_job()` via `harvest_emails_everywhere()`, persisting verified emails and triggering recursive **Holehe + XposedOrNot + Hudson Rock + Gravatar + `run_deep_email_osint()`** pivots, while bubbling extracted `pivot_usernames` into handle pivots.

## 5. Deep Email & Phone Reconnaissance (`modules/email_phone_deep.py`)
- **Deep Email OSINT (`run_deep_email_osint(email)`)** — 10 modules (`check_protonmail_pks_timestamp`, `check_github_commit_email_search`, `check_github_user_email_search`, `check_microsoft_account_exists`, `check_spotify_email_registered`, `check_duolingo_email_registered`, `check_gravatar_full_profile`, `check_pgp_keyservers_email`, `check_email_dork_footprints`, `generate_email_username_pivots`). Wired into all `"email"` scans (`_scan_email`), Deep Scan email pivots, and `email_harvester.py` whenever a new email is discovered during username/domain scans.
- **Deep Phone OSINT (`run_deep_phone_osint(raw_phone)`)** — 8 modules (`check_phone_telecom_intel`, `check_telegram_phone_preview`, `check_whatsapp_clicktochat_meta`, `check_microsoft_phone_account`, `check_phone_format_dorks`, `check_tellows_caller_lookup`, `check_shouldianswer_lookup`, `check_whocallsme_lookup`). Wired into all `"phone"` scans (`_scan_phone`) alongside Ignorant, with `+`-prefixed and 10–15 digit phone auto-detection in `detect_identifier_type()` and `normalize_target_type()`.

## 6. Optional Local LM Studio Analyst & Q&A (`modules/lmstudio_analyst.py`)
- **Base URL**: `http://127.0.0.1:1234` (auto-detected via `GET /v1/models`, `timeout=2.5`; gracefully returns `available=False` when offline or no model is loaded).
- **Stage Completion Hook (`scanner.py`)**: `generate_optional_ai_brief(scan_results, target, about_data)` runs at the end of `SCAN`, `DEEP SCAN`, and `DARK SCAN`, attaching `ai_brief` to the dossier and `/api/status/<task_id>`.
- **Follow-Up Chat Endpoint (`app.py`)**: `POST /api/ai-chat` accepts `{"target": str, "scan_context": dict, "initial_brief": str, "messages": list[dict]}` and calls `chat_with_lmstudio_report(...)` against `POST http://127.0.0.1:1234/v1/chat/completions`.
- **UI Placement (`templates/index.html` + `static/js/app.js`)**: `#lmstudioAnalystSection` sits strictly **below** `#aboutBriefingSection` and remains `hidden` unless `ai_brief.available === true`.

## 7. Workstation Visualization, Vault FTS5 Search & B2B Exports
- **Interactive Entity Graph (`templates/index.html` + `static/js/app.js`)**: Cytoscape.js force-directed graph (`Target -> Pinned Cards -> Emails -> Domains -> Keywords -> Matches`) inside `#graphContainer` with node click **Pivot Scan** inspector and `#relationshipMap` SVG offline fallback.
- **24-Hour UTC Sleep-Clock Chart**: Chart.js 24-bin hourly UTC bar chart inside `#utcSleepClockBox` below `#aboutBriefingSection`.
- **SQLite FTS5 Vault Search (`storage/database.py` + `app.py`)**: `vault_fts` FTS5 virtual table indexed on save/notes/merge, exposed via `GET /api/vault-search?q=...` and header `Ctrl+K` quick-search bar.
- **Branded Hollowboat B2B Dossier (`GET /export/dossier/<scan_id>`)**: Generates a print-ready **HOLLOWBOAT INTELLIGENCE — KeryxOSINT Dossier** PDF (`?format=html` option) containing the Executive Risk Matrix, Pinned Anchor Evidence, LM Studio Summary, Chronological Timeline, Categorized Findings Table, and SHA-256 integrity hash.
- **STIX 2.1 Bundle Export (`GET /export/stix/<scan_id>`)**: Exports discovered IPs, domains, URLs, SHA-256 hashes, emails, and CVEs as a valid STIX 2.1 JSON `bundle`.
