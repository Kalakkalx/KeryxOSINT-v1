# KeryxOSINT

Made By Hollowboat

Run from the extracted project folder with Python 3.11.

```sh
python -m pip install -r requirements.txt
python app.py
```


KeryxOSINT is a powerful multi-vector Open Source Intelligence (OSINT) and digital footprint reconnaissance platform designed for local, privacy-first investigations. It requires **zero paid APIs**, running completely on open public records, cryptographic directories, and local analytical algorithms.

---

## 🚀 Key Intelligence Vectors (100% Free)

### 1. Git Commit Author Forensics ([git_forensics.py](git_forensics.py))
* Developers frequently hide their primary email address and real name from their public profiles.
* KeryxOSINT samples public Git events and parses raw Git commit author headers (`author: {name, email}`), extracting **hidden personal email addresses** and full real names directly from commit payloads.

### 2. Temporal Footprint & Timezone Modeling ([temporal.py](temporal.py))
* Aggregates activity timestamps across a 24-hour UTC timeline.
* Analyzes daily commit and event rhythms to infer the target's **probable physical timezone** (e.g., UTC-5 US East, UTC+1 Central Europe, UTC+5:30 IST) and detects their 7-hour contiguous **sleep cycle**.
* Renders an interactive 24-hour activity histogram directly in the dashboard.

### 3. Perceptual Image Hashing & Visual Fingerprints ([image_hasher.py](image_hasher.py))
* Uses Pillow to compute 64-bit difference hashes (`dHash`) of discovered profile pictures.
* Performs pairwise Hamming distance comparisons across all platforms.
* Cross-identifies matching avatars even if they have been resized, cropped, compressed, or filtered across different social accounts.

### 4. Certificate Transparency & Domain Footprint ([cert_transparency.py](cert_transparency.py))
* Automatically queries public Certificate Transparency logs (`crt.sh`) for any target domain or custom email domain.
* Discovers historical subdomains, mail servers, staging environments, and issuing certificate authorities.

### 5. Persistent Local SQLite Investigation Vault ([database.py](database.py))
* Moves away from volatile in-memory storage to a persistent local SQLite database (`KeryxOSINT.db`).
* Cases and dossiers are never lost on restart. Browse past investigations, search history, reload full dossiers with one click, and attach investigator notes and tags.

### 6. Forensic Integrity & Wayback Archiving ([forensics.py](forensics.py))
* Generates SHA-256 cryptographic hashes for every piece of discovered evidence and the total dossier payload.
* One-click integration with the Wayback Machine (`archive.org`) to preserve timestamped snapshots of profiles before targets take them down.

### 7. Telecom Line Type Intelligence & Messaging Presence ([telecom.py](telecom.py))
* Offline ITU numbering plan classification: accurately identifies **VoIP (Virtual Numbers)**, **Cellular (Mobile)**, and **Landlines**, flagging high-risk burner VoIP numbers.
* Live presence vectors for **WhatsApp** (click-to-chat portals), **Telegram** (public handle and dial resolution), **Skype** (public avatar CDN), and **Signal**.

### 8. Entity Resolution & Confidence Engine ([resolution.py](resolution.py))
* Evaluates handle exactness, display name token overlap, avatar similarity, and HTTP verification to assign calibrated confidence scores (`HIGH CONFIDENCE`, `PROBABLE MATCH`, `UNVERIFIED LEAD`).
* Clusters fragmented leads into a unified composite identity dossier.

### 9. Multi-Vector Email & Phone Reconnaissance
* **Email Discovery:** Concurrently scans 220+ email registration endpoints via `user-scanner` (native async) and 120+ password-recovery services via `holehe` (thread-isolated `trio` worker), extracting masked recovery emails and phone hints.
* **Phone Reconnaissance:** Executes non-OTP registration checks via `ignorant` (isolated `trio` runner) alongside carrier HLR dips and messaging presence.
* **Modular Custom Plugins (`modules/india_checks.py`):** Async plugin architecture for Indian platforms (Swiggy, Zomato, Truecaller, Jio, Razorpay) with anti-ban jitter (`0.4s–1.8s`) and rate-limit flagging.
* **Distributed Celery + Redis Workers:** Background queue pipeline with concurrency control (`--concurrency=4`), 24h Redis visited deduplication (`KeryxOSINT:visited:{scan_id}`), and recursion depth cap (`max_depth=2`).
* **Canonical URL Deduplication:** Normalizes all profile links (`normalize_profile_url`) and prevents duplicate cards via Redis sets (`KeryxOSINT:results:{scan_id}`), merging secondary engine tags (`Maigret + Holehe + User-Scanner`) and recovery hints into a unified card.
* **Relevance-Scored About Dossier:** Discards partial-string noise (e.g. IMDb movies or song collisions) using multi-token correlation checks, synthesizing concise summaries from confirmed profiles with confidence badges.
* **Proxy & Tor/WARP Support:** Configurable `KERYXOSINT_PROXY_URL` (`socks5h://...` or `http://...`) with `/api/proxy/status` health verification.

---

## 🖥️ Modernized Dashboard Interface
* **Glassmorphic Obsidian Dark Mode:** Tailored for security analysts with high contrast indicators.
* **Workspace Navigation:** Switch seamlessly between active live **Reconnaissance** and the **Investigation Vault**.
* **Visual Relationship Map:** Interactive SVG node-link graph mapping discovered accounts, pivot vectors, and confidence clusters.
* **Multi-Format Exports:** Export full dossiers in JSON, formatted Markdown, or printable forensic PDF reports (`Ctrl+P` / Print button).

---

## ⚡ Quickstart

### PDF Keyword Investigation
The dashboard also supports bounded PDF investigations. Open **Investigate a PDF with selected keywords**, upload a text-based PDF up to 15 MB and 100 pages, review the extracted keyword suggestions, and choose separate keyword sets for **SCAN**, **DEEP SCAN**, and **ADVANCED**. The selected terms are attached to the existing staged scanner and the uploaded PDF is held in memory rather than written to disk.

### Runtime Health
`GET /api/health` reports the local runtime mode, application version, data directory, source-derived collector count, and optional dependency availability. A healthy process does not imply that every external source is reachable; source telemetry in each investigation remains the authoritative record for per-source failures, rate limits, and blocks.

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. (Optional) Start Redis Server
```powershell
# If using local Redis (e.g., via Docker or Windows Redis service):
redis-server
```
*(Note: If Redis is offline, KeryxOSINT automatically falls back to thread-safe in-memory deduplication and local worker threads with zero crashes!)*

### 3. (Optional) Launch Celery Distributed Workers
```powershell
cd KeryxOSINT
celery -A celery_app.celery_app worker --loglevel=info --concurrency=4 -P solo
```

### 4. Start the KeryxOSINT Web Application
```powershell
cd KeryxOSINT
python app.py
```

Navigate to `http://127.0.0.1:5000` in your web browser.
