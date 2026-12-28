"""Deep, zero-API-key Email & Phone Number OSINT modules for KeryxOSINT.

Implements:
  - Part A: run_deep_email_osint(email: str) -> list[dict] (10 modules)
  - Part B: run_deep_phone_osint(raw_phone: str) -> list[dict] (8 modules)

All functions adhere strictly to MODULE_CONTRACT.md:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone as dt_timezone
import hashlib
import html
import random
import re
from typing import Any, Callable
from urllib.parse import quote, unquote, urlparse

import phonenumbers
from phonenumbers import PhoneNumberFormat, carrier, geocoder, phonenumberutil, timezone as pn_timezone

try:
    from modules.free_batch_01 import (
        DISPOSABLE_DOMAINS as _DISPOSABLE_DOMAINS,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_post,
    )
except ImportError:  # pragma: no cover - standalone fallback
    from free_batch_01 import (  # type: ignore
        DISPOSABLE_DOMAINS as _DISPOSABLE_DOMAINS,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_post,
    )


_DESKTOP_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
)

_PGP_ALGORITHMS: dict[int, str] = {
    1: "RSA (Encrypt or Sign)",
    2: "RSA Encrypt-Only",
    3: "RSA Sign-Only",
    16: "Elgamal",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    22: "EdDSA",
}

_GENERIC_EMAIL_PREFIXES: frozenset[str] = frozenset({
    "admin", "administrator", "support", "help", "info", "contact", "sales",
    "billing", "noreply", "no-reply", "donotreply", "mail", "hello", "team",
    "office", "hr", "jobs", "careers", "security", "abuse", "postmaster",
    "webmaster", "hostmaster", "privacy", "legal", "press", "media", "test",
})

_BOT_GATE_MARKERS: tuple[str, ...] = (
    "cf-turnstile", "g-recaptcha", "hcaptcha", "please verify you are a human",
    "enable javascript and cookies to continue", "attention required! | cloudflare",
    "unusual traffic from your computer",
)

_SEARCH_ENGINE_HOSTS: tuple[str, ...] = (
    "duckduckgo.com", "bing.com", "microsoft.com", "msn.com", "google.com", "w3.org",
)


def _desktop_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return realistic rotating desktop User-Agent headers."""
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_USER_AGENTS),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _is_bot_gated(text: str) -> bool:
    low = (text or "").lower()
    return any(marker in low for marker in _BOT_GATE_MARKERS)


def _strip_tags(raw_html: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw_html or ""))).strip()


def _parse_meta_tags(raw_html: str) -> dict[str, str]:
    """Extract meta property/name -> content pairs from HTML."""
    meta: dict[str, str] = {}
    for tag in re.findall(r"<meta\b[^>]+>", raw_html or "", re.IGNORECASE):
        key_m = re.search(r'(?:property|name)\s*=\s*["\']([^"\']+)["\']', tag, re.IGNORECASE)
        val_m = re.search(r'content\s*=\s*["\']([^"\']*)["\']', tag, re.IGNORECASE)
        if key_m and val_m:
            meta[key_m.group(1).strip().lower()] = html.unescape(val_m.group(1)).strip()
    return meta


def _parse_pgp_armor_info(armor_text: str) -> dict[str, Any]:
    """Decode RFC 4880 ASCII-armored PGP public key block for creation date, algo, fingerprint, and UIDs."""
    text = armor_text or ""
    m = re.search(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----",
        text,
        re.DOTALL,
    )
    if not m:
        return {}

    body_lines = m.group(1).splitlines()
    b64_lines: list[str] = []
    in_body = False
    for line in body_lines:
        stripped = line.strip()
        if not in_body:
            if stripped == "":
                in_body = True
            continue
        if stripped.startswith("="):  # CRC24 checksum line
            break
        if stripped:
            b64_lines.append(stripped)

    if not b64_lines:
        return {}

    b64_str = "".join(b64_lines)
    pad = (-len(b64_str)) % 4
    try:
        raw = base64.b64decode(b64_str + ("=" * pad), validate=False)
    except Exception:
        return {}

    info: dict[str, Any] = {"uids": []}
    idx = 0
    total = len(raw)
    while idx < total:
        b0 = raw[idx]
        if not (b0 & 0x80):
            break
        idx += 1
        if b0 & 0x40:
            # New packet format
            tag = b0 & 0x3F
            if idx >= total:
                break
            l0 = raw[idx]
            idx += 1
            if l0 < 192:
                pkt_len = l0
            elif l0 < 224:
                if idx >= total:
                    break
                pkt_len = ((l0 - 192) << 8) + raw[idx] + 192
                idx += 1
            elif l0 == 255:
                if idx + 4 > total:
                    break
                pkt_len = int.from_bytes(raw[idx:idx + 4], "big")
                idx += 4
            else:
                break  # Partial body length not expected on small public key packets
        else:
            # Old packet format
            tag = (b0 >> 2) & 0x0F
            ltype = b0 & 0x03
            if ltype == 0:
                if idx >= total:
                    break
                pkt_len = raw[idx]
                idx += 1
            elif ltype == 1:
                if idx + 2 > total:
                    break
                pkt_len = int.from_bytes(raw[idx:idx + 2], "big")
                idx += 2
            elif ltype == 2:
                if idx + 4 > total:
                    break
                pkt_len = int.from_bytes(raw[idx:idx + 4], "big")
                idx += 4
            else:
                pkt_len = total - idx

        if pkt_len < 0 or idx + pkt_len > total:
            break
        pkt = raw[idx:idx + pkt_len]
        idx += pkt_len

        if tag == 6 and "created_timestamp" not in info and len(pkt) >= 6:
            ver = pkt[0]
            ts = int.from_bytes(pkt[1:5], "big")
            algo_id = pkt[5] if ver == 4 else (pkt[7] if len(pkt) > 7 else 0)
            info["pgp_version"] = ver
            info["created_timestamp"] = ts
            try:
                info["created_at"] = datetime.fromtimestamp(ts, tz=dt_timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            except (OSError, OverflowError, ValueError):
                pass
            info["algorithm"] = _PGP_ALGORITHMS.get(algo_id, f"Algorithm {algo_id}")
            if ver == 4:
                fp_input = b"\x99" + len(pkt).to_bytes(2, "big") + pkt
                info["fingerprint"] = hashlib.sha1(fp_input).hexdigest().upper()
                info["key_id"] = info["fingerprint"][-16:]
                if algo_id in (1, 2, 3) and len(pkt) >= 8:
                    info["key_bits"] = int.from_bytes(pkt[6:8], "big")
        elif tag == 13 and pkt:
            uid = pkt.decode("utf-8", errors="ignore").strip()
            if uid and uid not in info["uids"]:
                info["uids"].append(uid)

    return info


def _search_duckduckgo_and_bing(dork_query: str) -> tuple[list[dict[str, str]], list[str]]:
    """Query DuckDuckGo HTML and Bing for exact-match dorks without CAPTCHA solving."""
    hits: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    errors: list[str] = []

    def _add_hit(title: str, raw_url: str, snippet: str, engine: str) -> None:
        url = html.unescape(raw_url).strip()
        if "uddg=" in url:
            um = re.search(r"uddg=([^&]+)", url)
            if um:
                url = unquote(um.group(1))
        if not url.startswith(("http://", "https://")):
            return
        host = (urlparse(url).netloc or "").lower()
        if not host or any(se in host for se in _SEARCH_ENGINE_HOSTS):
            return
        if url in seen_urls:
            return
        seen_urls.add(url)
        ext = "pdf" if ".pdf" in url.lower() else ("directory" if any(k in host for k in ("linkedin", "github", "gravatar", "yellowpages", "indiamart", "justdial", "truecaller")) else "web")
        hits.append({
            "title": _strip_tags(title)[:160] or host,
            "url": url,
            "domain": host,
            "snippet": _strip_tags(snippet)[:240],
            "source_engine": engine,
            "result_type": ext,
        })

    # 1. DuckDuckGo HTML endpoint
    ddg_resp, ddg_err, _ = safe_post(
        "https://html.duckduckgo.com/html/",
        data={"q": dork_query},
        headers=_desktop_headers({"Referer": "https://html.duckduckgo.com/"}),
        timeout=8,
    )
    if ddg_err or ddg_resp is None:
        errors.append(f"DDG: {ddg_err or 'no response'}")
    elif ddg_resp.status_code == 200 and not _is_bot_gated(ddg_resp.text):
        blocks = re.findall(
            r'<a[^>]*class=["\'][^"\']*result__a[^"\']*["\'][^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>(.*?)(?=<div[^>]*class=["\'][^"\']*result\b|$)',
            ddg_resp.text,
            re.DOTALL | re.IGNORECASE,
        )
        for href, title_html, tail in blocks[:12]:
            snip_m = re.search(r'class=["\'][^"\']*result__snippet[^"\']*["\'][^>]*>(.*?)</a>', tail, re.DOTALL | re.IGNORECASE)
            _add_hit(title_html, href, snip_m.group(1) if snip_m else "", "DuckDuckGo")
    elif ddg_resp is not None and ddg_resp.status_code in (403, 429):
        errors.append(f"DDG HTTP {ddg_resp.status_code}")

    # 2. Bing Search HTML fallback/supplement
    bing_resp, bing_err, _ = safe_get(
        "https://www.bing.com/search",
        params={"q": dork_query},
        headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}),
        timeout=8,
    )
    if bing_err or bing_resp is None:
        errors.append(f"Bing: {bing_err or 'no response'}")
    elif bing_resp.status_code == 200 and not _is_bot_gated(bing_resp.text):
        algo_blocks = re.findall(
            r'<li[^>]*class=["\'][^"\']*b_algo[^"\']*["\'][^>]*>(.*?)</li>',
            bing_resp.text,
            re.DOTALL | re.IGNORECASE,
        )
        for block in algo_blocks[:12]:
            link_m = re.search(r'<h2[^>]*>\s*<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', block, re.DOTALL | re.IGNORECASE)
            if not link_m:
                continue
            snip_m = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL | re.IGNORECASE)
            _add_hit(link_m.group(2), link_m.group(1), snip_m.group(1) if snip_m else "", "Bing")
    elif bing_resp is not None and bing_resp.status_code in (403, 429):
        errors.append(f"Bing HTTP {bing_resp.status_code}")

    return hits[:15], errors


def _parse_phone_components(raw_phone: str) -> tuple[phonenumbers.PhoneNumber | None, str, str, str]:
    """Parse phone number with default region IN (fallback US) into (PhoneNumber, e164, digits, national_digits)."""
    raw = (raw_phone or "").strip()
    if not raw:
        return None, "", "", ""
    cleaned = re.sub(r"[^\d+]", "", raw)
    if not cleaned:
        return None, "", "", ""

    parsed: phonenumbers.PhoneNumber | None = None
    try:
        if cleaned.startswith("+"):
            parsed = phonenumbers.parse(cleaned, None)
        else:
            for region in ("IN", "US", "GB"):
                try:
                    cand = phonenumbers.parse(cleaned, region)
                    if phonenumbers.is_valid_number(cand):
                        parsed = cand
                        break
                    if parsed is None and phonenumbers.is_possible_number(cand):
                        parsed = cand
                except phonenumbers.NumberParseException:
                    continue
            if parsed is None:
                parsed = phonenumbers.parse("+" + cleaned.lstrip("+"), None)
    except phonenumbers.NumberParseException:
        parsed = None

    if parsed is not None:
        e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
        digits = e164.lstrip("+")
        nat_digits = str(parsed.national_number)
        return parsed, e164, digits, nat_digits

    digits = cleaned.lstrip("+")
    e164 = "+" + digits
    nat_digits = digits[-10:] if len(digits) > 10 else digits
    return None, e164, digits, nat_digits


# =============================================================================
# PART A: DEEP EMAIL RECONNAISSANCE (10 Modules)
# =============================================================================

def check_protonmail_pks_timestamp(email: str) -> dict[str, Any]:
    """1. Query ProtonMail PKS API to verify Proton account existence and extract exact PGP creation timestamp."""
    mod, cat = "protonmail_pks_timestamp", "Email Existence & Crypto"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    endpoint = f"https://api.protonmail.ch/pks/lookup?op=get&search={quote(em, safe='')}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/plain, application/pgp-keys"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, em, data=meta, error=err)
    if resp.status_code == 404 or "No key found" in (resp.text or ""):
        return make_result(mod, cat, em, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, em, data=meta, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    if "-----BEGIN PGP PUBLIC KEY BLOCK-----" not in body:
        return make_result(mod, cat, em, found=False)

    pgp_info = _parse_pgp_armor_info(body)
    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=endpoint,
        data={
            "proton_account_verified": True,
            "created_at": pgp_info.get("created_at"),
            "created_timestamp": pgp_info.get("created_timestamp"),
            "key_type": pgp_info.get("algorithm"),
            "key_bits": pgp_info.get("key_bits"),
            "fingerprint": pgp_info.get("fingerprint"),
            "key_id": pgp_info.get("key_id"),
            "uids": pgp_info.get("uids") or [em],
        },
    )


def check_github_commit_email_search(email: str) -> dict[str, Any]:
    """2. Search public GitHub commits authored by an email to extract handles, repos, and commit dates."""
    mod, cat = "github_commit_email_search", "Developer Forensics"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    endpoint = "https://api.github.com/search/commits"
    resp, err, meta = safe_get(
        endpoint,
        params={"q": f"author-email:{em}", "per_page": 10},
        headers=_desktop_headers({"Accept": "application/vnd.github.cloak-preview+json"}),
        timeout=8,
    )
    if err or resp is None:
        return make_result(mod, cat, em, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, em, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, em, error=j_err or "Invalid JSON")

    items = payload.get("items") or []
    total = int(payload.get("total_count") or 0)
    if total == 0 or not items:
        return make_result(mod, cat, em, found=False)

    pivot_usernames: list[str] = []
    repos: list[str] = []
    commit_dates: list[str] = []
    commits: list[dict[str, Any]] = []
    for item in items[:10]:
        if not isinstance(item, dict):
            continue
        author = item.get("author") or {}
        committer = item.get("committer") or {}
        for acct in (author, committer):
            login = (acct.get("login") or "").strip() if isinstance(acct, dict) else ""
            if login and login not in pivot_usernames:
                pivot_usernames.append(login)
        repo_full = ((item.get("repository") or {}).get("full_name")) or ""
        if repo_full and repo_full not in repos:
            repos.append(repo_full)
        commit_obj = item.get("commit") or {}
        c_date = ((commit_obj.get("author") or {}).get("date")) or ""
        if c_date:
            commit_dates.append(c_date)
        commits.append({
            "sha": (item.get("sha") or "")[:12],
            "repo": repo_full,
            "date": c_date,
            "url": item.get("html_url"),
            "author_login": author.get("login") if isinstance(author, dict) else None,
        })

    first_login = pivot_usernames[0] if pivot_usernames else ""
    url = f"https://github.com/{quote(first_login, safe='')}" if first_login else f"https://github.com/search?q={quote(em, safe='')}&type=commits"
    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=url,
        data={
            "total_commits": total,
            "usernames": pivot_usernames,
            "pivot_usernames": pivot_usernames,
            "repositories": repos[:10],
            "commit_dates": commit_dates[:10],
            "commits": commits,
        },
    )


def check_github_user_email_search(email: str) -> dict[str, Any]:
    """3. Search GitHub user directory using {email}+in:email."""
    mod, cat = "github_user_email_search", "Developer Forensics"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    resp, err, meta = safe_get(
        f"https://api.github.com/search/users?q={quote(em, safe='')}+in:email",
        headers=_desktop_headers({"Accept": "application/vnd.github+json"}),
        timeout=8,
    )
    if err or resp is None:
        return make_result(mod, cat, em, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, em, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, em, error=j_err or "Invalid JSON")

    items = payload.get("items") or []
    if not payload.get("total_count") or not items:
        return make_result(mod, cat, em, found=False)

    users = [
        {
            "login": u.get("login"),
            "id": u.get("id"),
            "type": u.get("type"),
            "html_url": u.get("html_url"),
            "avatar_url": u.get("avatar_url"),
        }
        for u in items[:5]
        if isinstance(u, dict) and u.get("login")
    ]
    if not users:
        return make_result(mod, cat, em, found=False)

    logins = [u["login"] for u in users]
    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=users[0].get("html_url"),
        data={
            "total_count": payload.get("total_count"),
            "username": logins[0],
            "pivot_usernames": logins,
            "avatar_url": users[0].get("avatar_url"),
            "users": users,
        },
    )


def check_microsoft_account_exists(identifier: str) -> dict[str, Any]:
    """4. Check active Microsoft / Skype / Xbox account via GetCredentialType (email or E.164 phone)."""
    mod, cat = "microsoft_account_exists", "Account Existence"
    ident = (identifier or "").strip()
    if not ident:
        return make_result(mod, cat, ident, error="Empty identifier")

    endpoint = "https://login.live.com/GetCredentialType.srf"
    resp, err, meta = safe_post(
        endpoint,
        json_body={"Username": ident},
        headers=_desktop_headers({"Accept": "application/json", "Content-Type": "application/json"}),
        timeout=8,
    )
    if err or resp is None:
        return make_result(mod, cat, ident, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, ident, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, ident, error=j_err or "Invalid JSON")

    if int(payload.get("ThrottleStatus") or 0) == 1:
        return make_result(mod, cat, ident, data={"rate_limited": True, "http_status": 429}, error="Microsoft throttled lookup")

    exists_code = payload.get("IfExistsResult")
    if exists_code != 0:
        return make_result(mod, cat, ident, found=False, data={"if_exists_result": exists_code})

    creds = payload.get("Credentials") if isinstance(payload.get("Credentials"), dict) else {}
    return make_result(
        mod,
        cat,
        ident,
        found=True,
        url="https://login.live.com/",
        data={
            "if_exists_result": 0,
            "account_ecosystem": "Microsoft / Skype / Xbox Live",
            "has_password": bool(creds.get("HasPassword")),
            "has_remote_ngc": bool(creds.get("HasRemoteNGC")),
            "federation_brand": creds.get("FederationBrandName"),
            "is_managed": payload.get("IsManaged"),
        },
    )


def check_spotify_email_registered(email: str) -> dict[str, Any]:
    """5. Check Spotify signup validation endpoint (status == 20 => already registered)."""
    mod, cat = "spotify_email_registered", "Registered Account"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    endpoint = f"https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email={quote(em, safe='')}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, em, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, em, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, em, error=j_err or "Invalid JSON")

    status_val = payload.get("status")
    if status_val == 20:
        return make_result(
            mod,
            cat,
            em,
            found=True,
            url="https://open.spotify.com/",
            data={"registered": True, "spotify_status": 20, "errors": payload.get("errors")},
        )
    return make_result(mod, cat, em, found=False, data={"registered": False, "spotify_status": status_val})


def check_duolingo_email_registered(email: str) -> dict[str, Any]:
    """6. Check Duolingo public user API by email to retrieve username, name, streak, and bio."""
    mod, cat = "duolingo_email_registered", "Registered Account"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    endpoint = f"https://www.duolingo.com/2017-06-30/users?email={quote(em, safe='')}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, em, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, em, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code == 404:
        return make_result(mod, cat, em, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, em, error=j_err or "Invalid JSON")

    users = payload.get("users") or []
    if not users or not isinstance(users[0], dict):
        return make_result(mod, cat, em, found=False)

    u = users[0]
    uname = (u.get("username") or "").strip()
    pic = (u.get("picture") or "").strip()
    if pic.startswith("//"):
        pic = "https:" + pic
    if pic and not pic.endswith(("/xlarge", "/large", "/medium")):
        pic = pic.rstrip("/") + "/xlarge"
    prof_url = f"https://www.duolingo.com/profile/{quote(uname, safe='')}" if uname else "https://www.duolingo.com/"

    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=prof_url,
        data={
            "username": uname or None,
            "fullname": u.get("name") or None,
            "streak": u.get("streak"),
            "bio": u.get("bio") or None,
            "total_xp": u.get("totalXp"),
            "learning_language": u.get("learningLanguage"),
            "creation_date": u.get("creationDate"),
            "user_id": u.get("id"),
            "avatar_url": pic or None,
            "pivot_usernames": [uname] if uname else [],
        },
    )


def _parse_vcard(vcf_text: str) -> dict[str, Any]:
    """Parse key identity fields from an RFC 6350/2426 vCard."""
    if not vcf_text or "BEGIN:VCARD" not in vcf_text.upper():
        return {}
    unfolded = re.sub(r"\r?\n[ \t]", "", vcf_text)
    parsed: dict[str, Any] = {"urls": [], "emails": []}
    for raw_line in unfolded.splitlines():
        line = raw_line.strip()
        if ":" not in line:
            continue
        key_part, val = line.split(":", 1)
        prop = key_part.split(";", 1)[0].upper()
        val_clean = val.replace("\\n", " ").replace("\\,", ",").strip()
        if not val_clean:
            continue
        if prop == "FN":
            parsed["fn"] = val_clean
        elif prop == "NICKNAME":
            parsed["nickname"] = val_clean
        elif prop == "ORG":
            parsed["org"] = val_clean.rstrip(";")
        elif prop == "TITLE":
            parsed["title"] = val_clean
        elif prop == "NOTE":
            parsed["note"] = val_clean
        elif prop == "ADR":
            parts = [p.strip() for p in val_clean.split(";") if p.strip()]
            if parts:
                parsed["address"] = ", ".join(parts)
        elif prop == "URL" and val_clean not in parsed["urls"]:
            parsed["urls"].append(val_clean)
        elif prop == "EMAIL" and val_clean not in parsed["emails"]:
            parsed["emails"].append(val_clean)
    return parsed


def check_gravatar_full_profile(email: str) -> dict[str, Any]:
    """7. Fetch both Gravatar JSON and vCard (.vcf) to extract name, location, verified accounts, and avatar."""
    mod, cat = "gravatar_full_profile", "Profile & Avatar"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    md5_hash = hashlib.md5(em.encode("utf-8")).hexdigest()
    json_url = f"https://en.gravatar.com/{md5_hash}.json"
    vcf_url = f"https://en.gravatar.com/{md5_hash}.vcf"

    j_resp, j_err, j_meta = safe_get(json_url, headers=_desktop_headers({"Accept": "application/json"}), timeout=8)
    v_resp, _, _ = safe_get(vcf_url, headers=_desktop_headers({"Accept": "text/vcard, text/x-vcard, */*"}), timeout=8)

    entry: dict[str, Any] = {}
    if not j_err and j_resp is not None and j_resp.status_code == 200:
        payload, p_err = safe_json(j_resp)
        if not p_err and isinstance(payload, dict) and isinstance(payload.get("entry"), list) and payload["entry"]:
            entry = payload["entry"][0] if isinstance(payload["entry"][0], dict) else {}

    vcard: dict[str, Any] = {}
    if v_resp is not None and v_resp.status_code == 200:
        vcard = _parse_vcard(v_resp.text)

    if not entry and not vcard:
        if j_err and not vcard:
            return make_result(mod, cat, em, data=j_meta, error=j_err)
        return make_result(mod, cat, em, found=False)

    verified_accounts: list[dict[str, Any]] = []
    pivot_usernames: list[str] = []
    pref_user = (entry.get("preferredUsername") or vcard.get("nickname") or "").strip()
    if pref_user:
        pivot_usernames.append(pref_user)

    for acct in entry.get("accounts") or []:
        if not isinstance(acct, dict):
            continue
        verified_accounts.append({
            "service": acct.get("shortname") or acct.get("domain"),
            "username": acct.get("username") or acct.get("display"),
            "url": acct.get("url"),
            "verified": acct.get("verified"),
        })
        cand = (acct.get("username") or "").strip()
        if cand and cand not in pivot_usernames:
            pivot_usernames.append(cand)

    avatar_url = entry.get("thumbnailUrl") or f"https://www.gravatar.com/avatar/{md5_hash}?d=404&s=400"
    profile_url = entry.get("profileUrl") or f"https://gravatar.com/{pref_user or md5_hash}"

    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=profile_url,
        data={
            "md5": md5_hash,
            "display_name": entry.get("displayName") or vcard.get("fn"),
            "username": pref_user or None,
            "location": entry.get("currentLocation") or vcard.get("address"),
            "bio": entry.get("aboutMe") or vcard.get("note"),
            "organization": vcard.get("org"),
            "title": vcard.get("title"),
            "avatar_url": avatar_url,
            "verified_accounts": verified_accounts,
            "urls": list(dict.fromkeys([*(u.get("value") for u in entry.get("urls") or [] if isinstance(u, dict) and u.get("value")), *vcard.get("urls", [])])),
            "pivot_usernames": pivot_usernames,
            "vcf_url": vcf_url if vcard else None,
        },
    )


def check_pgp_keyservers_email(email: str) -> dict[str, Any]:
    """8. Query Ubuntu PKS and OpenPGP.org VKS for PGP fingerprints and linked UIDs."""
    mod, cat = "pgp_keyservers_email", "Cryptographic Identity"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    ubuntu_url = f"https://keyserver.ubuntu.com/pks/lookup?search={quote(em, safe='')}&op=index&options=mr"
    openpgp_url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(em, safe='')}"

    u_resp, u_err, _ = safe_get(ubuntu_url, headers=_desktop_headers(), timeout=8)
    o_resp, o_err, _ = safe_get(openpgp_url, headers=_desktop_headers(), timeout=8)

    fingerprints: list[str] = []
    uids: list[str] = []
    key_dates: list[str] = []
    matched_servers: list[str] = []

    if not u_err and u_resp is not None and u_resp.status_code == 200 and "pub:" in (u_resp.text or ""):
        matched_servers.append("keyserver.ubuntu.com")
        for line in u_resp.text.splitlines():
            if line.startswith("pub:"):
                parts = line.split(":")
                if len(parts) >= 5:
                    if parts[1] and parts[1] not in fingerprints:
                        fingerprints.append(parts[1])
                    if parts[4].isdigit():
                        try:
                            dt_str = datetime.fromtimestamp(int(parts[4]), tz=dt_timezone.utc).strftime("%Y-%m-%d")
                            if dt_str not in key_dates:
                                key_dates.append(dt_str)
                        except (OSError, OverflowError, ValueError):
                            pass
            elif line.startswith("uid:"):
                parts = line.split(":")
                if len(parts) >= 2 and parts[1]:
                    uid_dec = unquote(parts[1]).strip()
                    if uid_dec and uid_dec not in uids:
                        uids.append(uid_dec)

    if not o_err and o_resp is not None and o_resp.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in (o_resp.text or ""):
        matched_servers.append("keys.openpgp.org")
        pgp_info = _parse_pgp_armor_info(o_resp.text)
        if pgp_info.get("fingerprint") and pgp_info["fingerprint"] not in fingerprints:
            fingerprints.append(pgp_info["fingerprint"])
        if pgp_info.get("created_at"):
            d_only = str(pgp_info["created_at"])[:10]
            if d_only not in key_dates:
                key_dates.append(d_only)
        for uid_val in pgp_info.get("uids") or []:
            if uid_val not in uids:
                uids.append(uid_val)

    if not matched_servers:
        if u_err and o_err:
            return make_result(mod, cat, em, error=f"Ubuntu: {u_err}; OpenPGP: {o_err}")
        return make_result(mod, cat, em, found=False)

    linked_emails = list(dict.fromkeys(
        m.lower() for uid in uids for m in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", uid)
    ))
    primary_url = openpgp_url if "keys.openpgp.org" in matched_servers else f"https://keyserver.ubuntu.com/pks/lookup?search={quote(em, safe='')}&op=vindex"
    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=primary_url,
        data={
            "keyservers": matched_servers,
            "fingerprints": fingerprints[:10],
            "uids": uids[:15],
            "linked_emails": linked_emails,
            "key_creation_dates": key_dates[:10],
        },
    )


def check_email_dork_footprints(email: str) -> dict[str, Any]:
    """9. Query DuckDuckGo HTML and Bing for quoted email mentions across resumes, PDFs, forums, and directories."""
    mod, cat = "email_dork_footprints", "Web Footprint & Dorks"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    hits, errs = _search_duckduckgo_and_bing(f'"{em}"')
    if not hits:
        if errs and len(errs) == 2:
            return make_result(mod, cat, em, error="; ".join(errs))
        return make_result(mod, cat, em, found=False)

    pdfs = [h["url"] for h in hits if h.get("result_type") == "pdf"]
    return make_result(
        mod,
        cat,
        em,
        found=True,
        url=hits[0]["url"],
        data={
            "hit_count": len(hits),
            "pdf_count": len(pdfs),
            "pdf_urls": pdfs[:5],
            "results": hits[:10],
            "search_query": f'"{em}"',
        },
    )


def generate_email_username_pivots(email: str) -> dict[str, Any]:
    """10. Extract candidate pivot usernames from email local-part and validate MX / disposable status."""
    mod, cat = "email_username_pivots", "Pivot Intelligence"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(mod, cat, em, error="Invalid email")

    local_part, domain = em.split("@", 1)
    base_local = local_part.split("+", 1)[0].strip()

    mx_records, mx_err = resolve_dns_records(domain, "MX")
    mx_valid = bool(mx_records)
    disposable = domain in _DISPOSABLE_DOMAINS

    candidates: list[str] = []
    if base_local and base_local not in _GENERIC_EMAIL_PREFIXES and len(base_local) >= 3:
        candidates.append(base_local)
        collapsed = re.sub(r"[._-]+", "", base_local)
        if collapsed and len(collapsed) >= 3 and collapsed not in candidates:
            candidates.append(collapsed)
        if "." in base_local:
            under = base_local.replace(".", "_")
            if under not in candidates:
                candidates.append(under)
        no_trailing_nums = re.sub(r"\d{1,4}$", "", base_local).strip("._-")
        if no_trailing_nums and len(no_trailing_nums) >= 4 and no_trailing_nums not in candidates:
            candidates.append(no_trailing_nums)
        no_num_collapsed = re.sub(r"[._-]+", "", no_trailing_nums)
        if no_num_collapsed and len(no_num_collapsed) >= 4 and no_num_collapsed not in candidates:
            candidates.append(no_num_collapsed)

    pivots_out = candidates[:5]
    if not pivots_out and not mx_valid:
        return make_result(mod, cat, em, found=False, error=mx_err)

    return make_result(
        mod,
        cat,
        em,
        found=bool(pivots_out),
        url=f"https://github.com/search?q={quote(pivots_out[0], safe='')}&type=users" if pivots_out else None,
        data={
            "local_part": local_part,
            "domain": domain,
            "mx_valid": mx_valid,
            "mx_records": mx_records[:5],
            "disposable_domain": disposable,
            "pivot_usernames": pivots_out,
        },
        error=mx_err if not mx_valid else None,
    )


EMAIL_DEEP_CHECKS: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_protonmail_pks_timestamp,
    check_github_commit_email_search,
    check_github_user_email_search,
    check_microsoft_account_exists,
    check_spotify_email_registered,
    check_duolingo_email_registered,
    check_gravatar_full_profile,
    check_pgp_keyservers_email,
    check_email_dork_footprints,
    generate_email_username_pivots,
)


def run_deep_email_osint(email: str, priority_keywords: list[str] | None = None) -> list[dict[str, Any]]:
    """Run all 10 deep Email OSINT checks concurrently, prioritizing pinned keyword dorks first."""
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return []

    raw_results: list[dict[str, Any]] = []
    kws = [str(k).strip() for k in (priority_keywords or []) if str(k).strip()][:3]
    if kws:
        kw_clause = " OR ".join(f'"{k}"' for k in kws)
        p_query = f'"{em}" ({kw_clause})'
        p_hits, p_errs = _search_duckduckgo_and_bing(p_query)
        if p_hits:
            raw_results.append(make_result(
                "email_dork_footprints",
                "Web Footprint & Dorks",
                em,
                found=True,
                url=p_hits[0]["url"],
                data={
                    "hit_count": len(p_hits),
                    "priority_dork": True,
                    "priority_keywords": kws,
                    "search_query": p_query,
                    "results": p_hits[:10],
                },
            ))
        elif p_errs:
            raw_results.append(make_result("email_dork_footprints", "Web Footprint & Dorks", em, data={"priority_dork": True}, error="; ".join(p_errs)))

    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, em): fn.__name__ for fn in EMAIL_DEEP_CHECKS}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    raw_results.append(res)
            except Exception as exc:
                raw_results.append(make_result(fn_name, "Error", em, error=str(exc)))

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str | None]] = set()
    for item in raw_results:
        key = (str(item.get("module")), str(item.get("identifier")), item.get("url"))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


# =============================================================================
# PART B: DEEP PHONE NUMBER RECONNAISSANCE (8 Modules)
# =============================================================================

_LINE_TYPE_LABELS: dict[int, str] = {
    phonenumberutil.PhoneNumberType.MOBILE: "MOBILE",
    phonenumberutil.PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    phonenumberutil.PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    phonenumberutil.PhoneNumberType.VOIP: "VOIP",
    phonenumberutil.PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    phonenumberutil.PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    phonenumberutil.PhoneNumberType.SHARED_COST: "SHARED_COST",
    phonenumberutil.PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    phonenumberutil.PhoneNumberType.PAGER: "PAGER",
    phonenumberutil.PhoneNumberType.UAN: "UAN",
    phonenumberutil.PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    phonenumberutil.PhoneNumberType.UNKNOWN: "UNKNOWN",
}


def check_phone_telecom_intel(raw_phone: str) -> dict[str, Any]:
    """1. Parse telecom metadata (E.164, formats, carrier, region, line type, timezones) via phonenumbers."""
    mod, cat = "phone_telecom_intel", "Telecom Intelligence"
    parsed, e164, _, nat_digits = _parse_phone_components(raw_phone)
    if parsed is None:
        return make_result(mod, cat, (raw_phone or "").strip(), error="Unparseable phone number")

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)
    if not is_valid and not is_possible:
        return make_result(mod, cat, e164 or raw_phone, found=False)

    num_type = phonenumberutil.number_type(parsed)
    line_type = _LINE_TYPE_LABELS.get(num_type, "UNKNOWN")
    carrier_name = carrier.name_for_number(parsed, "en") or ""
    geo_region = geocoder.description_for_number(parsed, "en") or ""
    country_region = phonenumbers.region_code_for_number(parsed) or ""
    tz_list = list(pn_timezone.time_zones_for_number(parsed) or ())

    return make_result(
        mod,
        cat,
        e164,
        found=True,
        url=None,
        data={
            "e164": e164,
            "international": phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL),
            "national_digits": nat_digits,
            "country_calling_code": f"+{parsed.country_code}",
            "country_iso": country_region or None,
            "region": geo_region or None,
            "carrier": carrier_name or "Unknown",
            "line_type": line_type,
            "timezones": tz_list,
            "is_valid": is_valid,
            "is_possible": is_possible,
        },
    )


def check_telegram_phone_preview(e164_phone: str) -> dict[str, Any]:
    """2. Inspect https://t.me/+{digits} preview card for public Telegram profile/name/photo."""
    mod, cat = "telegram_phone_preview", "Phone Messaging & Account"
    _, e164, digits, _ = _parse_phone_components(e164_phone)
    if not digits:
        return make_result(mod, cat, e164_phone, error="Invalid phone number")

    endpoint = f"https://t.me/+{digits}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, e164, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, e164, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, e164, data=meta, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    title_m = re.search(r'<div[^>]*class=["\'][^"\']*tgme_page_title[^"\']*["\'][^>]*>(.*?)</div>', body, re.DOTALL | re.IGNORECASE)
    extra_m = re.search(r'<div[^>]*class=["\'][^"\']*tgme_page_extra[^"\']*["\'][^>]*>(.*?)</div>', body, re.DOTALL | re.IGNORECASE)
    desc_m = re.search(r'<div[^>]*class=["\'][^"\']*tgme_page_description[^"\']*["\'][^>]*>(.*?)</div>', body, re.DOTALL | re.IGNORECASE)
    photo_m = re.search(r'<img[^>]*class=["\'][^"\']*tgme_page_photo_image[^"\']*["\'][^>]*src=["\']([^"\']+)["\']', body, re.DOTALL | re.IGNORECASE)

    pg_title = _strip_tags(title_m.group(1)) if title_m else ""
    pg_extra = _strip_tags(extra_m.group(1)) if extra_m else ""
    pg_desc = _strip_tags(desc_m.group(1)) if desc_m else ""
    pg_photo = html.unescape(photo_m.group(1)).strip() if photo_m else ""

    title_digits = re.sub(r"[^\d]", "", pg_title)
    is_generic_title = (
        not pg_title
        or pg_title in (f"+{digits}", "Telegram", "Telegram Messenger", "Telegram: Contact")
        or pg_title.lower().startswith(("chat with +", "contact +"))
        or (title_digits == digits and len(pg_title) <= len(digits) + 20)
    )
    generic_desc = pg_desc.lower().startswith("if you have telegram, you can contact") and is_generic_title
    is_real_profile = bool(
        (not is_generic_title and not generic_desc)
        or (pg_extra and "@" in pg_extra)
        or pg_photo
    )
    if not is_real_profile:
        return make_result(mod, cat, e164, found=False)

    pivot_usernames = [u.lstrip("@") for u in re.findall(r"@[A-Za-z0-9_]{3,32}", f"{pg_extra} {pg_desc}")]
    return make_result(
        mod,
        cat,
        e164,
        found=True,
        url=endpoint,
        data={
            "display_name": pg_title or None,
            "extra": pg_extra or None,
            "bio": pg_desc or None,
            "avatar_url": pg_photo or None,
            "pivot_usernames": list(dict.fromkeys(pivot_usernames)),
        },
    )


def check_whatsapp_clicktochat_meta(e164_phone: str) -> dict[str, Any]:
    """3. Inspect WhatsApp Click-to-Chat OpenGraph metadata for public business/profile details."""
    mod, cat = "whatsapp_clicktochat_meta", "Phone Messaging & Account"
    _, e164, digits, _ = _parse_phone_components(e164_phone)
    if not digits:
        return make_result(mod, cat, e164_phone, error="Invalid phone number")

    endpoint = f"https://api.whatsapp.com/send/?phone={digits}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, e164, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, e164, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(mod, cat, e164, data=meta, error=f"HTTP {resp.status_code}")

    og = _parse_meta_tags(resp.text)
    og_title = og.get("og:title", "")
    og_desc = og.get("og:description", "")
    og_image = og.get("og:image", "")
    og_desc_norm = re.sub(r"\s+", " ", og_desc).lower().strip()

    is_generic_title = og_title in ("", "Share on WhatsApp", "WhatsApp", "Chat on WhatsApp")
    is_generic_desc = (
        not og_desc_norm
        or "more than 2 billion people" in og_desc_norm
        or "whatsapp messenger:" in og_desc_norm
        or og_desc_norm.startswith("whatsapp:")
        or og_desc_norm == "business account"
    )
    is_generic_img = not og_image or "static.whatsapp.net" in og_image.lower()

    if is_generic_title and is_generic_desc and is_generic_img:
        return make_result(mod, cat, e164, found=False)

    return make_result(
        mod,
        cat,
        e164,
        found=True,
        url=endpoint,
        data={
            "og_title": og_title or None,
            "og_description": og_desc or None,
            "avatar_url": None if is_generic_img else og_image,
        },
    )


def check_microsoft_phone_account(e164_phone: str) -> dict[str, Any]:
    """4. Check Microsoft/Skype account linkage using an E.164 phone number."""
    mod, cat = "microsoft_phone_account", "Phone Messaging & Account"
    _, e164, _, _ = _parse_phone_components(e164_phone)
    if not e164:
        return make_result(mod, cat, e164_phone, error="Invalid phone number")

    res = check_microsoft_account_exists(e164)
    return make_result(
        mod,
        cat,
        e164,
        found=bool(res.get("found")),
        url=res.get("url"),
        data={**res.get("data", {}), "phone_e164": e164},
        error=res.get("error"),
    )


def check_phone_format_dorks(raw_phone: str) -> dict[str, Any]:
    """5. Generate 5-6 regional formatting permutations and query DDG/Bing for public mentions."""
    mod, cat = "phone_format_dorks", "Phone Web Footprint"
    parsed, e164, digits, nat_digits = _parse_phone_components(raw_phone)
    if not digits:
        return make_result(mod, cat, raw_phone, error="Invalid phone number")

    formats: list[str] = []
    if e164:
        formats.append(e164)
    if parsed is not None:
        intl = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
        nat = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
        for cand in (intl, f"+{parsed.country_code} {nat_digits}", nat, f"0{nat_digits}", nat_digits):
            if cand and cand not in formats:
                formats.append(cand)
    else:
        for cand in (digits, f"0{nat_digits}", nat_digits):
            if cand and cand not in formats:
                formats.append(cand)

    if len(nat_digits) == 10 and f"{nat_digits[:5]}-{nat_digits[5:]}" not in formats:
        formats.append(f"{nat_digits[:5]}-{nat_digits[5:]}")
    if len(nat_digits) == 10 and f"{nat_digits[:3]}-{nat_digits[3:6]}-{nat_digits[6:]}" not in formats:
        formats.append(f"{nat_digits[:3]}-{nat_digits[3:6]}-{nat_digits[6:]}")

    selected_formats = formats[:6]
    or_query = " OR ".join(f'"{fmt}"' for fmt in selected_formats)
    hits, errs = _search_duckduckgo_and_bing(or_query)
    if not hits:
        if errs and len(errs) == 2:
            return make_result(mod, cat, e164 or raw_phone, data={"formats": selected_formats}, error="; ".join(errs))
        return make_result(mod, cat, e164 or raw_phone, found=False, data={"formats": selected_formats})

    return make_result(
        mod,
        cat,
        e164 or raw_phone,
        found=True,
        url=hits[0]["url"],
        data={
            "formats_searched": selected_formats,
            "search_query": or_query,
            "hit_count": len(hits),
            "results": hits[:10],
        },
    )


def check_tellows_caller_lookup(e164_phone: str) -> dict[str, Any]:
    """6. Check Tellows public caller reputation page for score, comments, and caller category."""
    mod, cat = "tellows_caller_lookup", "Phone Spam & Caller ID"
    _, e164, digits, _ = _parse_phone_components(e164_phone)
    if not digits:
        return make_result(mod, cat, e164_phone, error="Invalid phone number")

    endpoint = f"https://www.tellows.com/num/{digits}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, e164, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, e164, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code == 404:
        return make_result(mod, cat, e164, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, e164, data=meta, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    if _is_bot_gated(body):
        return make_result(mod, cat, e164, data={"rate_limited": True}, error="Cloudflare/bot gate on Tellows")

    score_m = re.search(r'(?:tellows\s*Score|scoreimage)[^>]*?(\b[1-9]\b)', body, re.IGNORECASE)
    ratings_m = re.search(r'(\d+)\s*(?:Ratings?|Bewertungen|Comments?)', body, re.IGNORECASE)
    caller_m = re.search(r'Caller\s*types?\s*:?\s*</[^>]+>\s*<[^>]+>([^<]+)<', body, re.IGNORECASE)

    score_val = int(score_m.group(1)) if score_m else None
    ratings_cnt = int(ratings_m.group(1)) if ratings_m else 0
    caller_type = _strip_tags(caller_m.group(1)) if caller_m else None

    if ratings_cnt <= 0 and not caller_type:
        return make_result(mod, cat, e164, found=False)

    return make_result(
        mod,
        cat,
        e164,
        found=True,
        url=endpoint,
        data={
            "tellows_score": score_val,
            "ratings_count": ratings_cnt,
            "caller_type": caller_type,
        },
    )


def check_shouldianswer_lookup(e164_phone: str) -> dict[str, Any]:
    """7. Check ShouldIAnswer community reputation page for rating and caller reviews."""
    mod, cat = "shouldianswer_lookup", "Phone Spam & Caller ID"
    _, e164, digits, _ = _parse_phone_components(e164_phone)
    if not digits:
        return make_result(mod, cat, e164_phone, error="Invalid phone number")

    endpoint = f"https://www.shouldianswer.com/phone-number/{digits}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, e164, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, e164, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code == 404:
        return make_result(mod, cat, e164, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, e164, data=meta, error=f"HTTP {resp.status_code}")

    body = re.sub(r"<script\b[^>]*>.*?</script>", " ", resp.text or "", flags=re.DOTALL | re.IGNORECASE)
    if _is_bot_gated(body):
        return make_result(mod, cat, e164, data={"rate_limited": True}, error="Bot gate on ShouldIAnswer")

    rating_m = re.search(r'<span[^>]*class=["\'][^"\']*score[^"\']*["\'][^>]*>(.*?)</span>', body, re.DOTALL | re.IGNORECASE)
    if not rating_m:
        rating_m = re.search(r'\b(NEGATIVE|NEUTRAL|POSITIVE)\s+(?:rating|number)\b', body, re.IGNORECASE)
    reviews_m = re.search(r'(\d+)\s+(?:user\s+)?(?:reviews?|ratings?|comments?)', body, re.IGNORECASE)
    raw_snippets = re.findall(
        r'<div[^>]*class=["\'][^"\']*(?:review_comment|comment_text|commentBody)[^"\']*["\'][^>]*>(.*?)</div>',
        body,
        re.DOTALL | re.IGNORECASE,
    )[:5]
    snippets = [
        cleaned[:200]
        for s in raw_snippets
        if (cleaned := _strip_tags(s)) and not cleaned.lower().startswith(("add comment", "leave a comment"))
    ]

    rating_str = _strip_tags(rating_m.group(1)) if rating_m else ""
    rev_count = int(reviews_m.group(1)) if reviews_m else len(snippets)
    if rev_count <= 0 and not snippets:
        return make_result(mod, cat, e164, found=False)

    return make_result(
        mod,
        cat,
        e164,
        found=True,
        url=endpoint,
        data={
            "rating": rating_str or "Rated",
            "review_count": rev_count,
            "reviews": snippets,
        },
    )


def check_whocallsme_lookup(national_digits: str) -> dict[str, Any]:
    """8. Check WhoCallsMe community caller reports for national digits."""
    mod, cat = "whocallsme_lookup", "Phone Spam & Caller ID"
    raw = (national_digits or "").strip()
    if raw.startswith("+"):
        _, _, _, nat_digits = _parse_phone_components(raw)
    else:
        nat_digits = re.sub(r"[^\d]", "", raw)
    if not nat_digits:
        return make_result(mod, cat, raw, error="Invalid national phone digits")

    endpoint = f"https://whocallsme.com/Phone-Number.aspx/{nat_digits}"
    resp, err, meta = safe_get(endpoint, headers=_desktop_headers({"Accept": "text/html,application/xhtml+xml"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, nat_digits, data=meta, error=err)
    if resp.status_code in (403, 429):
        return make_result(mod, cat, nat_digits, data={"rate_limited": True, "http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    if resp.status_code == 404:
        return make_result(mod, cat, nat_digits, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, nat_digits, data=meta, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    if _is_bot_gated(body):
        return make_result(mod, cat, nat_digits, data={"rate_limited": True}, error="Bot gate on WhoCallsMe")
    if "no posts yet" in body.lower() or "no comments" in body.lower():
        return make_result(mod, cat, nat_digits, found=False)

    posts = [
        _strip_tags(p)[:220]
        for p in re.findall(r'<div[^>]*class=["\'][^"\']*post_msg[^"\']*["\'][^>]*>(.*?)</div>', body, re.DOTALL | re.IGNORECASE)[:5]
        if _strip_tags(p)
    ]
    count_m = re.search(r'(\d+)\s+(?:posts?|comments?|reports?)', body, re.IGNORECASE)
    post_count = int(count_m.group(1)) if count_m else len(posts)
    if post_count <= 0 and not posts:
        return make_result(mod, cat, nat_digits, found=False)

    return make_result(
        mod,
        cat,
        nat_digits,
        found=True,
        url=endpoint,
        data={
            "report_count": post_count,
            "reports": posts,
        },
    )


def run_deep_phone_osint(raw_phone: str, priority_keywords: list[str] | None = None) -> list[dict[str, Any]]:
    """Run all 8 deep Phone OSINT checks concurrently, running priority keyword dorks first."""
    _, e164, _, nat_digits = _parse_phone_components(raw_phone)
    if not e164:
        return []

    raw_results: list[dict[str, Any]] = []
    kws = [str(k).strip() for k in (priority_keywords or []) if str(k).strip()][:3]
    if kws:
        kw_clause = " OR ".join(f'"{k}"' for k in kws)
        p_query = f'("{e164}" OR "{nat_digits}") ({kw_clause})'
        p_hits, p_errs = _search_duckduckgo_and_bing(p_query)
        if p_hits:
            raw_results.append(make_result(
                "phone_format_dorks",
                "Phone Web Footprint",
                e164,
                found=True,
                url=p_hits[0]["url"],
                data={
                    "priority_dork": True,
                    "priority_keywords": kws,
                    "search_query": p_query,
                    "hit_count": len(p_hits),
                    "results": p_hits[:10],
                },
            ))
        elif p_errs:
            raw_results.append(make_result("phone_format_dorks", "Phone Web Footprint", e164, data={"priority_dork": True}, error="; ".join(p_errs)))

    tasks: tuple[tuple[Callable[[str], dict[str, Any]], str], ...] = (
        (check_phone_telecom_intel, raw_phone),
        (check_telegram_phone_preview, e164),
        (check_whatsapp_clicktochat_meta, e164),
        (check_microsoft_phone_account, e164),
        (check_phone_format_dorks, raw_phone),
        (check_tellows_caller_lookup, e164),
        (check_shouldianswer_lookup, e164),
        (check_whocallsme_lookup, nat_digits or e164.lstrip("+")),
    )

    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    raw_results.append(res)
            except Exception as exc:
                raw_results.append(make_result(fn_name, "Error", e164, error=str(exc)))

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str | None]] = set()
    for item in raw_results:
        key = (str(item.get("module")), str(item.get("identifier")), item.get("url"))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


__all__ = [
    "check_protonmail_pks_timestamp",
    "check_github_commit_email_search",
    "check_github_user_email_search",
    "check_microsoft_account_exists",
    "check_spotify_email_registered",
    "check_duolingo_email_registered",
    "check_gravatar_full_profile",
    "check_pgp_keyservers_email",
    "check_email_dork_footprints",
    "generate_email_username_pivots",
    "run_deep_email_osint",
    "check_phone_telecom_intel",
    "check_telegram_phone_preview",
    "check_whatsapp_clicktochat_meta",
    "check_microsoft_phone_account",
    "check_phone_format_dorks",
    "check_tellows_caller_lookup",
    "check_shouldianswer_lookup",
    "check_whocallsme_lookup",
    "run_deep_phone_osint",
]
