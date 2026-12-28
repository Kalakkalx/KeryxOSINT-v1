"""Modules 1721-2020: Identity, Profile Enrichment & Global Social/Creator Platforms.

Contains 300 distinct, privacy-respecting, zero-API-key OSINT modules:
- Modules 1721-1740: 20 Identity & Profile Enrichment analyzers (local/URL-aware)
- Modules 1741-2020: 280 Public profile, creator, community, fediverse, forum,
  gaming, developer, portfolio, blogging & open-web identity modules.
"""

from __future__ import annotations

import hashlib
import html
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Callable
from urllib.parse import parse_qs, quote, quote_plus, unquote, urlparse, urlunparse

try:
    from modules.free_batch_01 import make_result, safe_get, safe_json, safe_post
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, safe_get, safe_json, safe_post  # type: ignore

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            """Fallback search dork helper using DuckDuckGo HTML."""
            hits: list[dict[str, str]] = []
            errs: list[str] = []
            resp, err, _ = safe_post(
                "https://html.duckduckgo.com/html/",
                data={"q": query},
                headers={"Referer": "https://html.duckduckgo.com/"},
                timeout=8,
            )
            if err or resp is None:
                return [], [err or "DuckDuckGo request failed"]
            if resp.status_code != 200:
                return [], [f"DuckDuckGo HTTP {resp.status_code}"]
            for m in re.finditer(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                resp.text,
                re.I | re.S,
            ):
                u = html.unescape(m.group(1)).strip()
                if "uddg=" in u:
                    um = re.search(r"uddg=([^&]+)", u)
                    if um:
                        u = unquote(um.group(1))
                if not u.startswith(("http://", "https://")):
                    continue
                host = (urlparse(u).netloc or "").lower()
                if not host or "duckduckgo.com" in host:
                    continue
                title = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))).strip()[:160]
                hits.append({"title": title or host, "url": u, "snippet": "", "engine": "ddg"})
                if len(hits) >= limit:
                    break
            return hits, errs


SUPPORTED_TARGET_TYPES = ("username", "person", "surname", "keyword", "url")
_ALL_IDENTITY_TYPES = ("username", "person", "surname", "keyword", "url")
_HANDLE_TYPES = ("username", "keyword")
_PERSON_HANDLE_TYPES = ("username", "person", "surname", "keyword")
_URL_AND_HANDLE_TYPES = ("username", "person", "keyword", "url")

_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "your", "you", "are", "was",
    "have", "has", "not", "but", "all", "can", "out", "about", "into", "more", "who",
    "what", "when", "where", "how", "why", "will", "just", "like", "here", "there",
    "they", "them", "their", "our", "his", "her", "she", "him", "its", "also", "been",
    "being", "make", "made", "work", "working", "based", "love", "life", "official",
    "account", "profile", "page", "follow", "links", "bio", "http", "https", "www",
})

_PRONOUN_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\b(she/her(?:/hers)?)\b", "she/her"),
    (r"\b(he/him(?:/his)?)\b", "he/him"),
    (r"\b(they/them(?:/theirs)?)\b", "they/them"),
    (r"\b(she/they)\b", "she/they"),
    (r"\b(he/they)\b", "he/they"),
    (r"\b(any\s+pronouns)\b", "any pronouns"),
    (r"\b(xe/xem|ze/zir|ey/em|fae/faer)\b", "neopronouns"),
)

_OCCUPATION_KEYWORDS = (
    "engineer", "developer", "programmer", "architect", "designer", "researcher",
    "analyst", "scientist", "journalist", "reporter", "writer", "author", "editor",
    "founder", "ceo", "cto", "cfo", "coo", "director", "manager", "consultant",
    "professor", "lecturer", "student", "photographer", "illustrator", "artist",
    "musician", "producer", "streamer", "creator", "youtuber", "podcaster",
    "security researcher", "pentester", "investigator", "lawyer", "attorney",
    "doctor", "physician", "nurse", "teacher", "educator", "investor", "trader",
)

_SOCIAL_DOMAINS: dict[str, str] = {
    "github.com": "GitHub",
    "gitlab.com": "GitLab",
    "x.com": "X / Twitter",
    "twitter.com": "X / Twitter",
    "instagram.com": "Instagram",
    "youtube.com": "YouTube",
    "youtu.be": "YouTube",
    "twitch.tv": "Twitch",
    "tiktok.com": "TikTok",
    "linkedin.com": "LinkedIn",
    "reddit.com": "Reddit",
    "mastodon.social": "Mastodon",
    "bsky.app": "Bluesky",
    "threads.net": "Threads",
    "t.me": "Telegram",
    "discord.gg": "Discord",
    "substack.com": "Substack",
    "medium.com": "Medium",
    "dev.to": "Dev.to",
    "behance.net": "Behance",
    "dribbble.com": "Dribbble",
    "patreon.com": "Patreon",
    "ko-fi.com": "Ko-fi",
    "linktr.ee": "Linktree",
    "keybase.io": "Keybase",
    "steamcommunity.com": "Steam",
}

_AGGREGATOR_DOMAINS = frozenset({
    "linktr.ee", "beacons.ai", "bio.link", "carrd.co", "bento.me", "lnk.bio",
    "taplink.cc", "solo.to", "campsite.bio", "allmylinks.com", "about.me",
    "withkoji.com", "hoo.be", "linkin.bio", "msha.ke", "direct.me",
})

_VERIFICATION_MARKERS = (
    "verified", "is_verified", "verified_badge", "blue_check", "checkmark",
    "badge-verified", "rel=\"me\"", "rel='me'", "aria-label=\"verified",
    "data-verified=\"true\"", "verified account",
)

_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "s", "si", "igshid",
})


# ---------------------------------------------------------------------------
# Shared Helpers for Enrichment & Probes
# ---------------------------------------------------------------------------


def _is_url(value: str) -> bool:
    v = (value or "").strip().lower()
    return v.startswith(("http://", "https://"))


def _strip_html(text: str) -> str:
    cleaned = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.I | re.S)
    cleaned = re.sub(r"<style[^>]*>.*?</style>", " ", cleaned, flags=re.I | re.S)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", html.unescape(cleaned)).strip()


def _fetch_profile_context(target_value: str) -> dict[str, Any]:
    """Fetch public HTML/headers if target_value is a URL, otherwise wrap raw text."""
    q = (target_value or "").strip()
    ctx: dict[str, Any] = {
        "raw": q,
        "is_url": _is_url(q),
        "url": q if _is_url(q) else None,
        "html": "",
        "text": q,
        "headers": {},
        "status": None,
        "error": None,
    }
    if not ctx["is_url"]:
        return ctx

    resp, err, _ = safe_get(
        q,
        headers={"Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"},
        timeout=8,
    )
    if err or resp is None:
        ctx["error"] = err or "Request failed"
        return ctx

    ctx["status"] = resp.status_code
    ctx["headers"] = {k.lower(): v for k, v in resp.headers.items()}
    if resp.status_code >= 400:
        ctx["error"] = f"HTTP {resp.status_code}"
        return ctx

    body = resp.text or ""
    ctx["html"] = body
    ctx["text"] = _strip_html(body)[:12000]
    return ctx


def _extract_meta_tags(raw_html: str) -> dict[str, str]:
    """Extract common meta/OpenGraph/title tags from HTML."""
    out: dict[str, str] = {}
    if not raw_html:
        return out
    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.I | re.S)
    if title_m:
        out["title"] = re.sub(r"\s+", " ", html.unescape(title_m.group(1))).strip()[:200]
    for m in re.finditer(r"<meta\s+([^>]+)>", raw_html, re.I):
        attrs = m.group(1)
        name_m = re.search(r'(?:name|property)\s*=\s*["\']([^"\']+)["\']', attrs, re.I)
        cont_m = re.search(r'content\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        if name_m and cont_m:
            k = name_m.group(1).strip().lower()
            v = html.unescape(cont_m.group(1)).strip()
            if v and k not in out:
                out[k] = v[:400]
    return out


def _extract_urls(text: str) -> list[str]:
    """Extract unique http(s) URLs from HTML or plain text."""
    seen: set[str] = set()
    urls: list[str] = []
    for m in re.findall(r'https?://[^\s"\'<>\]\)]+', text, re.I):
        u = m.rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def _canonicalize_url_str(raw_url: str) -> dict[str, Any]:
    """Normalize a profile URL by stripping tracking params, fragments, and trailing slashes."""
    parsed = urlparse(raw_url.strip())
    scheme = (parsed.scheme or "https").lower()
    netloc = parsed.netloc.lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    path = re.sub(r"/+", "/", parsed.path or "/").rstrip("/") or "/"
    qs = parse_qs(parsed.query, keep_blank_values=False)
    clean_qs = {k: v for k, v in qs.items() if k.lower() not in _TRACKING_PARAMS}
    query_str = "&".join(f"{quote(k)}={quote(v[0])}" for k, v in sorted(clean_qs.items()) if v)
    canonical = urlunparse((scheme, netloc, path, "", query_str, ""))
    platform = _SOCIAL_DOMAINS.get(netloc, netloc)
    handle = path.strip("/").split("/")[-1].lstrip("@") if path != "/" else ""
    return {
        "canonical_url": canonical,
        "domain": netloc,
        "platform": platform,
        "extracted_handle": handle,
    }


def _extract_nested(payload: Any, path: str | None) -> Any:
    if not path:
        return payload
    cur = payload
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
    return cur


def _format_template(obj: Any, raw_q: str) -> Any:
    q_clean = raw_q.strip().lstrip("@")
    q_url = quote_plus(q_clean)
    q_path = quote(q_clean, safe="")
    q_lower = q_clean.lower()
    if isinstance(obj, str):
        return (
            obj.replace("{q_url}", q_url)
            .replace("{q_path}", q_path)
            .replace("{q_lower}", q_lower)
            .replace("{q}", q_clean)
        )
    if isinstance(obj, dict):
        return {k: _format_template(v, raw_q) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_format_template(v, raw_q) for v in obj]
    return obj


def _summarize_item(item: Any) -> Any:
    if isinstance(item, dict):
        out: dict[str, Any] = {}
        for k, v in list(item.items())[:12]:
            if isinstance(v, (str, int, float, bool)) or v is None:
                out[k] = v[:200] if isinstance(v, str) else v
            elif isinstance(v, dict):
                out[k] = {sk: sv for sk, sv in list(v.items())[:5] if isinstance(sv, (str, int, float, bool))}
            elif isinstance(v, list):
                out[k] = v[:3]
        return out
    return item


# ---------------------------------------------------------------------------
# Modules 1721-1740: 20 Identity & Profile Enrichment Analyzers
# ---------------------------------------------------------------------------


def _enrich_username_normalization(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip()
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    if _is_url(q):
        q = _canonicalize_url_str(q)["extracted_handle"] or q
    stripped = q.lstrip("@").strip()
    lower = stripped.lower()
    alnum = re.sub(r"[^a-z0-9]", "", lower)
    snake = re.sub(r"[\s.\-]+", "_", lower).strip("_")
    kebab = re.sub(r"[\s._]+", "-", lower).strip("-")
    dot = re.sub(r"[\s_\-]+", ".", lower).strip(".")
    data = {
        "original": target_value,
        "stripped": stripped,
        "lowercase": lower,
        "alphanumeric_core": alnum,
        "snake_case": snake,
        "kebab_case": kebab,
        "dot_case": dot,
        "has_digits": bool(re.search(r"\d", stripped)),
        "trailing_digits": (re.search(r"(\d+)$", stripped).group(1) if re.search(r"(\d+)$", stripped) else ""),
    }
    return make_result(spec["name"], spec["category"], target_value, found=bool(alnum), data=data)


def _enrich_handle_mutation_generator(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip().lstrip("@")
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    base = re.sub(r"[^a-zA-Z0-9._-]", "", q.lower().replace(" ", "_"))
    core = re.sub(r"[._-]+", "", base)
    candidates: list[str] = []
    for cand in (
        base,
        core,
        f"{core}_",
        f"_{core}",
        f"{core}01",
        f"{core}1",
        f"{core}_dev",
        f"{core}_official",
        f"the{core}",
        f"real{core}",
        f"iam{core}",
        f"{core}hq",
        re.sub(r"[._-]", ".", base),
        re.sub(r"[._-]", "-", base),
    ):
        if cand and cand not in candidates:
            candidates.append(cand)
    parts = [p for p in re.split(r"[\s._-]+", q.lower()) if p]
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        for combo in (f"{first}{last}", f"{first}.{last}", f"{first}_{last}", f"{first[0]}{last}", f"{first}{last[0]}"):
            if combo not in candidates:
                candidates.append(combo)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(candidates),
        data={"count": len(candidates), "mutations": candidates[:25]},
    )


def _enrich_display_name_tokenization(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    display = meta.get("og:title") or meta.get("title") or ctx["raw"]
    clean = re.sub(r"[|•·—–/\\]+", " ", display)
    tokens = [t for t in re.findall(r"[^\W_]+", clean, re.UNICODE) if t]
    if not tokens:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"])
    ascii_tokens = [t.encode("ascii", "ignore").decode("ascii") for t in tokens]
    ascii_tokens = [t for t in ascii_tokens if t]
    initials = "".join(t[0].upper() for t in ascii_tokens[:4])
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=True,
        url=ctx["url"],
        data={
            "display_name": display[:160],
            "tokens": tokens[:15],
            "token_count": len(tokens),
            "initials": initials,
            "has_non_ascii": any(ord(ch) > 127 for ch in display),
        },
    )


def _enrich_profile_url_canonicalizer(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip()
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    if _is_url(q):
        info = _canonicalize_url_str(q)
        return make_result(spec["name"], spec["category"], target_value, found=True, url=info["canonical_url"], data=info)
    handle = q.lstrip("@").strip()
    if not handle or " " in handle:
        return make_result(spec["name"], spec["category"], target_value, found=False, data={"note": "Provide a URL or handle"})
    canonical_profiles = {
        "GitHub": f"https://github.com/{handle}",
        "X / Twitter": f"https://x.com/{handle}",
        "Instagram": f"https://instagram.com/{handle}",
        "Reddit": f"https://www.reddit.com/user/{handle}",
        "Mastodon.social": f"https://mastodon.social/@{handle}",
        "Bluesky": f"https://bsky.app/profile/{handle}.bsky.social",
    }
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=True,
        data={"handle": handle, "canonical_urls": canonical_profiles},
    )


def _enrich_bio_keyword_extractor(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    source_text = " ".join(filter(None, [meta.get("description"), meta.get("og:description"), ctx["text"]]))
    words = re.findall(r"[a-zA-Z][a-zA-Z0-9+#._-]{2,24}", source_text.lower())
    filtered = [w for w in words if w not in _STOPWORDS and not w.isdigit()]
    hashtags = re.findall(r"#([A-Za-z0-9_]{2,40})", source_text)
    mentions = re.findall(r"@([A-Za-z0-9_.]{2,40})", source_text)
    top_terms = [{"term": k, "count": v} for k, v in Counter(filtered).most_common(15)]
    found = bool(top_terms or hashtags or mentions)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=found,
        url=ctx["url"],
        data={"top_keywords": top_terms, "hashtags": list(dict.fromkeys(hashtags))[:15], "mentions": list(dict.fromkeys(mentions))[:15]},
    )


def _enrich_pronoun_parser(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    text = " ".join(filter(None, [meta.get("description"), meta.get("og:description"), ctx["text"]]))
    detected: list[str] = []
    for pat, label in _PRONOUN_PATTERNS:
        if re.search(pat, text, re.I) and label not in detected:
            detected.append(label)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(detected),
        url=ctx["url"],
        data={"pronouns": detected} if detected else {},
    )


def _enrich_public_occupation_extractor(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    text = " ".join(filter(None, [meta.get("title"), meta.get("description"), meta.get("og:description"), ctx["text"]]))
    low = text.lower()
    roles = [kw for kw in _OCCUPATION_KEYWORDS if re.search(rf"\b{re.escape(kw)}s?\b", low)]
    orgs = re.findall(r"(?:at|@)\s+([A-Z][A-Za-z0-9&.\- ]{1,35})", text)
    found = bool(roles or orgs)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=found,
        url=ctx["url"],
        data={"roles": roles[:12], "affiliated_orgs": list(dict.fromkeys(o.strip() for o in orgs))[:8]} if found else {},
    )


def _enrich_public_location_extractor(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    text = ctx["text"]
    locations: list[str] = []
    for pat in (
        r"(?:based in|located in|living in|from)\s+([A-Z][A-Za-z.\-]+(?:,\s*[A-Z][A-Za-z.\- ]+)?)",
        r"📍\s*([A-Za-z0-9,.\- ]{2,45})",
    ):
        for m in re.findall(pat, text):
            loc = m.strip(" .,-")
            if loc and loc not in locations:
                locations.append(loc)
    tz_matches = re.findall(r"\b(?:UTC|GMT)[+-]\d{1,2}(?::\d{2})?\b", text, re.I)
    found = bool(locations or tz_matches)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=found,
        url=ctx["url"],
        data={"locations": locations[:10], "timezones": list(dict.fromkeys(tz_matches))[:5]} if found else {},
    )


def _enrich_public_language_detector(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    text = ctx["text"]
    if not text:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"])
    html_lang = ""
    if ctx["html"]:
        lm = re.search(r'<html[^>]+lang=["\']([a-zA-Z-]{2,10})["\']', ctx["html"], re.I)
        if lm:
            html_lang = lm.group(1).lower()
    scripts: list[str] = []
    if re.search(r"[a-zA-Z]", text):
        scripts.append("Latin")
    if re.search(r"[\u0400-\u04FF]", text):
        scripts.append("Cyrillic")
    if re.search(r"[\u4E00-\u9FFF]", text):
        scripts.append("CJK")
    if re.search(r"[\u3040-\u30FF]", text):
        scripts.append("Japanese")
    if re.search(r"[\uAC00-\uD7AF]", text):
        scripts.append("Hangul")
    if re.search(r"[\u0600-\u06FF]", text):
        scripts.append("Arabic")
    if re.search(r"[\u0900-\u097F]", text):
        scripts.append("Devanagari")
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(scripts or html_lang),
        url=ctx["url"],
        data={"html_lang": html_lang or None, "detected_scripts": scripts},
    )


def _enrich_profile_creation_date_extractor(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    raw_blob = ctx["html"] or ctx["text"]
    dates: list[str] = []
    for pat in (
        r'(?:joined|member since|created(?:_at)?|registered)\s*[:\-]?\s*([A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4}|\d{4}-\d{2}-\d{2}|[A-Z][a-z]{2,8}\s+\d{4})',
        r'"created_at"\s*:\s*"([^"]+)"',
    ):
        for m in re.findall(pat, raw_blob, re.I):
            d = m.strip()
            if d and d not in dates:
                dates.append(d)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(dates),
        url=ctx["url"],
        data={"creation_dates": dates[:8]} if dates else {},
    )


def _enrich_profile_last_active_parser(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    raw_blob = ctx["html"] or ctx["text"]
    markers: list[str] = []
    for pat in (
        r'(?:last\s+(?:seen|active|online|updated)|updated_at|pushed_at)\s*[:\-"]+\s*([A-Za-z0-9,:\-+\s]{4,35})',
        r'datetime=["\'](\d{4}-\d{2}-\d{2}T[^"\']+)["\']',
    ):
        for m in re.findall(pat, raw_blob, re.I):
            v = m.strip()
            if v and v not in markers:
                markers.append(v)
    last_mod = ctx["headers"].get("last-modified")
    if last_mod:
        markers.append(f"HTTP Last-Modified: {last_mod}")
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(markers),
        url=ctx["url"],
        data={"activity_timestamps": markers[:10]} if markers else {},
    )


def _enrich_account_verification_badge_detector(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    low = (ctx["html"] or ctx["text"]).lower()
    hits = [m for m in _VERIFICATION_MARKERS if m in low]
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(hits),
        url=ctx["url"],
        data={"verification_signals": hits, "verified_hint": bool(hits)} if hits else {},
    )


def _enrich_public_link_aggregator(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    urls = _extract_urls(ctx["html"] or ctx["text"])
    agg_links = [u for u in urls if (urlparse(u).netloc.lower().lstrip("www.")) in _AGGREGATOR_DOMAINS]
    if ctx["is_url"]:
        host = urlparse(ctx["url"]).netloc.lower().lstrip("www.")
        if host in _AGGREGATOR_DOMAINS and ctx["url"] not in agg_links:
            agg_links.insert(0, ctx["url"])
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(agg_links),
        url=ctx["url"],
        data={"aggregator_links": agg_links[:20], "outbound_url_count": len(urls)} if agg_links else {},
    )


def _enrich_social_profile_link_extractor(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    urls = _extract_urls(ctx["html"] or ctx["text"])
    social_links: list[dict[str, str]] = []
    for u in urls:
        host = urlparse(u).netloc.lower()
        if host.startswith("www."):
            host = host[4:]
        if host in _SOCIAL_DOMAINS:
            social_links.append({"platform": _SOCIAL_DOMAINS[host], "url": u})
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(social_links),
        url=ctx["url"],
        data={"count": len(social_links), "social_links": social_links[:25]} if social_links else {},
    )


def _enrich_profile_description_similarity(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip()
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    if "||" in q:
        left, right = [p.strip() for p in q.split("||", 1)]
        t1 = set(re.findall(r"[a-z0-9]{2,}", left.lower())) - _STOPWORDS
        t2 = set(re.findall(r"[a-z0-9]{2,}", right.lower())) - _STOPWORDS
        union = t1 | t2
        jaccard = round(len(t1 & t2) / len(union), 4) if union else 0.0
        return make_result(
            spec["name"],
            spec["category"],
            target_value,
            found=True,
            data={"jaccard_similarity": jaccard, "shared_tokens": sorted(t1 & t2)[:20]},
        )
    ctx = _fetch_profile_context(q)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    tokens = sorted(set(re.findall(r"[a-z0-9]{3,}", ctx["text"].lower())) - _STOPWORDS)[:30]
    shingle_sig = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:16] if tokens else ""
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(tokens),
        url=ctx["url"],
        data={"signature_hash": shingle_sig, "key_tokens": tokens[:15]} if tokens else {},
    )


def _enrich_public_avatar_metadata_reader(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    avatar_url = meta.get("og:image") or meta.get("twitter:image")
    if not avatar_url and ctx["is_url"] and any(ext in ctx["url"].lower() for ext in (".png", ".jpg", ".jpeg", ".webp", ".gif")):
        avatar_url = ctx["url"]
    if not avatar_url:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"])
    info: dict[str, Any] = {"avatar_url": avatar_url}
    resp, err, _ = safe_get(avatar_url, timeout=6)
    if not err and resp is not None and resp.status_code == 200:
        info["content_type"] = resp.headers.get("Content-Type", "")
        info["content_length"] = len(resp.content)
        info["sha256"] = hashlib.sha256(resp.content).hexdigest()
    return make_result(spec["name"], spec["category"], target_value, found=True, url=avatar_url, data=info)


def _enrich_public_profile_change_tracker(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    if not _is_url(target_value):
        return make_result(
            spec["name"],
            spec["category"],
            target_value,
            found=False,
            data={"note": "Requires a public profile URL to check Wayback snapshots"},
        )
    cdx_url = "https://web.archive.org/cdx/search/cdx"
    resp, err, _ = safe_get(
        cdx_url,
        params={"url": target_value.strip(), "output": "json", "limit": "8", "fl": "timestamp,statuscode,digest"},
        timeout=8,
    )
    if err or resp is None:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=target_value, error=err or "CDX failed")
    if resp.status_code != 200:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=target_value, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or len(payload) <= 1:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=target_value)
    rows = payload[1:]
    digests = {r[2] for r in rows if len(r) >= 3}
    snapshots = [{"timestamp": r[0], "status": r[1], "digest": r[2]} for r in rows if len(r) >= 3]
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(snapshots),
        url=f"https://web.archive.org/web/*/{target_value.strip()}",
        data={"snapshot_count": len(snapshots), "distinct_versions": len(digests), "snapshots": snapshots},
    )


def _enrich_profile_completeness_scorer(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    ctx = _fetch_profile_context(target_value)
    if ctx["error"] and ctx["is_url"]:
        return make_result(spec["name"], spec["category"], target_value, found=False, url=ctx["url"], error=ctx["error"])
    meta = _extract_meta_tags(ctx["html"])
    signals = {
        "has_title": bool(meta.get("og:title") or meta.get("title")),
        "has_description": bool(meta.get("og:description") or meta.get("description")),
        "has_avatar": bool(meta.get("og:image") or meta.get("twitter:image")),
        "has_outbound_links": len(_extract_urls(ctx["html"] or ctx["text"])) > 0,
        "has_verification_hint": any(m in (ctx["html"] or ctx["text"]).lower() for m in _VERIFICATION_MARKERS),
    }
    score = int((sum(1 for v in signals.values() if v) / len(signals)) * 100)
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(ctx["text"]),
        url=ctx["url"],
        data={"completeness_score": score, "signals": signals},
    )


def _enrich_duplicate_profile_detector(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip().lstrip("@")
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    if _is_url(q):
        q = _canonicalize_url_str(q)["extracted_handle"] or q
    hits, errs = _dork_ddg_bing(f'"{q}" (site:github.com OR site:mastodon.social OR site:linktr.ee OR site:reddit.com)', limit=8)
    if not hits:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="; ".join(errs) if errs else None)
    domains = sorted({urlparse(h["url"]).netloc.lower() for h in hits})
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=True,
        data={"candidate_count": len(hits), "domains": domains, "candidates": hits[:8]},
    )


def _enrich_identity_alias_timeline(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    q = (target_value or "").strip()
    if not q:
        return make_result(spec["name"], spec["category"], target_value, found=False, error="Empty target value")
    events: list[dict[str, str]] = []
    if _is_url(q):
        ctx = _fetch_profile_context(q)
        if not ctx["error"]:
            blob = ctx["html"] or ctx["text"]
            for m in re.findall(r"\b(20[0-2]\d-\d{2}-\d{2})\b", blob):
                events.append({"date": m, "source": "page_content"})
    else:
        yr_m = re.search(r"(19\d{2}|20[0-2]\d)", q)
        if yr_m:
            events.append({"date": yr_m.group(1), "source": "handle_embedded_year"})
        events.append({"date": datetime.utcnow().strftime("%Y-%m-%d"), "source": "observation_timestamp"})
    dedup = list({(e["date"], e["source"]): e for e in events}.values())
    dedup.sort(key=lambda x: x["date"])
    return make_result(
        spec["name"],
        spec["category"],
        target_value,
        found=bool(dedup),
        url=q if _is_url(q) else None,
        data={"timeline": dedup[:15]} if dedup else {},
    )


_CUSTOM_HANDLERS: dict[str, Callable[[dict[str, Any], str], dict[str, Any]]] = {
    "username_normalization": _enrich_username_normalization,
    "handle_mutation_generator": _enrich_handle_mutation_generator,
    "display_name_tokenization": _enrich_display_name_tokenization,
    "profile_url_canonicalizer": _enrich_profile_url_canonicalizer,
    "bio_keyword_extractor": _enrich_bio_keyword_extractor,
    "pronoun_parser": _enrich_pronoun_parser,
    "public_occupation_extractor": _enrich_public_occupation_extractor,
    "public_location_extractor": _enrich_public_location_extractor,
    "public_language_detector": _enrich_public_language_detector,
    "profile_creation_date_extractor": _enrich_profile_creation_date_extractor,
    "profile_last_active_parser": _enrich_profile_last_active_parser,
    "account_verification_badge_detector": _enrich_account_verification_badge_detector,
    "public_link_aggregator": _enrich_public_link_aggregator,
    "social_profile_link_extractor": _enrich_social_profile_link_extractor,
    "profile_description_similarity": _enrich_profile_description_similarity,
    "public_avatar_metadata_reader": _enrich_public_avatar_metadata_reader,
    "public_profile_change_tracker": _enrich_public_profile_change_tracker,
    "profile_completeness_scorer": _enrich_profile_completeness_scorer,
    "duplicate_profile_detector": _enrich_duplicate_profile_detector,
    "identity_alias_timeline": _enrich_identity_alias_timeline,
}


# ---------------------------------------------------------------------------
# Generic HTTP/JSON/HTML/Dork Probe Engine
# ---------------------------------------------------------------------------


def _probe_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    url = _format_template(spec["url"], q)
    display_url = _format_template(spec.get("display_url"), q) if spec.get("display_url") else url
    params = _format_template(spec.get("params"), q) if spec.get("params") else None
    headers = {"Accept": "application/json"}
    if spec.get("headers"):
        headers.update(spec["headers"])

    resp, err, _ = safe_get(url, params=params, headers=headers, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=display_url, error=err or "Request failed")
    if resp.status_code == 404:
        return make_result(module_name, category, q, found=False, url=display_url)
    if resp.status_code in (401, 403, 429):
        return make_result(module_name, category, q, found=False, url=display_url, error=f"HTTP {resp.status_code}")
    if resp.status_code >= 400:
        return make_result(module_name, category, q, found=False, url=display_url, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or payload is None:
        return make_result(module_name, category, q, found=False, url=display_url, error=j_err or "Invalid JSON")

    result_key = spec.get("result_key")
    items = _extract_nested(payload, result_key) if result_key else payload
    if isinstance(items, dict):
        if items.get("error") or items.get("errors"):
            return make_result(module_name, category, q, found=False, url=display_url, error=str(items.get("error") or items.get("errors"))[:160])
        non_empty = bool(items)
        return make_result(module_name, category, q, found=non_empty, url=display_url, data={"record": _summarize_item(items)} if non_empty else {})
    if isinstance(items, list) and len(items) > 0:
        return make_result(module_name, category, q, found=True, url=display_url, data={"count": len(items), "results": [_summarize_item(x) for x in items[:8]]})
    return make_result(module_name, category, q, found=False, url=display_url)


def _probe_html_endpoint(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    url = _format_template(spec["url"], q)
    resp, err, _ = safe_get(url, headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=url, error=err or "Request failed")
    if resp.status_code == 404:
        return make_result(module_name, category, q, found=False, url=url)
    if resp.status_code in (401, 403, 429):
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")
    if resp.status_code >= 400:
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    low = body.lower()
    if any(m in low for m in ("captcha", "verify you are human", "cf-turnstile", "access denied")):
        return make_result(module_name, category, q, found=False, url=url, error="Anti-bot or access gate")
    if any(m in low for m in ("page not found", "user not found", "404 not found", "doesn't exist", "no such user", "profile not found")):
        return make_result(module_name, category, q, found=False, url=url)

    meta = _extract_meta_tags(body)
    title = meta.get("og:title") or meta.get("title") or ""
    desc = meta.get("og:description") or meta.get("description") or ""
    token = q.lstrip("@").split()[0].lower()
    if token and (token in low or title):
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=url,
            data={"title": title[:160], "description": desc[:240]} if (title or desc) else {"status": 200},
        )
    return make_result(module_name, category, q, found=False, url=url)


def _probe_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    dork_query = _format_template(spec["dork_query"], q)
    hits, errs = _dork_ddg_bing(dork_query, limit=6)
    if hits:
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=hits[0]["url"],
            data={"query": dork_query, "count": len(hits), "results": hits},
        )
    return make_result(
        module_name,
        category,
        q,
        found=False,
        url=spec.get("home_url"),
        error="; ".join(errs) if errs else None,
    )


def _run_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    kind = spec["kind"]
    if kind == "custom":
        return _CUSTOM_HANDLERS[spec["name"]](spec, target_value)
    if kind == "json":
        return _probe_json_api(spec, target_value)
    if kind == "html":
        return _probe_html_endpoint(spec, target_value)
    return _probe_dork(spec, target_value)


# ---------------------------------------------------------------------------
# Spec Constructors
# ---------------------------------------------------------------------------


def _custom_spec(mod_id: int, name: str, label: str, target_types: tuple[str, ...] = _ALL_IDENTITY_TYPES) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "label": label,
        "category": "identity_profile_enrichment",
        "kind": "custom",
        "priority": 0,
        "target_types": target_types,
    }


def _json_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    url: str,
    *,
    result_key: str | None = None,
    display_url: str | None = None,
    params: dict[str, Any] | None = None,
    target_types: tuple[str, ...] = _HANDLE_TYPES,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "label": label,
        "category": category,
        "kind": "json",
        "priority": 1,
        "url": url,
        "display_url": display_url,
        "params": params,
        "result_key": result_key,
        "target_types": target_types,
    }


def _html_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    url: str,
    *,
    target_types: tuple[str, ...] = _HANDLE_TYPES,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "label": label,
        "category": category,
        "kind": "html",
        "priority": 2,
        "url": url,
        "target_types": target_types,
    }


def _dork_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    dork_query: str,
    home_url: str,
    *,
    target_types: tuple[str, ...] = _PERSON_HANDLE_TYPES,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "label": label,
        "category": category,
        "kind": "dork",
        "priority": 3,
        "dork_query": dork_query,
        "home_url": home_url,
        "target_types": target_types,
    }


# ---------------------------------------------------------------------------
# Declarative Specification Table: 300 Modules (1721-2020)
# ---------------------------------------------------------------------------

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # --- 1721-1740: Identity & Profile Enrichment (20 modules) ---
    _custom_spec(1721, "username_normalization", "Username Normalization"),
    _custom_spec(1722, "handle_mutation_generator", "Handle Mutation Generator"),
    _custom_spec(1723, "display_name_tokenization", "Display-Name Tokenization"),
    _custom_spec(1724, "profile_url_canonicalizer", "Profile URL Canonicalizer"),
    _custom_spec(1725, "bio_keyword_extractor", "Bio Keyword Extractor"),
    _custom_spec(1726, "pronoun_parser", "Pronoun Parser"),
    _custom_spec(1727, "public_occupation_extractor", "Public Occupation Extractor"),
    _custom_spec(1728, "public_location_extractor", "Public Location Extractor"),
    _custom_spec(1729, "public_language_detector", "Public Language Detector"),
    _custom_spec(1730, "profile_creation_date_extractor", "Profile Creation-Date Extractor"),
    _custom_spec(1731, "profile_last_active_parser", "Profile Last-Active Parser"),
    _custom_spec(1732, "account_verification_badge_detector", "Account Verification-Badge Detector"),
    _custom_spec(1733, "public_link_aggregator", "Public Link Aggregator"),
    _custom_spec(1734, "social_profile_link_extractor", "Social Profile Link Extractor"),
    _custom_spec(1735, "profile_description_similarity", "Profile Description Similarity"),
    _custom_spec(1736, "public_avatar_metadata_reader", "Public Avatar Metadata Reader"),
    _custom_spec(1737, "public_profile_change_tracker", "Public Profile Change Tracker"),
    _custom_spec(1738, "profile_completeness_scorer", "Profile Completeness Scorer"),
    _custom_spec(1739, "duplicate_profile_detector", "Duplicate-Profile Detector"),
    _custom_spec(1740, "identity_alias_timeline", "Identity Alias Timeline"),

    # --- 1741-1775: Fediverse, ActivityPub & Decentralized Social (35 modules) ---
    _json_spec(1741, "mastodon_social_lookup", "fediverse", "Mastodon.social Account Lookup", "https://mastodon.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://mastodon.social/@{q_path}"),
    _json_spec(1742, "mastodon_online_lookup", "fediverse", "Mastodon.online Account Lookup", "https://mastodon.online/api/v1/accounts/lookup?acct={q_path}", display_url="https://mastodon.online/@{q_path}"),
    _json_spec(1743, "fosstodon_lookup", "fediverse", "Fosstodon Account Lookup", "https://fosstodon.org/api/v1/accounts/lookup?acct={q_path}", display_url="https://fosstodon.org/@{q_path}"),
    _json_spec(1744, "infosec_exchange_lookup", "fediverse", "Infosec.exchange Account Lookup", "https://infosec.exchange/api/v1/accounts/lookup?acct={q_path}", display_url="https://infosec.exchange/@{q_path}"),
    _json_spec(1745, "hachyderm_lookup", "fediverse", "Hachyderm.io Account Lookup", "https://hachyderm.io/api/v1/accounts/lookup?acct={q_path}", display_url="https://hachyderm.io/@{q_path}"),
    _json_spec(1746, "techhub_social_lookup", "fediverse", "Techhub.social Account Lookup", "https://techhub.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://techhub.social/@{q_path}"),
    _json_spec(1747, "mas_to_lookup", "fediverse", "Mas.to Account Lookup", "https://mas.to/api/v1/accounts/lookup?acct={q_path}", display_url="https://mas.to/@{q_path}"),
    _json_spec(1748, "universeodon_lookup", "fediverse", "Universeodon Account Lookup", "https://universeodon.com/api/v1/accounts/lookup?acct={q_path}", display_url="https://universeodon.com/@{q_path}"),
    _json_spec(1749, "mstdn_social_lookup", "fediverse", "Mstdn.social Account Lookup", "https://mstdn.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://mstdn.social/@{q_path}"),
    _json_spec(1750, "vivaldi_social_lookup", "fediverse", "Vivaldi Social Account Lookup", "https://social.vivaldi.net/api/v1/accounts/lookup?acct={q_path}", display_url="https://social.vivaldi.net/@{q_path}"),
    _json_spec(1751, "kolektiva_social_lookup", "fediverse", "Kolektiva.social Account Lookup", "https://kolektiva.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://kolektiva.social/@{q_path}"),
    _json_spec(1752, "chaos_social_lookup", "fediverse", "Chaos.social Account Lookup", "https://chaos.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://chaos.social/@{q_path}"),
    _json_spec(1753, "mastodon_world_lookup", "fediverse", "Mastodon.world Account Lookup", "https://mastodon.world/api/v1/accounts/lookup?acct={q_path}", display_url="https://mastodon.world/@{q_path}"),
    _json_spec(1754, "mastodon_cloud_lookup", "fediverse", "Mastodon.cloud Account Lookup", "https://mastodon.cloud/api/v1/accounts/lookup?acct={q_path}", display_url="https://mastodon.cloud/@{q_path}"),
    _json_spec(1755, "sfba_social_lookup", "fediverse", "SFBA.social Account Lookup", "https://sfba.social/api/v1/accounts/lookup?acct={q_path}", display_url="https://sfba.social/@{q_path}"),
    _json_spec(1756, "bluesky_public_actor", "fediverse", "Bluesky Public Actor Profile", "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={q_path}.bsky.social", display_url="https://bsky.app/profile/{q_path}.bsky.social"),
    _json_spec(1757, "bluesky_actor_search", "fediverse", "Bluesky Public Actor Search", "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q={q_url}&limit=5", result_key="actors", target_types=_PERSON_HANDLE_TYPES),
    _json_spec(1758, "lemmy_world_user", "fediverse", "Lemmy.world User Profile", "https://lemmy.world/api/v3/user?username={q_path}", result_key="person_view", display_url="https://lemmy.world/u/{q_path}"),
    _json_spec(1759, "lemmy_ml_user", "fediverse", "Lemmy.ml User Profile", "https://lemmy.ml/api/v3/user?username={q_path}", result_key="person_view", display_url="https://lemmy.ml/u/{q_path}"),
    _json_spec(1760, "programming_dev_lemmy", "fediverse", "Programming.dev Lemmy Profile", "https://programming.dev/api/v3/user?username={q_path}", result_key="person_view", display_url="https://programming.dev/u/{q_path}"),
    _json_spec(1761, "beehaw_lemmy_user", "fediverse", "Beehaw.org Lemmy Profile", "https://beehaw.org/api/v3/user?username={q_path}", result_key="person_view", display_url="https://beehaw.org/u/{q_path}"),
    _html_spec(1762, "pixelfed_social_profile", "fediverse", "Pixelfed.social Profile", "https://pixelfed.social/{q_path}"),
    _html_spec(1763, "writefreely_profile", "fediverse", "Write.as Fediverse Blog", "https://write.as/{q_path}"),
    _html_spec(1764, "bookwyrm_social_profile", "fediverse", "BookWyrm.social Profile", "https://bookwyrm.social/user/{q_path}"),
    _html_spec(1765, "peertube_tv_channel", "fediverse", "PeerTube.tv Channel", "https://peertube.tv/accounts/{q_path}"),
    _html_spec(1766, "misskey_io_profile", "fediverse", "Misskey.io Profile", "https://misskey.io/@{q_path}"),
    _html_spec(1767, "kbin_social_profile", "fediverse", "Fedia.io / Kbin Profile", "https://fedia.io/u/{q_path}"),
    _html_spec(1768, "funkwhale_audio_profile", "fediverse", "Open.audio Funkwhale Profile", "https://open.audio/library/artists/?q={q_url}"),
    _json_spec(1769, "farcaster_warpcast_search", "fediverse", "Farcaster / Searchcaster User", "https://api.warpcast.com/v2/user-by-username?username={q_path}", result_key="result.user", display_url="https://warpcast.com/{q_path}"),
    _dork_spec(1770, "nostr_band_dork", "fediverse", "Nostr.band Profile Dork", 'site:nostr.band "{q}"', "https://nostr.band/"),
    _dork_spec(1771, "friendica_fediverse_dork", "fediverse", "Friendica Fediverse Dork", 'site:libranet.de OR site:friendica.world "{q}"', "https://friendi.ca/"),
    _dork_spec(1772, "diaspora_pod_dork", "fediverse", "Diaspora* Pod Dork", 'site:diasp.org OR site:joindiaspora.com "{q}"', "https://diasporafoundation.org/"),
    _dork_spec(1773, "pleroma_fediverse_dork", "fediverse", "Pleroma / Akkoma Dork", 'site:pleroma.site OR site:shitposter.club "{q}"', "https://pleroma.social/"),
    _dork_spec(1774, "sepiasearch_peertube_dork", "fediverse", "SepiaSearch PeerTube Dork", 'site:sepiasearch.org "{q}"', "https://sepiasearch.org/"),
    _dork_spec(1775, "fediverse_observer_dork", "fediverse", "Fediverse Directory Dork", 'site:fediverse.info OR site:fedidb.org "{q}"', "https://fedidb.org/"),

    # --- 1776-1815: Global Creator, Video, Audio & Streaming Platforms (40 modules) ---
    _html_spec(1776, "youtube_handle_profile", "creator_platforms", "YouTube @Handle Channel", "https://www.youtube.com/@{q_path}"),
    _html_spec(1777, "twitch_channel_profile", "creator_platforms", "Twitch Channel", "https://www.twitch.tv/{q_path}"),
    _json_spec(1778, "kick_channel_api", "creator_platforms", "Kick.com Channel API", "https://kick.com/api/v2/channels/{q_path}", display_url="https://kick.com/{q_path}"),
    _html_spec(1779, "rumble_creator_profile", "creator_platforms", "Rumble Creator Channel", "https://rumble.com/c/{q_path}"),
    _html_spec(1780, "odysee_creator_profile", "creator_platforms", "Odysee / LBRY Channel", "https://odysee.com/@{q_path}"),
    _json_spec(1781, "dailymotion_user_api", "creator_platforms", "Dailymotion User API", "https://api.dailymotion.com/user/{q_path}?fields=username,screenname,url,followers_total", display_url="https://www.dailymotion.com/{q_path}"),
    _html_spec(1782, "vimeo_creator_profile", "creator_platforms", "Vimeo Creator Profile", "https://vimeo.com/{q_path}"),
    _html_spec(1783, "bilibili_space_dork_html", "creator_platforms", "Bilibili Space Search", "https://search.bilibili.com/upuser?keyword={q_url}"),
    _html_spec(1784, "niconico_user_profile", "creator_platforms", "NicoNico Video Creator", "https://www.nicovideo.jp/search/{q_url}"),
    _html_spec(1785, "trovo_channel_profile", "creator_platforms", "Trovo Live Channel", "https://trovo.live/s/{q_path}"),
    _html_spec(1786, "dlive_channel_profile", "creator_platforms", "DLive Streamer Channel", "https://dlive.tv/{q_path}"),
    _html_spec(1787, "soundcloud_artist_profile", "creator_platforms", "SoundCloud Artist Profile", "https://soundcloud.com/{q_path}"),
    _html_spec(1788, "bandcamp_artist_profile", "creator_platforms", "Bandcamp Artist / Fan", "https://{q_lower}.bandcamp.com"),
    _json_spec(1789, "mixcloud_user_api", "creator_platforms", "Mixcloud Creator API", "https://api.mixcloud.com/{q_path}/", display_url="https://www.mixcloud.com/{q_path}/"),
    _json_spec(1790, "audius_user_search", "creator_platforms", "Audius Web3 Music Search", "https://discoveryprovider.audius.co/v1/users/search?query={q_url}", result_key="data", display_url="https://audius.co/{q_path}"),
    _html_spec(1791, "podbean_creator_profile", "creator_platforms", "Podbean Podcast Profile", "https://{q_lower}.podbean.com"),
    _json_spec(1792, "itunes_podcast_search", "creator_platforms", "Apple Podcasts Creator Search", "https://itunes.apple.com/search?term={q_url}&entity=podcast&limit=5", result_key="results", target_types=_PERSON_HANDLE_TYPES),
    _html_spec(1793, "spreaker_podcaster_profile", "creator_platforms", "Spreaker Podcaster Profile", "https://www.spreaker.com/user/{q_path}"),
    _html_spec(1794, "castbox_channel_search", "creator_platforms", "Castbox Podcast Search", "https://castbox.fm/search/{q_url}"),
    _html_spec(1795, "deviantart_artist_profile", "creator_platforms", "DeviantArt Artist Profile", "https://www.deviantart.com/{q_path}"),
    _html_spec(1796, "artstation_artist_profile", "creator_platforms", "ArtStation Portfolio", "https://www.artstation.com/{q_path}"),
    _html_spec(1797, "pixiv_illustrator_search", "creator_platforms", "Pixiv Illustrator Search", "https://www.pixiv.net/en/users/{q_path}"),
    _html_spec(1798, "newgrounds_creator_profile", "creator_platforms", "Newgrounds Creator", "https://{q_lower}.newgrounds.com"),
    _html_spec(1799, "behance_portfolio_profile", "creator_platforms", "Behance Portfolio", "https://www.behance.net/{q_path}"),
    _html_spec(1800, "dribbble_designer_profile", "creator_platforms", "Dribbble Designer Profile", "https://dribbble.com/{q_path}"),
    _html_spec(1801, "500px_photographer_profile", "creator_platforms", "500px Photographer Profile", "https://500px.com/p/{q_path}"),
    _html_spec(1802, "unsplash_photographer_profile", "creator_platforms", "Unsplash Photographer", "https://unsplash.com/@{q_path}"),
    _html_spec(1803, "pexels_photographer_profile", "creator_platforms", "Pexels Photographer", "https://www.pexels.com/@{q_path}"),
    _html_spec(1804, "flickr_photographer_profile", "creator_platforms", "Flickr Photographer", "https://www.flickr.com/people/{q_path}/"),
    _html_spec(1805, "vsco_creator_profile", "creator_platforms", "VSCO Creator Gallery", "https://vsco.co/{q_path}/gallery"),
    _html_spec(1806, "cara_artist_profile", "creator_platforms", "Cara.app Artist Portfolio", "https://cara.app/{q_path}"),
    _html_spec(1807, "itchio_indie_creator", "creator_platforms", "Itch.io Indie Creator", "https://{q_lower}.itch.io"),
    _html_spec(1808, "kofi_creator_profile", "creator_platforms", "Ko-fi Creator Page", "https://ko-fi.com/{q_path}"),
    _html_spec(1809, "buymeacoffee_creator", "creator_platforms", "BuyMeACoffee Creator", "https://buymeacoffee.com/{q_path}"),
    _html_spec(1810, "patreon_creator_profile", "creator_platforms", "Patreon Creator Page", "https://www.patreon.com/{q_path}"),
    _dork_spec(1811, "spotify_podcaster_dork", "creator_platforms", "Spotify Creator / Artist Dork", 'site:open.spotify.com/artist OR site:open.spotify.com/show "{q}"', "https://open.spotify.com/"),
    _dork_spec(1812, "gumroad_creator_dork", "creator_platforms", "Gumroad Creator Store Dork", 'site:gumroad.com "{q}"', "https://gumroad.com/"),
    _dork_spec(1813, "furaffinity_creator_dork", "creator_platforms", "FurAffinity Profile Dork", 'site:furaffinity.net/user "{q}"', "https://www.furaffinity.net/"),
    _dork_spec(1814, "listennotes_podcast_dork", "creator_platforms", "ListenNotes Podcast Dork", 'site:listennotes.com "{q}"', "https://www.listennotes.com/"),
    _dork_spec(1815, "smugmug_gallery_dork", "creator_platforms", "SmugMug Photography Dork", 'site:smugmug.com "{q}"', "https://www.smugmug.com/"),

    # --- 1816-1855: Link-in-Bio, Personal Sites, Blogging & Publishing (40 modules) ---
    _html_spec(1816, "linktree_profile", "link_in_bio_blogging", "Linktree Profile", "https://linktr.ee/{q_path}"),
    _html_spec(1817, "beacons_ai_profile", "link_in_bio_blogging", "Beacons.ai Profile", "https://beacons.ai/{q_path}"),
    _html_spec(1818, "bio_link_profile", "link_in_bio_blogging", "Bio.link Profile", "https://bio.link/{q_path}"),
    _html_spec(1819, "carrd_co_site", "link_in_bio_blogging", "Carrd.co Personal Site", "https://{q_lower}.carrd.co"),
    _html_spec(1820, "bento_me_profile", "link_in_bio_blogging", "Bento.me Profile", "https://bento.me/{q_path}"),
    _html_spec(1821, "lnk_bio_profile", "link_in_bio_blogging", "Lnk.bio Profile", "https://lnk.bio/{q_path}"),
    _html_spec(1822, "taplink_cc_profile", "link_in_bio_blogging", "Taplink.cc Profile", "https://taplink.cc/{q_path}"),
    _html_spec(1823, "solo_to_profile", "link_in_bio_blogging", "Solo.to Profile", "https://solo.to/{q_path}"),
    _html_spec(1824, "campsite_bio_profile", "link_in_bio_blogging", "Campsite.bio Profile", "https://campsite.bio/{q_path}"),
    _html_spec(1825, "allmylinks_profile", "link_in_bio_blogging", "AllMyLinks Profile", "https://allmylinks.com/{q_path}"),
    _html_spec(1826, "about_me_profile", "link_in_bio_blogging", "About.me Profile", "https://about.me/{q_path}"),
    _html_spec(1827, "substack_newsletter", "link_in_bio_blogging", "Substack Newsletter", "https://{q_lower}.substack.com"),
    _html_spec(1828, "medium_author_profile", "link_in_bio_blogging", "Medium Author Profile", "https://medium.com/@{q_path}"),
    _html_spec(1829, "hashnode_blog_profile", "link_in_bio_blogging", "Hashnode Developer Blog", "https://hashnode.com/@{q_path}"),
    _html_spec(1830, "devto_author_api", "link_in_bio_blogging", "Dev.to Author Profile", "https://dev.to/{q_path}"),
    _html_spec(1831, "wordpress_com_blog", "link_in_bio_blogging", "WordPress.com Blog", "https://{q_lower}.wordpress.com"),
    _html_spec(1832, "blogspot_personal_blog", "link_in_bio_blogging", "Blogger / Blogspot Site", "https://{q_lower}.blogspot.com"),
    _html_spec(1833, "tumblr_blog_profile", "link_in_bio_blogging", "Tumblr Blog", "https://{q_lower}.tumblr.com"),
    _html_spec(1834, "livejournal_blog", "link_in_bio_blogging", "LiveJournal Blog", "https://{q_lower}.livejournal.com"),
    _html_spec(1835, "dreamwidth_journal", "link_in_bio_blogging", "Dreamwidth Journal", "https://{q_lower}.dreamwidth.org"),
    _html_spec(1836, "micro_blog_profile", "link_in_bio_blogging", "Micro.blog Profile", "https://micro.blog/{q_path}"),
    _html_spec(1837, "bearblog_dev_site", "link_in_bio_blogging", "Bearblog.dev Minimal Blog", "https://{q_lower}.bearblog.dev"),
    _html_spec(1838, "mataroa_blog_site", "link_in_bio_blogging", "Mataroa.blog Site", "https://{q_lower}.mataroa.blog"),
    _html_spec(1839, "read_cv_portfolio", "link_in_bio_blogging", "Read.cv Portfolio", "https://read.cv/{q_path}"),
    _html_spec(1840, "peerlist_profile", "link_in_bio_blogging", "Peerlist Builder Profile", "https://peerlist.io/{q_path}"),
    _json_spec(1841, "gravatar_json_profile", "link_in_bio_blogging", "Gravatar Public JSON Profile", "https://en.gravatar.com/{q_lower}.json", display_url="https://gravatar.com/{q_lower}"),
    _json_spec(1842, "keybase_user_api", "link_in_bio_blogging", "Keybase Identity API", "https://keybase.io/_/api/1.0/user/lookup.json?username={q_path}", result_key="them", display_url="https://keybase.io/{q_path}"),
    _html_spec(1843, "keyoxide_openpgp_profile", "link_in_bio_blogging", "Keyoxide Decentralized Proof", "https://keyoxide.org/{q_path}"),
    _html_spec(1844, "github_pages_site", "link_in_bio_blogging", "GitHub Pages Personal Site", "https://{q_lower}.github.io"),
    _html_spec(1845, "gitlab_pages_site", "link_in_bio_blogging", "GitLab Pages Personal Site", "https://{q_lower}.gitlab.io"),
    _html_spec(1846, "neocities_personal_site", "link_in_bio_blogging", "Neocities Personal Site", "https://{q_lower}.neocities.org"),
    _html_spec(1847, "straw_page_site", "link_in_bio_blogging", "Straw.page Personal Site", "https://{q_lower}.straw.page"),
    _dork_spec(1848, "notion_site_dork", "link_in_bio_blogging", "Notion.site Public Page Dork", 'site:notion.site "{q}"', "https://www.notion.so/"),
    _dork_spec(1849, "mirror_xyz_dork", "link_in_bio_blogging", "Mirror.xyz Web3 Blog Dork", 'site:mirror.xyz "{q}"', "https://mirror.xyz/"),
    _dork_spec(1850, "paragraph_xyz_dork", "link_in_bio_blogging", "Paragraph.xyz Newsletter Dork", 'site:paragraph.xyz "{q}"', "https://paragraph.xyz/"),
    _dork_spec(1851, "ghost_blog_dork", "link_in_bio_blogging", "Ghost.io Publication Dork", 'site:ghost.io "{q}"', "https://ghost.org/"),
    _dork_spec(1852, "polywork_profile_dork", "link_in_bio_blogging", "Polywork Profile Dork", 'site:polywork.com "{q}"', "https://www.polywork.com/"),
    _dork_spec(1853, "wellfound_profile_dork", "link_in_bio_blogging", "Wellfound / AngelList Dork", 'site:wellfound.com/u "{q}"', "https://wellfound.com/"),
    _dork_spec(1854, "telegra_ph_article_dork", "link_in_bio_blogging", "Telegraph Publishing Dork", 'site:telegra.ph "{q}"', "https://telegra.ph/"),
    _dork_spec(1855, "hoobe_linkinbio_dork", "link_in_bio_blogging", "Hoo.be Link-in-Bio Dork", 'site:hoo.be "{q}"', "https://hoo.be/"),

    # --- 1856-1895: Gaming, Esports, Speedrunning & Modding Communities (40 modules) ---
    _html_spec(1856, "steam_custom_url_profile", "gaming_esports", "Steam Community Custom URL", "https://steamcommunity.com/id/{q_path}/?xml=1"),
    _json_spec(1857, "chesscom_player_api", "gaming_esports", "Chess.com Player API", "https://api.chess.com/pub/player/{q_lower}", display_url="https://www.chess.com/member/{q_lower}"),
    _json_spec(1858, "lichess_player_api", "gaming_esports", "Lichess Player API", "https://lichess.org/api/user/{q_path}", display_url="https://lichess.org/@/{q_path}"),
    _json_spec(1859, "speedrun_com_user_api", "gaming_esports", "Speedrun.com User API", "https://www.speedrun.com/api/v1/users?lookup={q_path}", result_key="data", display_url="https://www.speedrun.com/users/{q_path}"),
    _json_spec(1860, "modrinth_user_api", "gaming_esports", "Modrinth Creator API", "https://api.modrinth.com/v2/user/{q_path}", display_url="https://modrinth.com/user/{q_path}"),
    _html_spec(1861, "psnprofiles_gamer", "gaming_esports", "PSNProfiles Trophy Profile", "https://psnprofiles.com/{q_path}"),
    _html_spec(1862, "xboxgamertag_profile", "gaming_esports", "XboxGamertag Lookup", "https://xboxgamertag.com/search/{q_path}"),
    _html_spec(1863, "namemc_minecraft_profile", "gaming_esports", "NameMC Minecraft Profile", "https://namemc.com/profile/{q_path}"),
    _json_spec(1864, "mojang_minecraft_uuid", "gaming_esports", "Mojang Minecraft Username API", "https://api.mojang.com/users/profiles/minecraft/{q_path}", display_url="https://namemc.com/profile/{q_path}"),
    _html_spec(1865, "roblox_user_search", "gaming_esports", "Roblox User Search", "https://www.roblox.com/search/users?keyword={q_url}"),
    _html_spec(1866, "osu_player_profile", "gaming_esports", "osu! Rhythm Game Profile", "https://osu.ppy.sh/users/{q_path}"),
    _html_spec(1867, "faceit_player_profile", "gaming_esports", "FACEIT Esports Profile", "https://www.faceit.com/en/players/{q_path}"),
    _html_spec(1868, "nexusmods_creator_profile", "gaming_esports", "NexusMods Creator Profile", "https://www.nexusmods.com/users/{q_path}"),
    _html_spec(1869, "curseforge_author_profile", "gaming_esports", "CurseForge Mod Author", "https://www.curseforge.com/members/{q_path}/projects"),
    _html_spec(1870, "boardgamegeek_user", "gaming_esports", "BoardGameGeek User Profile", "https://boardgamegeek.com/user/{q_path}"),
    _html_spec(1871, "backloggd_gamer_profile", "gaming_esports", "Backloggd Gaming Log", "https://www.backloggd.com/u/{q_path}/"),
    _html_spec(1872, "howlongtobeat_user", "gaming_esports", "HowLongToBeat User", "https://howlongtobeat.com/user/{q_path}"),
    _html_spec(1873, "exophase_gamer_profile", "gaming_esports", "Exophase Cross-Platform", "https://www.exophase.com/user/{q_path}/"),
    _html_spec(1874, "trueachievements_profile", "gaming_esports", "TrueAchievements Gamer", "https://www.trueachievements.com/gamer/{q_path}"),
    _html_spec(1875, "retroachievements_user", "gaming_esports", "RetroAchievements User", "https://retroachievements.org/user/{q_path}"),
    _json_spec(1876, "opendota_player_search", "gaming_esports", "OpenDota Player Search", "https://api.opendota.com/api/search?q={q_url}", target_types=_PERSON_HANDLE_TYPES),
    _html_spec(1877, "dotabuff_player_search", "gaming_esports", "Dotabuff Player Search", "https://www.dotabuff.com/search?q={q_url}"),
    _html_spec(1878, "liquipedia_esports_search", "gaming_esports", "Liquipedia Esports Search", "https://liquipedia.net/dota2/index.php?search={q_url}"),
    _html_spec(1879, "hltv_cs_search", "gaming_esports", "HLTV CS Player Search", "https://www.hltv.org/search?query={q_url}"),
    _html_spec(1880, "vrchat_profile_dork_html", "gaming_esports", "Kongregate Gamer Profile", "https://www.kongregate.com/accounts/{q_path}"),
    _html_spec(1881, "armorgames_user", "gaming_esports", "ArmorGames User Profile", "https://armorgames.com/user/{q_path}"),
    _html_spec(1882, "evewho_pilot_search", "gaming_esports", "EveWho EVE Online Pilot", "https://evewho.com/search/{q_url}"),
    _json_spec(1883, "albion_player_search", "gaming_esports", "Albion Online Player API", "https://gameinfo.albiononline.com/api/gameinfo/search?q={q_url}", result_key="players"),
    _html_spec(1884, "pathofexile_account", "gaming_esports", "Path of Exile Account", "https://www.pathofexile.com/account/view-profile/{q_path}"),
    _html_spec(1885, "warframe_market_profile", "gaming_esports", "Warframe.market Trader", "https://warframe.market/profile/{q_path}"),
    _dork_spec(1886, "tracker_gg_dork", "gaming_esports", "Tracker.gg Gaming Stats Dork", 'site:tracker.gg "{q}"', "https://tracker.gg/"),
    _dork_spec(1887, "op_gg_summoner_dork", "gaming_esports", "OP.GG Summoner Dork", 'site:op.gg "{q}"', "https://www.op.gg/"),
    _dork_spec(1888, "fortnitetracker_dork", "gaming_esports", "FortniteTracker Dork", 'site:fortnitetracker.com "{q}"', "https://fortnitetracker.com/"),
    _dork_spec(1889, "vrchat_dork", "gaming_esports", "VRChat Profile Dork", 'site:vrchat.com/home/user "{q}"', "https://vrchat.com/"),
    _dork_spec(1890, "recroom_dork", "gaming_esports", "Rec.net RecRoom Profile Dork", 'site:rec.net/user "{q}"', "https://rec.net/"),
    _dork_spec(1891, "secondlife_dork", "gaming_esports", "Second Life Avatar Dork", 'site:my.secondlife.com "{q}"', "https://secondlife.com/"),
    _dork_spec(1892, "runescape_hiscores_dork", "gaming_esports", "OSRS / RuneScape Hiscores Dork", 'site:services.runescape.com "{q}"', "https://www.runescape.com/"),
    _dork_spec(1893, "hoyolab_creator_dork", "gaming_esports", "HoYoLAB Creator Dork", 'site:hoyolab.com/accountCenter "{q}"', "https://www.hoyolab.com/"),
    _dork_spec(1894, "esea_esports_dork", "gaming_esports", "ESEA Esports Profile Dork", 'site:play.esea.net/users "{q}"', "https://play.esea.net/"),
    _dork_spec(1895, "destinytracker_dork", "gaming_esports", "DestinyTracker Dork", 'site:destinytracker.com "{q}"', "https://destinytracker.com/"),

    # --- 1896-1935: Developer, Open-Source, Security & Maker Profiles (40 modules) ---
    _json_spec(1896, "github_user_api", "developer_security", "GitHub User Public API", "https://api.github.com/users/{q_path}", display_url="https://github.com/{q_path}"),
    _json_spec(1897, "gitlab_user_api", "developer_security", "GitLab User Public API", "https://gitlab.com/api/v4/users?username={q_path}", display_url="https://gitlab.com/{q_path}"),
    _html_spec(1898, "bitbucket_user_profile", "developer_security", "Bitbucket User Profile", "https://bitbucket.org/{q_path}/"),
    _json_spec(1899, "codeberg_user_api", "developer_security", "Codeberg Gitea User API", "https://codeberg.org/api/v1/users/{q_path}", display_url="https://codeberg.org/{q_path}"),
    _html_spec(1900, "sourcehut_user_profile", "developer_security", "SourceHut User Profile", "https://sr.ht/~{q_path}/"),
    _json_spec(1901, "gitea_com_user_api", "developer_security", "Gitea.com User API", "https://gitea.com/api/v1/users/{q_path}", display_url="https://gitea.com/{q_path}"),
    _html_spec(1902, "launchpad_ubuntu_user", "developer_security", "Launchpad Ubuntu Developer", "https://launchpad.net/~{q_path}"),
    _html_spec(1903, "savannah_gnu_user", "developer_security", "GNU Savannah User", "https://savannah.gnu.org/users/{q_path}"),
    _json_spec(1904, "npm_maintainer_search", "developer_security", "npm Maintainer Packages", "https://registry.npmjs.org/-/v1/search?text=maintainer:{q_path}&size=5", result_key="objects", display_url="https://www.npmjs.com/~{q_path}"),
    _html_spec(1905, "pypi_maintainer_profile", "developer_security", "PyPI Maintainer Profile", "https://pypi.org/user/{q_path}/"),
    _json_spec(1906, "crates_io_user_api", "developer_security", "Crates.io Rust Author API", "https://crates.io/api/v1/users/{q_path}", result_key="user", display_url="https://crates.io/users/{q_path}"),
    _json_spec(1907, "rubygems_owner_api", "developer_security", "RubyGems Owner Gems API", "https://rubygems.org/api/v1/owners/{q_path}/gems.json", display_url="https://rubygems.org/profiles/{q_path}"),
    _html_spec(1908, "packagist_user_profile", "developer_security", "Packagist PHP Maintainer", "https://packagist.org/users/{q_path}/"),
    _html_spec(1909, "nuget_author_profile", "developer_security", "NuGet .NET Author", "https://www.nuget.org/profiles/{q_path}"),
    _json_spec(1910, "dockerhub_user_api", "developer_security", "DockerHub User API", "https://hub.docker.com/v2/users/{q_path}/", display_url="https://hub.docker.com/u/{q_path}"),
    _json_spec(1911, "huggingface_user_models", "developer_security", "HuggingFace User Models API", "https://huggingface.co/api/models?author={q_path}&limit=5", display_url="https://huggingface.co/{q_path}"),
    _html_spec(1912, "kaggle_user_profile", "developer_security", "Kaggle Data Scientist", "https://www.kaggle.com/{q_path}"),
    _html_spec(1913, "replit_developer_profile", "developer_security", "Replit Developer Profile", "https://replit.com/@{q_path}"),
    _html_spec(1914, "codepen_developer_profile", "developer_security", "CodePen Developer Profile", "https://codepen.io/{q_path}"),
    _html_spec(1915, "glitch_creator_profile", "developer_security", "Glitch Creator Profile", "https://glitch.com/@{q_path}"),
    _json_spec(1916, "stackoverflow_user_search", "developer_security", "StackOverflow User API", "https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname={q_url}&site=stackoverflow", result_key="items", target_types=_PERSON_HANDLE_TYPES),
    _json_spec(1917, "hackernews_user_api", "developer_security", "HackerNews User API", "https://hacker-news.firebaseio.com/v0/user/{q_path}.json", display_url="https://news.ycombinator.com/user?id={q_path}"),
    _json_spec(1918, "lobsters_user_api", "developer_security", "Lobste.rs User JSON", "https://lobste.rs/u/{q_path}.json", display_url="https://lobste.rs/u/{q_path}"),
    _html_spec(1919, "slashdot_user_profile", "developer_security", "Slashdot User Profile", "https://slashdot.org/~{q_path}"),
    _html_spec(1920, "hackerone_researcher", "developer_security", "HackerOne Researcher", "https://hackerone.com/{q_path}"),
    _html_spec(1921, "bugcrowd_researcher", "developer_security", "Bugcrowd Researcher", "https://bugcrowd.com/{q_path}"),
    _html_spec(1922, "intigriti_researcher", "developer_security", "Intigriti Researcher", "https://app.intigriti.com/profile/{q_path}"),
    _json_spec(1923, "tryhackme_user_api", "developer_security", "TryHackMe Public Rank API", "https://tryhackme.com/api/user/exist/{q_path}", display_url="https://tryhackme.com/p/{q_path}"),
    _html_spec(1924, "ctftime_team_search", "developer_security", "CTFtime Profile Search", "https://ctftime.org/search/?q={q_url}"),
    _json_spec(1925, "codewars_user_api", "developer_security", "Codewars User API", "https://www.codewars.com/api/v1/users/{q_path}", display_url="https://www.codewars.com/users/{q_path}"),
    _html_spec(1926, "leetcode_user_profile", "developer_security", "LeetCode User Profile", "https://leetcode.com/u/{q_path}/"),
    _html_spec(1927, "hackerrank_user_profile", "developer_security", "HackerRank Profile", "https://www.hackerrank.com/profile/{q_path}"),
    _html_spec(1928, "exercism_developer", "developer_security", "Exercism Developer", "https://exercism.org/profiles/{q_path}"),
    _html_spec(1929, "hackaday_io_maker", "developer_security", "Hackaday.io Maker", "https://hackaday.io/{q_path}"),
    _html_spec(1930, "thingiverse_maker", "developer_security", "Thingiverse 3D Maker", "https://www.thingiverse.com/{q_path}/designs"),
    _html_spec(1931, "printables_maker", "developer_security", "Printables.com Maker", "https://www.printables.com/@{q_path}"),
    _dork_spec(1932, "hackthebox_dork", "developer_security", "HackTheBox Profile Dork", 'site:app.hackthebox.com/users "{q}"', "https://www.hackthebox.com/"),
    _dork_spec(1933, "rootme_org_dork", "developer_security", "Root-Me Profile Dork", 'site:root-me.org "{q}"', "https://www.root-me.org/"),
    _dork_spec(1934, "jsfiddle_user_dork", "developer_security", "JSFiddle User Dork", 'site:jsfiddle.net/user "{q}"', "https://jsfiddle.net/"),
    _dork_spec(1935, "github_gist_user_dork", "developer_security", "GitHub Gist User Dork", 'site:gist.github.com "{q}"', "https://gist.github.com/"),

    # --- 1936-1975: Forums, Q&A, Knowledge, Civic & Hobby Communities (40 modules) ---
    _json_spec(1936, "reddit_user_about_api", "forums_communities", "Reddit User About JSON", "https://www.reddit.com/user/{q_path}/about.json", result_key="data", display_url="https://www.reddit.com/user/{q_path}"),
    _html_spec(1937, "wikipedia_user_page", "forums_communities", "English Wikipedia User Page", "https://en.wikipedia.org/wiki/User:{q_path}"),
    _html_spec(1938, "wikimedia_commons_user", "forums_communities", "Wikimedia Commons User", "https://commons.wikimedia.org/wiki/User:{q_path}"),
    _html_spec(1939, "openstreetmap_user", "forums_communities", "OpenStreetMap Mapper", "https://www.openstreetmap.org/user/{q_path}"),
    _html_spec(1940, "archive_org_uploader", "forums_communities", "Internet Archive Uploader", "https://archive.org/details/@{q_path}"),
    _html_spec(1941, "goodreads_reader_profile", "forums_communities", "Goodreads Reader Profile", "https://www.goodreads.com/{q_path}"),
    _html_spec(1942, "librarything_member", "forums_communities", "LibraryThing Member", "https://www.librarything.com/profile/{q_path}"),
    _html_spec(1943, "storygraph_reader", "forums_communities", "The StoryGraph Reader", "https://app.thestorygraph.com/profile/{q_path}"),
    _html_spec(1944, "letterboxd_film_profile", "forums_communities", "Letterboxd Film Diary", "https://letterboxd.com/{q_path}/"),
    _html_spec(1945, "trakt_tv_profile", "forums_communities", "Trakt.tv Watchlist Profile", "https://trakt.tv/users/{q_path}"),
    _html_spec(1946, "myanimelist_user", "forums_communities", "MyAnimeList Profile", "https://myanimelist.net/profile/{q_path}"),
    _html_spec(1947, "anilist_user_profile", "forums_communities", "AniList User Profile", "https://anilist.co/user/{q_path}/"),
    _html_spec(1948, "rateyourmusic_user", "forums_communities", "RateYourMusic Profile", "https://rateyourmusic.com/~{q_path}"),
    _html_spec(1949, "discogs_collector", "forums_communities", "Discogs Collector Profile", "https://www.discogs.com/user/{q_path}"),
    _html_spec(1950, "lastfm_listener_profile", "forums_communities", "Last.fm Listener Profile", "https://www.last.fm/user/{q_path}"),
    _html_spec(1951, "genius_contributor", "forums_communities", "Genius Lyrics Contributor", "https://genius.com/{q_path}"),
    _html_spec(1952, "tmdb_user_profile", "forums_communities", "TMDB Member Profile", "https://www.themoviedb.org/u/{q_path}"),
    _html_spec(1953, "untappd_user_profile", "forums_communities", "Untappd Beer Check-in Profile", "https://untappd.com/user/{q_path}"),
    _html_spec(1954, "alltrails_hiker_profile", "forums_communities", "AllTrails Hiker Profile", "https://www.alltrails.com/members/{q_path}"),
    _html_spec(1955, "komoot_route_profile", "forums_communities", "Komoot Outdoor Profile", "https://www.komoot.com/user/{q_path}"),
    _html_spec(1956, "geocaching_profile", "forums_communities", "Geocaching Member Profile", "https://www.geocaching.com/p/?u={q_url}"),
    _json_spec(1957, "inaturalist_observer_api", "forums_communities", "iNaturalist Observer API", "https://api.inaturalist.org/v1/users/autocomplete?q={q_url}", result_key="results", display_url="https://www.inaturalist.org/people/{q_path}"),
    _html_spec(1958, "zooniverse_citizen_sci", "forums_communities", "Zooniverse Citizen Scientist", "https://www.zooniverse.org/users/{q_path}"),
    _html_spec(1959, "instructables_member", "forums_communities", "Instructables Maker", "https://www.instructables.com/member/{q_path}/"),
    _html_spec(1960, "ravelry_crafter_profile", "forums_communities", "Ravelry Crafter Profile", "https://www.ravelry.com/people/{q_path}"),
    _html_spec(1961, "myminifactory_designer", "forums_communities", "MyMiniFactory 3D Designer", "https://www.myminifactory.com/users/{q_path}"),
    _html_spec(1962, "cults3d_designer", "forums_communities", "Cults3D Designer Profile", "https://cults3d.com/en/users/{q_path}/3d-models"),
    _html_spec(1963, "grabcad_engineer", "forums_communities", "GrabCAD Engineer Profile", "https://grabcad.com/{q_path}"),
    _html_spec(1964, "sketchfab_3d_artist", "forums_communities", "Sketchfab 3D Artist", "https://sketchfab.com/{q_path}"),
    _html_spec(1965, "houzz_pro_profile", "forums_communities", "Houzz Designer Profile", "https://www.houzz.com/user/{q_path}"),
    _dork_spec(1966, "quora_profile_dork", "forums_communities", "Quora Profile Dork", 'site:quora.com/profile "{q}"', "https://www.quora.com/"),
    _dork_spec(1967, "discourse_meta_dork", "forums_communities", "Discourse Meta Profile Dork", 'site:meta.discourse.org/u "{q}"', "https://meta.discourse.org/"),
    _dork_spec(1968, "strava_athlete_dork", "forums_communities", "Strava Athlete Dork", 'site:strava.com/athletes "{q}"', "https://www.strava.com/"),
    _dork_spec(1969, "vivino_user_dork", "forums_communities", "Vivino Wine Profile Dork", 'site:vivino.com/users "{q}"', "https://www.vivino.com/"),
    _dork_spec(1970, "imdb_user_dork", "forums_communities", "IMDb User / Name Dork", 'site:imdb.com/user OR site:imdb.com/name "{q}"', "https://www.imdb.com/"),
    _dork_spec(1971, "metacritic_user_dork", "forums_communities", "Metacritic Reviewer Dork", 'site:metacritic.com/user "{q}"', "https://www.metacritic.com/"),
    _dork_spec(1972, "ebird_observer_dork", "forums_communities", "eBird Observer Dork", 'site:ebird.org/profile "{q}"', "https://ebird.org/"),
    _dork_spec(1973, "wikidata_person_dork", "forums_communities", "Wikidata Entity Dork", 'site:wikidata.org/wiki "{q}"', "https://www.wikidata.org/"),
    _dork_spec(1974, "archdaily_profile_dork", "forums_communities", "ArchDaily Profile Dork", 'site:archdaily.com "{q}"', "https://www.archdaily.com/"),
    _dork_spec(1975, "garmin_connect_dork", "forums_communities", "Garmin Connect Athlete Dork", 'site:connect.garmin.com/modern/profile "{q}"', "https://connect.garmin.com/"),

    # --- 1976-2020: Regional Social, Messaging, Professional & Open-Web Identity (45 modules) ---
    _html_spec(1976, "telegram_public_preview", "regional_global_social", "Telegram t.me Public Preview", "https://t.me/{q_path}"),
    _html_spec(1977, "vk_public_profile", "regional_global_social", "VKontakte Public Profile", "https://vk.com/{q_path}"),
    _html_spec(1978, "ok_ru_public_profile", "regional_global_social", "Odnoklassniki Public Profile", "https://ok.ru/{q_path}"),
    _html_spec(1979, "pikabu_user_profile", "regional_global_social", "Pikabu User Profile", "https://pikabu.ru/@{q_path}"),
    _html_spec(1980, "habr_tech_author", "regional_global_social", "Habr Tech Author Profile", "https://habr.com/en/users/{q_path}/"),
    _html_spec(1981, "qiita_developer_profile", "regional_global_social", "Qiita Japan Developer", "https://qiita.com/{q_path}"),
    _html_spec(1982, "zenn_dev_author", "regional_global_social", "Zenn.dev Japan Tech Author", "https://zenn.dev/{q_path}"),
    _html_spec(1983, "hatena_blog_profile", "regional_global_social", "Hatena ID Profile", "https://profile.hatena.ne.jp/{q_path}/"),
    _html_spec(1984, "ameba_jp_blog", "regional_global_social", "Ameba.jp Blog", "https://ameblo.jp/{q_path}/"),
    _html_spec(1985, "tistory_korea_blog", "regional_global_social", "Tistory Korea Blog", "https://{q_lower}.tistory.com"),
    _html_spec(1986, "naver_blog_profile", "regional_global_social", "Naver Korea Blog", "https://blog.naver.com/{q_path}"),
    _html_spec(1987, "speakerdeck_presenter", "regional_global_social", "SpeakerDeck Presenter", "https://speakerdeck.com/{q_path}"),
    _html_spec(1988, "slideshare_presenter", "regional_global_social", "SlideShare Presenter", "https://www.slideshare.net/{q_path}"),
    _json_spec(1989, "orcid_researcher_api", "regional_global_social", "ORCID Researcher Search API", "https://pub.orcid.org/v3.0/search/?q={q_url}", result_key="result", target_types=_PERSON_HANDLE_TYPES),
    _json_spec(1990, "openalex_author_api", "regional_global_social", "OpenAlex Author Search API", "https://api.openalex.org/authors?search={q_url}&per-page=5", result_key="results", target_types=_PERSON_HANDLE_TYPES),
    _json_spec(1991, "semantic_scholar_author", "regional_global_social", "Semantic Scholar Author API", "https://api.semanticscholar.org/graph/v1/author/search?query={q_url}&limit=5", result_key="data", target_types=_PERSON_HANDLE_TYPES),
    _json_spec(1992, "dblp_author_api", "regional_global_social", "DBLP Computer Science Author", "https://dblp.org/search/author/api?q={q_url}&format=json", result_key="result.hits.hit", target_types=_PERSON_HANDLE_TYPES),
    _html_spec(1993, "producthunt_maker_profile", "regional_global_social", "ProductHunt Maker Profile", "https://www.producthunt.com/@{q_path}"),
    _html_spec(1994, "indiehackers_founder", "regional_global_social", "IndieHackers Founder", "https://www.indiehackers.com/{q_path}"),
    _html_spec(1995, "f6s_founder_profile", "regional_global_social", "F6S Startup Founder", "https://www.f6s.com/{q_path}"),
    _html_spec(1996, "threads_net_profile", "regional_global_social", "Threads.net Public Profile", "https://www.threads.net/@{q_path}"),
    _html_spec(1997, "pinterest_user_profile", "regional_global_social", "Pinterest Public Profile", "https://www.pinterest.com/{q_path}/"),
    _dork_spec(1998, "instagram_profile_dork", "regional_global_social", "Instagram Public Profile Dork", 'site:instagram.com "{q}"', "https://www.instagram.com/"),
    _dork_spec(1999, "tiktok_creator_dork", "regional_global_social", "TikTok Creator Profile Dork", 'site:tiktok.com/@ "{q}"', "https://www.tiktok.com/"),
    _dork_spec(2000, "x_twitter_profile_dork", "regional_global_social", "X / Twitter Profile Dork", 'site:x.com OR site:twitter.com "{q}"', "https://x.com/"),
    _dork_spec(2001, "facebook_public_dork", "regional_global_social", "Facebook Public Profile Dork", 'site:facebook.com "{q}"', "https://www.facebook.com/"),
    _dork_spec(2002, "linkedin_public_dork", "regional_global_social", "LinkedIn Public Profile Dork", 'site:linkedin.com/in "{q}"', "https://www.linkedin.com/"),
    _dork_spec(2003, "snapchat_public_dork", "regional_global_social", "Snapchat Public Profile Dork", 'site:snapchat.com/add "{q}"', "https://www.snapchat.com/"),
    _dork_spec(2004, "discord_disboard_dork", "regional_global_social", "Discord / Disboard Mention Dork", 'site:disboard.org OR site:discord.com "{q}"', "https://disboard.org/"),
    _dork_spec(2005, "weibo_profile_dork", "regional_global_social", "Sina Weibo Profile Dork", 'site:weibo.com "{q}"', "https://weibo.com/"),
    _dork_spec(2006, "zhihu_author_dork", "regional_global_social", "Zhihu Author Profile Dork", 'site:zhihu.com/people "{q}"', "https://www.zhihu.com/"),
    _dork_spec(2007, "douban_user_dork", "regional_global_social", "Douban User Profile Dork", 'site:douban.com/people "{q}"', "https://www.douban.com/"),
    _dork_spec(2008, "xiaohongshu_dork", "regional_global_social", "Xiaohongshu / RED Profile Dork", 'site:xiaohongshu.com/user "{q}"', "https://www.xiaohongshu.com/"),
    _dork_spec(2009, "wantedly_profile_dork", "regional_global_social", "Wantedly Japan Profile Dork", 'site:wantedly.com/id "{q}"', "https://www.wantedly.com/"),
    _dork_spec(2010, "xing_profile_dork", "regional_global_social", "XING DACH Professional Dork", 'site:xing.com/profile "{q}"', "https://www.xing.com/"),
    _dork_spec(2011, "viadeo_profile_dork", "regional_global_social", "Viadeo Francophone Dork", 'site:viadeo.journaldunet.com "{q}"', "https://viadeo.journaldunet.com/"),
    _dork_spec(2012, "researchgate_profile_dork", "regional_global_social", "ResearchGate Profile Dork", 'site:researchgate.net/profile "{q}"', "https://www.researchgate.net/"),
    _dork_spec(2013, "academia_edu_dork", "regional_global_social", "Academia.edu Profile Dork", 'site:academia.edu "{q}"', "https://www.academia.edu/"),
    _dork_spec(2014, "google_scholar_dork", "regional_global_social", "Google Scholar Profile Dork", 'site:scholar.google.com/citations "{q}"', "https://scholar.google.com/"),
    _dork_spec(2015, "ssrn_author_dork", "regional_global_social", "SSRN Author Profile Dork", 'site:papers.ssrn.com "{q}"', "https://www.ssrn.com/"),
    _dork_spec(2016, "crunchbase_person_dork", "regional_global_social", "Crunchbase Person Dork", 'site:crunchbase.com/person "{q}"', "https://www.crunchbase.com/"),
    _dork_spec(2017, "dzen_ru_channel_dork", "regional_global_social", "Dzen.ru Creator Channel Dork", 'site:dzen.ru "{q}"', "https://dzen.ru/"),
    _dork_spec(2018, "line_voom_dork", "regional_global_social", "LINE Official / Voom Dork", 'site:line.me "{q}"', "https://line.me/"),
    _dork_spec(2019, "kakao_brunch_dork", "regional_global_social", "Kakao Brunch Author Dork", 'site:brunch.co.kr/@ "{q}"', "https://brunch.co.kr/"),
    _dork_spec(2020, "webfinger_open_identity_dork", "regional_global_social", "Open-Web WebFinger / rel=me Dork", '".well-known/webfinger" OR "rel=me" "{q}"', "https://webfinger.net/"),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    """Build a named OSINT check function bound to a single module spec."""
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['name']}"
    _check.__doc__ = f"Module {spec['id']}: {spec['label']} ({spec['category']})."
    return _check


BATCH_1721_2020_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_1721_2020_MODULES[_fn_name] = _fn

BATCH_FUNCTIONS = BATCH_1721_2020_MODULES


def run_batch_1721_2020(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    t_type = (target_type or "keyword").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    if t_type == "all":
        matching = list(MODULE_SPECS)
    else:
        matching = [s for s in MODULE_SPECS if t_type in s["target_types"]]

    if not matching:
        return []

    matching.sort(key=lambda s: (s["priority"], s["id"]))
    selected = matching[:limit] if limit and limit > 0 else matching

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {
            pool.submit(BATCH_1721_2020_MODULES[f"check_{s['name']}"], t_val): s["id"]
            for s in selected
        }
        ordered: list[tuple[int, dict[str, Any]]] = []
        for fut in as_completed(future_map):
            mod_id = future_map[fut]
            try:
                ordered.append((mod_id, fut.result()))
            except Exception as exc:
                ordered.append(
                    (
                        mod_id,
                        make_result(
                            f"module_{mod_id}",
                            "identity_social_creator",
                            t_val,
                            found=False,
                            error=f"Execution error: {exc}",
                        ),
                    )
                )
        ordered.sort(key=lambda item: item[0])
        results = [item[1] for item in ordered]

    return results
