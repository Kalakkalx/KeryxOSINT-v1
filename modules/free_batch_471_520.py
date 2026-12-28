"""Modules 471-520: Messaging/Gaming/Social Graph OSINT (471-495) & Behavioral/Stylometry/Feeds (496-520).

All 50 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import html
import ipaddress
import json
import math
import random
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import (
        DISPOSABLE_DOMAINS as _BASE_DISPOSABLE,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_xml,
    )
    from modules.free_batch_321_370 import _dork_ddg_bing
    from modules.free_batch_371_420 import _resolve_dns_with_doh
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        DISPOSABLE_DOMAINS as _BASE_DISPOSABLE,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_xml,
    )
    from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    from free_batch_371_420 import _resolve_dns_with_doh  # type: ignore


_DESKTOP_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

_CACHE_LOCK = threading.Lock()
_FEED_CACHE: dict[str, tuple[float, Any]] = {}


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_UAS),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _clean_domain(domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _dork_module(mod: str, cat: str, ident: str, query: str) -> dict[str, Any]:
    if not ident:
        return make_result(mod, cat, ident, error="Empty query")
    hits, errs = _dork_ddg_bing(query, limit=10)
    if not hits:
        if errs and len(errs) == 2:
            return make_result(mod, cat, ident, error="; ".join(errs))
        return make_result(mod, cat, ident, found=False)
    return make_result(mod, cat, ident, found=True, url=hits[0]["url"], data={"query": query, "count": len(hits), "results": hits})


def _cached_lines(key: str, url: str, ttl: int) -> tuple[list[str], str | None]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _FEED_CACHE.get(key)
        if cached and (now - cached[0]) < ttl:
            return cached[1], None
    resp, err, _ = safe_get(url, headers=_headers(), timeout=8)
    if err or resp is None:
        return [], err or "Request failed"
    if resp.status_code != 200:
        return [], f"HTTP {resp.status_code}"
    lines = [ln.strip() for ln in (resp.text or "").splitlines() if ln.strip() and not ln.strip().startswith(("#", ";"))]
    with _CACHE_LOCK:
        _FEED_CACHE[key] = (now, lines)
    return lines, None


# =============================================================================
# PILLAR 7: MESSAGING, VOIP, GAMING & SOCIAL GRAPH OSINT (471-495)
# =============================================================================

def decode_discord_snowflake_id(snowflake_id: str) -> dict[str, Any]:
    """471. Decode 64-bit Discord snowflake ID ((id >> 22) + 1420070400000) to UTC timestamp."""
    mod, cat = "decode_discord_snowflake_id", "Messaging Forensics"
    raw = str(snowflake_id or "").strip()
    if not re.fullmatch(r"\d{15,21}", raw):
        return make_result(mod, cat, raw, found=False, error="Invalid Discord snowflake ID")
    sid = int(raw)
    ms = (sid >> 22) + 1420070400000
    dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    if dt.year < 2015 or dt.year > 2035:
        return make_result(mod, cat, raw, found=False, error="Decoded year out of Discord range")
    return make_result(
        mod,
        cat,
        raw,
        found=True,
        data={
            "snowflake_id": raw,
            "created_utc": dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC",
            "created_iso": dt.isoformat().replace("+00:00", "Z"),
            "timestamp_ms": ms,
            "worker_id": (sid & 0x3E0000) >> 17,
            "process_id": (sid & 0x1F000) >> 12,
            "increment": sid & 0xFFF,
        },
    )


def decode_twitter_x_snowflake_id(tweet_id: str) -> dict[str, Any]:
    """472. Decode 64-bit X/Twitter snowflake ID ((id >> 22) + 1288834974657) to UTC timestamp."""
    mod, cat = "decode_twitter_x_snowflake_id", "Social Forensics"
    raw = str(tweet_id or "").strip()
    if not re.fullmatch(r"\d{15,21}", raw):
        return make_result(mod, cat, raw, found=False, error="Invalid Twitter/X snowflake ID")
    sid = int(raw)
    ms = (sid >> 22) + 1288834974657
    dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    if dt.year < 2010 or dt.year > 2035:
        return make_result(mod, cat, raw, found=False, error="Decoded year out of X/Twitter range")
    return make_result(
        mod,
        cat,
        raw,
        found=True,
        url=f"https://x.com/i/web/status/{raw}",
        data={
            "snowflake_id": raw,
            "created_utc": dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC",
            "created_iso": dt.isoformat().replace("+00:00", "Z"),
            "timestamp_ms": ms,
        },
    )


def check_telegram_bot_getme(bot_token: str) -> dict[str, Any]:
    """473. Query Telegram Bot getMe API for token validation and bot metadata."""
    mod, cat = "telegram_bot_getme", "Messaging Forensics"
    tok = (bot_token or "").strip()
    if not re.fullmatch(r"\d{8,10}:[A-Za-z0-9_-]{35}", tok):
        return make_result(mod, cat, "[invalid-token]", found=False, error="Invalid Telegram bot token format")
    ep = f"https://api.telegram.org/bot{tok}/getMe"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, tok.split(":", 1)[0], data=meta, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("ok"):
        return make_result(mod, cat, tok.split(":", 1)[0], found=False)
    bot = payload.get("result") or {}
    uname = bot.get("username")
    return make_result(
        mod,
        cat,
        f"@{uname}" if uname else tok.split(":", 1)[0],
        found=True,
        url=f"https://t.me/{uname}" if uname else None,
        data={"bot_id": bot.get("id"), "username": uname, "first_name": bot.get("first_name"), "can_join_groups": bot.get("can_join_groups")},
    )


def check_telegram_channel_forwarded_from(username: str) -> dict[str, Any]:
    """474. Fetch t.me/s/{username} and extract Forwarded-from channel links/usernames."""
    mod, cat = "telegram_channel_forwarded_from", "Messaging Forensics"
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return make_result(mod, cat, uname, error="Empty username")
    ep = f"https://t.me/s/{quote(uname, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, uname, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, uname, found=False)
    body = resp.text or ""
    if "tgme_channel_info" not in body and "tgme_widget_message" not in body:
        return make_result(mod, cat, uname, found=False)
    fwds = re.findall(r'tgme_widget_message_forwarded_from[^>]*>.*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', body, re.DOTALL | re.IGNORECASE)
    linked: list[dict[str, str]] = []
    seen: set[str] = set()
    for href, label_html in fwds[:25]:
        h_clean = html.unescape(href).strip()
        if h_clean in seen:
            continue
        seen.add(h_clean)
        lbl = re.sub(r"<[^>]+>", "", html.unescape(label_html)).strip()
        linked.append({"name": lbl, "url": h_clean})
    if not linked:
        return make_result(mod, cat, uname, found=False)
    return make_result(mod, cat, uname, found=True, url=ep, data={"forwarded_channels": linked})


def check_whatsapp_group_invite_meta(invite_code: str) -> dict[str, Any]:
    """475. Fetch WhatsApp group invite OpenGraph title & icon."""
    mod, cat = "whatsapp_group_invite_meta", "Messaging Forensics"
    raw = (invite_code or "").strip()
    code = raw.rstrip("/").rsplit("/", 1)[-1] if "chat.whatsapp.com/" in raw.lower() else raw
    if not re.fullmatch(r"[A-Za-z0-9]{15,30}", code):
        return make_result(mod, cat, raw, found=False, error="Invalid WhatsApp invite code")
    ep = f"https://chat.whatsapp.com/{code}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, code, found=False, error=err)
    body = resp.text or ""
    tm = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']*)["\']', body, re.IGNORECASE)
    im = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']*)["\']', body, re.IGNORECASE)
    title = html.unescape(tm.group(1)).strip() if tm else ""
    img = html.unescape(im.group(1)).strip() if im else ""
    if not title or title in ("WhatsApp Group Invite", "Share on WhatsApp"):
        return make_result(mod, cat, code, found=False)
    return make_result(mod, cat, code, found=True, url=ep, data={"group_title": title, "avatar_url": img or None})


def check_steam_community_xml_full(vanity_or_id: str) -> dict[str, Any]:
    """476. Parse Steam Community XML for steamID64, memberSince, location, realname, and mostPlayedGames."""
    mod, cat = "steam_community_xml_full", "Gaming OSINT"
    val = (vanity_or_id or "").strip()
    if not val:
        return make_result(mod, cat, val, error="Empty Steam vanity or ID64")
    is_id64 = bool(re.fullmatch(r"7656119\d{10}", val))
    ep = f"https://steamcommunity.com/{'profiles' if is_id64 else 'id'}/{quote(val, safe='')}/?xml=1"
    root, err = safe_xml(ep, timeout=8)
    if err or root is None:
        return make_result(mod, cat, val, error=err)
    if (root.findtext("error") or "").strip():
        return make_result(mod, cat, val, found=False)
    sid64 = (root.findtext("steamID64") or "").strip()
    if not sid64:
        return make_result(mod, cat, val, found=False)
    games = [
        {"name": (g.findtext("gameName") or "").strip(), "hours_recent": (g.findtext("hoursPlayed") or "").strip()}
        for g in root.findall(".//mostPlayedGame")[:10]
    ]
    return make_result(
        mod,
        cat,
        val,
        found=True,
        url=f"https://steamcommunity.com/profiles/{sid64}",
        data={
            "steamID64": sid64,
            "steamID": (root.findtext("steamID") or "").strip(),
            "realname": (root.findtext("realname") or "").strip() or None,
            "location": (root.findtext("location") or "").strip() or None,
            "member_since": (root.findtext("memberSince") or "").strip() or None,
            "avatar_url": (root.findtext("avatarFull") or "").strip() or None,
            "most_played_games": games,
        },
    )


def check_steam_vanity_history_dork(steamid64: str) -> dict[str, Any]:
    """477. Dork steamid.uk for historical Steam aliases."""
    return _dork_module("steam_vanity_history_dork", "Gaming OSINT", steamid64, f'site:steamid.uk "{steamid64}"')


def check_faceit_cs2_player_dork(nickname: str) -> dict[str, Any]:
    """478. Dork FACEIT player profiles."""
    return _dork_module("faceit_cs2_player_dork", "Gaming OSINT", nickname, f'site:faceit.com/en/players "{nickname}"')


def check_lichess_user_full_json(username: str) -> dict[str, Any]:
    """479. Fetch full Lichess player profile JSON."""
    mod, cat = "lichess_user_full_json", "Gaming OSINT"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://lichess.org/api/user/{quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, u, data=meta, error=f"HTTP {resp.status_code}")
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("id"):
        return make_result(mod, cat, u, found=False)
    prof = p.get("profile") or {}
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=p.get("url") or f"https://lichess.org/@/{u}",
        data={"username": p.get("username"), "created_at": p.get("createdAt"), "seen_at": p.get("seenAt"), "playtime_sec": (p.get("playTime") or {}).get("total"), "bio": prof.get("bio"), "links": prof.get("links"), "country": prof.get("country")},
    )


def check_chesscom_player_profile(username: str) -> dict[str, Any]:
    """480. Fetch Chess.com public player profile."""
    mod, cat = "chesscom_player_profile", "Gaming OSINT"
    u = (username or "").strip().lstrip("@").lower()
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://api.chess.com/pub/player/{quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, u, data=meta, error=f"HTTP {resp.status_code}")
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("username"):
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=p.get("url") or f"https://www.chess.com/member/{u}", data={"username": p.get("username"), "name": p.get("name"), "country_url": p.get("country"), "joined": p.get("joined"), "last_online": p.get("last_online"), "followers": p.get("followers"), "avatar_url": p.get("avatar")})


def check_vrchat_public_dork(username: str) -> dict[str, Any]:
    """481. Dork vrchat.com/home/user profiles."""
    return _dork_module("vrchat_public_dork", "Gaming OSINT", username, f'site:vrchat.com/home/user "{username}"')


def check_nexusmods_user(username: str) -> dict[str, Any]:
    """482. Check NexusMods user profile page."""
    mod, cat = "nexusmods_user", "Gaming OSINT"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://www.nexusmods.com/users/{quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, found=False)
    tm = re.search(r"<title[^>]*>(.*?)</title>", resp.text or "", re.DOTALL | re.IGNORECASE)
    title = html.unescape(tm.group(1)).strip() if tm else ""
    if "not found" in title.lower() or "404" in title:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=ep, data={"title": title[:140]})


def check_modrinth_creator_projects(username: str) -> dict[str, Any]:
    """483. Query Modrinth API v2 user and published projects."""
    mod, cat = "modrinth_creator_projects", "Gaming OSINT"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://api.modrinth.com/v2/user/{quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=err if resp is None else None)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("username"):
        return make_result(mod, cat, u, found=False)
    pr_r, pr_e, _ = safe_get(f"{ep}/projects", headers=_headers(), timeout=6)
    projs = []
    if not pr_e and pr_r is not None and pr_r.status_code == 200:
        pj, pje = safe_json(pr_r)
        if not pje and isinstance(pj, list):
            projs = [x.get("title") for x in pj[:10] if isinstance(x, dict)]
    return make_result(mod, cat, u, found=True, url=f"https://modrinth.com/user/{u}", data={"username": p.get("username"), "name": p.get("name"), "bio": p.get("bio"), "created": p.get("created"), "avatar_url": p.get("avatar_url"), "projects": projs})


def check_spotify_public_playlists_dork(username: str) -> dict[str, Any]:
    """484. Dork Spotify public user profiles."""
    return _dork_module("spotify_public_playlists_dork", "Social Footprint", username, f'site:open.spotify.com/user/ "{username}"')


def check_letterboxd_recent_diary_rss(username: str) -> dict[str, Any]:
    """485. Fetch Letterboxd user diary RSS feed."""
    mod, cat = "letterboxd_recent_diary_rss", "Social Footprint"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://letterboxd.com/{quote(u, safe='')}/rss/"
    root, err = safe_xml(ep, timeout=8)
    if err or root is None:
        return make_result(mod, cat, u, found=False, error=err)
    items = [{"title": (it.findtext("title") or "").strip(), "pubDate": (it.findtext("pubDate") or "").strip(), "link": (it.findtext("link") or "").strip()} for it in root.findall(".//item")[:10]]
    if not items:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=f"https://letterboxd.com/{quote(u, safe='')}/", data={"entry_count": len(items), "entries": items})


def check_goodreads_user_dork(username: str) -> dict[str, Any]:
    """486. Dork Goodreads user profiles."""
    return _dork_module("goodreads_user_dork", "Social Footprint", username, f'site:goodreads.com/user/show "{username}"')


def check_strava_athlete_dork(name: str) -> dict[str, Any]:
    """487. Dork Strava athlete profiles."""
    return _dork_module("strava_athlete_dork", "Social Footprint", name, f'site:strava.com/athletes "{name}"')


def check_duolingo_username_profile(username: str) -> dict[str, Any]:
    """488. Query Duolingo public profile API by username."""
    mod, cat = "duolingo_username_profile", "Social Footprint"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://www.duolingo.com/2017-06-30/users?username={quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=err if resp is None else None)
    p, je = safe_json(resp)
    users = (p or {}).get("users") or [] if not je and isinstance(p, dict) else []
    if not users or not isinstance(users[0], dict):
        return make_result(mod, cat, u, found=False)
    d = users[0]
    return make_result(mod, cat, u, found=True, url=f"https://www.duolingo.com/profile/{quote(u, safe='')}", data={"username": d.get("username"), "name": d.get("name"), "total_xp": d.get("totalXp"), "streak": d.get("streak"), "creation_date": d.get("creationDate"), "learning_language": d.get("learningLanguage")})


def check_freecodecamp_public_profile(username: str) -> dict[str, Any]:
    """489. Query freeCodeCamp public profile API for name, location, GitHub/LinkedIn/Twitter/portfolio."""
    mod, cat = "freecodecamp_public_profile", "Developer Identity"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    resp = None
    err = None
    meta: dict[str, Any] = {}
    for ep in (
        f"https://api.freecodecamp.org/users/get-public-profile?username={quote(u, safe='')}",
        f"https://www.freecodecamp.org/api/users/get-public-profile?username={quote(u, safe='')}",
    ):
        resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
        if not err and resp is not None and resp.status_code == 200:
            break
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, found=False)
    payload, je = safe_json(resp)
    if je or not isinstance(payload, dict) or not payload:
        return make_result(mod, cat, u, found=False)
    user_map = ((payload.get("entities") or {}).get("user")) or {}
    uobj = user_map.get(u) or user_map.get(u.lower()) or (next(iter(user_map.values())) if isinstance(user_map, dict) and user_map else None)
    if not isinstance(uobj, dict) or not uobj:
        if payload.get("username"):
            uobj = payload
        else:
            return make_result(mod, cat, u, found=False)
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://www.freecodecamp.org/{quote(uobj.get('username') or u, safe='')}",
        data={
            "username": uobj.get("username") or u,
            "fullname": uobj.get("name"),
            "location": uobj.get("location"),
            "bio": uobj.get("about"),
            "github_url": uobj.get("githubProfile"),
            "linkedin_url": uobj.get("linkedin"),
            "twitter_url": uobj.get("twitter"),
            "website_url": uobj.get("website"),
            "points": uobj.get("points"),
            "avatar_url": uobj.get("picture"),
        },
    )


def check_devto_articles_user(username: str) -> dict[str, Any]:
    """490. Fetch Dev.to articles by username extracting github_username, twitter_username, and website_url."""
    mod, cat = "devto_articles_user", "Developer Identity"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://dev.to/api/articles?username={quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=err if resp is None else None)
    arts, je = safe_json(resp)
    if je or not isinstance(arts, list) or not arts:
        return make_result(mod, cat, u, found=False)
    user_info = (arts[0].get("user") or {}) if isinstance(arts[0], dict) else {}
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://dev.to/{quote(u, safe='')}",
        data={
            "article_count": len(arts),
            "name": user_info.get("name"),
            "github_username": user_info.get("github_username"),
            "twitter_username": user_info.get("twitter_username"),
            "website_url": user_info.get("website_url"),
            "avatar_url": user_info.get("profile_image"),
            "recent_titles": [a.get("title") for a in arts[:5] if isinstance(a, dict)],
        },
    )


def check_medium_user_feed(username: str) -> dict[str, Any]:
    """491. Fetch Medium user RSS feed."""
    mod, cat = "medium_user_feed", "Social Footprint"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://medium.com/feed/@{quote(u, safe='')}"
    root, err = safe_xml(ep, timeout=8)
    if err or root is None:
        return make_result(mod, cat, u, found=False, error=err)
    items = [{"title": (it.findtext("title") or "").strip(), "link": (it.findtext("link") or "").strip(), "pubDate": (it.findtext("pubDate") or "").strip()} for it in root.findall(".//item")[:10]]
    if not items:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=f"https://medium.com/@{quote(u, safe='')}", data={"post_count": len(items), "posts": items})


def check_kaggle_user_dork(username: str) -> dict[str, Any]:
    """482/492. Dork Kaggle profiles."""
    return _dork_module("kaggle_user_dork", "Developer Identity", username, f'site:kaggle.com "{username}"')


def check_hackernews_firebase_user(username: str) -> dict[str, Any]:
    """493. Query Hacker News Firebase API for user karma, creation time, and about bio."""
    mod, cat = "hackernews_firebase_user", "Developer Identity"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://hacker-news.firebaseio.com/v0/user/{quote(u, safe='')}.json"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=err if resp is None else None)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("id"):
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=f"https://news.ycombinator.com/user?id={quote(u, safe='')}", data={"id": p.get("id"), "karma": p.get("karma"), "created": p.get("created"), "about": p.get("about")})


def check_lobsters_invited_by_tree(username: str) -> dict[str, Any]:
    """494. Query Lobste.rs user JSON to identify invited_by_user social voucher."""
    mod, cat = "lobsters_invited_by_tree", "Social Graph"
    u = (username or "").strip().lstrip("@")
    if not u:
        return make_result(mod, cat, u, error="Empty username")
    ep = f"https://lobste.rs/u/{quote(u, safe='')}.json"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=err if resp is None else None)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("username"):
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=f"https://lobste.rs/u/{quote(u, safe='')}", data={"username": p.get("username"), "invited_by_user": p.get("invited_by_user"), "github_username": p.get("github_username"), "about": p.get("about"), "created_at": p.get("created_at")})


def check_mastodon_webfinger_fediverse(handle: str) -> dict[str, Any]:
    """495. Resolve Fediverse/Mastodon handle (user@instance) via WebFinger."""
    mod, cat = "mastodon_webfinger_fediverse", "Social Graph"
    h = (handle or "").strip().lstrip("@")
    if "@" not in h:
        return make_result(mod, cat, handle, found=False, error="Expected user@instance")
    _, instance = h.split("@", 1)
    ep = f"https://{instance}/.well-known/webfinger?resource=acct:{quote(h, safe='@:')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/jrd+json, application/json"}), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, h, found=False, error=err if resp is None else None)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not p.get("links"):
        return make_result(mod, cat, h, found=False)
    prof_url = next((l.get("href") for l in p["links"] if isinstance(l, dict) and l.get("rel") == "http://webfinger.net/rel/profile-page"), None)
    return make_result(mod, cat, h, found=True, url=prof_url or ep, data={"subject": p.get("subject"), "aliases": p.get("aliases"), "links": p.get("links")})


# =============================================================================
# PILLAR 8: BEHAVIORAL FORENSICS, STYLOMETRY, PERMUTATORS & FEEDS (496-520)
# =============================================================================

def generate_username_mutations(username: str) -> dict[str, Any]:
    """496. Generate 12 realistic username fallback permutations."""
    mod, cat = "generate_username_mutations", "Pivot Intelligence"
    u = re.sub(r"[^A-Za-z0-9._-]", "", (username or "").strip().lstrip("@"))
    if not u or len(u) < 2:
        return make_result(mod, cat, username, found=False, error="Invalid username")
    mutations = [
        f"{u}_dev", f"{u}_official", f"the_{u}", f"real{u}", f"{u}hq",
        f"{u}.dev", f"{u}_01", f"{u}99", f"_{u}_", f"{u}sec",
        u.replace(".", "_"), u.replace("_", "."),
    ]
    deduped = list(dict.fromkeys(m for m in mutations if m != u))[:12]
    return make_result(mod, cat, u, found=True, data={"base_username": u, "mutations": deduped, "pivot_usernames": deduped[:5]})


def generate_corporate_email_permutations(name_and_domain: str) -> dict[str, Any]:
    """497. Generate corporate email guesses from 'First Last @ domain.com' and probe Gravatar existence."""
    mod, cat = "corporate_email_permutations", "Pivot Intelligence"
    raw = (name_and_domain or "").strip()
    if "@" not in raw:
        return make_result(mod, cat, raw, found=False, error="Expected 'First Last @ domain.com'")
    name_part, dom_part = raw.rsplit("@", 1)
    dom = _clean_domain(dom_part)
    tokens = [re.sub(r"[^a-z]", "", t.lower()) for t in name_part.split() if re.sub(r"[^a-z]", "", t.lower())]
    if not tokens or not dom:
        return make_result(mod, cat, raw, found=False, error="Could not parse name and domain")
    first = tokens[0]
    last = tokens[-1] if len(tokens) > 1 else ""
    perms = [f"{first}@{dom}"]
    if last and last != first:
        perms.extend([f"{first}.{last}@{dom}", f"{first[0]}{last}@{dom}", f"{first}_{last[0]}@{dom}", f"{last}@{dom}"])
    verified_gravatar: list[str] = []
    for em in perms[:5]:
        md5_h = hashlib.md5(em.encode()).hexdigest()
        r, e, _ = safe_get(f"https://en.gravatar.com/{md5_h}.json", headers=_headers(), timeout=4)
        if not e and r is not None and r.status_code == 200:
            verified_gravatar.append(em)
    return make_result(mod, cat, raw, found=True, data={"domain": dom, "permutations": perms, "gravatar_confirmed": verified_gravatar})


def compute_cross_bio_stylometry_similarity(bios: list[str] | str) -> dict[str, Any]:
    """498. Compute character 3-gram cosine similarity across discovered bios to verify same-author style."""
    mod, cat = "cross_bio_stylometry_similarity", "Behavioral Forensics"
    bio_list = [b.strip() for b in (bios if isinstance(bios, list) else str(bios or "").split("|||")) if len(b.strip()) >= 10]
    if len(bio_list) < 2:
        return make_result(mod, cat, "stylometry", found=False, error="Need at least 2 bios (>=10 chars)")

    def _vec(s: str) -> Counter:
        norm = re.sub(r"\s+", " ", s.lower())
        return Counter(norm[i:i + 3] for i in range(max(1, len(norm) - 2)))

    def _cos(c1: Counter, c2: Counter) -> float:
        inter = set(c1) & set(c2)
        num = sum(c1[k] * c2[k] for k in inter)
        den = math.sqrt(sum(v * v for v in c1.values())) * math.sqrt(sum(v * v for v in c2.values()))
        return num / den if den else 0.0

    vecs = [_vec(b) for b in bio_list[:10]]
    scores = [_cos(vecs[i], vecs[j]) for i in range(len(vecs)) for j in range(i + 1, len(vecs))]
    avg_sim = round(sum(scores) / len(scores), 4) if scores else 0.0
    return make_result(mod, cat, f"{len(bio_list)} bios", found=True, data={"bio_count": len(bio_list), "average_cosine_similarity": avg_sim, "max_similarity": round(max(scores), 4), "likely_same_author": avg_sim >= 0.35})


def extract_all_crypto_wallets_from_text(corpus: str) -> dict[str, Any]:
    """499. Extract BTC, ETH, SOL, TRX, and XMR wallet addresses from corpus text."""
    mod, cat = "extract_all_crypto_wallets", "Web3 Forensics"
    txt = str(corpus or "")
    wallets = {
        "btc": list(dict.fromkeys(re.findall(r"\b(?:bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", txt)))[:15],
        "eth_evm": list(dict.fromkeys(re.findall(r"\b0x[a-fA-F0-9]{40}\b", txt)))[:15],
        "tron": list(dict.fromkeys(re.findall(r"\bT[a-km-zA-HJ-NP-Z1-9]{33}\b", txt)))[:15],
        "xmr": list(dict.fromkeys(re.findall(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", txt)))[:10],
    }
    total = sum(len(v) for v in wallets.values())
    return make_result(mod, cat, "corpus", found=total > 0, data={"total_wallets": total, "wallets": wallets})


def extract_all_pgp_ssh_keys_from_text(corpus: str) -> dict[str, Any]:
    """500. Extract SSH public keys and PGP public key blocks from corpus text."""
    mod, cat = "extract_all_pgp_ssh_keys", "Cryptographic Identity"
    txt = str(corpus or "")
    ssh_keys = list(dict.fromkeys(re.findall(r"(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256)\s+[A-Za-z0-9+/=]{32,}(?:\s+\S+)?", txt)))[:15]
    pgp_blocks = re.findall(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", txt, re.DOTALL)[:5]
    found = bool(ssh_keys or pgp_blocks)
    return make_result(mod, cat, "corpus", found=found, data={"ssh_key_count": len(ssh_keys), "ssh_keys": ssh_keys, "pgp_block_count": len(pgp_blocks)})


def reconstruct_chronological_timeline(findings: list[dict[str, Any]] | str | None = None) -> dict[str, Any]:
    """501. Sort every dated event across findings into a unified chronological timeline."""
    mod, cat = "reconstruct_chronological_timeline", "Behavioral Forensics"
    items = findings if isinstance(findings, list) else []
    events: list[dict[str, str]] = []
    date_keys = ("created_at", "creation_date", "created", "created_utc", "created_iso", "joined", "member_since", "upload_date", "publish_date", "date_created")
    for f in items:
        if not isinstance(f, dict) or ("found" in f and not f.get("found")):
            continue
        src = str(f.get("platform") or f.get("module") or "Event")
        data = f.get("ids_data") if isinstance(f.get("ids_data"), dict) else (f.get("data") if isinstance(f.get("data"), dict) else {})
        for k in date_keys:
            val = data.get(k)
            if not val:
                continue
            iso = None
            if isinstance(val, (int, float)) and 946684800 <= float(val) <= 2524608000:
                iso = datetime.fromtimestamp(float(val), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            elif isinstance(val, str) and len(val.strip()) >= 4:
                iso = val.strip()[:24]
            if iso:
                events.append({"date": iso, "source": src, "field": k, "url": str(f.get("url") or "")})
                break
    events.sort(key=lambda e: e["date"])
    return make_result(mod, cat, "timeline", found=bool(events), data={"event_count": len(events), "events": events[:40]})


def compute_24h_utc_sleep_clock(timestamps: list[Any] | str | None = None) -> dict[str, Any]:
    """502. Bucket UTC timestamps into 24 hourly bins and estimate quiet sleep window & UTC offset."""
    mod, cat = "compute_24h_utc_sleep_clock", "Behavioral Forensics"
    raw_list = timestamps if isinstance(timestamps, list) else [t.strip() for t in str(timestamps or "").split(",") if t.strip()]
    buckets = [0] * 24
    valid_cnt = 0
    for ts in raw_list:
        try:
            if isinstance(ts, (int, float)) or re.fullmatch(r"\d{10,13}", str(ts)):
                val = float(ts)
                if val > 1e12:
                    val /= 1000.0
                hr = datetime.fromtimestamp(val, tz=timezone.utc).hour
            else:
                hr = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00")).astimezone(timezone.utc).hour
            buckets[hr] += 1
            valid_cnt += 1
        except Exception:
            continue
    if valid_cnt == 0:
        return make_result(mod, cat, "utc_clock", found=False)
    best_start = min(range(24), key=lambda s: sum(buckets[(s + i) % 24] for i in range(6)))
    sleep_center = (best_start + 3.0) % 24
    off = round(3.5 - sleep_center)
    if off > 14:
        off -= 24
    elif off < -12:
        off += 24
    return make_result(mod, cat, "utc_clock", found=True, data={"timestamp_count": valid_cnt, "hours_utc": buckets, "sleep_window_utc": f"{best_start:02d}:00-{(best_start+6)%24:02d}:00 UTC", "estimated_utc_offset": f"UTC{'+' if off >= 0 else ''}{off}"})


def _check_ip_in_feed(mod: str, url: str, key: str, ttl: int, ip: str) -> dict[str, Any]:
    ip_clean = (ip or "").strip()
    try:
        ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, "Threat Intel", ip_clean, error="Invalid IP")
    lines, err = _cached_lines(key, url, ttl)
    if err:
        return make_result(mod, "Threat Intel", ip_clean, error=err)
    matched = ip_clean in set(lines)
    return make_result(mod, "Threat Intel", ip_clean, found=matched, url=url if matched else None, data={"listed": matched})


def check_tor_exit_nodes_list(ip: str) -> dict[str, Any]:
    """503. Check Tor bulk exit node list (cached 6h)."""
    return _check_ip_in_feed("tor_exit_nodes_list", "https://check.torproject.org/torbulkexitlist", "tor_exits", 21600, ip)


def check_spamhaus_drop_cidr(ip: str) -> dict[str, Any]:
    """504. Check Spamhaus DROP CIDR list (cached 12h)."""
    mod, cat = "spamhaus_drop_cidr", "Threat Intel"
    ip_clean = (ip or "").strip()
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, cat, ip_clean, error="Invalid IP")
    lines, err = _cached_lines("spamhaus_drop", "https://www.spamhaus.org/drop/drop.txt", 43200)
    if err:
        return make_result(mod, cat, ip_clean, error=err)
    for ln in lines:
        cidr = ln.split(";", 1)[0].strip()
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return make_result(mod, cat, ip_clean, found=True, url="https://www.spamhaus.org/drop/", data={"matched_cidr": cidr})
        except ValueError:
            pass
    return make_result(mod, cat, ip_clean, found=False)


def check_cinsscore_badguys_ip(ip: str) -> dict[str, Any]:
    """505. Check CINSscore ci-badguys IP blocklist (cached 6h)."""
    return _check_ip_in_feed("cinsscore_badguys_ip", "https://cinsscore.com/list/ci-badguys.txt", "cinsscore", 21600, ip)


def check_blocklist_de_all_ip(ip: str) -> dict[str, Any]:
    """506. Check blocklist.de all-attackers list (cached 6h)."""
    return _check_ip_in_feed("blocklist_de_all_ip", "https://lists.blocklist.de/lists/all.txt", "blocklist_de", 21600, ip)


def check_emerging_threats_compromised_ip(ip: str) -> dict[str, Any]:
    """507. Check Emerging Threats compromised IPs list (cached 6h)."""
    return _check_ip_in_feed("emerging_threats_compromised_ip", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "et_comp", 21600, ip)


def check_greensnow_ip_blacklist(ip: str) -> dict[str, Any]:
    """508. Check GreenSnow IP blacklist (cached 6h)."""
    return _check_ip_in_feed("greensnow_ip_blacklist", "https://blocklist.greensnow.co/greensnow.txt", "greensnow", 21600, ip)


def check_openphish_feed_url(domain_or_url: str) -> dict[str, Any]:
    """509. Check OpenPhish public feed (cached 2h)."""
    mod, cat = "openphish_feed_url", "Threat Intel"
    target = (domain_or_url or "").strip().lower()
    if not target:
        return make_result(mod, cat, target, error="Empty target")
    lines, err = _cached_lines("openphish", "https://openphish.com/feed.txt", 7200)
    if err:
        return make_result(mod, cat, target, error=err)
    hits = [u for u in lines if target in u.lower()][:10]
    return make_result(mod, cat, target, found=bool(hits), url="https://openphish.com/" if hits else None, data={"matched_urls": hits})


def check_phishtank_url_dork(domain: str) -> dict[str, Any]:
    """510. Dork phishtank.com for domain mentions."""
    dom = _clean_domain(domain)
    return _dork_module("phishtank_url_dork", "Threat Intel", dom, f'site:phishtank.com "{dom}"')


def check_disposable_email_domain_list(domain: str) -> dict[str, Any]:
    """511. Check domain against cached open-source disposable_email_blocklist.conf (24h)."""
    mod, cat = "disposable_email_domain_list", "Email Intelligence"
    dom = _clean_domain(domain.split("@", 1)[-1] if "@" in (domain or "") else domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    lines, err = _cached_lines(
        "disposable_conf",
        "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf",
        86400,
    )
    disp_set = set(lines) | set(_BASE_DISPOSABLE)
    matched = dom in disp_set
    return make_result(mod, cat, dom, found=matched, data={"disposable": matched, "source": "disposable_email_blocklist.conf" if lines else "local_fallback"}, error=err if (err and not matched) else None)


def check_free_webmail_provider_classify(domain: str) -> dict[str, Any]:
    """512. Classify email domain into Corporate, Major Consumer Webmail, Encrypted Mail, or Disposable."""
    mod, cat = "free_webmail_provider_classify", "Email Intelligence"
    dom = _clean_domain(domain.split("@", 1)[-1] if "@" in (domain or "") else domain)
    if not dom or "." not in dom:
        return make_result(mod, cat, dom, error="Invalid domain")
    consumer = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "icloud.com", "aol.com", "mail.com", "yandex.com", "zoho.com"}
    encrypted = {"proton.me", "protonmail.com", "pm.me", "tutanota.com", "tuta.com", "tuta.io", "mailbox.org", "startmail.com", "hey.com", "skiff.com"}
    if dom in _BASE_DISPOSABLE:
        cls = "Disposable"
    elif dom in encrypted:
        cls = "Encrypted/Privacy Mail"
    elif dom in consumer:
        cls = "Major Consumer Webmail"
    else:
        cls = "Corporate Custom Domain"
    return make_result(mod, cat, dom, found=True, data={"domain": dom, "classification": cls})


def check_asn_hosting_vs_residential(asn_org: str) -> dict[str, Any]:
    """513. Classify ASN organization string as Cloud/Datacenter, Mobile Carrier, VPN/Proxy, or Residential ISP."""
    mod, cat = "asn_hosting_vs_residential", "Network Intel"
    org = (asn_org or "").strip()
    if not org:
        return make_result(mod, cat, org, error="Empty ASN org")
    low = org.lower()
    if any(k in low for k in ("vpn", "mullvad", "nordvpn", "expressvpn", "proton ag", "tor exit", "surfshark", "private internet access")):
        kind = "VPN/Proxy"
    elif any(k in low for k in ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "hetzner", "ovh", "linode", "akamai", "vultr", "cloudflare", "oracle", "alibaba", "datacenter", "hosting")):
        kind = "Cloud/Datacenter"
    elif any(k in low for k in ("jio", "airtel", "vodafone", "t-mobile", "verizon wireless", "at&t mobility", "mobile", "cellular", "telecom", "bsnl")):
        kind = "Mobile Carrier"
    else:
        kind = "Residential ISP"
    return make_result(mod, cat, org, found=True, data={"asn_org": org, "classification": kind})


def check_whois_privacy_proxy_detect(whois_text: str) -> dict[str, Any]:
    """514. Detect WHOIS privacy protection services in WHOIS text."""
    mod, cat = "whois_privacy_proxy_detect", "Domain Recon"
    txt = str(whois_text or "")
    markers = ("Domains By Proxy", "PrivacyGuardian", "Withheld for Privacy", "REDACTED FOR PRIVACY", "Contact Privacy Inc", "WhoisGuard", "Identity Protect")
    matched = [m for m in markers if m.lower() in txt.lower()]
    return make_result(mod, cat, "whois_privacy", found=bool(matched), data={"privacy_protected": bool(matched), "matched_markers": matched})


def check_domain_typosquat_variants(domain: str) -> dict[str, Any]:
    """515. Generate homoglyph/omission/swap typosquat domains and check active DNS A records."""
    mod, cat = "domain_typosquat_variants", "Brand & Domain Protection"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(mod, cat, dom, error="Invalid domain")
    label, tld = dom.split(".", 1)
    if len(label) < 4:
        return make_result(mod, cat, dom, found=False)
    candidates: list[str] = []
    # Omission + adjacent swaps + l/i homoglyph
    for i in range(min(len(label), 6)):
        candidates.append(f"{label[:i] + label[i+1:]}.{tld}")
    for i in range(min(len(label) - 1, 5)):
        swapped = list(label)
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        candidates.append(f"{''.join(swapped)}.{tld}")
    for a, b in (("l", "1"), ("o", "0"), ("m", "rn"), ("i", "l")):
        if a in label:
            candidates.append(f"{label.replace(a, b, 1)}.{tld}")
    unique_cands = list(dict.fromkeys(c for c in candidates if c != dom))[:8]
    active: list[dict[str, Any]] = []
    for cand in unique_cands:
        ips, _ = _resolve_dns_with_doh(cand, "A")
        if ips:
            active.append({"domain": cand, "a_records": ips[:4]})
    if not active:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=f"https://{active[0]['domain']}", data={"active_typosquats": active})


def check_reverse_whois_registrant_dork(org_or_email: str) -> dict[str, Any]:
    """516. Dork ViewDNS/Whoxy reverse WHOIS for registrant org or email."""
    return _dork_module("reverse_whois_registrant_dork", "Domain Recon", org_or_email, f'(site:viewdns.info/reversewhois OR site:whoxy.com) "{org_or_email}"')


def check_builtwith_wappalyzer_dork(domain: str) -> dict[str, Any]:
    """517. Dork BuiltWith technology profile."""
    dom = _clean_domain(domain)
    return _dork_module("builtwith_wappalyzer_dork", "Tech Stack", dom, f'site:builtwith.com "{dom}"')


def check_netcraft_site_report_dork(domain: str) -> dict[str, Any]:
    """518. Dork Netcraft site report."""
    dom = _clean_domain(domain)
    return _dork_module("netcraft_site_report_dork", "Domain Recon", dom, f'site:sitereport.netcraft.com "{dom}"')


def check_securityheaders_io_dork(domain: str) -> dict[str, Any]:
    """519. Dork SecurityHeaders.com scan report."""
    dom = _clean_domain(domain)
    return _dork_module("securityheaders_io_dork", "Attack Surface", dom, f'site:securityheaders.com "{dom}"')


def generate_executive_risk_matrix(findings: list[dict[str, Any]] | str | None = None) -> dict[str, Any]:
    """520. Aggregate Identity, Infrastructure, Dark/Breach, Corporate/KYB, and On-Chain scores into 5-axis matrix."""
    mod, cat = "executive_risk_matrix", "Risk Matrix"
    items = findings if isinstance(findings, list) else []
    axes = {"identity": 0, "infrastructure": 0, "dark_and_breach": 0, "corporate_kyb": 0, "on_chain": 0}
    for f in items:
        if not isinstance(f, dict) or ("found" in f and not f.get("found")):
            continue
        m = str(f.get("module") or f.get("platform") or "").lower()
        c = str(f.get("category") or "").lower()
        if any(k in c for k in ("identity", "social", "profile", "developer", "email", "phone", "messaging", "gaming")):
            axes["identity"] = min(100, axes["identity"] + 15)
        if any(k in c for k in ("attack surface", "domain", "network", "cloud", "tls", "exposed")) or any(k in m for k in ("swagger", "actuator", "graphql", "git", "env")):
            axes["infrastructure"] = min(100, axes["infrastructure"] + 20)
        if any(k in c for k in ("breach", "stealer", "ransomware", "dark", "threat")) or any(k in m for k in ("xposedornot", "hudsonrock", "ransomware", "ahmia", "feodo")):
            axes["dark_and_breach"] = min(100, axes["dark_and_breach"] + 25)
        if any(k in c for k in ("kyb", "corporate", "regulatory", "legal", "sanctions")) or any(k in m for k in ("gstin", "mca", "sebi", "gleif", "sec_edgar")):
            axes["corporate_kyb"] = min(100, axes["corporate_kyb"] + 20)
        if any(k in c for k in ("web3", "crypto")) or any(k in m for k in ("blockscout", "mempool", "ens", "solana", "ton", "ofac_crypto")):
            axes["on_chain"] = min(100, axes["on_chain"] + 20)

    overall = round(sum(axes.values()) / 5.0)
    return make_result(mod, cat, "risk_matrix", found=any(axes.values()), data={"axes": axes, "overall_score": overall})


# =============================================================================
# Orchestrator
# =============================================================================

def run_batch_471_520(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Modules 471-520 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "username":
        u = t_val.lstrip("@")
        tasks = [
            (check_telegram_channel_forwarded_from, u),
            (check_steam_community_xml_full, u),
            (check_faceit_cs2_player_dork, u),
            (check_lichess_user_full_json, u),
            (check_chesscom_player_profile, u),
            (check_vrchat_public_dork, u),
            (check_nexusmods_user, u),
            (check_modrinth_creator_projects, u),
            (check_spotify_public_playlists_dork, u),
            (check_letterboxd_recent_diary_rss, u),
            (check_goodreads_user_dork, u),
            (check_duolingo_username_profile, u),
            (check_freecodecamp_public_profile, u),
            (check_devto_articles_user, u),
            (check_medium_user_feed, u),
            (check_kaggle_user_dork, u),
            (check_hackernews_firebase_user, u),
            (check_lobsters_invited_by_tree, u),
            (generate_username_mutations, u),
        ]
        if "@" in u:
            tasks.append((check_mastodon_webfinger_fediverse, u))
    elif t_type == "steam_id":
        tasks = [(check_steam_community_xml_full, t_val), (check_steam_vanity_history_dork, t_val)]
    elif t_type == "discord_invite":
        tasks = [(decode_discord_snowflake_id, t_val)]
    elif t_type == "snowflake":
        tasks = [(decode_discord_snowflake_id, t_val), (decode_twitter_x_snowflake_id, t_val)]
    elif t_type == "email":
        dom = t_val.split("@", 1)[1] if "@" in t_val else ""
        tasks = [(check_reverse_whois_registrant_dork, t_val)]
        if dom:
            tasks.extend([(check_disposable_email_domain_list, dom), (check_free_webmail_provider_classify, dom)])
    elif t_type == "domain":
        dom = _clean_domain(t_val)
        tasks = [
            (check_openphish_feed_url, dom), (check_phishtank_url_dork, dom),
            (check_disposable_email_domain_list, dom), (check_domain_typosquat_variants, dom),
            (check_builtwith_wappalyzer_dork, dom), (check_netcraft_site_report_dork, dom),
            (check_securityheaders_io_dork, dom), (check_reverse_whois_registrant_dork, dom),
        ]
    elif t_type == "ip":
        tasks = [
            (check_tor_exit_nodes_list, t_val), (check_spamhaus_drop_cidr, t_val),
            (check_cinsscore_badguys_ip, t_val), (check_blocklist_de_all_ip, t_val),
            (check_emerging_threats_compromised_ip, t_val), (check_greensnow_ip_blacklist, t_val),
        ]
    elif t_type == "person":
        tasks = [(check_strava_athlete_dork, t_val)]
    elif t_type == "company":
        tasks = [(check_reverse_whois_registrant_dork, t_val)]

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))

    risk_card = generate_executive_risk_matrix(results)
    if risk_card.get("found"):
        results.append(risk_card)
    return results
