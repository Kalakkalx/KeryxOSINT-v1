"""Modules 521-560: Social, Creator, Community & Knowledge Platforms.

All 40 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import random
import re
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import (
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing helper unavailable"]


_DESKTOP_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
)

_BOT_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "please verify you are a human",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "just a moment...",
    "unusual traffic from your computer",
)


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_UAS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _clean_user(username: str) -> str:
    return (username or "").strip().lstrip("@").strip("/")


def _clean_domain(domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip().lower()
    if "@" in raw and "://" not in raw:
        raw = raw.split("@", 1)[1]
    if ":" in raw and "://" not in raw and not raw.startswith("["):
        # Handle Matrix @user:domain.com or host:port
        parts = raw.split(":", 1)
        if "." in parts[1]:
            raw = parts[1]
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _is_bot_challenge(resp: Any) -> bool:
    if resp is None:
        return False
    body = (resp.text or "")[:4000].lower()
    return any(m in body for m in _BOT_MARKERS)


def _extract_meta(text: str) -> dict[str, str]:
    """Extract title and OpenGraph/standard meta tags from HTML."""
    out: dict[str, str] = {}
    if not text:
        return out
    t_m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if t_m:
        title = re.sub(r"\s+", " ", html.unescape(t_m.group(1))).strip()
        if title:
            out["title"] = title[:200]

    for key, attr_pat in (
        ("og_title", r'(?:property|name)=["\']og:title["\']'),
        ("og_description", r'(?:property|name)=["\']og:description["\']'),
        ("og_image", r'(?:property|name)=["\']og:image["\']'),
        ("description", r'name=["\']description["\']'),
    ):
        m = re.search(
            rf'<meta[^>]+{attr_pat}[^>]+content=["\']([^"\']*)["\']',
            text,
            re.IGNORECASE,
        )
        if not m:
            m = re.search(
                rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]+{attr_pat}',
                text,
                re.IGNORECASE,
            )
        if m:
            val = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
            if val:
                out[key] = val[:400]
    return out


def _check_html_profile(
    module: str,
    category: str,
    identifier: str,
    url: str,
    *,
    not_found_markers: tuple[str, ...] = ("page not found", "404", "user not found"),
    generic_titles: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Shared helper for HTTP HTML profile existence & metadata extraction."""
    if not identifier:
        return make_result(module, category, identifier, error="Empty identifier")

    resp, err, meta = safe_get(url, headers=_headers())
    if err or resp is None:
        return make_result(module, category, identifier, url=url, data=meta, error=err or "No response")

    status = resp.status_code
    if status == 404:
        return make_result(module, category, identifier, found=False, url=url, data={"http_status": 404})
    if status in (401, 403, 429) or status >= 500 or _is_bot_challenge(resp):
        return make_result(
            module,
            category,
            identifier,
            found=False,
            url=url,
            data={"http_status": status, "blocked_or_challenge": True},
            error=f"HTTP {status} or bot challenge",
        )
    if status != 200:
        return make_result(module, category, identifier, found=False, url=url, data={"http_status": status})

    body = resp.text or ""
    low = body[:6000].lower()
    if any(m in low for m in not_found_markers):
        return make_result(module, category, identifier, found=False, url=url, data={"http_status": 200, "soft_404": True})

    extracted = _extract_meta(body)
    title_low = extracted.get("title", "").lower()
    if generic_titles and any(title_low == g.lower() for g in generic_titles):
        return make_result(module, category, identifier, found=False, url=url, data={"http_status": 200, "generic_page": True})

    data: dict[str, Any] = {"http_status": 200, **extracted}
    if resp.url and resp.url.rstrip("/") != url.rstrip("/"):
        data["final_url"] = resp.url
    return make_result(module, category, identifier, found=True, url=resp.url or url, data=data)


def _dork_check(
    module: str,
    category: str,
    identifier: str,
    query: str,
    *,
    domain_filter: str | None = None,
    limit: int = 8,
) -> dict[str, Any]:
    """Shared helper for public search-engine dork modules."""
    if not identifier:
        return make_result(module, category, identifier, error="Empty identifier")
    hits, errs = _dork_ddg_bing(query, limit=limit)
    if domain_filter:
        df = domain_filter.lower()
        hits = [h for h in hits if df in (urlparse(h.get("url", "")).netloc or "").lower()]
    if not hits:
        return make_result(
            module,
            category,
            identifier,
            found=False,
            data={"query": query, "results": []},
            error="; ".join(errs) if errs else None,
        )
    return make_result(
        module,
        category,
        identifier,
        found=True,
        url=hits[0].get("url"),
        data={"query": query, "hit_count": len(hits), "results": hits[:limit]},
    )


# =============================================================================
# 521-530: Newsletters, Creator Monetization & Audio
# =============================================================================

def check_substack_publication(username: str) -> dict[str, Any]:
    """521. Check Substack publication RSS feed and @handle profile."""
    mod, cat = "substack_publication", "Creator Platforms"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    feed_url = f"https://{quote(u)}.substack.com/feed"
    resp, err, meta = safe_get(feed_url, headers=_headers({"Accept": "application/rss+xml, application/xml, text/xml"}))
    if resp is not None and resp.status_code == 200:
        root, xml_err = safe_xml(resp.content)
        if root is not None and not xml_err:
            channel = root.find("channel")
            if channel is not None:
                title = (channel.findtext("title") or "").strip()
                desc = (channel.findtext("description") or "").strip()
                link = (channel.findtext("link") or f"https://{u}.substack.com").strip()
                items = [
                    {
                        "title": (it.findtext("title") or "").strip(),
                        "link": (it.findtext("link") or "").strip(),
                        "pubDate": (it.findtext("pubDate") or "").strip(),
                    }
                    for it in channel.findall("item")[:5]
                ]
                return make_result(
                    mod,
                    cat,
                    u,
                    found=True,
                    url=link,
                    data={"publication_title": title, "description": desc[:300], "recent_posts": items, "feed_url": feed_url},
                )

    profile_url = f"https://substack.com/@{quote(u)}"
    return _check_html_profile(
        mod,
        cat,
        u,
        profile_url,
        not_found_markers=("profile not found", "page not found", "this page doesn't exist"),
        generic_titles=("Substack",),
    )


def check_ghost_blog_author(identifier: str) -> dict[str, Any]:
    """522. Check Ghost blog RSS/author endpoint or public Ghost author dork."""
    mod, cat = "ghost_blog_author", "Creator Platforms"
    raw = (identifier or "").strip()
    if not raw:
        return make_result(mod, cat, identifier, error="Empty identifier")

    if "." in raw and " " not in raw:
        dom = _clean_domain(raw)
        rss_url = f"https://{dom}/rss/"
        resp, err, _ = safe_get(rss_url, headers=_headers())
        if resp is not None and resp.status_code == 200:
            root, xml_err = safe_xml(resp.content)
            if root is not None and not xml_err:
                ch = root.find("channel")
                if ch is not None:
                    gen = (ch.findtext("generator") or "").strip()
                    items = [
                        {"title": (it.findtext("title") or "").strip(), "link": (it.findtext("link") or "").strip()}
                        for it in ch.findall("item")[:5]
                    ]
                    return make_result(
                        mod,
                        cat,
                        dom,
                        found=True,
                        url=f"https://{dom}",
                        data={"title": (ch.findtext("title") or "").strip(), "generator": gen, "recent_posts": items},
                    )
        return _dork_check(mod, cat, dom, f'site:{dom} ("/author/" OR "Published with Ghost")')

    u = _clean_user(raw)
    ghost_rss = f"https://{quote(u)}.ghost.io/rss/"
    resp, _, _ = safe_get(ghost_rss, headers=_headers())
    if resp is not None and resp.status_code == 200:
        root, xml_err = safe_xml(resp.content)
        if root is not None and not xml_err:
            ch = root.find("channel")
            if ch is not None:
                return make_result(
                    mod,
                    cat,
                    u,
                    found=True,
                    url=f"https://{u}.ghost.io",
                    data={"title": (ch.findtext("title") or "").strip(), "feed_url": ghost_rss},
                )
    return _dork_check(mod, cat, u, f'"{u}" ("/author/" "ghost" OR "ghost.io")')


def check_gumroad_creator(username: str) -> dict[str, Any]:
    """523. Check Gumroad creator storefront profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "gumroad_creator",
        "Creator Platforms",
        u,
        f"https://gumroad.com/{quote(u)}",
        not_found_markers=("page not found", "you're looking for doesn't exist"),
        generic_titles=("Gumroad",),
    )


def check_kofi_creator(username: str) -> dict[str, Any]:
    """524. Check Ko-fi creator page."""
    u = _clean_user(username)
    return _check_html_profile(
        "kofi_creator",
        "Creator Platforms",
        u,
        f"https://ko-fi.com/{quote(u)}",
        not_found_markers=("page not found", "couldn't find that page", "oh no! something went wrong"),
        generic_titles=("Ko-fi", "Buy Coffee for Creators - Ko-fi"),
    )


def check_buymeacoffee_creator(username: str) -> dict[str, Any]:
    """525. Check Buy Me a Coffee creator page."""
    u = _clean_user(username)
    return _check_html_profile(
        "buymeacoffee_creator",
        "Creator Platforms",
        u,
        f"https://buymeacoffee.com/{quote(u)}",
        not_found_markers=("page not found", "this page doesn't exist"),
        generic_titles=("Buy Me a Coffee",),
    )


def check_patreon_creator(username: str) -> dict[str, Any]:
    """526. Check Patreon creator profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "patreon_creator",
        "Creator Platforms",
        u,
        f"https://www.patreon.com/{quote(u)}",
        not_found_markers=("page not found", "couldn't find this page"),
        generic_titles=("Patreon", "Best way for artists and creators to get sustainable income | Patreon"),
    )


def check_itchio_developer(username: str) -> dict[str, Any]:
    """527. Check itch.io developer subdomain."""
    u = _clean_user(username)
    return _check_html_profile(
        "itchio_developer",
        "Gaming & Creator Platforms",
        u,
        f"https://{quote(u)}.itch.io",
        not_found_markers=("there is no page here", "page not found"),
        generic_titles=("itch.io",),
    )


def check_soundcloud_user(username: str) -> dict[str, Any]:
    """528. Check SoundCloud artist/user profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "soundcloud_user",
        "Audio & Music",
        u,
        f"https://soundcloud.com/{quote(u)}",
        not_found_markers=("we can't find that user", "this track was not found"),
        generic_titles=("SoundCloud",),
    )


def check_bandcamp_artist(username: str) -> dict[str, Any]:
    """529. Check Bandcamp artist/label subdomain."""
    u = _clean_user(username)
    return _check_html_profile(
        "bandcamp_artist",
        "Audio & Music",
        u,
        f"https://{quote(u)}.bandcamp.com",
        not_found_markers=("sorry, that something isn't here", "sign up for a bandcamp"),
        generic_titles=("Bandcamp",),
    )


def check_mixcloud_user(username: str) -> dict[str, Any]:
    """530. Check Mixcloud user via public JSON API."""
    mod, cat = "mixcloud_user", "Audio & Music"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = f"https://api.mixcloud.com/{quote(u)}/"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=url, data=meta, error=err or "No response")
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False, url=url, data={"http_status": 404})

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error"):
        return make_result(mod, cat, u, found=False, url=url, data={"http_status": resp.status_code}, error=j_err)

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=payload.get("url") or f"https://www.mixcloud.com/{u}/",
        data={
            "name": payload.get("name"),
            "username": payload.get("username"),
            "biog": (payload.get("biog") or "")[:300],
            "city": payload.get("city"),
            "country": payload.get("country"),
            "follower_count": payload.get("follower_count"),
            "following_count": payload.get("following_count"),
            "cloudcast_count": payload.get("cloudcast_count"),
        },
    )


# =============================================================================
# 531-542: Art, Design & Video Platforms
# =============================================================================

def check_deviantart_user(username: str) -> dict[str, Any]:
    """531. Check DeviantArt user profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "deviantart_user",
        "Art & Design",
        u,
        f"https://www.deviantart.com/{quote(u)}",
        not_found_markers=("llama not found", "page not found", "deviantart: 404"),
        generic_titles=("DeviantArt",),
    )


def check_artstation_user(username: str) -> dict[str, Any]:
    """532. Check ArtStation user profile via public JSON endpoint."""
    mod, cat = "artstation_user", "Art & Design"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = f"https://www.artstation.com/users/{quote(u)}/quick.json"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=url, data=meta, error=err or "No response")
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False, url=f"https://www.artstation.com/{u}", data={"http_status": 404})
    if resp.status_code in (403, 429) or _is_bot_challenge(resp):
        return make_result(
            mod,
            cat,
            u,
            found=False,
            url=f"https://www.artstation.com/{u}",
            data={"http_status": resp.status_code},
            error=f"HTTP {resp.status_code} or bot challenge",
        )

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("username"):
        return make_result(mod, cat, u, found=False, url=f"https://www.artstation.com/{u}", error=j_err)

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=payload.get("permalink") or f"https://www.artstation.com/{u}",
        data={
            "username": payload.get("username"),
            "full_name": payload.get("full_name"),
            "headline": payload.get("headline"),
            "city": payload.get("city"),
            "country": payload.get("country"),
            "followers_count": payload.get("followers_count"),
            "likes_count": payload.get("likes_count"),
            "avatar_url": payload.get("medium_avatar_url"),
        },
    )


def check_pixiv_user_dork(username: str) -> dict[str, Any]:
    """533. Check Pixiv user presence via public search dork."""
    u = _clean_user(username)
    return _dork_check(
        "pixiv_user_dork",
        "Art & Design",
        u,
        f'site:pixiv.net ("{u}" "/users/")',
        domain_filter="pixiv.net",
    )


def check_behance_user_dork(username: str) -> dict[str, Any]:
    """534. Check Behance portfolio presence via public search dork."""
    u = _clean_user(username)
    return _dork_check(
        "behance_user_dork",
        "Art & Design",
        u,
        f'site:behance.net "{u}"',
        domain_filter="behance.net",
    )


def check_dribbble_designer(username: str) -> dict[str, Any]:
    """535. Check Dribbble designer profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "dribbble_designer",
        "Art & Design",
        u,
        f"https://dribbble.com/{quote(u)}",
        not_found_markers=("whoops, that page is gone", "page not found"),
        generic_titles=("Dribbble",),
    )


def check_vimeo_user(username: str) -> dict[str, Any]:
    """536. Check Vimeo user/channel profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "vimeo_user",
        "Video & Streaming",
        u,
        f"https://vimeo.com/{quote(u)}",
        not_found_markers=("sorry, we couldn't find that page", "page not found"),
        generic_titles=("Vimeo",),
    )


def check_dailymotion_user(username: str) -> dict[str, Any]:
    """537. Check Dailymotion user via public REST API."""
    mod, cat = "dailymotion_user", "Video & Streaming"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = (
        f"https://api.dailymotion.com/user/{quote(u)}"
        "?fields=id,username,screenname,url,description,followers_total,videos_total,views_total,country,verified"
    )
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=url, data=meta, error=err or "No response")
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False, url=f"https://www.dailymotion.com/{u}", data={"http_status": 404})

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error") or not payload.get("id"):
        return make_result(mod, cat, u, found=False, url=f"https://www.dailymotion.com/{u}", error=j_err)

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=payload.get("url") or f"https://www.dailymotion.com/{u}",
        data={
            "id": payload.get("id"),
            "username": payload.get("username"),
            "screenname": payload.get("screenname"),
            "description": (payload.get("description") or "")[:300],
            "followers_total": payload.get("followers_total"),
            "videos_total": payload.get("videos_total"),
            "views_total": payload.get("views_total"),
            "country": payload.get("country"),
            "verified": payload.get("verified"),
        },
    )


def check_twitch_channel_dork(username: str) -> dict[str, Any]:
    """538. Check Twitch channel via DecAPI public ID lookup with dork fallback."""
    mod, cat = "twitch_channel_dork", "Video & Streaming"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    dec_url = f"https://decapi.me/twitch/id/{quote(u)}"
    resp, err, _ = safe_get(dec_url, headers=_headers())
    if resp is not None and resp.status_code == 200:
        body = (resp.text or "").strip()
        if body.isdigit():
            return make_result(
                mod,
                cat,
                u,
                found=True,
                url=f"https://www.twitch.tv/{u}",
                data={"twitch_id": body, "source": "decapi.me"},
            )
        low = body.lower()
        if "user not found" in low or "no user with the name" in low:
            return make_result(mod, cat, u, found=False, url=f"https://www.twitch.tv/{u}", data={"source": "decapi.me"})

    return _dork_check(mod, cat, u, f'site:twitch.tv "{u}"', domain_filter="twitch.tv")


def check_kick_channel_api(username: str) -> dict[str, Any]:
    """539. Check Kick channel via public v1 channels API."""
    mod, cat = "kick_channel_api", "Video & Streaming"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = f"https://kick.com/api/v1/channels/{quote(u)}"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=f"https://kick.com/{u}", data=meta, error=err or "No response")
    if resp.status_code == 404:
        return make_result(mod, cat, u, found=False, url=f"https://kick.com/{u}", data={"http_status": 404})
    if resp.status_code in (403, 429) or _is_bot_challenge(resp):
        return make_result(
            mod,
            cat,
            u,
            found=False,
            url=f"https://kick.com/{u}",
            data={"http_status": resp.status_code},
            error=f"HTTP {resp.status_code} or bot challenge",
        )

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("slug"):
        return make_result(mod, cat, u, found=False, url=f"https://kick.com/{u}", error=j_err)

    user_obj = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://kick.com/{payload.get('slug')}",
        data={
            "id": payload.get("id"),
            "slug": payload.get("slug"),
            "username": user_obj.get("username"),
            "bio": (user_obj.get("bio") or "")[:300],
            "followers_count": payload.get("followers_count"),
            "verified": payload.get("verified"),
            "is_live": payload.get("livestream") is not None,
        },
    )


def check_rumble_channel(username: str) -> dict[str, Any]:
    """540. Check Rumble channel (/c/<user> then /user/<user>)."""
    mod, cat = "rumble_channel", "Video & Streaming"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    res = _check_html_profile(
        mod,
        cat,
        u,
        f"https://rumble.com/c/{quote(u)}",
        not_found_markers=("404 - page not found", "page not found"),
        generic_titles=("Rumble",),
    )
    if res.get("found") or res.get("error"):
        return res
    return _check_html_profile(
        mod,
        cat,
        u,
        f"https://rumble.com/user/{quote(u)}",
        not_found_markers=("404 - page not found", "page not found"),
        generic_titles=("Rumble",),
    )


def check_odysee_channel_dork(username: str) -> dict[str, Any]:
    """541. Check Odysee channel presence via public search dork."""
    u = _clean_user(username)
    return _dork_check(
        "odysee_channel_dork",
        "Video & Streaming",
        u,
        f'site:odysee.com "@{u}" OR site:odysee.com "{u}"',
        domain_filter="odysee.com",
    )


def check_peertube_sepiasearch(query: str) -> dict[str, Any]:
    """542. Search federated PeerTube channels via SepiaSearch public API."""
    mod, cat = "peertube_sepiasearch", "Fediverse & Decentralized"
    q = _clean_user(query)
    if not q:
        return make_result(mod, cat, query, error="Empty query")

    url = f"https://sepiasearch.org/api/v1/search/channels?search={quote(q)}&count=10"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, q, url=url, data=meta, error=err or "No response")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, q, found=False, url=url, error=j_err or "Invalid JSON")

    items = payload.get("data") or []
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, q, found=False, url=url, data={"total": 0, "channels": []})

    channels = [
        {
            "name": ch.get("name"),
            "displayName": ch.get("displayName"),
            "host": ch.get("host"),
            "url": ch.get("url"),
            "followersCount": ch.get("followersCount"),
            "description": (ch.get("description") or "")[:200],
        }
        for ch in items[:8]
        if isinstance(ch, dict)
    ]
    return make_result(
        mod,
        cat,
        q,
        found=bool(channels),
        url=channels[0].get("url") if channels else url,
        data={"total": payload.get("total", len(channels)), "channels": channels},
    )


# =============================================================================
# 543-550: Fediverse, Protocols, Crypto-Identity & Tech Communities
# =============================================================================

def check_lemmy_user_dork(username: str) -> dict[str, Any]:
    """543. Search Lemmy fediverse user profiles via public dork."""
    u = _clean_user(username)
    return _dork_check(
        "lemmy_user_dork",
        "Fediverse & Decentralized",
        u,
        f'"{u}" ("/u/{u}" OR "lemmy.world" OR "lemmy.ml" OR "sh.itjust.works")',
    )


def check_threads_profile_dork(username: str) -> dict[str, Any]:
    """544. Search Threads.net profile presence via public dork."""
    u = _clean_user(username)
    return _dork_check(
        "threads_profile_dork",
        "Social Platforms",
        u,
        f'site:threads.net "@{u}" OR site:threads.net "{u}"',
        domain_filter="threads.net",
    )


def check_bluesky_public_actor(handle_or_user: str) -> dict[str, Any]:
    """545. Query Bluesky public AppView API for actor profile."""
    mod, cat = "bluesky_public_actor", "Fediverse & Decentralized"
    raw = _clean_user(handle_or_user)
    if not raw:
        return make_result(mod, cat, handle_or_user, error="Empty handle")

    actor = raw if "." in raw else f"{raw}.bsky.social"
    url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(actor)}"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, actor, url=url, data=meta, error=err or "No response")
    if resp.status_code in (400, 404):
        return make_result(mod, cat, actor, found=False, url=f"https://bsky.app/profile/{actor}", data={"http_status": resp.status_code})

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("did"):
        return make_result(mod, cat, actor, found=False, url=f"https://bsky.app/profile/{actor}", error=j_err)

    return make_result(
        mod,
        cat,
        actor,
        found=True,
        url=f"https://bsky.app/profile/{payload.get('handle', actor)}",
        data={
            "did": payload.get("did"),
            "handle": payload.get("handle"),
            "displayName": payload.get("displayName"),
            "description": (payload.get("description") or "")[:300],
            "followersCount": payload.get("followersCount"),
            "followsCount": payload.get("followsCount"),
            "postsCount": payload.get("postsCount"),
            "indexedAt": payload.get("indexedAt"),
            "avatar": payload.get("avatar"),
        },
    )


def check_nostr_nip05_lookup(identifier: str) -> dict[str, Any]:
    """546. Resolve Nostr NIP-05 identifier (user@domain or domain/.well-known/nostr.json)."""
    mod, cat = "nostr_nip05_lookup", "Fediverse & Decentralized"
    raw = (identifier or "").strip().lower()
    if not raw:
        return make_result(mod, cat, identifier, error="Empty identifier")

    if "@" in raw:
        name, dom = raw.split("@", 1)
        dom = _clean_domain(dom)
        url = f"https://{dom}/.well-known/nostr.json?name={quote(name)}"
    else:
        name = ""
        dom = _clean_domain(raw)
        url = f"https://{dom}/.well-known/nostr.json"

    if not dom:
        return make_result(mod, cat, raw, error="Invalid domain")

    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, raw, url=url, data=meta, error=err or "No response")
    if resp.status_code != 200:
        return make_result(mod, cat, raw, found=False, url=url, data={"http_status": resp.status_code})

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, raw, found=False, url=url, error=j_err or "Invalid JSON")

    names = payload.get("names") if isinstance(payload.get("names"), dict) else {}
    relays = payload.get("relays") if isinstance(payload.get("relays"), dict) else {}
    if name:
        pubkey = names.get(name)
        if not pubkey:
            return make_result(mod, cat, raw, found=False, url=url, data={"names_count": len(names)})
        return make_result(
            mod,
            cat,
            raw,
            found=True,
            url=url,
            data={"name": name, "domain": dom, "pubkey": pubkey, "relays": relays.get(pubkey, [])},
        )

    if not names:
        return make_result(mod, cat, raw, found=False, url=url, data={"names_count": 0})
    return make_result(
        mod,
        cat,
        raw,
        found=True,
        url=url,
        data={"domain": dom, "names_count": len(names), "sample_names": dict(list(names.items())[:20])},
    )


def check_matrix_wellknown(domain: str) -> dict[str, Any]:
    """547. Check Matrix federation .well-known/matrix/server and client endpoints."""
    mod, cat = "matrix_wellknown", "Fediverse & Decentralized"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(mod, cat, domain, error="Valid domain required")

    server_url = f"https://{dom}/.well-known/matrix/server"
    client_url = f"https://{dom}/.well-known/matrix/client"
    data: dict[str, Any] = {"domain": dom}

    s_resp, _, _ = safe_get(server_url, headers=_headers({"Accept": "application/json"}))
    if s_resp is not None and s_resp.status_code == 200:
        s_json, s_err = safe_json(s_resp)
        if not s_err and isinstance(s_json, dict) and s_json.get("m.server"):
            data["m.server"] = s_json.get("m.server")

    c_resp, _, _ = safe_get(client_url, headers=_headers({"Accept": "application/json"}))
    if c_resp is not None and c_resp.status_code == 200:
        c_json, c_err = safe_json(c_resp)
        if not c_err and isinstance(c_json, dict) and ("m.homeserver" in c_json or "m.identity_server" in c_json):
            data["m.homeserver"] = c_json.get("m.homeserver")
            if "m.identity_server" in c_json:
                data["m.identity_server"] = c_json.get("m.identity_server")

    found = bool(data.get("m.server") or data.get("m.homeserver"))
    return make_result(mod, cat, dom, found=found, url=server_url if data.get("m.server") else client_url, data=data)


def check_keybase_user_api(username: str) -> dict[str, Any]:
    """548. Query Keybase public user lookup API for identity & cryptographic proofs."""
    mod, cat = "keybase_user_api", "Identity & Cryptography"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(u)}"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=f"https://keybase.io/{u}", data=meta, error=err or "No response")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, u, found=False, url=f"https://keybase.io/{u}", error=j_err)

    them = payload.get("them")
    if not isinstance(them, list) or not them or not isinstance(them[0], dict):
        return make_result(mod, cat, u, found=False, url=f"https://keybase.io/{u}")

    user_obj = them[0]
    profile = user_obj.get("profile") or {}
    proofs_raw = ((user_obj.get("proofs_summary") or {}).get("all") or [])
    proofs = [
        {"type": p.get("proof_type"), "nametag": p.get("nametag"), "service_url": p.get("service_url")}
        for p in proofs_raw[:20]
        if isinstance(p, dict)
    ]
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://keybase.io/{u}",
        data={
            "full_name": profile.get("full_name"),
            "bio": (profile.get("bio") or "")[:300],
            "location": profile.get("location"),
            "proof_count": len(proofs_raw),
            "proofs": proofs,
            "cryptocurrency_addresses": user_obj.get("cryptocurrency_addresses") or {},
        },
    )


def check_slashdot_user(username: str) -> dict[str, Any]:
    """549. Check Slashdot user profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "slashdot_user",
        "Tech & Developer Communities",
        u,
        f"https://slashdot.org/~{quote(u)}",
        not_found_markers=("no such user", "user not found", "does not exist"),
        generic_titles=("Slashdot", "Slashdot: News for nerds, stuff that matters"),
    )


def check_stackoverflow_user_api(username: str) -> dict[str, Any]:
    """550. Query StackExchange public API for StackOverflow users matching name."""
    mod, cat = "stackoverflow_user_api", "Tech & Developer Communities"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    url = f"https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname={quote(u)}&site=stackoverflow&pagesize=5"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "application/json"}))
    if err or resp is None:
        return make_result(mod, cat, u, url=url, data=meta, error=err or "No response")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, u, found=False, url=url, error=j_err)

    items = payload.get("items") or []
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, u, found=False, url=url, data={"users": []})

    users = [
        {
            "user_id": it.get("user_id"),
            "display_name": it.get("display_name"),
            "reputation": it.get("reputation"),
            "badge_counts": it.get("badge_counts"),
            "location": it.get("location"),
            "website_url": it.get("website_url"),
            "link": it.get("link"),
        }
        for it in items[:5]
        if isinstance(it, dict)
    ]
    return make_result(
        mod,
        cat,
        u,
        found=bool(users),
        url=users[0].get("link") if users else url,
        data={"match_count": len(users), "users": users},
    )


# =============================================================================
# 551-560: Developer Sandboxes, AI/ML & Personal Link Hubs
# =============================================================================

def check_codepen_user(username: str) -> dict[str, Any]:
    """551. Check CodePen developer profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "codepen_user",
        "Tech & Developer Communities",
        u,
        f"https://codepen.io/{quote(u)}",
        not_found_markers=("404", "we couldn't find that page"),
        generic_titles=("CodePen",),
    )


def check_replit_user_dork(username: str) -> dict[str, Any]:
    """552. Search Replit user profile via public dork."""
    u = _clean_user(username)
    return _dork_check(
        "replit_user_dork",
        "Tech & Developer Communities",
        u,
        f'site:replit.com "@{u}" OR site:replit.com "{u}"',
        domain_filter="replit.com",
    )


def check_glitch_user_dork(username: str) -> dict[str, Any]:
    """553. Search Glitch developer profile via public dork."""
    u = _clean_user(username)
    return _dork_check(
        "glitch_user_dork",
        "Tech & Developer Communities",
        u,
        f'site:glitch.com "@{u}" OR site:glitch.com "{u}"',
        domain_filter="glitch.com",
    )


def check_observablehq_user(username: str) -> dict[str, Any]:
    """554. Check ObservableHQ data/notebook creator profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "observablehq_user",
        "Tech & Developer Communities",
        u,
        f"https://observablehq.com/@{quote(u)}",
        not_found_markers=("page not found", "404"),
        generic_titles=("Observable",),
    )


def check_huggingface_user_api(username: str) -> dict[str, Any]:
    """555. Query HuggingFace Hub public API for models and spaces by author."""
    mod, cat = "huggingface_user_api", "AI & ML Platforms"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    m_url = f"https://huggingface.co/api/models?author={quote(u)}&limit=10"
    s_url = f"https://huggingface.co/api/spaces?author={quote(u)}&limit=10"

    m_resp, m_err, _ = safe_get(m_url, headers=_headers({"Accept": "application/json"}))
    s_resp, s_err, _ = safe_get(s_url, headers=_headers({"Accept": "application/json"}))

    models: list[dict[str, Any]] = []
    spaces: list[dict[str, Any]] = []

    if m_resp is not None and m_resp.status_code == 200:
        m_json, _ = safe_json(m_resp)
        if isinstance(m_json, list):
            models = [
                {"id": x.get("id"), "downloads": x.get("downloads"), "likes": x.get("likes"), "pipeline_tag": x.get("pipeline_tag")}
                for x in m_json[:10]
                if isinstance(x, dict)
            ]

    if s_resp is not None and s_resp.status_code == 200:
        s_json, _ = safe_json(s_resp)
        if isinstance(s_json, list):
            spaces = [
                {"id": x.get("id"), "likes": x.get("likes"), "sdk": x.get("sdk")}
                for x in s_json[:10]
                if isinstance(x, dict)
            ]

    if not models and not spaces:
        err = m_err or s_err
        return make_result(mod, cat, u, found=False, url=f"https://huggingface.co/{u}", data={"models": [], "spaces": []}, error=err)

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://huggingface.co/{u}",
        data={"model_count": len(models), "space_count": len(spaces), "models": models, "spaces": spaces},
    )


def check_weights_biases_dork(username: str) -> dict[str, Any]:
    """556. Search Weights & Biases (wandb.ai) user/team presence via public dork."""
    u = _clean_user(username)
    return _dork_check(
        "weights_biases_dork",
        "AI & ML Platforms",
        u,
        f'site:wandb.ai "{u}"',
        domain_filter="wandb.ai",
    )


def check_producthunt_user(username: str) -> dict[str, Any]:
    """557. Check Product Hunt maker/user profile."""
    u = _clean_user(username)
    return _check_html_profile(
        "producthunt_user",
        "Tech & Developer Communities",
        u,
        f"https://www.producthunt.com/@{quote(u)}",
        not_found_markers=("page not found", "we seem to have lost this page"),
        generic_titles=("Product Hunt",),
    )


def check_hashnode_graphql_user(username: str) -> dict[str, Any]:
    """558. Query Hashnode public GraphQL API for developer blog user."""
    mod, cat = "hashnode_graphql_user", "Tech & Developer Communities"
    u = _clean_user(username)
    if not u:
        return make_result(mod, cat, username, error="Empty username")

    gql_url = "https://gql.hashnode.com"
    query = """
    query($username: String!) {
      user(username: $username) {
        id
        username
        name
        location
        followersCount
        followingsCount
        bio { text }
        socialMediaLinks { website github twitter linkedin }
      }
    }
    """
    resp, err, meta = safe_post(
        gql_url,
        json_body={"query": query, "variables": {"username": u}},
        headers=_headers({"Content-Type": "application/json", "Accept": "application/json"}),
    )
    if err or resp is None:
        return make_result(mod, cat, u, url=f"https://hashnode.com/@{u}", data=meta, error=err or "No response")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, u, found=False, url=f"https://hashnode.com/@{u}", error=j_err)

    user_obj = ((payload.get("data") or {}).get("user")) if isinstance(payload.get("data"), dict) else None
    if not isinstance(user_obj, dict) or not user_obj.get("id"):
        return make_result(mod, cat, u, found=False, url=f"https://hashnode.com/@{u}")

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=f"https://hashnode.com/@{user_obj.get('username', u)}",
        data={
            "id": user_obj.get("id"),
            "username": user_obj.get("username"),
            "name": user_obj.get("name"),
            "location": user_obj.get("location"),
            "followersCount": user_obj.get("followersCount"),
            "followingsCount": user_obj.get("followingsCount"),
            "bio": ((user_obj.get("bio") or {}).get("text") or "")[:300],
            "socialMediaLinks": user_obj.get("socialMediaLinks") or {},
        },
    )


def check_carrd_site(username: str) -> dict[str, Any]:
    """559. Check Carrd personal site subdomain."""
    u = _clean_user(username)
    return _check_html_profile(
        "carrd_site",
        "Personal & Link Hubs",
        u,
        f"https://{quote(u)}.carrd.co",
        not_found_markers=("site not found", "page not found", "domain not configured"),
        generic_titles=("Carrd",),
    )


def check_about_me_profile(username: str) -> dict[str, Any]:
    """560. Check about.me personal profile page."""
    u = _clean_user(username)
    return _check_html_profile(
        "about_me_profile",
        "Personal & Link Hubs",
        u,
        f"https://about.me/{quote(u)}",
        not_found_markers=("page not found", "sorry, we couldn't find that page"),
        generic_titles=("about.me",),
    )


# =============================================================================
# Registry & Orchestrator
# =============================================================================

BATCH_521_560_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {
    "check_substack_publication": check_substack_publication,
    "check_ghost_blog_author": check_ghost_blog_author,
    "check_gumroad_creator": check_gumroad_creator,
    "check_kofi_creator": check_kofi_creator,
    "check_buymeacoffee_creator": check_buymeacoffee_creator,
    "check_patreon_creator": check_patreon_creator,
    "check_itchio_developer": check_itchio_developer,
    "check_soundcloud_user": check_soundcloud_user,
    "check_bandcamp_artist": check_bandcamp_artist,
    "check_mixcloud_user": check_mixcloud_user,
    "check_deviantart_user": check_deviantart_user,
    "check_artstation_user": check_artstation_user,
    "check_pixiv_user_dork": check_pixiv_user_dork,
    "check_behance_user_dork": check_behance_user_dork,
    "check_dribbble_designer": check_dribbble_designer,
    "check_vimeo_user": check_vimeo_user,
    "check_dailymotion_user": check_dailymotion_user,
    "check_twitch_channel_dork": check_twitch_channel_dork,
    "check_kick_channel_api": check_kick_channel_api,
    "check_rumble_channel": check_rumble_channel,
    "check_odysee_channel_dork": check_odysee_channel_dork,
    "check_peertube_sepiasearch": check_peertube_sepiasearch,
    "check_lemmy_user_dork": check_lemmy_user_dork,
    "check_threads_profile_dork": check_threads_profile_dork,
    "check_bluesky_public_actor": check_bluesky_public_actor,
    "check_nostr_nip05_lookup": check_nostr_nip05_lookup,
    "check_matrix_wellknown": check_matrix_wellknown,
    "check_keybase_user_api": check_keybase_user_api,
    "check_slashdot_user": check_slashdot_user,
    "check_stackoverflow_user_api": check_stackoverflow_user_api,
    "check_codepen_user": check_codepen_user,
    "check_replit_user_dork": check_replit_user_dork,
    "check_glitch_user_dork": check_glitch_user_dork,
    "check_observablehq_user": check_observablehq_user,
    "check_huggingface_user_api": check_huggingface_user_api,
    "check_weights_biases_dork": check_weights_biases_dork,
    "check_producthunt_user": check_producthunt_user,
    "check_hashnode_graphql_user": check_hashnode_graphql_user,
    "check_carrd_site": check_carrd_site,
    "check_about_me_profile": check_about_me_profile,
}

BATCH_FUNCTIONS = BATCH_521_560_MODULES


def run_batch_521_560(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Modules 521-560 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "username":
        u = _clean_user(t_val)
        username_fns = (
            check_substack_publication,
            check_ghost_blog_author,
            check_gumroad_creator,
            check_kofi_creator,
            check_buymeacoffee_creator,
            check_patreon_creator,
            check_itchio_developer,
            check_soundcloud_user,
            check_bandcamp_artist,
            check_mixcloud_user,
            check_deviantart_user,
            check_artstation_user,
            check_pixiv_user_dork,
            check_behance_user_dork,
            check_dribbble_designer,
            check_vimeo_user,
            check_dailymotion_user,
            check_twitch_channel_dork,
            check_kick_channel_api,
            check_rumble_channel,
            check_odysee_channel_dork,
            check_peertube_sepiasearch,
            check_lemmy_user_dork,
            check_threads_profile_dork,
            check_bluesky_public_actor,
            check_keybase_user_api,
            check_slashdot_user,
            check_stackoverflow_user_api,
            check_codepen_user,
            check_replit_user_dork,
            check_glitch_user_dork,
            check_observablehq_user,
            check_huggingface_user_api,
            check_weights_biases_dork,
            check_producthunt_user,
            check_hashnode_graphql_user,
            check_carrd_site,
            check_about_me_profile,
        )
        tasks = [(fn, u) for fn in username_fns]
        if "@" in t_val and "." in t_val:
            tasks.append((check_nostr_nip05_lookup, t_val))
            tasks.append((check_matrix_wellknown, t_val))
    elif t_type in ("domain", "url"):
        dom = _clean_domain(t_val)
        if dom:
            tasks = [
                (check_ghost_blog_author, dom),
                (check_nostr_nip05_lookup, dom),
                (check_matrix_wellknown, dom),
            ]
    elif t_type == "email":
        dom = _clean_domain(t_val)
        tasks = [(check_nostr_nip05_lookup, t_val)]
        if dom:
            tasks.append((check_matrix_wellknown, dom))
    elif t_type == "nostr":
        tasks = [(check_nostr_nip05_lookup, t_val)]
    elif t_type == "matrix":
        tasks = [(check_matrix_wellknown, t_val)]
    elif t_type in ("person", "company", "keyword"):
        tasks = [
            (check_ghost_blog_author, t_val),
            (check_peertube_sepiasearch, t_val),
            (check_stackoverflow_user_api, t_val),
            (check_pixiv_user_dork, t_val),
            (check_behance_user_dork, t_val),
            (check_weights_biases_dork, t_val),
        ]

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

    return results
