"""30 zero-API-key OSINT modules (61-90): Extended Social, Link-in-Bio, Dev Ecosystems & Public Feeds."""

from __future__ import annotations

import html
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote, urlparse

from modules.free_batch_01 import make_result, safe_get, safe_json, safe_xml


def _clean_user(username: str) -> str:
    return (username or "").strip().lstrip("@")


def _extract_meta_tags(text: str) -> dict[str, str]:
    """Extract <title>, meta[name=description], and OpenGraph tags from HTML head."""
    head = (text or "")[:131072]
    info: dict[str, str] = {}

    t_match = re.search(r"<title[^>]*>(.*?)</title>", head, re.IGNORECASE | re.DOTALL)
    if t_match:
        info["title"] = html.unescape(re.sub(r"\s+", " ", t_match.group(1))).strip()

    for attr_key in ("property", "name", "itemprop"):
        for m in re.finditer(
            rf'<meta[^>]+{attr_key}=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']',
            head,
            re.IGNORECASE,
        ):
            info.setdefault(m.group(1).lower(), html.unescape(m.group(2)).strip())
        for m in re.finditer(
            rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]+{attr_key}=["\']([^"\']+)["\']',
            head,
            re.IGNORECASE,
        ):
            info.setdefault(m.group(2).lower(), html.unescape(m.group(1)).strip())

    canon = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', head, re.IGNORECASE)
    if canon:
        info["canonical"] = html.unescape(canon.group(1)).strip()
    return info


def _extract_outbound_links(text: str, own_domains: tuple[str, ...], limit: int = 50) -> list[str]:
    """Extract unique external outbound HTTP(S) URLs excluding platform/asset noise."""
    ignore_hosts = (
        "w3.org", "schema.org", "ogp.me", "googleapis.com", "gstatic.com",
        "cloudflare.com", "cloudfront.net", "jsdelivr.net", "unpkg.com",
        "sentry.io", "googletagmanager.com", "google-analytics.com", "doubleclick.net",
        *own_domains,
    )
    ignore_exts = (".css", ".js", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".webp", ".gif")
    seen: set[str] = set()
    links: list[str] = []
    for raw_url in re.findall(r'href=["\'](https?://[^"\'\s<>]+)["\']', text or "", re.IGNORECASE):
        u = html.unescape(raw_url).strip()
        parsed = urlparse(u)
        host = (parsed.netloc or "").lower()
        path_low = (parsed.path or "").lower()
        if not host or any(host == ih or host.endswith(f".{ih}") for ih in ignore_hosts):
            continue
        if any(path_low.endswith(ext) for ext in ignore_exts):
            continue
        if u not in seen:
            seen.add(u)
            links.append(u)
            if len(links) >= limit:
                break
    return links


def _check_rss_feed(
    module: str,
    category: str,
    identifier: str,
    feed_url: str,
    profile_url: str,
    *,
    invalid_title_tokens: tuple[str, ...] = ("404", "not found", "page not found"),
) -> dict[str, Any]:
    """Shared RSS/Atom XML parser for public blogging/social feeds."""
    if not identifier:
        return make_result(module, category, identifier, error="Empty username")

    resp, err, meta = safe_get(feed_url, headers={"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
    if err or resp is None:
        return make_result(module, category, identifier, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, identifier, found=False)
    if resp.status_code != 200:
        return make_result(module, category, identifier, data=meta, error=f"HTTP {resp.status_code}")

    root, xml_err = safe_xml(resp.content)
    if xml_err or root is None:
        return make_result(module, category, identifier, found=False)

    feed_title = ""
    items: list[dict[str, str]] = []
    channel = root.find("channel")
    if channel is not None:
        feed_title = (channel.findtext("title") or "").strip()
        for item in channel.findall("item")[:10]:
            items.append({
                "title": (item.findtext("title") or "").strip(),
                "link": (item.findtext("link") or "").strip(),
                "pubDate": (item.findtext("pubDate") or "").strip(),
            })
    else:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        feed_title = (root.findtext("atom:title", "", ns) or root.findtext("title") or "").strip()
        entries = root.findall("atom:entry", ns) or root.findall("entry")
        for entry in entries[:10]:
            link_el = entry.find("atom:link", ns) or entry.find("link")
            link_href = link_el.attrib.get("href", "") if link_el is not None else ""
            items.append({
                "title": (entry.findtext("atom:title", "", ns) or entry.findtext("title") or "").strip(),
                "link": link_href.strip(),
                "pubDate": (entry.findtext("atom:published", "", ns) or entry.findtext("published") or "").strip(),
            })

    title_low = feed_title.lower()
    if any(tok in title_low for tok in invalid_title_tokens) and not items:
        return make_result(module, category, identifier, found=False)

    found = bool(items or (feed_title and channel is not None))
    return make_result(
        module,
        category,
        identifier,
        found=found,
        url=profile_url if found else None,
        data={"feed_title": feed_title, "feed_url": feed_url, "item_count": len(items), "items": items},
    )


def _check_oembed(module: str, category: str, username: str, oembed_url: str, target_url: str) -> dict[str, Any]:
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    resp, err, meta = safe_get(oembed_url)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    author = payload.get("author_name") or payload.get("title")
    author_url = payload.get("author_url") or target_url
    found = bool(author or payload.get("html"))
    return make_result(
        module,
        category,
        user_clean,
        found=found,
        url=author_url if found else None,
        data={
            "title": payload.get("title"),
            "author_name": payload.get("author_name"),
            "author_url": payload.get("author_url"),
            "thumbnail_url": payload.get("thumbnail_url"),
            "provider_name": payload.get("provider_name"),
        },
    )


def _check_link_in_bio(
    module: str,
    username: str,
    profile_url: str,
    own_domains: tuple[str, ...],
    *,
    generic_titles: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Shared HTML scraper for link-in-bio / personal landing pages."""
    category = "Link-in-Bio"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    resp, err, meta = safe_get(profile_url, headers={"Accept": "text/html,application/xhtml+xml,*/*"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code in (404, 410):
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    tags = _extract_meta_tags(text)
    title = tags.get("og:title") or tags.get("title") or ""
    bio = tags.get("og:description") or tags.get("description") or ""
    avatar = tags.get("og:image") or None
    title_low = title.lower()

    if any(tok in title_low for tok in ("404", "not found", "page doesn't exist", "page does not exist")):
        return make_result(module, category, user_clean, found=False)
    if generic_titles and title_low in generic_titles and not bio:
        return make_result(module, category, user_clean, found=False)

    outbound = _extract_outbound_links(text, own_domains)
    found = bool(title or bio or outbound)
    return make_result(
        module,
        category,
        user_clean,
        found=found,
        url=resp.url or profile_url if found else None,
        data={
            "title": title,
            "bio": bio,
            "avatar_url": avatar,
            "outbound_links_count": len(outbound),
            "outbound_links": outbound,
        },
    )


# =============================================================================
# [Modules 61-90]
# =============================================================================

def check_github_gists(username: str) -> dict[str, Any]:
    """61. Fetch up to 10 public GitHub Gists for a username."""
    module, category = "github_gists", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.github.com/users/{quote(user_clean, safe='')}/gists"
    resp, err, meta = safe_get(endpoint, params={"per_page": 10}, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    gists = [
        {
            "id": g.get("id"),
            "html_url": g.get("html_url"),
            "description": g.get("description"),
            "files": list((g.get("files") or {}).keys()),
            "created_at": g.get("created_at"),
        }
        for g in payload[:10] if isinstance(g, dict)
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(gists),
        url=f"https://gist.github.com/{quote(user_clean, safe='')}" if gists else None,
        data={"gist_count": len(gists), "gists": gists},
    )


def check_github_orgs(username: str) -> dict[str, Any]:
    """62. Fetch public GitHub organizations a user belongs to."""
    module, category = "github_orgs", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.github.com/users/{quote(user_clean, safe='')}/orgs"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    orgs = [
        {
            "login": o.get("login"),
            "description": o.get("description"),
            "avatar_url": o.get("avatar_url"),
            "url": f"https://github.com/{o.get('login')}" if o.get("login") else None,
        }
        for o in payload if isinstance(o, dict)
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(orgs),
        url=f"https://github.com/{quote(user_clean, safe='')}" if orgs else None,
        data={"org_count": len(orgs), "orgs": orgs},
    )


def check_pypi_user(username: str) -> dict[str, Any]:
    """63. Check PyPI maintainer profile and parse published package names."""
    module, category = "pypi_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    profile_url = f"https://pypi.org/user/{quote(user_clean, safe='')}/"
    resp, err, meta = safe_get(profile_url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    pkgs = list(dict.fromkeys(re.findall(r'href="/project/([^/"]+)/"', text)))
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=profile_url,
        data={"package_count": len(pkgs), "packages": pkgs[:30]},
    )


def check_npm_user(username: str) -> dict[str, Any]:
    """64. Search npm registry for packages maintained by username."""
    module, category = "npm_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://registry.npmjs.org/-/v1/search"
    resp, err, meta = safe_get(endpoint, params={"text": f"maintainer:{user_clean}", "size": 10})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    packages = []
    for obj in (payload.get("objects") or [])[:10]:
        if not isinstance(obj, dict):
            continue
        pkg = obj.get("package") or {}
        if pkg.get("name"):
            packages.append({
                "name": pkg.get("name"),
                "version": pkg.get("version"),
                "description": pkg.get("description"),
                "npm_url": (pkg.get("links") or {}).get("npm"),
            })

    return make_result(
        module,
        category,
        user_clean,
        found=bool(packages),
        url=f"https://www.npmjs.com/~{quote(user_clean, safe='')}" if packages else None,
        data={"total": payload.get("total", len(packages)), "packages": packages},
    )


def check_dockerhub_user(username: str) -> dict[str, Any]:
    """65. Look up Docker Hub user profile via v2 API."""
    module, category = "dockerhub_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://hub.docker.com/v2/users/{quote(user_clean, safe='')}/"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("username"):
        return make_result(module, category, user_clean, found=False)

    uname = payload.get("username") or user_clean
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://hub.docker.com/u/{quote(uname, safe='')}",
        data={
            "id": payload.get("id"),
            "username": uname,
            "full_name": payload.get("full_name"),
            "location": payload.get("location"),
            "company": payload.get("company"),
            "profile_url": payload.get("profile_url"),
            "date_joined": payload.get("date_joined"),
            "avatar_url": payload.get("gravatar_url"),
        },
    )


def check_crates_user(username: str) -> dict[str, Any]:
    """66. Look up Rust crates.io user profile."""
    module, category = "crates_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://crates.io/api/v1/users/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    user_obj = payload.get("user") or {}
    if not isinstance(user_obj, dict) or not user_obj.get("login"):
        return make_result(module, category, user_clean, found=False)

    login = user_obj["login"]
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=user_obj.get("url") or f"https://crates.io/users/{quote(login, safe='')}",
        data={
            "id": user_obj.get("id"),
            "login": login,
            "name": user_obj.get("name"),
            "avatar_url": user_obj.get("avatar"),
        },
    )


def check_rubygems_user(username: str) -> dict[str, Any]:
    """67. Fetch RubyGems published by owner username."""
    module, category = "rubygems_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://rubygems.org/api/v1/owners/{quote(user_clean, safe='')}/gems.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    gems = [
        {
            "name": g.get("name"),
            "version": g.get("version"),
            "downloads": g.get("downloads"),
            "project_uri": g.get("project_uri"),
        }
        for g in payload[:15] if isinstance(g, dict) and g.get("name")
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(gems),
        url=f"https://rubygems.org/profiles/{quote(user_clean, safe='')}" if gems else None,
        data={"gem_count": len(payload), "gems": gems},
    )


def check_huggingface_user(username: str) -> dict[str, Any]:
    """68. List public Hugging Face models authored by username."""
    module, category = "huggingface_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://huggingface.co/api/models"
    resp, err, meta = safe_get(endpoint, params={"author": user_clean, "limit": 10})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    models = [
        {
            "id": m.get("id"),
            "downloads": m.get("downloads"),
            "likes": m.get("likes"),
            "pipeline_tag": m.get("pipeline_tag"),
        }
        for m in payload[:10] if isinstance(m, dict) and m.get("id")
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(models),
        url=f"https://huggingface.co/{quote(user_clean, safe='')}" if models else None,
        data={"model_count": len(models), "models": models},
    )


def check_replit_user(username: str) -> dict[str, Any]:
    """69. Check Replit public profile HTML metadata."""
    module, category = "replit_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    profile_url = f"https://replit.com/@{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(profile_url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    tags = _extract_meta_tags(resp.text or "")
    title = tags.get("og:title") or tags.get("title") or ""
    if not title or "not found" in title.lower() or title.strip().lower() == "replit":
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=profile_url,
        data={
            "title": title,
            "bio": tags.get("og:description") or tags.get("description") or "",
            "avatar_url": tags.get("og:image") or None,
        },
    )


def check_codepen_rss(username: str) -> dict[str, Any]:
    """70. Fetch public CodePen RSS feed for a username."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "codepen_rss",
        "Dev",
        user_clean,
        f"https://codepen.io/{quote(user_clean, safe='')}/public/feed/",
        f"https://codepen.io/{quote(user_clean, safe='')}",
    )


def check_hashnode_rss(username: str) -> dict[str, Any]:
    """71. Fetch Hashnode blog RSS feed for a username."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "hashnode_rss",
        "Publishing",
        user_clean,
        f"https://{quote(user_clean, safe='')}.hashnode.dev/rss.xml",
        f"https://{quote(user_clean, safe='')}.hashnode.dev",
    )


def check_substack_rss(username: str) -> dict[str, Any]:
    """72. Fetch Substack publication RSS feed for a handle."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "substack_rss",
        "Publishing",
        user_clean,
        f"https://{quote(user_clean, safe='')}.substack.com/feed",
        f"https://{quote(user_clean, safe='')}.substack.com",
    )


def check_wordpress_rss(username: str) -> dict[str, Any]:
    """73. Fetch WordPress.com blog RSS feed for a subdomain."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "wordpress_rss",
        "Publishing",
        user_clean,
        f"https://{quote(user_clean, safe='')}.wordpress.com/feed/",
        f"https://{quote(user_clean, safe='')}.wordpress.com",
    )


def check_tumblr_rss(username: str) -> dict[str, Any]:
    """74. Fetch Tumblr blog RSS feed for a username."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "tumblr_rss",
        "Social",
        user_clean,
        f"https://{quote(user_clean, safe='')}.tumblr.com/rss",
        f"https://{quote(user_clean, safe='')}.tumblr.com",
    )


def check_pinterest_rss(username: str) -> dict[str, Any]:
    """75. Fetch Pinterest RSS feed for a username."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "pinterest_rss",
        "Social",
        user_clean,
        f"https://www.pinterest.com/{quote(user_clean, safe='')}/feed.rss",
        f"https://www.pinterest.com/{quote(user_clean, safe='')}/",
    )


def check_vimeo_oembed(username: str) -> dict[str, Any]:
    """76. Check Vimeo user presence via oEmbed endpoint."""
    user_clean = _clean_user(username)
    target = f"https://vimeo.com/{quote(user_clean, safe='')}"
    return _check_oembed(
        "vimeo_oembed",
        "Media",
        user_clean,
        f"https://vimeo.com/api/oembed.json?url={quote(target, safe='')}",
        target,
    )


def check_soundcloud_oembed(username: str) -> dict[str, Any]:
    """77. Check SoundCloud user presence via oEmbed endpoint."""
    user_clean = _clean_user(username)
    target = f"https://soundcloud.com/{quote(user_clean, safe='')}"
    return _check_oembed(
        "soundcloud_oembed",
        "Media",
        user_clean,
        f"https://soundcloud.com/oembed?format=json&url={quote(target, safe='')}",
        target,
    )


def check_telegram_public_channel(username: str) -> dict[str, Any]:
    """78. Scrape public Telegram channel preview page (t.me/s/{username})."""
    module, category = "telegram_public_channel", "Social"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    url = f"https://t.me/s/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    title_m = re.search(r'class="tgme_channel_info_header_title"[^>]*>(.*?)</div>', text, re.DOTALL)
    if not title_m:
        return make_result(module, category, user_clean, found=False)

    title = html.unescape(re.sub(r"<[^>]+>", "", title_m.group(1))).strip()
    subs_m = re.search(r'class="tgme_channel_info_counter"[^>]*>.*?<span class="counter_value">(.*?)</span>', text, re.DOTALL)
    subscribers = html.unescape(subs_m.group(1)).strip() if subs_m else None
    desc_m = re.search(r'class="tgme_channel_info_description"[^>]*>(.*?)</div>', text, re.DOTALL)
    description = html.unescape(re.sub(r"<[^>]+>", " ", desc_m.group(1))).strip() if desc_m else ""
    post_links = list(dict.fromkeys(
        re.findall(rf'https://t\.me/{re.escape(user_clean)}/\d+', text, re.IGNORECASE)
    ))[:10]
    tags = _extract_meta_tags(text)

    return make_result(
        module,
        category,
        user_clean,
        found=bool(title),
        url=f"https://t.me/{quote(user_clean, safe='')}" if title else None,
        data={
            "title": title,
            "subscribers": subscribers,
            "description": description,
            "avatar_url": tags.get("og:image"),
            "latest_post_links": post_links,
        },
    )


def check_youtube_handle_meta(username: str) -> dict[str, Any]:
    """79. Extract YouTube handle channelId, title, description, and canonical URL."""
    module, category = "youtube_handle_meta", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    profile_url = f"https://www.youtube.com/@{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(profile_url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    tags = _extract_meta_tags(text)
    cid_m = re.search(r'"externalId"\s*:\s*"(UC[A-Za-z0-9_-]+)"', text) or re.search(
        r'"channelId"\s*:\s*"(UC[A-Za-z0-9_-]+)"', text
    )
    channel_id = cid_m.group(1) if cid_m else tags.get("identifier")
    title = tags.get("og:title") or tags.get("title") or ""
    if not channel_id and (not title or title.strip().lower() == "youtube"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=tags.get("canonical") or profile_url,
        data={
            "channel_id": channel_id,
            "title": title,
            "description": tags.get("og:description") or tags.get("description") or "",
            "avatar_url": tags.get("og:image"),
            "canonical_url": tags.get("canonical") or profile_url,
        },
    )


def check_twitch_meta(username: str) -> dict[str, Any]:
    """80. Extract Twitch channel OpenGraph metadata."""
    module, category = "twitch_meta", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    profile_url = f"https://www.twitch.tv/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(profile_url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    tags = _extract_meta_tags(resp.text or "")
    og_title = tags.get("og:title") or ""
    og_url = tags.get("og:url") or ""
    if not og_title or og_title.strip().lower() == "twitch" or user_clean.lower() not in og_url.lower():
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=og_url or profile_url,
        data={
            "title": og_title,
            "description": tags.get("og:description") or "",
            "avatar_url": tags.get("og:image"),
        },
    )


def check_linktree_links(username: str) -> dict[str, Any]:
    """81. Scrape Linktree profile bio, avatar, and outbound social URLs."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "linktree_links",
        user_clean,
        f"https://linktr.ee/{quote(user_clean, safe='')}",
        ("linktr.ee", "linktree.com"),
        generic_titles=("linktree",),
    )


def check_komi_links(username: str) -> dict[str, Any]:
    """82. Scrape Komi.io page title and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "komi_links",
        user_clean,
        f"https://komi.io/{quote(user_clean, safe='')}",
        ("komi.io",),
        generic_titles=("komi",),
    )


def check_pillar_links(username: str) -> dict[str, Any]:
    """83. Scrape Pillar.io page title and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "pillar_links",
        user_clean,
        f"https://pillar.io/{quote(user_clean, safe='')}",
        ("pillar.io",),
        generic_titles=("pillar",),
    )


def check_lnk_bio_links(username: str) -> dict[str, Any]:
    """84. Scrape Lnk.Bio page title and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "lnk_bio_links",
        user_clean,
        f"https://lnk.bio/{quote(user_clean, safe='')}",
        ("lnk.bio",),
        generic_titles=("lnk.bio",),
    )


def check_linkme_links(username: str) -> dict[str, Any]:
    """85. Scrape Link.me profile bio and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "linkme_links",
        user_clean,
        f"https://link.me/{quote(user_clean, safe='')}",
        ("link.me",),
        generic_titles=("link.me",),
    )


def check_beacons_links(username: str) -> dict[str, Any]:
    """86. Scrape Beacons.ai profile bio and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "beacons_links",
        user_clean,
        f"https://beacons.ai/{quote(user_clean, safe='')}",
        ("beacons.ai",),
        generic_titles=("beacons",),
    )


def check_carrd_site(username: str) -> dict[str, Any]:
    """87. Scrape {username}.carrd.co title, meta description, and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "carrd_site",
        user_clean,
        f"https://{quote(user_clean, safe='')}.carrd.co",
        ("carrd.co",),
        generic_titles=("carrd",),
    )


def check_aboutme_profile(username: str) -> dict[str, Any]:
    """88. Scrape about.me profile name, bio, and outbound links."""
    user_clean = _clean_user(username)
    return _check_link_in_bio(
        "aboutme_profile",
        user_clean,
        f"https://about.me/{quote(user_clean, safe='')}",
        ("about.me",),
        generic_titles=("about.me",),
    )


def check_scratch_user(username: str) -> dict[str, Any]:
    """89. Look up MIT Scratch user profile via public API."""
    module, category = "scratch_user", "Gaming"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.scratch.mit.edu/users/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("id"):
        return make_result(module, category, user_clean, found=False)

    prof = payload.get("profile") or {}
    images = prof.get("images") or {}
    uname = payload.get("username") or user_clean
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://scratch.mit.edu/users/{quote(uname, safe='')}/",
        data={
            "id": payload.get("id"),
            "username": uname,
            "country": prof.get("country"),
            "bio": prof.get("bio"),
            "status": prof.get("status"),
            "joined": (payload.get("history") or {}).get("joined"),
            "avatar_url": images.get("90x90") or images.get("60x60"),
        },
    )


def check_modrinth_user(username: str) -> dict[str, Any]:
    """90. Look up Modrinth creator/user profile via v2 API."""
    module, category = "modrinth_user", "Gaming"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.modrinth.com/v2/user/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("id"):
        return make_result(module, category, user_clean, found=False)

    uname = payload.get("username") or user_clean
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://modrinth.com/user/{quote(uname, safe='')}",
        data={
            "id": payload.get("id"),
            "username": uname,
            "name": payload.get("name"),
            "bio": payload.get("bio"),
            "role": payload.get("role"),
            "created": payload.get("created"),
            "avatar_url": payload.get("avatar_url"),
        },
    )


# =============================================================================
# Orchestrator
# =============================================================================

USERNAME_CHECKS_61_90: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_github_gists,
    check_github_orgs,
    check_pypi_user,
    check_npm_user,
    check_dockerhub_user,
    check_crates_user,
    check_rubygems_user,
    check_huggingface_user,
    check_replit_user,
    check_codepen_rss,
    check_hashnode_rss,
    check_substack_rss,
    check_wordpress_rss,
    check_tumblr_rss,
    check_pinterest_rss,
    check_vimeo_oembed,
    check_soundcloud_oembed,
    check_telegram_public_channel,
    check_youtube_handle_meta,
    check_twitch_meta,
    check_linktree_links,
    check_komi_links,
    check_pillar_links,
    check_lnk_bio_links,
    check_linkme_links,
    check_beacons_links,
    check_carrd_site,
    check_aboutme_profile,
    check_scratch_user,
    check_modrinth_user,
)


def run_batch_61_90(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 61-90 checks matching target_type ('username') via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val or t_type != "username":
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {executor.submit(fn, t_val): fn.__name__ for fn in USERNAME_CHECKS_61_90}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
