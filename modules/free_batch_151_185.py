"""35 zero-API-key OSINT modules (151-185): Extended Social, Media, Gaming, Dev & Community Profiles."""

from __future__ import annotations

import html
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote

from modules.free_batch_01 import make_result, safe_get, safe_json, safe_post, safe_xml
from modules.free_batch_61_90 import _check_rss_feed, _extract_meta_tags, _extract_outbound_links


def _clean_user(username: str) -> str:
    return (username or "").strip().lstrip("@")


def _check_html_profile(
    module: str,
    category: str,
    username: str,
    profile_url: str,
    own_domains: tuple[str, ...],
    *,
    invalid_tokens: tuple[str, ...] = ("404", "not found", "page not found", "doesn't exist"),
    generic_titles: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Shared HTML profile metadata & outbound social link extractor."""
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
    title_low = title.lower().strip()

    if not title or any(tok in title_low for tok in invalid_tokens):
        return make_result(module, category, user_clean, found=False)
    if generic_titles and title_low in generic_titles:
        return make_result(module, category, user_clean, found=False)

    outbound = _extract_outbound_links(text, own_domains, limit=25)
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=resp.url or profile_url,
        data={
            "title": title,
            "bio": bio,
            "avatar_url": avatar,
            "outbound_links": outbound,
        },
    )


# =============================================================================
# [Modules 151-185]
# =============================================================================

def check_bluesky_posts(handle: str) -> dict[str, Any]:
    """151. Fetch recent Bluesky author feed posts."""
    module, category = "bluesky_posts", "Social"
    clean_handle = _clean_user(handle)
    if not clean_handle:
        return make_result(module, category, clean_handle, error="Empty handle")
    actor = clean_handle if "." in clean_handle else f"{clean_handle}.bsky.social"

    endpoint = "https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed"
    resp, err, meta = safe_get(endpoint, params={"actor": actor, "limit": 10})
    if err or resp is None:
        return make_result(module, category, actor, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, actor, found=False)
    if resp.status_code != 200:
        return make_result(module, category, actor, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, actor, error=j_err or "Unexpected response format")

    posts = []
    for item in (payload.get("feed") or [])[:10]:
        if not isinstance(item, dict):
            continue
        post = item.get("post") or {}
        rec = post.get("record") or {}
        if rec.get("text") or post.get("uri"):
            posts.append({
                "uri": post.get("uri"),
                "text": (rec.get("text") or "")[:300],
                "createdAt": rec.get("createdAt"),
                "likeCount": post.get("likeCount"),
                "repostCount": post.get("repostCount"),
            })
    return make_result(
        module,
        category,
        actor,
        found=bool(posts),
        url=f"https://bsky.app/profile/{actor}" if posts else None,
        data={"post_count": len(posts), "posts": posts},
    )


def _reddit_listing(module: str, username: str, listing_path: str) -> dict[str, Any]:
    category = "Social"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://www.reddit.com/user/{quote(user_clean, safe='')}/{listing_path}.json"
    resp, err, meta = safe_get(endpoint, params={"limit": 10})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    children = ((payload.get("data") or {}).get("children")) or []
    items = []
    for ch in children[:10]:
        if not isinstance(ch, dict):
            continue
        d = ch.get("data") or {}
        items.append({
            "subreddit": d.get("subreddit"),
            "title": d.get("title") or d.get("link_title"),
            "body": (d.get("body") or d.get("selftext") or "")[:250],
            "score": d.get("score"),
            "created_utc": d.get("created_utc"),
            "permalink": f"https://www.reddit.com{d.get('permalink')}" if d.get("permalink") else None,
        })
    return make_result(
        module,
        category,
        user_clean,
        found=bool(items),
        url=f"https://www.reddit.com/user/{quote(user_clean, safe='')}" if items else None,
        data={"item_count": len(items), "items": items},
    )


def check_reddit_posts_search(username: str) -> dict[str, Any]:
    """152. Fetch recent Reddit submissions for a user."""
    return _reddit_listing("reddit_posts_search", username, "submitted")


def check_reddit_comments_search(username: str) -> dict[str, Any]:
    """153. Fetch recent Reddit comments for a user."""
    return _reddit_listing("reddit_comments_search", username, "comments")


def check_pullpush_reddit_user(username: str) -> dict[str, Any]:
    """154. Search PullPush Reddit archive for historical submissions by author."""
    module, category = "pullpush_reddit_user", "Social"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://api.pullpush.io/reddit/search/submission/"
    resp, err, meta = safe_get(endpoint, params={"author": user_clean, "size": 10})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    items = [
        {
            "subreddit": s.get("subreddit"),
            "title": s.get("title"),
            "created_utc": s.get("created_utc"),
            "full_link": s.get("full_link"),
        }
        for s in (payload.get("data") or [])[:10] if isinstance(s, dict)
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(items),
        url=f"https://www.reddit.com/user/{quote(user_clean, safe='')}" if items else None,
        data={"submission_count": len(items), "submissions": items},
    )


def check_youtube_rss_channel_id(channel_id: str) -> dict[str, Any]:
    """155. Fetch YouTube Atom feed by channel_id (UC...)."""
    module, category = "youtube_rss_channel_id", "Media"
    cid = (channel_id or "").strip()
    if not re.fullmatch(r"UC[A-Za-z0-9_-]{20,}", cid):
        return make_result(module, category, cid, found=False)

    feed_url = f"https://www.youtube.com/feeds/videos.xml?channel_id={quote(cid, safe='')}"
    return _check_rss_feed(
        module,
        category,
        cid,
        feed_url,
        f"https://www.youtube.com/channel/{quote(cid, safe='')}",
    )


def check_dailymotion_user(username: str) -> dict[str, Any]:
    """156. Look up Dailymotion creator profile."""
    module, category = "dailymotion_user", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.dailymotion.com/user/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint, params={"fields": "id,screenname,description,views_total,followers_total,url"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error") or not payload.get("id"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("url") or f"https://www.dailymotion.com/{quote(user_clean, safe='')}",
        data={
            "id": payload.get("id"),
            "screenname": payload.get("screenname"),
            "description": payload.get("description"),
            "views_total": payload.get("views_total"),
            "followers_total": payload.get("followers_total"),
        },
    )


def check_bandcamp_user(username: str) -> dict[str, Any]:
    """157. Scrape Bandcamp artist/label subdomain metadata."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "bandcamp_user",
        "Media",
        user_clean,
        f"https://{quote(user_clean, safe='')}.bandcamp.com",
        ("bandcamp.com", "bcbits.com"),
        invalid_tokens=("404", "not found", "sorry, that something isn't here"),
        generic_titles=("bandcamp",),
    )


def check_mixcloud_user(username: str) -> dict[str, Any]:
    """158. Look up Mixcloud creator profile via API."""
    module, category = "mixcloud_user", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.mixcloud.com/{quote(user_clean, safe='')}/"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error") or not payload.get("username"):
        return make_result(module, category, user_clean, found=False)

    pics = payload.get("pictures") or {}
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("url") or f"https://www.mixcloud.com/{quote(user_clean, safe='')}/",
        data={
            "username": payload.get("username"),
            "name": payload.get("name"),
            "biog": payload.get("biog"),
            "city": payload.get("city"),
            "country": payload.get("country"),
            "follower_count": payload.get("follower_count"),
            "cloudcast_count": payload.get("cloudcast_count"),
            "avatar_url": pics.get("large") or pics.get("medium"),
        },
    )


def check_lastfm_user(username: str) -> dict[str, Any]:
    """159. Scrape Last.fm user profile for scrobble count and metadata."""
    module, category = "lastfm_user", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    url = f"https://www.last.fm/user/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(url, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    tags = _extract_meta_tags(text)
    scrob_m = re.search(r'class="header-metadata-display"[^>]*>\s*<a[^>]*>([\d,]+)</a>', text)
    scrobbles = scrob_m.group(1).replace(",", "") if scrob_m else None
    name_m = re.search(r'class="header-title-display-name"[^>]*>(.*?)</span>', text, re.DOTALL)
    real_name = html.unescape(re.sub(r"<[^>]+>", "", name_m.group(1))).strip() if name_m else None

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=url,
        data={
            "title": tags.get("og:title") or tags.get("title"),
            "real_name": real_name,
            "scrobbles": int(scrobbles) if scrobbles and scrobbles.isdigit() else None,
            "avatar_url": tags.get("og:image"),
        },
    )


def check_letterboxd_user(username: str) -> dict[str, Any]:
    """160. Scrape Letterboxd profile metadata."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "letterboxd_user",
        "Media",
        user_clean,
        f"https://letterboxd.com/{quote(user_clean, safe='')}/",
        ("letterboxd.com", "ltrbxd.com"),
        generic_titles=("letterboxd",),
    )


def check_goodreads_user(username: str) -> dict[str, Any]:
    """161. Scrape Goodreads profile metadata."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "goodreads_user",
        "Publishing",
        user_clean,
        f"https://www.goodreads.com/{quote(user_clean, safe='')}",
        ("goodreads.com", "gr-assets.com"),
        generic_titles=("goodreads",),
    )


def check_myanimelist_user(username: str) -> dict[str, Any]:
    """162. Look up MyAnimeList profile via Jikan v4 API."""
    module, category = "myanimelist_user", "Community"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.jikan.moe/v4/users/{quote(user_clean, safe='')}"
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

    d = payload.get("data") or {}
    if not isinstance(d, dict) or not d.get("username"):
        return make_result(module, category, user_clean, found=False)

    imgs = ((d.get("images") or {}).get("jpg")) or {}
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=d.get("url") or f"https://myanimelist.net/profile/{quote(user_clean, safe='')}",
        data={
            "mal_id": d.get("mal_id"),
            "username": d.get("username"),
            "location": d.get("location"),
            "joined": d.get("joined"),
            "last_online": d.get("last_online"),
            "avatar_url": imgs.get("image_url"),
        },
    )


def check_anilist_user(username: str) -> dict[str, Any]:
    """163. Look up AniList user via GraphQL API."""
    module, category = "anilist_user", "Community"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    gql = "query ($name: String) { User(name: $name) { id name about siteUrl avatar { large } } }"
    resp, err, meta = safe_post(
        "https://graphql.anilist.co",
        json_body={"query": gql, "variables": {"name": user_clean}},
    )
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    u = ((payload.get("data") or {}).get("User")) or None
    if not isinstance(u, dict) or not u.get("id"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=u.get("siteUrl"),
        data={
            "id": u.get("id"),
            "name": u.get("name"),
            "about": (u.get("about") or "")[:400],
            "avatar_url": (u.get("avatar") or {}).get("large"),
        },
    )


def check_trakt_user(username: str) -> dict[str, Any]:
    """164. Check Trakt.tv public profile page."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "trakt_user",
        "Media",
        user_clean,
        f"https://trakt.tv/users/{quote(user_clean, safe='')}",
        ("trakt.tv",),
        generic_titles=("trakt", "trakt.tv"),
    )


def check_discogs_user(username: str) -> dict[str, Any]:
    """165. Look up Discogs user profile via public API."""
    module, category = "discogs_user", "Media"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.discogs.com/users/{quote(user_clean, safe='')}"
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

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("uri") or f"https://www.discogs.com/user/{quote(user_clean, safe='')}",
        data={
            "id": payload.get("id"),
            "username": payload.get("username"),
            "name": payload.get("name"),
            "location": payload.get("location"),
            "profile": payload.get("profile"),
            "registered": payload.get("registered"),
            "avatar_url": payload.get("avatar_url"),
        },
    )


def check_flickr_rss_id(nsid: str) -> dict[str, Any]:
    """166. Fetch Flickr public photos feed by NSID (e.g., 12345678@N00)."""
    module, category = "flickr_rss_id", "Media"
    raw_id = (nsid or "").strip()
    if not re.fullmatch(r"\d+@N\d{2}", raw_id, re.IGNORECASE):
        return make_result(module, category, raw_id, found=False)

    endpoint = "https://www.flickr.com/services/feeds/photos_public.gne"
    resp, err, meta = safe_get(endpoint, params={"id": raw_id, "format": "json", "nojsoncallback": 1})
    if err or resp is None:
        return make_result(module, category, raw_id, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, raw_id, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, raw_id, error=j_err or "Unexpected response format")

    items = payload.get("items") or []
    return make_result(
        module,
        category,
        raw_id,
        found=bool(items),
        url=payload.get("link") if items else None,
        data={"title": payload.get("title"), "item_count": len(items), "items": items[:5]},
    )


def check_behance_rss(username: str) -> dict[str, Any]:
    """167. Fetch Behance public portfolio RSS feed for username."""
    user_clean = _clean_user(username)
    return _check_rss_feed(
        "behance_rss",
        "Media",
        user_clean,
        f"https://www.behance.net/feeds/user?username={quote(user_clean, safe='')}",
        f"https://www.behance.net/{quote(user_clean, safe='')}",
    )


def check_dribbble_shots(username: str) -> dict[str, Any]:
    """168. Scrape Dribbble designer profile and outbound links."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "dribbble_shots",
        "Media",
        user_clean,
        f"https://dribbble.com/{quote(user_clean, safe='')}",
        ("dribbble.com",),
        generic_titles=("dribbble",),
    )


def check_producthunt_user(username: str) -> dict[str, Any]:
    """169. Scrape Product Hunt maker profile metadata."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "producthunt_user",
        "Community",
        user_clean,
        f"https://www.producthunt.com/@{quote(user_clean, safe='')}",
        ("producthunt.com", "ph-files.imgix.net"),
        generic_titles=("product hunt",),
    )


def check_kaggle_user(username: str) -> dict[str, Any]:
    """170. Scrape Kaggle user profile metadata."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "kaggle_user",
        "Dev",
        user_clean,
        f"https://www.kaggle.com/{quote(user_clean, safe='')}",
        ("kaggle.com",),
        generic_titles=("kaggle", "kaggle: your home for data science"),
    )


def check_leetcode_graphql(username: str) -> dict[str, Any]:
    """171. Query LeetCode GraphQL API for user profile and linked social URLs."""
    module, category = "leetcode_graphql", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    gql = (
        "query ($username: String!) { "
        "matchedUser(username: $username) { "
        "username githubUrl twitterUrl linkedinUrl "
        "profile { realName countryName websites userAvatar aboutMe } } }"
    )
    resp, err, meta = safe_post(
        "https://leetcode.com/graphql",
        json_body={"query": gql, "variables": {"username": user_clean}},
        headers={"Referer": "https://leetcode.com/"},
    )
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    mu = ((payload.get("data") or {}).get("matchedUser")) or None
    if not isinstance(mu, dict) or not mu.get("username"):
        return make_result(module, category, user_clean, found=False)

    prof = mu.get("profile") or {}
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://leetcode.com/u/{quote(mu['username'], safe='')}/",
        data={
            "username": mu.get("username"),
            "real_name": prof.get("realName"),
            "country": prof.get("countryName"),
            "websites": prof.get("websites") or [],
            "github_url": mu.get("githubUrl"),
            "twitter_url": mu.get("twitterUrl"),
            "linkedin_url": mu.get("linkedinUrl"),
            "bio": prof.get("aboutMe"),
            "avatar_url": prof.get("userAvatar"),
        },
    )


def check_hackerrank_user(username: str) -> dict[str, Any]:
    """172. Look up HackerRank hacker profile via REST endpoint."""
    module, category = "hackerrank_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://www.hackerrank.com/rest/contests/master/hackers/{quote(user_clean, safe='')}/profile"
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

    m = payload.get("model") or {}
    if not isinstance(m, dict) or not m.get("username"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://www.hackerrank.com/profile/{quote(m['username'], safe='')}",
        data={
            "username": m.get("username"),
            "name": m.get("name"),
            "country": m.get("country"),
            "school": m.get("school"),
            "company": m.get("company"),
            "github_url": m.get("github_url"),
            "linkedin_url": m.get("linkedin_url"),
            "avatar_url": m.get("avatar"),
        },
    )


def check_tryhackme_user(username: str) -> dict[str, Any]:
    """173. Look up TryHackMe public profile API."""
    module, category = "tryhackme_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://tryhackme.com/api/v2/badges/public-profile"
    resp, err, meta = safe_get(endpoint, params={"username": user_clean})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    d = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    if not d or payload.get("status") == "error" or not (d.get("username") or d.get("userRank") or d.get("id")):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://tryhackme.com/p/{quote(user_clean, safe='')}",
        data=d,
    )


def check_holopin_user(username: str) -> dict[str, Any]:
    """174. Scrape Holopin developer badge profile."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "holopin_user",
        "Dev",
        user_clean,
        f"https://www.holopin.io/@{quote(user_clean, safe='')}",
        ("holopin.io",),
        generic_titles=("holopin",),
    )


def check_gist_stars_activity(username: str) -> dict[str, Any]:
    """175. Fetch public starred repositories for a GitHub user."""
    module, category = "gist_stars_activity", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.github.com/users/{quote(user_clean, safe='')}/starred"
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

    repos = [
        {"full_name": r.get("full_name"), "html_url": r.get("html_url"), "language": r.get("language")}
        for r in payload[:10] if isinstance(r, dict) and r.get("full_name")
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(repos),
        url=f"https://github.com/{quote(user_clean, safe='')}?tab=stars" if repos else None,
        data={"starred_count": len(repos), "starred_repos": repos},
    )


def check_sourceforge_user(username: str) -> dict[str, Any]:
    """176. Check SourceForge user profile."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "sourceforge_user",
        "Dev",
        user_clean,
        f"https://sourceforge.net/u/{quote(user_clean, safe='')}/profile/",
        ("sourceforge.net",),
        generic_titles=("sourceforge",),
    )


def check_launchpad_user(username: str) -> dict[str, Any]:
    """177. Look up Canonical Launchpad developer profile via REST API."""
    module, category = "launchpad_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.launchpad.net/1.0/~{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("web_link") or f"https://launchpad.net/~{quote(user_clean, safe='')}",
        data={
            "name": payload.get("name"),
            "display_name": payload.get("display_name"),
            "karma": payload.get("karma"),
            "date_created": payload.get("date_created"),
            "is_team": payload.get("is_team"),
        },
    )


def check_bitbucket_user(username: str) -> dict[str, Any]:
    """178. Look up Bitbucket workspace/user profile via API v2."""
    module, category = "bitbucket_user", "Dev"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.bitbucket.org/2.0/users/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("uuid"):
        return make_result(module, category, user_clean, found=False)

    links = payload.get("links") or {}
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=(links.get("html") or {}).get("href") or f"https://bitbucket.org/{quote(user_clean, safe='')}/",
        data={
            "uuid": payload.get("uuid"),
            "username": payload.get("username") or payload.get("nickname"),
            "display_name": payload.get("display_name"),
            "created_on": payload.get("created_on"),
            "avatar_url": (links.get("avatar") or {}).get("href"),
        },
    )


def check_itchio_user(username: str) -> dict[str, Any]:
    """179. Scrape itch.io creator subdomain profile."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "itchio_user",
        "Gaming",
        user_clean,
        f"https://{quote(user_clean, safe='')}.itch.io",
        ("itch.io", "itch.zone"),
        generic_titles=("itch.io",),
    )


def check_osu_user(username: str) -> dict[str, Any]:
    """180. Check osu! player profile page."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "osu_user",
        "Gaming",
        user_clean,
        f"https://osu.ppy.sh/users/{quote(user_clean, safe='')}",
        ("osu.ppy.sh", "ppy.sh"),
        generic_titles=("osu!",),
    )


def check_tetr_io_user(username: str) -> dict[str, Any]:
    """181. Look up TETR.IO player profile via public API."""
    module, category = "tetr_io_user", "Gaming"
    user_clean = _clean_user(username).lower()
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://ch.tetr.io/api/users/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("success"):
        return make_result(module, category, user_clean, found=False)

    u = payload.get("data") or {}
    if not isinstance(u, dict) or not u.get("_id"):
        return make_result(module, category, user_clean, found=False)

    uname = u.get("username") or user_clean
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://ch.tetr.io/u/{quote(uname, safe='')}",
        data={
            "_id": u.get("_id"),
            "username": uname,
            "role": u.get("role"),
            "country": u.get("country"),
            "xp": u.get("xp"),
            "gamesplayed": u.get("gamesplayed"),
            "gameswon": u.get("gameswon"),
        },
    )


def check_roblox_by_id(user_id: str) -> dict[str, Any]:
    """182. Look up Roblox user profile by numeric user ID."""
    module, category = "roblox_by_id", "Gaming"
    uid = (user_id or "").strip()
    if not uid.isdigit():
        return make_result(module, category, uid, found=False)

    endpoint = f"https://users.roblox.com/v1/users/{uid}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, uid, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uid, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uid, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("id"):
        return make_result(module, category, uid, found=False)

    return make_result(
        module,
        category,
        uid,
        found=True,
        url=f"https://www.roblox.com/users/{uid}/profile",
        data={
            "id": payload.get("id"),
            "name": payload.get("name"),
            "displayName": payload.get("displayName"),
            "description": payload.get("description"),
            "created": payload.get("created"),
            "isBanned": payload.get("isBanned"),
        },
    )


def check_minecraft_name_history_ashcon(username: str) -> dict[str, Any]:
    """183. Query Ashcon Mojang proxy for Minecraft UUID, skin, and username history."""
    module, category = "minecraft_name_history_ashcon", "Gaming"
    user_clean = _clean_user(username)
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.ashcon.app/mojang/v2/user/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("uuid"):
        return make_result(module, category, user_clean, found=False)

    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://namemc.com/profile/{payload['uuid']}",
        data={
            "uuid": payload.get("uuid"),
            "username": payload.get("username"),
            "username_history": payload.get("username_history") or [],
            "created_at": payload.get("created_at"),
        },
    )


def check_discord_invite_info(invite_code: str) -> dict[str, Any]:
    """184. Look up Discord server invite metadata and member counts."""
    module, category = "discord_invite_info", "Social"
    code = (invite_code or "").strip().split("/")[-1]
    if not code or not re.fullmatch(r"[A-Za-z0-9-]+", code):
        return make_result(module, category, code, found=False)

    endpoint = f"https://discord.com/api/v10/invites/{quote(code, safe='')}"
    resp, err, meta = safe_get(endpoint, params={"with_counts": "true"})
    if err or resp is None:
        return make_result(module, category, code, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, code, found=False)
    if resp.status_code != 200:
        return make_result(module, category, code, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("guild"):
        return make_result(module, category, code, found=False)

    guild = payload.get("guild") or {}
    return make_result(
        module,
        category,
        code,
        found=True,
        url=f"https://discord.gg/{code}",
        data={
            "code": payload.get("code"),
            "guild_id": guild.get("id"),
            "guild_name": guild.get("name"),
            "description": guild.get("description"),
            "approximate_member_count": payload.get("approximate_member_count"),
            "approximate_presence_count": payload.get("approximate_presence_count"),
        },
    )


def check_patreon_creator(username: str) -> dict[str, Any]:
    """185. Scrape Patreon creator page title, description, and outbound social links."""
    user_clean = _clean_user(username)
    return _check_html_profile(
        "patreon_creator",
        "Media",
        user_clean,
        f"https://www.patreon.com/{quote(user_clean, safe='')}",
        ("patreon.com", "patreonusercontent.com"),
        generic_titles=("patreon", "page not found | patreon"),
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_151_185: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "username": (
        check_bluesky_posts,
        check_reddit_posts_search,
        check_reddit_comments_search,
        check_pullpush_reddit_user,
        check_dailymotion_user,
        check_bandcamp_user,
        check_mixcloud_user,
        check_lastfm_user,
        check_letterboxd_user,
        check_goodreads_user,
        check_myanimelist_user,
        check_anilist_user,
        check_trakt_user,
        check_discogs_user,
        check_behance_rss,
        check_dribbble_shots,
        check_producthunt_user,
        check_kaggle_user,
        check_leetcode_graphql,
        check_hackerrank_user,
        check_tryhackme_user,
        check_holopin_user,
        check_gist_stars_activity,
        check_sourceforge_user,
        check_launchpad_user,
        check_bitbucket_user,
        check_itchio_user,
        check_osu_user,
        check_tetr_io_user,
        check_minecraft_name_history_ashcon,
        check_patreon_creator,
    ),
    "youtube_channel": (check_youtube_rss_channel_id,),
    "flickr_id": (check_flickr_rss_id,),
    "roblox_id": (check_roblox_by_id,),
    "discord_invite": (check_discord_invite_info,),
}


def run_batch_151_185(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 151-185 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_151_185.get(t_type)
    if not t_val or not checks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {executor.submit(fn, t_val): fn.__name__ for fn in checks}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
