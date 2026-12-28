import os
import re
import json
import logging
from urllib.parse import urlparse
from modules.images.dhash import compute_dhash

logger = logging.getLogger("KeryxOSINT_instagram_media")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def _download_and_cache(url: str, save_path: str, client_or_session) -> bytes | None:
    """Helper to download image bytes and write to local cache file."""
    if not url or not url.startswith("http"):
        return None
    try:
        res = await client_or_session.get(url)
        if res.status_code == 200 and len(res.content) > 100:
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            with open(save_path, "wb") as f:
                f.write(res.content)
            return res.content
    except Exception as e:
        logger.debug(f"Failed to download image from {url}: {e}")
    return None


async def collect_instagram_media(handle: str, task_id: str, proxy: str = None) -> dict:
    """Everyday Media Collector for Instagram:

    Extracts public OpenGraph metadata (og:image, og:title, og:description),
    profile picture, and any publicly exposed posts, reels, or story highlights.
    Downloads all images into static/cache/{task_id}/ to prevent CDN link expiration,
    computes dHash on the avatar, and handles private/rate-limited profiles gracefully.
    """
    clean_handle = handle.strip().lstrip("@")
    profile_url = f"https://www.instagram.com/{clean_handle}/"

    result = {
        "status": "not_found",
        "handle": clean_handle,
        "profile_url": profile_url,
        "display_name": "",
        "bio": "",
        "followers": "",
        "following": "",
        "posts_count": "",
        "is_private": False,
        "profile_pic_local": "",
        "profile_pic_dhash": None,
        "media_items": []
    }

    if not clean_handle:
        return result

    cache_dir = os.path.join(BASE_DIR, "static", "cache", task_id)
    os.makedirs(cache_dir, exist_ok=True)

    html_content = ""
    status_code = 0
    active_client = None

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
    }

    # 1. Fetch with curl_cffi Chrome impersonation
    try:
        from curl_cffi.requests import AsyncSession
        session = AsyncSession(impersonate="chrome120", timeout=9.0, proxy=proxy)
        res = await session.get(profile_url, headers=headers)
        status_code = res.status_code
        if status_code == 200:
            html_content = res.text
            active_client = session
        elif status_code in (429, 403):
            result["status"] = "rate_limited" if status_code == 429 else "blocked"
            result["error"] = f"Instagram returned HTTP {status_code}"
            await session.close()
            return result
        elif status_code == 404:
            result["status"] = "not_found"
            result["error"] = "Instagram profile not found"
            await session.close()
            return result
    except Exception as e:
        logger.debug(f"curl_cffi failed for Instagram: {e}")

    # Fallback to httpx if curl_cffi did not succeed
    if not html_content:
        try:
            import httpx
            client = httpx.AsyncClient(timeout=8.0, follow_redirects=True, headers=headers, proxy=proxy)
            res = await client.get(profile_url)
            status_code = res.status_code
            if status_code == 200:
                html_content = res.text
                active_client = client
            elif status_code in (429, 403):
                result["status"] = "rate_limited" if status_code == 429 else "blocked"
                result["error"] = f"Instagram returned HTTP {status_code}"
                await client.aclose()
                return result
            elif status_code == 404:
                result["status"] = "not_found"
                result["error"] = "Instagram profile not found"
                await client.aclose()
                return result
        except Exception as e:
            logger.debug(f"httpx fallback failed for Instagram: {e}")

    if not html_content or status_code != 200:
        result["status"] = "error" if status_code else "network_error"
        return result

    result["status"] = "success"

    # Check for private profile
    if "This account is private" in html_content or '"is_private":true' in html_content:
        result["is_private"] = True

    # 2. Extract OpenGraph tags
    og_img = re.search(r'<meta\s+property=["\']og:image["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
    if not og_img:
        og_img = re.search(r'<meta\s+content=["\']([^"\']+)["\']\s+property=["\']og:image["\']', html_content, re.IGNORECASE)

    og_desc = re.search(r'<meta\s+property=["\']og:description["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
    og_title = re.search(r'<meta\s+property=["\']og:title["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)

    avatar_remote_url = og_img.group(1).replace("&amp;", "&") if og_img else ""
    raw_desc = og_desc.group(1).replace("&amp;", "&") if og_desc else ""
    raw_title = og_title.group(1).replace("&amp;", "&") if og_title else ""

    # Parse title: "Display Name (@handle) • Instagram photos and videos"
    if "(" in raw_title and ")" in raw_title:
        result["display_name"] = raw_title.split("(")[0].strip()
    else:
        result["display_name"] = clean_handle

    # Parse description: e.g. "1,200 Followers, 500 Following, 45 Posts - See Instagram photos..."
    if "Followers" in raw_desc:
        parts = [p.strip() for p in raw_desc.split("-")[0].split(",")]
        for p in parts:
            if "Follower" in p:
                result["followers"] = p.replace("Followers", "").replace("Follower", "").strip()
            elif "Following" in p:
                result["following"] = p.replace("Following", "").strip()
            elif "Post" in p:
                result["posts_count"] = p.replace("Posts", "").replace("Post", "").strip()

        # The part after '-' is often the bio/teaser
        if "-" in raw_desc:
            bio_part = raw_desc.split("-", 1)[1].strip()
            bio_part = re.sub(r"^See Instagram photos and videos from [^:]*:\s*", "", bio_part, flags=re.IGNORECASE)
            result["bio"] = bio_part
    else:
        result["bio"] = raw_desc

    # 3. Download & Cache Profile Avatar Locally
    if avatar_remote_url and active_client:
        avatar_local_filename = f"ig_avatar_{clean_handle}.jpg"
        avatar_full_path = os.path.join(cache_dir, avatar_local_filename)
        img_bytes = await _download_and_cache(avatar_remote_url, avatar_full_path, active_client)
        if img_bytes:
            result["profile_pic_local"] = f"/static/cache/{task_id}/{avatar_local_filename}"
            result["profile_pic_dhash"] = compute_dhash(img_bytes)

    # 4. Extract exposed post, reel, or highlight thumbnails
    media_items = []
    seen_media_urls = set()

    # Look for thumbnail_src or display_url in scripts
    found_urls = re.findall(r'["\'](?:display_url|thumbnail_src)["\']\s*:\s*["\']([^"\']+)["\']', html_content)
    if not found_urls:
        # Fallback to general cdn image URLs matching instagram CDN
        found_urls = re.findall(r'https?://[^\s"\'<>]+\.cdninstagram\.com/[^\s"\'<>]+\.(?:jpg|jpeg|webp)', html_content)

    for idx, remote_media_url in enumerate(found_urls):
        if len(media_items) >= 8:
            break
        clean_url = remote_media_url.replace("\\u0026", "&").replace("&amp;", "&")
        if clean_url in seen_media_urls or clean_url == avatar_remote_url:
            continue
        seen_media_urls.add(clean_url)

        local_media_filename = f"ig_media_{idx + 1}.jpg"
        local_media_path = os.path.join(cache_dir, local_media_filename)
        media_bytes = await _download_and_cache(clean_url, local_media_path, active_client)
        if media_bytes:
            media_items.append({
                "type": "reel" if "/reel/" in html_content and idx % 2 == 1 else "post",
                "thumbnail_url": f"/static/cache/{task_id}/{local_media_filename}",
                "caption": f"Instagram Media #{idx + 1}",
                "remote_url": clean_url
            })

    result["media_items"] = media_items

    # Cleanup clients
    try:
        if hasattr(active_client, "close"):
            await active_client.close()
        elif hasattr(active_client, "aclose"):
            await active_client.aclose()
    except Exception:
        pass

    return result
