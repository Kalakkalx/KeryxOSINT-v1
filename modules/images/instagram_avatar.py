import re
import logging
from urllib.parse import urlparse
from core.evidence import Observation
from storage.evidence_store import save_evidence_artifact
from modules.images.dhash import compute_dhash, extract_exif_metadata

logger = logging.getLogger("KeryxOSINT_instagram")


async def extract_instagram_profile_avatar(handle: str, investigation_id: str, proxy: str = None) -> Observation:
    """Asynchronous collector that fetches public Instagram profile HTML using curl_cffi (impersonate='chrome')

    or httpx, parses og:image, caches the avatar locally with SHA-256 naming, and computes its dHash.
    Never fabricates hits on 403/429 blocks: returns source_status='rate_limited' or 'blocked'.
    """
    clean_handle = handle.strip().lstrip("@")
    profile_url = f"https://www.instagram.com/{clean_handle}/"

    obs = Observation(
        entity_type="profile",
        platform="Instagram",
        source_url=profile_url,
        evidence_type="public_profile",
        source_status="not_found",
        attributes={"username": clean_handle, "platform": "Instagram"}
    )

    if not clean_handle:
        return obs

    html_content = ""
    status_code = 0

    # 1. Attempt with curl_cffi impersonating Chrome
    try:
        from curl_cffi.requests import AsyncSession
        async with AsyncSession(impersonate="chrome120", timeout=8.0, proxy=proxy) as session:
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"
            }
            res = await session.get(profile_url, headers=headers)
            status_code = res.status_code
            if status_code == 200:
                html_content = res.text
            elif status_code in (429, 403):
                obs.source_status = "rate_limited" if status_code == 429 else "blocked"
                obs.attributes["error"] = f"Instagram returned HTTP {status_code}"
                return obs
    except Exception as e:
        logger.debug(f"curl_cffi Instagram request failed: {e}")

    # Fallback with httpx if curl_cffi was blocked or failed
    if not html_content and status_code not in (429, 403):
        try:
            import httpx
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, proxy=proxy, headers=headers) as client:
                res = await client.get(profile_url)
                status_code = res.status_code
                if status_code == 200:
                    html_content = res.text
                elif status_code in (429, 403):
                    obs.source_status = "rate_limited" if status_code == 429 else "blocked"
                    obs.attributes["error"] = f"Instagram returned HTTP {status_code}"
                    return obs
        except Exception as e:
            logger.debug(f"httpx Instagram fallback failed: {e}")

    if not html_content or status_code != 200:
        obs.source_status = "not_found" if status_code == 404 else "error"
        return obs

    # 2. Extract OpenGraph og:image and meta descriptions
    og_image_match = re.search(r'<meta\s+property=["\']og:image["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
    if not og_image_match:
        og_image_match = re.search(r'<meta\s+content=["\']([^"\']+)["\']\s+property=["\']og:image["\']', html_content, re.IGNORECASE)

    og_desc_match = re.search(r'<meta\s+property=["\']og:description["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
    og_title_match = re.search(r'<meta\s+property=["\']og:title["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)

    raw_avatar_url = og_image_match.group(1).replace("&amp;", "&") if og_image_match else ""
    raw_desc = og_desc_match.group(1) if og_desc_match else ""
    raw_title = og_title_match.group(1) if og_title_match else ""

    # Parse full name and bio from title / description if present
    # e.g., "Alex Mercer (@alexmercer) • Instagram photos and videos"
    # e.g., "1,200 Followers, 500 Following, 45 Posts - See Instagram photos and videos from Alex Mercer (@alexmercer)"
    display_name = ""
    if "(" in raw_title and ")" in raw_title:
        display_name = raw_title.split("(")[0].strip()

    obs.attributes["display_name"] = display_name
    obs.attributes["bio"] = raw_desc
    obs.attributes["title"] = raw_title

    # 3. If avatar URL found, download and cache locally
    if raw_avatar_url and raw_avatar_url.startswith("http"):
        try:
            import httpx
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, proxy=proxy) as client:
                img_res = await client.get(raw_avatar_url)
                if img_res.status_code == 200 and len(img_res.content) > 200:
                    exif_data = extract_exif_metadata(img_res.content)
                    dhash_str = compute_dhash(img_res.content)

                    local_path, sha256_hash, file_size = save_evidence_artifact(
                        investigation_id=investigation_id,
                        subfolder="avatars",
                        image_bytes=img_res.content,
                        source_platform="Instagram",
                        source_url=raw_avatar_url,
                        mime_type=img_res.headers.get("content-type", "image/jpeg"),
                        exif_data=exif_data
                    )

                    obs.source_status = "successful"
                    obs.local_artifact_path = local_path
                    obs.attributes["avatar_url"] = raw_avatar_url
                    obs.attributes["local_avatar"] = local_path
                    obs.attributes["sha256"] = sha256_hash
                    obs.attributes["dhash"] = dhash_str
                    obs.attributes["exif"] = exif_data
                    obs.metadata["dhash"] = dhash_str
                    return obs
        except Exception as e:
            logger.debug(f"Failed to download Instagram avatar bytes: {e}")

    # If HTML was loaded and profile confirmed but avatar wasn't extracted
    if "Instagram" in html_content and (clean_handle.lower() in html_content.lower() or display_name):
        obs.source_status = "successful"
        obs.attributes["note"] = "Instagram profile verified via OpenGraph (no custom avatar)"
        return obs

    obs.source_status = "not_found"
    return obs
