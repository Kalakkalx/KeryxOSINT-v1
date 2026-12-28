import re
import json
import logging
from urllib.parse import quote_plus
from core.evidence import Observation
from storage.evidence_store import save_evidence_artifact
from modules.images.dhash import compute_dhash, hamming_distance, extract_exif_metadata

logger = logging.getLogger("KeryxOSINT_web_images")


async def search_public_web_images(
    query_terms: list[str],
    investigation_id: str,
    known_avatar_hashes: list[str] = None,
    max_images_per_query: int = 4,
    proxy: str = None
) -> list[Observation]:
    """Discovers public contextual web images for entity combinations (e.g.

    "{name} {company} linkedin"), downloads top images to local storage, and
    computes dHash Hamming distance against known profile avatars.
    """
    observations = []
    known_hashes = [h for h in (known_avatar_hashes or []) if h]
    seen_image_urls = set()

    for term in query_terms:
        if not term or len(term.strip()) < 3:
            continue
        clean_term = term.strip()

        # Query DuckDuckGo image index token endpoint
        token_url = f"https://duckduckgo.com/?q={quote_plus(clean_term)}&iax=images&ia=images"
        vqd_token = None

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://duckduckgo.com/"
        }

        # Step 1: Get vqd search token
        try:
            from curl_cffi.requests import AsyncSession
            async with AsyncSession(impersonate="chrome120", timeout=6.0, proxy=proxy) as session:
                resp = await session.get(token_url, headers=headers)
                if resp.status_code == 200:
                    vqd_match = re.search(r'vqd=([\'"]?)([0-9-]+)\1', resp.text)
                    if not vqd_match:
                        vqd_match = re.search(r'vqd=([0-9-]+)', resp.text)
                    if vqd_match:
                        vqd_token = vqd_match.group(2) if len(vqd_match.groups()) >= 2 else vqd_match.group(1)
        except Exception as e:
            logger.debug(f"vqd token request error: {e}")

        # Fallback with httpx if token was not fetched
        if not vqd_token:
            try:
                import httpx
                async with httpx.AsyncClient(timeout=6.0, headers=headers, proxy=proxy) as client:
                    resp = await client.get(token_url)
                    if resp.status_code == 200:
                        vqd_match = re.search(r'vqd=([\'"]?)([0-9-]+)\1', resp.text)
                        if vqd_match:
                            vqd_token = vqd_match.group(2) if len(vqd_match.groups()) >= 2 else vqd_match.group(1)
            except Exception:
                pass

        if not vqd_token:
            continue

        # Step 2: Fetch images JSON from DDG i.js API
        img_api_url = f"https://duckduckgo.com/i.js?l=us-en&o=json&q={quote_plus(clean_term)}&vqd={vqd_token}&f=,,,&p=1"
        image_results = []
        try:
            import httpx
            async with httpx.AsyncClient(timeout=6.0, headers=headers, proxy=proxy) as client:
                api_res = await client.get(img_api_url)
                if api_res.status_code == 200:
                    data = api_res.json()
                    image_results = data.get("results", [])
        except Exception as e:
            logger.debug(f"Image API fetch error for '{clean_term}': {e}")

        # Step 3: Process top images, download, compute dHash, compare
        downloaded = 0
        for item in image_results:
            if downloaded >= max_images_per_query:
                break
            img_url = item.get("image")
            if not img_url or img_url in seen_image_urls or not img_url.startswith("http"):
                continue
            seen_image_urls.add(img_url)

            source_page = item.get("url") or ""
            title = item.get("title") or clean_term
            thumbnail_url = item.get("thumbnail") or ""

            # Download image bytes
            try:
                import httpx
                async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, proxy=proxy) as client:
                    img_resp = await client.get(img_url)
                    if img_resp.status_code == 200 and len(img_resp.content) > 300:
                        img_bytes = img_resp.content
                        exif_data = extract_exif_metadata(img_bytes)
                        dhash_val = compute_dhash(img_bytes)

                        # Compute visual correlation against known avatars
                        min_dist = 64
                        is_visual_match = False
                        if dhash_val and known_hashes:
                            for kh in known_hashes:
                                dist = hamming_distance(dhash_val, kh)
                                if dist < min_dist:
                                    min_dist = dist
                            if min_dist <= 12:
                                is_visual_match = True

                        local_path, sha256_hash, file_size = save_evidence_artifact(
                            investigation_id=investigation_id,
                            subfolder="web_images",
                            image_bytes=img_bytes,
                            source_platform="Web Image Search",
                            source_url=img_url,
                            mime_type=img_resp.headers.get("content-type", "image/jpeg"),
                            exif_data=exif_data
                        )

                        obs = Observation(
                            entity_type="image",
                            platform="Public Web Search",
                            source_url=source_page or img_url,
                            evidence_type="dhash_match" if is_visual_match else "web_image",
                            source_status="successful",
                            local_artifact_path=local_path,
                            attributes={
                                "image_url": img_url,
                                "thumbnail_url": thumbnail_url,
                                "source_page_url": source_page,
                                "title": title,
                                "query_term": clean_term,
                                "sha256": sha256_hash,
                                "dhash": dhash_val,
                                "min_hamming_distance": min_dist,
                                "is_visual_match": is_visual_match,
                                "exif": exif_data
                            },
                            metadata={
                                "dhash": dhash_val,
                                "is_visual_match": is_visual_match
                            }
                        )
                        observations.append(obs)
                        downloaded += 1
            except Exception as e:
                logger.debug(f"Failed to fetch image {img_url}: {e}")

    return observations
