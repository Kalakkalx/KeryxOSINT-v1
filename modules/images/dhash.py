import io
import asyncio
import logging
import httpx
from PIL import Image, ExifTags

logger = logging.getLogger("KeryxOSINT_dhash")


def compute_dhash(image_bytes) -> str | None:
    """Computes a 64-bit difference hash (dHash) from image bytes or PIL.Image using Pillow.

    dHash is resilient to scaling, aspect ratio changes, and compression artifacts.
    """
    if isinstance(image_bytes, Image.Image):
        try:
            gray = image_bytes.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = list(gray.getdata())
            difference = []
            for row in range(8):
                row_start = row * 9
                for col in range(8):
                    left = pixels[row_start + col]
                    right = pixels[row_start + col + 1]
                    difference.append(left > right)
            decimal_value = 0
            for idx, val in enumerate(difference):
                if val:
                    decimal_value += 1 << idx
            return f"{decimal_value:016x}"
        except Exception as e:
            logger.debug(f"dHash computation error: {e}")
            return None

    if not image_bytes or len(image_bytes) < 100:
        return None
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            # Convert to grayscale and resize to 9x8
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = list(gray.getdata())
            difference = []
            for row in range(8):
                row_start = row * 9
                for col in range(8):
                    left = pixels[row_start + col]
                    right = pixels[row_start + col + 1]
                    difference.append(left > right)
            decimal_value = 0
            for idx, val in enumerate(difference):
                if val:
                    decimal_value += 1 << idx
            return f"{decimal_value:016x}"
    except Exception as e:
        logger.debug(f"dHash computation error: {e}")
        return None


def hamming_distance(hex1: str, hex2: str) -> int:
    """Computes the Hamming distance (number of differing bits) between two 64-bit hashes."""
    if not hex1 or not hex2:
        return 64
    try:
        val1 = int(str(hex1), 16)
        val2 = int(str(hex2), 16)
        xor_val = val1 ^ val2
        return bin(xor_val).count("1")
    except Exception:
        return 64


def _gps_to_decimal(coords, ref: str | None) -> float | None:
    try:
        d = float(coords[0])
        m = float(coords[1])
        s = float(coords[2])
        val = d + (m / 60.0) + (s / 3600.0)
        if str(ref or "").upper() in ("S", "W"):
            val = -val
        return round(val, 6)
    except Exception:
        return None


def extract_exif_metadata(image_bytes: bytes) -> dict:
    """Extracts comprehensive EXIF, IFD.Exif, GPS, and image-info metadata

    from image bytes using Pillow before stripping or caching.
    """
    if not image_bytes:
        return {}
    metadata = {}
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            # Capture PNG/WebP/GIF text info chunks
            for k, v in (img.info or {}).items():
                if k in ("icc_profile", "exif"):
                    continue
                if isinstance(v, (str, int, float)):
                    s_val = str(v).strip()
                    if s_val and len(s_val) <= 500:
                        metadata[str(k)] = s_val

            exif_raw = img.getexif()
            if not exif_raw:
                return metadata

            for tag_id, value in exif_raw.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(value, (bytes, bytearray)):
                    continue
                s_val = str(value).strip()
                if s_val and len(s_val) <= 500:
                    metadata[tag_name] = s_val

            # Inspect Exif Sub-IFD (DateTimeOriginal, LensModel, ISO, Exposure, etc.)
            try:
                exif_sub = exif_raw.get_ifd(ExifTags.IFD.Exif)
                if exif_sub:
                    for tag_id, value in exif_sub.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        if isinstance(value, (bytes, bytearray)):
                            continue
                        s_val = str(value).strip()
                        if s_val and len(s_val) <= 500:
                            metadata[tag_name] = s_val
            except Exception:
                pass

            # Inspect GPS IFD if present
            try:
                gps_info = exif_raw.get_ifd(ExifTags.IFD.GPSInfo)
                if gps_info:
                    gps_data = {}
                    raw_gps = {}
                    for k, v in gps_info.items():
                        subtag = ExifTags.GPSTAGS.get(k, str(k))
                        raw_gps[subtag] = v
                        if not isinstance(v, (bytes, bytearray)):
                            gps_data[subtag] = str(v)
                    lat = _gps_to_decimal(raw_gps.get("GPSLatitude"), raw_gps.get("GPSLatitudeRef"))
                    lon = _gps_to_decimal(raw_gps.get("GPSLongitude"), raw_gps.get("GPSLongitudeRef"))
                    if lat is not None and lon is not None:
                        gps_data["latitude"] = lat
                        gps_data["longitude"] = lon
                        gps_data["maps_url"] = f"https://www.google.com/maps?q={lat},{lon}"
                    if gps_data:
                        metadata["GPSInfo"] = gps_data
            except Exception:
                pass
    except Exception as e:
        logger.debug(f"EXIF extraction error: {e}")

    return metadata


async def correlate_profile_avatars(avatar_entries: list[dict]) -> dict:
    """Downloads profile pictures in parallel, computes dHash fingerprints,

    and cross-correlates platforms sharing visually matching avatars.
    """
    if not avatar_entries or len(avatar_entries) < 2:
        return {"matches": [], "hashed_avatars": [], "visual_correlations": []}

    hashed_results = []
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT/4.0"}

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, headers=headers) as client:
        async def fetch_and_hash(entry):
            url = entry.get("avatar")
            if not url:
                return None
            try:
                # Local file check
                if not url.startswith("http"):
                    import os
                    if os.path.exists(url):
                        with open(url, "rb") as f:
                            data = f.read()
                            h = compute_dhash(data)
                            if h:
                                return {
                                    "platform": entry.get("platform", "Local"),
                                    "url": entry.get("url", "#"),
                                    "avatar": url,
                                    "dhash": h
                                }
                    return None

                res = await client.get(url)
                if res.status_code == 200 and len(res.content) > 200:
                    hash_str = compute_dhash(res.content)
                    if hash_str:
                        return {
                            "platform": entry.get("platform", "Unknown"),
                            "url": entry.get("url", "#"),
                            "avatar": url,
                            "dhash": hash_str
                        }
            except Exception:
                pass
            return None

        unique_urls = {}
        for a in avatar_entries:
            av_url = a.get("avatar")
            if av_url and av_url not in unique_urls and len(unique_urls) < 18:
                unique_urls[av_url] = a

        tasks = [fetch_and_hash(entry) for entry in unique_urls.values()]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        hashed_results = [r for r in results if isinstance(r, dict) and r.get("dhash")]

    correlations = []
    seen_pairs = set()

    for i in range(len(hashed_results)):
        for j in range(i + 1, len(hashed_results)):
            item1 = hashed_results[i]
            item2 = hashed_results[j]
            pair_key = tuple(sorted([item1["platform"], item2["platform"]]))
            if pair_key in seen_pairs:
                continue

            dist = hamming_distance(item1["dhash"], item2["dhash"])
            # Match threshold: <= 12 bits differ out of 64
            if dist <= 12:
                seen_pairs.add(pair_key)
                sim_pct = int(((64 - dist) / 64) * 100)
                conf = "IDENTICAL" if dist <= 3 else "HIGH SIMILARITY"
                correlations.append({
                    "platform_a": item1["platform"],
                    "platform_b": item2["platform"],
                    "avatar_a": item1["avatar"],
                    "avatar_b": item2["avatar"],
                    "hamming_distance": dist,
                    "visual_similarity_percent": sim_pct,
                    "confidence_level": conf
                })

    return {
        "hashed_avatars": hashed_results,
        "visual_correlations": correlations,
        "matches": correlations
    }
