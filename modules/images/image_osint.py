"""Full Image Forensics & Internet SHA-256 / Perceptual Search Engine.

Extracts cryptographic hashes (SHA-256, SHA-1, MD5), perceptual dHash,
EXIF/IFD/GPS/XMP/PNG metadata (date/time taken, camera, lens, software, GPS),
dominant colors, and searches public search engines (Google/Bing/DuckDuckGo)
for SHA-256 & filename matches plus reverse-image lookup links.
"""

from __future__ import annotations

import hashlib
import io
import logging
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import quote_plus

from PIL import Image

from core.net_safety import validate_outbound_url
from modules.free_batch_01 import safe_get
from modules.free_batch_321_370 import _dork_ddg_bing
from modules.images.dhash import compute_dhash, extract_exif_metadata, hamming_distance

logger = logging.getLogger("KeryxOSINT_image_osint")

_GENERIC_FILENAMES = frozenset({
    "image", "img", "photo", "pic", "picture", "avatar", "profile",
    "download", "untitled", "screenshot", "capture", "unknown",
})


def _extract_dominant_colors(img: Image.Image, top_n: int = 3) -> list[str]:
    try:
        small = img.convert("RGB").resize((48, 48))
        pixels = list(small.getdata())
        # Quantize slightly to group near-identical shades
        quantized = [((r >> 4) << 4, (g >> 4) << 4, (b >> 4) << 4) for r, g, b in pixels]
        counts = Counter(quantized).most_common(top_n)
        return [f"#{r:02x}{g:02x}{b:02x}" for (r, g, b), _ in counts]
    except Exception:
        return []


def extract_full_image_forensics(image_bytes: bytes, filename: str = "image") -> dict[str, Any]:
    """Extract all available cryptographic, perceptual, structural, and EXIF/XMP/GPS metadata."""
    sha256 = hashlib.sha256(image_bytes).hexdigest()
    sha1 = hashlib.sha1(image_bytes).hexdigest()
    md5 = hashlib.md5(image_bytes).hexdigest()
    dhash_val = compute_dhash(image_bytes)
    raw_exif = extract_exif_metadata(image_bytes)

    width, height, fmt, mode = 0, 0, "unknown", "unknown"
    has_icc = False
    has_xmp = False
    dominant_colors: list[str] = []

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            width, height = img.size
            fmt = img.format or "unknown"
            mode = img.mode or "unknown"
            info = img.info or {}
            has_icc = "icc_profile" in info
            has_xmp = any("xmp" in str(k).lower() for k in info) or (b"http://ns.adobe.com/xap/" in image_bytes[:65536])
            dominant_colors = _extract_dominant_colors(img)
    except Exception as exc:
        logger.debug("Image inspection error: %s", exc)

    dt_original = raw_exif.get("DateTimeOriginal") or raw_exif.get("DateTimeDigitized") or ""
    dt_modified = raw_exif.get("DateTime") or raw_exif.get("ModifyDate") or ""
    dt_taken = dt_original or dt_modified or raw_exif.get("Creation Time") or ""

    gps_raw = raw_exif.get("GPSInfo") if isinstance(raw_exif.get("GPSInfo"), dict) else {}
    gps_clean = None
    if gps_raw and gps_raw.get("latitude") is not None and gps_raw.get("longitude") is not None:
        gps_clean = {
            "latitude": gps_raw["latitude"],
            "longitude": gps_raw["longitude"],
            "maps_url": gps_raw.get("maps_url") or f"https://www.google.com/maps?q={gps_raw['latitude']},{gps_raw['longitude']}",
            "altitude": gps_raw.get("GPSAltitude"),
            "timestamp": gps_raw.get("GPSTimeStamp"),
        }

    return {
        "filename": (filename or "image")[:180],
        "bytes": len(image_bytes),
        "format": fmt,
        "mode": mode,
        "width": width,
        "height": height,
        "megapixels": round((width * height) / 1_000_000, 2) if width and height else 0.0,
        "hashes": {
            "sha256": sha256,
            "sha1": sha1,
            "md5": md5,
            "dhash": dhash_val,
        },
        "timestamps": {
            "datetime_taken": dt_taken,
            "datetime_original": dt_original,
            "datetime_digitized": raw_exif.get("DateTimeDigitized", ""),
            "datetime_modified": dt_modified,
            "timezone_offset": raw_exif.get("OffsetTimeOriginal") or raw_exif.get("OffsetTime") or "",
        },
        "camera": {
            "make": raw_exif.get("Make", ""),
            "model": raw_exif.get("Model", ""),
            "lens_make": raw_exif.get("LensMake", ""),
            "lens_model": raw_exif.get("LensModel", ""),
            "serial_number": raw_exif.get("BodySerialNumber", ""),
            "software": raw_exif.get("Software", ""),
            "host_computer": raw_exif.get("HostComputer", ""),
            "exposure_time": raw_exif.get("ExposureTime", ""),
            "f_number": raw_exif.get("FNumber", ""),
            "iso": raw_exif.get("ISOSpeedRatings") or raw_exif.get("PhotographicSensitivity") or "",
            "focal_length": raw_exif.get("FocalLength", ""),
            "flash": raw_exif.get("Flash", ""),
        },
        "attribution": {
            "artist": raw_exif.get("Artist", ""),
            "copyright": raw_exif.get("Copyright", ""),
            "description": raw_exif.get("ImageDescription", ""),
            "user_comment": raw_exif.get("UserComment", ""),
        },
        "gps": gps_clean,
        "features": {
            "has_exif": bool(raw_exif),
            "has_icc_profile": has_icc,
            "has_xmp": has_xmp,
            "dominant_colors": dominant_colors,
        },
        "all_metadata": raw_exif,
    }


def _google_html_sha256_probe(sha256: str) -> tuple[list[dict[str, Any]], str | None]:
    """Best-effort public Google organic query for exact SHA-256 string."""
    url = f"https://www.google.com/search?q=%22{quote_plus(sha256)}%22&hl=en"
    resp, err, _ = safe_get(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
        },
        timeout=6,
    )
    if err or resp is None:
        return [], err or "Google request failed"
    if resp.status_code in (403, 429, 503):
        return [], f"Google rate-limited/blocked (HTTP {resp.status_code})"
    if resp.status_code != 200:
        return [], f"Google HTTP {resp.status_code}"

    body = resp.text or ""
    if "unusual traffic" in body.lower() or "captcha" in body.lower():
        return [], "Google anti-bot challenge encountered"

    hits: list[dict[str, Any]] = []
    seen = set()
    for m in re.finditer(r'href="(https?://(?!www\.google\.|policies\.google\.|support\.google\.)[^"]+)"', body):
        u = m.group(1).split("&amp;")[0]
        if u not in seen and "google.com" not in u:
            seen.add(u)
            hits.append({"title": "Google SHA-256 Match", "url": u, "snippet": f"Matched SHA-256 {sha256[:16]}...", "engine": "Google"})
        if len(hits) >= 8:
            break
    return hits, None


def search_image_across_internet(
    image_bytes: bytes,
    forensics: dict[str, Any],
    filename: str = "image",
    image_url: str | None = None,
) -> dict[str, Any]:
    """Search for the image across public web search engines using SHA-256, SHA-1,
    and non-generic filename/metadata, plus generate reverse-image lookup URLs.
    """
    hashes = forensics.get("hashes", {})
    sha256 = hashes.get("sha256", "")
    sha1 = hashes.get("sha1", "")
    dhash_val = hashes.get("dhash")

    queries: list[tuple[str, str]] = []
    if sha256:
        queries.append(("sha256", f'"{sha256}"'))
    if sha1:
        queries.append(("sha1", f'"{sha1}"'))

    stem = re.sub(r"\.[a-zA-Z0-9]{2,5}$", "", (filename or "").strip())
    stem_clean = re.sub(r"[^a-zA-Z0-9_-]", "", stem).lower()
    if stem_clean and len(stem_clean) >= 6 and stem_clean not in _GENERIC_FILENAMES and not stem_clean.startswith(("img_", "pxl_", "dsc_")):
        queries.append(("filename", f'"{stem}"'))

    sha256_matches: list[dict[str, Any]] = []
    web_matches: list[dict[str, Any]] = []
    limitations: list[str] = []

    def _run_dork(q_kind: str, q_str: str) -> tuple[str, list[dict[str, Any]], list[str]]:
        hits, errs = _dork_ddg_bing(q_str, limit=8)
        return q_kind, hits, errs

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [executor.submit(_run_dork, qk, qs) for qk, qs in queries]
        google_fut = executor.submit(_google_html_sha256_probe, sha256) if sha256 else None

        for fut in as_completed(futures):
            try:
                qk, hits, errs = fut.result()
                for h in hits:
                    entry = {**h, "match_basis": qk}
                    if qk == "sha256":
                        sha256_matches.append(entry)
                    else:
                        web_matches.append(entry)
                if errs and not hits:
                    limitations.extend(errs)
            except Exception as exc:
                limitations.append(str(exc))

        if google_fut is not None:
            try:
                g_hits, g_err = google_fut.result()
                sha256_matches.extend(g_hits)
                if g_err:
                    limitations.append(g_err)
            except Exception as exc:
                limitations.append(str(exc))

    # Deduplicate by URL
    def _dedup(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen_u = set()
        out = []
        for it in items:
            u = it.get("url")
            if u and u not in seen_u:
                seen_u.add(u)
                out.append(it)
        return out

    sha256_matches = _dedup(sha256_matches)
    web_matches = _dedup(web_matches)

    # Reverse image search links (Google, Bing, Yandex, TinEye)
    reverse_links = {
        "google_sha256": f"https://www.google.com/search?q=%22{quote_plus(sha256)}%22" if sha256 else None,
        "google_lens": f"https://lens.google.com/uploadbyurl?url={quote_plus(image_url)}" if image_url else "https://images.google.com/",
        "bing_visual": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{quote_plus(image_url)}" if image_url else "https://www.bing.com/visualsearch",
        "yandex_images": f"https://yandex.com/images/search?rpt=imageview&url={quote_plus(image_url)}" if image_url else "https://yandex.com/images/",
        "tineye": f"https://tineye.com/search?url={quote_plus(image_url)}" if image_url else "https://tineye.com/",
    }

    # If candidate image_url was provided, verify direct hash/dHash comparison if needed
    return {
        "queries_executed": [qs for _, qs in queries],
        "sha256_matches": sha256_matches,
        "web_matches": web_matches,
        "reverse_search_links": reverse_links,
        "dhash": dhash_val,
        "limitations": list(dict.fromkeys(limitations)),
    }


def download_and_verify_image_url(image_url: str, max_bytes: int = 10 * 1024 * 1024) -> tuple[bytes, str]:
    """Safely download an image from a public URL with SSRF protection and size cap."""
    ok, reason = validate_outbound_url(image_url, resolve_dns=True)
    if not ok:
        raise ValueError(f"Blocked image URL: {reason}")
    resp, err, _ = safe_get(image_url, timeout=8)
    if err or resp is None:
        raise ValueError(err or "Failed to fetch image URL")
    if resp.status_code != 200:
        raise ValueError(f"Image URL returned HTTP {resp.status_code}")
    raw = resp.content or b""
    if not raw or len(raw) > max_bytes:
        raise ValueError("Image must be non-empty and 10 MB or smaller")
    fname = image_url.split("?")[0].rstrip("/").split("/")[-1] or "remote_image"
    return raw, fname[:180]
